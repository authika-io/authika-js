import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { demoClient } from "./index.mjs";

async function setup(patch = {}, adapters = {}) {
  const calls = [];
  const storage = {
    getItem() { return this.value ?? null; },
    setItem(key, value) { this.value = value; },
    removeItem() { delete this.value; },
  };
  const client = demoClient({
    realm: "east", storage,
    userinfo: async () => ({ sub: "alice" }),
    revoke: async () => true,
    exchange(url, form) {
      calls.push({ url, form });
      if (form.get("grant_type") === "refresh_token") {
        return adapters.rotate(form);
      }
      return { refresh_token: "r1", id_token: "fixture", token_type: "Bearer", access_token: "opaque" };
    },
    verifyIdToken(token, { issuer, audience, nonce, algorithm }) {
      assert.equal(token, "fixture");
      assert.equal(algorithm, "RS256");
      return { iss: issuer, aud: audience, nonce, sub: "alice",
        exp: Math.floor(Date.now() / 1000) + 60, ...patch };
    },
    ...adapters,
  });
  const auth = new URL(await client.authorize());
  const params = auth.searchParams;
  const response = new URL(params.get("redirect_uri"));
  response.search = new URLSearchParams({
    code: "synthetic", state: params.get("state"), iss: "http://127.0.0.1:8081/east",
  });
  return { client, calls, params, href: response.href, storage };
}

test("S256 exchange and simultaneous callback rejection", async () => {
  const { client, calls, params, href } = await setup();
  const first = client.callback(href);
  await assert.rejects(client.callback(href));
  const session = await first;
  assert.equal(session.subject, "alice");
  assert.equal(session.accessToken, "opaque");
  assert.deepEqual(JSON.parse(JSON.stringify(session)), { subject: "alice" });
  assert.equal(calls.length, 1);
  const { url, form } = calls[0];
  assert.equal(url, "http://127.0.0.1:8081/east/token");
  assert.equal(form.get("client_id"), "east-web");
  assert.equal(form.get("redirect_uri"), "http://127.0.0.1:9000/callback");
  assert.equal(params.get("code_challenge_method"), "S256");
  assert.equal(createHash("sha256").update(form.get("code_verifier")).digest("base64url"),
    params.get("code_challenge"));
});

test("reject callback substitution and ambiguity before exchange", async () => {
  const { client, calls, href } = await setup();
  for (const bad of [href.replace("9000", "9001"), href.replace("callback", "callback/"),
    href.replace("east", "west"), href.replace("state=", "state=x"), href + "&code=other",
    href + "&state=other", href + "&iss=other", href + "&error=denied", href + "#fragment"]) {
    await assert.rejects(client.callback(bad));
  }
  assert.equal(calls.length, 0);
});

test("expired transaction cannot be exchanged", async () => {
  const { client, storage, calls, href } = await setup();
  storage.value = JSON.stringify({ ...JSON.parse(storage.value), issued: Date.now() - 60000 });
  await assert.rejects(client.callback(href));
  assert.equal(calls.length, 0);
});

test("trusted verification is mandatory and failed callbacks stay consumed", async () => {
  assert.throws(() => demoClient({ realm: "east", storage: {}, exchange() {} }));
  for (const patch of [{ iss: "other" }, { aud: "west-web" }, { exp: 0 }, { nonce: "other" }]) {
    const { client, calls, href } = await setup(patch);
    await assert.rejects(client.callback(href));
    await assert.rejects(client.callback(href));
    assert.equal(calls.length, 1);
  }
});

test("refresh races coalesce and the next exchange uses the rotated token", async () => {
  let index = 1;
  const { client, href, calls } = await setup({}, {
    rotate(form) {
      assert.equal(form.get("refresh_token"), "r" + index);
      index++;
      return { token_type: "Bearer", access_token: "a" + index, refresh_token: "r" + index };
    },
  });
  const session = await client.callback(href);
  assert.deepEqual(await Promise.all([session.refresh(), session.refresh()]), ["a2", "a2"]);
  assert.equal(await session.refresh(), "a3");
  assert.equal(calls.length, 3);
  assert.equal(await session.status(), true);
});

test("logout racing refresh revokes only the newest token and stays closed", async () => {
  const revoked = [];
  const { client, href } = await setup({}, {
    rotate: () => ({ token_type: "Bearer", access_token: "new", refresh_token: "r2" }),
    revoke(url, token) { revoked.push(token); return true; },
  });
  const session = await client.callback(href);
  const rotating = session.refresh();
  await Promise.all([assert.rejects(rotating), session.logout(), session.logout()]);
  assert.deepEqual(revoked, ["new"]);
  assert.equal(await session.status(), false);
  assert.equal(session.accessToken, undefined);
  await assert.rejects(session.refresh());
});

test("failed rotation never retries a potentially consumed token", async () => {
  for (const rotate of [() => { throw new Error("timeout"); },
    () => ({ token_type: "Bearer", access_token: "new", refresh_token: "r1" })]) {
    const { client, href, calls } = await setup({}, { rotate });
    const session = await client.callback(href);
    await assert.rejects(session.refresh());
    await assert.rejects(session.refresh());
    assert.equal(session.accessToken, undefined);
    assert.equal(calls.length, 2);
  }
});

test("wrong subject fails status and logout failure still clears credentials", async () => {
  const { client, href } = await setup({}, {
    userinfo: () => ({ sub: "bob" }), revoke: () => false,
  });
  const session = await client.callback(href);
  await assert.rejects(session.status());
  await assert.rejects(session.logout());
  assert.equal(session.accessToken, undefined);
  assert.equal(await session.status(), false);
});

const failing = new Error("private_verifier");

test("each state is bound to its own realm and transaction", async () => {
  const values = new Map();
  const storage = {
    getItem: key => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value),
    removeItem: key => values.delete(key),
  };
  const calls = [];
  const start = async realm => {
    const issuer = "http://127.0.0.1:8081/" + realm;
    const client = demoClient({
      realm, storage, userinfo: () => null, revoke: () => true,
      exchange(url) {
        calls.push(url);
        return { token_type: "Bearer", access_token: "a", refresh_token: "r", id_token: "t" };
      },
      verifyIdToken: (_, { audience, nonce }) => ({ iss: issuer, aud: audience, nonce, sub: realm, exp: 9e9 }),
    });
    const state = new URL(await client.authorize()).searchParams.get("state");
    const href = (value, iss = issuer) =>
      "http://127.0.0.1:9000/callback?" + new URLSearchParams({ code: "c", state: value, iss });
    return { client, state, href, issuer };
  };
  const [east, west] = [await start("east"), await start("west")];
  await assert.rejects(east.client.callback(east.href(west.state)));
  await assert.rejects(east.client.callback(east.href(east.state, west.issuer)));
  await assert.rejects(west.client.callback(east.href(east.state)));
  assert.equal(calls.length, 0);
  // Rejected substitutions leave both pending transactions intact.
  assert.equal((await west.client.callback(west.href(west.state))).subject, "west");
  assert.equal((await east.client.callback(east.href(east.state))).subject, "east");
  assert.deepEqual(calls, [west.issuer + "/token", east.issuer + "/token"]);
  assert.equal(values.size, 0);
});

test("adapter failures never expose their details", async () => {
  const redacted = error => {
    assert.equal(error.message, "Demo adapter failed");
    assert.equal(error.cause, undefined);
    return true;
  };
  const fail = async () => { throw failing; };
  for (const adapters of [{ exchange: fail }, { verifyIdToken: fail }]) {
    const { client, href } = await setup({}, adapters);
    await assert.rejects(client.callback(href), redacted);
  }
  const { client, href } = await setup({}, { userinfo: fail, revoke: fail, rotate: fail });
  const session = await client.callback(href);
  await assert.rejects(session.status(), redacted);
  // An outage alone does not end the session.
  assert.equal(session.accessToken, "opaque");
  await assert.rejects(session.logout(), redacted);
  const other = await setup({}, { rotate: fail });
  await assert.rejects((await other.client.callback(other.href)).refresh(), redacted);
});

test("a rejected bearer reports an inactive session", async () => {
  const { client, href } = await setup({}, { userinfo: async () => null });
  const session = await client.callback(href);
  assert.equal(await session.status(), false);
  assert.equal(session.accessToken, "opaque");
});

test("only local return paths survive the redirect", async () => {
  const { client, storage } = await setup();
  for (const bad of ["//evil.example", "/\\evil.example", "https://evil.example", "relative", "", null,
    "/\t/evil.example", "/callback", "/callback?code=x", "/x/../callback", "/" + "a".repeat(2048)]) {
    await assert.rejects(client.authorize(bad), { message: "Invalid demo authorization" });
  }
  const finish = async edit => {
    const state = new URL(await client.authorize("/reports?tab=1#top")).searchParams.get("state");
    storage.value = JSON.stringify({ ...JSON.parse(storage.value), ...edit });
    return client.callback("http://127.0.0.1:9000/callback?" + new URLSearchParams({
      code: "synthetic", state, iss: "http://127.0.0.1:8081/east" }));
  };
  assert.equal((await finish({})).returnPath, "/reports?tab=1#top");
  await assert.rejects(finish({ returnPath: "//evil.example" }));
});
