import { test } from "node:test";
import assert from "node:assert/strict";
import { sessionStore } from "./store.mjs";

const issuer = "http://127.0.0.1:8081/east";
const landing = "http://127.0.0.1:9000/callback?code=c&state=s&iss=i";

function fixture({ href = "http://127.0.0.1:9000/", session = {}, callback } = {}) {
  const log = [];
  let token = "a1";
  const handle = {
    subject: "alice", returnPath: "/reports",
    get accessToken() { return token; },
    status: async () => true,
    refresh: async () => token = "a2",
    logout: async () => { token = undefined; },
    ...session,
  };
  const client = {
    issuer,
    authorize: async path => { log.push("authorize " + path); return issuer + "/authorize?x"; },
    callback: callback ?? (async url => { log.push("callback " + url); return handle; }),
  };
  const navigation = {
    href: () => href,
    replace: path => { log.push("replace " + path); href = "http://127.0.0.1:9000" + path; },
    assign: url => log.push("assign " + url),
  };
  const store = sessionStore(client, { navigation });
  const states = [];
  store.subscribe(() => states.push(store.state.status));
  return { store, log, states, navigation, client, expire: () => { token = undefined; } };
}

test("simultaneous starts exchange the callback once after clearing the address", async () => {
  const { store, log, states } = fixture({ href: landing });
  assert.deepEqual(store.state, { status: "loading", subject: undefined });
  const results = await Promise.all([store.start(), store.start(), store.start()]);
  assert.deepEqual(results, ["/reports", "/reports", "/reports"]);
  assert.deepEqual(log, ["replace /callback", "callback " + landing]);
  assert.deepEqual(store.state, { status: "authenticated", subject: "alice" });
  assert.ok(Object.isFrozen(store.state));
  assert.deepEqual(states, ["authenticated"]);
});

test("a reload starts anonymous because tokens stay in memory", async () => {
  const first = fixture({ href: landing });
  await first.store.start();
  const reloaded = sessionStore(first.client, { navigation: first.navigation });
  assert.equal(await reloaded.start(), undefined);
  assert.equal(reloaded.state.status, "anonymous");
  assert.equal(first.log.length, 2);
});

test("a failed callback reports an error without details and allows a new login", async () => {
  const { store, log } = fixture({ href: landing, callback: async () => { throw new Error("private"); } });
  assert.equal(await store.start(), undefined);
  assert.deepEqual(store.state, { status: "error", subject: undefined });
  await store.login("/next");
  assert.deepEqual(log.slice(1), ["authorize /next", "assign " + issuer + "/authorize?x"]);
});

test("guards wait for startup, admit a session and send others to login", async () => {
  const signedIn = fixture({ href: landing });
  assert.equal(await signedIn.store.guard("/reports"), true);
  const anonymous = fixture();
  assert.equal(await anonymous.store.guard("/reports"), false);
  assert.deepEqual(anonymous.log, ["authorize /reports", "assign " + issuer + "/authorize?x"]);
  // After a failure the page decides when to retry, which prevents a redirect loop.
  const failed = fixture({ href: landing, callback: async () => { throw new Error(); } });
  assert.equal(await failed.store.guard("/reports"), false);
  assert.equal(failed.log.length, 1);
});

test("tokens go only to the issuer that granted them", async () => {
  const { store, expire } = fixture({ href: landing });
  assert.equal(store.tokenFor(issuer + "/userinfo"), undefined);
  await store.start();
  assert.equal(store.tokenFor(issuer + "/userinfo"), "a1");
  for (const url of ["http://127.0.0.1:8081/west/userinfo", issuer, issuer + "x/userinfo",
    issuer + "/../west/userinfo", issuer + "/%2e%2e/west/userinfo", "http://127.0.0.1:8081/east\\..\\west/userinfo",
    "https://127.0.0.1:8081/east/userinfo", "http://localhost:8081/east/userinfo", "/east/userinfo", "",
    "http://127.0.0.1:8081@evil.example/east/", "http://user@127.0.0.1:8081/east/userinfo",
    "http://evil.example/?u=" + issuer + "/", undefined]) {
    assert.equal(store.tokenFor(url), undefined, String(url));
  }
  expire();
  assert.equal(store.tokenFor(issuer + "/userinfo"), undefined);
});

test("logout ends local access at once and shares one revocation", async () => {
  let release;
  let revocations = 0;
  const { store } = fixture({ href: landing, session: {
    logout: () => { revocations++; return new Promise((_, reject) => { release = reject; }); },
  } });
  await store.start();
  const [first, second] = [store.logout(), store.logout()];
  assert.equal(store.state.status, "anonymous");
  assert.equal(store.tokenFor(issuer + "/userinfo"), undefined);
  release(new Error("private"));
  for (const attempt of [first, second]) {
    await assert.rejects(attempt, { message: "Sign-out could not be confirmed" });
  }
  assert.equal(revocations, 1);
  await store.logout();
});

test("check renews an expired token and ends a revoked session", async () => {
  let active = false;
  const renewed = fixture({ href: landing, session: { status: async () => active } });
  await renewed.store.start();
  assert.equal(await renewed.store.check(), true);
  assert.equal(renewed.store.tokenFor(issuer + "/x"), "a2");
  active = true;
  assert.equal(await renewed.store.check(), true);

  const revoked = fixture({ href: landing, session: {
    status: async () => false, refresh: async () => { throw new Error("private"); } } });
  await revoked.store.start();
  assert.equal(await revoked.store.check(), false);
  assert.deepEqual(revoked.store.state, { status: "anonymous", subject: undefined });
  assert.equal(await revoked.store.check(), false);

  const outage = fixture({ href: landing, session: { status: async () => { throw new Error("private"); } } });
  await outage.store.start();
  await assert.rejects(outage.store.check(), { message: "Session status unavailable" });
  assert.equal(outage.store.state.status, "authenticated");
});

test("a check that finishes after logout cannot restore the session", async () => {
  let finish;
  const { store } = fixture({ href: landing, session: { status: () => new Promise(r => { finish = r; }) } });
  await store.start();
  const pending = store.check();
  await store.logout();
  finish(true);
  assert.equal(await pending, false);
  assert.equal(store.state.status, "anonymous");
});

test("listeners can leave and cannot break each other", async () => {
  const { store } = fixture({ href: landing });
  const seen = [];
  const leave = store.subscribe(() => seen.push("left"));
  store.subscribe(() => { throw new Error("listener"); });
  store.subscribe(() => seen.push("kept"));
  leave();
  await store.start();
  assert.deepEqual(seen, ["kept"]);
  assert.ok(!JSON.stringify(store).includes("a1"));
});

test("simultaneous guards start one login so its transaction stays valid", async () => {
  const { store, log } = fixture();
  await Promise.all([store.guard("/a"), store.guard("/a"), store.login("/b")]);
  assert.equal(log.filter(entry => entry.startsWith("authorize")).length, 1);
  assert.equal(log.filter(entry => entry.startsWith("assign")).length, 1);
  await store.login("/later");
  assert.equal(log.at(-2), "authorize /later");
});
