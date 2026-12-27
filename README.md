# Authika loopback browser client

This ES module exercises [the synthetic demo](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md).
Use a modern browser with Web Crypto, a single tab and the exact callback
`http://127.0.0.1:9000/callback`. Choose east or west from trusted app
configuration. Never choose the realm from the callback. Starting a new
transaction replaces the prior one for the same realm in that tab.

Supply four trusted adapters when constructing the client on both pages.

- `exchange(endpoint, form)` returns token response JSON after a successful
  form POST. The demo has no browser CORS grant. Use a same-origin backend
  adapter pinned to the chosen realm's loopback token endpoint. Reject
  redirects, errors and arbitrary destination URLs. Never log the form.
- `verifyIdToken(token, expected)` must verify the RS256 signature against
  trusted issuer keys with a reviewed library, validate issuer, audience,
  nonce and time constraints, and return verified claims. Throw on failure.
  Decoding a JWT alone is unsafe. The SDK requires this adapter and repeats
  the claim checks for the demo's single-audience profile.

- `userinfo(endpoint, accessToken)` sends a bearer GET and returns the
  user profile on success or null on HTTP 401. Throw on other errors.
- `revoke(endpoint, accessToken)` sends a bearer POST to the realm logout
  endpoint. Return true only on HTTP 204. Pin both endpoints and disallow
  redirects, caching and automatic retries.

```js
import { demoClient } from "@authika/js";

// The host application supplies all four adapters.
const client = demoClient({ realm: "east", exchange, verifyIdToken, userinfo, revoke });
if (location.pathname === "/callback") {
  const href = location.href;
  history.replaceState(null, "", "/callback");
  const session = await client.callback(href);
  // Keep the access token in memory. Avoid third-party scripts on this page.
} else {
  location.assign(await client.authorize());
}
```

`authorize("/reports")` remembers a local path and `session.returnPath`
returns it after sign-in. Absolute, scheme-relative and callback paths are
rejected, both at the start and when the transaction is read back. A failing
adapter surfaces only as `Demo adapter failed`, so log details inside the
adapter if you need them, without tokens or forms.

The callback consumes matching state before exchange. Restart login after
failure. The 60-second transaction uses session storage. Cross-tab clones
can copy state, so server-side code consumption remains essential.
The returned handle keeps refresh credentials in memory. Treat
`session.accessToken` as sensitive and read it again after each rotation.
`await session.status()` checks the current bearer and subject at UserInfo.
It returns false for a closed handle, a rejected bearer or a stale response.
A failed status check alone does not establish server revocation.
`await session.refresh()` uses the same exchange adapter and returns the
new access token. Simultaneous callers share one rotation. A failed or
ambiguous exchange clears credentials. Start a fresh login instead of retrying.
`await session.logout()` waits for pending rotation and revokes the newest
access token. Local access ends immediately. A rejection means remote
revocation is unconfirmed. Bound all adapter calls with timeouts.

This module requires security
review and is limited to fictional users.

Run `npm test` with Node 22 or 24 from the repository root.
Tests use simulated adapter results and independently reconstruct the S256
challenge. They do not verify real signatures or contact a provider.

For a live integration test, start the Rust demo with
`cargo run --locked --example oidc`. With Python 3 and PyJWT[crypto] available,
run `node live.mjs` in another terminal. It exercises both issuers,
verifies ID tokens with PyJWT, rejects replay and checks rotation, status and logout. The test
adapters run under Node. Browser storage and CORS still require browser testing.

## Session store

`@authika/js/store` turns one client into observable state for user interfaces.
The Vue, React and Angular packages build on it.

```js
import { sessionStore } from "@authika/js/store";

const store = sessionStore(client);
store.subscribe(() => render(store.state)); // loading, anonymous, authenticated or error
const returnPath = await store.start();     // finishes a pending callback exactly once
```

- `start()` removes the authorization code from the address bar before the
  exchange. Repeated calls share one result, so remounting cannot replay it.
- `guard(path)` resolves to true for a session and otherwise starts a login.
  After a failed sign-in it only returns false, which prevents redirect loops.
  Concurrent guards share one login, because a second would invalidate the first.
- `check()` asks the issuer about the session and renews an expired token once.
- `logout()` ends local access at once. A rejection means the issuer did not
  confirm revocation.
- `tokenFor(url)` returns the bearer only for URLs below the issuer that
  granted it. It compares parsed URLs, including dot segments and user info.

Tokens live in memory, so a page reload always starts anonymous. Guards
protect the interface only. Every API must check access itself.

## TypeScript

Import the same ES module from TypeScript with NodeNext resolution.
The adjacent `index.d.mts` exposes the adapter contract and session handle.
Check that `session.accessToken` is defined before using it. Keep runtime
validation at network boundaries because declarations cannot validate JSON.

```ts
import { demoClient, type DemoOptions } from "@authika/js";

export function eastClient(adapters: Omit<DemoOptions, "realm">) {
  return demoClient({ ...adapters, realm: "east" });
}
```

With a local TypeScript compiler, run
`tsc --noEmit --strict --module NodeNext --target ES2022 types.test.mts`
from the repository root. This compile-only fixture checks valid calls and
expected errors for unrecognized realms, missing verification and unsafe
token access. Run the Node tests separately to check runtime behavior.
Install locally with `npm install /path/to/authika-js`.
