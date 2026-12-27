// Compile only. No real credentials or network calls.
import { demoClient, type DemoOptions, type Session } from "./index.mjs";

declare const adapters: Omit<DemoOptions, "realm">;
const client = demoClient({ realm: "east", ...adapters });
const login: Promise<string> = client.authorize();
const session: Session = await client.callback(location.href);
const subject: string = session.subject;
const current: string | undefined = session.accessToken;
const active: boolean = await session.status();
const rotated: string = await session.refresh();
const closed: void = await session.logout();
void [login, subject, current, active, rotated, closed];

// @ts-expect-error Only the two synthetic realms are defined.
demoClient({ realm: "other", ...adapters });
// @ts-expect-error A trusted verifier is mandatory.
demoClient({ realm: "west", ...adapters, verifyIdToken: undefined });
// @ts-expect-error A handle can lose access during rotation or logout.
const stale: string = session.accessToken;
void stale;
// @ts-expect-error The handle never exposes refresh credentials.
session.refreshToken;
// @ts-expect-error The access token is read-only.
session.accessToken = "replacement";

import { sessionStore, type SessionState, type SessionStore } from "./store.mjs";
const store: SessionStore = sessionStore(client);
const state: SessionState = store.state;
const landing: string | undefined = await store.start();
const token: string | undefined = store.tokenFor("https://example.test");
const leave: () => void = store.subscribe(() => {});
void [state, landing, token, leave];
// @ts-expect-error State changes only through the store.
store.state.status = "authenticated";
