import type { DemoClient } from "./index.mjs";

export interface SessionState {
  readonly status: "loading" | "anonymous" | "authenticated" | "error";
  readonly subject: string | undefined;
}

export interface Navigation {
  href(): string;
  /** Replace the current history entry without loading a page. */
  replace(path: string): void;
  assign(url: string): void;
}

export interface SessionStore {
  /** A frozen snapshot. It changes identity only when its content changes. */
  readonly state: SessionState;
  subscribe(listener: () => void): () => void;
  /** Handle a pending callback once. Resolves to the return path after a sign-in. */
  start(): Promise<string | undefined>;
  login(returnPath?: string): Promise<void>;
  /** Resolve to true for a session. Otherwise start a login, except after an error. */
  guard(returnPath?: string): Promise<boolean>;
  /** Ask the issuer whether the session is live, renewing an expired token once. */
  check(): Promise<boolean>;
  /** Local access ends immediately. A rejection means revocation is unconfirmed. */
  logout(): Promise<void>;
  /** The access token, only for URLs below the issuer that granted it. */
  tokenFor(url: string): string | undefined;
}

export function sessionStore(client: DemoClient, options?: { navigation?: Navigation }): SessionStore;
