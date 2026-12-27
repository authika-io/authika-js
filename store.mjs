// Observable session state shared by the Vue, React and Angular integrations.
const browser = {
  href: () => location.href,
  replace: path => history.replaceState(history.state, "", path),
  assign: url => location.assign(url),
};

export function sessionStore(client, { navigation = browser } = {}) {
  const listeners = new Set();
  let state = Object.freeze({ status: "loading", subject: undefined });
  let session;
  let starting;
  let closing;
  let leaving;

  function set(status, next) {
    session = next;
    if (state.status === status && state.subject === next?.subject) return;
    state = Object.freeze({ status, subject: next?.subject });
    for (const listener of [...listeners]) {
      try {
        listener();
      } catch {
        // One faulty view must not hide the change from the others.
      }
    }
  }

  // Repeated calls share one result, so a remounted component cannot replay the callback.
  function start() {
    starting ??= (async () => {
      const href = navigation.href();
      const { pathname, searchParams } = new URL(href);
      if (pathname !== "/callback" || !["code", "error"].some(name => searchParams.has(name))) {
        set("anonymous");
        return undefined;
      }
      // Remove the code from the address and history before any network call.
      navigation.replace("/callback");
      try {
        const next = await client.callback(href);
        set("authenticated", next);
        return next.returnPath;
      } catch {
        set("error");
        return undefined;
      }
    })();
    return starting;
  }

  // A second transaction would invalidate the first, so concurrent logins share one.
  function login(returnPath) {
    leaving ??= client.authorize(returnPath)
      .then(url => navigation.assign(url))
      .finally(() => { leaving = undefined; });
    return leaving;
  }

  async function guard(returnPath) {
    await start();
    if (state.status === "authenticated") return true;
    // After an error the page offers the retry. Redirecting again could loop.
    if (state.status === "anonymous") await login(returnPath);
    return false;
  }

  async function check() {
    const current = session;
    if (!current) return false;
    let active;
    try {
      active = await current.status();
    } catch {
      if (session !== current) return false;
      throw new Error("Session status unavailable");
    }
    if (!active && session === current) {
      // An expired access token may still be renewable.
      active = await current.refresh().then(() => true, () => false);
    }
    if (session !== current) return false;
    if (!active) set("anonymous");
    return active;
  }

  function logout() {
    if (session) {
      const current = session;
      set("anonymous");
      closing = current.logout().catch(() => {
        throw new Error("Sign-out could not be confirmed");
      }).finally(() => { closing = undefined; });
    }
    return closing ?? Promise.resolve();
  }

  // Bind the bearer to its issuer. Compare the parsed URL, never the raw text.
  function tokenFor(url) {
    let target;
    try {
      target = new URL(url);
    } catch {
      return undefined;
    }
    if (target.username || target.password || !target.href.startsWith(client.issuer + "/")) return undefined;
    return session?.accessToken;
  }

  return Object.freeze({
    get state() { return state; },
    subscribe(listener) {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    start, login, guard, check, logout, tokenFor,
  });
}
