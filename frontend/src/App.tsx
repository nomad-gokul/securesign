import { useEffect, useState } from "react";
import { browserSupportsWebAuthn } from "@simplewebauthn/browser";
import { backendConfigured, getUser, onUserChange, refreshSession, signOut, warmUp, type User } from "./api";
import { AuthPage } from "./pages/AuthPage";
import { Dashboard } from "./pages/Dashboard";
import { Home } from "./pages/Home";
import { VerifyPage } from "./pages/VerifyPage";

export type Route = "home" | "register" | "login" | "app" | "verify";

function readRoute(): Route {
  const r = window.location.hash.replace(/^#\/?/, "").split("?")[0];
  const known: Route[] = ["register", "login", "app", "verify"];
  return known.includes(r as Route) ? (r as Route) : "home";
}

export function go(route: Route) {
  window.location.hash = route === "home" ? "/" : `/${route}`;
}

export default function App() {
  const [route, setRoute] = useState<Route>(readRoute);
  const [user, setUser] = useState<User | null>(getUser());
  const [restoring, setRestoring] = useState(true);
  const [waking, setWaking] = useState(false);

  useEffect(() => {
    const onHash = () => setRoute(readRoute());
    window.addEventListener("hashchange", onHash);
    const off = onUserChange(setUser);
    let awake = false;
    const slow = window.setTimeout(() => !awake && setWaking(true), 2500);
    warmUp().finally(() => {
      awake = true;
      window.clearTimeout(slow);
      setWaking(false);
    });
    refreshSession().finally(() => setRestoring(false));
    return () => {
      window.removeEventListener("hashchange", onHash);
      off();
    };
  }, []);

  useEffect(() => {
    if (!restoring && route === "app" && !user) go("login");
    if (!restoring && (route === "login" || route === "register") && user) go("app");
  }, [route, user, restoring]);

  return (
    <div className="shell">
      <header className="topbar">
        <a className="brand" href="#/">
          <img src={`${import.meta.env.BASE_URL}favicon.svg`} alt="" width={28} height={28} />
          SecureSign
        </a>
        <nav>
          <a href="#/verify" className={route === "verify" ? "active" : ""}>Verify a document</a>
          {user ? (
            <>
              <a href="#/app" className={route === "app" ? "active" : ""}>Dashboard</a>
              <button className="link" onClick={() => signOut().then(() => go("home"))}>
                Sign out
              </button>
            </>
          ) : (
            <>
              <a href="#/login" className={route === "login" ? "active" : ""}>Sign in</a>
              <a href="#/register" className="btn small">Create account</a>
            </>
          )}
        </nav>
      </header>

      {!backendConfigured && (
        <div className="banner warn">
          The API servers are not connected to this build yet, so sign-in and signing are disabled. In-browser
          receipt verification still works.
        </div>
      )}
      {waking && (
        <div className="banner info">
          Waking up the demo servers. They run on a free tier that sleeps when idle, so this can take up to a minute.
        </div>
      )}
      {backendConfigured && !browserSupportsWebAuthn() && (
        <div className="banner warn">This browser does not support passkeys. Try a recent Chrome, Edge, Safari or Firefox.</div>
      )}

      <main>
        {restoring ? (
          <p className="muted center">Loading…</p>
        ) : route === "register" ? (
          <AuthPage mode="register" />
        ) : route === "login" ? (
          <AuthPage mode="login" />
        ) : route === "app" && user ? (
          <Dashboard user={user} />
        ) : route === "verify" ? (
          <VerifyPage />
        ) : (
          <Home signedIn={Boolean(user)} />
        )}
      </main>

      <footer>
        <span>SecureSign · passkeys (WebAuthn/FIDO2) · ECDSA P-256 signatures · hash-chained audit log</span>
        <a href="https://github.com/nomad-gokul/securesign" target="_blank" rel="noreferrer">
          Source on GitHub
        </a>
      </footer>
    </div>
  );
}
