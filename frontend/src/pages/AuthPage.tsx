import { useState, type FormEvent } from "react";
import { ApiError, backendConfigured, registerPasskey, signInWithCode, signInWithPasskey } from "../api";
import { go } from "../App";

function explain(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) {
    if (err.name === "NotAllowedError") return "The passkey prompt was cancelled or timed out.";
    if (err.name === "InvalidStateError") return "This device already has a passkey for that account.";
    return err.message;
  }
  return "Something went wrong.";
}

export function AuthPage({ mode }: { mode: "register" | "login" }) {
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [code, setCode] = useState("");
  const [useCode, setUseCode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (mode === "register") await registerPasskey(username.trim(), displayName.trim());
      else if (useCode) await signInWithCode(username.trim(), code.trim());
      else await signInWithPasskey(username.trim() || undefined);
      go("app");
    } catch (err) {
      setError(explain(err));
    } finally {
      setBusy(false);
    }
  }

  const disabled = busy || !backendConfigured;

  return (
    <section className="card narrow">
      <h2>{mode === "register" ? "Create your account" : "Sign in"}</h2>
      <p className="muted">
        {mode === "register"
          ? "No password needed. Your device creates a passkey, protected by your fingerprint, face or screen lock."
          : useCode
            ? "Use the 6-digit code from your authenticator app."
            : "Use the passkey saved on this device, or on your phone. The username is optional."}
      </p>
      <form onSubmit={submit} className="stack">
        <label>
          Username
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username webauthn"
            placeholder="e.g. gokul"
            pattern="[A-Za-z0-9_.\-]{3,32}"
            required={mode === "register" || useCode}
          />
        </label>
        {mode === "register" && (
          <label>
            Display name
            <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} maxLength={64} placeholder="Gokul Kumar" />
          </label>
        )}
        {mode === "login" && useCode && (
          <label>
            Authenticator code
            <input
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="123456"
              required
            />
          </label>
        )}
        {error && <p className="error" role="alert">{error}</p>}
        <button className="btn" disabled={disabled}>
          {busy ? "Waiting for your device…" : mode === "register" ? "Create passkey" : useCode ? "Sign in with code" : "Sign in with passkey"}
        </button>
      </form>
      {mode === "login" ? (
        <p className="muted small">
          <button className="link" onClick={() => setUseCode(!useCode)}>
            {useCode ? "Use a passkey instead" : "Lost your device? Use your authenticator app code"}
          </button>
          {" · "}
          <a href="#/register">Create an account</a>
        </p>
      ) : (
        <p className="muted small">
          Already registered? <a href="#/login">Sign in</a>
        </p>
      )}
    </section>
  );
}
