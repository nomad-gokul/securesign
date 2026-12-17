const features = [
  {
    title: "Passwordless sign-in",
    body: "Accounts use passkeys (WebAuthn/FIDO2). The private key never leaves your device, and each passkey only works on this site's origin, so it can't be phished.",
  },
  {
    title: "Digital signatures",
    body: "Each document is hashed with SHA-256 and signed with your own ECDSA P-256 key. You get a receipt that anyone can check, even offline.",
  },
  {
    title: "Tamper-evident audit trail",
    body: "Every action is appended to a hash-chained log. If anyone edits or deletes a past entry, the chain breaks and the change is detected.",
  },
  {
    title: "Secure by design",
    body: "Single-use challenges, sign-count clone detection, rotating refresh tokens with reuse detection, TOTP fallback, rate limits and strict headers.",
  },
];

export function Home({ signedIn }: { signedIn: boolean }) {
  return (
    <>
      <section className="hero">
        <p className="eyebrow">Passkeys + e-signatures</p>
        <h1>Sign documents you can prove, with logins nobody can phish.</h1>
        <p className="lead">
          SecureSign is a small digital-agreement platform built from two microservices: an auth service for
          FIDO2 passkeys and a signing service that issues verifiable ECDSA signatures.
        </p>
        <div className="row">
          <a className="btn" href={signedIn ? "#/app" : "#/register"}>
            {signedIn ? "Open dashboard" : "Create an account with a passkey"}
          </a>
          <a className="btn ghost" href="#/verify">Verify a signed document</a>
        </div>
      </section>
      <section className="grid">
        {features.map((f) => (
          <article className="card" key={f.title}>
            <h3>{f.title}</h3>
            <p>{f.body}</p>
          </article>
        ))}
      </section>
      <section className="card flow">
        <h3>How a signature works</h3>
        <ol>
          <li>You sign in with a passkey. The auth service checks the WebAuthn assertion and issues a short-lived ES256 JWT.</li>
          <li>You upload a file. The signing service verifies your token against the auth service's JWKS.</li>
          <li>The file's SHA-256 hash, your identity and a timestamp are signed with your ECDSA key, which is stored encrypted at rest.</li>
          <li>You download the receipt. Change a single byte of the file and verification reports it as tampered.</li>
        </ol>
      </section>
    </>
  );
}
