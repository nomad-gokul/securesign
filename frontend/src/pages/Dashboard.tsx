import { useCallback, useEffect, useState, type FormEvent } from "react";
import QRCode from "qrcode";
import {
  ApiError,
  getReceipt,
  listDocuments,
  me,
  myAudit,
  signDocument,
  totpEnable,
  totpSetup,
  verifyAudit,
  type AuditEntry,
  type Receipt,
  type SignedDocument,
  type User,
} from "../api";

type Tab = "sign" | "documents" | "security" | "audit";

const message = (e: unknown) => (e instanceof ApiError || e instanceof Error ? e.message : "Something went wrong.");
const short = (hash: string) => `${hash.slice(0, 10)}…${hash.slice(-6)}`;
const when = (iso: string) => new Date(iso).toLocaleString();

export function downloadReceipt(receipt: Receipt) {
  const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${receipt.payload.document_name}.receipt.json`;
  a.click();
  URL.revokeObjectURL(url);
}

export function Dashboard({ user }: { user: User }) {
  const [tab, setTab] = useState<Tab>("sign");
  return (
    <section>
      <div className="welcome">
        <h2>Welcome, {user.display_name || user.username}</h2>
        <p className="muted">Signed in as @{user.username}</p>
      </div>
      <div className="tabs" role="tablist">
        {(["sign", "documents", "security", "audit"] as Tab[]).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? "tab active" : "tab"} onClick={() => setTab(t)}>
            {{ sign: "Sign a document", documents: "My signatures", security: "Security", audit: "Audit trail" }[t]}
          </button>
        ))}
      </div>
      {tab === "sign" && <SignTab />}
      {tab === "documents" && <DocumentsTab />}
      {tab === "security" && <SecurityTab />}
      {tab === "audit" && <AuditTab />}
    </section>
  );
}

function SignTab() {
  const [file, setFile] = useState<File | null>(null);
  const [receipt, setReceipt] = useState<Receipt | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!file) return;
    setBusy(true);
    setError(null);
    setReceipt(null);
    try {
      setReceipt(await signDocument(file));
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h3>Sign a document</h3>
      <p className="muted">Any file up to 5 MB. Only its SHA-256 fingerprint is kept, never the file contents.</p>
      <form onSubmit={submit} className="stack">
        <input type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} required />
        {error && <p className="error">{error}</p>}
        <button className="btn" disabled={!file || busy}>{busy ? "Signing…" : "Sign with my key"}</button>
      </form>
      {receipt && (
        <div className="result ok">
          <strong>Signed.</strong> Keep this receipt alongside the file.
          <dl>
            <dt>Document</dt><dd>{receipt.payload.document_name}</dd>
            <dt>SHA-256</dt><dd className="mono">{receipt.payload.document_sha256}</dd>
            <dt>Signed at</dt><dd>{when(String(receipt.payload.signed_at))}</dd>
            <dt>Algorithm</dt><dd>{receipt.algorithm}</dd>
          </dl>
          <button className="btn small" onClick={() => downloadReceipt(receipt)}>Download receipt (.json)</button>
        </div>
      )}
    </div>
  );
}

function DocumentsTab() {
  const [docs, setDocs] = useState<SignedDocument[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    listDocuments().then((r) => setDocs(r.documents)).catch((e) => setError(message(e)));
  }, []);
  if (error) return <p className="error">{error}</p>;
  if (!docs) return <p className="muted">Loading…</p>;
  if (!docs.length) return <div className="card"><p className="muted">No signatures yet. Sign your first document.</p></div>;
  return (
    <div className="card">
      <table>
        <thead><tr><th>Document</th><th>SHA-256</th><th>Signed</th><th /></tr></thead>
        <tbody>
          {docs.map((d) => (
            <tr key={d.signature_id}>
              <td>{d.document_name}</td>
              <td className="mono">{short(d.document_sha256)}</td>
              <td>{when(d.signed_at)}</td>
              <td><button className="link" onClick={() => getReceipt(d.signature_id).then(downloadReceipt)}>Receipt</button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function SecurityTab() {
  const [profile, setProfile] = useState<User | null>(null);
  const [setup, setSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  useEffect(() => {
    me().then(setProfile).catch((e) => setError(message(e)));
  }, [done]);

  async function begin() {
    setError(null);
    try {
      const s = await totpSetup();
      setSetup({ secret: s.secret, qr: await QRCode.toDataURL(s.otpauth_uri, { margin: 1, width: 200 }) });
    } catch (e) {
      setError(message(e));
    }
  }

  async function confirm(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await totpEnable(code);
      setSetup(null);
      setDone(true);
    } catch (err) {
      setError(message(err));
    }
  }

  return (
    <div className="card">
      <h3>Account security</h3>
      {profile && (
        <ul className="facts">
          <li><span className="pill ok">Passkey</span> {profile.passkeys ?? 1} registered. Phishing-resistant, origin-bound.</li>
          <li>
            <span className={profile.totp_enabled ? "pill ok" : "pill"}>Authenticator app</span>{" "}
            {profile.totp_enabled ? "Enabled as a recovery sign-in method." : "Not set up. Add it as a backup if you lose this device."}
          </li>
        </ul>
      )}
      {profile && !profile.totp_enabled && !setup && <button className="btn" onClick={begin}>Set up authenticator app</button>}
      {setup && (
        <form onSubmit={confirm} className="stack totp">
          <img src={setup.qr} alt="QR code for your authenticator app" width={200} height={200} />
          <p className="muted small">Scan it with Google Authenticator, Microsoft Authenticator or 1Password, or enter this key: <code>{setup.secret}</code></p>
          <label>
            Enter the 6-digit code
            <input value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))} inputMode="numeric" required />
          </label>
          <button className="btn">Confirm</button>
        </form>
      )}
      {error && <p className="error">{error}</p>}
    </div>
  );
}

function AuditTab() {
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [chain, setChain] = useState<{ valid: boolean; entries: number; broken_at_seq?: number } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    setError(null);
    Promise.all([myAudit(), verifyAudit()])
      .then(([a, c]) => {
        setEntries(a.entries);
        setChain(c);
      })
      .catch((e) => setError(message(e)));
  }, []);
  useEffect(load, [load]);

  return (
    <div className="card">
      <div className="row between">
        <h3>Audit trail</h3>
        <button className="btn small ghost" onClick={load}>Re-verify chain</button>
      </div>
      {chain && (
        <p className={chain.valid ? "result ok" : "result bad"}>
          {chain.valid
            ? `Chain intact: all ${chain.entries} entries link back to the genesis block.`
            : `Chain broken at entry #${chain.broken_at_seq}: history was altered.`}
        </p>
      )}
      {error && <p className="error">{error}</p>}
      {entries && (
        <table>
          <thead><tr><th>#</th><th>When</th><th>Action</th><th>Entry hash</th><th>Previous hash</th></tr></thead>
          <tbody>
            {entries.map((e) => (
              <tr key={e.seq}>
                <td>{e.seq}</td>
                <td>{when(e.ts)}</td>
                <td>{e.action}{typeof e.details.name === "string" ? ` · ${e.details.name}` : ""}</td>
                <td className="mono">{short(e.entry_hash)}</td>
                <td className="mono">{short(e.prev_hash)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
