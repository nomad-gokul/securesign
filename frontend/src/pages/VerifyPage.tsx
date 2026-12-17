import { useState, type FormEvent } from "react";
import { ApiError, backendConfigured, verifyDocument, type Receipt, type VerifyResult } from "../api";
import { verifyReceiptOffline, type OfflineCheck } from "../crypto";

const LABELS: Record<VerifyResult["status"], string> = {
  valid: "Authentic",
  tampered: "Tampered",
  invalid_receipt: "Forged receipt",
  not_found: "No matching signature",
};

export function VerifyPage() {
  const [file, setFile] = useState<File | null>(null);
  const [receiptFile, setReceiptFile] = useState<File | null>(null);
  const [server, setServer] = useState<VerifyResult | null>(null);
  const [offline, setOffline] = useState<OfflineCheck | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!file) return;
    setBusy(true);
    setError(null);
    setServer(null);
    setOffline(null);
    try {
      if (receiptFile) {
        let receipt: Receipt;
        try {
          receipt = JSON.parse(await receiptFile.text()) as Receipt;
        } catch {
          throw new Error("The receipt file is not valid JSON.");
        }
        setOffline(await verifyReceiptOffline(await file.arrayBuffer(), receipt));
      }
      if (backendConfigured) setServer(await verifyDocument(file, receiptFile));
      else if (!receiptFile) throw new Error("Add the receipt to verify in your browser while the server is offline.");
    } catch (err) {
      setError(err instanceof ApiError || err instanceof Error ? err.message : "Verification failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card narrow wide">
      <h2>Verify a signed document</h2>
      <p className="muted">
        No account needed. Upload the file to look up its signatures. Add the receipt to also check the ECDSA
        signature in your browser with the Web Crypto API, so the file never has to be trusted to the server.
      </p>
      <p className="muted small">
        Need something to try? Download a{" "}
        <a href={`${import.meta.env.BASE_URL}sample/sample-agreement.txt`} download>signed sample file</a> and its{" "}
        <a href={`${import.meta.env.BASE_URL}sample/sample-agreement.txt.receipt.json`} download>receipt</a>. Then try
        editing one character of the file before verifying it.
      </p>
      <form onSubmit={submit} className="stack">
        <label>
          Document
          <input type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} required />
        </label>
        <label>
          Receipt (.json, optional)
          <input type="file" accept="application/json,.json" onChange={(e) => setReceiptFile(e.target.files?.[0] ?? null)} />
        </label>
        {error && <p className="error">{error}</p>}
        <button className="btn" disabled={!file || busy}>{busy ? "Checking…" : "Verify"}</button>
      </form>

      {offline && (
        <div className={offline.signatureValid && offline.hashMatches ? "result ok" : "result bad"}>
          <strong>In-browser check:</strong>{" "}
          {!offline.signatureValid
            ? "the receipt's signature does not verify. The receipt was altered or forged."
            : offline.hashMatches
              ? "the signature is valid and the file matches the signed SHA-256 hash."
              : "the signature is valid, but this file is different from the one that was signed."}
          <div className="mono small">SHA-256 {offline.documentHash}</div>
        </div>
      )}

      {server && (
        <div className={server.status === "valid" ? "result ok" : "result bad"}>
          <strong>Server check: {LABELS[server.status]}.</strong> {server.message}
          {server.signatures?.map((s) => (
            <div key={s.signature_id} className="signer">
              Signed by <b>@{s.signer_name}</b> on {new Date(s.signed_at).toLocaleString()} · key {s.key_id.slice(0, 8)}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
