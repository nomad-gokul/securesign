// In-browser verification with the Web Crypto API: hash a file and check an
// ECDSA P-256 receipt without sending anything to the server.

import type { Receipt } from "./api";

const enc = new TextEncoder();

export async function sha256Hex(data: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Must match the server's canonical JSON: sorted keys, no whitespace.
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
    .join(",")}}`;
}

function pemToDer(pem: string): ArrayBuffer {
  const b64 = pem.replace(/-----(BEGIN|END) PUBLIC KEY-----/g, "").replace(/\s+/g, "");
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  return bytes.buffer;
}

// Python's cryptography library emits DER signatures; Web Crypto wants raw r||s.
function derToRaw(der: Uint8Array): Uint8Array<ArrayBuffer> {
  let offset = 2;
  if (der[1] & 0x80) offset = 2 + (der[1] & 0x7f);
  const readInt = () => {
    if (der[offset] !== 0x02) throw new Error("bad DER");
    const len = der[offset + 1];
    let int = der.slice(offset + 2, offset + 2 + len);
    offset += 2 + len;
    while (int.length > 32 && int[0] === 0) int = int.slice(1);
    const out = new Uint8Array(new ArrayBuffer(32));
    out.set(int, 32 - int.length);
    return out;
  };
  const r = readInt();
  const s = readInt();
  const raw = new Uint8Array(new ArrayBuffer(64));
  raw.set(r, 0);
  raw.set(s, 32);
  return raw;
}

export type OfflineCheck = { signatureValid: boolean; hashMatches: boolean; documentHash: string };

export async function verifyReceiptOffline(file: ArrayBuffer, receipt: Receipt): Promise<OfflineCheck> {
  const documentHash = await sha256Hex(file);
  let signatureValid = false;
  try {
    const key = await crypto.subtle.importKey(
      "spki",
      pemToDer(receipt.public_key_pem),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const der = Uint8Array.from(atob(receipt.signature), (c) => c.charCodeAt(0));
    signatureValid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      derToRaw(der),
      enc.encode(canonicalJson(receipt.payload)),
    );
  } catch {
    signatureValid = false;
  }
  return { signatureValid, hashMatches: documentHash === receipt.payload.document_sha256, documentHash };
}
