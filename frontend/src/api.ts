import {
  startAuthentication,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";

const trim = (url: string | undefined) => (url ?? "").trim().replace(/\/+$/, "");

export const AUTH_API = trim(import.meta.env.VITE_AUTH_API_URL);
export const SIGNING_API = trim(import.meta.env.VITE_SIGNING_API_URL) || AUTH_API;
export const backendConfigured = AUTH_API.length > 0;

export type User = {
  id: string;
  username: string;
  display_name: string;
  totp_enabled: boolean;
  created_at: string;
  passkeys?: number;
};

type Session = {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  user: User;
};

export type SignedDocument = {
  signature_id: string;
  document_name: string;
  document_sha256: string;
  size: number;
  signer_name: string;
  key_id: string;
  signed_at: string;
};

export type Receipt = {
  receipt_version: number;
  algorithm: string;
  payload: Record<string, unknown> & { document_sha256: string; document_name: string; signature_id: string };
  signature: string;
  public_key_pem: string;
};

export type VerifyResult = {
  status: "valid" | "tampered" | "invalid_receipt" | "not_found";
  message: string;
  document_sha256: string;
  signatures?: SignedDocument[];
};

export type AuditEntry = {
  seq: number;
  ts: string;
  actor: string;
  action: string;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
};

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

// The access token lives only in memory. The refresh token is kept in
// sessionStorage so a reload keeps you signed in, but closing the tab ends it.
const REFRESH_KEY = "securesign.refresh";
let accessToken: string | null = null;
let currentUser: User | null = null;
const listeners = new Set<(u: User | null) => void>();

function setSession(session: Session | null) {
  accessToken = session?.access_token ?? null;
  currentUser = session?.user ?? null;
  try {
    if (session) sessionStorage.setItem(REFRESH_KEY, session.refresh_token);
    else sessionStorage.removeItem(REFRESH_KEY);
  } catch {
    /* storage unavailable (private mode): stay signed in for this page only */
  }
  listeners.forEach((fn) => fn(currentUser));
}

export function onUserChange(fn: (u: User | null) => void) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export const getUser = () => currentUser;

// The demo backend runs on a free tier that sleeps when idle. Ping both
// services as soon as the page loads so they are awake by the time they're needed.
export async function warmUp(): Promise<void> {
  if (!backendConfigured) return;
  const ping = (url: string) => fetch(url, { credentials: "omit", cache: "no-store" }).then(() => undefined);
  const targets = [`${AUTH_API}/auth/healthz`];
  if (SIGNING_API !== AUTH_API) targets.push(`${SIGNING_API}/healthz`);
  await Promise.all(targets.map((t) => ping(t).catch(() => undefined)));
}

async function parse(res: Response) {
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text };
  }
  if (!res.ok) {
    const detail = (data as { detail?: unknown })?.detail;
    const message =
      typeof detail === "string"
        ? detail
        : Array.isArray(detail)
          ? String(detail[0]?.msg ?? "Request was rejected")
          : `Request failed (${res.status})`;
    throw new ApiError(res.status, message);
  }
  return data;
}

async function call<T>(base: string, path: string, init: RequestInit & { auth?: boolean } = {}): Promise<T> {
  if (!base) throw new ApiError(0, "The demo backend is not connected yet.");
  const send = () => {
    const headers = new Headers(init.headers);
    if (init.auth && accessToken) headers.set("Authorization", `Bearer ${accessToken}`);
    return fetch(`${base}${path}`, { ...init, headers, credentials: "omit" });
  };
  let res: Response;
  try {
    res = await send();
  } catch {
    throw new ApiError(0, "Could not reach the server. It may be waking up, try again in a moment.");
  }
  if (res.status === 401 && init.auth && (await refreshSession())) {
    res = await send();
  }
  return (await parse(res)) as T;
}

const json = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

let refreshing: Promise<boolean> | null = null;
export function refreshSession(): Promise<boolean> {
  let token: string | null = null;
  try {
    token = sessionStorage.getItem(REFRESH_KEY);
  } catch {
    token = null;
  }
  if (!token || !AUTH_API) return Promise.resolve(false);
  refreshing ??= fetch(`${AUTH_API}/auth/token/refresh`, json({ refresh_token: token }))
    .then(async (res) => {
      if (!res.ok) {
        setSession(null);
        return false;
      }
      setSession((await res.json()) as Session);
      return true;
    })
    .catch(() => false)
    .finally(() => {
      refreshing = null;
    });
  return refreshing;
}

// ------------------------------------------------------------- passkeys
export async function registerPasskey(username: string, displayName: string): Promise<User> {
  const { ceremony_id, options } = await call<{
    ceremony_id: string;
    options: PublicKeyCredentialCreationOptionsJSON;
  }>(AUTH_API, "/auth/register/options", json({ username, display_name: displayName }));
  const credential = await startRegistration({ optionsJSON: options });
  const session = await call<Session>(AUTH_API, "/auth/register/verify", json({ ceremony_id, credential }));
  setSession(session);
  return session.user;
}

export async function signInWithPasskey(username?: string): Promise<User> {
  const { ceremony_id, options } = await call<{
    ceremony_id: string;
    options: PublicKeyCredentialRequestOptionsJSON;
  }>(AUTH_API, "/auth/login/options", json(username ? { username } : {}));
  const credential = await startAuthentication({ optionsJSON: options });
  const session = await call<Session>(AUTH_API, "/auth/login/verify", json({ ceremony_id, credential }));
  setSession(session);
  return session.user;
}

export async function signInWithCode(username: string, code: string): Promise<User> {
  const session = await call<Session>(AUTH_API, "/auth/login/totp", json({ username, code }));
  setSession(session);
  return session.user;
}

export async function signOut() {
  let token: string | null = null;
  try {
    token = sessionStorage.getItem(REFRESH_KEY);
  } catch {
    token = null;
  }
  if (token) await call(AUTH_API, "/auth/logout", json({ refresh_token: token })).catch(() => undefined);
  setSession(null);
}

export const me = () => call<User>(AUTH_API, "/auth/me", { auth: true });
export const totpSetup = () =>
  call<{ secret: string; otpauth_uri: string }>(AUTH_API, "/auth/totp/setup", { method: "POST", auth: true });
export const totpEnable = (code: string) =>
  call<{ totp_enabled: boolean }>(AUTH_API, "/auth/totp/enable", { ...json({ code }), auth: true });

// ------------------------------------------------------------- documents
export function signDocument(file: File) {
  const form = new FormData();
  form.append("file", file);
  return call<Receipt>(SIGNING_API, "/documents/sign", { method: "POST", body: form, auth: true });
}

export function verifyDocument(file: File, receipt?: File | null) {
  const form = new FormData();
  form.append("file", file);
  if (receipt) form.append("receipt", receipt);
  return call<VerifyResult>(SIGNING_API, "/documents/verify", { method: "POST", body: form });
}

export const listDocuments = () =>
  call<{ documents: SignedDocument[] }>(SIGNING_API, "/documents", { auth: true });
export const getReceipt = (id: string) =>
  call<Receipt>(SIGNING_API, `/documents/${encodeURIComponent(id)}/receipt`, { auth: true });
export const myAudit = () => call<{ entries: AuditEntry[] }>(SIGNING_API, "/audit", { auth: true });
export const verifyAudit = () =>
  call<{ valid: boolean; entries: number; broken_at_seq?: number; head?: string }>(SIGNING_API, "/audit/verify");
