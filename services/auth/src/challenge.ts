import { b64url, b64urlDecode, timingSafeEqual } from "./util";

const enc = new TextEncoder();
const CHALLENGE_TTL_S = 300;

export interface ChallengeData {
  challenge: string;
  purpose: "register" | "authenticate";
  uid?: string;
}

async function hmacKey(env: Env): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    enc.encode(env.AUTH_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

async function mac(env: Env, data: string): Promise<string> {
  const key = await hmacKey(env);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
  return b64url(new Uint8Array(sig));
}

/** Keyed digest of a short secret, useless without AUTH_SECRET even if the database leaks. */
export const secretMac = (env: Env, use: string, value: string): Promise<string> => mac(env, `${use}:${value}`);

/** Signed, expiring envelope for data that travels through the browser and has to come back unchanged. */
export async function seal(env: Env, purpose: string, data: object, ttlS: number): Promise<string> {
  const body = b64url(enc.encode(JSON.stringify({ data, exp: Math.floor(Date.now() / 1000) + ttlS })));
  return `${body}.${await mac(env, `${purpose}:${body}`)}`;
}

export async function unseal<T>(env: Env, purpose: string, sealed: string): Promise<T | null> {
  const [body, signature, extra] = sealed.split(".");
  if (!body || !signature || extra !== undefined) return null;
  if (!timingSafeEqual(signature, await mac(env, `${purpose}:${body}`))) return null;
  const { data, exp } = JSON.parse(new TextDecoder().decode(b64urlDecode(body))) as { data: T; exp: number };
  return exp > Math.floor(Date.now() / 1000) ? data : null;
}

/** Stateless, signed WebAuthn challenge carrier (avoids a DB round-trip). */
export async function makeChallengeToken(env: Env, data: ChallengeData): Promise<string> {
  const payload = { ...data, exp: Math.floor(Date.now() / 1000) + CHALLENGE_TTL_S };
  const body = b64url(enc.encode(JSON.stringify(payload)));
  return `${body}.${await mac(env, body)}`;
}

export async function readChallengeToken(
  env: Env,
  token: string,
  purpose: ChallengeData["purpose"],
): Promise<ChallengeData | null> {
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [body, signature] = parts;
  const expected = await mac(env, body);
  if (!timingSafeEqual(signature, expected)) return null;
  try {
    const data = JSON.parse(new TextDecoder().decode(b64urlDecode(body))) as ChallengeData & { exp: number };
    if (data.purpose !== purpose) return null;
    if (typeof data.exp !== "number" || data.exp <= Math.floor(Date.now() / 1000)) return null;
    if (typeof data.challenge !== "string" || !data.challenge) return null;
    return { challenge: data.challenge, purpose: data.purpose, uid: data.uid };
  } catch {
    return null;
  }
}
