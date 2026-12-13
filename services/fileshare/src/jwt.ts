/** Offline verification of auth-service access tokens (Ed25519, cached JWKS). */

export interface Claims {
  iss: string;
  sub: string;
  email: string;
  email_verified: boolean;
  aud: string;
  sid: string;
  jti: string;
  iat: number;
  exp: number;
}

const enc = new TextEncoder();
const JWKS_TTL_MS = 3_600_000;

let jwksCache: { keys: JsonWebKey[]; at: number } | null = null;
const keyCache = new Map<string, CryptoKey>();

function b64urlDecode(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function verifyKey(env: Env, kid: string): Promise<CryptoKey | null> {
  if (!jwksCache || Date.now() - jwksCache.at > JWKS_TTL_MS) {
    const res = await fetch(`${env.AUTH_ISSUER}/.well-known/jwks.json`);
    if (!res.ok) return null;
    const body = (await res.json()) as { keys: JsonWebKey[] };
    jwksCache = { keys: body.keys, at: Date.now() };
    keyCache.clear();
  }
  const jwk = jwksCache.keys.find((k) => (k as { kid?: string }).kid === kid);
  if (!jwk) return null;
  let key = keyCache.get(kid);
  if (!key) {
    key = await crypto.subtle.importKey(
      "jwk",
      { kty: jwk.kty, crv: jwk.crv, x: jwk.x },
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    keyCache.set(kid, key);
  }
  return key;
}

export async function verifyToken(env: Env, token: string): Promise<Claims | null> {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  try {
    const header = JSON.parse(new TextDecoder().decode(b64urlDecode(headerB64))) as { alg?: string; kid?: string };
    if (header.alg !== "EdDSA" || !header.kid) return null;
    const key = await verifyKey(env, header.kid);
    if (!key) return null;
    const ok = await crypto.subtle.verify(
      "Ed25519",
      key,
      b64urlDecode(sigB64),
      enc.encode(`${headerB64}.${payloadB64}`),
    );
    if (!ok) return null;
    const claims = JSON.parse(new TextDecoder().decode(b64urlDecode(payloadB64))) as Claims;
    if (claims.iss !== env.AUTH_ISSUER) return null;
    if (typeof claims.exp !== "number" || claims.exp <= Math.floor(Date.now() / 1000)) return null;
    if (typeof claims.sub !== "string" || !claims.sub) return null;
    if (typeof claims.email !== "string") return null;
    return claims;
  } catch {
    return null;
  }
}
