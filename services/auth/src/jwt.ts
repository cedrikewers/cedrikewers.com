import { b64url, b64urlDecode, b64urlJSON } from "./util";

const enc = new TextEncoder();
const KID = "cew-auth-1";

export interface AccessClaims {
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

let signKey: CryptoKey | null = null;
let verifyKey: CryptoKey | null = null;
let publicJwk: JsonWebKey | null = null;

function privateJwk(env: Env): JsonWebKey {
  return JSON.parse(env.AUTH_JWK) as JsonWebKey;
}

async function getSignKey(env: Env): Promise<CryptoKey> {
  if (!signKey) {
    signKey = await crypto.subtle.importKey("jwk", privateJwk(env), { name: "Ed25519" }, false, ["sign"]);
  }
  return signKey;
}

async function getVerifyKey(env: Env): Promise<CryptoKey> {
  if (!verifyKey) {
    const { kty, crv, x } = privateJwk(env);
    verifyKey = await crypto.subtle.importKey("jwk", { kty, crv, x }, { name: "Ed25519" }, false, ["verify"]);
  }
  return verifyKey;
}

export async function signAccessToken(
  env: Env,
  user: { id: string; email: string; email_verified: number | boolean },
  sessionId: string,
  audience = "cedrikewers",
): Promise<string> {
  const ttl = parseInt(env.ACCESS_TTL || "600", 10);
  const now = Math.floor(Date.now() / 1000);
  const claims: AccessClaims = {
    iss: env.ISSUER,
    sub: user.id,
    email: user.email,
    email_verified: Boolean(user.email_verified),
    aud: audience,
    sid: sessionId,
    jti: crypto.randomUUID(),
    iat: now,
    exp: now + ttl,
  };
  const header = b64urlJSON({ alg: "EdDSA", kid: KID, typ: "JWT" });
  const payload = b64urlJSON(claims);
  const key = await getSignKey(env);
  const sig = await crypto.subtle.sign("Ed25519", key, enc.encode(`${header}.${payload}`));
  return `${header}.${payload}.${b64url(new Uint8Array(sig))}`;
}

export async function verifyAccessToken(env: Env, token: string): Promise<AccessClaims | null> {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  try {
    const key = await getVerifyKey(env);
    const ok = await crypto.subtle.verify(
      "Ed25519",
      key,
      b64urlDecode(sig),
      enc.encode(`${header}.${payload}`),
    );
    if (!ok) return null;
    const claims = JSON.parse(new TextDecoder().decode(b64urlDecode(payload))) as AccessClaims;
    const now = Math.floor(Date.now() / 1000);
    if (claims.iss !== env.ISSUER) return null;
    if (typeof claims.exp !== "number" || claims.exp <= now) return null;
    if (typeof claims.sub !== "string" || !claims.sub) return null;
    return claims;
  } catch {
    return null;
  }
}

export function jwks(env: Env): { keys: JsonWebKey[] } {
  if (!publicJwk) {
    const { kty, crv, x } = privateJwk(env);
    publicJwk = { kty, crv, x, kid: KID, use: "sig", alg: "EdDSA" } as JsonWebKey;
  }
  return { keys: [publicJwk] };
}

/** Bearer token from the Authorization header, if present. */
export function bearer(req: Request): string | null {
  const h = req.headers.get("authorization");
  if (!h?.startsWith("Bearer ")) return null;
  const token = h.slice(7).trim();
  return token.length > 0 ? token : null;
}
