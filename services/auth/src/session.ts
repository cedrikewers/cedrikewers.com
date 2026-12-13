import { signAccessToken } from "./jwt";
import { b64url, clientIp, inDays, isExpired, nowISO, parseCookies, randomToken, sha256hex } from "./util";

export const REFRESH_COOKIE = "cew_refresh";
export const TOKEN_COOKIE = "cew_token";
export const USER_COOKIE = "cew_user";
/** Grace window so parallel refreshes (multiple tabs) don't trigger reuse detection. */
const REUSE_GRACE_S = 10;

export interface SessionUser {
  id: string;
  email: string;
  email_verified: number;
  disabled: number;
}

interface SessionRow {
  id: string;
  user_id: string;
  refresh_hash: string;
  family_id: string;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
  user_agent: string | null;
  ip: string | null;
}

function ttlDays(env: Env): number {
  return parseInt(env.REFRESH_TTL_DAYS || "30", 10);
}

export async function createSession(
  env: Env,
  req: Request,
  user: SessionUser,
  audience = "cedrikewers",
): Promise<{ accessToken: string; refreshToken: string; sessionId: string; expiresIn: number }> {
  const sessionId = crypto.randomUUID();
  const familyId = crypto.randomUUID();
  const refreshToken = randomToken(32);
  const refreshHash = await sha256hex(refreshToken);
  await env.DB.prepare(
    "INSERT INTO sessions (id, user_id, refresh_hash, family_id, expires_at, user_agent, ip) VALUES (?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(
      sessionId,
      user.id,
      refreshHash,
      familyId,
      inDays(ttlDays(env)),
      (req.headers.get("user-agent") ?? "").slice(0, 300),
      clientIp(req),
    )
    .run();
  const accessToken = await signAccessToken(env, user, sessionId, audience);
  return { accessToken, refreshToken, sessionId, expiresIn: parseInt(env.ACCESS_TTL || "600", 10) };
}

export function refreshCookie(token: string, maxAgeS: number): string {
  return `${REFRESH_COOKIE}=${token}; Domain=.cedrikewers.com; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeS}`;
}

export function clearRefreshCookie(): string {
  return refreshCookie("", 0);
}

/** HttpOnly JWT cookie: sent automatically to all *.cedrikewers.com apps, unreadable to JS. */
export function tokenCookie(jwt: string, maxAgeS: number): string {
  return `${TOKEN_COOKIE}=${jwt}; Domain=.cedrikewers.com; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeS}`;
}

/** Readable display-only hint (email) for the UI. Never used for authorization. */
export function userCookie(user: { email: string; email_verified: number | boolean }, maxAgeS: number): string {
  const payload = b64url(
    new TextEncoder().encode(JSON.stringify({ email: user.email, email_verified: Boolean(user.email_verified) })),
  );
  return `${USER_COOKIE}=${payload}; Domain=.cedrikewers.com; Path=/; Secure; SameSite=Lax; Max-Age=${maxAgeS}`;
}

export function sessionCookies(
  env: Env,
  accessToken: string,
  refreshToken: string,
  user: { email: string; email_verified: number | boolean },
): string[] {
  const accessTtl = parseInt(env.ACCESS_TTL || "604800", 10);
  const refreshTtl = parseInt(env.REFRESH_TTL_DAYS || "30", 10) * 86400;
  return [tokenCookie(accessToken, accessTtl), userCookie(user, refreshTtl), refreshCookie(refreshToken, refreshTtl)];
}

export function clearSessionCookies(): string[] {
  return [tokenCookie("", 0), userCookie({ email: "", email_verified: false }, 0), refreshCookie("", 0)];
}

export type RotateResult =
  | { ok: true; accessToken: string; refreshToken: string; sessionId: string; expiresIn: number; user: SessionUser }
  | { ok: false; status: number; error: string; grace?: boolean };

/** Rotate a refresh token. Reuse of a revoked token (past the grace window) revokes the whole family. */
export async function rotateSession(env: Env, req: Request, refreshToken: string): Promise<RotateResult> {
  const hash = await sha256hex(refreshToken);
  const row = await env.DB.prepare("SELECT * FROM sessions WHERE refresh_hash = ?").bind(hash).first<SessionRow>();
  if (!row) return { ok: false, status: 401, error: "invalid refresh token" };
  if (row.revoked_at) {
    const revokedAgoS = (Date.now() - new Date(row.revoked_at).getTime()) / 1000;
    if (revokedAgoS > REUSE_GRACE_S) {
      await env.DB.prepare("UPDATE sessions SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL")
        .bind(nowISO(), row.family_id)
        .run();
      return { ok: false, status: 401, error: "refresh token revoked" };
    }
    // Likely a parallel-tab race: don't revoke the family, don't clear cookies.
    return { ok: false, status: 401, error: "refresh token rotated, retry", grace: true };
  }
  if (isExpired(row.expires_at)) return { ok: false, status: 401, error: "session expired" };
  const user = await env.DB.prepare("SELECT id, email, email_verified, disabled FROM users WHERE id = ?")
    .bind(row.user_id)
    .first<SessionUser>();
  if (!user || user.disabled) return { ok: false, status: 401, error: "user disabled" };

  const newRefresh = randomToken(32);
  const newHash = await sha256hex(newRefresh);
  const newId = crypto.randomUUID();
  await env.DB.batch([
    env.DB.prepare("UPDATE sessions SET revoked_at = ? WHERE id = ?").bind(nowISO(), row.id),
    env.DB.prepare(
      "INSERT INTO sessions (id, user_id, refresh_hash, family_id, expires_at, user_agent, ip) VALUES (?, ?, ?, ?, ?, ?, ?)",
    ).bind(
      newId,
      user.id,
      newHash,
      row.family_id,
      inDays(ttlDays(env)),
      (req.headers.get("user-agent") ?? "").slice(0, 300),
      clientIp(req),
    ),
  ]);
  const accessToken = await signAccessToken(env, user, newId);
  return {
    ok: true,
    accessToken,
    refreshToken: newRefresh,
    sessionId: newId,
    expiresIn: parseInt(env.ACCESS_TTL || "600", 10),
    user,
  };
}

/** Cookie session lookup WITHOUT rotation (for server-rendered pages and account management). */
export async function sessionFromCookie(
  env: Env,
  req: Request,
): Promise<{ session: SessionRow; user: SessionUser } | null> {
  const token = parseCookies(req)[REFRESH_COOKIE];
  if (!token) return null;
  const hash = await sha256hex(token);
  const row = await env.DB.prepare("SELECT * FROM sessions WHERE refresh_hash = ?").bind(hash).first<SessionRow>();
  if (!row || row.revoked_at || isExpired(row.expires_at)) return null;
  const user = await env.DB.prepare("SELECT id, email, email_verified, disabled FROM users WHERE id = ?")
    .bind(row.user_id)
    .first<SessionUser>();
  if (!user || user.disabled) return null;
  return { session: row, user };
}

export async function revokeSessionByToken(env: Env, token: string): Promise<void> {
  const hash = await sha256hex(token);
  await env.DB.prepare("UPDATE sessions SET revoked_at = ? WHERE refresh_hash = ? AND revoked_at IS NULL")
    .bind(nowISO(), hash)
    .run();
}

export { type SessionRow };
