import { makeChallengeToken, readChallengeToken } from "./challenge";
import { bearer, jwks, verifyAccessToken } from "./jwt";
import { magicLoginEmail, sendMail, verifyEmail } from "./mail";
import { accountPage, loginPage, messagePage } from "./pages";
import {
  clearSessionCookies,
  createSession,
  REFRESH_COOKIE,
  revokeSessionByToken,
  rotateSession,
  sessionCookies,
  sessionFromCookie,
  TOKEN_COOKIE,
  type SessionUser,
} from "./session";
import {
  clientIp,
  inSeconds,
  isExpired,
  json,
  nowISO,
  parseCookies,
  randomToken,
  sha256hex,
} from "./util";
import {
  authenticationOptions,
  registrationOptions,
  verifyAuthentication,
  verifyRegistration,
} from "./webauthn";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";

const MAGIC_TTL_S = 900;
const CODE_TTL_S = 60;

function html(body: string, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-frame-options": "DENY",
      ...headers,
    },
  });
}

function redirect(location: string, headers: Record<string, string> = {}): Response {
  return new Response(null, { status: 302, headers: { location, "cache-control": "no-store", ...headers } });
}

function withCookies(res: Response, cookies: string[]): Response {
  for (const c of cookies) res.headers.append("set-cookie", c);
  return res;
}

function allowedOrigin(env: Env, req: Request): string | null {
  const origin = req.headers.get("origin");
  if (!origin) return null;
  return env.ALLOWED_ORIGINS.split(",").map((s) => s.trim()).includes(origin) ? origin : null;
}

function cors(env: Env, req: Request): Record<string, string> {
  const origin = allowedOrigin(env, req);
  if (!origin) return {};
  return {
    "access-control-allow-origin": origin,
    "access-control-allow-credentials": "true",
    vary: "Origin",
  };
}

/** Only redirect to our own origins or registered client URIs (exact match). */
async function safeRedirect(env: Env, uri: string | null | undefined): Promise<string | null> {
  if (!uri) return null;
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return null;
  }
  if (u.protocol !== "https:") return null;
  if (u.origin === env.SITE_URL || u.origin === env.ISSUER) return u.toString();
  const rows = await env.DB.prepare("SELECT redirect_uris FROM clients").all<{ redirect_uris: string }>();
  for (const row of rows.results ?? []) {
    const list = JSON.parse(row.redirect_uris) as string[];
    if (list.includes(u.toString())) return u.toString();
  }
  return null;
}

async function throttle(env: Env, key: string, limit: number, windowS: number): Promise<boolean> {
  const row = await env.DB.prepare("SELECT count, window_start FROM throttles WHERE key = ?")
    .bind(key)
    .first<{ count: number; window_start: string }>();
  const now = Date.now();
  if (!row || now - new Date(row.window_start).getTime() > windowS * 1000) {
    await env.DB.prepare(
      "INSERT INTO throttles (key, count, window_start) VALUES (?, 1, ?) ON CONFLICT(key) DO UPDATE SET count = 1, window_start = excluded.window_start",
    )
      .bind(key, nowISO())
      .run();
    return true;
  }
  if (row.count >= limit) return false;
  await env.DB.prepare("UPDATE throttles SET count = count + 1 WHERE key = ?").bind(key).run();
  return true;
}

async function userByEmail(env: Env, email: string): Promise<SessionUser | null> {
  return env.DB.prepare("SELECT id, email, email_verified, disabled FROM users WHERE email = ?")
    .bind(email)
    .first<SessionUser>();
}

/** Bearer access token OR cookie session (no rotation). */
async function requireUser(
  env: Env,
  req: Request,
): Promise<{ id: string; email: string; email_verified: boolean } | null> {
  const token = bearer(req) ?? parseCookies(req)[TOKEN_COOKIE];
  if (token) {
    const claims = await verifyAccessToken(env, token);
    if (claims) return { id: claims.sub, email: claims.email, email_verified: claims.email_verified };
    if (bearer(req)) return null;
  }
  const ctx = await sessionFromCookie(env, req);
  if (!ctx) return null;
  return { id: ctx.user.id, email: ctx.user.email, email_verified: Boolean(ctx.user.email_verified) };
}

async function readBody<T>(req: Request): Promise<T | null> {
  try {
    return (await req.json()) as T;
  } catch {
    return null;
  }
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;
    const baseHeaders = { "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" };
    const respond = (r: Response): Response => {
      for (const [k, v] of Object.entries(baseHeaders)) r.headers.set(k, v);
      return r;
    };

    if (method === "OPTIONS") {
      const origin = allowedOrigin(env, req);
      if (!origin) return respond(new Response(null, { status: 403 }));
      return respond(
        new Response(null, {
          status: 204,
          headers: {
            ...cors(env, req),
            "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
            "access-control-allow-headers": "content-type, authorization",
            "access-control-max-age": "86400",
          },
        }),
      );
    }

    try {
      // ---- public metadata ----
      if (method === "GET" && path === "/health") return respond(json({ ok: true }));
      if (method === "GET" && path === "/.well-known/jwks.json") {
        return respond(
          new Response(JSON.stringify(jwks(env)), {
            headers: {
              "content-type": "application/json",
              "cache-control": "public, max-age=3600",
              "access-control-allow-origin": "*",
            },
          }),
        );
      }

      // ---- token verification for apps / nginx auth_request (signature only, no DB) ----
      if (method === "GET" && path === "/verify") {
        const token = bearer(req) ?? url.searchParams.get("access_token") ?? parseCookies(req)[TOKEN_COOKIE];
        const claims = token ? await verifyAccessToken(env, token) : null;
        if (!claims) return respond(json({ error: "invalid token" }, 401, cors(env, req)));
        return respond(
          json(
            { active: true, sub: claims.sub, email: claims.email },
            200,
            { ...cors(env, req), "x-auth-user-id": claims.sub, "x-auth-email": claims.email },
          ),
        );
      }

      // ---- hosted pages ----
      if (method === "GET" && path === "/") {
        const ctx = await sessionFromCookie(env, req);
        const target = await safeRedirect(env, url.searchParams.get("redirect_uri"));
        if (ctx) return respond(redirect(target ?? "/account"));
        return respond(html(loginPage(target ?? "")));
      }
      if (method === "GET" && path === "/account") {
        const ctx = await sessionFromCookie(env, req);
        if (!ctx) return respond(redirect("/"));
        return respond(html(accountPage()));
      }

      // ---- magic link consumption ----
      if (method === "GET" && path === "/magic") {
        const token = url.searchParams.get("token");
        if (!token) return respond(html(messagePage("invalid link", "This sign-in link is malformed."), 400));
        const hash = await sha256hex(token);
        const row = await env.DB.prepare("SELECT * FROM email_tokens WHERE token_hash = ?")
          .bind(hash)
          .first<{ user_id: string; purpose: string; redirect_uri: string | null; expires_at: string; used_at: string | null }>();
        if (!row || row.used_at || isExpired(row.expires_at)) {
          return respond(html(messagePage("link expired", "This sign-in link was already used or has expired. Request a new one."), 410));
        }
        await env.DB.prepare("UPDATE email_tokens SET used_at = ? WHERE token_hash = ?").bind(nowISO(), hash).run();
        if (row.purpose === "verify") {
          await env.DB.prepare("UPDATE users SET email_verified = 1 WHERE id = ?").bind(row.user_id).run();
        }
        const user = await env.DB.prepare("SELECT id, email, email_verified, disabled FROM users WHERE id = ?")
          .bind(row.user_id)
          .first<SessionUser>();
        if (!user || user.disabled) return respond(html(messagePage("account disabled", "Contact the site owner."), 403));
        const session = await createSession(env, req, user);
        const target = (await safeRedirect(env, row.redirect_uri)) ?? env.SITE_URL + "/";
        return respond(
          withCookies(redirect(target), sessionCookies(env, session.accessToken, session.refreshToken, user)),
        );
      }

      // ---- request magic link (signup or login) ----
      if (method === "POST" && path === "/api/magic") {
        const body = await readBody<{ email?: string; redirect_uri?: string }>(req);
        const email = body?.email?.trim().toLowerCase();
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
          return respond(json({ error: "invalid email" }, 400, cors(env, req)));
        }
        const ip = clientIp(req);
        if (!(await throttle(env, `magic:${email}`, 5, 900)) || !(await throttle(env, `magicip:${ip}`, 20, 900))) {
          return respond(json({ error: "too many requests, try again later" }, 429, cors(env, req)));
        }
        const redirectUri = await safeRedirect(env, body?.redirect_uri);
        let user = await userByEmail(env, email);
        if (!user) {
          const id = crypto.randomUUID();
          await env.DB.prepare("INSERT INTO users (id, email) VALUES (?, ?)").bind(id, email).run();
          user = { id, email, email_verified: 0, disabled: 0 };
        }
        if (!user.disabled) {
          const token = randomToken(32);
          const hash = await sha256hex(token);
          const purpose = user.email_verified ? "login" : "verify";
          await env.DB.prepare(
            "INSERT INTO email_tokens (token_hash, user_id, purpose, redirect_uri, expires_at) VALUES (?, ?, ?, ?, ?)",
          )
            .bind(hash, user.id, purpose, redirectUri, inSeconds(MAGIC_TTL_S))
            .run();
          let link = `${env.ISSUER}/magic?token=${encodeURIComponent(token)}`;
          if (redirectUri) link += `&redirect=${encodeURIComponent(redirectUri)}`;
          const mail = purpose === "verify" ? verifyEmail(email, link) : magicLoginEmail(email, link);
          try {
            await sendMail(env, mail);
          } catch (e) {
            console.error("mailer failed", e);
            return respond(json({ error: "email delivery failed, try again later" }, 503, cors(env, req)));
          }
        }
        // Same response whether or not the account exists (no enumeration).
        return respond(json({ ok: true }, 200, cors(env, req)));
      }

      // ---- session refresh / logout ----
      if (method === "POST" && path === "/api/refresh") {
        const body = await readBody<{ refresh_token?: string }>(req);
        const token = parseCookies(req)[REFRESH_COOKIE] ?? body?.refresh_token;
        if (!token) return respond(json({ error: "no session" }, 401, cors(env, req)));
        const result = await rotateSession(env, req, token);
        if (!result.ok) {
          const res = json({ error: result.error }, result.status, cors(env, req));
          // Grace-period race (parallel tabs): leave cookies alone so a retry can succeed.
          return respond(result.grace ? res : withCookies(res, clearSessionCookies()));
        }
        return respond(
          withCookies(
            json(
              {
                access_token: result.accessToken,
                token_type: "Bearer",
                expires_in: result.expiresIn,
                user: { id: result.user.id, email: result.user.email, email_verified: Boolean(result.user.email_verified) },
              },
              200,
              cors(env, req),
            ),
            sessionCookies(env, result.accessToken, result.refreshToken, result.user),
          ),
        );
      }
      if (method === "POST" && path === "/api/logout") {
        const body = await readBody<{ refresh_token?: string }>(req);
        const token = parseCookies(req)[REFRESH_COOKIE] ?? body?.refresh_token;
        if (token) await revokeSessionByToken(env, token);
        return respond(withCookies(json({ ok: true }, 200, cors(env, req)), clearSessionCookies()));
      }
      if (method === "GET" && path === "/api/me") {
        const token = bearer(req) ?? parseCookies(req)[TOKEN_COOKIE];
        const claims = token ? await verifyAccessToken(env, token) : null;
        if (!claims) return respond(json({ error: "unauthorized" }, 401, cors(env, req)));
        return respond(
          json({ user: { id: claims.sub, email: claims.email, email_verified: claims.email_verified } }, 200, cors(env, req)),
        );
      }

      // ---- passkey registration (requires an existing session) ----
      if (method === "POST" && path === "/api/passkey/register/options") {
        const user = await requireUser(env, req);
        if (!user) return respond(json({ error: "unauthorized" }, 401));
        const existing = await env.DB.prepare("SELECT id, transports FROM passkeys WHERE user_id = ?")
          .bind(user.id)
          .all<{ id: string; transports: string | null }>();
        const options = await registrationOptions(
          env,
          user,
          (existing.results ?? []).map((k) => ({ id: k.id, transports: k.transports ? JSON.parse(k.transports) : undefined })),
        );
        const challengeToken = await makeChallengeToken(env, { challenge: options.challenge, purpose: "register", uid: user.id });
        return respond(json({ ...options, challengeToken }));
      }
      if (method === "POST" && path === "/api/passkey/register/verify") {
        const user = await requireUser(env, req);
        if (!user) return respond(json({ error: "unauthorized" }, 401));
        const body = await readBody<{ response?: RegistrationResponseJSON; challengeToken?: string; name?: string }>(req);
        const challenge = body?.challengeToken ? await readChallengeToken(env, body.challengeToken, "register") : null;
        if (!challenge || challenge.uid !== user.id || !body?.response) {
          return respond(json({ error: "invalid challenge" }, 400));
        }
        try {
          const credential = await verifyRegistration(env, body.response, challenge.challenge);
          await env.DB.prepare(
            "INSERT INTO passkeys (id, user_id, public_key, counter, transports, name) VALUES (?, ?, ?, ?, ?, ?)",
          )
            .bind(credential.id, user.id, credential.publicKey, credential.counter, JSON.stringify(credential.transports), (body.name ?? "passkey").slice(0, 60))
            .run();
          return respond(json({ ok: true, id: credential.id }));
        } catch (e) {
          return respond(json({ error: e instanceof Error ? e.message : "verification failed" }, 400));
        }
      }

      // ---- passkey login ----
      if (method === "POST" && path === "/api/passkey/login/options") {
        const body = await readBody<{ email?: string }>(req);
        const email = body?.email?.trim().toLowerCase();
        const user = email ? await userByEmail(env, email) : null;
        let allow: { id: string; transports?: string[] }[] = [];
        if (user) {
          const rows = await env.DB.prepare("SELECT id, transports FROM passkeys WHERE user_id = ?")
            .bind(user.id)
            .all<{ id: string; transports: string | null }>();
          allow = (rows.results ?? []).map((k) => ({ id: k.id, transports: k.transports ? JSON.parse(k.transports) : undefined }));
        }
        const options = await authenticationOptions(env, allow);
        const challengeToken = await makeChallengeToken(env, { challenge: options.challenge, purpose: "authenticate", uid: user?.id });
        return respond(json({ ...options, challengeToken }));
      }
      if (method === "POST" && path === "/api/passkey/login/verify") {
        const body = await readBody<{ response?: AuthenticationResponseJSON; challengeToken?: string; redirect_uri?: string }>(req);
        const challenge = body?.challengeToken ? await readChallengeToken(env, body.challengeToken, "authenticate") : null;
        if (!challenge || !body?.response) return respond(json({ error: "invalid challenge" }, 400));
        const ip = clientIp(req);
        if (!(await throttle(env, `pkfail:${ip}`, 20, 900))) {
          return respond(json({ error: "too many attempts" }, 429));
        }
        const pk = await env.DB.prepare("SELECT * FROM passkeys WHERE id = ?")
          .bind(body.response.id)
          .first<{ id: string; user_id: string; public_key: string; counter: number; transports: string | null }>();
        if (!pk) return respond(json({ error: "unknown credential" }, 401));
        try {
          const { newCounter } = await verifyAuthentication(env, body.response, challenge.challenge, {
            id: pk.id,
            public_key: pk.public_key,
            counter: pk.counter,
            transports: pk.transports ? JSON.parse(pk.transports) : [],
          });
          await env.DB.prepare("UPDATE passkeys SET counter = ?, last_used_at = ? WHERE id = ?")
            .bind(newCounter, nowISO(), pk.id)
            .run();
          const user = await env.DB.prepare("SELECT id, email, email_verified, disabled FROM users WHERE id = ?")
            .bind(pk.user_id)
            .first<SessionUser>();
          if (!user || user.disabled) return respond(json({ error: "account disabled" }, 403));
          const session = await createSession(env, req, user);
          const target = await safeRedirect(env, body.redirect_uri);
          return respond(
            withCookies(
              json({
                ok: true,
                redirect: target,
                access_token: session.accessToken,
                expires_in: session.expiresIn,
                user: { id: user.id, email: user.email },
              }),
              sessionCookies(env, session.accessToken, session.refreshToken, user),
            ),
          );
        } catch (e) {
          return respond(json({ error: e instanceof Error ? e.message : "verification failed" }, 401));
        }
      }

      // ---- account management (cookie session, same-origin only) ----
      if (method === "GET" && path === "/api/account") {
        const ctx = await sessionFromCookie(env, req);
        if (!ctx) return respond(json({ error: "unauthorized" }, 401));
        const passkeys = await env.DB.prepare(
          "SELECT id, name, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at",
        )
          .bind(ctx.user.id)
          .all();
        const sessions = await env.DB.prepare(
          "SELECT id, user_agent, ip, created_at FROM sessions WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC LIMIT 20",
        )
          .bind(ctx.user.id, nowISO())
          .all<{ id: string; user_agent: string | null; ip: string | null; created_at: string }>();
        return respond(
          json({
            user: { email: ctx.user.email, email_verified: Boolean(ctx.user.email_verified) },
            passkeys: passkeys.results ?? [],
            sessions: (sessions.results ?? []).map((s) => ({ ...s, current: s.id === ctx.session.id })),
          }),
        );
      }
      if (method === "DELETE" && path.startsWith("/api/passkeys/")) {
        const ctx = await sessionFromCookie(env, req);
        if (!ctx) return respond(json({ error: "unauthorized" }, 401));
        const id = decodeURIComponent(path.slice("/api/passkeys/".length));
        await env.DB.prepare("DELETE FROM passkeys WHERE id = ? AND user_id = ?").bind(id, ctx.user.id).run();
        return respond(json({ ok: true }));
      }
      if (method === "POST" && /^\/api\/sessions\/[^/]+\/revoke$/.test(path)) {
        const ctx = await sessionFromCookie(env, req);
        if (!ctx) return respond(json({ error: "unauthorized" }, 401));
        const id = path.split("/")[3];
        await env.DB.prepare("UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ?")
          .bind(nowISO(), id, ctx.user.id)
          .run();
        return respond(json({ ok: true }));
      }

      // ---- OIDC-lite authorization code flow (apps on other domains) ----
      if (method === "GET" && path === "/authorize") {
        const clientId = url.searchParams.get("client_id") ?? "";
        const redirectUri = url.searchParams.get("redirect_uri") ?? "";
        const state = url.searchParams.get("state") ?? "";
        if (url.searchParams.get("response_type") !== "code") {
          return respond(html(messagePage("invalid request", "response_type must be 'code'."), 400));
        }
        const client = await env.DB.prepare("SELECT redirect_uris FROM clients WHERE client_id = ?")
          .bind(clientId)
          .first<{ redirect_uris: string }>();
        const allowed = client ? (JSON.parse(client.redirect_uris) as string[]) : [];
        if (!client || !allowed.includes(redirectUri)) {
          return respond(html(messagePage("invalid client", "Unknown client_id or redirect_uri."), 400));
        }
        const ctx = await sessionFromCookie(env, req);
        if (!ctx) return respond(redirect(`/?redirect_uri=${encodeURIComponent(req.url)}`));
        const code = randomToken(24);
        await env.DB.prepare(
          "INSERT INTO auth_codes (code_hash, user_id, client_id, redirect_uri, expires_at) VALUES (?, ?, ?, ?, ?)",
        )
          .bind(await sha256hex(code), ctx.user.id, clientId, redirectUri, inSeconds(CODE_TTL_S))
          .run();
        const sep = redirectUri.includes("?") ? "&" : "?";
        return respond(redirect(`${redirectUri}${sep}code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`));
      }
      if (method === "POST" && path === "/token") {
        const body = await readBody<{
          grant_type?: string;
          code?: string;
          client_id?: string;
          redirect_uri?: string;
          refresh_token?: string;
        }>(req);
        if (!body) return respond(json({ error: "invalid request" }, 400, cors(env, req)));
        if (body.grant_type === "authorization_code") {
          if (!body.code || !body.client_id || !body.redirect_uri) {
            return respond(json({ error: "missing parameters" }, 400, cors(env, req)));
          }
          const client = await env.DB.prepare("SELECT redirect_uris FROM clients WHERE client_id = ?")
            .bind(body.client_id)
            .first<{ redirect_uris: string }>();
          if (!client || !(JSON.parse(client.redirect_uris) as string[]).includes(body.redirect_uri)) {
            return respond(json({ error: "invalid client" }, 400, cors(env, req)));
          }
          const hash = await sha256hex(body.code);
          const row = await env.DB.prepare("SELECT * FROM auth_codes WHERE code_hash = ?")
            .bind(hash)
            .first<{ user_id: string; client_id: string; redirect_uri: string; expires_at: string; used_at: string | null }>();
          if (!row || row.used_at || isExpired(row.expires_at) || row.client_id !== body.client_id || row.redirect_uri !== body.redirect_uri) {
            return respond(json({ error: "invalid code" }, 400, cors(env, req)));
          }
          await env.DB.prepare("UPDATE auth_codes SET used_at = ? WHERE code_hash = ?").bind(nowISO(), hash).run();
          const user = await env.DB.prepare("SELECT id, email, email_verified, disabled FROM users WHERE id = ?")
            .bind(row.user_id)
            .first<SessionUser>();
          if (!user || user.disabled) return respond(json({ error: "account disabled" }, 403, cors(env, req)));
          const session = await createSession(env, req, user, body.client_id);
          return respond(
            json(
              {
                access_token: session.accessToken,
                refresh_token: session.refreshToken,
                token_type: "Bearer",
                expires_in: session.expiresIn,
                user: { id: user.id, email: user.email },
              },
              200,
              cors(env, req),
            ),
          );
        }
        if (body.grant_type === "refresh_token") {
          if (!body.refresh_token) return respond(json({ error: "missing refresh_token" }, 400, cors(env, req)));
          const result = await rotateSession(env, req, body.refresh_token);
          if (!result.ok) return respond(json({ error: result.error }, result.status, cors(env, req)));
          return respond(
            json(
              {
                access_token: result.accessToken,
                refresh_token: result.refreshToken,
                token_type: "Bearer",
                expires_in: result.expiresIn,
                user: { id: result.user.id, email: result.user.email },
              },
              200,
              cors(env, req),
            ),
          );
        }
        return respond(json({ error: "unsupported grant_type" }, 400, cors(env, req)));
      }

      return respond(json({ error: "not found" }, 404));
    } catch (e) {
      console.error("unhandled error", path, e);
      return respond(json({ error: "internal error" }, 500));
    }
  },
};
