/**
 * OAuth 2.1 authorization server for agents, as the Model Context Protocol asks for it:
 * metadata (RFC 8414), PKCE, resource indicators (RFC 8707), issuer in answers (RFC 9207),
 * clients by metadata document or dynamic registration (RFC 7591), revocation (RFC 7009).
 * All clients are public; what protects a grant is PKCE, the exact redirect address and the user's consent.
 */
import { seal, unseal } from "./challenge";
import { consentPage, messagePage } from "./pages";
import { sessionFromCookie } from "./session";
import { b64url, inDays, inSeconds, isExpired, json, nowISO, randomToken, sha256hex } from "./util";

const ACCESS_TTL_S = 3600;
const REFRESH_TTL_DAYS = 30;
const CODE_TTL_S = 60;
const CONSENT_TTL_S = 600;
/** A refresh token may be used again this long, as agents retry when an answer got lost. */
const REUSE_GRACE_S = 60;
const DOCUMENT_MAX_BYTES = 32_768;

export interface Client {
  id: string;
  name: string;
  redirectUris: string[];
  /** Host that vouches for the client by serving its metadata document. */
  host?: string;
  /** One of our own apps, entered by a migration. */
  ours?: boolean;
}
interface AuthRequest {
  uid: string;
  clientId: string;
  clientName: string;
  redirectUri: string;
  challenge: string;
  resource: string;
  scope: string;
  state: string | null;
}

const OPEN = { "access-control-allow-origin": "*" };
const LOOPBACK = ["localhost", "127.0.0.1", "[::1]"];

export const PUBLIC_PATHS = [
  "/.well-known/oauth-authorization-server",
  "/oauth/token",
  "/oauth/register",
  "/oauth/revoke",
];

export async function metadata(env: Env): Promise<Response> {
  const rows = await env.DB.prepare("SELECT resource, scopes FROM oauth_resources").all<{ resource: string; scopes: string }>();
  return json(
    {
      issuer: env.ISSUER,
      authorization_endpoint: `${env.ISSUER}/oauth/authorize`,
      token_endpoint: `${env.ISSUER}/oauth/token`,
      registration_endpoint: `${env.ISSUER}/oauth/register`,
      revocation_endpoint: `${env.ISSUER}/oauth/revoke`,
      introspection_endpoint: `${env.ISSUER}/oauth/introspect`,
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      revocation_endpoint_auth_methods_supported: ["none"],
      client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true,
      scopes_supported: [...new Set(rows.results.flatMap((r) => Object.keys(JSON.parse(r.scopes))))],
      protected_resources: rows.results.map((r) => r.resource),
    },
    200,
    { ...OPEN, "cache-control": "public, max-age=3600" },
  );
}

// ---- clients ----

const isLoopback = (u: URL) => u.protocol === "http:" && LOOPBACK.includes(u.hostname);

function parseUrl(s: unknown): URL | null {
  try {
    return typeof s === "string" ? new URL(s) : null;
  } catch {
    return null;
  }
}

export function validRedirect(s: unknown): s is string {
  const u = parseUrl(s);
  return !!u && (u.protocol === "https:" || isLoopback(u)) && !u.hash && !u.username && !u.password && (s as string).length <= 2000;
}

/**
 * Exact match, except that programs on the user's own computer may pick any free port (RFC 8252, 7.3).
 * Only our own apps may use a scheme of their own; those are not registered but entered by a migration.
 */
export function redirectAllowed(registered: string[], given: string, ours = false): boolean {
  if (ours) return registered.includes(given);
  if (!validRedirect(given)) return false;
  if (registered.includes(given)) return true;
  const g = new URL(given);
  if (!isLoopback(g)) return false;
  return registered.some((r) => {
    const u = parseUrl(r);
    return !!u && isLoopback(u) && u.hostname === g.hostname && u.pathname === g.pathname && u.search === g.search;
  });
}

/** Where metadata documents may live: public https hosts, and never our own, so this cannot be turned inwards. */
export function documentUrl(env: Env, id: string): URL | null {
  const u = parseUrl(id);
  if (!u || u.protocol !== "https:" || u.href !== id || u.pathname === "/" || u.port || u.username || u.password || u.hash) return null;
  const host = u.hostname;
  if (/^[\d.]+$/.test(host) || host.includes(":") || !host.includes(".") || host.endsWith(".")) return null;
  if (/\.(local|localhost|internal|lan|home|arpa|test|invalid|onion)$/.test(host)) return null;
  if (host === env.RP_ID || host.endsWith(`.${env.RP_ID}`)) return null;
  return u;
}

function clientFields(doc: unknown): { name: string; redirectUris: string[] } | null {
  const d = doc as { client_name?: unknown; redirect_uris?: unknown } | null;
  const uris = d?.redirect_uris;
  if (!Array.isArray(uris) || !uris.length || uris.length > 20 || !uris.every(validRedirect)) return null;
  // Direction marks and control characters could make a name read as something else.
  const name = typeof d?.client_name === "string" ? d.client_name.replace(/[\p{C}]/gu, "").trim().slice(0, 80) : "";
  return { name, redirectUris: uris };
}

async function readDocument(url: URL): Promise<unknown> {
  const res = await fetch(url, {
    headers: { accept: "application/json" },
    redirect: "manual",
    signal: AbortSignal.timeout(5000),
  });
  if (res.status !== 200 || !res.body) throw new Error(`status ${res.status}`);
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.length;
    if (size > DOCUMENT_MAX_BYTES) throw new Error("too large");
    chunks.push(chunk);
  }
  return JSON.parse(await new Blob(chunks as Uint8Array<ArrayBuffer>[]).text());
}

export async function findClient(env: Env, id: string, throttle: () => Promise<boolean>): Promise<Client | null> {
  const url = documentUrl(env, id);
  const row = await env.DB.prepare("SELECT name, redirect_uris, refresh_after, ours FROM oauth_clients WHERE client_id = ?")
    .bind(id)
    .first<{ name: string; redirect_uris: string; refresh_after: string | null; ours: number }>();
  const known = row && { id, name: row.name, redirectUris: JSON.parse(row.redirect_uris) as string[], host: url?.hostname, ours: !url && row.ours === 1 };
  if (!url) return known;
  if (known && row.refresh_after && !isExpired(row.refresh_after)) return known;
  if (!(await throttle())) return null;
  try {
    const doc = (await readDocument(url)) as { client_id?: unknown };
    const fields = doc.client_id === id ? clientFields(doc) : null;
    if (!fields) return null;
    const name = fields.name || url.hostname;
    await env.DB.prepare(
      "INSERT INTO oauth_clients (client_id, name, redirect_uris, refresh_after) VALUES (?1, ?2, ?3, ?4) ON CONFLICT (client_id) DO UPDATE SET name = ?2, redirect_uris = ?3, refresh_after = ?4",
    )
      .bind(id, name, JSON.stringify(fields.redirectUris), inDays(1))
      .run();
    return { id, name, redirectUris: fields.redirectUris, host: url.hostname };
  } catch (e) {
    console.warn("client metadata document", url.hostname, String(e));
    return null;
  }
}

export async function register(env: Env, req: Request, throttle: () => Promise<boolean>): Promise<Response> {
  const fail = (error: string, description: string, status = 400) => json({ error, error_description: description }, status, OPEN);
  if (!(await throttle())) return fail("temporarily_unavailable", "Too many registrations, try again later.", 429);
  if (Number(req.headers.get("content-length") ?? 0) > DOCUMENT_MAX_BYTES) return fail("invalid_client_metadata", "Too large.", 413);
  const fields = clientFields(await req.json().catch(() => null));
  if (!fields) return fail("invalid_redirect_uri", "redirect_uris must list https addresses, or http on localhost.");
  const id = `dyn_${randomToken(16)}`;
  const name = fields.name || "Unnamed agent";
  await env.DB.batch([
    // Registrations nobody completed a sign-in with.
    env.DB.prepare(
      "DELETE FROM oauth_clients WHERE client_id LIKE 'dyn!_%' ESCAPE '!' AND created_at < ? AND client_id NOT IN (SELECT client_id FROM oauth_grants)",
    ).bind(inDays(-7)),
    env.DB.prepare("INSERT INTO oauth_clients (client_id, name, redirect_uris) VALUES (?, ?, ?)").bind(id, name, JSON.stringify(fields.redirectUris)),
  ]);
  return json(
    {
      client_id: id,
      client_id_issued_at: Math.floor(Date.now() / 1000),
      client_name: name,
      redirect_uris: fields.redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    },
    201,
    OPEN,
  );
}

// ---- asking the user ----

const page = (body: string, status = 200) =>
  new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-frame-options": "DENY",
      "content-security-policy": "frame-ancestors 'none'",
    },
  });

function answer(env: Env, redirectUri: string, state: string | null, fields: Record<string, string>): string {
  const u = new URL(redirectUri);
  for (const [k, v] of Object.entries(fields)) u.searchParams.set(k, v);
  if (state !== null) u.searchParams.set("state", state);
  u.searchParams.set("iss", env.ISSUER);
  return u.toString();
}

const canonical = (s: string) => s.replace(/\/$/, "");

export async function authorize(env: Env, req: Request, throttle: () => Promise<boolean>): Promise<Response> {
  const q = new URL(req.url).searchParams;
  const clientId = q.get("client_id") ?? "";
  const redirectUri = q.get("redirect_uri") ?? "";
  const client = clientId ? await findClient(env, clientId, throttle) : null;
  if (!client) return page(messagePage("unknown agent", "The program that sent you here is not registered, or its description could not be read. Try to connect it again."), 400);
  if (!redirectAllowed(client.redirectUris, redirectUri, client.ours)) {
    return page(messagePage("wrong address", "The program that sent you here asked to go back to an address it has not registered."), 400);
  }

  // From here on the address is trustworthy and problems go back to the client.
  const state = q.get("state");
  const back = (error: string, description: string) =>
    new Response(null, {
      status: 302,
      headers: { location: answer(env, redirectUri, state, { error, error_description: description }), "cache-control": "no-store" },
    });
  if (q.get("response_type") !== "code") return back("unsupported_response_type", "response_type must be code");
  const challenge = q.get("code_challenge") ?? "";
  if (q.get("code_challenge_method") !== "S256" || !/^[\w-]{43}$/.test(challenge)) return back("invalid_request", "PKCE with S256 is required");
  if (q.getAll("resource").length !== 1) return back("invalid_target", "Exactly one resource is required");
  const resource = await env.DB.prepare("SELECT resource, name, scopes FROM oauth_resources WHERE resource = ?")
    .bind(canonical(q.get("resource")!))
    .first<{ resource: string; name: string; scopes: string }>();
  if (!resource) return back("invalid_target", "Unknown resource");
  const known = JSON.parse(resource.scopes) as Record<string, string>;
  const asked = (q.get("scope") ?? "").split(/\s+/).filter(Boolean);
  const scopes = asked.length ? Object.keys(known).filter((s) => asked.includes(s)) : Object.keys(known);
  if (!scopes.length) return back("invalid_scope", `Known scopes: ${Object.keys(known).join(" ")}`);

  const ctx = await sessionFromCookie(env, req);
  if (!ctx) {
    return new Response(null, { status: 302, headers: { location: `/?redirect_uri=${encodeURIComponent(req.url)}`, "cache-control": "no-store" } });
  }
  const request: AuthRequest = {
    uid: ctx.user.id, clientId, clientName: client.name, redirectUri, challenge, resource: resource.resource, scope: scopes.join(" "), state,
  };
  const target = new URL(redirectUri);
  return page(
    consentPage({
      agent: client.name,
      vouchedBy: client.host,
      ours: client.ours,
      app: resource.name,
      email: ctx.user.email,
      allows: scopes.map((s) => known[s]),
      goesTo: target.host,
      local: isLoopback(target),
      sealed: await seal(env, "consent", request, CONSENT_TTL_S),
    }),
  );
}

/** The user's answer on the consent page. */
export async function decide(env: Env, req: Request): Promise<Response> {
  if (req.headers.get("origin") !== env.ISSUER) return json({ error: "not allowed" }, 403);
  const body = (await req.json().catch(() => null)) as { request?: unknown; allow?: unknown } | null;
  const r = typeof body?.request === "string" ? await unseal<AuthRequest>(env, "consent", body.request) : null;
  if (!r) return json({ error: "This request has expired. Start again where you came from." }, 400);
  const ctx = await sessionFromCookie(env, req);
  if (!ctx || ctx.user.id !== r.uid) return json({ error: "You are signed in differently now. Start again where you came from." }, 403);
  if (body?.allow !== true) {
    return json({ redirect: answer(env, r.redirectUri, r.state, { error: "access_denied", error_description: "The user said no" }) });
  }
  const grant = crypto.randomUUID();
  const code = randomToken(32);
  await env.DB.batch([
    // Connections that can no longer be used.
    env.DB.prepare(
      "DELETE FROM oauth_grants WHERE user_id = ? AND created_at < ? AND NOT EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.grant_id = oauth_grants.id AND t.expires_at > ?)",
    ).bind(r.uid, inDays(-1), nowISO()),
    env.DB.prepare("INSERT INTO oauth_grants (id, user_id, client_id, client_name, resource, scope) VALUES (?, ?, ?, ?, ?, ?)")
      .bind(grant, r.uid, r.clientId, r.clientName, r.resource, r.scope),
    env.DB.prepare("INSERT INTO oauth_codes (code_hash, grant_id, redirect_uri, code_challenge, expires_at) VALUES (?, ?, ?, ?, ?)")
      .bind(await sha256hex(code), grant, r.redirectUri, r.challenge, inSeconds(CODE_TTL_S)),
  ]);
  return json({ redirect: answer(env, r.redirectUri, r.state, { code }) });
}

// ---- tokens ----

async function form(req: Request): Promise<URLSearchParams | null> {
  if (!req.headers.get("content-type")?.toLowerCase().startsWith("application/x-www-form-urlencoded")) return null;
  return new URLSearchParams(await req.text());
}

async function issue(env: Env, grantId: string, scope: string): Promise<Response> {
  const access = `cea_${randomToken(32)}`;
  const refresh = `cer_${randomToken(32)}`;
  const add = "INSERT INTO oauth_tokens (token_hash, grant_id, kind, expires_at) VALUES (?, ?, ?, ?)";
  await env.DB.batch([
    env.DB.prepare("DELETE FROM oauth_tokens WHERE grant_id = ? AND expires_at < ?").bind(grantId, nowISO()),
    env.DB.prepare(add).bind(await sha256hex(access), grantId, "access", inSeconds(ACCESS_TTL_S)),
    env.DB.prepare(add).bind(await sha256hex(refresh), grantId, "refresh", inDays(REFRESH_TTL_DAYS)),
  ]);
  return json({ access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL_S, refresh_token: refresh, scope }, 200, OPEN);
}

export async function token(env: Env, req: Request): Promise<Response> {
  const fail = (error: string, description: string) => json({ error, error_description: description }, 400, OPEN);
  const f = await form(req);
  if (!f) return fail("invalid_request", "Send application/x-www-form-urlencoded");
  const clientId = f.get("client_id");
  if (!clientId) return fail("invalid_request", "client_id is required");
  const dropGrant = (id: string) => env.DB.prepare("DELETE FROM oauth_grants WHERE id = ?").bind(id).run();

  if (f.get("grant_type") === "authorization_code") {
    const hash = await sha256hex(f.get("code") ?? "");
    const row = await env.DB.prepare(
      "SELECT c.*, g.client_id, g.resource, g.scope, u.disabled FROM oauth_codes c JOIN oauth_grants g ON g.id = c.grant_id JOIN users u ON u.id = g.user_id WHERE c.code_hash = ?",
    )
      .bind(hash)
      .first<{ grant_id: string; redirect_uri: string; code_challenge: string; expires_at: string; client_id: string; resource: string; scope: string; disabled: number }>();
    if (!row) return fail("invalid_grant", "Unknown code");
    const claimed = await env.DB.prepare("UPDATE oauth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL").bind(nowISO(), hash).run();
    if (!claimed.meta.changes) {
      // Seen twice: someone else has it too, so nothing issued for it can be trusted.
      await dropGrant(row.grant_id);
      return fail("invalid_grant", "Code already used");
    }
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(f.get("code_verifier") ?? ""));
    const resource = f.get("resource");
    const redirect = f.get("redirect_uri");
    const wrong =
      isExpired(row.expires_at) || row.disabled ? "Code expired"
      : row.client_id !== clientId ? "Issued to another client"
      : redirect !== null && redirect !== row.redirect_uri ? "redirect_uri differs"
      : b64url(new Uint8Array(digest)) !== row.code_challenge ? "code_verifier does not match"
      : null;
    if (wrong) {
      await dropGrant(row.grant_id);
      return fail("invalid_grant", wrong);
    }
    if (resource !== null && canonical(resource) !== row.resource) return fail("invalid_target", "Not the resource that was agreed to");
    return issue(env, row.grant_id, row.scope);
  }

  if (f.get("grant_type") === "refresh_token") {
    const hash = await sha256hex(f.get("refresh_token") ?? "");
    const row = await env.DB.prepare(
      "SELECT t.grant_id, t.expires_at, t.used_at, g.client_id, g.resource, g.scope, u.disabled FROM oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id JOIN users u ON u.id = g.user_id WHERE t.token_hash = ? AND t.kind = 'refresh'",
    )
      .bind(hash)
      .first<{ grant_id: string; expires_at: string; used_at: string | null; client_id: string; resource: string; scope: string; disabled: number }>();
    if (!row || isExpired(row.expires_at) || row.client_id !== clientId || row.disabled) return fail("invalid_grant", "Connect again");
    if (row.used_at && Date.now() - Date.parse(row.used_at) > REUSE_GRACE_S * 1000) {
      await dropGrant(row.grant_id);
      return fail("invalid_grant", "Refresh token already used");
    }
    const resource = f.get("resource");
    if (resource !== null && canonical(resource) !== row.resource) return fail("invalid_target", "Not the resource that was agreed to");
    const wanted = (f.get("scope") ?? "").split(/\s+/).filter(Boolean);
    if (wanted.some((s) => !row.scope.split(" ").includes(s))) return fail("invalid_scope", "More than was agreed to");
    await env.DB.prepare("UPDATE oauth_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL").bind(nowISO(), hash).run();
    return issue(env, row.grant_id, row.scope);
  }
  return fail("unsupported_grant_type", "Use authorization_code or refresh_token");
}

/** Ends the whole connection, whichever of its tokens is given. */
export async function revoke(env: Env, req: Request): Promise<Response> {
  const t = (await form(req))?.get("token");
  if (t) await env.DB.prepare("DELETE FROM oauth_grants WHERE id = (SELECT grant_id FROM oauth_tokens WHERE token_hash = ?)").bind(await sha256hex(t)).run();
  return json({}, 200, OPEN);
}

/** For our own apps: whose token is this, and is it meant for me? Says nothing about tokens for anything else. */
export async function introspect(env: Env, req: Request): Promise<Response> {
  const f = await form(req);
  const t = f?.get("token");
  const resource = f?.get("resource");
  const row = t && resource
    ? await env.DB.prepare(
        "SELECT t.expires_at, g.id, g.user_id, g.client_id, g.client_name, g.scope, g.last_used_at, u.email FROM oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id JOIN users u ON u.id = g.user_id WHERE t.token_hash = ? AND t.kind = 'access' AND t.expires_at > ? AND g.resource = ? AND u.disabled = 0",
      )
        .bind(await sha256hex(t), nowISO(), resource)
        .first<{ expires_at: string; id: string; user_id: string; client_id: string; client_name: string; scope: string; last_used_at: string | null; email: string }>()
    : null;
  if (!row) return json({ active: false });
  if (!row.last_used_at || Date.now() - Date.parse(row.last_used_at) > 3600_000) {
    await env.DB.prepare("UPDATE oauth_grants SET last_used_at = ? WHERE id = ?").bind(nowISO(), row.id).run();
  }
  return json({
    active: true, sub: row.user_id, username: row.email, client_id: row.client_id, client_name: row.client_name,
    scope: row.scope, aud: resource, iss: env.ISSUER, exp: Math.floor(Date.parse(row.expires_at) / 1000),
  });
}

export async function connections(env: Env, userId: string) {
  const { results } = await env.DB.prepare(
    "SELECT g.id, g.client_name, g.client_id, g.scope, g.created_at, g.last_used_at, r.name AS app FROM oauth_grants g JOIN oauth_resources r ON r.resource = g.resource WHERE g.user_id = ? AND EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.grant_id = g.id AND t.expires_at > ?) ORDER BY g.created_at DESC",
  )
    .bind(userId, nowISO())
    .all<{ id: string; client_name: string; client_id: string; scope: string; created_at: string; last_used_at: string | null; app: string }>();
  return results.map((r) => ({ id: r.id, name: r.client_name, app: r.app, read_only: !r.scope.includes("write"), created_at: r.created_at, last_used_at: r.last_used_at }));
}

