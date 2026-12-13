import { verifyToken, type Claims } from "./jwt";

const PREFIX = "/fileshare/api/";
const SAFE_INLINE = new Set([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "image/avif",
  "application/pdf",
]);

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

/** Keep the original filename as the R2 key (readable in the dashboard), minus path/control chars. */
function sanitizeName(raw: string): string | null {
  let name = raw.split(/[\\/]/).pop() ?? "";
  name = name.replace(/[\u0000-\u001f\u007f]/g, "").trim();
  if (!name || name === "." || name === "..") return null;
  if (name.length > 180) {
    const dot = name.lastIndexOf(".");
    const ext = dot > 0 && name.length - dot <= 12 ? name.slice(dot) : "";
    name = name.slice(0, 180 - ext.length) + ext;
  }
  return name;
}

async function requireAuth(env: Env, req: Request): Promise<Claims | null> {
  const h = req.headers.get("authorization");
  if (h?.startsWith("Bearer ")) return verifyToken(env, h.slice(7).trim());
  // Same-origin browser calls carry the HttpOnly JWT cookie set by the auth service.
  const m = (req.headers.get("cookie") ?? "").match(/(?:^|;\s*)cew_token=([^;]*)/);
  if (m) return verifyToken(env, m[1]);
  return null;
}

async function listAll(env: Env): Promise<R2Object[]> {
  const out: R2Object[] = [];
  let cursor: string | undefined;
  do {
    const page: R2Objects = await env.BUCKET.list({ include: ["customMetadata"], cursor, limit: 1000 });
    out.push(...page.objects);
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor && out.length < 20000);
  return out;
}

function totalBytes(objects: R2Object[]): number {
  return objects.reduce((sum, o) => sum + o.size, 0);
}

/** Find a free key, keeping the original name; collisions get " (n)" before the extension. */
async function freeKey(env: Env, base: string): Promise<string> {
  let key = base;
  let n = 0;
  while (await env.BUCKET.head(key)) {
    n++;
    if (n > 100) throw new Error("too many name collisions");
    const dot = base.lastIndexOf(".");
    key = dot > 0 ? `${base.slice(0, dot)} (${n})${base.slice(dot)}` : `${base} (${n})`;
  }
  return key;
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (!url.pathname.startsWith(PREFIX)) return json({ error: "not found" }, 404);
    const rest = url.pathname.slice(PREFIX.length);
    const cap = parseInt(env.CAP_BYTES, 10);

    try {
      // ---- public: bucket stats ----
      if (req.method === "GET" && rest === "stats") {
        const objects = await listAll(env);
        return json({ usedBytes: totalBytes(objects), capBytes: cap, count: objects.length });
      }

      // ---- public: file list (optional auth marks own files) ----
      if (req.method === "GET" && rest === "files") {
        const claims = await requireAuth(env, req);
        const objects = await listAll(env);
        const files = objects
          .map((o) => ({
            name: o.key,
            size: o.size,
            uploaded: o.uploaded.toISOString(),
            uploader: o.customMetadata?.uploader_email ?? null,
            mine: claims ? o.customMetadata?.uploader === claims.sub : false,
          }))
          .sort((a, b) => b.uploaded.localeCompare(a.uploaded));
        return json({ files, usedBytes: totalBytes(objects), capBytes: cap });
      }

      // ---- auth: upload (raw body, streamed straight to R2) ----
      if (req.method === "POST" && rest === "files") {
        const claims = await requireAuth(env, req);
        if (!claims) return json({ error: "sign in to upload" }, 401);
        const name = sanitizeName(url.searchParams.get("name") ?? "");
        if (!name) return json({ error: "invalid filename" }, 400);
        const lenHeader = req.headers.get("content-length");
        if (!lenHeader) return json({ error: "content-length required" }, 411);
        const len = parseInt(lenHeader, 10);
        if (!Number.isFinite(len) || len <= 0) return json({ error: "empty file" }, 400);
        const maxFile = parseInt(env.MAX_FILE_BYTES, 10);
        if (len > maxFile) return json({ error: `file too large (max ${Math.floor(maxFile / 1048576)} MB)` }, 413);
        const used = totalBytes(await listAll(env));
        if (used + len > cap) {
          return json({ error: "bucket is full (2 GB cap)", usedBytes: used, capBytes: cap }, 507);
        }
        const key = await freeKey(env, name);
        const result = await env.BUCKET.put(key, req.body, {
          // Create-only: if someone grabbed the name mid-upload, fail instead of overwriting.
          onlyIf: { etagDoesNotMatch: "*" },
          customMetadata: {
            uploader: claims.sub,
            uploader_email: claims.email,
            uploaded_at: new Date().toISOString(),
          },
          httpMetadata: { contentType: req.headers.get("content-type") || "application/octet-stream" },
        });
        if (result === null) return json({ error: "filename was just taken, try again" }, 409);
        return json({ ok: true, name: key, size: len }, 201);
      }

      // ---- public download/view + owner delete ----
      if (rest.startsWith("files/")) {
        const key = decodeURIComponent(rest.slice("files/".length));
        if (!key || key.includes("/") || key.includes("\\") || key === "." || key === "..") {
          return json({ error: "invalid key" }, 400);
        }
        if (req.method === "GET") {
          const obj = await env.BUCKET.get(key);
          if (!obj) return json({ error: "not found" }, 404);
          const headers = new Headers();
          obj.writeHttpMetadata(headers);
          headers.set("content-length", String(obj.size));
          headers.set("etag", obj.httpEtag);
          const contentType = obj.httpMetadata?.contentType ?? "application/octet-stream";
          const inline = url.searchParams.get("inline") === "1" && SAFE_INLINE.has(contentType);
          headers.set(
            "content-disposition",
            `${inline ? "inline" : "attachment"}; filename*=UTF-8''${encodeURIComponent(key)}`,
          );
          // Uploaded files are untrusted: never sniff, never run scripts on our origin.
          headers.set("x-content-type-options", "nosniff");
          headers.set("content-security-policy", "sandbox");
          headers.set("cache-control", "public, max-age=300");
          return new Response(obj.body, { headers });
        }
        if (req.method === "DELETE") {
          const claims = await requireAuth(env, req);
          if (!claims) return json({ error: "sign in to delete" }, 401);
          const obj = await env.BUCKET.head(key);
          if (!obj) return json({ error: "not found" }, 404);
          if (obj.customMetadata?.uploader !== claims.sub) {
            return json({ error: "you can only delete your own files" }, 403);
          }
          await env.BUCKET.delete(key);
          return json({ ok: true });
        }
      }

      return json({ error: "not found" }, 404);
    } catch (e) {
      console.error("fileshare error", e);
      return json({ error: "internal error" }, 500);
    }
  },
};
