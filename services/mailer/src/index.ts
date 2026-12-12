import { WorkerEntrypoint } from "cloudflare:workers";
import { connect } from "cloudflare:sockets";

export interface MailMessage {
  to: string;
  subject: string;
  html?: string;
  text?: string;
  replyTo?: string;
}

const SMTP_HOST = "smtp.protonmail.ch";
const SMTP_PORT = 587;
const MAX_BODY_BYTES = 256 * 1024;
const SMTP_TIMEOUT_MS = 30_000;

const enc = new TextEncoder();
const dec = new TextDecoder();

function validateMessage(msg: MailMessage): string | null {
  if (!msg || typeof msg !== "object") return "message must be an object";
  if (typeof msg.to !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(msg.to))
    return "invalid 'to' address";
  if (typeof msg.subject !== "string" || msg.subject.length === 0 || msg.subject.length > 300)
    return "invalid 'subject'";
  if (!msg.html && !msg.text) return "either 'html' or 'text' is required";
  const size = (msg.html?.length ?? 0) + (msg.text?.length ?? 0);
  if (size > MAX_BODY_BYTES) return "message too large";
  return null;
}

function b64utf8(s: string): string {
  const bytes = enc.encode(s);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function dotStuff(body: string): string {
  return body
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => (line.startsWith(".") ? "." + line : line))
    .join("\r\n");
}

function buildMessage(env: Env, msg: MailMessage): string {
  const fromName = env.MAIL_FROM_NAME || "cedrikewers.com";
  const headers = [
    `From: ${fromName} <${env.SMTP_USER}>`,
    `To: ${msg.to}`,
    `Subject: =?UTF-8?B?${b64utf8(msg.subject)}?=`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${crypto.randomUUID()}@${env.SMTP_USER.split("@")[1]}>`,
    "MIME-Version: 1.0",
  ];
  if (msg.replyTo) headers.push(`Reply-To: ${msg.replyTo}`);

  let body: string;
  if (msg.html && msg.text) {
    const boundary = `----=_Part_${crypto.randomUUID().replace(/-/g, "")}`;
    headers.push(`Content-Type: multipart/alternative; boundary="${boundary}"`);
    body =
      `--${boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${dotStuff(msg.text)}\r\n` +
      `--${boundary}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n${dotStuff(msg.html)}\r\n` +
      `--${boundary}--`;
  } else if (msg.html) {
    headers.push("Content-Type: text/html; charset=utf-8");
    body = dotStuff(msg.html);
  } else {
    headers.push("Content-Type: text/plain; charset=utf-8");
    body = dotStuff(msg.text!);
  }
  return headers.join("\r\n") + "\r\n\r\n" + body;
}

/** Minimal SMTP submission client over Workers TCP sockets (STARTTLS + AUTH PLAIN). */
async function smtpSend(env: Env, msg: MailMessage): Promise<void> {
  if (!env.SMTP_USER || !env.SMTP_PASS || env.SMTP_PASS === "placeholder")
    throw new Error("SMTP credentials not configured");

  let socket = connect({ hostname: SMTP_HOST, port: SMTP_PORT }, { secureTransport: "starttls", allowHalfOpen: false });
  let reader = socket.readable.getReader();
  let writer = socket.writable.getWriter();
  let buf = "";

  async function readLine(): Promise<string> {
    for (;;) {
      const i = buf.indexOf("\r\n");
      if (i >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 2);
        return line;
      }
      const { value, done } = await reader.read();
      if (done) throw new Error("SMTP connection closed unexpectedly");
      buf += dec.decode(value, { stream: true });
    }
  }

  async function expect(code: number): Promise<void> {
    for (;;) {
      const line = await readLine();
      if (!/^\d{3}/.test(line)) throw new Error(`Unexpected SMTP response: ${line}`);
      if (line[3] === " ") {
        if (parseInt(line.slice(0, 3), 10) !== code)
          throw new Error(`SMTP expected ${code}, got: ${line}`);
        return;
      }
      // "NNN-" continuation line: keep reading.
    }
  }

  async function cmd(command: string, code: number): Promise<void> {
    await writer.write(enc.encode(command + "\r\n"));
    await expect(code);
  }

  let timer: number | null = null;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("SMTP timeout")), SMTP_TIMEOUT_MS);
  });

  try {
    await Promise.race([
      deadline,
      (async () => {
        await expect(220);
        await cmd(`EHLO ${env.SMTP_USER.split("@")[1]}`, 250);
        await cmd("STARTTLS", 220);
        reader.releaseLock();
        writer.releaseLock();
        socket = socket.startTls();
        reader = socket.readable.getReader();
        writer = socket.writable.getWriter();
        buf = "";
        await cmd(`EHLO ${env.SMTP_USER.split("@")[1]}`, 250);
        const auth = btoa(`\0${env.SMTP_USER}\0${env.SMTP_PASS}`);
        await cmd(`AUTH PLAIN ${auth}`, 235);
        await cmd(`MAIL FROM:<${env.SMTP_USER}>`, 250);
        await cmd(`RCPT TO:<${msg.to}>`, 250);
        await cmd("DATA", 354);
        await writer.write(enc.encode(buildMessage(env, msg) + "\r\n.\r\n"));
        await expect(250);
        await cmd("QUIT", 221);
      })(),
    ]);
  } finally {
    clearTimeout(timer);
    try {
      writer.releaseLock();
      reader.releaseLock();
    } catch {
      // locks may already be released
    }
    try {
      await socket.close();
    } catch {
      // already closed
    }
  }
}

export default class Mailer extends WorkerEntrypoint<Env> {
  /** RPC entrypoint for other Workers via service binding. */
  async send(msg: MailMessage): Promise<{ ok: true }> {
    const err = validateMessage(msg);
    if (err) throw new Error(err);
    await smtpSend(this.env, msg);
    return { ok: true };
  }

  /** HTTP entrypoint (workers.dev) for non-Cloudflare apps; requires bearer key. */
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/health") return Response.json({ ok: true });
    if (request.method === "POST" && url.pathname === "/send") {
      if (request.headers.get("authorization") !== `Bearer ${this.env.MAILER_API_KEY}`)
        return Response.json({ error: "unauthorized" }, { status: 401 });
      let msg: MailMessage;
      try {
        msg = (await request.json()) as MailMessage;
      } catch {
        return Response.json({ error: "invalid JSON" }, { status: 400 });
      }
      const err = validateMessage(msg);
      if (err) return Response.json({ error: err }, { status: 400 });
      try {
        await smtpSend(this.env, msg);
        return Response.json({ ok: true });
      } catch (e) {
        return Response.json({ error: e instanceof Error ? e.message : String(e) }, { status: 502 });
      }
    }
    return Response.json({ error: "not found" }, { status: 404 });
  }
}
