interface MailerRpc {
  send(msg: { to: string; subject: string; html?: string; text?: string }): Promise<{ ok: true }>;
}

export async function sendMail(
  env: Env,
  msg: { to: string; subject: string; html: string; text: string },
): Promise<void> {
  await (env.MAILER as unknown as MailerRpc).send(msg);
}

function layout(heading: string, body: string, link: string, cta: string): string {
  return `<!doctype html>
<html>
  <body style="margin:0;padding:24px;background:#ffffff;font-family:Helvetica,Arial,sans-serif;color:#000000;">
    <div style="max-width:480px;margin:0 auto;border:1px solid #000000;padding:32px;">
      <p style="font-family:'Courier New',monospace;font-weight:bold;font-size:14px;margin:0 0 24px;">cedrikewers.com</p>
      <h1 style="font-family:'Courier New',monospace;font-size:20px;margin:0 0 16px;">${heading}</h1>
      <p style="font-size:14px;line-height:1.6;margin:0 0 24px;">${body}</p>
      <p style="margin:0 0 24px;">
        <a href="${link}" style="display:inline-block;border:1px solid #000000;background:#000000;color:#ffffff;text-decoration:none;font-family:'Courier New',monospace;font-size:14px;padding:12px 20px;">${cta}</a>
      </p>
      <p style="font-size:12px;line-height:1.6;color:#333333;margin:0;">If the button does not work, copy this link into your browser:<br>
        <span style="word-break:break-all;">${link}</span></p>
      <p style="font-size:12px;color:#333333;margin:24px 0 0;">The link works once, within 15 minutes. Opening it does not sign anyone in yet: you choose to sign in there, or get a 6-digit code to type on another device. If you did not request it, ignore this email.</p>
    </div>
  </body>
</html>`;
}

export function verifyEmail(to: string, link: string) {
  return {
    to,
    subject: "Verify your email — cedrikewers.com",
    html: layout(
      "verify your email",
      "Welcome! Open the link below to confirm this address and finish creating your account for cedrikewers.com. You can sign in right there, or get a code for another device.",
      link,
      "continue",
    ),
    text: `Verify your email for cedrikewers.com\n\nOpen this link within the next 15 minutes, then sign in there or get a 6-digit code for another device:\n${link}\n\nIf you did not request it, ignore this email.`,
  };
}

export function magicLoginEmail(to: string, link: string) {
  return {
    to,
    subject: "Your sign-in link — cedrikewers.com",
    html: layout(
      "sign in",
      "Open the link below to sign into cedrikewers.com, on this device or with a 6-digit code on another one.",
      link,
      "continue",
    ),
    text: `Sign in to cedrikewers.com\n\nOpen this link within the next 15 minutes, then sign in there or get a 6-digit code for another device:\n${link}\n\nIf you did not request it, ignore this email.`,
  };
}
