/** Hosted login, link, consent and account pages. Vanilla JS, same visual language as the site. */
import { esc } from "./util";

/** A value inside an inline script, where "</script>" would end it early. */
const js = (v: unknown): string => JSON.stringify(v).replace(/</g, "\\u003c");

const STYLE = `
:root { --bg:#000; --fg:#fff; --border:#fff;
  --mono:"Space Mono",ui-monospace,Menlo,monospace;
  --dot:"Doto",var(--mono); --body:"Inter",system-ui,sans-serif; }
* { box-sizing:border-box; margin:0; padding:0; }
body { background:var(--bg); color:var(--fg); font-family:var(--body); min-height:100dvh;
  display:grid; place-items:center; padding:24px 16px; }
.box { width:100%; max-width:420px; border:1px solid var(--border); padding:32px 28px; }
.box.wide { max-width:640px; }
h1 { font-family:var(--mono); font-size:1.5rem; margin-bottom:8px; }
h2 { font-family:var(--mono); font-size:1rem; margin:24px 0 12px; }
.accent { font-family:var(--dot); font-weight:700; letter-spacing:.08em; font-size:.95rem; margin-bottom:24px; }
button { font-family:var(--mono); font-size:.95rem; color:var(--fg); background:none;
  border:1px solid var(--border); padding:12px 16px; cursor:pointer; width:100%; }
button:hover { background:var(--fg); color:var(--bg); }
button:disabled { opacity:.55; cursor:default; }
button:disabled:hover { background:none; color:var(--fg); }
button.small { width:auto; padding:6px 10px; font-size:.8rem; }
input { width:100%; background:var(--bg); color:var(--fg); border:1px solid var(--border);
  padding:12px; font-family:var(--mono); font-size:.95rem; margin-bottom:12px; }
label { display:block; font-family:var(--mono); font-size:.8rem; margin-bottom:6px; }
.sep { display:flex; align-items:center; gap:12px; margin:20px 0; font-family:var(--dot); font-weight:700; }
.sep::before, .sep::after { content:""; flex:1; border-top:1px solid var(--border); }
.msg { font-family:var(--mono); font-size:.85rem; margin-top:16px; min-height:1.2em; word-break:break-word; }
.foot { font-size:.8rem; margin-top:20px; opacity:.75; line-height:1.5; }
ul { list-style:none; }
li { border:1px solid var(--border); padding:12px; margin-bottom:8px; display:flex;
  justify-content:space-between; align-items:center; gap:12px; font-size:.85rem; }
li .meta { font-family:var(--mono); font-size:.75rem; opacity:.75; }
a { color:inherit; }
[hidden] { display:none !important; }
p { font-size:.9rem; line-height:1.55; margin-bottom:16px; }
p.accent { font-size:.95rem; margin-bottom:24px; word-break:break-word; }
p.foot { font-size:.8rem; margin:20px 0 0; }
p.msg { margin:16px 0 0; }
button + button { margin-top:12px; }
button.main { background:var(--fg); color:var(--bg); }
button.main:hover { background:none; color:var(--fg); }
button.link { width:auto; border:0; padding:4px 0; text-decoration:underline; font-size:.8rem; }
button.link:hover { background:none; color:var(--fg); }
input.code { font-size:1.6rem; letter-spacing:.35em; text-align:center; padding:12px 0 12px .35em; }
.digits { font-family:var(--mono); font-size:2.6rem; font-weight:700; letter-spacing:.12em; text-align:center;
  border:1px solid var(--border); padding:20px 0; margin-bottom:16px; user-select:all; }
.box ul.plain { margin-bottom:16px; }
.box ul.plain li { border:0; border-left:1px solid var(--border); padding:2px 0 2px 12px; font-size:.9rem; }
:focus-visible { outline:1px solid var(--fg); outline-offset:2px; }
`;

const HEAD = (title: string) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${title} — cedrikewers.com</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Doto:wght@700&family=Inter:wght@400;600&family=Space+Mono:wght@400;700&display=swap" rel="stylesheet">
<style>${STYLE}</style>
</head>
<body>`;

/** base64url helpers shared by both pages (no nested template literals). */
const B64 = `
function b64ToBuf(s){var p=s.length%4===0?'':'='.repeat(4-s.length%4);var b=atob(s.replace(/-/g,'+').replace(/_/g,'/')+p);var a=new Uint8Array(b.length);for(var i=0;i<b.length;i++)a[i]=b.charCodeAt(i);return a.buffer;}
function bufToB64(buf){var a=new Uint8Array(buf);var s='';for(var i=0;i<a.length;i+=0x8000)s+=String.fromCharCode.apply(null,a.subarray(i,i+0x8000));return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}
function msg(t){document.getElementById('msg').textContent=t;}
async function api(path,body,method){var res=await fetch(path,{method:method||(body?'POST':'GET'),credentials:'same-origin',headers:body?{'content-type':'application/json'}:{},body:body?JSON.stringify(body):undefined});var data=null;try{data=await res.json();}catch(e){}if(!res.ok)throw new Error((data&&data.error)||('request failed: '+res.status));return data;}
`;

export function loginPage(redirectUri: string): string {
  return (
    HEAD("sign in") +
    `
<main class="box">
  <h1>sign in</h1>
  <p class="accent">i don't do passwords</p>
  <button id="passkey" type="button">sign in with passkey</button>
  <div class="sep"><span>or</span></div>
  <form id="code-form" hidden>
    <p>We sent a link to <b id="sent-to"></b>. Open it on any device. If that is another device, it can show you a code to enter here.</p>
    <label for="code">6-digit code</label>
    <input id="code" class="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="000000">
    <button type="submit" class="main">sign in with code</button>
    <button type="button" id="restart" class="link">use another email, or send a new link</button>
  </form>
  <form id="magic-form">
    <label for="email">email</label>
    <input id="email" name="email" type="email" required placeholder="you@example.com" autocomplete="username webauthn">
    <button type="submit">send sign-in link</button>
    <button type="button" id="have-code" class="link">I already have a code</button>
  </form>
  <p id="msg" class="msg" role="status"></p>
  <p class="foot" id="new-here">New here? Enter your email to create a new account.</p>
</main>
<script>
var REDIRECT = ${js(redirectUri)};
${B64}
var $ = function(id){ return document.getElementById(id); };
var magicBtn = document.querySelector('#magic-form button[type="submit"]');
function step(code){
  $('magic-form').hidden = code; $('new-here').hidden = code; $('code-form').hidden = !code; msg('');
  if (code) { $('sent-to').textContent = $('email').value.trim(); $('code').value = ''; $('code').focus(); }
}
$('magic-form').addEventListener('submit', async function(e){
  e.preventDefault();
  if (magicBtn.disabled) return;
  magicBtn.disabled = true; magicBtn.textContent = 'sending…'; msg('');
  try {
    await api('/api/magic', { email: $('email').value.trim(), redirect_uri: REDIRECT });
    step(true);
  } catch(err){ msg(err.message); }
  magicBtn.disabled = false; magicBtn.textContent = 'send sign-in link';
});
$('have-code').addEventListener('click', function(){ if ($('email').reportValidity()) step(true); });
$('restart').addEventListener('click', function(){ step(false); });
var trying = false;
async function tryCode(){
  var code = $('code').value.replace(/\\D/g, '');
  if (trying) return;
  if (code.length !== 6) return msg('Enter the 6 digits of the code.');
  trying = true; msg('checking…');
  try {
    var out = await api('/api/code', { email: $('email').value.trim(), code: code, redirect_uri: REDIRECT });
    window.location.href = out.redirect;
  } catch(err){ trying = false; $('code').select(); msg(err.message); }
}
$('code-form').addEventListener('submit', function(e){ e.preventDefault(); tryCode(); });
$('code').addEventListener('input', function(){ if ($('code').value.replace(/\\D/g, '').length === 6) tryCode(); });
document.getElementById('passkey').addEventListener('click', async function(){
  try {
    var opts = await api('/api/passkey/login/options', {});
    var challengeToken = opts.challengeToken; delete opts.challengeToken;
    opts.challenge = b64ToBuf(opts.challenge);
    if (opts.allowCredentials) opts.allowCredentials = opts.allowCredentials.map(function(c){ return Object.assign({}, c, { id: b64ToBuf(c.id) }); });
    var cred = await navigator.credentials.get({ publicKey: opts });
    if (!cred) throw new Error('no credential returned');
    var payload = {
      id: cred.id, rawId: bufToB64(cred.rawId), type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment,
      clientExtensionResults: cred.getClientExtensionResults(),
      response: {
        clientDataJSON: bufToB64(cred.response.clientDataJSON),
        authenticatorData: bufToB64(cred.response.authenticatorData),
        signature: bufToB64(cred.response.signature),
        userHandle: cred.response.userHandle ? bufToB64(cred.response.userHandle) : null
      }
    };
    var out = await api('/api/passkey/login/verify', { response: payload, challengeToken: challengeToken, redirect_uri: REDIRECT });
    window.location.href = out.redirect || '/account';
  } catch(err){ msg(err.message); }
});
</script>
</body>
</html>`
  );
}

/** Behind an emailed link. The likelier choice comes first: here if this browser asked, else a code. */
export function linkPage(o: { token: string; email: string; same: boolean; from: string; at: string }): string {
  const here = `<button type="button" id="here"${o.same ? ' class="main"' : ""}>sign in on this device</button>`;
  const code = `<button type="button" id="elsewhere"${o.same ? "" : ' class="main"'}>show a 6-digit code</button>`;
  return (
    HEAD("sign in") +
    `
<main class="box">
  <h1>sign in</h1>
  <p class="accent">${esc(o.email)}</p>
  <div id="choose">
    <p>${o.same ? "You asked for this link in this browser." : `This link was requested on another device or browser: <b>${esc(o.from)}</b>.`} <span id="at"></span></p>
    <p>${o.same ? "Sign in here, or get a code to sign in on another device." : "Get a code to type there, or sign in on this device instead."}</p>
    ${o.same ? here + "\n    " + code : code + "\n    " + here}
    <p class="foot">Did not ask for this? Close the page. Nobody is signed in until you choose.</p>
  </div>
  <div id="show" hidden>
    <p>Enter this code on the sign-in page of the other device:</p>
    <p class="digits" id="digits"></p>
    <p>It works once, for 10 minutes, together with ${esc(o.email)}.</p>
    <p class="foot">Only type it on auth.cedrikewers.com. Anyone who asks you for it wants to get into your account.</p>
  </div>
  <p id="msg" class="msg" role="status"></p>
</main>
<script>
${B64}
document.getElementById('at').textContent = '(' + new Date(${js(o.at)}).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) + ')';
async function use(how){
  var buttons = document.querySelectorAll('#choose button');
  buttons.forEach(function(b){ b.disabled = true; });
  try {
    var out = await api('/api/magic/use', { token: ${js(o.token)}, 'for': how });
    if (out.redirect) { window.location.replace(out.redirect); return; }
    document.getElementById('digits').textContent = out.code.slice(0, 3) + ' ' + out.code.slice(3);
    document.getElementById('choose').hidden = true;
    document.getElementById('show').hidden = false;
  } catch(err){ msg(err.message); buttons.forEach(function(b){ b.disabled = false; }); }
}
document.getElementById('here').addEventListener('click', function(){ use('here'); });
document.getElementById('elsewhere').addEventListener('click', function(){ use('elsewhere'); });
</script>
</body>
</html>`
  );
}

export function consentPage(o: {
  agent: string;
  vouchedBy?: string;
  /** Our own app on a phone rather than somebody's agent. */
  ours?: boolean;
  app: string;
  email: string;
  allows: string[];
  goesTo: string;
  local: boolean;
  sealed: string;
}): string {
  return (
    HEAD(o.ours ? "sign in to an app" : "connect an agent") +
    `
<main class="box">
  <h1>${o.ours ? "sign in to an app" : "connect an agent"}</h1>
  <p class="accent">${esc(o.email)}</p>
  <p><b>${esc(o.agent)}</b> ${o.ours ? "wants to sign in with your account. It can:" : `wants to use <b>${esc(o.app)}</b> on your behalf. It could:`}</p>
  <ul class="plain">${o.allows.map((a) => `<li>${esc(a)}</li>`).join("")}</ul>
  <p>${o.ours ? "Allow this only if you just opened the app on this phone yourself.</p>" : `${o.vouchedBy ? `It is described by <b>${esc(o.vouchedBy)}</b>.` : "It chose this name itself; nobody has checked it."}
    Afterwards you go to <b>${esc(o.goesTo)}</b>${o.local ? ", a program on this computer" : ""}.</p>
  <p>Allow this only if you just started connecting it yourself.</p>`}
  <button type="button" id="allow" class="main">allow</button>
  <button type="button" id="deny">don't allow</button>
  <p id="msg" class="msg" role="status"></p>
  <p id="back" hidden><a>Back to the app</a></p>
  <p class="foot">You can disconnect it at any time on your <a href="/account">account page</a>. Not you? <button type="button" id="switch" class="link">Use another account</button></p>
</main>
<script>
${B64}
async function decide(allow){
  var buttons = document.querySelectorAll('button');
  buttons.forEach(function(b){ b.disabled = true; });
  try {
    var out = await api('/oauth/decide', { request: ${js(o.sealed)}, allow: allow });
    window.location.replace(out.redirect);
    msg(${js(o.ours ? "Done." : "")} || (allow ? 'Connected. You can close this page if it stays open.' : 'Not connected. You can close this page.'));
    // Some browsers only open an app when a link is tapped.
    if (${js(!!o.ours)}) { var b = document.getElementById('back'); b.firstChild.href = out.redirect; b.hidden = false; }
  } catch(err){ msg(err.message); buttons.forEach(function(b){ b.disabled = false; }); }
}
document.getElementById('allow').addEventListener('click', function(){ decide(true); });
document.getElementById('deny').addEventListener('click', function(){ decide(false); });
document.getElementById('switch').addEventListener('click', async function(){
  try { await api('/api/logout', {}); window.location.reload(); } catch(err){ msg(err.message); }
});
</script>
</body>
</html>`
  );
}

export function accountPage(): string {
  return (
    HEAD("account") +
    `
<main class="box wide">
  <h1>account</h1>
  <p class="accent" id="who">…</p>
  <h2>passkeys</h2>
  <ul id="passkeys"></ul>
  <button id="add-passkey" type="button">add a passkey</button>
  <h2>connected agents and apps</h2>
  <ul id="agents"></ul>
  <h2>sessions</h2>
  <ul id="sessions"></ul>
  <h2>&nbsp;</h2>
  <button id="logout" type="button">log out</button>
  <p id="msg" class="msg" role="status"></p>
  <p class="foot"><a href="https://www.cedrikewers.com/">← back to cedrikewers.com</a></p>
</main>
<script>
${B64}
function el(tag, text, cls){var n=document.createElement(tag);if(text)n.textContent=text;if(cls)n.className=cls;return n;}
async function load(){
  try {
    var data = await api('/api/account');
    document.getElementById('who').textContent = data.user.email + (data.user.email_verified ? '' : ' (unverified)');
    var pk = document.getElementById('passkeys'); pk.innerHTML = '';
    if (!data.passkeys.length) pk.appendChild(el('li', 'No passkeys yet — add one for passwordless sign-in.'));
    data.passkeys.forEach(function(k){
      var li = el('li');
      var left = el('div');
      left.appendChild(el('div', k.name));
      left.appendChild(el('div', 'added ' + k.created_at.slice(0,10) + (k.last_used_at ? ' · last used ' + k.last_used_at.slice(0,10) : ''), 'meta'));
      li.appendChild(left);
      var del = el('button', 'remove', 'small'); del.type='button';
      del.addEventListener('click', async function(){ try { await api('/api/passkeys/' + encodeURIComponent(k.id), null, 'DELETE'); load(); } catch(e){ msg(e.message); } });
      li.appendChild(del);
      pk.appendChild(li);
    });
    var ag = document.getElementById('agents'); ag.innerHTML = '';
    if (!data.agents.length) ag.appendChild(el('li', 'None. Agents you allow to work for you and apps on your phone appear here.'));
    data.agents.forEach(function(a){
      var li = el('li');
      var left = el('div');
      left.appendChild(el('div', a.name + ' → ' + a.app + (a.read_only ? ' (read only)' : '')));
      left.appendChild(el('div', 'connected ' + a.created_at.slice(0,10) + (a.last_used_at ? ' · last used ' + a.last_used_at.slice(0,10) : ''), 'meta'));
      li.appendChild(left);
      var off = el('button', 'disconnect', 'small'); off.type='button';
      off.addEventListener('click', async function(){ try { await api('/api/agents/' + a.id, null, 'DELETE'); load(); } catch(e){ msg(e.message); } });
      li.appendChild(off);
      ag.appendChild(li);
    });
    var ss = document.getElementById('sessions'); ss.innerHTML = '';
    data.sessions.forEach(function(s){
      var li = el('li');
      var left = el('div');
      left.appendChild(el('div', (s.current ? '● this device — ' : '') + (s.user_agent || 'unknown device')));
      left.appendChild(el('div', 'started ' + s.created_at.slice(0,16).replace('T',' ') + ' · ip ' + (s.ip || '?'), 'meta'));
      li.appendChild(left);
      if (!s.current) {
        var rev = el('button', 'revoke', 'small'); rev.type='button';
        rev.addEventListener('click', async function(){ try { await api('/api/sessions/' + s.id + '/revoke', {}); load(); } catch(e){ msg(e.message); } });
        li.appendChild(rev);
      }
      ss.appendChild(li);
    });
  } catch(err){ msg(err.message); }
}
document.getElementById('add-passkey').addEventListener('click', async function(){
  try {
    var name = window.prompt('Name this passkey (e.g. "laptop", "phone"):', 'passkey');
    if (name === null) return;
    var opts = await api('/api/passkey/register/options', {});
    var challengeToken = opts.challengeToken; delete opts.challengeToken;
    opts.challenge = b64ToBuf(opts.challenge);
    opts.user.id = b64ToBuf(opts.user.id);
    if (opts.excludeCredentials) opts.excludeCredentials = opts.excludeCredentials.map(function(c){ return Object.assign({}, c, { id: b64ToBuf(c.id) }); });
    var cred = await navigator.credentials.create({ publicKey: opts });
    if (!cred) throw new Error('no credential returned');
    var payload = {
      id: cred.id, rawId: bufToB64(cred.rawId), type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment,
      clientExtensionResults: cred.getClientExtensionResults(),
      response: {
        clientDataJSON: bufToB64(cred.response.clientDataJSON),
        attestationObject: bufToB64(cred.response.attestationObject),
        transports: cred.response.getTransports ? cred.response.getTransports() : []
      }
    };
    await api('/api/passkey/register/verify', { response: payload, challengeToken: challengeToken, name: name || 'passkey' });
    msg('Passkey added.'); load();
  } catch(err){ msg(err.message); }
});
document.getElementById('logout').addEventListener('click', async function(){
  try { await api('/api/logout', {}); window.location.href = '/'; } catch(err){ msg(err.message); }
});
load();
</script>
</body>
</html>`
  );
}

export function messagePage(title: string, detail: string): string {
  return (
    HEAD(title) +
    `
<main class="box">
  <h1>${title}</h1>
  <p class="accent">cedrikewers.com</p>
  <p class="foot">${detail}</p>
  <p class="foot"><a href="/">← back to sign in</a></p>
</main>
</body>
</html>`
  );
}
