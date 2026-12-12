/** Hosted login + account pages. Vanilla JS, same visual language as the site. */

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
  <p class="accent">one account · every app</p>
  <button id="passkey" type="button">sign in with a passkey</button>
  <div class="sep"><span>or</span></div>
  <form id="magic-form">
    <label for="email">email</label>
    <input id="email" name="email" type="email" required placeholder="you@example.com" autocomplete="username webauthn">
    <button type="submit">send sign-in link</button>
  </form>
  <p id="msg" class="msg" role="status"></p>
  <p class="foot">New here? The link creates your account automatically. Passkeys can be added after signing in.</p>
</main>
<script>
var REDIRECT = ${JSON.stringify(redirectUri)};
${B64}
var magicBtn = document.querySelector('#magic-form button[type="submit"]');
document.getElementById('magic-form').addEventListener('submit', async function(e){
  e.preventDefault();
  if (magicBtn.disabled) return;
  var email = document.getElementById('email').value.trim();
  magicBtn.disabled = true;
  magicBtn.textContent = 'sending…';
  msg('');
  try {
    await api('/api/magic', { email: email, redirect_uri: REDIRECT });
    magicBtn.textContent = 'link sent ✓';
    msg('Check your inbox — a sign-in link was sent to ' + email + '. It expires in 15 minutes.');
    setTimeout(function(){ magicBtn.disabled = false; magicBtn.textContent = 'send again'; }, 30000);
  } catch(err){
    magicBtn.disabled = false;
    magicBtn.textContent = 'send sign-in link';
    msg(err.message);
  }
});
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
