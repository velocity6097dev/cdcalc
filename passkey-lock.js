/* Cash Deposit – biometric / passkey lock (WebAuthn). Add before </body>:
   <script src="passkey-lock.js"></script>      Requires https:// (or localhost). */
(() => {
'use strict';
const CFG = {
  key: 'cashCalc:passkey:v1',
  autoLockMs: 2 * 60 * 1000,   // re-lock after the app was in the background this long
  allowFallback: true,         // false = strict: no way in without a working biometric
  name: 'Cash Deposit'
};
const $ = s => document.querySelector(s);
const enc = b => { let s = ''; new Uint8Array(b).forEach(x => s += String.fromCharCode(x)); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const dec = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); return Uint8Array.from(atob(s.padEnd(s.length + (4 - s.length % 4) % 4, '=')), c => c.charCodeAt(0)); };
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const getRec = () => { try { return JSON.parse(localStorage.getItem(CFG.key) || 'null'); } catch (e) { return null; } };
const setRec = r => { try { localStorage.setItem(CFG.key, JSON.stringify(r)); } catch (e) {} };

const css = document.createElement('style');
css.textContent = `
body.pk-locked{overflow:hidden}
body.pk-locked .app,body.pk-locked .overlay,body.pk-locked .toast{visibility:hidden!important}
#pk{position:fixed;inset:0;z-index:100;display:none;align-items:center;justify-content:center;text-align:center;color:#fff;
  padding:calc(24px + env(safe-area-inset-top,0px)) 24px calc(24px + env(safe-area-inset-bottom,0px));
  background:linear-gradient(160deg,var(--head-1),var(--head-2))}
body.pk-locked #pk{display:flex}
#pk [hidden]{display:none!important}
.pk-card{width:100%;max-width:340px;display:flex;flex-direction:column;align-items:center;gap:10px}
.pk-ring{width:96px;height:96px;border-radius:50%;display:grid;place-items:center;background:rgba(255,255,255,.14);border:1px solid rgba(255,255,255,.28)}
.pk-ring svg{width:44px;height:44px}
#pk h2{margin:10px 0 0;font-size:24px;font-weight:800;letter-spacing:-.01em}
#pk p{margin:0;font-size:14.5px;opacity:.9;max-width:30ch}
#pk-msg{min-height:20px;font-size:13px;font-weight:700;color:#FFD3CF}
#pk .btn{width:100%;min-height:54px;border-radius:999px;font-size:16px}
.pk-link{appearance:none;-webkit-appearance:none;border:0;background:none;color:#fff;opacity:.85;font:inherit;font-size:13px;font-weight:700;
  text-decoration:underline;min-height:44px;padding:0 12px;cursor:pointer}`;
document.head.append(css);

const pk = document.createElement('div');
pk.id = 'pk'; pk.setAttribute('role', 'dialog'); pk.setAttribute('aria-modal', 'true'); pk.setAttribute('aria-labelledby', 'pk-title');
pk.innerHTML = `<div class="pk-card">
  <div class="pk-ring"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15.5" r="1"/></svg></div>
  <h2 id="pk-title"></h2><p id="pk-text"></p><div id="pk-msg" role="status" aria-live="polite"></div>
  <button id="pk-main" class="btn btn-primary" type="button"></button>
  <button id="pk-alt" class="pk-link" type="button"></button></div>`;
document.body.append(pk);
const main = $('#pk-main'), alt = $('#pk-alt');

let mode = 'locked', unlocked = false, busy = false, bypass = false, hiddenAt = 0, support = null;
const day = new Date().toDateString();

function show(m, msg = '') {
  mode = m;
  const t = {
    setup:  ['Protect your cash records', 'Use your fingerprint, face or screen lock to open this app.', 'Set up biometric lock', ''],
    locked: ['Cash Deposit is locked', 'Unlock with your fingerprint, face or screen lock.', 'Unlock', 'Set up again on this device'],
    off:    ['Biometric lock unavailable', msg, CFG.allowFallback ? 'Continue without lock' : '', '']
  }[m];
  $('#pk-title').textContent = t[0]; $('#pk-text').textContent = t[1];
  $('#pk-msg').textContent = m === 'off' ? '' : msg;
  main.textContent = t[2]; main.hidden = !t[2];
  alt.textContent = t[3]; alt.hidden = !t[3];
  if (!main.hidden) main.focus({ preventScroll: true });
}

async function checkSupport() {
  if (!window.isSecureContext) return { ok: false, why: 'Passkeys only work on a secure https:// address (or localhost). Open the site over https.' };
  if (!window.PublicKeyCredential || !navigator.credentials) return { ok: false, why: 'This browser does not support passkeys. Try the latest Chrome, Safari or Edge.' };
  try {
    if (PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable && !(await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()))
      return { ok: false, why: 'No fingerprint, face or screen lock is set up on this device. Turn one on in your device settings.' };
  } catch (e) {}
  return { ok: true };
}

function check(cdj, type, ch) {
  const d = JSON.parse(new TextDecoder().decode(cdj));
  if (d.type !== type || d.challenge !== enc(ch) || d.origin !== location.origin) throw new Error('verify');
}
async function register() {
  const ch = rand(32);
  const c = await navigator.credentials.create({ publicKey: {
    challenge: ch, rp: { name: CFG.name },
    user: { id: rand(16), name: 'cash-deposit', displayName: CFG.name },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
    attestation: 'none', timeout: 60000 } });
  check(c.response.clientDataJSON, 'webauthn.create', ch);
  setRec({ id: enc(c.rawId), tr: c.response.getTransports ? c.response.getTransports() : [] });
}
async function verify() {
  const r = getRec(), ch = rand(32);
  const a = await navigator.credentials.get({ publicKey: {
    challenge: ch, userVerification: 'required', timeout: 60000,
    allowCredentials: [{ type: 'public-key', id: dec(r.id), transports: r.tr && r.tr.length ? r.tr : undefined }] } });
  check(a.response.clientDataJSON, 'webauthn.get', ch);
  const flags = new Uint8Array(a.response.authenticatorData)[32];   // bit0 = user present, bit2 = user verified
  if (enc(a.rawId) !== r.id || (flags & 5) !== 5) throw new Error('verify');
}
const explain = e =>
  e.name === 'NotAllowedError' || e.name === 'AbortError' ? 'Cancelled or timed out. Tap the button to try again.' :
  e.name === 'SecurityError' ? 'Passkeys need a secure https:// address for this site.' :
  e.name === 'NotSupportedError' ? 'This device cannot create a passkey.' :
  e.message === 'verify' ? 'Could not confirm it was you. Try again.' : 'Something went wrong. Try again.';

async function attempt(auto, forceSetup) {
  if (busy) return;
  busy = true; main.disabled = alt.disabled = true;
  try {
    if (mode === 'setup' || forceSetup) await register(); else await verify();
    unlock();
  } catch (e) {
    show(mode, auto && e.name === 'NotAllowedError' ? '' : explain(e));
  } finally { busy = false; main.disabled = alt.disabled = false; }
}
main.onclick = () => { if (mode === 'off') { bypass = true; lockBtn.hidden = true; unlock(); } else attempt(false); };
alt.onclick = () => attempt(false, true);

async function route(auto) {
  if (!support) support = await checkSupport();
  if (!support.ok) return show('off', support.why);
  if (!getRec()) return show('setup');
  show('locked');
  if (auto) attempt(true);
}
function lock() {
  if (bypass) return;
  unlocked = false;
  document.querySelectorAll('.overlay.open').forEach(o => o.classList.remove('open'));
  const t = $('#toast'); if (t) t.classList.remove('show');
  document.body.classList.add('pk-locked');
  route(true);
}
function unlock() { unlocked = true; document.body.classList.remove('pk-locked'); }

const lockBtn = document.createElement('button');
lockBtn.type = 'button'; lockBtn.className = 'icon-btn ghost'; lockBtn.textContent = '🔒';
lockBtn.setAttribute('aria-label', 'Lock app'); lockBtn.onclick = lock;
const bar = $('.top .head-actions'); if (bar) bar.prepend(lockBtn);

document.addEventListener('visibilitychange', () => {
  if (document.hidden) { hiddenAt = Date.now(); return; }
  if (new Date().toDateString() !== day) { location.reload(); return; }   // new day: app resets its entries
  if (unlocked && hiddenAt && Date.now() - hiddenAt > CFG.autoLockMs) lock();
});

document.body.classList.add('pk-locked');
route(true);
})();
