// Password-gated server for the Black Label Ai admin dashboard (Render free web service).
// The built site ships ENCRYPTED (site.enc, AES-256-GCM). The key (ADMIN_BUNDLE_KEY) lives only in a Render env var,
// so the public repo holds nothing readable. Nothing is served before login except the login page.
// Env: ADMIN_PASSWORD_HASH (scrypt$N$r$p$salt$hash, base64), ADMIN_SESSION_SECRET, ADMIN_BUNDLE_KEY (64 hex chars), PORT.
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { createDecipheriv, createHmac, scryptSync, timingSafeEqual } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const { ADMIN_PASSWORD_HASH, ADMIN_SESSION_SECRET, ADMIN_BUNDLE_KEY } = process.env;
if (!ADMIN_PASSWORD_HASH || !ADMIN_SESSION_SECRET || !ADMIN_BUNDLE_KEY) { console.error('missing gate env vars'); process.exit(1); }

// ---- decrypt the bundle into memory: iv(12) | tag(16) | ciphertext(gzip(JSON{path: base64}))
const files = new Map();
{
  const buf = readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'site.enc'));
  const d = createDecipheriv('aes-256-gcm', Buffer.from(ADMIN_BUNDLE_KEY, 'hex'), buf.subarray(0, 12));
  d.setAuthTag(buf.subarray(12, 28));
  const json = JSON.parse(gunzipSync(Buffer.concat([d.update(buf.subarray(28)), d.final()])).toString('utf8'));
  for (const [p, b64] of Object.entries(json)) files.set(p, Buffer.from(b64, 'base64'));
  console.log(`bundle decrypted: ${files.size} files`);
}

const MIME = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', mjs: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', json: 'application/json; charset=utf-8', webmanifest: 'application/manifest+json', svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', gif: 'image/gif', ico: 'image/x-icon', woff: 'font/woff', woff2: 'font/woff2', mp4: 'video/mp4', webm: 'video/webm', txt: 'text/plain; charset=utf-8', map: 'application/json' };
const SEC = { 'x-content-type-options': 'nosniff', 'referrer-policy': 'same-origin', 'x-robots-tag': 'noindex, nofollow', 'x-frame-options': 'SAMEORIGIN' };

// ---- password + session
function verifyPassword(pw) {
  try {
    const [, N, r, p, salt, hash] = ADMIN_PASSWORD_HASH.split('$');
    const want = Buffer.from(hash, 'base64');
    const got = scryptSync(pw, Buffer.from(salt, 'base64'), want.length, { N: +N, r: +r, p: +p, maxmem: 256 * 1024 * 1024 });
    return got.length === want.length && timingSafeEqual(got, want);
  } catch { return false; }
}
const sign = (v) => createHmac('sha256', ADMIN_SESSION_SECRET).update(v).digest('base64url');
const MAX_AGE = 30 * 24 * 3600;
const mkCookie = () => { const exp = Math.floor(Date.now() / 1000) + MAX_AGE; const v = `v1.${exp}`; return `${v}.${sign(v)}`; };
function authed(req) {
  const m = /(?:^|;\s*)bla_admin=([^;]+)/.exec(req.headers.cookie || '');
  if (!m) return false;
  const [v, exp, sig] = m[1].split('.');
  if (v !== 'v1' || !sig) return false;
  const want = sign(`v1.${exp}`);
  if (sig.length !== want.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(want))) return false;
  return Number(exp) > Date.now() / 1000;
}
const cookieAttrs = 'Path=/; HttpOnly; Secure; SameSite=Lax';

// ---- rate limit failed logins: 10 / 15 min per client, 40 / 15 min overall
const WINDOW = 15 * 60 * 1000; const fails = new Map(); let allFails = [];
const clientOf = (req) => (String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',').pop() || '').trim();
const recent = (a) => a.filter((t) => t > Date.now() - WINDOW);
const limited = (ip) => recent(fails.get(ip) || []).length >= 10 || (allFails = recent(allFails)).length >= 40;
const noteFail = (ip) => { fails.set(ip, [...recent(fails.get(ip) || []), Date.now()]); allFails.push(Date.now()); if (fails.size > 5000) fails.clear(); };

const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const loginPage = (next, msg) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Sign in</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0b12;color:#f4f1ea;font:16px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
form{width:min(340px,88vw);padding:28px 24px;border:1px solid #2a2a3a;border-radius:16px;background:#14141f}
h1{margin:0 0 18px;font-size:20px;letter-spacing:.04em}input,button{width:100%;padding:13px 14px;border-radius:10px;font:inherit}
input{border:1px solid #34344a;background:#0b0b12;color:inherit;margin-bottom:12px}button{border:0;background:#d4af37;color:#111;font-weight:700;cursor:pointer}
p{margin:0 0 12px;color:#ff8d8d;font-size:14px}</style></head><body><form method="post" action="/login"><h1>BLACK LABEL Ai · Admin</h1>${msg ? `<p>${esc(msg)}</p>` : ''}<input type="password" name="password" placeholder="Password" autocomplete="current-password" autofocus required><input type="hidden" name="next" value="${esc(next)}"><button type="submit">Sign in</button></form></body></html>`;
const safeNext = (n) => (typeof n === 'string' && /^\/(?!\/)[^\\\r\n]*$/.test(n) && !n.startsWith('/login') ? n : '/');

function send(res, status, body, headers = {}) {
  res.writeHead(status, { ...SEC, 'cache-control': 'no-store', ...headers });
  res.end(body);
}
const sendLogin = (res, status, next, msg) => send(res, status, loginPage(next, msg), { 'content-type': 'text/html; charset=utf-8' });
const readBody = (req) => new Promise((ok) => { let b = ''; req.on('data', (c) => { b += c; if (b.length > 4096) req.destroy(); }); req.on('end', () => ok(b)); req.on('error', () => ok('')); });

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const p = url.pathname;
    if (p === '/healthz') return send(res, 200, 'ok', { 'content-type': 'text/plain' });
    if (p === '/logout') return send(res, 302, '', { location: '/login', 'set-cookie': `bla_admin=; Max-Age=0; ${cookieAttrs}` });
    if (p === '/login') {
      if (req.method === 'POST') {
        const ip = clientOf(req);
        const form = new URLSearchParams(await readBody(req));
        const next = safeNext(form.get('next'));
        if (limited(ip)) return sendLogin(res, 429, next, 'Too many attempts. Try again in 15 minutes.');
        if (verifyPassword(form.get('password') || '')) {
          return send(res, 303, '', { location: next, 'set-cookie': `bla_admin=${mkCookie()}; Max-Age=${MAX_AGE}; ${cookieAttrs}` });
        }
        noteFail(ip);
        await new Promise((r) => setTimeout(r, 700));
        return sendLogin(res, 401, next, 'Wrong password.');
      }
      return authed(req) ? send(res, 302, '', { location: '/' }) : sendLogin(res, 200, '/');
    }
    if (!authed(req)) {
      const accept = req.headers.accept || '';
      const wantsPage = req.method === 'GET' && (accept.includes('text/html') || req.headers['sec-fetch-dest'] === 'document');
      return wantsPage ? sendLogin(res, 401, safeNext(p + url.search)) : send(res, 401, 'Unauthorized', { 'content-type': 'text/plain' });
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'Method not allowed');
    let rel = decodeURIComponent(p).replace(/^\/+/, '');
    if (rel.split('/').includes('..')) return send(res, 400, 'Bad request');
    let key = rel === '' ? 'index.html' : rel.endsWith('/') ? `${rel}index.html` : rel;
    if (!files.has(key) && files.has(`${key}/index.html`)) key = `${key}/index.html`;
    if (!files.has(key)) {
      if (/\.[a-z0-9]{1,6}$/i.test(key)) return send(res, 404, 'Not found', { 'content-type': 'text/plain' });
      key = 'index.html'; // SPA fallback
    }
    
/* Black Label Ai visual polish: presentation only; no data or betting logic changes */
const VISUAL_POLISH = `<style id="bla-visual-polish">
  :root { --bla-glass: rgba(22, 29, 44, .62); --bla-line: rgba(255,255,255,.18); }
  .mb-box, .player-card, .stat-card, .glass-card, [data-player-card] {
    background: var(--bla-glass) !important;
    border: 1px solid var(--bla-line);
    -webkit-backdrop-filter: blur(18px) saturate(1.2);
    backdrop-filter: blur(18px) saturate(1.2);
  }
  .mb-box-t, .player-name, .prop-label, .odds, .stat-value,
  .secondary-text, .mb-small { color: #e2e9f5; }
  .mb-tabbar, .bottom-nav, [data-bottom-nav] {
    background: rgba(10, 15, 29, .84) !important;
    border-color: rgba(255,255,255,.18) !important;
    -webkit-backdrop-filter: blur(18px) saturate(1.2);
    backdrop-filter: blur(18px) saturate(1.2);
  }
  .mb-tab, .bottom-nav a, .bottom-nav button, [data-bottom-nav] a {
    color: #d8e1f0;
  }
  .mb-tab.is-on, .bottom-nav .active, .bottom-nav [aria-current="page"] {
    color: #fff;
    background: rgba(139, 92, 246, .22);
  }
  .wh-backdrop, .modal-backdrop, [data-modal-backdrop] {
    background: rgba(2, 6, 23, .44) !important;
  }
  :where(button, a, input, select, textarea):focus-visible {
    outline: 2px solid #a78bfa;
    outline-offset: 2px;
  }

  /* Responsive/mobile and accessibility refinements */
  html { scroll-padding-bottom: calc(88px + env(safe-area-inset-bottom)); }
  body { min-width: 320px; }
  .mb-tabbar, .bottom-nav, [data-bottom-nav] { padding-bottom: max(6px, env(safe-area-inset-bottom)); }
  .mb-tab, .bottom-nav a, .bottom-nav button, [data-bottom-nav] a {
    min-height: 44px;
    -webkit-tap-highlight-color: transparent;
  }
  .wh-backdrop, .modal-backdrop, [data-modal-backdrop] {
    padding-top: max(12px, env(safe-area-inset-top));
    padding-bottom: max(12px, env(safe-area-inset-bottom));
  }
  .wh-sheet { max-height: min(88dvh, 760px); overscroll-behavior: contain; }
  @media (max-width: 600px) {
    .mb-box, .player-card, .stat-card, .glass-card, [data-player-card] { min-width: 0; }
    .mb-tab, .bottom-nav a, .bottom-nav button, [data-bottom-nav] a { font-size: 12px; }
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { scroll-behavior: auto !important; animation-duration: .01ms !important; animation-iteration-count: 1 !important; transition-duration: .01ms !important; }
  }
\n</style>`;

    const body = files.get(key);
    const ext = key.split('.').pop().toLowerCase();
    const isHtml = ext === 'html';
    const responseBody = isHtml ? Buffer.from(body.toString('utf8').replace(/<\/head>/i, `${VISUAL_POLISH}</head>`)) : body;
    res.writeHead(200, { ...SEC, 'content-type': MIME[ext] || 'application/octet-stream', 'content-length': responseBody.length, 'cache-control': isHtml || key === 'sw.js' ? 'private, no-cache' : 'private, max-age=3600' });
    res.end(req.method === 'HEAD' ? undefined : responseBody);
  } catch (e) { console.error('request error', e?.message); send(res, 500, 'Server error', { 'content-type': 'text/plain' }); }
}).listen(Number(process.env.PORT) || 10000, '0.0.0.0', () => console.log('admin gate listening'));
