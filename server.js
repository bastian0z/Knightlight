// Knightlight server for Render (or any Node.js host).
// Serves the game, runs online play at /ws, and — when DATABASE_URL is set — accounts, cloud saves,
// friends and admin tools. Security: strict CSP with script hashes, security headers, rate limits on
// every message type, per-IP connection caps, seat tokens for reconnecting, and audit-logged admin actions.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { createHub } from './hub.js';
import { createAccounts, AcctError, cleanWords } from './db.js';
import { createAnticheat } from './anticheat.js';
import { createPush } from './push.js';

const dir = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 8787;
const accounts = createAccounts(process.env.DATABASE_URL);
// someone is "looking" when one of their open apps says it's on screen (old apps that never say count as looking)
const isVisible = (uid) => socketsOf(uid).some((w) => w.__a && w.__a.vis !== false);
const push = accounts ? createPush({ accounts, isVisible }) : null;
const pushTo = (uid, kind, payload, opts) => { if (push) push.send(uid, kind, payload, opts); };
const preview = (msg) => msg.card ? ({ challenge: '♞ Challenge: ' + (msg.card.daily ? msg.card.daily + ' days per move' : msg.card.tc), position: '♟ Shared a position', game: '♟ Shared a game' }[msg.card.type] || 'Sent something') : String(msg.body || '');
// daily games: time-outs and "running out of time" reminders
if (accounts) setInterval(async () => {
  try {
    const r = await accounts.dailySweep();
    r.ended.forEach((g) => [g.white, g.black].forEach((uid) => {
      notifyUser(uid, { kind: 'daily', id: g.id, ended: true });
      if (g.result) { const won = (g.result === '1-0') === (uid === g.white); pushTo(uid, 'daily', { title: won ? 'You won on time' : 'You lost on time', body: 'Daily game', tag: 'daily' + g.id, url: '/?n=daily:' + g.id }, { always: true }); }
    }));
    r.remind.forEach((g) => pushTo(g.uid, 'daily', { title: 'Daily game: under 3 hours left', body: 'Make your move or you lose on time', tag: 'daily' + g.id, url: '/?n=daily:' + g.id }, { always: true }));
  } catch (e) { console.error('daily sweep', e.message); }
}, 5 * 60e3).unref();
const PAGE_FILE = path.join(path.dirname(fileURLToPath(import.meta.url)), 'index.html');
const anticheat = accounts ? createAnticheat({ accounts, pageFile: PAGE_FILE, onCase: () => { for (const w of wss.clients) if (w.__a && adminRole(w.__a) >= 2) send(w, { t: 'notify', kind: 'newcase' }); } }) : null;
console.log(accounts ? 'Accounts: on (database connected)' : 'Accounts: off — set DATABASE_URL to turn them on');

/* ---------------- the page: compressed once, cached with ETag, locked down with CSP ---------------- */
let PAGE = null;
function loadPage() {
  if (PAGE) return PAGE;
  const raw = fs.readFileSync(path.join(dir, 'index.html'));
  const html = raw.toString('utf8'), hashes = [];
  html.replace(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/gi, (all, attrs, body) => {
    if (attrs && /\bsrc=|application\/octet-stream/i.test(attrs)) return all;
    hashes.push("'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'");
    return all;
  });
  const csp = ["default-src 'none'", 'script-src ' + hashes.join(' ') + " 'wasm-unsafe-eval' blob:", "worker-src 'self' blob:", "connect-src 'self' https: wss: blob: data:",
    "img-src 'self' data: blob:", "style-src 'unsafe-inline'", 'font-src data:', 'media-src data: blob:', "manifest-src 'self'",
    "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'", "object-src 'none'"].join('; ');
  PAGE = { raw, gz: zlib.gzipSync(raw, { level: 9 }), br: zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 9, [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.length } }), etag: '"' + crypto.createHash('sha1').update(raw).digest('hex').slice(0, 20) + '"', csp };
  console.log('Page ready: ' + (raw.length / 1048576).toFixed(1) + ' MB, gzip ' + (PAGE.gz.length / 1048576).toFixed(1) + ' MB, brotli ' + (PAGE.br.length / 1048576).toFixed(1) + ' MB');
  return PAGE;
}
const ROUTES = /^\/(|index\.html|play|friends|me|admin|u\/\d{1,9}|g\/\d{1,12}|learn|settings)$/;
function secHeaders(req) {
  const h = {
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()', 'Cross-Origin-Opener-Policy': 'same-origin'
  };
  if (req.headers['x-forwarded-proto'] === 'https') h['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  return h;
}

/* ---------------- rate limits ---------------- */
const hits = new Map();
function limited(key, max, ms) {
  const now = Date.now(); let h = hits.get(key);
  if (!h || now - h.t > ms) { h = { n: 0, t: now }; hits.set(key, h); }
  return ++h.n > max;
}
setInterval(() => { const now = Date.now(); for (const [k, h] of hits) if (now - h.t > 3600e3) hits.delete(k); }, 300e3).unref();
const ipOf = (req) => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim().slice(0, 64);

const server = http.createServer((req, res) => {
  const ip = ipOf(req), base = secHeaders(req);
  if (limited('http:' + ip, 300, 60e3)) { res.writeHead(429, { ...base, 'Retry-After': '60' }); res.end('Too many requests'); return; }
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/health') { res.writeHead(200, { ...base, 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' }); res.end('ok'); return; }
  if (url.pathname === '/favicon.ico') { res.writeHead(204, base); res.end(); return; }
  const st = STATIC[url.pathname];
  if (st) { res.writeHead(200, { ...base, 'Content-Type': st[0], 'Cache-Control': st[2] || 'public, max-age=86400' }); res.end(req.method === 'HEAD' ? undefined : st[1]); return; }
  if (url.pathname === '/robots.txt') { res.writeHead(200, { ...base, 'Content-Type': 'text/plain' }); res.end('User-agent: *\nAllow: /\nDisallow: /u/\n'); return; }
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, { ...base, Allow: 'GET, HEAD' }); res.end(); return; }
  if (!ROUTES.test(url.pathname)) { res.writeHead(404, { ...base, 'Content-Type': 'text/plain' }); res.end('Not found'); return; }
  let P; try { P = loadPage(); } catch (e) { res.writeHead(500, base); res.end('index.html is missing'); return; }
  const h = { ...base, 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', ETag: P.etag, Vary: 'Accept-Encoding', 'Content-Security-Policy': P.csp };
  if (req.headers['if-none-match'] === P.etag) { res.writeHead(304, h); res.end(); return; }
  const ae = String(req.headers['accept-encoding'] || ''), body = /\bbr\b/.test(ae) ? P.br : /\bgzip\b/.test(ae) ? P.gz : P.raw;
  if (body !== P.raw) h['Content-Encoding'] = body === P.br ? 'br' : 'gzip';
  h['Content-Length'] = body.length;
  res.writeHead(200, h); res.end(req.method === 'HEAD' ? undefined : body);
});

/* ---------------- install as an app: manifest, icons, offline service worker ---------------- */
const MANIFEST = JSON.stringify({
  name: 'Knightlight', short_name: 'Knightlight', description: 'Play, learn and understand chess.',
  start_url: '/', scope: '/', display: 'standalone', orientation: 'any', background_color: '#000000', theme_color: '#000000',
  icons: [{ src: '/icon-192.png', sizes: '192x192', type: 'image/png' }, { src: '/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any maskable' }]
});
// network first (so updates arrive straight away), the last good copy when offline
const SW = `const C = 'kl-3';
self.addEventListener('install', (e) => { self.skipWaiting(); e.waitUntil(caches.open(C).then((c) => c.add('/')).catch(() => {})); });
self.addEventListener('activate', (e) => e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== C).map((k) => caches.delete(k)))).then(() => self.clients.claim())));
// open instantly from the saved copy, then fetch the newest page in the background and say when there's a new version
let updated = false;
self.addEventListener('message', (e) => { if (e.data && e.data.t === 'kl-check' && updated && e.source) e.source.postMessage({ t: 'kl-update' }); });
async function refresh(cached) {
  try {
    const res = await fetch('/', { cache: 'no-cache' });
    if (!res.ok) return;
    const et = res.headers.get('ETag'), old = cached && cached.headers.get('ETag');
    await (await caches.open(C)).put('/', res.clone());
    if (cached && et && old && et !== old) { updated = true; (await self.clients.matchAll({ type: 'window' })).forEach((w) => w.postMessage({ t: 'kl-update' })); }
  } catch (e) { }
}
self.addEventListener('fetch', (e) => {
  const r = e.request; if (r.method !== 'GET') return;
  const u = new URL(r.url); if (u.origin !== location.origin) return;
  if (r.mode === 'navigate') {
    e.respondWith(caches.open(C).then((c) => c.match('/')).then((m) => {
      if (m) { e.waitUntil(refresh(m)); return m; }
      return fetch(r).then((res) => { if (res.ok) { const cp = res.clone(); caches.open(C).then((c) => c.put('/', cp)); } return res; });
    }).catch(() => caches.match('/')));
  } else if (['/icon-192.png', '/icon-512.png', '/apple-touch-icon.png', '/manifest.webmanifest'].includes(u.pathname)) {
    e.respondWith(caches.match(r).then((m) => m || fetch(r).then((res) => { const cp = res.clone(); caches.open(C).then((c) => c.put(r, cp)); return res; })));
  }
});
// push notifications: shown even when Knightlight is closed; tapping one opens the right place
self.addEventListener('push', (e) => {
  let d = {}; try { d = e.data ? e.data.json() : {}; } catch (x) { d = { title: 'Knightlight', body: e.data ? e.data.text() : '' }; }
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((ws) => {
    // the app is open and on screen: it shows its own alert, so skip the system one
    if (ws.some((w) => w.visibilityState === 'visible' && w.focused)) return;
    return self.registration.showNotification(d.title || 'Knightlight', { body: d.body || '', tag: d.tag || undefined, renotify: !!d.tag, icon: '/icon-192.png', badge: '/icon-192.png', data: { url: d.url || '/' }, vibrate: d.kind === 'move' || d.kind === 'challenge' ? [60, 40, 60] : [40] });
  }));
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || '/';
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((ws) => {
    const w = ws.find((x) => new URL(x.url).origin === location.origin);
    if (w) { w.postMessage({ t: 'kl-open', url }); return w.focus(); }
    return self.clients.openWindow(url);
  }));
});
self.addEventListener('pushsubscriptionchange', (e) => {
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((ws) => ws.forEach((w) => w.postMessage({ t: 'kl-resub' }))));
});`;
const ICON192 = Buffer.from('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', 'base64');
const ICON512 = Buffer.from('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', 'base64');
const ICON180 = Buffer.from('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', 'base64');
const STATIC = {
  '/manifest.webmanifest': ['application/manifest+json', MANIFEST],
  '/sw.js': ['text/javascript; charset=utf-8', SW, 'no-cache'],
  '/icon-192.png': ['image/png', ICON192], '/icon-512.png': ['image/png', ICON512], '/apple-touch-icon.png': ['image/png', ICON180]
};

/* ---------------- websockets ---------------- */
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 256 * 1024 });
const send = (ws, o) => { if (ws.readyState === 1) ws.send(typeof o === 'string' ? o : JSON.stringify(o)); };
let maint = null, announce = null; // admin switches (in memory)
const hub = createHub({
  needAuth: !!accounts,
  all: () => [...wss.clients].filter((w) => w.readyState === 1),
  att: (ws) => ws.__a || null,
  save: (ws, a) => { ws.__a = a; },
  close: (ws) => { try { ws.terminate(); } catch (e) { } },
  maintenance: () => maint,
  filter: cleanWords,
  // "your move" push when the opponent has put the app away during a live game
  onMove: (toUid, fromUser, room) => pushTo(toUid, 'move', { title: 'Your move', body: fromUser.name + ' moved', tag: 'move' + room, url: '/?n=game' }),
  muted: (a) => (a.user && a.user.mutedUntil > Date.now() ? a.user.mutedUntil : 0),
  onResult: async (g) => {
    if (!accounts) return {};
    const r = await accounts.recordGame(g);
    // fair-play screen (runs in the background; staff review anything it finds)
    try {
      let ratings = r.speed ? { white: r.white.old, black: r.black.old } : null;
      if (!ratings) { const rows = await accounts.ratingsFor([g.white, g.black]); const rt = (id) => { const u = rows.find((x) => x.id === id); return u ? u.r_blitz : null; }; ratings = { white: rt(g.white), black: rt(g.black) }; }
      if (anticheat) anticheat.afterGame({ gameId: r.gameId, white: g.white, black: g.black, score: g.score, plies: g.plies, moves: g.moves, times: g.times, sig: g.sig, ratings });
    } catch (e) { console.error('anticheat screen', e.message); }
    // let other open tabs of both players know their rating changed
    if (r.speed) [r.white, r.black].forEach((p) => notifyUser(p.id, { kind: 'rating', speed: r.speed, r: p.new, delta: p.new - p.old }));
    return r;
  },
  send
});

// who is online: user id -> sockets
const presence = new Map(), perIp = new Map();
// chat events go to every open app of every member; pushes go to members who aren't looking and haven't muted the chat
function chatEvt(members, except, o) { (members || []).forEach((x) => socketsOf(x.uid).forEach((w) => { if (w !== except) send(w, { t: 'notify', ...o }); })); }
function chatOut(a, ws, conv, r) {
  chatEvt(r.members, ws, { kind: 'msg', conv, msg: r.msg });
  const now = Date.now(), title = r.kind === 'group' ? (r.name || 'Group') : a.user.name, body = (r.kind === 'group' ? a.user.name + ': ' : '') + preview(r.msg);
  r.members.forEach((x) => {
    if (x.uid === a.user.id || x.hidden) return;
    const muted = x.muted_until && (x.muted_until === Infinity || +new Date(x.muted_until) > now);
    if (!muted) pushTo(x.uid, 'msg', { title: x.request ? 'Message request from ' + a.user.name : title, body, tag: 'conv' + conv, url: '/?n=chat:' + conv });
    accounts.counts(x.uid).then((c) => notifyUser(x.uid, { kind: 'counts', ...c })).catch(() => { });
  });
}
function socketsOf(uid) { return [...(presence.get(uid) || [])].filter((w) => w.readyState === 1); }
function notifyUser(uid, o) { socketsOf(uid).forEach((w) => send(w, { t: 'notify', ...o })); }
// notifications that should still be there later go into the inbox too
function storeNotif(uid, kind, data) {
  if (!accounts) return;
  accounts.notify(uid, kind, data).then(() => accounts.counts(uid)).then((c) => notifyUser(uid, { kind: 'counts', ...c })).catch(() => { });
}
async function pushPresence(uid, st, only) {
  if (!accounts) return;
  if (only) { notifyUser(only, { kind: 'presence', id: uid, st, gone: true }); return; }
  try { (await accounts.friendIds(uid)).forEach((f) => notifyUser(f, { kind: 'presence', id: uid, st })); } catch (e) { }
}
function attachUser(ws, user) {
  const a = ws.__a; if (a.user && a.user.id !== user.id) detachUser(ws);
  if (accounts) accounts.seen(user.id);
  a.user = user; a.name = user.name;
  let set = presence.get(user.id); const first = !set || !socketsOf(user.id).length;
  if (!set) presence.set(user.id, (set = new Set()));
  set.add(ws);
  if (first) pushPresence(user.id, 'online');
}
function detachUser(ws) {
  const a = ws.__a; if (!a || !a.user) return;
  const uid = a.user.id, set = presence.get(uid);
  if (set) { set.delete(ws); if (!socketsOf(uid).length) { presence.delete(uid); pushPresence(uid, null); } }
  a.user = null; a.token = null;
}
function kickUser(uid, msg) {
  socketsOf(uid).forEach((w) => { send(w, { t: 'notify', kind: 'kicked', msg: msg || 'You were signed out.' }); detachUser(w); setTimeout(() => { try { w.close(4001, 'kicked'); } catch (e) { } }, 200); });
}

// per-message-type limits: [max, window ms, counted per 'ip' | 'user' | 'ws']
const LIMITS = {
  punishments: [30, 60e3, 'ip'], appeal: [6, 3600e3, 'ip'],
  pushkey: [30, 60e3, 'ip'], pushsub: [20, 3600e3, 'user'], pushunsub: [20, 3600e3, 'ip'], pushprefs: [60, 600e3, 'user'], vis: [240, 60e3, 'user'], privacy: [30, 600e3, 'user'],
  convs: [60, 60e3, 'user'], conv: [120, 60e3, 'user'], dmopen: [40, 60e3, 'user'], send: [40, 60e3, 'user'], msgedit: [30, 60e3, 'user'], msgdel: [30, 60e3, 'user'],
  react: [60, 60e3, 'user'], read: [240, 60e3, 'user'], typing: [120, 60e3, 'user'], groupnew: [10, 3600e3, 'user'], groupedit: [40, 600e3, 'user'], mute: [40, 600e3, 'user'],
  request: [40, 600e3, 'user'], hideconv: [40, 600e3, 'user'],
  dailynew: [20, 3600e3, 'user'], dailyanswer: [40, 600e3, 'user'], dailylist: [60, 60e3, 'user'], dailyget: [120, 60e3, 'user'], dailymove: [60, 60e3, 'user'], dailyact: [30, 600e3, 'user'],
  signup: [10, 3600e3, 'ip'], login: [30, 600e3, 'ip'], auth: [60, 600e3, 'ip'], recover: [6, 3600e3, 'ip'],
  logout: [30, 600e3, 'ws'], sync: [30, 60e3, 'user'], passwd: [10, 3600e3, 'user'], delacct: [10, 3600e3, 'user'], mkrec: [5, 3600e3, 'user'],
  sessions: [30, 600e3, 'user'], revoke: [30, 600e3, 'user'], bio: [20, 3600e3, 'user'],
  profile: [60, 60e3, 'ws'], search: [40, 60e3, 'ws'], friends: [30, 60e3, 'ws'], friend: [60, 3600e3, 'user'],
  invite: [15, 300e3, 'user'], invresp: [30, 300e3, 'user'], admin: [300, 600e3, 'user'],
  dm: [30, 60e3, 'user'], badgeshow: [30, 600e3, 'user'], ratinghist: [30, 60e3, 'user'],
  clubs: [40, 60e3, 'user'], club: [60, 60e3, 'user'], clubcreate: [5, 3600e3, 'user'], clubjoin: [20, 3600e3, 'user'], clubleave: [20, 3600e3, 'user'],
  clubmanage: [60, 600e3, 'user'], clubsay: [20, 60e3, 'user'], clubinvite: [30, 3600e3, 'user'], dmhist: [60, 60e3, 'user'], block: [30, 3600e3, 'user'], blocks: [30, 60e3, 'user'],
  report: [10, 3600e3, 'user'], avatar: [30, 3600e3, 'user'], rename: [6, 3600e3, 'user'], twofa: [20, 600e3, 'user'], game: [60, 60e3, 'ws'], recent: [30, 60e3, 'user'], notifs: [30, 60e3, 'user'], notifseen: [30, 60e3, 'user'], counts: [30, 60e3, 'user'], leaders: [40, 60e3, 'ws']
};
const ACCT = new Set(Object.keys(LIMITS));
const AUTHLESS = new Set(['signup', 'login', 'auth', 'recover', 'profile', 'leaders', 'game', 'punishments', 'appeal', 'pushkey', 'pushunsub']);
// admin powers only count once two-factor sign-in is on
// staff powers (moderators and admins) only count once two-factor sign-in is on
const adminRole = (a) => (a.user && a.user.role >= 1 && a.user.twofa ? 2 : 0);

async function onAccount(ws, m) {
  const a = ws.__a, reply = (o) => send(ws, { t: 'acct', op: m.t, rid: m.rid, ...o });
  if (!accounts) return reply({ ok: false, err: 'Accounts are not set up on this server' });
  if (!AUTHLESS.has(m.t) && !a.user) return reply({ ok: false, code: 'auth', err: 'Sign in first' });
  const [max, win, kind] = LIMITS[m.t];
  const key = m.t + ':' + (kind === 'ip' ? ws.__ip : kind === 'user' && a.user ? 'u' + a.user.id : 'w' + a.sid);
  if (limited(key, max, win)) return reply({ ok: false, code: 'rate', err: 'You\'re doing that too often. Wait a moment and try again.' });
  try {
    switch (m.t) {
      case 'signup': case 'login': case 'auth': case 'recover': {
        if (m.t === 'login' && limited('login:' + ws.__ip + ':' + String(m.name).toLowerCase().slice(0, 16), 8, 600e3)) return reply({ ok: false, code: 'rate', err: 'Too many tries for this account. Wait 10 minutes.' });
        const r = m.t === 'signup' ? await accounts.signup(m.name, m.pass, ws.__ua) : m.t === 'login' ? await accounts.login(m.name, m.pass, ws.__ua, m.code)
          : m.t === 'recover' ? await accounts.recover(m.name, m.code, m.pass, ws.__ua) : await accounts.resume(m.token);
        a.token = r.token || m.token; attachUser(ws, r.user);
        let counts = null, ratings = null; try { counts = await accounts.counts(r.user.id); ratings = await accounts.ratings(r.user.id); } catch (e) { }
        return reply({ ok: true, id: r.user.id, name: r.user.name, role: r.user.role, token: r.token, data: r.data, ver: r.ver, counts, ratings, mutedUntil: r.user.mutedUntil || 0,
          twofa: r.user.twofa, av: r.user.av, prevName: r.user.prevName, nameChanged: r.user.nameChanged });
      }
      case 'logout': await accounts.logout(a.token); detachUser(ws); return reply({ ok: true });
      // punishments and appeals: signed-in players, or suspended players with the appeal pass they got at sign-in
      case 'punishments': case 'appeal': {
        const uid = a.user ? a.user.id : accounts.appealUid(m.appeal);
        if (!uid) return reply({ ok: false, code: 'auth', err: 'Sign in again to see this' });
        if (m.t === 'punishments') return reply({ ok: true, list: await accounts.punishmentsOf(uid, false) });
        await accounts.appeal(uid, m.pid, m.body);
        for (const w of wss.clients) if (w.__a && adminRole(w.__a) >= 2) send(w, { t: 'notify', kind: 'newappeal' });
        return reply({ ok: true });
      }
      case 'sync': {
        const r = await accounts.save(a.user.id, m.ver, m.data, m.sum);
        return reply(r.conflict ? { ok: false, conflict: true, data: r.data, ver: r.ver } : { ok: true, ver: r.ver });
      }
      case 'passwd': {
        await accounts.passwd(a.user.id, m.old, m.pass, a.token);
        socketsOf(a.user.id).forEach((w) => { if (w !== ws && w.__a.token !== a.token) { send(w, { t: 'notify', kind: 'kicked', msg: 'Your password was changed. Please sign in again.' }); detachUser(w); } });
        return reply({ ok: true });
      }
      case 'delacct': { const uid = a.user.id; await accounts.remove(uid, m.pass); reply({ ok: true }); kickUser(uid, 'This account was deleted.'); return; }
      case 'mkrec': return reply({ ok: true, code: await accounts.makeRecovery(a.user.id, m.pass) });
      case 'sessions': return reply({ ok: true, list: await accounts.sessions(a.user.id, a.token), recovery: await accounts.hasRecovery(a.user.id) });
      case 'revoke': await accounts.revoke(a.user.id, String(m.sid || ''), a.token); return reply({ ok: true });
      case 'bio': return reply({ ok: true, bio: await accounts.setBio(a.user.id, m.bio) });
      case 'profile': {
        const p = await accounts.profile(m.id, a.user ? a.user.id : 0, adminRole(a));
        p.st = hub.statusOf(p.id);
        return reply({ ok: true, profile: p });
      }
      case 'search': {
        const list = await accounts.search(m.q, adminRole(a));
        return reply({ ok: true, list: list.map((u) => ({ ...u, st: hub.statusOf(u.id) })) });
      }
      case 'friends': {
        const f = await accounts.friends(a.user.id);
        const unread = await accounts.dmUnread(a.user.id);
        f.friends.forEach((u) => { u.st = hub.statusOf(u.id); u.unread = unread[u.id] || 0; if (u.st === 'playing') u.room = hub.roomOf(u.id); });
        f.friends.sort((x, y) => ((y.st ? 1 : 0) - (x.st ? 1 : 0)) || x.name.localeCompare(y.name));
        return reply({ ok: true, ...f });
      }
      case 'friend': {
        const r = await accounts.friendOp(a.user.id, String(m.op), m.id);
        const from = { id: a.user.id, name: a.user.name };
        if (r.notify === 'request') { notifyUser(m.id | 0, { kind: 'friendreq', from }); storeNotif(m.id | 0, 'friendreq', { from }); pushTo(m.id | 0, 'friend', { title: 'Friend request', body: a.user.name + ' wants to be friends', tag: 'fr' + a.user.id, url: '/?n=friends' }); }
        if (r.notify === 'accepted') { notifyUser(m.id | 0, { kind: 'friendacc', from }); storeNotif(m.id | 0, 'friendacc', { from }); }
        return reply({ ok: true, state: r.state, st: r.state === 'friends' ? hub.statusOf(m.id | 0) : null });
      }
      case 'invite': { // challenge a friend to the private game you're hosting
        const room = hub.hostingRoom(ws), to = m.to | 0;
        if (!room) return reply({ ok: false, err: 'Create a game first' });
        if (!(await accounts.areFriends(a.user.id, to)) || (await accounts.blockedEither(a.user.id, to))) return reply({ ok: false, err: 'You can only challenge friends' });
        if (!socketsOf(to).length && !(push && (await accounts.pushTargets(to)).length)) return reply({ ok: false, err: 'Your friend is offline' });
        const tc = String(m.tc || '').replace(/[^0-9+.a-z]/g, '').slice(0, 9), from = { id: a.user.id, name: a.user.name, av: a.user.av || null };
        const color = ['w', 'b', 'r'].includes(m.color) ? m.color : 'r'; // the colour the friend will play
        notifyUser(to, { kind: 'challenge', from, room, tc, color });
        storeNotif(to, 'challenge', { from, tc, color, room });
        pushTo(to, 'challenge', { title: a.user.name + ' challenged you', body: (tc && tc !== 'none' ? tc.replace('+', ' min + ') + ' s' : 'No clock') + ' · tap to play', tag: 'chal' + a.user.id, url: '/?n=challenges' });
        return reply({ ok: true, offline: !socketsOf(to).length });
      }
      case 'invresp': { if (!m.yes) notifyUser(m.to | 0, { kind: 'declined', from: { id: a.user.id, name: a.user.name } }); return reply({ ok: true }); }
      case 'dmhist': { // older apps: plain history with one friend
        const c = await accounts.dmOpen(a.user.id, m.with | 0), h = await accounts.history(a.user.id, c.id, m.before | 0);
        reply({ ok: true, with: m.with | 0, list: h.msgs.filter((x) => !x.sys && x.body).map((x) => ({ id: x.id, from: x.from && x.from.id, body: x.body, at: x.at })) });
        if (h.msgs.length) await accounts.readUpTo(a.user.id, c.id, h.msgs[h.msgs.length - 1].id);
        return;
      }
      case 'block': {
        const r = await accounts.block(a.user.id, m.id | 0, !!m.on);
        if (r.blocked) pushPresence(a.user.id, null, m.id | 0);
        return reply({ ok: true, ...r });
      }
      case 'blocks': return reply({ ok: true, list: await accounts.blocks(a.user.id) });
      case 'report': {
        const r = await accounts.report(a.user.id, m.id | 0, String(m.reason || ''), m.note, m.context);
        if (!r.dup) for (const w of wss.clients) if (w.__a && adminRole(w.__a) >= 2) send(w, { t: 'notify', kind: 'newreport' });
        if (!r.dup && m.reason === 'cheat' && anticheat) anticheat.onReport(a.user.id, m.id | 0).catch(() => { });
        return reply({ ok: true, dup: !!r.dup });
      }
      case 'notifs': return reply({ ok: true, list: await accounts.notifs(a.user.id) });
      case 'notifseen': await accounts.notifSeen(a.user.id); return reply({ ok: true, counts: await accounts.counts(a.user.id) });
      case 'counts': {
        const f = await accounts.dmUnread(a.user.id);
        return reply({ ok: true, ...(await accounts.counts(a.user.id)), byFriend: f });
      }
      case 'leaders': {
        const speed = ['bullet', 'blitz', 'rapid', 'classical'].includes(m.speed) ? m.speed : 'blitz';
        return reply({ ok: true, speed, list: await accounts.leaders(speed, a.user ? a.user.id : 0, !!m.friends && !!a.user) });
      }
      case 'badgeshow': return reply({ ok: true, show: await accounts.setShow(a.user.id, m.show) });
      case 'ratinghist': return reply({ ok: true, list: await accounts.ratingHistory(a.user.id) });
      case 'clubs': return reply({ ok: true, ...(await accounts.clubsFor(a.user.id, m.q)) });
      case 'club': return reply({ ok: true, club: await accounts.club(a.user.id, m.id, adminRole(a)) });
      case 'clubcreate': return reply({ ok: true, ...(await accounts.clubCreate(a.user.id, m.name, m.about, m.open)) });
      case 'clubjoin': {
        const inv = (a.clubInvites || []).includes(m.id | 0);
        return reply(await accounts.clubJoin(a.user.id, m.id, inv || (await accounts.hasClubInvite(a.user.id, m.id | 0))));
      }
      case 'clubleave': return reply(await accounts.clubLeave(a.user.id, m.id));
      case 'clubmanage': return reply(await accounts.clubManage(a.user.id, m.id, { op: String(m.op || ''), uid: m.uid, about: m.about, open: m.open }, adminRole(a) >= 2));
      case 'clubinvite': {
        const role = await accounts.clubRole(a.user.id, m.id); if (role === null) return reply({ ok: false, err: 'Join the club first' });
        if (!(await accounts.areFriends(a.user.id, m.to | 0))) return reply({ ok: false, err: 'You can only invite friends' });
        const c = await accounts.club(a.user.id, m.id, 0), from = { id: a.user.id, name: a.user.name, av: a.user.av || null };
        await accounts.addClubInvite(m.to | 0, c.id);
        notifyUser(m.to | 0, { kind: 'clubinvite', from, club: { id: c.id, name: c.name } }); storeNotif(m.to | 0, 'clubinvite', { from, club: { id: c.id, name: c.name } });
        return reply({ ok: true });
      }
      case 'clubsay': {
        const r = await accounts.clubSay(a.user.id, m.id, m.body);
        r.members.forEach((uid) => socketsOf(uid).forEach((w) => { if (w !== ws) send(w, { t: 'notify', kind: 'clubmsg', club: m.id | 0, msg: r.msg }); }));
        r.members.forEach((uid) => { if (uid !== a.user.id) pushTo(uid, 'club', { title: 'Club chat', body: a.user.name + ': ' + r.msg.body, tag: 'club' + (m.id | 0), url: '/?n=club:' + (m.id | 0) }); });
        return reply({ ok: true, msg: r.msg });
      }

      /* ---------- chats (direct messages and groups) ---------- */
      case 'convs': { const c = await accounts.counts(a.user.id); return reply({ ok: true, list: await accounts.convs(a.user.id), requests: c.requests }); }
      case 'conv': return reply({ ok: true, conv: await accounts.history(a.user.id, m.id | 0, m.before | 0) });
      case 'dmopen': return reply({ ok: true, ...(await accounts.dmOpen(a.user.id, m.to | 0)) });
      case 'dm': { // older apps: send straight to a friend
        const c = await accounts.dmOpen(a.user.id, m.to | 0), r = await accounts.send(a.user.id, c.id, m.body);
        chatOut(a, ws, c.id, r); return reply({ ok: true, msg: { id: r.msg.id, at: r.msg.at, body: r.msg.body, from: a.user.id, to: m.to | 0 } });
      }
      case 'send': {
        const r = await accounts.send(a.user.id, m.conv | 0, m.body, m.card, m.reply | 0);
        chatOut(a, ws, m.conv | 0, r);
        return reply({ ok: true, msg: r.msg });
      }
      case 'msgedit': { const r = await accounts.editMsg(a.user.id, m.id | 0, m.body); chatEvt(r.members, ws, { kind: 'msgedit', conv: r.conv, id: r.id, body: r.body }); return reply({ ok: true, body: r.body }); }
      case 'msgdel': { const r = await accounts.deleteMsg(a.user.id, m.id | 0); chatEvt(r.members, ws, { kind: 'msgdel', conv: r.conv, id: r.id }); return reply({ ok: true }); }
      case 'react': { const r = await accounts.react(a.user.id, m.id | 0, String(m.emoji || '')); chatEvt(r.members, null, { kind: 'msgreact', conv: r.conv, id: r.id, reactions: r.reactions }); return reply({ ok: true, reactions: r.reactions }); }
      case 'read': {
        const r = await accounts.readUpTo(a.user.id, m.conv | 0, m.upto | 0);
        chatEvt(r.members.filter((x) => x.uid !== a.user.id), null, { kind: 'msgread', conv: r.conv, uid: a.user.id, upto: r.upto });
        const c = await accounts.counts(a.user.id); notifyUser(a.user.id, { kind: 'counts', ...c });
        return reply({ ok: true });
      }
      case 'typing': {
        const mem = await accounts.member(a.user.id, m.conv | 0).catch(() => null); if (!mem) return reply({ ok: false });
        chatEvt((await accounts.convMembers(m.conv | 0)).filter((x) => x.uid !== a.user.id), null, { kind: 'typing', conv: m.conv | 0, uid: a.user.id, name: a.user.name });
        return reply({ ok: true });
      }
      case 'groupnew': { const r = await accounts.groupNew(a.user.id, m.name, m.members); chatEvt(r.members, null, { kind: 'convupd', conv: r.id }); return reply({ ok: true, id: r.id }); }
      case 'groupedit': { const r = await accounts.groupEdit(a.user.id, m.conv | 0, { op: String(m.op || ''), name: m.name, uid: m.uid }); chatEvt(r.members, null, { kind: 'convupd', conv: r.conv }); return reply({ ok: true }); }
      case 'mute': return reply(await accounts.muteConv(a.user.id, m.conv | 0, m.hours));
      case 'request': { const r = await accounts.requestAnswer(a.user.id, m.conv | 0, !!m.accept); const c = await accounts.counts(a.user.id); notifyUser(a.user.id, { kind: 'counts', ...c }); return reply(r); }
      case 'hideconv': return reply(await accounts.hideConv(a.user.id, m.conv | 0));
      case 'privacy': return reply(m.set ? await accounts.setPrivacy(a.user.id, String(m.set)) : { ok: true, ...(await accounts.privacyOf(a.user.id)) });

      /* ---------- daily games ---------- */
      case 'dailynew': {
        const g = await accounts.dailyNew(a.user.id, m.to | 0, m.days | 0, m.color), to = m.to | 0;
        notifyUser(to, { kind: 'daily', id: g.id, invite: true, from: { id: a.user.id, name: a.user.name } });
        storeNotif(to, 'daily', { from: { id: a.user.id, name: a.user.name, av: a.user.av || null }, days: g.days, id: g.id });
        pushTo(to, 'challenge', { title: a.user.name + ' wants a daily game', body: g.days + (g.days === 1 ? ' day' : ' days') + ' per move · tap to answer', tag: 'daily' + g.id, url: '/?n=daily:' + g.id });
        return reply({ ok: true, game: g });
      }
      case 'dailyanswer': {
        const r = await accounts.dailyAnswer(a.user.id, m.id | 0, !!m.accept);
        notifyUser(r.other, { kind: 'daily', id: r.game.id, from: { id: a.user.id, name: a.user.name }, accepted: !!m.accept });
        if (m.accept) pushTo(r.other, 'daily', { title: a.user.name + ' accepted your daily game', body: r.game.turn === 'w' && r.game.white.id === r.other ? 'Your move' : 'Their move first', tag: 'daily' + r.game.id, url: '/?n=daily:' + r.game.id });
        return reply({ ok: true, game: r.game });
      }
      case 'dailylist': return reply({ ok: true, list: await accounts.dailyList(a.user.id) });
      case 'dailyget': return reply({ ok: true, game: await accounts.dailyGet(a.user.id, m.id | 0) });
      case 'dailymove': {
        const r = await accounts.dailyMove(a.user.id, m.id | 0, m.uci);
        notifyUser(r.other, { kind: 'daily', id: r.game.id, move: r.game.last, from: { id: a.user.id, name: a.user.name } });
        pushTo(r.other, 'daily', r.over ? { title: 'Daily game over', body: 'vs ' + a.user.name + ' · ' + r.game.reason, tag: 'daily' + r.game.id, url: '/?n=daily:' + r.game.id }
          : { title: 'Your move vs ' + a.user.name, body: 'Daily game · ' + r.game.days + (r.game.days === 1 ? ' day' : ' days') + ' to reply', tag: 'daily' + r.game.id, url: '/?n=daily:' + r.game.id });
        return reply({ ok: true, game: r.game });
      }
      case 'dailyact': {
        const act = String(m.act || ''), r = await accounts.dailyAct(a.user.id, m.id | 0, act);
        notifyUser(r.other, { kind: 'daily', id: r.game.id, act, from: { id: a.user.id, name: a.user.name } });
        if (act === 'resign') pushTo(r.other, 'daily', { title: a.user.name + ' resigned', body: 'You won the daily game', tag: 'daily' + r.game.id, url: '/?n=daily:' + r.game.id });
        if (act === 'draw') pushTo(r.other, 'daily', { title: r.game.status === 'done' ? 'Draw agreed' : a.user.name + ' offers a draw', body: 'Daily game', tag: 'daily' + r.game.id, url: '/?n=daily:' + r.game.id });
        return reply({ ok: true, game: r.game });
      }

      /* ---------- push notifications ---------- */
      case 'pushkey': return reply(push ? { ok: true, key: await push.publicKey() } : { ok: false, err: 'Notifications aren\'t set up on this server' });
      case 'pushsub': return reply(await accounts.pushSub(a.user.id, m.sub));
      case 'pushunsub': return reply(await accounts.pushUnsub(m.endpoint));
      case 'pushprefs': return reply(m.prefs ? await accounts.setPushPrefs(a.user.id, m.prefs) : { ok: true, prefs: (await accounts.privacyOf(a.user.id)).push });
      case 'vis': { a.vis = m.v !== false; return reply({ ok: true });
      }
      case 'avatar': {
        const av = await accounts.setAvatar(a.user.id, m.av);
        socketsOf(a.user.id).forEach((w) => { if (w.__a.user) w.__a.user.av = av === 'i:0' ? null : av; });
        return reply({ ok: true, av });
      }
      case 'rename': {
        const r = await accounts.rename(a.user.id, String(m.name || ''));
        socketsOf(a.user.id).forEach((w) => { if (w.__a.user) { w.__a.user.name = r.name; w.__a.name = r.name; } if (w !== ws) send(w, { t: 'notify', kind: 'renamed', name: r.name }); });
        return reply({ ok: true, name: r.name, prevName: r.old || null });
      }
      case 'twofa': {
        const r = await accounts.twofa(a.user.id, { op: String(m.op || ''), pass: m.pass, code: m.code });
        if (r.on !== undefined) socketsOf(a.user.id).forEach((w) => { if (w.__a.user) w.__a.user.twofa = r.on; });
        return reply({ ok: true, ...r });
      }
      case 'game': return reply({ ok: true, game: await accounts.game(m.id) });
      case 'recent': {
        const list = await accounts.recent(a.user.id);
        list.forEach((u) => { if (u.friend) u.st = hub.statusOf(u.id); });
        return reply({ ok: true, list });
      }
      case 'admin': return reply(await adminOp(ws, a, m));
    }
  } catch (e) {
    if (e instanceof AcctError) { if (e.code === 'banned' || e.code === 'expired') detachUser(ws); return reply({ ok: false, code: e.code, err: e.message, ...(e.appeal ? { appeal: e.appeal, until: e.until, reason: e.reason } : {}) }); }
    console.error('account error', m.t, e.message);
    return reply({ ok: false, err: 'Database unavailable, try again soon' });
  }
}

async function adminOp(ws, a, m) {
  const st = await accounts.adminState(a.user.id);
  if (!st.admin) return { ok: false, code: 'forbidden', err: 'Staff only' };
  if (!st.twofa) return { ok: false, code: 'need2fa', err: 'Turn on two-factor sign-in to use staff tools' };
  const op = String(m.op || '');
  if (st.role < 2 && ['live', 'announce', 'maint', 'closeroom'].includes(op) && op !== 'live') return { ok: false, code: 'forbidden', err: 'Only admins can do that' };
  switch (op) {
    case 'live': {
      const users = new Set(); let sockets = 0;
      for (const w of wss.clients) { if (w.readyState !== 1) continue; sockets++; if (w.__a && w.__a.user) users.add(w.__a.user.id); }
      const rooms = hub.rooms();
      return { ok: true, live: { sockets, users: users.size, rooms: rooms.length, playing: rooms.filter((r) => r.hostOn && r.guestOn).length, lobby: hub.lobbyCount(), maint, announce: announce && announce.until > Date.now() ? announce : null, uptime: Math.round(process.uptime()), mem: Math.round(process.memoryUsage().rss / 1048576) }, rooms };
    }
    case 'announce': {
      const text = String(m.text || '').replace(/[\u0000-\u001f<>]/g, ' ').trim().slice(0, 200);
      announce = text ? { text, until: Date.now() + Math.min(1440, Math.max(1, +m.minutes || 60)) * 60e3 } : null;
      if (text) for (const w of wss.clients) send(w, { t: 'notify', kind: 'announce', text });
      await accounts.admin(a.user.id, { op: 'log', action: text ? 'announce' : 'clear-announce', detail: text });
      return { ok: true };
    }
    case 'maint': {
      maint = m.on ? 'New online games are paused for maintenance. Try again soon.' : null;
      await accounts.admin(a.user.id, { op: 'log', action: m.on ? 'maintenance-on' : 'maintenance-off' });
      return { ok: true, maint };
    }
    case 'closeroom': {
      const code = String(m.room || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8);
      hub.closeRoom(code); await accounts.admin(a.user.id, { op: 'log', action: 'close-game', detail: code });
      return { ok: true };
    }
    default: {
      const r = await accounts.admin(a.user.id, { ...m, op, _undo: undefined });
      if (r && r.warned) { notifyUser(r.warned, { kind: 'warning', message: r.message }); }
      if (r && r.badged) { notifyUser(r.badged, { kind: 'badge', badge: r.badge, on: r.on }); }
      if (r && r.datachanged) notifyUser(r.datachanged, { kind: 'datachanged' });
      if (r && r.renamed) socketsOf(r.renamed).forEach((w) => { if (w.__a.user) { w.__a.user.name = r.name; w.__a.name = r.name; } send(w, { t: 'notify', kind: 'renamed', name: r.name, byStaff: true }); });
      if (r && r.muted) socketsOf(r.muted).forEach((w) => { if (w.__a.user) w.__a.user.mutedUntil = r.until; send(w, { t: 'notify', kind: 'muted', until: r.until }); });
      if (r && r.appealed) { notifyUser(r.appealed, { kind: 'appeal', accepted: r.accepted }); pushTo(r.appealed, 'appeal', { title: r.accepted ? 'Your appeal was accepted' : 'Your appeal was denied', body: r.accepted ? 'The punishment was lifted.' : 'Open Knightlight to see why.', tag: 'appeal', url: '/?n=appeal' }, { always: true }); }
      if (r && r.thank) { storeNotif(r.thank, 'report', { outcome: r.dismissed ? 'reviewed' : 'actioned' }); notifyUser(r.thank, { kind: 'reportdone' }); }
      if (r && r.kick) {
        const msgs = { ban: 'This account was suspended.', signout: 'You were signed out by an admin.', kick: 'You were disconnected by an admin.', rename: 'Your username was changed by an admin. Please sign in again.', resetpw: 'Your password was reset by an admin.', delete: 'This account was deleted.', setrole: 'Your account role changed.' };
        if (op === 'setrole') { socketsOf(r.kick).forEach((w) => { if (w.__a.user) w.__a.user.role = r.role; send(w, { t: 'notify', kind: 'role', role: r.role }); }); }
        else if (op === 'undo' || op === 'resolve' || op === 'caseresolve') kickUser(r.kick, 'This account was suspended.');
        else kickUser(r.kick, msgs[op]);
      }
      return { ok: true, data: r };
    }
  }
}

wss.on('connection', (ws, req) => {
  const ip = ipOf(req);
  const n = (perIp.get(ip) || 0) + 1;
  if (n > 16 || limited('conn:' + ip, 40, 60e3)) { try { ws.close(1013, 'Too many connections'); } catch (e) { } return; }
  perIp.set(ip, n);
  ws.__ip = ip; ws.__ua = String(req.headers['user-agent'] || '').slice(0, 300);
  ws.__tb = { tokens: 80, t: Date.now(), drops: 0 }; ws.__last = Date.now();
  hub.open(ws);
  if (announce && announce.until > Date.now()) send(ws, { t: 'notify', kind: 'announce', text: announce.text });
  ws.on('message', (data) => {
    ws.__last = Date.now();
    // token bucket: bursts of 80 messages, 25 per second sustained
    const tb = ws.__tb, now = Date.now();
    tb.tokens = Math.min(80, tb.tokens + (now - tb.t) * 0.025); tb.t = now;
    if (tb.tokens < 1) { if (++tb.drops > 400) { try { ws.close(1008, 'Slow down'); } catch (e) { } } return; }
    tb.tokens -= 1;
    const raw = data.toString();
    const t = /^\{"t":"([a-z]+)"/.exec(raw);
    if (t && ACCT.has(t[1])) { let m; try { m = JSON.parse(raw); } catch (e) { return; } if (ws.__a && m && typeof m === 'object') onAccount(ws, m); return; }
    hub.message(ws, raw);
  });
  ws.on('close', () => { const c = (perIp.get(ip) || 1) - 1; if (c <= 0) perIp.delete(ip); else perIp.set(ip, c); detachUser(ws); hub.close(ws); });
  ws.on('error', () => { });
});
// drop connections that have gone silent (the app pings every 15 s)
setInterval(() => { const now = Date.now(); for (const w of wss.clients) if (now - (w.__last || now) > 120e3) { try { w.terminate(); } catch (e) { } } }, 30e3).unref();

server.listen(PORT, () => { console.log('Knightlight server on http://localhost:' + PORT); try { loadPage(); } catch (e) { } });
