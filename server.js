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

const dir = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 8787;
const accounts = createAccounts(process.env.DATABASE_URL);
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
  const csp = ["default-src 'none'", 'script-src ' + hashes.join(' ') + " 'wasm-unsafe-eval' blob:", 'worker-src blob:', "connect-src 'self' https: wss: blob: data:",
    "img-src 'self' data: blob:", "style-src 'unsafe-inline'", 'font-src data:', 'media-src data: blob:', "manifest-src 'self'",
    "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'", "object-src 'none'"].join('; ');
  PAGE = { raw, gz: zlib.gzipSync(raw, { level: 9 }), br: zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 9, [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.length } }), etag: '"' + crypto.createHash('sha1').update(raw).digest('hex').slice(0, 20) + '"', csp };
  console.log('Page ready: ' + (raw.length / 1048576).toFixed(1) + ' MB, gzip ' + (PAGE.gz.length / 1048576).toFixed(1) + ' MB, brotli ' + (PAGE.br.length / 1048576).toFixed(1) + ' MB');
  return PAGE;
}
const ROUTES = /^\/(|index\.html|play|friends|me|admin|u\/\d{1,9}|g\/\d{1,12})$/;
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
  muted: (a) => (a.user && a.user.mutedUntil > Date.now() ? a.user.mutedUntil : 0),
  onResult: async (g) => {
    if (!accounts) return {};
    const r = await accounts.recordGame(g);
    // let other open tabs of both players know their rating changed
    if (r.speed) [r.white, r.black].forEach((p) => notifyUser(p.id, { kind: 'rating', speed: r.speed, r: p.new, delta: p.new - p.old }));
    return r;
  },
  send
});

// who is online: user id -> sockets
const presence = new Map(), perIp = new Map();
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
  signup: [10, 3600e3, 'ip'], login: [30, 600e3, 'ip'], auth: [60, 600e3, 'ip'], recover: [6, 3600e3, 'ip'],
  logout: [30, 600e3, 'ws'], sync: [30, 60e3, 'user'], passwd: [10, 3600e3, 'user'], delacct: [10, 3600e3, 'user'], mkrec: [5, 3600e3, 'user'],
  sessions: [30, 600e3, 'user'], revoke: [30, 600e3, 'user'], bio: [20, 3600e3, 'user'],
  profile: [60, 60e3, 'ws'], search: [40, 60e3, 'ws'], friends: [30, 60e3, 'ws'], friend: [60, 3600e3, 'user'],
  invite: [15, 300e3, 'user'], invresp: [30, 300e3, 'user'], admin: [300, 600e3, 'user'],
  dm: [30, 60e3, 'user'], dmhist: [60, 60e3, 'user'], block: [30, 3600e3, 'user'], blocks: [30, 60e3, 'user'],
  report: [10, 3600e3, 'user'], avatar: [30, 3600e3, 'user'], rename: [6, 3600e3, 'user'], twofa: [20, 600e3, 'user'], game: [60, 60e3, 'ws'], recent: [30, 60e3, 'user'], notifs: [30, 60e3, 'user'], notifseen: [30, 60e3, 'user'], counts: [30, 60e3, 'user'], leaders: [40, 60e3, 'ws']
};
const ACCT = new Set(Object.keys(LIMITS));
const AUTHLESS = new Set(['signup', 'login', 'auth', 'recover', 'profile', 'leaders', 'game']);
// admin powers only count once two-factor sign-in is on
const adminRole = (a) => (a.user && a.user.role >= 2 && a.user.twofa ? 2 : 0);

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
        if (r.notify === 'request') { notifyUser(m.id | 0, { kind: 'friendreq', from }); storeNotif(m.id | 0, 'friendreq', { from }); }
        if (r.notify === 'accepted') { notifyUser(m.id | 0, { kind: 'friendacc', from }); storeNotif(m.id | 0, 'friendacc', { from }); }
        return reply({ ok: true, state: r.state, st: r.state === 'friends' ? hub.statusOf(m.id | 0) : null });
      }
      case 'invite': { // challenge a friend to the private game you're hosting
        const room = hub.hostingRoom(ws), to = m.to | 0;
        if (!room) return reply({ ok: false, err: 'Create a game first' });
        if (!(await accounts.areFriends(a.user.id, to)) || (await accounts.blockedEither(a.user.id, to))) return reply({ ok: false, err: 'You can only challenge friends' });
        if (!socketsOf(to).length) return reply({ ok: false, err: 'Your friend is offline' });
        const tc = String(m.tc || '').replace(/[^0-9+a-z]/g, '').slice(0, 8), from = { id: a.user.id, name: a.user.name, av: a.user.av || null };
        const color = ['w', 'b', 'r'].includes(m.color) ? m.color : 'r'; // the colour the friend will play
        notifyUser(to, { kind: 'challenge', from, room, tc, color });
        storeNotif(to, 'challenge', { from, tc, color });
        return reply({ ok: true });
      }
      case 'invresp': { if (!m.yes) notifyUser(m.to | 0, { kind: 'declined', from: { id: a.user.id, name: a.user.name } }); return reply({ ok: true }); }
      case 'dm': {
        const r = await accounts.dmSend(a.user.id, m.to | 0, m.body);
        socketsOf(r.to).forEach((w) => send(w, { t: 'notify', kind: 'dm', msg: r, from: { id: a.user.id, name: a.user.name } }));
        socketsOf(a.user.id).forEach((w) => { if (w !== ws) send(w, { t: 'notify', kind: 'dm', msg: r, mine: true }); });
        return reply({ ok: true, msg: r });
      }
      case 'dmhist': {
        const list = await accounts.dmHistory(a.user.id, m.with | 0, m.before | 0);
        reply({ ok: true, list, with: m.with | 0 });
        const c = await accounts.counts(a.user.id); socketsOf(a.user.id).forEach((w) => send(w, { t: 'notify', kind: 'counts', ...c }));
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
        return reply({ ok: true, dup: !!r.dup });
      }
      case 'notifs': return reply({ ok: true, list: await accounts.notifs(a.user.id) });
      case 'notifseen': await accounts.notifSeen(a.user.id); return reply({ ok: true, counts: await accounts.counts(a.user.id) });
      case 'counts': {
        const f = await accounts.dmUnread(a.user.id);
        return reply({ ok: true, ...(await accounts.counts(a.user.id)), byFriend: f });
      }
      case 'leaders': {
        const speed = ['bullet', 'blitz', 'rapid'].includes(m.speed) ? m.speed : 'blitz';
        return reply({ ok: true, speed, list: await accounts.leaders(speed, a.user ? a.user.id : 0, !!m.friends && !!a.user) });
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
    if (e instanceof AcctError) { if (e.code === 'banned' || e.code === 'expired') detachUser(ws); return reply({ ok: false, code: e.code, err: e.message }); }
    console.error('account error', m.t, e.message);
    return reply({ ok: false, err: 'Database unavailable, try again soon' });
  }
}

async function adminOp(ws, a, m) {
  const st = await accounts.adminState(a.user.id);
  if (!st.admin) return { ok: false, code: 'forbidden', err: 'Admins only' };
  if (!st.twofa) return { ok: false, code: 'need2fa', err: 'Turn on two-factor sign-in to use admin tools' };
  const op = String(m.op || '');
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
      const r = await accounts.admin(a.user.id, { ...m, op });
      if (r && r.muted) socketsOf(r.muted).forEach((w) => { if (w.__a.user) w.__a.user.mutedUntil = r.until; send(w, { t: 'notify', kind: 'muted', until: r.until }); });
      if (r && r.thank) { storeNotif(r.thank, 'report', { outcome: r.dismissed ? 'reviewed' : 'actioned' }); notifyUser(r.thank, { kind: 'reportdone' }); }
      if (r && r.kick) {
        const msgs = { ban: 'This account was suspended.', signout: 'You were signed out by an admin.', kick: 'You were disconnected by an admin.', rename: 'Your username was changed by an admin. Please sign in again.', resetpw: 'Your password was reset by an admin.', delete: 'This account was deleted.', setrole: 'Your account role changed.' };
        if (op === 'setrole') { socketsOf(r.kick).forEach((w) => { if (w.__a.user) w.__a.user.role = m.role === 2 ? 2 : 0; send(w, { t: 'notify', kind: 'role', role: m.role === 2 ? 2 : 0 }); }); }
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
