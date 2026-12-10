// Knightlight server for Render (or any Node.js host).
// Serves index.html, runs multiplayer at /ws, and (if DATABASE_URL is set) accounts + cloud saves.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { createHub } from './hub.js';
import { createAccounts, AcctError } from './db.js';

const dir = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 8787;
const accounts = createAccounts(process.env.DATABASE_URL);
console.log(accounts ? 'Accounts: on (database connected)' : 'Accounts: off — set DATABASE_URL to turn them on');
let page = null;
function loadPage() { if (!page) page = fs.readFileSync(path.join(dir, 'index.html')); return page; }

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/health') { res.writeHead(200, { 'Access-Control-Allow-Origin': '*' }); res.end('ok'); return; }
  if (url.pathname === '/favicon.ico') { res.writeHead(204); res.end(); return; }
  if (url.pathname === '/' || url.pathname === '/index.html') {
    try { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' }); res.end(loadPage()); }
    catch (e) { res.writeHead(500); res.end('index.html is missing'); }
    return;
  }
  res.writeHead(404); res.end('Not found'); // only the game page is served, never the server files
});

const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 256 * 1024 });
const send = (ws, o) => { if (ws.readyState === 1) ws.send(typeof o === 'string' ? o : JSON.stringify(o)); };
const hub = createHub({
  needAuth: !!accounts,
  all: () => [...wss.clients].filter((w) => w.readyState === 1),
  att: (ws) => ws.__a || null,
  save: (ws, a) => { ws.__a = a; },
  close: (ws) => { try { ws.terminate(); } catch (e) { } },
  send
});

// --- simple abuse limits (in memory) ---
const hits = new Map();
function limited(key, max, ms) {
  const now = Date.now(), h = hits.get(key) || { n: 0, t: now };
  if (now - h.t > ms) { h.n = 0; h.t = now; }
  h.n++; hits.set(key, h);
  return h.n > max;
}
setInterval(() => { const now = Date.now(); for (const [k, h] of hits) if (now - h.t > 3600e3) hits.delete(k); }, 600e3).unref();

const ACCT = new Set(['signup', 'login', 'auth', 'logout', 'sync', 'passwd', 'delacct']);
async function onAccount(ws, m) {
  const a = ws.__a, reply = (o) => send(ws, { t: 'acct', op: m.t, rid: m.rid, ...o });
  if (!accounts) return reply({ ok: false, err: 'Accounts are not set up on this server' });
  try {
    if (m.t === 'signup' || m.t === 'login' || m.t === 'auth') {
      if (limited('ip:' + ws.__ip, 30, 600e3) || limited('ws:' + a.sid, 10, 60e3)) return reply({ ok: false, err: 'Too many tries. Wait a minute.' });
      const r = m.t === 'signup' ? await accounts.signup(m.name, m.pass) : m.t === 'login' ? await accounts.login(m.name, m.pass) : await accounts.resume(m.token);
      a.user = r.user; a.name = r.user.name; a.token = r.token || m.token;
      return reply({ ok: true, name: r.user.name, token: r.token, data: r.data, ver: r.ver });
    }
    if (!a.user) return reply({ ok: false, code: 'auth', err: 'Sign in first' });
    if (m.t === 'logout') { await accounts.logout(a.token); a.user = null; a.token = null; return reply({ ok: true }); }
    if (m.t === 'sync') {
      if (limited('sync:' + a.user.id, 30, 60e3)) return reply({ ok: false, err: 'Saving too often', retry: true });
      const r = await accounts.save(a.user.id, m.ver, m.data);
      return reply(r.conflict ? { ok: false, conflict: true, data: r.data, ver: r.ver } : { ok: true, ver: r.ver });
    }
    if (m.t === 'passwd') { await accounts.passwd(a.user.id, m.old, m.pass, a.token); return reply({ ok: true }); }
    if (m.t === 'delacct') { await accounts.remove(a.user.id, m.pass); a.user = null; a.token = null; return reply({ ok: true }); }
  } catch (e) {
    if (e instanceof AcctError) return reply({ ok: false, code: e.code, err: e.message });
    console.error('account error', e.message);
    return reply({ ok: false, err: 'Database unavailable, try again soon' });
  }
}

wss.on('connection', (ws, req) => {
  ws.__ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  hub.open(ws);
  ws.on('message', (data) => {
    const raw = data.toString();
    const t = /^\{"t":"([a-z]+)"/.exec(raw);
    if (t && ACCT.has(t[1])) { let m; try { m = JSON.parse(raw); } catch (e) { return; } if (ws.__a) onAccount(ws, m); return; }
    hub.message(ws, raw);
  });
  ws.on('close', () => hub.close(ws));
  ws.on('error', () => { });
});
server.listen(PORT, () => console.log('Knightlight server on http://localhost:' + PORT));
