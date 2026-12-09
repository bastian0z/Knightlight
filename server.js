// Knightlight server for Render (or any Node.js host).
// Serves index.html and the multiplayer hub at /ws. All files sit in one folder.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { createHub } from './hub.js';

const dir = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 8787;
let page = null;
function loadPage() { if (!page) page = fs.readFileSync(path.join(dir, 'index.html')); return page; }

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/health') { res.end('ok'); return; }
  if (url.pathname === '/favicon.ico') { res.writeHead(204); res.end(); return; }
  if (url.pathname === '/' || url.pathname === '/index.html') {
    try { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' }); res.end(loadPage()); }
    catch (e) { res.writeHead(500); res.end('index.html is missing'); }
    return;
  }
  res.writeHead(404); res.end('Not found'); // only the game page is served, never the server files
});

const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 16384 });
const hub = createHub({
  all: () => [...wss.clients].filter((w) => w.readyState === 1),
  att: (ws) => ws.__a || null,
  save: (ws, a) => { ws.__a = a; },
  close: (ws) => { try { ws.terminate(); } catch (e) { } },
  send: (ws, o) => { if (ws.readyState === 1) ws.send(typeof o === 'string' ? o : JSON.stringify(o)); }
});
wss.on('connection', (ws) => {
  hub.open(ws);
  ws.on('message', (data) => hub.message(ws, data.toString()));
  ws.on('close', () => hub.close(ws));
  ws.on('error', () => { });
});
server.listen(PORT, () => console.log('Knightlight server on http://localhost:' + PORT));
