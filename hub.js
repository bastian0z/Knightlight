// Knightlight multiplayer hub — shared by the Cloudflare Worker and the Node server.
// It only relays messages between players; the game rules run in the browsers.
// All per-connection state lives in a small "attachment" object, so it also works
// with Cloudflare Durable Object WebSocket hibernation.
//
// Adapter A: { all(): sockets[], att(ws): object|null, save(ws, att), send(ws, obj) }

const CODE_CHARS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const TCS = new Set(['none', '1+0', '3+2', '5+0', '10+0', '30+0']);
const MAX_MSG = 8192;

function rnd(n) { let s = ''; for (let i = 0; i < n; i++) s += CODE_CHARS[Math.floor(Math.random() * CODE_CHARS.length)]; return s; }
function clean(s, n) { return String(s || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, n || 24); }

export function createHub(A) {
  // A.needAuth: when true (a database is connected), online play needs a signed-in account
  const live = (except) => A.all().filter((w) => w !== except && A.att(w));
  const inRoom = (room, except) => live(except).filter((w) => A.att(w).room === room);
  const find = (room, role, except) => inRoom(room, except).find((w) => A.att(w).role === role) || null;
  const specs = (room, except) => inRoom(room, except).filter((w) => A.att(w).role === 'spec');
  const partnerOf = (ws, a, except) => (a.role === 'host' ? find(a.room, 'guest', except || ws) : a.role === 'guest' ? find(a.room, 'host', except || ws) : null);

  function newCode() {
    const used = new Set(live().map((w) => A.att(w).room).filter(Boolean));
    let c; do { c = rnd(6); } while (used.has(c));
    return c;
  }
  function lobby(except) {
    return live(except).map((w) => A.att(w))
      .filter((a) => a.role === 'host' && a.pub && !find(a.room, 'guest', except))
      .map((a) => ({ room: a.room, name: a.name, tc: a.pub.tc, color: a.pub.color }))
      .slice(0, 50);
  }
  function pushLobby(except) {
    const games = lobby(except), online = live(except).length;
    live(except).forEach((w) => { if (A.att(w).sub) A.send(w, { t: 'lobby', games, online }); });
  }
  function leaveRoom(ws, a, except) {
    if (!a.room) return;
    const p = partnerOf(ws, a, except);
    if (p && a.role !== 'spec') A.send(p, { t: 'peer', state: 'left', name: a.name });
    specs(a.room, except).forEach((s) => { if (s !== ws && a.role !== 'spec') A.send(s, { t: 'peer', state: 'left', who: a.role }); });
    const wasPub = !!a.pub;
    a.room = null; a.role = null; a.pub = null;
    if (wasPub) pushLobby(except);
  }

  return {
    open(ws) {
      const a = { sid: rnd(10), name: 'Guest', room: null, role: null, q: null, pub: null, sub: false };
      A.save(ws, a);
      A.send(ws, { t: 'welcome', sid: a.sid, online: live().length, accounts: !!A.needAuth });
    },
    message(ws, raw) {
      if (typeof raw !== 'string' || raw.length > MAX_MSG) return;
      if (raw === 'ping') { A.send(ws, 'pong'); return; }
      let m; try { m = JSON.parse(raw); } catch (e) { return; }
      const a = A.att(ws); if (!a || !m || typeof m.t !== 'string') return;
      if (A.needAuth && !a.user && ['host', 'join', 'watch', 'quick', 'rejoin'].includes(m.t)) { A.send(ws, { t: 'error', code: 'auth', msg: 'Sign in to play online.' }); return; }
      switch (m.t) {
        case 'name': if (!a.user) { a.name = clean(m.name) || 'Guest'; A.save(ws, a); } break;
        case 'host': {
          leaveRoom(ws, a); a.q = null;
          a.room = newCode(); a.role = 'host';
          a.pub = m.pub ? { tc: TCS.has(m.tc) ? m.tc : 'none', color: ['w', 'b', 'r'].includes(m.color) ? m.color : 'r' } : null;
          A.save(ws, a);
          A.send(ws, { t: 'hosted', room: a.room, pub: !!a.pub });
          if (a.pub) pushLobby();
          break;
        }
        case 'join': {
          const room = clean(m.room, 8).toUpperCase();
          const host = find(room, 'host', ws);
          if (!host) { A.send(ws, { t: 'error', code: 'nogame', msg: 'No game found with that code.' }); break; }
          if (find(room, 'guest', ws)) { A.send(ws, { t: 'error', code: 'full', msg: 'That game already has two players.' }); break; }
          leaveRoom(ws, a); a.q = null;
          a.room = room; a.role = 'guest'; A.save(ws, a);
          const ha = A.att(host); const wasPub = !!ha.pub; ha.pub = null; A.save(host, ha);
          A.send(ws, { t: 'joined', room, role: 'guest', peer: ha.name });
          A.send(host, { t: 'peer', state: 'joined', name: a.name });
          if (wasPub) pushLobby();
          break;
        }
        case 'watch': {
          const room = clean(m.room, 8).toUpperCase();
          const host = find(room, 'host', ws) || find(room, 'guest', ws);
          if (!host) { A.send(ws, { t: 'error', code: 'nogame', msg: 'No game found with that code.' }); break; }
          leaveRoom(ws, a); a.q = null;
          a.room = room; a.role = 'spec'; A.save(ws, a);
          A.send(ws, { t: 'watching', room });
          ['host', 'guest'].forEach((r) => { const p = find(room, r, ws); if (p) A.send(p, { t: 'peer', state: 'spec', name: a.name, specs: specs(room).length }); });
          break;
        }
        case 'quick': {
          const tc = TCS.has(m.tc) ? m.tc : '5+0';
          leaveRoom(ws, a);
          const other = live(ws).find((w) => A.att(w).q === tc && !A.att(w).room);
          if (other) {
            const oa = A.att(other), room = newCode();
            oa.q = null; oa.room = room; oa.role = 'host'; A.save(other, oa);
            a.q = null; a.room = room; a.role = 'guest'; A.save(ws, a);
            A.send(other, { t: 'matched', room, role: 'host', peer: a.name, tc });
            A.send(ws, { t: 'matched', room, role: 'guest', peer: oa.name, tc });
          } else {
            a.q = tc; A.save(ws, a);
            A.send(ws, { t: 'queued', tc, waiting: live().filter((w) => A.att(w).q === tc).length });
          }
          break;
        }
        case 'unqueue': a.q = null; A.save(ws, a); break;
        case 'relay': {
          if (!a.room || a.role === 'spec') break;
          const out = { t: 'relay', from: a.role, d: m.d };
          if (m.to !== 'spec') { const p = partnerOf(ws, a); if (p) A.send(p, out); }
          specs(a.room, ws).forEach((s) => A.send(s, out));
          break;
        }
        case 'leave': leaveRoom(ws, a); A.save(ws, a); break;
        case 'rejoin': {
          const room = clean(m.room, 8).toUpperCase(), role = m.role === 'host' ? 'host' : m.role === 'guest' ? 'guest' : 'spec';
          const old = role !== 'spec' ? find(room, role, ws) : null;
          if (old) {
            const oa = A.att(old);
            if (!m.sid || oa.sid !== m.sid) { A.send(ws, { t: 'error', code: 'taken', msg: 'Seat already taken.' }); break; }
            oa.room = null; oa.role = null; A.save(old, oa); if (A.close) A.close(old); // stale connection from the same player
          }
          a.room = room; a.role = role; a.q = null; if (m.name && !a.user) a.name = clean(m.name) || a.name; A.save(ws, a);
          const p = partnerOf(ws, a);
          A.send(ws, { t: 'rejoined', room, role, peer: p ? A.att(p).name : null });
          if (p) A.send(p, { t: 'peer', state: 'back', name: a.name });
          if (role === 'spec') ['host', 'guest'].forEach((r) => { const q = find(room, r, ws); if (q) A.send(q, { t: 'peer', state: 'spec', name: a.name, specs: specs(room).length, quiet: true }); });
          break;
        }
        case 'lobby': a.sub = !!m.on; A.save(ws, a); if (a.sub) A.send(ws, { t: 'lobby', games: lobby(), online: live().length }); break;
      }
    },
    close(ws) {
      const a = A.att(ws); if (!a) return;
      leaveRoom(ws, a, ws);
      pushLobby(ws);
    }
  };
}
