// Knightlight multiplayer hub. It only relays messages between players; the game rules run in the browsers.
// Each room remembers its two seats (with a secret seat token), so after a dropped connection only the
// real player can take their seat back, and nobody else can slip into a game in progress.
//
// Adapter A: { all(): sockets[], att(ws), save(ws, att), send(ws, obj), close(ws), needAuth, maintenance(),
//              filter(text), muted(att) -> until ms or 0, onResult(game) -> Promise<rating changes> }
//
// Rated results: both apps report the finished game ({t:'result'}). It counts when both reports agree,
// straight away when a player reports their own loss, or after 45 s when only the winner reports
// (their opponent's app is gone). Reports that disagree make the game unrated.

import crypto from 'node:crypto';
import { validTc, PRESET_TCS } from './db.js';

const CODE_CHARS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const okTc = (t) => validTc(t) || null; // presets are rated, custom times are casual (see db.js)
const MAX_MSG = 8192;
const ROOM_TTL = 15 * 60e3; // forget a room 15 min after both players have gone

function rnd(n) { const b = crypto.randomBytes(n); let s = ''; for (let i = 0; i < n; i++) s += CODE_CHARS[b[i] % CODE_CHARS.length]; return s; }
function clean(s, n) { return String(s || '').replace(/[\u0000-\u001f\u007f<>"'`&]/g, '').trim().slice(0, n || 24); }

export function createHub(A) {
  const rooms = new Map(); // code -> { host: seat, guest: seat, pub, empty }
  const live = (except) => A.all().filter((w) => w !== except && A.att(w));
  const inRoom = (room, except) => live(except).filter((w) => A.att(w).room === room);
  const find = (room, role, except) => inRoom(room, except).find((w) => A.att(w).role === role) || null;
  const specs = (room, except) => inRoom(room, except).filter((w) => A.att(w).role === 'spec');
  const partnerOf = (ws, a, except) => (a.role === 'host' ? find(a.room, 'guest', except || ws) : a.role === 'guest' ? find(a.room, 'host', except || ws) : null);
  const seatFor = (a) => ({ tok: crypto.randomBytes(9).toString('base64url'), uid: a.user ? a.user.id : null, name: a.name });

  function newCode() {
    let c; do { c = rnd(6); } while (rooms.has(c));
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
  function leaveRoom(ws, a, except, keepSeat) {
    if (!a.room) return;
    const code = a.room, r = rooms.get(code);
    const p = partnerOf(ws, a, except);
    if (p && a.role !== 'spec') A.send(p, { t: 'peer', state: 'left', name: a.name });
    specs(code, except).forEach((s) => { if (s !== ws && a.role !== 'spec') A.send(s, { t: 'peer', state: 'left', who: a.role }); });
    const wasPub = !!a.pub;
    // leaving on purpose frees the seat; a dropped connection keeps it for a while so the player can come back
    if (r && !keepSeat && (a.role === 'host' || a.role === 'guest')) {
      if (a.role === 'host' && !r.guest) rooms.delete(code); else r[a.role === 'host' ? 'hostLeft' : 'guestLeft'] = true;
    }
    a.room = null; a.role = null; a.pub = null; a.seat = null;
    if (r && !inRoom(code, ws).length) r.empty = Date.now();
    if (wasPub) pushLobby(except);
  }
  setInterval(() => { const now = Date.now(); for (const [c, r] of rooms) if (r.empty && now - r.empty > ROOM_TTL && !inRoom(c).length) rooms.delete(c); }, 60e3).unref?.();
  function take(ws, a, code, role) {
    const r = rooms.get(code); const seat = seatFor(a);
    r[role] = seat; r.empty = 0;
    a.room = code; a.role = role; a.seat = seat.tok; A.save(ws, a);
    return seat.tok;
  }
  const FLIP = { win: 'loss', loss: 'win', draw: 'draw' };
  function settle(code, r, timedOut) {
    const h = r.rep && r.rep.host, g = r.rep && r.rep.guest, gid = r.gid;
    let rep = null, role = null;
    if (h && g) {
      if (h.my === g.my || FLIP[h.out] !== g.out) { r.done.add(gid); r.rep = {}; tellRoom(code, { t: 'rated', gid, unrated: 'The two results didn\'t match, so this game wasn\'t rated.' }); return; }
      rep = h; role = 'host';
    } else {
      rep = h || g; role = h ? 'host' : 'guest';
      if (!rep) return;
      if (rep.out !== 'loss' && !timedOut) { // wait for the other report
        clearTimeout(r.timer); r.timer = setTimeout(() => { if (r.gid === gid && !r.done.has(gid)) settle(code, r, true); }, 45e3); r.timer.unref?.();
        return;
      }
    }
    clearTimeout(r.timer); r.done.add(gid);
    const me = r[role].uid, other = r[role === 'host' ? 'guest' : 'host'].uid;
    const white = rep.my === 'w' ? me : other, black = rep.my === 'w' ? other : me;
    const myScore = rep.out === 'win' ? 1 : rep.out === 'draw' ? 0.5 : 0, score = rep.my === 'w' ? myScore : 1 - myScore;
    const tc = r.tc || 'none', reps = r.rep || {}; r.rep = {};
    const hostColor = role === 'host' ? rep.my : (rep.my === 'w' ? 'b' : 'w'), mt = r.mt || { host: [], guest: [] };
    const times = hostColor === 'w' ? { white: mt.host, black: mt.guest } : { white: mt.guest, black: mt.host };
    const sig = hostColor === 'w' ? { white: reps.host && reps.host.sig, black: reps.guest && reps.guest.sig } : { white: reps.guest && reps.guest.sig, black: reps.host && reps.host.sig };
    if (rep.plies < 2) { tellRoom(code, { t: 'rated', gid, unrated: 'Games that end before both players move aren\'t rated.' }); return; }
    Promise.resolve(A.onResult({ white, black, score, tc, reason: rep.reason, plies: rep.plies, moves: rep.moves, times, sig }))
      .then((res) => tellRoom(code, { t: 'rated', gid, ...res }))
      .catch(() => { });
  }
  function tellRoom(code, o) { inRoom(code).forEach((w) => { const x = A.att(w); if (x.role === 'host' || x.role === 'guest') A.send(w, o); }); }
  function blocked(ws) { const msg = A.maintenance && A.maintenance(); if (msg) { A.send(ws, { t: 'error', code: 'maint', msg }); return true; } return false; }

  return {
    open(ws) {
      const a = { sid: rnd(10), name: 'Guest', room: null, role: null, q: null, pub: null, sub: false, chat: [] };
      A.save(ws, a);
      A.send(ws, { t: 'welcome', sid: a.sid, online: live().length, accounts: !!A.needAuth, multiClock: true });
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
          if (blocked(ws)) break;
          leaveRoom(ws, a); a.q = null;
          const code = newCode(); rooms.set(code, { created: Date.now() });
          a.pub = m.pub ? { tc: okTc(m.tc) || 'none', color: ['w', 'b', 'r'].includes(m.color) ? m.color : 'r' } : null;
          const seat = take(ws, a, code, 'host');
          A.send(ws, { t: 'hosted', room: code, pub: !!a.pub, seat });
          if (a.pub) pushLobby();
          break;
        }
        case 'join': {
          if (blocked(ws)) break;
          const room = clean(m.room, 8).toUpperCase(), r = rooms.get(room);
          const host = find(room, 'host', ws);
          if (!host || !r) { A.send(ws, { t: 'error', code: 'nogame', msg: 'No game found with that code.' }); break; }
          if (r.guest || find(room, 'guest', ws)) { A.send(ws, { t: 'error', code: 'full', msg: 'That game already has two players.' }); break; }
          if (a.user && r.host && r.host.uid === a.user.id) { A.send(ws, { t: 'error', code: 'self', msg: 'That\'s your own game. Send the code to a friend.' }); break; }
          leaveRoom(ws, a); a.q = null;
          const seat = take(ws, a, room, 'guest');
          const ha = A.att(host); const wasPub = !!ha.pub; ha.pub = null; A.save(host, ha);
          A.send(ws, { t: 'joined', room, role: 'guest', peer: ha.name, seat, uid: r.host ? r.host.uid : null });
          A.send(host, { t: 'peer', state: 'joined', name: a.name, uid: a.user ? a.user.id : null });
          if (wasPub) pushLobby();
          break;
        }
        case 'watch': {
          const room = clean(m.room, 8).toUpperCase();
          if (!rooms.has(room) || !(find(room, 'host', ws) || find(room, 'guest', ws))) { A.send(ws, { t: 'error', code: 'nogame', msg: 'No game found with that code.' }); break; }
          if (specs(room).length >= 50) { A.send(ws, { t: 'error', code: 'full', msg: 'Too many people are watching this game.' }); break; }
          leaveRoom(ws, a); a.q = null;
          a.room = room; a.role = 'spec'; A.save(ws, a);
          A.send(ws, { t: 'watching', room });
          ['host', 'guest'].forEach((r) => { const p = find(room, r, ws); if (p) A.send(p, { t: 'peer', state: 'spec', name: a.name, specs: specs(room).length }); });
          break;
        }
        case 'quick': {
          if (blocked(ws)) break;
          // One queue entry per connection. Match only a clock both players selected.
          const requested = m.clocks === undefined ? [m.tc] : m.clocks;
          if (!Array.isArray(requested) || !requested.length || requested.length > 6 ||
              requested.some(t => typeof t !== 'string' || !okTc(t)) ||
              (requested.length > 1 && requested.some(t => !PRESET_TCS.has(t)))) {
            A.send(ws, { t: 'error', code: 'clock', msg: 'Select one clock or up to six presets.' });
            break;
          }
          const choices = [...new Set(requested.map(okTc))];
          leaveRoom(ws, a);
          const other = live(ws).filter(w => {
            const o = A.att(w);
            return o.q && !o.room && !(a.user && o.user && o.user.id === a.user.id) &&
              o.q.some(t => choices.includes(t));
          }).sort((u,v) => A.att(u).queuedAt - A.att(v).queuedAt)[0];
          if (other) {
            const oa = A.att(other), tc = oa.q.find(t => choices.includes(t));
            const room = newCode(); rooms.set(room, { created: Date.now() });
            oa.q = null; a.q = null;
            const s1 = take(other, oa, room, 'host'), s2 = take(ws, a, room, 'guest');
            A.send(other, { t: 'matched', room, role: 'host', peer: a.name, tc, seat: s1, uid: a.user ? a.user.id : null });
            A.send(ws, { t: 'matched', room, role: 'guest', peer: oa.name, tc, seat: s2, uid: oa.user ? oa.user.id : null });
          } else {
            a.q = choices; a.queuedAt = Date.now(); A.save(ws, a);
            A.send(ws, { t: 'queued', tc: choices[0], clocks: choices, waiting: 1 });
          }
          break;
        }
        case 'unqueue': a.q = null; A.save(ws, a); break;
        case 'relay': {
          if (!a.room || a.role === 'spec') break;
          if (m.d && m.d.t === 'chat') { // chat: at most 5 messages per 10 seconds, filtered, never from muted players
            const now = Date.now(); a.chat = (a.chat || []).filter((t) => now - t < 10e3);
            if (a.chat.length >= 5) break; a.chat.push(now);
            const mu = A.muted ? A.muted(a) : 0;
            if (mu) { A.send(ws, { t: 'notify', kind: 'muted', until: mu }); break; }
            m.d = { t: 'chat', text: A.filter ? A.filter(String(m.d.text || '').slice(0, 140)) : String(m.d.text || '').slice(0, 140) };
          }
          if (m.d && m.d.t === 'start') { // a new game in this room: remember it so results can be matched
            const r = rooms.get(a.room);
            if (r && a.role === 'host') {
              const t = m.d.tc && typeof m.d.tc === 'object' ? (+m.d.tc.base / 60) + '+' + (m.d.tc.inc | 0) : String(m.d.tc || 'none');
              r.gid = clean(m.d.id, 24); r.tc = okTc(t) || 'none'; r.rep = {}; r.gameAt = Date.now();
              r.mt = { host: [], guest: [] }; r.lastAt = Date.now(); // move times measured here, for fair-play checks
            }
          }
          if (m.d && m.d.t === 'move' && (a.role === 'host' || a.role === 'guest')) {
            const r2 = rooms.get(a.room);
            if (r2 && r2.mt && r2.mt[a.role].length < 400) { const now = Date.now(); r2.mt[a.role].push(now - (r2.lastAt || now)); r2.lastAt = now; }
          }
          const out = { t: 'relay', from: a.role, d: m.d };
          if (m.to !== 'spec') {
            const p = partnerOf(ws, a); if (p) A.send(p, out);
            if (p && m.d && m.d.t === 'move' && A.onMove && a.user) { const pa = A.att(p); if (pa && pa.user && pa.vis === false) A.onMove(pa.user.id, a.user, a.room); }
          }
          specs(a.room, ws).forEach((s) => A.send(s, out));
          break;
        }
        case 'result': {
          if (!a.room || (a.role !== 'host' && a.role !== 'guest') || !a.user || !A.onResult) break;
          const r = rooms.get(a.room);
          if (!r || !r.gid || clean(m.gid, 24) !== r.gid || !r.host || !r.guest || !r.host.uid || !r.guest.uid) break;
          if ((r.done || (r.done = new Set())).has(r.gid)) break;
          const out = ['win', 'loss', 'draw'].includes(m.out) ? m.out : null; if (!out) break;
          r.rep = r.rep || {};
          r.rep[a.role] = { my: m.my === 'b' ? 'b' : 'w', out, reason: clean(m.reason, 24), plies: Math.max(0, Math.min(2000, m.plies | 0)),
            moves: typeof m.moves === 'string' ? m.moves.slice(0, 6000).replace(/[^a-h1-8qrbn ]/g, '') : '',
            sig: m.sig && typeof m.sig === 'object' ? { blur: Math.max(0, Math.min(999, m.sig.blur | 0)), back: Math.max(0, Math.min(999, m.sig.back | 0)), away: Math.max(0, Math.min(36e5, m.sig.away | 0)) } : null };
          settle(a.room, r, false);
          break;
        }
        case 'leave': leaveRoom(ws, a); A.save(ws, a); break;
        case 'rejoin': {
          const room = clean(m.room, 8).toUpperCase(), role = m.role === 'host' ? 'host' : m.role === 'guest' ? 'guest' : 'spec';
          const r = rooms.get(room);
          if (role !== 'spec') {
            const seat = r && r[role];
            // only the player who owns the seat may take it back
            const owns = seat && ((typeof m.seat === 'string' && m.seat.length < 40 && crypto.timingSafeEqual(Buffer.from(sha8(m.seat)), Buffer.from(sha8(seat.tok)))) || (a.user && seat.uid && seat.uid === a.user.id));
            if (!owns) { A.send(ws, { t: 'error', code: 'gone', msg: 'That game has ended.' }); break; }
            const old = find(room, role, ws);
            if (old) { const oa = A.att(old); oa.room = null; oa.role = null; A.save(old, oa); if (A.close) A.close(old); } // stale connection from the same player
            a.room = room; a.role = role; a.seat = seat.tok; r.empty = 0;
          } else {
            if (!r) { A.send(ws, { t: 'error', code: 'gone', msg: 'That game has ended.' }); break; }
            a.room = room; a.role = 'spec';
          }
          a.q = null; if (m.name && !a.user) a.name = clean(m.name) || a.name; A.save(ws, a);
          const p = partnerOf(ws, a);
          A.send(ws, { t: 'rejoined', room, role, peer: p ? A.att(p).name : null });
          if (p) A.send(p, { t: 'peer', state: 'back', name: a.name });
          if (role === 'spec') ['host', 'guest'].forEach((x) => { const q = find(room, x, ws); if (q) A.send(q, { t: 'peer', state: 'spec', name: a.name, specs: specs(room).length, quiet: true }); });
          break;
        }
        case 'lobby': a.sub = !!m.on; A.save(ws, a); if (a.sub) A.send(ws, { t: 'lobby', games: lobby(), online: live().length }); break;
      }
    },
    close(ws) {
      const a = A.att(ws); if (!a) return;
      leaveRoom(ws, a, ws, true);
      pushLobby(ws);
    },
    // ---- used by the server for friends and admin tools ----
    statusOf(uid) {
      let st = null;
      for (const w of live()) { const a = A.att(w); if (a.user && a.user.id === uid) { st = st || 'online'; if (a.room && a.role !== 'spec' && partnerOf(w, a)) return 'playing'; } }
      return st;
    },
    roomOf(uid) {
      for (const w of live()) { const a = A.att(w); if (a.user && a.user.id === uid && a.room && a.role !== 'spec' && partnerOf(w, a)) return a.room; }
      return null;
    },
    hostingRoom(ws) { const a = A.att(ws); return a && a.role === 'host' && a.room && !find(a.room, 'guest', ws) ? a.room : null; },
    rooms() {
      const out = [];
      for (const [code, r] of rooms) {
        const h = find(code, 'host'), g = find(code, 'guest');
        out.push({ room: code, host: r.host ? r.host.name : null, guest: r.guest ? r.guest.name : null, hostOn: !!h, guestOn: !!g, specs: specs(code).length, pub: !!(h && A.att(h).pub), age: Date.now() - (r.created || Date.now()) });
      }
      return out.sort((x, y) => x.age - y.age).slice(0, 100);
    },
    closeRoom(code, msg) {
      inRoom(code).forEach((w) => { const a = A.att(w); A.send(w, { t: 'error', code: 'closed', msg: msg || 'An admin closed this game.' }); a.room = null; a.role = null; a.pub = null; A.save(w, a); });
      rooms.delete(code); pushLobby();
    },
    lobbyCount() { return lobby().length; }
  };
}
function sha8(s) { return crypto.createHash('sha256').update(String(s)).digest().subarray(0, 16); }
