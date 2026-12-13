// Knightlight accounts, cloud saves, friends and admin tools — stored in Postgres (e.g. a free Neon database).
// Storage stays small: password hashes / tokens are raw bytes, each save is one compressed blob,
// and games inside it are packed by the app at ~1 byte per move.
import pg from 'pg';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { promisify } from 'node:util';

const scrypt = promisify(crypto.scrypt);
const deflate = promisify(zlib.deflateRaw), inflate = promisify(zlib.inflateRaw);
const NAME_RE = /^[A-Za-z0-9_]{3,16}$/;
const MAX_SAVE = 96 * 1024;      // max compressed save per player
const MAX_SESSIONS = 8;          // signed-in devices per player
const MAX_FRIENDS = 200, MAX_PENDING = 40;
const ADMINS = (process.env.ADMINS || 'bas').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
const RESERVED = new Set(['admin', 'administrator', 'mod', 'moderator', 'support', 'staff', 'system', 'root', 'knightlight', 'official', 'help', 'null', 'undefined', 'guest', 'server', 'owner', ...ADMINS]);
const COMMON = new Set(('password,password1,password12,password123,12345678,123456789,1234567890,qwertyui,qwerty123,qwertyuiop,11111111,00000000,12341234,87654321,' +
  'iloveyou,abc12345,abcd1234,1q2w3e4r,1qaz2wsx,zaq12wsx,qazwsxedc,sunshine,princess,football,baseball,welcome1,welcome123,admin123,letmein1,' +
  'monkey12,dragon12,superman,batman12,trustno1,passw0rd,p@ssw0rd,chess123,chessmaster,checkmate,knightlight,asdfghjk,asdf1234,iloveyou1,' +
  'starwars,whatever,master12,shadow12,michael1,jennifer,computer,internet,freedom1,qwerty12,aaaaaaaa,123123123,987654321,minecraft,pokemon1').split(','));

const SCHEMA = `
create table if not exists kl_users (
  id serial primary key, name text not null, name_key text not null unique, pass bytea not null,
  data bytea, data_hash bytea, data_ver integer not null default 0,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
alter table kl_users add column if not exists role smallint not null default 0;
alter table kl_users add column if not exists banned_until timestamptz;
alter table kl_users add column if not exists ban_reason text;
alter table kl_users add column if not exists bio text;
alter table kl_users add column if not exists st_g integer not null default 0;
alter table kl_users add column if not exists st_w integer not null default 0;
alter table kl_users add column if not exists st_d integer not null default 0;
alter table kl_users add column if not exists st_l integer not null default 0;
alter table kl_users add column if not exists st_elo smallint;
alter table kl_users add column if not exists last_seen timestamptz;
alter table kl_users add column if not exists fail_count smallint not null default 0;
alter table kl_users add column if not exists locked_until timestamptz;
alter table kl_users add column if not exists recovery bytea;
create index if not exists kl_users_name_prefix on kl_users (name_key text_pattern_ops);
create table if not exists kl_sessions (
  token bytea primary key, user_id integer not null references kl_users(id) on delete cascade,
  seen_at timestamptz not null default now()
);
alter table kl_sessions add column if not exists created_at timestamptz not null default now();
alter table kl_sessions add column if not exists device text;
create index if not exists kl_sessions_user on kl_sessions(user_id);
create table if not exists kl_friends (
  a integer not null references kl_users(id) on delete cascade,
  b integer not null references kl_users(id) on delete cascade,
  status smallint not null default 0, created_at timestamptz not null default now(),
  primary key (a, b)
);
create index if not exists kl_friends_b on kl_friends(b);
create table if not exists kl_audit (
  id bigserial primary key, at timestamptz not null default now(),
  admin_id integer, action text not null, target_id integer, detail text
);
alter table kl_users add column if not exists r_bullet smallint not null default 1200;
alter table kl_users add column if not exists r_blitz smallint not null default 1200;
alter table kl_users add column if not exists r_rapid smallint not null default 1200;
alter table kl_users add column if not exists n_bullet integer not null default 0;
alter table kl_users add column if not exists n_blitz integer not null default 0;
alter table kl_users add column if not exists n_rapid integer not null default 0;
alter table kl_users add column if not exists muted_until timestamptz;
alter table kl_users add column if not exists admin_note text;
create table if not exists kl_blocks (
  a integer not null references kl_users(id) on delete cascade,
  b integer not null references kl_users(id) on delete cascade,
  created_at timestamptz not null default now(), primary key (a, b)
);
create index if not exists kl_blocks_b on kl_blocks(b);
create table if not exists kl_dms (
  id bigserial primary key, a integer not null references kl_users(id) on delete cascade,
  b integer not null references kl_users(id) on delete cascade,
  body text not null, at timestamptz not null default now(), seen boolean not null default false
);
create index if not exists kl_dms_pair on kl_dms (least(a, b), greatest(a, b), id desc);
create index if not exists kl_dms_unseen on kl_dms (b) where not seen;
create table if not exists kl_reports (
  id bigserial primary key, reporter integer references kl_users(id) on delete set null,
  target integer not null references kl_users(id) on delete cascade,
  reason text not null, note text, context text, status smallint not null default 0,
  at timestamptz not null default now(), handled_by integer, handled_at timestamptz, outcome text
);
create index if not exists kl_reports_open on kl_reports(status, id desc);
create table if not exists kl_notifs (
  id bigserial primary key, uid integer not null references kl_users(id) on delete cascade,
  kind text not null, data jsonb, at timestamptz not null default now(), seen boolean not null default false
);
create index if not exists kl_notifs_uid on kl_notifs(uid, id desc);
create table if not exists kl_games (
  id bigserial primary key, white integer references kl_users(id) on delete set null,
  black integer references kl_users(id) on delete set null, result smallint not null,
  speed text, tc text, reason text, plies integer not null default 0, moves text,
  w_old smallint, w_new smallint, b_old smallint, b_new smallint, at timestamptz not null default now()
);
create index if not exists kl_games_white on kl_games(white, id desc);
create index if not exists kl_games_black on kl_games(black, id desc);
alter table kl_users add column if not exists avatar text;
alter table kl_users add column if not exists name_changed_at timestamptz;
alter table kl_users add column if not exists prev_name text;
alter table kl_users add column if not exists st_ach text;
alter table kl_users add column if not exists totp bytea;
alter table kl_users add column if not exists totp_pending bytea;
alter table kl_users add column if not exists totp_step bigint not null default 0;
alter table kl_users add column if not exists badges text;
alter table kl_users add column if not exists badge_show text;
alter table kl_users add column if not exists warn_count integer not null default 0;
alter table kl_reports add column if not exists claimed_by integer;
alter table kl_reports add column if not exists claimed_at timestamptz;
alter table kl_reports add column if not exists priority integer not null default 0;
alter table kl_games add column if not exists voided boolean not null default false;
alter table kl_audit add column if not exists undo jsonb;
alter table kl_audit add column if not exists undone_at timestamptz;
alter table kl_audit add column if not exists undone_by integer;`;

/* ---------- badges and status ---------- */
// status 1 = "higher status": check mark next to their name, highlighted profile, their reports go first, small search boost
const BADGES = { verified: { name: 'Verified', status: 1 }, founder: { name: 'Founder', status: 0 } };
const SPEED_NAMES_S = { bullet: 'Bullet', blitz: 'Blitz', rapid: 'Rapid' };
// what moderators may do; everything else is admin-only
const MOD_OPS = new Set(['stats', 'users', 'staff', 'warn', 'mute', 'unmute', 'ban', 'unban', 'banned', 'note', 'reports', 'queue', 'next', 'open', 'release', 'resolve', 'player', 'audit', 'undo', 'kick']);
const isVerified = (u) => !!(u && u.badges && u.badges.split(',').includes('verified'));
function badgeList(u) { const b = (u.badges || '').split(',').filter((x) => BADGES[x]); if ((u.role | 0) >= 2) b.unshift('admin'); else if ((u.role | 0) === 1) b.unshift('mod'); return b; }
function showList(u) { return (u.badge_show || '').split(',').filter(Boolean).slice(0, 5); }
// a player's showcase: up to 5 of their badges and earned achievements
function cleanShow(list, u) {
  const own = new Set(badgeList(u)), ach = new Set((u.st_ach || '').split(',').filter(Boolean));
  return (Array.isArray(list) ? list : []).map(String).filter((x, i, a) => a.indexOf(x) === i && (own.has(x) || (x.startsWith('a:') && ach.has(x.slice(2))))).slice(0, 5);
}
function reportRow(x) {
  return { id: +x.id, at: +x.at, reason: x.reason, reasonText: REPORT_REASONS[x.reason] || x.reason, note: x.note, context: x.context, open: x.status === 0, priority: x.priority | 0,
    reporter: x.reporter ? { id: x.reporter, name: x.rname, v: (x.rbadges || '').split(',').includes('verified'), staff: (x.rrole | 0) >= 1 } : null,
    target: { id: x.target, name: x.tname, role: x.trole | 0 }, total: x.total | 0,
    claimed: x.claimed_by && x.claimed_at && Date.now() - +new Date(x.claimed_at) < 15 * 60e3 ? { by: x.cname || null, id: x.claimed_by } : null,
    handled: x.handled_by ? { by: x.hname, at: +x.handled_at, outcome: x.outcome } : null };
}

/* ---------- two-factor sign-in (TOTP, works with any authenticator app) ---------- */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32(buf) { let bits = 0, v = 0, out = ''; for (const b of buf) { v = (v << 8) | b; bits += 8; while (bits >= 5) { out += B32[(v >>> (bits - 5)) & 31]; bits -= 5; } } if (bits) out += B32[(v << (5 - bits)) & 31]; return out; }
function totpAt(secret, step) {
  const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', secret).update(b).digest(), o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}
function totpCheck(secret, code, lastStep) {
  code = String(code || '').replace(/\D/g, ''); if (code.length !== 6 || !secret) return 0;
  const now = Math.floor(Date.now() / 30000);
  for (const d of [0, -1, 1]) { const s = now + d; if (s <= Number(lastStep || 0)) continue; if (crypto.timingSafeEqual(Buffer.from(totpAt(secret, s)), Buffer.from(code))) return s; }
  return 0;
}
const AV_RE = /^(i|[wb][KQRBNP]):[0-9]$/;

/* ---------- bad-word filter (chat, messages, bios, usernames) ---------- */
// Roots are matched at the start of a word after undoing common letter swaps (sh1t, f.u.c.k, $hit …).
const BAD_ROOTS = ['fuck', 'fuk', 'fck', 'shit', 'bitch', 'cunt', 'dick', 'cock', 'pussy', 'whore', 'slut', 'bastard', 'asshole', 'arsehole', 'wank', 'twat', 'prick', 'retard',
  'nigg', 'nigga', 'faggot', 'fag', 'kike', 'spic', 'chink', 'tranny', 'rape', 'rapist', 'nazi', 'kys', 'killyourself',
  'fitta', 'kuk', 'hora', 'jävla', 'javla', 'helvete', 'knull', 'neger', 'blatte', 'bög', 'cp', 'porr', 'porn', 'hitler'];
const BAD_EXACT = new Set(['ass', 'arse', 'tits', 'cum', 'jizz', 'hoe', 'sex', 'stfu', 'gtfo', 'kys', 'cp', 'fag', 'hora', 'spic', 'kuk']);
const NAME_BAD = ['fuck', 'shit', 'cunt', 'bitch', 'pussy', 'whore', 'nigg', 'faggot', 'retard', 'fitta', 'hitler', 'nazi', 'porn', 'porr', 'asshole', 'knull', 'killyourself', 'rapist'];
const ROOT_ONLY = BAD_ROOTS.filter((r) => !BAD_EXACT.has(r));
const LEET = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '@': 'a', '$': 's', '!': 'i', '|': 'l', '€': 'e' };
const norm = (w) => w.toLowerCase().replace(/[01345678@$!|€]/g, (c) => LEET[c]).replace(/(.)\1{2,}/g, '$1$1');
function isBadWord(w) {
  const n = norm(w).replace(/[^a-zåäöéü]/g, ''); if (!n) return false;
  const d = n.replace(/(.)\1+/g, '$1');
  if (BAD_EXACT.has(n) || BAD_EXACT.has(d)) return true;
  return ROOT_ONLY.some((r) => n.startsWith(r) || d.startsWith(r));
}
export function cleanWords(text) {
  // also catch words spelled out with dots or spaces between single letters: f u c k
  let s = String(text || '').replace(/\b(?:[A-Za-z0-9@$][ ._*-]){2,}[A-Za-z0-9@$]\b/g, (m) => { const j = norm(m.replace(/[ ._*-]/g, '')); return isBadWord(j) || NAME_BAD.some((r) => j.includes(r)) ? m.replace(/[^ ]/g, '*') : m; });
  return s.replace(/[\p{L}0-9@$!|€]+/gu, (w) => (w.length > 1 && isBadWord(w) ? w[0] + '*'.repeat(w.length - 1) : w));
}
function nameIsBad(name) {
  const n = norm(name).replace(/[^a-zåäö]/g, '');
  if (name.split(/[_0-9]+/).some((p) => p.length > 1 && isBadWord(p))) return true;
  return NAME_BAD.some((r) => n.includes(r));
}
const SPEEDS = ['bullet', 'blitz', 'rapid'];
export function speedOf(tc) {
  const m = /^(\d+)\+(\d+)$/.exec(String(tc || '')); if (!m) return null;
  const est = +m[1] * 60 + 40 * +m[2];
  return est < 180 ? 'bullet' : est < 480 ? 'blitz' : 'rapid';
}
const REPORT_REASONS = { cheat: 'Cheating', abuse: 'Abuse or harassment', name: 'Bad username or bio', spam: 'Spam', afk: 'Stalling or leaving games', other: 'Something else' };

export class AcctError extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const sha = (b) => crypto.createHash('sha256').update(b).digest();
const DUMMY = Buffer.concat([Buffer.from([1]), crypto.randomBytes(48)]);

async function hashPass(pass, salt = crypto.randomBytes(16)) {
  const h = await scrypt(pass, salt, 32, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return Buffer.concat([Buffer.from([1]), salt, h]); // 49 bytes: version, salt, hash
}
async function checkPass(pass, stored) {
  const real = !!(stored && stored.length === 49), s = real ? stored : DUMMY; // same work for unknown users (no timing leaks)
  const h = await hashPass(String(pass || '').slice(0, 128), s.subarray(1, 17));
  return crypto.timingSafeEqual(h, s) && real;
}
function checkName(name) {
  if (typeof name !== 'string' || !NAME_RE.test(name)) throw new AcctError('name', 'Usernames are 3–16 letters, numbers or _');
}
function checkNewPass(pass, name) {
  if (typeof pass !== 'string' || pass.length < 8 || pass.length > 128) throw new AcctError('pass', 'Use at least 8 characters for your password');
  const lp = pass.toLowerCase();
  if (COMMON.has(lp) || /^(.)\1+$/.test(pass) || (name && lp.includes(name.toLowerCase()))) throw new AcctError('pass', 'That password is too easy to guess. Try a longer phrase.');
}
const recNorm = (c) => { let s = String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, ''); if (s.length === 22 && s.startsWith('KL')) s = s.slice(2); return s; };
const fmtUser = (r, extra) => ({ id: r.id, name: r.name, role: r.role | 0, av: r.avatar || null, v: (r.badges || '').split(',').includes('verified') ? 1 : 0, ...extra });
const ratingsOf = (u) => ({ bullet: { r: u.r_bullet, n: u.n_bullet }, blitz: { r: u.r_blitz, n: u.n_blitz }, rapid: { r: u.r_rapid, n: u.n_rapid } });
const gameRow = (g) => ({ id: +g.id, at: +g.at, white: { id: g.white, name: g.wn || 'Deleted', old: g.w_old, new: g.w_new }, black: { id: g.black, name: g.bn || 'Deleted', old: g.b_old, new: g.b_new }, result: g.result === 1 ? '1-0' : g.result === 2 ? '0-1' : '1/2-1/2', speed: g.speed, tc: g.tc, reason: g.reason, plies: g.plies });
// Postgres 'infinity' (a permanent ban) arrives as the number Infinity, which new Date() can't read
const future = (t) => t === Infinity || (!!t && t !== -Infinity && +new Date(t) > Date.now());
const isMuted = (u) => future(u.muted_until);
const isBanned = (u) => future(u.banned_until);
function untilText(t) {
  if (!t) return '';
  if (t === Infinity) return 'permanently';
  const d = new Date(t);
  if (!isFinite(d) || d.getFullYear() > 9000) return 'permanently';
  const mins = Math.max(1, Math.round((d - Date.now()) / 60000));
  return mins < 90 ? 'for ' + mins + ' min' : mins < 2880 ? 'for ' + Math.round(mins / 60) + ' h' : 'for ' + Math.round(mins / 1440) + ' days';
}
function cleanText(s, n) { return String(s || '').replace(/[\u0000-\u001f\u007f<>]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n); }
function deviceOf(ua) {
  ua = String(ua || '');
  const os = /iPhone|iPad/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Mac OS X/.test(ua) ? 'Mac' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : 'Device';
  const br = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  return br + ' on ' + os;
}

export function createAccounts(url) {
  if (!url) return null;
  const pool = new pg.Pool({ connectionString: url, max: 4, idleTimeoutMillis: 10000, connectionTimeoutMillis: 20000 });
  pool.on('error', () => { });
  let ready = null;
  const q = async (sql, args) => {
    if (!ready) ready = pool.query(SCHEMA).then(() => pool.query('update kl_users set role = 2 where name_key = any($1) and role < 2', [ADMINS])).catch((e) => { ready = null; throw e; });
    await ready;
    return pool.query(sql, args);
  };
  const audit = (adminId, action, targetId, detail, undo) => q('insert into kl_audit (admin_id, action, target_id, detail, undo) values ($1,$2,$3,$4,$5)', [adminId, action, targetId || null, detail ? String(detail).slice(0, 300) : null, undo ? JSON.stringify(undo) : null]).catch(() => { });
  async function newSession(userId, ua) {
    const token = crypto.randomBytes(24);
    await q('insert into kl_sessions (token, user_id, device) values ($1, $2, $3)', [sha(token), userId, deviceOf(ua)]);
    // keep only the newest few devices, and forget sessions unused for 60 days
    await q(`delete from kl_sessions where (user_id = $1 and token not in (select token from kl_sessions where user_id = $1 order by seen_at desc limit ${MAX_SESSIONS})) or seen_at < now() - interval '60 days'`, [userId]);
    return token.toString('base64url');
  }
  async function unpack(row) {
    let data = null;
    if (row.data) { try { data = JSON.parse((await inflate(row.data)).toString()); } catch (e) { data = null; } }
    return { user: fmtUser(row, { mutedUntil: isMuted(row) ? +new Date(row.muted_until) : 0, twofa: !!row.totp, prevName: row.prev_name || null, nameChanged: row.name_changed_at ? +row.name_changed_at : 0 }), data, ver: row.data_ver };
  }
  const tokenHash = (t) => sha(Buffer.from(String(t || '').slice(0, 64), 'base64url'));
  function assertNotBanned(r) {
    if (isBanned(r)) throw new AcctError('banned', 'This account is suspended ' + untilText(r.banned_until) + (r.ban_reason ? ': ' + r.ban_reason : '.'));
  }
  async function loadUser(id) { const r = await q('select * from kl_users where id = $1', [id | 0]); if (!r.rows.length) throw new AcctError('gone', 'Account not found'); return r.rows[0]; }
  async function verify(userId, pass) { const u = await loadUser(userId); if (!(await checkPass(pass, u.pass))) throw new AcctError('bad', 'Wrong password'); return u; }

  return {
    async signup(name, pass, ua) {
      checkName(name);
      if (RESERVED.has(name.toLowerCase())) throw new AcctError('taken', 'That username is taken');
      if (nameIsBad(name)) throw new AcctError('name', 'Pick a different username');
      checkNewPass(pass, name);
      const hp = await hashPass(pass);
      try {
        const r = await q('insert into kl_users (name, name_key, pass, last_seen) values ($1, $2, $3, now()) returning *', [name, name.toLowerCase(), hp]);
        return { ...(await unpack(r.rows[0])), token: await newSession(r.rows[0].id, ua) };
      } catch (e) { if (e.code === '23505') throw new AcctError('taken', 'That username is taken'); throw e; }
    },
    async login(name, pass, ua, code) {
      if (typeof name !== 'string' || typeof pass !== 'string' || name.length > 16) { await checkPass(pass, null); throw new AcctError('bad', 'Wrong username or password'); }
      const r = await q('select * from kl_users where name_key = $1', [name.toLowerCase()]);
      const u = r.rows[0];
      if (u && u.locked_until && new Date(u.locked_until) > new Date()) throw new AcctError('locked', 'Too many wrong passwords. Try again ' + untilText(u.locked_until).replace('for ', 'in ') + '.');
      const ok = await checkPass(pass, u ? u.pass : null);
      if (!u || !ok) {
        // slow guessing down on this account: after 10 misses lock it briefly, doubling up to 1 hour
        if (u) await q(`update kl_users set fail_count = least(fail_count + 1, 30), locked_until = case when fail_count + 1 >= 10 then now() + make_interval(mins => least(60, power(2, fail_count + 1 - 10)::int)) else locked_until end where id = $1`, [u.id]);
        throw new AcctError('bad', 'Wrong username or password');
      }
      assertNotBanned(u);
      if (u.totp) {
        if (!code) throw new AcctError('2fa', 'Enter the 6-digit code from your authenticator app');
        const step = totpCheck(u.totp, code, u.totp_step);
        if (!step) {
          await q('update kl_users set fail_count = least(fail_count + 1, 30), locked_until = case when fail_count + 1 >= 10 then now() + make_interval(mins => least(60, power(2, fail_count + 1 - 10)::int)) else locked_until end where id = $1', [u.id]);
          throw new AcctError('2fa', 'That code didn\'t work. Check your authenticator app and try again.');
        }
        await q('update kl_users set totp_step = $2 where id = $1', [u.id, step]);
      }
      await q('update kl_users set fail_count = 0, locked_until = null, last_seen = now() where id = $1', [u.id]);
      return { ...(await unpack(u)), token: await newSession(u.id, ua) };
    },
    async resume(token) {
      const th = tokenHash(token);
      const r = await q(`select u.*, s.seen_at < now() - interval '1 day' as stale from kl_sessions s join kl_users u on u.id = s.user_id where s.token = $1 and s.seen_at > now() - interval '60 days'`, [th]);
      if (!r.rows.length) throw new AcctError('expired', 'Please sign in again');
      const u = r.rows[0];
      assertNotBanned(u);
      if (u.stale) { await q('update kl_sessions set seen_at = now() where token = $1', [th]); await q('update kl_users set last_seen = now() where id = $1', [u.id]); } // at most one write a day
      return unpack(u);
    },
    async logout(token) { await q('delete from kl_sessions where token = $1', [tokenHash(token)]); },
    // optimistic save: only succeeds if the client saw the latest version; identical saves are skipped
    async save(userId, ver, data, sum) {
      const buf = await deflate(Buffer.from(JSON.stringify(data)), { level: 9 });
      if (buf.length > MAX_SAVE) throw new AcctError('big', 'Save is too large');
      const h = sha(buf).subarray(0, 12);
      const n = (v, max) => Math.max(0, Math.min(max, Math.round(+v) || 0));
      const ach = sum && Array.isArray(sum.ach) ? sum.ach.filter((x) => typeof x === 'string' && /^[a-z0-9_]{2,20}$/.test(x)).slice(0, 60).join(',') : null;
      const st = sum && typeof sum === 'object' ? [n(sum.g, 1e6), n(sum.w, 1e6), n(sum.d, 1e6), n(sum.l, 1e6), sum.elo ? n(sum.elo, 3500) : null, ach] : null;
      const r = await q('update kl_users set data = $1, data_hash = $2, data_ver = data_ver + 1, updated_at = now()' +
        (st ? ', st_g = $5, st_w = $6, st_d = $7, st_l = $8, st_elo = $9, st_ach = coalesce($10, st_ach)' : '') +
        ' where id = $3 and data_ver = $4 and data_hash is distinct from $2 returning data_ver', st ? [buf, h, userId, ver | 0, ...st] : [buf, h, userId, ver | 0]);
      if (r.rows.length) return { ver: r.rows[0].data_ver, bytes: buf.length };
      const row = await loadUser(userId);
      if (row.data_ver === (ver | 0)) return { ver: row.data_ver, same: true };
      return { conflict: true, ...(await unpack(row)) };
    },
    async passwd(userId, oldPass, newPass, keepToken) {
      const u = await verify(userId, oldPass);
      checkNewPass(newPass, u.name);
      await q('update kl_users set pass = $1 where id = $2', [await hashPass(newPass), userId]);
      await q('delete from kl_sessions where user_id = $1 and token <> $2', [userId, tokenHash(keepToken)]); // sign out other devices
    },
    async remove(userId, pass) {
      const u = await verify(userId, pass);
      if (u.role >= 2) { const c = await q('select count(*)::int n from kl_users where role >= 2'); if (c.rows[0].n <= 1) throw new AcctError('last', 'You are the only admin. Make someone else admin first.'); }
      await q('delete from kl_users where id = $1', [userId]);
    },
    // one-time recovery code, shown once: lets the owner reset a forgotten password (there is no email)
    async makeRecovery(userId, pass) {
      await verify(userId, pass);
      const raw = crypto.randomBytes(10).toString('hex').toUpperCase(); // 80 random bits
      await q('update kl_users set recovery = $1 where id = $2', [sha(raw), userId]);
      return 'KL-' + raw.match(/.{4}/g).join('-');
    },
    async hasRecovery(userId) { const u = await loadUser(userId); return !!u.recovery; },
    async recover(name, code, newPass, ua) {
      if (typeof name !== 'string' || !NAME_RE.test(name)) throw new AcctError('bad', 'That recovery code doesn\'t match');
      const r = await q('select * from kl_users where name_key = $1', [name.toLowerCase()]);
      const u = r.rows[0], c = sha(recNorm(code));
      if (!u || !u.recovery || !crypto.timingSafeEqual(u.recovery, c)) throw new AcctError('bad', 'That recovery code doesn\'t match');
      assertNotBanned(u);
      checkNewPass(newPass, u.name);
      await q('update kl_users set pass = $1, recovery = null, fail_count = 0, locked_until = null, totp = null, totp_pending = null where id = $2', [await hashPass(newPass), u.id]);
      await q('delete from kl_sessions where user_id = $1', [u.id]);
      return { ...(await unpack(u)), token: await newSession(u.id, ua) };
    },
    async sessions(userId, token) {
      const th = tokenHash(token);
      const r = await q('select token, device, created_at, seen_at from kl_sessions where user_id = $1 order by seen_at desc', [userId]);
      return r.rows.map((s) => ({ sid: s.token.toString('hex').slice(0, 12), device: s.device || 'Device', created: +s.created_at, seen: +s.seen_at, current: s.token.equals(th) }));
    },
    async revoke(userId, sid, token) {
      if (sid === 'others') { await q('delete from kl_sessions where user_id = $1 and token <> $2', [userId, tokenHash(token)]); return; }
      if (!/^[0-9a-f]{12}$/.test(String(sid))) throw new AcctError('bad', 'Unknown session');
      await q(`delete from kl_sessions where user_id = $1 and substr(encode(token, 'hex'), 1, 12) = $2`, [userId, sid]);
    },
    async setBio(userId, bio) {
      const u = await loadUser(userId); if (isMuted(u)) throw new AcctError('muted', 'You can\'t change your bio while you\'re muted ' + untilText(u.muted_until));
      const b = cleanWords(cleanText(bio, 160)); await q('update kl_users set bio = $1 where id = $2', [b || null, userId]); return b; },

    /* ---------- profiles, search, friends ---------- */
    async profile(id, viewerId, viewerRole) {
      const r = await q('select * from kl_users where id = $1', [id | 0]);
      if (!r.rows.length) throw new AcctError('nouser', 'That player doesn\'t exist');
      const u = r.rows[0], banned = isBanned(u);
      if (banned && viewerRole < 2 && viewerId !== u.id) throw new AcctError('nouser', 'That player doesn\'t exist');
      let rel = 'none';
      if (viewerId === u.id) rel = 'self';
      else if (viewerId) {
        const f = await q('select a, b, status from kl_friends where (a = $1 and b = $2) or (a = $2 and b = $1)', [viewerId, u.id]);
        if (f.rows.length) rel = f.rows[0].status === 1 ? 'friends' : f.rows[0].a === viewerId ? 'out' : 'in';
      }
      const fc = await q('select count(*)::int n from kl_friends where status = 1 and (a = $1 or b = $1)', [u.id]);
      let blocked = false, blockedMe = false;
      if (viewerId && viewerId !== u.id) {
        const b = await q('select a from kl_blocks where (a = $1 and b = $2) or (a = $2 and b = $1)', [viewerId, u.id]);
        b.rows.forEach((x) => { if (x.a === viewerId) blocked = true; else blockedMe = true; });
      }
      const out = { id: u.id, name: u.name, role: u.role | 0, joined: +u.created_at, bio: u.bio || '', stats: { g: u.st_g, w: u.st_w, d: u.st_d, l: u.st_l, elo: u.st_elo }, ratings: ratingsOf(u), friends: fc.rows[0].n, rel: blockedMe ? 'none' : rel, blocked, blockedMe, av: u.avatar || null, ach: u.st_ach ? u.st_ach.split(',').filter(Boolean) : [], badges: badgeList(u), show: showList(u), v: isVerified(u) ? 1 : 0 };
      if (viewerId === u.id) { out.twofa = !!u.totp; out.nameChanged = u.name_changed_at ? +u.name_changed_at : 0; }
      const gr = await q(`select g.*, w.name wn, bl.name bn from kl_games g left join kl_users w on w.id = g.white left join kl_users bl on bl.id = g.black where g.white = $1 or g.black = $1 order by g.id desc limit 10`, [u.id]);
      out.games = gr.rows.map((g) => ({ ...gameRow(g), voided: !!g.voided }));
      if (viewerRole >= 2) {
        const rc = await q('select count(*)::int n, count(*) filter (where status = 0)::int open from kl_reports where target = $1', [u.id]);
        out.admin = { banned: banned ? untilText(u.banned_until) : null, reason: u.ban_reason, lastSeen: u.last_seen ? +u.last_seen : null, locked: !!(u.locked_until && new Date(u.locked_until) > new Date()), muted: isMuted(u) ? untilText(u.muted_until) : null, note: u.admin_note || '', reports: rc.rows[0].n, openReports: rc.rows[0].open };
      }
      return out;
    },
    async search(qs, viewerRole) {
      qs = String(qs || '').trim().slice(0, 20);
      const idm = /^#?(\d{1,9})$/.exec(qs), all = viewerRole >= 2;
      if (idm) {
        const r = await q('select id, name, role, avatar, badges, banned_until from kl_users where id = $1', [+idm[1]]);
        return r.rows.filter((u) => all || !isBanned(u)).map((u) => fmtUser(u));
      }
      const k = qs.toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 16);
      if (!k) return [];
      const r = await q(`select id, name, role, avatar, badges from kl_users where name_key like $1 escape '\\' ${all ? '' : 'and (banned_until is null or banned_until < now())'} order by (name_key = $2) desc, length(name_key) - (case when ',' || coalesce(badges, '') || ',' like '%,verified,%' then 1 else 0 end), name_key limit 20`, [k.replace(/_/g, '\\_') + '%', k]);
      return r.rows.map((u) => fmtUser(u));
    },
    async friends(me) {
      const r = await q('select f.a, f.status, f.created_at, u.id, u.name, u.role, u.avatar, u.badges from kl_friends f join kl_users u on u.id = case when f.a = $1 then f.b else f.a end where (f.a = $1 or f.b = $1) order by u.name_key', [me]);
      const out = { friends: [], incoming: [], outgoing: [] };
      r.rows.forEach((x) => {
        const u = { id: x.id, name: x.name, role: x.role | 0, av: x.avatar || null, v: isVerified(x) ? 1 : 0, since: +x.created_at };
        if (x.status === 1) out.friends.push(u); else if (x.a === me) out.outgoing.push(u); else out.incoming.push(u);
      });
      return out;
    },
    async friendIds(me) {
      const r = await q('select case when a = $1 then b else a end id from kl_friends where status = 1 and (a = $1 or b = $1)', [me]);
      return r.rows.map((x) => x.id);
    },
    async areFriends(a, b) { const r = await q('select 1 from kl_friends where status = 1 and ((a = $1 and b = $2) or (a = $2 and b = $1))', [a, b]); return r.rows.length > 0; },
    async friendOp(me, op, id) {
      id = id | 0;
      if (!id || id === me) throw new AcctError('bad', 'You can\'t add yourself');
      if (op === 'add') {
        const t = await q('select id, banned_until from kl_users where id = $1', [id]);
        if (!t.rows.length || isBanned(t.rows[0])) throw new AcctError('nouser', 'That player doesn\'t exist');
        if (await this.blockedEither(me, id)) throw new AcctError('blocked', 'You can\'t add this player');
        const ex = await q('select a, status from kl_friends where (a = $1 and b = $2) or (a = $2 and b = $1)', [me, id]);
        if (ex.rows.length) {
          const e = ex.rows[0];
          if (e.status === 1) return { state: 'friends' };
          if (e.a === me) return { state: 'out' };
          await q('update kl_friends set status = 1 where a = $1 and b = $2', [id, me]); // they asked first: accept
          return { state: 'friends', notify: 'accepted' };
        }
        const c = await q('select count(*) filter (where status = 1)::int f, count(*) filter (where status = 0 and a = $1)::int p from kl_friends where a = $1 or b = $1', [me]);
        if (c.rows[0].f >= MAX_FRIENDS) throw new AcctError('limit', 'You have the maximum of ' + MAX_FRIENDS + ' friends');
        if (c.rows[0].p >= MAX_PENDING) throw new AcctError('limit', 'Too many pending requests. Wait for some answers first.');
        await q('insert into kl_friends (a, b, status) values ($1, $2, 0) on conflict do nothing', [me, id]);
        return { state: 'out', notify: 'request' };
      }
      if (op === 'accept') { const r = await q('update kl_friends set status = 1 where a = $1 and b = $2 and status = 0', [id, me]); return { state: r.rowCount ? 'friends' : 'none', notify: r.rowCount ? 'accepted' : null }; }
      if (op === 'decline') { await q('delete from kl_friends where a = $1 and b = $2 and status = 0', [id, me]); return { state: 'none' }; }
      if (op === 'cancel') { await q('delete from kl_friends where a = $1 and b = $2 and status = 0', [me, id]); return { state: 'none' }; }
      if (op === 'remove') { await q('delete from kl_friends where status = 1 and ((a = $1 and b = $2) or (a = $2 and b = $1))', [me, id]); return { state: 'none' }; }
      throw new AcctError('bad', 'Unknown action');
    },

    /* ---------- admin ---------- */
    /* ---------- blocking ---------- */
    async blockedEither(a, b) { const r = await q('select 1 from kl_blocks where (a = $1 and b = $2) or (a = $2 and b = $1)', [a, b]); return r.rows.length > 0; },
    async block(me, id, on) {
      id = id | 0; if (!id || id === me) throw new AcctError('bad', 'You can\'t block yourself');
      if (on) {
        await loadUser(id);
        await q('insert into kl_blocks (a, b) values ($1, $2) on conflict do nothing', [me, id]);
        await q('delete from kl_friends where (a = $1 and b = $2) or (a = $2 and b = $1)', [me, id]);
      } else await q('delete from kl_blocks where a = $1 and b = $2', [me, id]);
      return { blocked: !!on };
    },
    async blocks(me) {
      const r = await q('select u.id, u.name, u.role, u.avatar, u.badges from kl_blocks k join kl_users u on u.id = k.b where k.a = $1 order by u.name_key', [me]);
      return r.rows.map((u) => fmtUser(u));
    },

    /* ---------- direct messages between friends ---------- */
    async dmSend(me, to, body) {
      to = to | 0;
      const u = await loadUser(me);
      if (isMuted(u)) throw new AcctError('muted', 'You\'re muted ' + untilText(u.muted_until) + '.');
      const text = cleanWords(cleanText(body, 500));
      if (!text) throw new AcctError('bad', 'Type a message first');
      if (!(await this.areFriends(me, to)) || (await this.blockedEither(me, to))) throw new AcctError('notfriends', 'You can only message friends');
      const r = await q('insert into kl_dms (a, b, body) values ($1, $2, $3) returning id, at', [me, to, text]);
      // keep the last 300 messages per conversation
      await q('delete from kl_dms where least(a, b) = least($1::int, $2::int) and greatest(a, b) = greatest($1::int, $2::int) and id < (select coalesce(min(id), 0) from (select id from kl_dms where least(a, b) = least($1::int, $2::int) and greatest(a, b) = greatest($1::int, $2::int) order by id desc limit 300) t)', [me, to]);
      return { id: +r.rows[0].id, at: +r.rows[0].at, body: text, from: me, to };
    },
    async dmHistory(me, other, before) {
      other = other | 0;
      const r = await q(`select id, a, body, at from kl_dms where least(a, b) = least($1::int, $2::int) and greatest(a, b) = greatest($1::int, $2::int) ${before ? 'and id < $3' : ''} order by id desc limit 50`, before ? [me, other, before | 0] : [me, other]);
      await q('update kl_dms set seen = true where a = $1 and b = $2 and not seen', [other, me]);
      return r.rows.reverse().map((x) => ({ id: +x.id, from: x.a, body: x.body, at: +x.at }));
    },
    async dmUnread(me) {
      const r = await q('select a, count(*)::int n, max(body) last from kl_dms where b = $1 and not seen group by a', [me]);
      const out = {}; r.rows.forEach((x) => { out[x.a] = x.n; }); return out;
    },

    /* ---------- reports ---------- */
    async report(me, id, reason, note, context) {
      id = id | 0; if (!id || id === me) throw new AcctError('bad', 'You can\'t report yourself');
      if (!REPORT_REASONS[reason]) throw new AcctError('bad', 'Pick a reason');
      await loadUser(id);
      const dup = await q(`select 1 from kl_reports where reporter = $1 and target = $2 and status = 0 and at > now() - interval '1 day'`, [me, id]);
      if (dup.rows.length) return { ok: true, dup: true };
      const rp = await loadUser(me), pri = ((rp.role | 0) >= 1 ? 200 : 0) + (isVerified(rp) ? 100 : 0) + (reason === 'cheat' || reason === 'abuse' ? 20 : 0);
      await q('insert into kl_reports (reporter, target, reason, note, context, priority) values ($1, $2, $3, $4, $5, $6)', [me, id, reason, cleanText(note, 500) || null, cleanText(context, 600) || null, pri]);
      return { ok: true };
    },

    /* ---------- stored notifications (the inbox) ---------- */
    async notify(uid, kind, data) {
      await q('insert into kl_notifs (uid, kind, data) values ($1, $2, $3)', [uid | 0, kind, data || {}]);
      await q('delete from kl_notifs where uid = $1 and id < (select coalesce(min(id), 0) from (select id from kl_notifs where uid = $1 order by id desc limit 100) t)', [uid | 0]);
    },
    async notifs(me) {
      const r = await q('select id, kind, data, at, seen from kl_notifs where uid = $1 order by id desc limit 60', [me]);
      return r.rows.map((x) => ({ id: +x.id, kind: x.kind, data: x.data, at: +x.at, seen: x.seen }));
    },
    async notifSeen(me) { await q('update kl_notifs set seen = true where uid = $1 and not seen', [me]); },
    async counts(me) {
      const r = await q('select (select count(*)::int from kl_notifs where uid = $1 and not seen) notifs, (select count(*)::int from kl_dms where b = $1 and not seen) dms', [me]);
      return r.rows[0];
    },

    /* ---------- rated games and leaderboards ---------- */
    async recordGame(g) {
      // g: { white, black, score (1 white won, 0.5 draw, 0 black won), tc, reason, plies, moves }
      const speed = speedOf(g.tc);
      const c = await pool.connect();
      try {
        await c.query('begin');
        const r = await c.query('select id, r_bullet, r_blitz, r_rapid, n_bullet, n_blitz, n_rapid from kl_users where id = any($1) for update', [[g.white, g.black]]);
        const W = r.rows.find((x) => x.id === g.white), B = r.rows.find((x) => x.id === g.black);
        let out = { speed: null };
        let wo = null, wn = null, bo = null, bn = null;
        if (speed && W && B) {
          wo = W['r_' + speed]; bo = B['r_' + speed];
          const exp = 1 / (1 + Math.pow(10, (bo - wo) / 400));
          const kW = W['n_' + speed] < 20 ? 40 : 20, kB = B['n_' + speed] < 20 ? 40 : 20;
          wn = Math.max(100, Math.min(3500, Math.round(wo + kW * (g.score - exp))));
          bn = Math.max(100, Math.min(3500, Math.round(bo + kB * ((1 - g.score) - (1 - exp)))));
          await c.query(`update kl_users set r_${speed} = $2, n_${speed} = n_${speed} + 1 where id = $1`, [W.id, wn]);
          await c.query(`update kl_users set r_${speed} = $2, n_${speed} = n_${speed} + 1 where id = $1`, [B.id, bn]);
          out = { speed, white: { id: W.id, old: wo, new: wn }, black: { id: B.id, old: bo, new: bn } };
        }
        const ins = await c.query('insert into kl_games (white, black, result, speed, tc, reason, plies, moves, w_old, w_new, b_old, b_new) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) returning id',
          [g.white, g.black, g.score === 1 ? 1 : g.score === 0 ? 2 : 3, speed, g.tc, String(g.reason || '').slice(0, 24), g.plies | 0, String(g.moves || '').slice(0, 6000) || null, wo, wn, bo, bn]);
        await c.query('commit');
        out.gameId = +ins.rows[0].id;
        return out;
      } catch (e) { await c.query('rollback').catch(() => { }); throw e; } finally { c.release(); }
    },
    async leaders(speed, me, friendsOnly) {
      if (!SPEEDS.includes(speed)) speed = 'blitz';
      const args = [];
      let where = `n_${speed} > 0 and (banned_until is null or banned_until < now())`;
      if (friendsOnly && me) { args.push(me); where += ' and (id = $1 or id in (select case when a = $1 then b else a end from kl_friends where status = 1 and (a = $1 or b = $1)))'; }
      const r = await q(`select id, name, role, avatar, badges, r_${speed} r, n_${speed} n from kl_users where ${where} order by r_${speed} desc, n_${speed} desc, id limit 50`, args);
      return r.rows.map((u, i) => ({ rank: i + 1, id: u.id, name: u.name, role: u.role | 0, av: u.avatar || null, v: isVerified(u) ? 1 : 0, r: u.r, n: u.n }));
    },
    async ratings(id) { const u = await loadUser(id); return ratingsOf(u); },

    /* ---------- avatar, username change ---------- */
    async setAvatar(userId, av) {
      av = String(av || ''); if (!AV_RE.test(av)) throw new AcctError('bad', 'Pick an avatar');
      await q('update kl_users set avatar = $1 where id = $2', [av === 'i:0' ? null : av, userId]); return av;
    },
    async rename(userId, name) {
      const u = await loadUser(userId);
      checkName(name);
      if (name === u.name) return { name };
      const sameName = name.toLowerCase() === u.name_key; // only changing capital letters is always allowed
      if (!sameName && u.name_changed_at && Date.now() - +new Date(u.name_changed_at) < 30 * 864e5) {
        const days = Math.ceil((30 * 864e5 - (Date.now() - +new Date(u.name_changed_at))) / 864e5);
        throw new AcctError('wait', 'You can change your username again in ' + days + ' day' + (days === 1 ? '' : 's'));
      }
      if (!sameName && (RESERVED.has(name.toLowerCase()) || nameIsBad(name))) throw new AcctError('taken', 'That username isn\'t available');
      try {
        await q('update kl_users set name = $1, name_key = $2, prev_name = $3, name_changed_at = ' + (sameName ? 'name_changed_at' : 'now()') + ' where id = $4', [name, name.toLowerCase(), u.name, userId]);
      } catch (e) { if (e.code === '23505') throw new AcctError('taken', 'That username is taken'); throw e; }
      return { name, old: u.name };
    },

    /* ---------- two-factor ---------- */
    async twofa(userId, m) {
      const u = await loadUser(userId);
      switch (m.op) {
        case 'status': return { on: !!u.totp };
        case 'begin': {
          await verify(userId, m.pass);
          const secret = crypto.randomBytes(20);
          await q('update kl_users set totp_pending = $1 where id = $2', [secret, userId]);
          const s32 = b32(secret);
          return { secret: s32, uri: 'otpauth://totp/Knightlight:' + encodeURIComponent(u.name) + '?secret=' + s32 + '&issuer=Knightlight&digits=6&period=30' };
        }
        case 'enable': {
          if (!u.totp_pending) throw new AcctError('bad', 'Start again');
          const step = totpCheck(u.totp_pending, m.code, 0);
          if (!step) throw new AcctError('code', 'That code didn\'t work. Make sure your phone\'s clock is right and try the newest code.');
          await q('update kl_users set totp = totp_pending, totp_pending = null, totp_step = $2 where id = $1', [userId, step]);
          return { on: true };
        }
        case 'disable': {
          if ((u.role | 0) >= 2) throw new AcctError('admin', 'Admins need two-factor sign-in. Remove your admin role first.');
          await verify(userId, m.pass);
          if (u.totp && !totpCheck(u.totp, m.code, u.totp_step)) throw new AcctError('code', 'That code didn\'t work');
          await q('update kl_users set totp = null, totp_pending = null where id = $1', [userId]);
          return { on: false };
        }
      }
      throw new AcctError('bad', 'Unknown action');
    },
    async adminState(userId) { const u = await loadUser(userId); return { admin: (u.role | 0) >= 1, twofa: !!u.totp, role: u.role | 0 }; },
    async setShow(userId, list) { const u = await loadUser(userId), show = cleanShow(list, u); await q('update kl_users set badge_show = $1 where id = $2', [show.join(',') || null, userId]); return show; },

    /* ---------- replays, recent opponents ---------- */
    async game(id) {
      const r = await q('select g.*, w.name wn, w.avatar wa, bl.name bn, bl.avatar ba from kl_games g left join kl_users w on w.id = g.white left join kl_users bl on bl.id = g.black where g.id = $1', [+id | 0]);
      if (!r.rows.length) throw new AcctError('nogame', 'That game doesn\'t exist anymore');
      const g = r.rows[0];
      return { ...gameRow(g), moves: g.moves || '', white: { id: g.white, name: g.wn || 'Deleted', av: g.wa, old: g.w_old, new: g.w_new }, black: { id: g.black, name: g.bn || 'Deleted', av: g.ba, old: g.b_old, new: g.b_new } };
    },
    async recent(me) {
      const r = await q(`select distinct on (opp) opp, g.id, g.at, g.tc, g.speed, g.result, g.white = $1 as was_white, u.name, u.avatar, u.role, u.badges,
          exists(select 1 from kl_friends f where f.status = 1 and ((f.a = $1 and f.b = opp) or (f.a = opp and f.b = $1))) as friend,
          exists(select 1 from kl_blocks k where (k.a = $1 and k.b = opp) or (k.a = opp and k.b = $1)) as blocked
        from (select g.*, case when g.white = $1 then g.black else g.white end as opp from kl_games g where (g.white = $1 or g.black = $1) order by g.id desc limit 200) g
        join kl_users u on u.id = g.opp where (u.banned_until is null or u.banned_until < now()) order by opp, g.id desc`, [me]);
      return r.rows.filter((x) => !x.blocked).sort((a, b) => +b.at - +a.at).slice(0, 10).map((x) => ({
        id: x.opp, name: x.name, av: x.avatar || null, role: x.role | 0, v: isVerified(x) ? 1 : 0, friend: x.friend, last: { id: +x.id, at: +x.at, tc: x.tc, speed: x.speed,
          res: x.result === 3 ? 'd' : (x.result === 1) === x.was_white ? 'w' : 'l' } }));
    },
    async muteState(userId) { const u = await loadUser(userId); return isMuted(u) ? +new Date(u.muted_until) : 0; },
    /* ================= staff tools: admins (role 2) and moderators (role 1) ================= */
    async staffState(userId) { const u = await loadUser(userId); return { role: u.role | 0, twofa: !!u.totp }; },
    async isAdmin(userId) { const u = await loadUser(userId); return (u.role | 0) >= 2; },
    async admin(adminId, m) {
      const a = await loadUser(adminId), role = a.role | 0;
      if (role < 1) throw new AcctError('forbidden', 'Staff only');
      if (!a.totp) throw new AcctError('need2fa', 'Turn on two-factor sign-in to use staff tools');
      const isAdm = role >= 2, op = String(m.op || ''), id = m.id | 0;
      if (!isAdm && !MOD_OPS.has(op) && !m._undo) throw new AcctError('forbidden', 'Only admins can do that');
      // the player being acted on: staff can't act on themselves; moderators can't touch staff; admins can't touch other admins
      const target = async (allowSelf) => {
        const u = await loadUser(id);
        if (u.id === adminId && !allowSelf) throw new AcctError('self', 'Use your own account settings for that');
        if ((u.role | 0) >= 2 && u.id !== adminId) throw new AcctError('forbidden', 'Remove their admin role first');
        if (!isAdm && (u.role | 0) >= 1) throw new AcctError('forbidden', 'Moderators can\'t act on staff');
        return u;
      };
      const log = (action, targetId, detail, undo) => audit(adminId, action, targetId, detail, undo);
      switch (op) {
        case 'stats': {
          const r = await q(`select (select count(*)::int from kl_users) users, (select count(*)::int from kl_users where created_at > now() - interval '1 day') new24,
            (select count(*)::int from kl_users where last_seen > now() - interval '1 day') active24,
            (select count(*)::int from kl_users where banned_until > now()) banned, (select count(*)::int from kl_sessions) sessions,
            (select count(*)::int from kl_friends where status = 1) friendships, pg_database_size(current_database())::bigint dbbytes,
            (select coalesce(sum(length(data)), 0)::bigint from kl_users) savebytes,
            (select count(*)::int from kl_reports where status = 0) openreports, (select count(*)::int from kl_users where muted_until > now()) muted,
            (select count(*)::int from kl_games where at > now() - interval '1 day') games24`);
          return r.rows[0];
        }
        case 'users': {
          const raw = String(m.q || '').trim(), k = raw.toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 16), idm = /^#?(\d+)$/.exec(raw);
          const r = idm ? await q('select * from kl_users where id = $1', [+idm[1]])
            : await q(`select * from kl_users where name_key like $1 escape '\\' order by ${k ? 'length(name_key), name_key' : 'id desc'} limit 50`, [k.replace(/_/g, '\\_') + '%']);
          return r.rows.map((u) => fmtUser(u, { joined: +u.created_at, lastSeen: u.last_seen ? +u.last_seen : null, banned: isBanned(u) ? untilText(u.banned_until) : null, reason: u.ban_reason || '', muted: isMuted(u) ? untilText(u.muted_until) : null, g: u.st_g, warns: u.warn_count | 0 }));
        }
        case 'staff': {
          const r = await q('select * from kl_users where role >= 1 order by role desc, name_key');
          return r.rows.map((u) => fmtUser(u, { twofa: !!u.totp, lastSeen: u.last_seen ? +u.last_seen : null }));
        }

        /* ---- moderation ---- */
        case 'warn': {
          const u = await target(), msg = cleanText(m.message, 300) || 'Please follow the rules: be kind and play fair.';
          await q('update kl_users set warn_count = warn_count + 1 where id = $1', [u.id]);
          await this.notify(u.id, 'warning', { message: msg });
          log('warn', u.id, msg, { op: 'unwarn', id: u.id });
          return { ok: true, warned: u.id, message: msg };
        }
        case 'unwarn': { if (!m._undo) break; await q('update kl_users set warn_count = greatest(0, warn_count - 1) where id = $1', [id]); log('remove-warning', id); return { ok: true }; }
        case 'mute': {
          const u = await target(), hours = Math.min(isAdm ? 24 * 365 : 72, Math.max(1, Math.round(+m.hours || 24)));
          await q('update kl_users set muted_until = now() + make_interval(hours => $2::int) where id = $1', [u.id, hours]);
          log('mute', u.id, hours + ' h', { op: 'restoremute', id: u.id, until: u.muted_until && isMuted(u) ? +new Date(u.muted_until) : null });
          return { ok: true, muted: u.id, until: Date.now() + hours * 3600e3 };
        }
        case 'unmute': {
          const u = await target(); await q('update kl_users set muted_until = null where id = $1', [u.id]);
          log('unmute', u.id, null, { op: 'restoremute', id: u.id, until: isMuted(u) ? +new Date(u.muted_until) : null }); return { ok: true, muted: u.id, until: 0 };
        }
        case 'restoremute': {
          if (!m._undo) break;
          await q('update kl_users set muted_until = $2 where id = $1', [id, m.until ? new Date(+m.until) : null]);
          log('undo-mute', id); return { ok: true, muted: id, until: m.until ? +m.until : 0 };
        }
        case 'ban': {
          const u = await target(), hours = +m.hours || 0, reason = cleanText(m.reason, 120) || null;
          if (!isAdm && (hours <= 0 || hours > 72)) throw new AcctError('forbidden', 'Moderators can suspend for up to 3 days');
          const prev = { op: 'restoreban', id: u.id, until: isBanned(u) ? (u.banned_until === Infinity ? 'infinity' : +new Date(u.banned_until)) : null, reason: u.ban_reason || null };
          if (hours > 0) await q('update kl_users set banned_until = now() + make_interval(hours => $2::int), ban_reason = $3 where id = $1', [u.id, Math.min(Math.round(hours), 24 * 3650), reason]);
          else await q(`update kl_users set banned_until = 'infinity', ban_reason = $2 where id = $1`, [u.id, reason]);
          await q('delete from kl_sessions where user_id = $1', [u.id]);
          log(hours > 0 ? 'suspend' : 'ban', u.id, (hours > 0 ? hours + ' h' : 'permanent') + (reason ? ' — ' + reason : ''), prev);
          return { ok: true, kick: u.id };
        }
        case 'unban': {
          const u = await target();
          await q('update kl_users set banned_until = null, ban_reason = null where id = $1', [u.id]);
          log('unban', u.id, null, { op: 'restoreban', id: u.id, until: isBanned(u) ? (u.banned_until === Infinity ? 'infinity' : +new Date(u.banned_until)) : null, reason: u.ban_reason || null });
          return { ok: true };
        }
        case 'restoreban': {
          if (!m._undo) break;
          const until = m.until === 'infinity' ? 'infinity' : m.until ? new Date(+m.until) : null;
          await q('update kl_users set banned_until = $2, ban_reason = $3 where id = $1', [id, until, m.reason || null]);
          if (until) await q('delete from kl_sessions where user_id = $1', [id]);
          log('undo-ban', id); return { ok: true, kick: until ? id : undefined };
        }
        case 'banned': {
          const r = await q(`select * from kl_users where banned_until > now() order by banned_until desc limit 100`);
          return r.rows.map((u) => fmtUser(u, { banned: untilText(u.banned_until), reason: u.ban_reason || '', joined: +u.created_at }));
        }
        case 'note': {
          const u = await loadUser(id), t = cleanText(m.text, 1000);
          await q('update kl_users set admin_note = $1 where id = $2', [t || null, u.id]); log('note', u.id, t ? 'updated' : 'cleared', { op: 'note', id: u.id, text: u.admin_note || '' }); return { ok: true };
        }

        /* ---- the report queue ---- */
        case 'reports': {
          const all = m.all === true;
          const r = await q(`select r.*, rp.name rname, rp.badges rbadges, t.name tname, t.role trole, h.name hname, c.name cname,
              (select count(*)::int from kl_reports x where x.target = r.target) total
            from kl_reports r left join kl_users rp on rp.id = r.reporter left join kl_users t on t.id = r.target left join kl_users h on h.id = r.handled_by left join kl_users c on c.id = r.claimed_by
            ${all ? '' : 'where r.status = 0'} order by r.status, r.priority desc, r.id desc limit 100`);
          return r.rows.map(reportRow);
        }
        case 'queue': {
          const r = await q(`select count(*)::int open, count(*) filter (where priority >= 100)::int high,
            count(*) filter (where claimed_by is not null and claimed_at > now() - interval '15 minutes')::int claimed from kl_reports where status = 0`);
          return r.rows[0];
        }
        case 'next': {
          // the most important open report nobody else is working on: reports from verified players and staff first,
          // then players with many open reports against them, then the oldest
          const c = await pool.connect(); let rep = null;
          try {
            await c.query('begin');
            const r = await c.query(`select r.* from kl_reports r where r.status = 0 and (r.claimed_by is null or r.claimed_by = $1 or r.claimed_at < now() - interval '15 minutes')
                order by (r.claimed_by = $1) desc nulls last, r.priority + least(50, 10 * (select count(*) from kl_reports x where x.target = r.target and x.status = 0)) desc, r.id asc
                limit 1 for update skip locked`, [adminId]);
            if (r.rows.length) { rep = r.rows[0]; await c.query('update kl_reports set claimed_by = $2, claimed_at = now() where id = $1', [rep.id, adminId]); }
            await c.query('commit');
          } catch (e) { await c.query('rollback').catch(() => { }); throw e; } finally { c.release(); }
          if (!rep) return { none: true };
          return this.reportEvidence(+rep.id);
        }
        case 'open': { // look at one report (and claim it if it's free)
          await q(`update kl_reports set claimed_by = $2, claimed_at = now() where id = $1 and status = 0 and (claimed_by is null or claimed_at < now() - interval '15 minutes')`, [+m.report | 0, adminId]);
          return this.reportEvidence(+m.report | 0);
        }
        case 'release': { await q('update kl_reports set claimed_by = null, claimed_at = null where id = $1 and claimed_by = $2', [+m.report | 0, adminId]); return { ok: true }; }
        case 'resolve': {
          // handle a report: optionally act on the player, then close it (and any other open reports about them)
          const rid = +m.report | 0;
          const rr = await q('select * from kl_reports where id = $1', [rid]);
          if (!rr.rows.length || rr.rows[0].status !== 0) throw new AcctError('gone', 'That report was already handled');
          const R = rr.rows[0];
          if (R.claimed_by && R.claimed_by !== adminId && R.claimed_at && Date.now() - +new Date(R.claimed_at) < 15 * 60e3) throw new AcctError('claimed', 'Another staff member is handling this report');
          const act = String(m.action || 'dismiss'), out = { ok: true };
          let outcome = 'Dismissed';
          if (act !== 'dismiss') {
            const sub = await this.admin(adminId, { op: act === 'suspend' ? 'ban' : act, id: R.target, hours: m.hours, message: m.message, reason: m.reason || 'Reported by other players' });
            Object.assign(out, sub);
            outcome = act === 'warn' ? 'Warned' : act === 'mute' ? 'Muted ' + (+m.hours || 24) + ' h' : act === 'suspend' ? 'Suspended ' + (+m.hours || 24) + ' h' : act === 'ban' ? 'Banned' : act;
          }
          if (m.note) outcome += ' — ' + cleanText(m.note, 100);
          const ids = m.alsoSameTarget === false ? [rid] : (await q('select id from kl_reports where target = $1 and status = 0', [R.target])).rows.map((x) => +x.id);
          await q('update kl_reports set status = 1, handled_by = $2, handled_at = now(), outcome = $3, claimed_by = null where id = any($1)', [ids, adminId, outcome]);
          log('resolve-report', R.target, outcome, { op: 'reopen', reports: ids });
          out.thank = m.tell !== false && R.reporter ? R.reporter : null; out.dismissed = act === 'dismiss'; out.closed = ids.length;
          return out;
        }
        case 'reopen': {
          if (!m._undo) break;
          await q('update kl_reports set status = 0, handled_by = null, handled_at = null, outcome = null where id = any($1)', [(m.reports || []).map((x) => +x | 0)]);
          log('reopen-reports', null, (m.reports || []).length + ' report(s)'); return { ok: true };
        }

        /* ---- everything about one player (admin view on their profile) ---- */
        case 'player': {
          const u = await loadUser(id);
          const [rep, warns, sess, fr, games, aud] = await Promise.all([
            q(`select r.*, rp.name rname, rp.badges rbadges, t.name tname, t.role trole, h.name hname, null cname, 0 total from kl_reports r left join kl_users rp on rp.id = r.reporter left join kl_users t on t.id = r.target left join kl_users h on h.id = r.handled_by where r.target = $1 order by r.id desc limit 30`, [id]),
            q(`select data, at from kl_notifs where uid = $1 and kind = 'warning' order by id desc limit 20`, [id]),
            q('select token, seen_at, created_at, device from kl_sessions where user_id = $1 order by seen_at desc', [id]),
            this.friends(id),
            q(`select g.*, w.name wn, bl.name bn from kl_games g left join kl_users w on w.id = g.white left join kl_users bl on bl.id = g.black where g.white = $1 or g.black = $1 order by g.id desc limit 40`, [id]),
            q(`select l.id, l.at, l.action, l.detail, l.undo is not null as can_undo, l.undone_at, a.name admin from kl_audit l left join kl_users a on a.id = l.admin_id where l.target_id = $1 order by l.id desc limit 40`, [id])
          ]);
          let save = null;
          if (isAdm && u.data) { try { const d = (await unpack(u)).data || {}; save = { settings: d.s || {}, games: (d.g || []).length, puzzles: (d.p || []).length, learn: d.ln || null, daily: d.dy || null, skill: d.sk ? { elo: d.sk.elo, games: d.sk.games } : null, bytes: u.data.length }; } catch (e) { save = null; } }
          return {
            id: u.id, name: u.name, role: u.role | 0, av: u.avatar || null, bio: u.bio || '', badges: badgeList(u), show: showList(u), joined: +u.created_at, lastSeen: u.last_seen ? +u.last_seen : null,
            banned: isBanned(u) ? untilText(u.banned_until) : null, banReason: u.ban_reason || '', muted: isMuted(u) ? untilText(u.muted_until) : null, locked: !!(u.locked_until && new Date(u.locked_until) > new Date()),
            twofa: !!u.totp, recovery: !!u.recovery, warns: u.warn_count | 0, note: u.admin_note || '', ratings: ratingsOf(u), ach: u.st_ach ? u.st_ach.split(',').filter(Boolean) : [],
            stats: { g: u.st_g, w: u.st_w, d: u.st_d, l: u.st_l }, nameChanged: u.name_changed_at ? +u.name_changed_at : 0, prevName: u.prev_name || null,
            reports: rep.rows.map(reportRow), warnings: warns.rows.map((x) => ({ at: +x.at, message: x.data && x.data.message })),
            sessions: isAdm ? sess.rows.map((s) => ({ id: s.token.toString('hex').slice(0, 12), seen: +s.seen_at, created: +s.created_at, device: s.device || 'Unknown device' })) : null,
            friends: fr.friends, games: games.rows.map((g) => ({ ...gameRow(g), voided: !!g.voided })),
            history: aud.rows.map((x) => ({ id: +x.id, at: +x.at, action: x.action, detail: x.detail, admin: x.admin, canUndo: x.can_undo && !x.undone_at, undone: !!x.undone_at })),
            save
          };
        }
        case 'rename': {
          const u = await target(true), nn = String(m.name || ''); checkName(nn);
          try { await q('update kl_users set name = $1, name_key = $2, prev_name = $3 where id = $4', [nn, nn.toLowerCase(), u.name, u.id]); } catch (e) { if (e.code === '23505') throw new AcctError('taken', 'That username is taken'); throw e; }
          log('rename', u.id, u.name + ' → ' + nn, { op: 'rename', id: u.id, name: u.name }); return { ok: true, renamed: u.id, name: nn };
        }
        case 'setbio': case 'clearbio': {
          const u = await target(true), b = op === 'clearbio' ? null : cleanText(m.bio, 160) || null;
          await q('update kl_users set bio = $1 where id = $2', [b, u.id]); log(b ? 'edit-bio' : 'clear-bio', u.id, null, { op: 'setbio', id: u.id, bio: u.bio || '' }); return { ok: true };
        }
        case 'setavatar': {
          const u = await target(true), av = String(m.av || ''); if (av && !AV_RE.test(av)) throw new AcctError('bad', 'Pick an avatar');
          await q('update kl_users set avatar = $1 where id = $2', [av && av !== 'i:0' ? av : null, u.id]); log('avatar', u.id, null, { op: 'setavatar', id: u.id, av: u.avatar || '' }); return { ok: true };
        }
        case 'badge': {
          const u = await target(true), b = String(m.badge || ''); if (!BADGES[b]) throw new AcctError('bad', 'Unknown badge');
          const have = (u.badges || '').split(',').filter(Boolean), on = m.on !== false;
          const next = on ? Array.from(new Set(have.concat(b))) : have.filter((x) => x !== b);
          await q('update kl_users set badges = $1 where id = $2', [next.join(',') || null, u.id]);
          if (!on) await q(`update kl_users set badge_show = nullif(array_to_string(array_remove(string_to_array(coalesce(badge_show,''), ','), $2), ','), '') where id = $1`, [u.id, b]);
          log(on ? 'give-badge' : 'remove-badge', u.id, BADGES[b].name, { op: 'badge', id: u.id, badge: b, on: !on });
          if (on) await this.notify(u.id, 'badge', { badge: b, name: BADGES[b].name });
          return { ok: true, badged: u.id, badge: b, on };
        }
        case 'setshow': {
          const u = await target(true), show = cleanShow(m.show, u);
          await q('update kl_users set badge_show = $1 where id = $2', [show.join(',') || null, u.id]); log('badge-showcase', u.id, show.join(', '), { op: 'setshow', id: u.id, show: (u.badge_show || '').split(',').filter(Boolean) }); return { ok: true };
        }
        case 'rating': {
          const u = await target(true), sp = SPEEDS.includes(m.speed) ? m.speed : null; if (!sp) throw new AcctError('bad', 'Pick bullet, blitz or rapid');
          const r = Math.max(100, Math.min(3500, Math.round(+m.r || 1200))), old = u['r_' + sp];
          await q(`update kl_users set r_${sp} = $2 where id = $1`, [u.id, r]); log('set-rating', u.id, SPEED_NAMES_S[sp] + ' ' + old + ' → ' + r, { op: 'rating', id: u.id, speed: sp, r: old }); return { ok: true };
        }
        case 'void': {
          // take a game's rating points away from both players (or give them back): undo-able
          const gid = +m.game | 0, on = m.on !== false;
          const gr = await q('select * from kl_games where id = $1', [gid]); if (!gr.rows.length) throw new AcctError('gone', 'Game not found');
          const g = gr.rows[0]; if (!!g.voided === on) return { ok: true, same: true };
          if (g.speed && g.w_old !== null && g.w_new !== null) {
            const sgn = on ? -1 : 1;
            for (const [uid, o, n] of [[g.white, g.w_old, g.w_new], [g.black, g.b_old, g.b_new]]) {
              if (uid) await q(`update kl_users set r_${g.speed} = greatest(100, least(3500, r_${g.speed} + $2)), n_${g.speed} = greatest(0, n_${g.speed} + $3) where id = $1`, [uid, sgn * (n - o), on ? -1 : 1]);
            }
          }
          await q('update kl_games set voided = $2 where id = $1', [gid, on]);
          log(on ? 'void-game' : 'restore-game', g.white === id ? g.white : g.black, 'Game #' + gid, { op: 'void', game: gid, on: !on });
          return { ok: true, voided: on };
        }
        case 'signout': { const u = await target(); await q('delete from kl_sessions where user_id = $1', [u.id]); log('sign-out', u.id); return { ok: true, kick: u.id }; }
        case 'revoke': { const u = await target(); await q(`delete from kl_sessions where user_id = $1 and encode(token, 'hex') like $2`, [u.id, String(m.sid || '').replace(/[^0-9a-f]/g, '').slice(0, 12) + '%']); log('sign-out-device', u.id); return { ok: true }; }
        case 'kick': { const u = await target(); log('kick', u.id); return { ok: true, kick: u.id }; }
        case 'unlock': { const u = await target(); await q('update kl_users set fail_count = 0, locked_until = null where id = $1', [u.id]); log('unlock', u.id); return { ok: true }; }
        case 'resetpw': {
          const u = await target();
          const temp = crypto.randomBytes(9).toString('base64url').replace(/[-_]/g, 'k');
          await q('update kl_users set pass = $1, fail_count = 0, locked_until = null where id = $2', [await hashPass(temp), u.id]);
          await q('delete from kl_sessions where user_id = $1', [u.id]);
          log('reset-password', u.id); return { ok: true, temp, kick: u.id };
        }
        case '2faoff': { const u = await target(); await q('update kl_users set totp = null, totp_pending = null where id = $1', [u.id]); log('two-factor-off', u.id); return { ok: true }; }
        case 'newrec': {
          const u = await target(), code = 'KL-' + crypto.randomBytes(10).toString('hex').toUpperCase().match(/.{4}/g).join('-');
          await q('update kl_users set recovery = $1 where id = $2', [sha(recNorm(code)), u.id]); log('new-recovery-code', u.id); return { ok: true, temp: code };
        }
        case 'unfriend': {
          const u = await target(true), other = +m.other | 0;
          const r = await q('delete from kl_friends where status = 1 and ((a = $1 and b = $2) or (a = $2 and b = $1)) returning a, b', [u.id, other]);
          if (r.rows.length) log('remove-friend', u.id, '#' + other, { op: 'refriend', a: r.rows[0].a, b: r.rows[0].b });
          return { ok: true };
        }
        case 'refriend': { if (!m._undo) break; await q('insert into kl_friends (a, b, status) values ($1, $2, 1) on conflict (a, b) do update set status = 1', [+m.a | 0, +m.b | 0]); log('restore-friend', +m.a | 0); return { ok: true }; }
        case 'setdata': {
          // change a player's saved settings or progress; their devices are told to reload it
          const u = await target(true), D = ((await unpack(u)).data) || { v: 1 };
          const P = m.patch || {}, did = [];
          if (P.set && typeof P.set === 'object') { D.s = Object.assign({}, D.s || {}); Object.keys(P.set).slice(0, 40).forEach((k) => { if (/^[a-zA-Z]{2,20}$/.test(k) && ['string', 'number', 'boolean'].includes(typeof P.set[k])) D.s[k] = P.set[k]; }); D.st = Date.now(); did.push('settings'); }
          if (P.resetSettings) { D.s = {}; D.st = Date.now(); did.push('reset settings'); }
          if (P.resetLearn) { D.ln = null; did.push('reset learning'); }
          if (P.clearPuzzles) { D.p = []; did.push('cleared mistake puzzles'); }
          if (P.resetDaily) { D.dy = null; did.push('reset daily puzzle'); }
          if (P.deleteGame) { const before = (D.g || []).length; D.g = (D.g || []).filter((x) => x[0] !== P.deleteGame); if (D.g.length !== before) did.push('deleted a saved game'); }
          const buf = await deflate(Buffer.from(JSON.stringify(D)), { level: 9 });
          await q('update kl_users set data = $1, data_hash = $2, data_ver = data_ver + 1, updated_at = now() where id = $3', [buf, sha(buf).subarray(0, 12), u.id]);
          log('edit-player-data', u.id, did.join(', '));
          return { ok: true, datachanged: u.id };
        }
        case 'savedgames': {
          const u = await loadUser(id); const D = ((await unpack(u)).data) || {};
          return (D.g || []).slice(0, 60).map((x) => ({ id: x[0], at: (x[1] || 0) * 1000, mode: x[2], bot: x[3] || null, my: x[4], w: x[5], b: x[6], r: x[7], why: x[8] }));
        }
        case 'setrole': {
          const u = await loadUser(id), r = [0, 1, 2].includes(+m.role) ? +m.role : 0;
          if (u.id === adminId && r < 2) { const c = await q('select count(*)::int n from kl_users where role >= 2'); if (c.rows[0].n <= 1) throw new AcctError('last', 'You are the only admin'); }
          await q('update kl_users set role = $1 where id = $2', [r, u.id]);
          log(r === 2 ? 'make-admin' : r === 1 ? 'make-moderator' : 'remove-staff', u.id, null, { op: 'setrole', id: u.id, role: u.role | 0 });
          return { ok: true, kick: u.id, role: r };
        }
        case 'delete': { const u = await target(); await q('delete from kl_users where id = $1', [u.id]); log('delete', null, u.name + ' (#' + u.id + ')'); return { ok: true, kick: u.id }; }
        case 'audit': {
          const r = await q(`select l.id, l.at, l.action, l.detail, l.target_id, l.undo is not null as can_undo, l.undone_at, l.admin_id, a.name admin, t.name target from kl_audit l left join kl_users a on a.id = l.admin_id left join kl_users t on t.id = l.target_id
            ${isAdm ? '' : 'where l.admin_id = $1'} order by l.id desc limit 80`, isAdm ? [] : [adminId]);
          return r.rows.map((x) => ({ id: +x.id, at: +x.at, action: x.action, detail: x.detail, admin: x.admin, target: x.target, targetId: x.target_id, canUndo: x.can_undo && !x.undone_at && (isAdm || x.admin_id === adminId), undone: !!x.undone_at }));
        }
        case 'undo': {
          const r = await q('select * from kl_audit where id = $1', [+m.entry | 0]);
          if (!r.rows.length || !r.rows[0].undo || r.rows[0].undone_at) throw new AcctError('gone', 'That can\'t be undone');
          if (!isAdm && r.rows[0].admin_id !== adminId) throw new AcctError('forbidden', 'You can only undo your own actions');
          const res = await this.admin(adminId, { ...r.rows[0].undo, _undo: true });
          await q('update kl_audit set undone_at = now(), undone_by = $2 where id = $1', [+m.entry | 0, adminId]);
          return { ...res, ok: true, undone: true };
        }
        case 'log': audit(adminId, String(m.action || 'note').slice(0, 30), id || null, m.detail); return { ok: true };
      }
      throw new AcctError('bad', 'Unknown action');
    },
    // everything a staff member needs to judge one report
    async reportEvidence(rid) {
      const r = await q(`select r.*, rp.name rname, rp.badges rbadges, rp.role rrole, t.name tname, t.role trole, t.avatar tav, t.badges tbadges, t.warn_count, t.muted_until, t.banned_until, t.created_at tjoined, t.st_g,
          h.name hname, c.name cname, (select count(*)::int from kl_reports x where x.target = r.target) total
        from kl_reports r left join kl_users rp on rp.id = r.reporter left join kl_users t on t.id = r.target left join kl_users h on h.id = r.handled_by left join kl_users c on c.id = r.claimed_by where r.id = $1`, [rid]);
      if (!r.rows.length) throw new AcctError('gone', 'Report not found');
      const R = r.rows[0], out = reportRow(R);
      out.target.av = R.tav || null; out.target.v = (R.tbadges || '').split(',').includes('verified');
      out.target.info = { warns: R.warn_count | 0, muted: isMuted({ muted_until: R.muted_until }) ? untilText(R.muted_until) : null, banned: isBanned({ banned_until: R.banned_until }) ? untilText(R.banned_until) : null, joined: +R.tjoined, games: R.st_g | 0 };
      const [past, games, dms] = await Promise.all([
        q(`select id, reason, outcome, at, status from kl_reports where target = $1 and id <> $2 order by id desc limit 10`, [R.target, rid]),
        R.reporter ? q(`select g.*, w.name wn, bl.name bn from kl_games g left join kl_users w on w.id = g.white left join kl_users bl on bl.id = g.black where (g.white = $1 and g.black = $2) or (g.white = $2 and g.black = $1) order by g.id desc limit 5`, [R.reporter, R.target]) : { rows: [] },
        // only the conversation between the reporter and the reported player
        R.reporter ? q(`select id, a, body, at from kl_dms where least(a, b) = least($1::int, $2::int) and greatest(a, b) = greatest($1::int, $2::int) order by id desc limit 40`, [R.reporter, R.target]) : { rows: [] }
      ]);
      out.past = past.rows.map((x) => ({ id: +x.id, reason: REPORT_REASONS[x.reason] || x.reason, outcome: x.outcome, at: +x.at, open: x.status === 0 }));
      out.games = games.rows.map((g) => ({ ...gameRow(g), voided: !!g.voided }));
      out.dms = dms.rows.reverse().map((x) => ({ from: x.a === R.target ? 'target' : 'reporter', body: x.body, at: +x.at }));
      return out;
    },
    async check() { await q('select 1'); }
  };
}
