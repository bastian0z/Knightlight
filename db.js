// Knightlight accounts, cloud saves, friends and admin tools — stored in Postgres (e.g. a free Neon database).
// Storage stays small: password hashes / tokens are raw bytes, each save is one compressed blob,
// and games inside it are packed by the app at ~1 byte per move.
import pg from 'pg';
import CC from './chess.js';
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
alter table kl_users add column if not exists r_classical smallint not null default 1200;
alter table kl_users add column if not exists n_classical integer not null default 0;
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
alter table kl_audit add column if not exists undone_by integer;
create table if not exists kl_clubs (
  id serial primary key, name text not null, name_key text not null unique, about text, owner integer references kl_users(id) on delete set null,
  open boolean not null default true, created_at timestamptz not null default now()
);
create table if not exists kl_club_members (
  club integer not null references kl_clubs(id) on delete cascade, uid integer not null references kl_users(id) on delete cascade,
  role smallint not null default 0, joined_at timestamptz not null default now(), primary key (club, uid)
);
create index if not exists kl_club_members_uid on kl_club_members(uid);
create table if not exists kl_club_msgs (
  id bigserial primary key, club integer not null references kl_clubs(id) on delete cascade, uid integer references kl_users(id) on delete set null,
  body text not null, at timestamptz not null default now()
);
create index if not exists kl_club_msgs_club on kl_club_msgs(club, id desc);
create table if not exists kl_punishments (
  id bigserial primary key, uid integer not null references kl_users(id) on delete cascade, kind text not null, reason text, detail text,
  by_staff integer references kl_users(id) on delete set null, created_at timestamptz not null default now(), ends_at timestamptz,
  status smallint not null default 0, lifted_at timestamptz, game_id bigint, report_id bigint, case_id bigint
);
create index if not exists kl_punishments_uid on kl_punishments(uid, id desc);
create table if not exists kl_appeals (
  id bigserial primary key, pid bigint not null references kl_punishments(id) on delete cascade, uid integer not null references kl_users(id) on delete cascade,
  body text not null, status smallint not null default 0, reply text, created_at timestamptz not null default now(),
  claimed_by integer, claimed_at timestamptz, handled_by integer references kl_users(id) on delete set null, handled_at timestamptz
);
create index if not exists kl_appeals_open on kl_appeals(status, id);
create table if not exists kl_cases (
  id bigserial primary key, uid integer not null references kl_users(id) on delete cascade, game_id bigint, score smallint not null default 0,
  source text not null default 'auto', signals jsonb, deep jsonb, status smallint not null default 0, created_at timestamptz not null default now(),
  claimed_by integer, claimed_at timestamptz, handled_by integer references kl_users(id) on delete set null, handled_at timestamptz, outcome text
);
create index if not exists kl_cases_open on kl_cases(status, score desc, id);
create table if not exists kl_checks (
  id bigserial primary key, uid integer, game_id bigint, at timestamptz not null default now(), score smallint, flagged boolean not null default false, why text
);
create table if not exists kl_activity (day date not null default current_date, uid integer not null references kl_users(id) on delete cascade, primary key (day, uid));
create table if not exists kl_meta (k text primary key, v text);
create table if not exists kl_convs (
  id bigserial primary key, kind text not null default 'dm', name text, owner integer references kl_users(id) on delete set null,
  dm_key text unique, created_at timestamptz not null default now(), last_at timestamptz not null default now()
);
create table if not exists kl_conv_members (
  conv bigint not null references kl_convs(id) on delete cascade, uid integer not null references kl_users(id) on delete cascade,
  role smallint not null default 0, last_read bigint not null default 0, muted_until timestamptz, request boolean not null default false,
  hidden boolean not null default false, joined_at timestamptz not null default now(), primary key (conv, uid)
);
create index if not exists kl_conv_members_uid on kl_conv_members(uid);
create table if not exists kl_msgs (
  id bigserial primary key, conv bigint not null references kl_convs(id) on delete cascade, uid integer references kl_users(id) on delete set null,
  body text, card jsonb, reply_to bigint, reactions jsonb, edited_at timestamptz, deleted boolean not null default false, sys boolean not null default false,
  at timestamptz not null default now()
);
create index if not exists kl_msgs_conv on kl_msgs(conv, id desc);
alter table kl_users add column if not exists msg_privacy text not null default 'friends';
alter table kl_users add column if not exists push_prefs jsonb;
create table if not exists kl_push (
  id bigserial primary key, uid integer not null references kl_users(id) on delete cascade, endpoint text not null unique,
  p256dh text not null, auth text not null, created_at timestamptz not null default now()
);
create index if not exists kl_push_uid on kl_push(uid);
create table if not exists kl_daily (
  id bigserial primary key, white integer references kl_users(id) on delete cascade, black integer references kl_users(id) on delete cascade,
  inviter integer, days smallint not null default 3, status smallint not null default 0, moves text not null default '',
  result text, reason text, draw_by integer, deadline timestamptz, reminded boolean not null default false,
  created_at timestamptz not null default now(), moved_at timestamptz, game_id bigint
);
create index if not exists kl_daily_w on kl_daily(white, status);
create index if not exists kl_daily_b on kl_daily(black, status);
create index if not exists kl_daily_due on kl_daily(deadline) where status = 1;`;
const DAILY_DAYS = [1, 2, 3, 7];
const REACTS = ['👍', '❤️', '😂', '😮', '😢', '🔥'];
const EDIT_WINDOW = 10 * 60e3; // players can edit or delete their own message for 10 minutes
const GROUP_MAX = 10;
const PUN_NAMES = { warn: 'Warning', mute: 'Mute', suspend: 'Suspension', ban: 'Permanent ban', void: 'Rating points removed' };
const APPEAL_SECRET = process.env.APPEAL_SECRET || crypto.randomBytes(32).toString('hex');
function appealToken(uid) { const exp = Date.now() + 6 * 3600e3, body = uid + '.' + exp; return body + '.' + crypto.createHmac('sha256', APPEAL_SECRET).update(body).digest('base64url').slice(0, 32); }
function appealUid(tok) {
  const p = String(tok || '').split('.'); if (p.length !== 3 || +p[1] < Date.now()) return 0;
  const good = crypto.createHmac('sha256', APPEAL_SECRET).update(p[0] + '.' + p[1]).digest('base64url').slice(0, 32);
  return good.length === p[2].length && crypto.timingSafeEqual(Buffer.from(good), Buffer.from(p[2])) ? +p[0] | 0 : 0;
}
// hide a player's name inside free text (chat, appeals) so staff review blind
function scrub(text, names) {
  let t = String(text || '');
  for (const [n, label] of names) if (n && n.length >= 2) t = t.replace(new RegExp(n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), label);
  return t;
}
const CLUB_MAX = 100, CLUBS_PER_PLAYER = 5, CLUB_NAME_RE = /^[A-Za-z0-9 _'-]{3,24}$/;

/* ---------- badges and status ---------- */
// status 1 = "higher status": check mark next to their name, highlighted profile, their reports go first, small search boost
const BADGES = { verified: { name: 'Verified', status: 1 }, founder: { name: 'Founder', status: 0 } };
const SPEED_NAMES_S = { bullet: 'Bullet', blitz: 'Blitz', rapid: 'Rapid', classical: 'Classical' };
// what moderators may do; everything else is admin-only
const MOD_OPS = new Set(['stats', 'users', 'staff', 'warn', 'mute', 'unmute', 'ban', 'unban', 'banned', 'note', 'reports', 'queue', 'next', 'open', 'release', 'resolve', 'player', 'audit', 'undo', 'kick',
  'casenext', 'caseopen', 'caserelease', 'caseresolve', 'cases', 'appealnext', 'appealopen', 'appealrelease', 'appealresolve', 'appeals', 'stats2']);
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
const SPEEDS = ['bullet', 'blitz', 'rapid', 'classical'];
// ready-made time controls (minutes+seconds per move) are rated; custom ones are casual
export const PRESET_TCS = new Set(['0.5+0', '1+0', '1+1', '2+1', '3+0', '3+2', '5+0', '5+3', '10+0', '10+5', '15+10', '20+0', '30+0', '30+20', '60+0', '90+30']);
export function validTc(t) {
  t = String(t || ''); if (t === 'none') return 'none';
  const m = /^(\d{1,3}(?:\.\d{1,2})?)\+(\d{1,2})$/.exec(t); if (!m) return null;
  const base = +m[1], inc = +m[2]; if (base < 0.25 || base > 180 || inc > 60) return null;
  return String(Math.round(base * 100) / 100) + '+' + inc;
}
export function speedOf(tc) {
  if (!PRESET_TCS.has(String(tc || ''))) return null;
  const m = /^([\d.]+)\+(\d+)$/.exec(String(tc)), est = +m[1] * 60 + 40 * +m[2];
  return est < 180 ? 'bullet' : est < 480 ? 'blitz' : est < 1500 ? 'rapid' : 'classical';
}
const REPORT_REASONS = { cheat: 'Cheating', abuse: 'Abuse or harassment', name: 'Bad username or bio', spam: 'Spam', afk: 'Stalling or leaving games', other: 'Something else' };

export class AcctError extends Error { constructor(code, msg, extra) { super(msg); this.code = code; if (extra) Object.assign(this, extra); } }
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
const ratingsOf = (u) => ({ bullet: { r: u.r_bullet, n: u.n_bullet }, blitz: { r: u.r_blitz, n: u.n_blitz }, rapid: { r: u.r_rapid, n: u.n_rapid }, classical: { r: u.r_classical || 1200, n: u.n_classical | 0 } });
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
  async function migrateDms() {
    const done = await pool.query(`select 1 from kl_meta where k = 'dms_migrated'`); if (done.rows.length) return;
    await pool.query(`insert into kl_convs (kind, dm_key, created_at, last_at) select 'dm', least(a, b) || '-' || greatest(a, b), min(at), max(at) from kl_dms group by least(a, b), greatest(a, b) on conflict (dm_key) do nothing`);
    await pool.query(`insert into kl_conv_members (conv, uid) select c.id, x.u from kl_convs c cross join lateral (values (split_part(c.dm_key, '-', 1)::int), (split_part(c.dm_key, '-', 2)::int)) x(u) where c.kind = 'dm' and exists (select 1 from kl_users where id = x.u) on conflict do nothing`);
    await pool.query(`insert into kl_msgs (conv, uid, body, at) select c.id, d.a, d.body, d.at from kl_dms d join kl_convs c on c.dm_key = least(d.a, d.b) || '-' || greatest(d.a, d.b) order by d.id`);
    await pool.query(`update kl_conv_members m set last_read = coalesce((select max(id) from kl_msgs where conv = m.conv), 0)`);
    await pool.query(`insert into kl_meta (k, v) values ('dms_migrated', '1') on conflict do nothing`);
  }
  const q = async (sql, args) => {
    if (!ready) ready = pool.query(SCHEMA).then(() => pool.query('update kl_users set role = 2 where name_key = any($1) and role < 2', [ADMINS])).then(() => migrateDms()).catch((e) => { ready = null; throw e; });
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
    if (isBanned(r)) throw new AcctError('banned', 'This account is ' + (r.banned_until === Infinity ? 'banned' : 'suspended ' + untilText(r.banned_until)) + (r.ban_reason ? ': ' + r.ban_reason : '.'),
      { appeal: appealToken(r.id), until: r.banned_until === Infinity ? 0 : +new Date(r.banned_until), reason: r.ban_reason || '' });
  }
  // record a punishment so the player can see it and appeal it
  async function punish(uid, kind, o) {
    o = o || {};
    const r = await q('insert into kl_punishments (uid, kind, reason, detail, by_staff, ends_at, game_id, report_id, case_id) values ($1,$2,$3,$4,$5,$6,$7,$8,$9) returning id',
      [uid, kind, o.reason || null, o.detail || null, o.by || null, o.ends || null, o.game || null, o.report || null, o.case || null]);
    return +r.rows[0].id;
  }
  const punRow = (p) => ({ id: +p.id, kind: p.kind, name: PUN_NAMES[p.kind] || p.kind, reason: p.reason || '', detail: p.detail || '', at: +p.created_at, ends: p.ends_at === Infinity ? 0 : p.ends_at ? +p.ends_at : null,
    status: p.status === 1 ? 'lifted' : p.status === 3 ? 'removed' : (p.kind === 'mute' || p.kind === 'suspend') && p.ends_at && p.ends_at !== Infinity && +p.ends_at < Date.now() ? 'over' : 'active' });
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
    async dmUnread(me) { // unread direct messages per friend
      const r = await q(`select o.uid, count(*)::int n from kl_conv_members m join kl_convs c on c.id = m.conv and c.kind = 'dm' join kl_conv_members o on o.conv = m.conv and o.uid <> m.uid
        join kl_msgs x on x.conv = m.conv and x.id > m.last_read and x.uid = o.uid where m.uid = $1 group by o.uid`, [me]);
      const out = {}; r.rows.forEach((x) => { out[x.uid] = x.n; }); return out;
    },

    /* ================= chats: direct messages and small groups ================= */
    async meta(k, v) { if (v === undefined) { const r = await q('select v from kl_meta where k = $1', [k]); return r.rows.length ? r.rows[0].v : null; } await q('insert into kl_meta (k, v) values ($1, $2) on conflict (k) do update set v = $2', [k, v]); },
    async shareClub(a, b) { const r = await q('select 1 from kl_club_members x join kl_club_members y on y.club = x.club where x.uid = $1 and y.uid = $2 limit 1', [a, b]); return r.rows.length > 0; },
    // can `me` start a chat with `to`? returns 'ok', 'request' (lands in their requests) or throws
    async canMessage(me, to) {
      if (me === to) throw new AcctError('bad', 'That\'s you');
      const u = await loadUser(to);
      if (await this.blockedEither(me, to)) throw new AcctError('blocked', 'You can\'t message this player');
      if (await this.areFriends(me, to)) return 'ok';
      const pv = u.msg_privacy || 'friends';
      if (pv === 'clubs' && (await this.shareClub(me, to))) return 'ok';
      if (pv === 'anyone') return 'request';
      throw new AcctError('privacy', u.name + ' only takes messages from ' + (pv === 'clubs' ? 'friends and club mates' : 'friends'));
    },
    async member(me, conv) { const r = await q('select m.*, c.kind, c.name cname, c.owner from kl_conv_members m join kl_convs c on c.id = m.conv where m.conv = $1 and m.uid = $2', [conv | 0, me]); if (!r.rows.length) throw new AcctError('gone', 'You\'re not in this chat'); return r.rows[0]; },
    async convMembers(conv) { const r = await q('select uid, muted_until, request, hidden from kl_conv_members where conv = $1', [conv | 0]); return r.rows; },
    async dmOpen(me, to) {
      to = to | 0; const key = Math.min(me, to) + '-' + Math.max(me, to);
      const ex = await q('select id from kl_convs where dm_key = $1', [key]);
      if (ex.rows.length) { const id = +ex.rows[0].id; await q('insert into kl_conv_members (conv, uid) values ($1, $2), ($1, $3) on conflict do nothing', [id, me, to]); await q('update kl_conv_members set hidden = false where conv = $1 and uid = $2', [id, me]); return { id }; }
      const how = await this.canMessage(me, to);
      const r = await q('insert into kl_convs (kind, dm_key) values ($1, $2) returning id', ['dm', key]), id = +r.rows[0].id;
      await q('insert into kl_conv_members (conv, uid, request) values ($1, $2, false), ($1, $3, $4)', [id, me, to, how === 'request']);
      return { id };
    },
    msgRow(x, names) {
      return { id: +x.id, conv: +x.conv, from: x.uid ? { id: x.uid, name: x.name || 'Deleted', av: x.avatar || null, v: isVerified(x) ? 1 : 0 } : null,
        body: x.deleted ? null : x.body, card: x.deleted ? null : x.card || null, deleted: !!x.deleted, sys: !!x.sys, edited: !!x.edited_at, at: +x.at,
        reactions: x.reactions || null, reply: x.reply_to ? { id: +x.reply_to, name: x.rname || '', body: x.rdel ? null : (x.rbody || (x.rcard ? '[' + (x.rcard.type || 'card') + ']' : '')).slice(0, 120) } : null };
    },
    async convs(me) {
      const r = await q(`select c.id, c.kind, c.name, c.last_at, m.last_read, m.muted_until, m.request,
          (select count(*)::int from kl_msgs x where x.conv = c.id and x.id > m.last_read and x.uid is distinct from $1 and not x.sys) unread,
          (select row_to_json(t) from (select x.id, x.body, x.card, x.deleted, x.sys, x.uid, u.name, x.at from kl_msgs x left join kl_users u on u.id = x.uid where x.conv = c.id order by x.id desc limit 1) t) last,
          (select json_agg(json_build_object('id', u.id, 'name', u.name, 'av', u.avatar, 'badges', u.badges, 'role', u.role, 'last_read', o.last_read) order by o.joined_at) from kl_conv_members o join kl_users u on u.id = o.uid where o.conv = c.id and o.uid <> $1) others
        from kl_conv_members m join kl_convs c on c.id = m.conv where m.uid = $1 and not m.hidden order by c.last_at desc limit 80`, [me]);
      return r.rows.filter((x) => x.kind === 'group' || x.last).map((x) => ({
        id: +x.id, kind: x.kind, name: x.kind === 'group' ? x.name : (x.others && x.others[0] ? x.others[0].name : 'Deleted player'),
        others: (x.others || []).map((o) => ({ id: o.id, name: o.name, av: o.av || null, v: isVerified(o) ? 1 : 0, read: +o.last_read || 0 })),
        unread: x.unread, muted: x.muted_until ? (x.muted_until === Infinity ? 0 : +x.muted_until) : null, request: x.request, at: +x.last_at,
        last: x.last ? { id: +x.last.id, from: x.last.uid, name: x.last.name, body: x.last.deleted ? null : x.last.body, card: x.last.deleted ? null : x.last.card, deleted: x.last.deleted, sys: x.last.sys } : null
      }));
    },
    async history(me, conv, before) {
      const M = await this.member(me, conv);
      const r = await q(`select x.*, u.name, u.avatar, u.badges, u.role, r.body rbody, r.card rcard, r.deleted rdel, ru.name rname from kl_msgs x left join kl_users u on u.id = x.uid
          left join kl_msgs r on r.id = x.reply_to left join kl_users ru on ru.id = r.uid where x.conv = $1 ${before ? 'and x.id < $2' : ''} order by x.id desc limit 60`, before ? [conv | 0, before | 0] : [conv | 0]);
      const mem = await q(`select u.id, u.name, u.avatar, u.badges, u.role, m.role mrole, m.last_read from kl_conv_members m join kl_users u on u.id = m.uid where m.conv = $1 order by m.joined_at`, [conv | 0]);
      return { id: conv | 0, kind: M.kind, name: M.cname, owner: M.owner, request: M.request, muted: M.muted_until ? (M.muted_until === Infinity ? 0 : +M.muted_until) : null,
        members: mem.rows.map((u) => ({ id: u.id, name: u.name, av: u.avatar || null, v: isVerified(u) ? 1 : 0, read: +u.last_read || 0, owner: u.id === M.owner })),
        msgs: r.rows.reverse().map((x) => this.msgRow(x)), more: r.rows.length === 60 };
    },
    cleanCard(c) {
      if (!c || typeof c !== 'object') return null;
      const t = String(c.type || '');
      if (t === 'position') { const fen = String(c.fen || '').slice(0, 100); if (!/^[1-8pnbrqkPNBRQK/]+ [wb] [KQkq-]+ [a-h1-8-]+ \d+ \d+$/.test(fen)) return null; return { type: t, fen, title: cleanText(c.title, 60) || null }; }
      if (t === 'game') { const moves = String(c.moves || '').replace(/[^a-h1-8qrbn ]/g, '').slice(0, 3000); return { type: t, id: c.id | 0 || null, moves, white: cleanText(c.white, 24), black: cleanText(c.black, 24), result: ['1-0', '0-1', '1/2-1/2', '*'].includes(c.result) ? c.result : '*', start: String(c.start || '').slice(0, 100) || null }; }
      if (t === 'challenge') { const tc = validTc(c.tc) || 'none'; return { type: t, tc, color: ['w', 'b', 'r'].includes(c.color) ? c.color : 'r', rated: !!c.rated && speedOf(tc) !== null, cid: String(c.cid || '').slice(0, 40) || null, daily: c.daily ? Math.max(1, Math.min(14, c.daily | 0)) : 0 }; }
      return null;
    },
    async send(me, conv, body, card, replyTo) {
      const M = await this.member(me, conv), u = await loadUser(me);
      if (isMuted(u)) throw new AcctError('muted', 'You\'re muted ' + untilText(u.muted_until) + '.');
      const others = (await this.convMembers(conv)).filter((x) => x.uid !== me);
      if (M.kind === 'dm' && others[0]) { if (await this.blockedEither(me, others[0].uid)) throw new AcctError('blocked', 'You can\'t message this player'); }
      const text = cleanWords(cleanText(body, 1000)), cd = this.cleanCard(card);
      if (!text && !cd) throw new AcctError('bad', 'Type a message first');
      let rep = null; if (replyTo) { const rr = await q('select id from kl_msgs where id = $1 and conv = $2', [replyTo | 0, conv | 0]); if (rr.rows.length) rep = replyTo | 0; }
      const r = await q('insert into kl_msgs (conv, uid, body, card, reply_to) values ($1, $2, $3, $4, $5) returning id', [conv | 0, me, text || null, cd ? JSON.stringify(cd) : null, rep]);
      const id = +r.rows[0].id;
      await q('update kl_convs set last_at = now() where id = $1', [conv | 0]);
      // replying to a message request accepts it; a new message brings the chat back for anyone who hid it
      await q('update kl_conv_members set request = false, last_read = greatest(last_read, $3) where conv = $1 and uid = $2', [conv | 0, me, id]);
      await q('update kl_conv_members set hidden = false where conv = $1', [conv | 0]);
      await q('delete from kl_msgs where conv = $1 and id < (select coalesce(min(id), 0) from (select id from kl_msgs where conv = $1 order by id desc limit 1000) t)', [conv | 0]);
      const row = (await q(`select x.*, u.name, u.avatar, u.badges, u.role, r.body rbody, r.card rcard, r.deleted rdel, ru.name rname from kl_msgs x left join kl_users u on u.id = x.uid left join kl_msgs r on r.id = x.reply_to left join kl_users ru on ru.id = r.uid where x.id = $1`, [id])).rows[0];
      return { msg: this.msgRow(row), kind: M.kind, name: M.cname, members: (await this.convMembers(conv)) };
    },
    async ownMsg(me, id) {
      const r = await q('select * from kl_msgs where id = $1', [id | 0]); const x = r.rows[0];
      if (!x || x.uid !== me || x.sys) throw new AcctError('gone', 'You can only change your own messages');
      if (x.deleted) throw new AcctError('gone', 'That message was deleted');
      if (Date.now() - +x.at > EDIT_WINDOW) throw new AcctError('late', 'Messages can only be changed for 10 minutes');
      await this.member(me, x.conv); return x;
    },
    async editMsg(me, id, body) {
      const x = await this.ownMsg(me, id), text = cleanWords(cleanText(body, 1000));
      if (!text) throw new AcctError('bad', 'Type something');
      await q('update kl_msgs set body = $2, edited_at = now() where id = $1', [x.id, text]);
      return { conv: +x.conv, id: +x.id, body: text, members: await this.convMembers(x.conv) };
    },
    async deleteMsg(me, id) {
      const x = await this.ownMsg(me, id);
      await q('update kl_msgs set deleted = true where id = $1', [x.id]); // the text is kept for moderation only
      return { conv: +x.conv, id: +x.id, members: await this.convMembers(x.conv) };
    },
    async react(me, id, emoji) {
      if (!REACTS.includes(emoji)) throw new AcctError('bad', 'Unknown reaction');
      const r = await q('select * from kl_msgs where id = $1', [id | 0]); const x = r.rows[0];
      if (!x || x.deleted || x.sys) throw new AcctError('gone', 'That message is gone');
      await this.member(me, x.conv);
      const R = x.reactions || {}, list = R[emoji] || [];
      R[emoji] = list.includes(me) ? list.filter((u) => u !== me) : list.concat([me]).slice(0, 50);
      if (!R[emoji].length) delete R[emoji];
      await q('update kl_msgs set reactions = $2 where id = $1', [x.id, Object.keys(R).length ? JSON.stringify(R) : null]);
      return { conv: +x.conv, id: +x.id, reactions: Object.keys(R).length ? R : null, members: await this.convMembers(x.conv) };
    },
    async readUpTo(me, conv, upto) {
      await this.member(me, conv);
      const r = await q('update kl_conv_members set last_read = greatest(last_read, least($3::bigint, (select coalesce(max(id), 0) from kl_msgs where conv = $1))) where conv = $1 and uid = $2 returning last_read', [conv | 0, me, upto | 0]);
      return { conv: conv | 0, upto: +r.rows[0].last_read, members: await this.convMembers(conv) };
    },
    async sysMsg(conv, text) { const r = await q('insert into kl_msgs (conv, body, sys) values ($1, $2, true) returning id', [conv, text]); await q('update kl_convs set last_at = now() where id = $1', [conv]); return +r.rows[0].id; },
    async groupNew(me, name, uids) {
      const nm = cleanWords(cleanText(name, 30)); if (!nm) throw new AcctError('bad', 'Give the group a name');
      const ids = [...new Set((uids || []).map((x) => x | 0).filter((x) => x && x !== me))];
      if (ids.length < 2) throw new AcctError('bad', 'Pick at least two friends (one friend? just message them)');
      if (ids.length + 1 > GROUP_MAX) throw new AcctError('bad', 'Groups can have up to ' + GROUP_MAX + ' people');
      for (const id of ids) if (!(await this.areFriends(me, id)) || (await this.blockedEither(me, id))) throw new AcctError('bad', 'You can only add friends');
      const r = await q('insert into kl_convs (kind, name, owner) values ($1, $2, $3) returning id', ['group', nm, me]), id = +r.rows[0].id;
      await q('insert into kl_conv_members (conv, uid, role) select $1, x, case when x = $2 then 2 else 0 end from unnest($3::int[]) x', [id, me, [me].concat(ids)]);
      const u = await loadUser(me); await this.sysMsg(id, u.name + ' created the group');
      return { id, members: await this.convMembers(id) };
    },
    async groupEdit(me, conv, m) {
      const M = await this.member(me, conv); if (M.kind !== 'group') throw new AcctError('bad', 'Not a group');
      const u = await loadUser(me), before = await this.convMembers(conv);
      if (m.op === 'rename') { const nm = cleanWords(cleanText(m.name, 30)); if (!nm) throw new AcctError('bad', 'Give the group a name'); await q('update kl_convs set name = $2 where id = $1', [conv | 0, nm]); await this.sysMsg(conv | 0, u.name + ' renamed the group to "' + nm + '"'); }
      else if (m.op === 'add') {
        const id = m.uid | 0; if (!(await this.areFriends(me, id)) || (await this.blockedEither(me, id))) throw new AcctError('bad', 'You can only add friends');
        if (before.length >= GROUP_MAX) throw new AcctError('full', 'Groups can have up to ' + GROUP_MAX + ' people');
        const t = await loadUser(id); await q('insert into kl_conv_members (conv, uid, last_read) values ($1, $2, (select coalesce(max(id), 0) from kl_msgs where conv = $1)) on conflict do nothing', [conv | 0, id]); await this.sysMsg(conv | 0, u.name + ' added ' + t.name);
      } else if (m.op === 'kick') {
        if (M.owner !== me) throw new AcctError('forbidden', 'Only the group owner can remove people');
        const t = await loadUser(m.uid | 0); await q('delete from kl_conv_members where conv = $1 and uid = $2', [conv | 0, t.id]); await this.sysMsg(conv | 0, u.name + ' removed ' + t.name);
      } else if (m.op === 'leave') {
        await q('delete from kl_conv_members where conv = $1 and uid = $2', [conv | 0, me]); await this.sysMsg(conv | 0, u.name + ' left');
        if (M.owner === me) { const nx = await q('select uid from kl_conv_members where conv = $1 order by joined_at limit 1', [conv | 0]); if (nx.rows.length) await q('update kl_convs set owner = $2 where id = $1', [conv | 0, nx.rows[0].uid]); else await q('delete from kl_convs where id = $1', [conv | 0]); }
      } else throw new AcctError('bad', 'Unknown action');
      return { conv: conv | 0, members: before.concat(await this.convMembers(conv)).filter((x, i, a) => a.findIndex((y) => y.uid === x.uid) === i) };
    },
    async muteConv(me, conv, hours) {
      await this.member(me, conv); hours = +hours;
      const until = hours < 0 ? null : hours === 0 ? 'infinity' : new Date(Date.now() + Math.min(8760, hours) * 3600e3);
      await q('update kl_conv_members set muted_until = $3 where conv = $1 and uid = $2', [conv | 0, me, until]);
      return { ok: true };
    },
    async requestAnswer(me, conv, accept) {
      await this.member(me, conv);
      await q('update kl_conv_members set request = false, hidden = $3 where conv = $1 and uid = $2', [conv | 0, me, !accept]);
      return { ok: true };
    },
    async hideConv(me, conv) { await this.member(me, conv); await q('update kl_conv_members set hidden = true where conv = $1 and uid = $2', [conv | 0, me]); return { ok: true }; },
    async setPrivacy(me, v) { if (!['friends', 'clubs', 'anyone'].includes(v)) throw new AcctError('bad', 'Unknown setting'); await q('update kl_users set msg_privacy = $2 where id = $1', [me, v]); return { ok: true, privacy: v }; },
    async privacyOf(me) { const r = await q('select msg_privacy, push_prefs from kl_users where id = $1', [me]); return { privacy: r.rows[0].msg_privacy || 'friends', push: r.rows[0].push_prefs || null }; },

    /* ---------- daily games (days per move, the server checks every move) ---------- */
    // status: 0 invite, 1 playing, 2 finished, 3 declined/cancelled
    dailyRow(x, me) {
      const pos = new CC.Position(); const mv = x.moves ? x.moves.split(' ') : [];
      let last = null; for (const u of mv) { const m = CC.moveFromUci(pos, u); if (!m) break; pos.make(m); last = u; }
      const myColor = x.white === me ? 'w' : 'b', turn = pos.turn ? 'b' : 'w';
      return { id: +x.id, days: x.days, status: ['invite', 'playing', 'done', 'cancelled'][x.status], moves: x.moves, fen: pos.fen(), last,
        white: { id: x.white, name: x.wname || 'Deleted', av: x.wav || null }, black: { id: x.black, name: x.bname || 'Deleted', av: x.bav || null },
        my: myColor, turn, myTurn: x.status === 1 && turn === myColor, deadline: x.deadline ? +x.deadline : null, result: x.result, reason: x.reason,
        drawOffer: x.draw_by ? (x.draw_by === me ? 'me' : 'them') : null, invitedByMe: x.inviter === me, at: +(x.moved_at || x.created_at), gameId: x.game_id ? +x.game_id : null };
    },
    async dailyLoad(id) {
      const r = await q(`select d.*, w.name wname, w.avatar wav, b.name bname, b.avatar bav from kl_daily d left join kl_users w on w.id = d.white left join kl_users b on b.id = d.black where d.id = $1`, [id | 0]);
      if (!r.rows.length) throw new AcctError('gone', 'That game is gone'); return r.rows[0];
    },
    async dailyNew(me, to, days, color) {
      to = to | 0; days = DAILY_DAYS.includes(days | 0) ? days | 0 : 3;
      if (!(await this.areFriends(me, to)) || (await this.blockedEither(me, to))) throw new AcctError('bad', 'You can only start daily games with friends');
      const open = await q('select count(*)::int n from kl_daily where (white = $1 or black = $1) and status < 2', [me]);
      if (open.rows[0].n >= 30) throw new AcctError('full', 'You have 30 daily games going. Finish some first');
      const iAmWhite = color === 'w' ? true : color === 'b' ? false : Math.random() < 0.5;
      const r = await q('insert into kl_daily (white, black, inviter, days) values ($1, $2, $3, $4) returning id', [iAmWhite ? me : to, iAmWhite ? to : me, me, days]);
      return this.dailyRow(await this.dailyLoad(r.rows[0].id), me);
    },
    async dailyAnswer(me, id, accept) {
      const x = await this.dailyLoad(id);
      if (x.status !== 0 || (x.white !== me && x.black !== me)) throw new AcctError('gone', 'That invite is no longer open');
      if (accept && x.inviter === me) throw new AcctError('bad', 'Waiting for your friend to accept');
      if (accept) await q('update kl_daily set status = 1, deadline = now() + make_interval(days => days), moved_at = now() where id = $1', [x.id]);
      else await q('update kl_daily set status = 3 where id = $1', [x.id]);
      return { game: this.dailyRow(await this.dailyLoad(id), me), other: x.white === me ? x.black : x.white };
    },
    async dailyList(me) {
      const r = await q(`select d.*, w.name wname, w.avatar wav, b.name bname, b.avatar bav from kl_daily d left join kl_users w on w.id = d.white left join kl_users b on b.id = d.black
        where (d.white = $1 or d.black = $1) and (d.status < 2 or (d.status = 2 and d.moved_at > now() - interval '7 days')) order by d.status, d.deadline nulls last, d.id desc limit 60`, [me]);
      return r.rows.map((x) => this.dailyRow(x, me));
    },
    async dailyGet(me, id) { const x = await this.dailyLoad(id); if (x.white !== me && x.black !== me) throw new AcctError('gone', 'That game is private'); return this.dailyRow(x, me); },
    async dailyFinish(x, result, reason) {
      const score = result === '1-0' ? 1 : result === '0-1' ? 0 : 0.5, plies = x.moves ? x.moves.split(' ').length : 0;
      const u = await q('update kl_daily set status = 2, result = $2, reason = $3, draw_by = null, moved_at = now() where id = $1 and status = 1 returning id', [x.id, result, reason]);
      if (!u.rows.length) return null;
      let gid = null;
      if (x.white && x.black && plies >= 2) { const g = await this.recordGame({ white: x.white, black: x.black, score, tc: 'daily' + x.days, reason, plies, moves: x.moves }); gid = g.gameId; await q('update kl_daily set game_id = $2 where id = $1', [x.id, gid]); }
      return gid;
    },
    async dailyMove(me, id, uci) {
      const x = await this.dailyLoad(id);
      if (x.status !== 1 || (x.white !== me && x.black !== me)) throw new AcctError('gone', 'This game is over');
      const pos = new CC.Position(), mv = x.moves ? x.moves.split(' ') : [], seen = {};
      const key = () => pos.fen().split(' ').slice(0, 4).join(' ');
      seen[key()] = 1;
      for (const u of mv) { pos.make(CC.moveFromUci(pos, u)); seen[key()] = (seen[key()] || 0) + 1; }
      if ((pos.turn ? x.black : x.white) !== me) throw new AcctError('turn', 'It\'s not your turn');
      const m = CC.moveFromUci(pos, String(uci || '').slice(0, 5));
      if (!m) throw new AcctError('illegal', 'That move isn\'t legal');
      pos.make(m); const k = key(); seen[k] = (seen[k] || 0) + 1;
      const moves = mv.concat([CC.uci(m)]).join(' ');
      await q('update kl_daily set moves = $2, moved_at = now(), deadline = now() + make_interval(days => days), reminded = false, draw_by = case when draw_by = $3 then draw_by else null end where id = $1', [x.id, moves, me]);
      x.moves = moves;
      let end = null;
      if (pos.isCheckmate()) end = [pos.turn ? '1-0' : '0-1', 'checkmate'];
      else if (pos.isStalemate()) end = ['1/2-1/2', 'stalemate'];
      else if (pos.insufficient()) end = ['1/2-1/2', 'insufficient material'];
      else if (seen[k] >= 3) end = ['1/2-1/2', 'repetition'];
      else if (pos.half >= 100) end = ['1/2-1/2', '50-move rule'];
      if (end) await this.dailyFinish(x, end[0], end[1]);
      return { game: this.dailyRow(await this.dailyLoad(id), me), other: x.white === me ? x.black : x.white, over: !!end };
    },
    async dailyAct(me, id, act) {
      const x = await this.dailyLoad(id);
      if (x.white !== me && x.black !== me) throw new AcctError('gone', 'That game is private');
      const other = x.white === me ? x.black : x.white;
      if (act === 'cancel') { if (x.status !== 0) throw new AcctError('bad', 'Already started'); await q('update kl_daily set status = 3 where id = $1', [x.id]); }
      else {
        if (x.status !== 1) throw new AcctError('gone', 'This game is over');
        if (act === 'resign') await this.dailyFinish(x, x.white === me ? '0-1' : '1-0', 'resignation');
        else if (act === 'draw') {
          if (x.draw_by && x.draw_by !== me) await this.dailyFinish(x, '1/2-1/2', 'agreement');
          else await q('update kl_daily set draw_by = $2 where id = $1', [x.id, me]);
        } else if (act === 'nodraw') { if (x.draw_by && x.draw_by !== me) await q('update kl_daily set draw_by = null where id = $1', [x.id]); }
        else throw new AcctError('bad', 'Unknown action');
      }
      return { game: this.dailyRow(await this.dailyLoad(id), me), other };
    },
    // run every few minutes: out of time → loss; less than 3 hours left → one reminder
    async dailySweep() {
      const out = { ended: [], remind: [] };
      const due = await q(`select * from kl_daily where status = 1 and deadline < now() limit 50`);
      for (const x of due.rows) {
        const plies = x.moves ? x.moves.split(' ').length : 0, whiteToMove = plies % 2 === 0;
        // a game abandoned before both sides moved is simply cancelled
        if (plies < 2) { await q('update kl_daily set status = 3, reason = $2 where id = $1', [x.id, 'abandoned']); out.ended.push({ id: +x.id, white: x.white, black: x.black, result: null }); continue; }
        await this.dailyFinish(x, whiteToMove ? '0-1' : '1-0', 'time');
        out.ended.push({ id: +x.id, white: x.white, black: x.black, result: whiteToMove ? '0-1' : '1-0' });
      }
      const soon = await q(`update kl_daily set reminded = true where status = 1 and not reminded and deadline < now() + interval '3 hours' and deadline > now() returning id, white, black, moves`);
      soon.rows.forEach((x) => { const plies = x.moves ? x.moves.split(' ').length : 0; out.remind.push({ id: +x.id, uid: plies % 2 === 0 ? x.white : x.black, other: plies % 2 === 0 ? x.black : x.white }); });
      return out;
    },

    /* ---------- push subscriptions and preferences ---------- */
    async pushSub(me, sub) {
      const ep = String(sub && sub.endpoint || ''), k = (sub && sub.keys) || {};
      if (!/^https:\/\//.test(ep) || ep.length > 800 || !k.p256dh || !k.auth) throw new AcctError('bad', 'That notification setup didn\'t work');
      await q('insert into kl_push (uid, endpoint, p256dh, auth) values ($1, $2, $3, $4) on conflict (endpoint) do update set uid = $1, p256dh = $3, auth = $4', [me, ep, String(k.p256dh).slice(0, 200), String(k.auth).slice(0, 100)]);
      await q('delete from kl_push where uid = $1 and id not in (select id from kl_push where uid = $1 order by id desc limit 8)', [me]);
      return { ok: true };
    },
    async pushUnsub(endpoint) { await q('delete from kl_push where endpoint = $1', [String(endpoint || '')]); return { ok: true }; },
    async pushTargets(uid) { const r = await q('select p.endpoint, p.p256dh, p.auth, u.push_prefs from kl_push p join kl_users u on u.id = p.uid where p.uid = $1', [uid]); return r.rows; },
    async setPushPrefs(me, p) {
      const keys = ['challenge', 'friend', 'msg', 'move', 'club', 'appeal', 'daily'], out = {};
      keys.forEach((k) => { out[k] = !(p && p[k] === false); });
      const qh = p && p.quiet; out.quiet = qh && qh.on ? { on: true, from: /^\d\d:\d\d$/.test(qh.from) ? qh.from : '22:00', to: /^\d\d:\d\d$/.test(qh.to) ? qh.to : '08:00', tz: Math.max(-840, Math.min(840, qh.tz | 0)) } : { on: false };
      await q('update kl_users set push_prefs = $2 where id = $1', [me, JSON.stringify(out)]);
      return { ok: true, prefs: out };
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
      const r = await q(`select id, kind, data, at, seen from kl_notifs where uid = $1 and kind <> 'clubinv' order by id desc limit 60`, [me]);
      return r.rows.map((x) => ({ id: +x.id, kind: x.kind, data: x.data, at: +x.at, seen: x.seen }));
    },
    async notifSeen(me) { await q('update kl_notifs set seen = true where uid = $1 and not seen', [me]); },
    async counts(me) {
      const r = await q(`select (select count(*)::int from kl_notifs where uid = $1 and not seen and kind <> 'clubinv') notifs,
        (select count(*)::int from kl_conv_members m where m.uid = $1 and not m.request and not m.hidden and (m.muted_until is null or m.muted_until < now())
          and exists (select 1 from kl_msgs x where x.conv = m.conv and x.id > m.last_read and x.uid is distinct from $1 and not x.sys)) dms,
        (select count(*)::int from kl_conv_members m where m.uid = $1 and m.request and not m.hidden) requests`, [me]);
      return r.rows[0];
    },

    /* ---------- rated games and leaderboards ---------- */
    async recordGame(g) {
      // g: { white, black, score (1 white won, 0.5 draw, 0 black won), tc, reason, plies, moves }
      const speed = speedOf(g.tc);
      const c = await pool.connect();
      try {
        await c.query('begin');
        const r = await c.query('select id, r_bullet, r_blitz, r_rapid, r_classical, n_bullet, n_blitz, n_rapid, n_classical from kl_users where id = any($1) for update', [[g.white, g.black]]);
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
    /* ---------- rating history (for the insights charts) ---------- */
    async ratingHistory(uid) {
      const r = await q(`select at, speed, case when white = $1 then w_new else b_new end as r from kl_games where (white = $1 or black = $1) and speed is not null and not voided order by id desc limit 300`, [uid | 0]);
      return r.rows.reverse().map((x) => ({ at: +x.at, s: x.speed, r: x.r }));
    },

    /* ---------- clubs: small groups with a chat and a leaderboard ---------- */
    async clubsFor(me, qs) {
      const mine = await q(`select c.*, m.role myrole, (select count(*)::int from kl_club_members x where x.club = c.id) members from kl_club_members m join kl_clubs c on c.id = m.club where m.uid = $1 order by c.name_key`, [me]);
      const k = String(qs || '').toLowerCase().replace(/[^a-z0-9 _'-]/g, '').slice(0, 24);
      const disc = await q(`select c.*, (select count(*)::int from kl_club_members x where x.club = c.id) members from kl_clubs c
          where c.id not in (select club from kl_club_members where uid = $1) ${k ? "and c.name_key like '%' || $2 || '%'" : ''} order by members desc, c.id desc limit 20`, k ? [me, k] : [me]);
      const f = (c) => ({ id: c.id, name: c.name, about: c.about || '', open: c.open, members: c.members, role: c.myrole === undefined ? null : c.myrole });
      return { mine: mine.rows.map(f), discover: disc.rows.map(f) };
    },
    async club(me, id, viewerRole) {
      const r = await q(`select c.*, (select count(*)::int from kl_club_members x where x.club = c.id) members from kl_clubs c where c.id = $1`, [id | 0]);
      if (!r.rows.length) throw new AcctError('gone', 'That club doesn\'t exist anymore');
      const c = r.rows[0];
      const mem = await q(`select m.role, m.joined_at, u.id, u.name, u.avatar, u.badges, u.role urole, u.r_bullet, u.r_blitz, u.r_rapid, u.r_classical, u.n_bullet, u.n_blitz, u.n_rapid, u.n_classical from kl_club_members m join kl_users u on u.id = m.uid where m.club = $1 order by m.role desc, u.name_key`, [c.id]);
      const myRole = (mem.rows.find((x) => x.id === me) || {}).role;
      const members = mem.rows.map((x) => ({ id: x.id, name: x.name, av: x.avatar || null, v: isVerified(x) ? 1 : 0, role: x.role, ratings: ratingsOf(x) }));
      const msgs = myRole !== undefined || viewerRole >= 2 ? (await q(`select m.id, m.body, m.at, u.id uid, u.name, u.avatar, u.badges from kl_club_msgs m left join kl_users u on u.id = m.uid where m.club = $1 order by m.id desc limit 60`, [c.id])).rows.reverse().map((x) => ({ id: +x.id, body: x.body, at: +x.at, from: { id: x.uid, name: x.name || 'Deleted', av: x.avatar || null, v: isVerified(x) ? 1 : 0 } })) : [];
      return { id: c.id, name: c.name, about: c.about || '', open: c.open, created: +c.created_at, members, myRole: myRole === undefined ? null : myRole, msgs };
    },
    async clubCreate(me, name, about, open) {
      name = String(name || '').trim().replace(/\s+/g, ' ');
      if (!CLUB_NAME_RE.test(name)) throw new AcctError('name', 'Club names are 3–24 letters, numbers, spaces, - _ or \'');
      if (nameIsBad(name.replace(/[ '-]/g, '_'))) throw new AcctError('name', 'Pick a different club name');
      const n = await q('select count(*)::int n from kl_club_members where uid = $1', [me]);
      if (n.rows[0].n >= CLUBS_PER_PLAYER) throw new AcctError('limit', 'You can be in up to ' + CLUBS_PER_PLAYER + ' clubs');
      try {
        const r = await q('insert into kl_clubs (name, name_key, about, owner, open) values ($1, $2, $3, $4, $5) returning id', [name, name.toLowerCase(), cleanWords(cleanText(about, 200)) || null, me, open !== false]);
        await q('insert into kl_club_members (club, uid, role) values ($1, $2, 2)', [r.rows[0].id, me]);
        return { id: r.rows[0].id };
      } catch (e) { if (e.code === '23505') throw new AcctError('taken', 'There\'s already a club with that name'); throw e; }
    },
    async clubJoin(me, id, invited) {
      const c = await q('select *, (select count(*)::int from kl_club_members x where x.club = kl_clubs.id) members from kl_clubs where id = $1', [id | 0]);
      if (!c.rows.length) throw new AcctError('gone', 'That club doesn\'t exist anymore');
      if (!c.rows[0].open && !invited) throw new AcctError('closed', 'This club is invite-only');
      if (c.rows[0].members >= CLUB_MAX) throw new AcctError('full', 'This club is full');
      const n = await q('select count(*)::int n from kl_club_members where uid = $1', [me]);
      if (n.rows[0].n >= CLUBS_PER_PLAYER) throw new AcctError('limit', 'You can be in up to ' + CLUBS_PER_PLAYER + ' clubs');
      await q('insert into kl_club_members (club, uid) values ($1, $2) on conflict do nothing', [id | 0, me]);
      return { ok: true };
    },
    async clubLeave(me, id) {
      const m = await q('delete from kl_club_members where club = $1 and uid = $2 returning role', [id | 0, me]);
      if (m.rows.length && m.rows[0].role === 2) { // the owner left: hand the club to the longest-standing member, or close it
        const nx = await q('select uid from kl_club_members where club = $1 order by role desc, joined_at limit 1', [id | 0]);
        if (nx.rows.length) { await q('update kl_club_members set role = 2 where club = $1 and uid = $2', [id | 0, nx.rows[0].uid]); await q('update kl_clubs set owner = $2 where id = $1', [id | 0, nx.rows[0].uid]); }
        else await q('delete from kl_clubs where id = $1', [id | 0]);
      }
      return { ok: true };
    },
    // invites to invite-only clubs, kept in the player's inbox for a week
    async addClubInvite(uid, club) { await q(`insert into kl_notifs (uid, kind, data) values ($1, 'clubinv', $2)`, [uid, { club }]); },
    async hasClubInvite(uid, club) { const r = await q(`select 1 from kl_notifs where uid = $1 and kind = 'clubinv' and (data->>'club')::int = $2 and at > now() - interval '7 days'`, [uid, club]); return r.rows.length > 0; },
    async clubRole(me, id) { const r = await q('select role from kl_club_members where club = $1 and uid = $2', [id | 0, me]); return r.rows.length ? r.rows[0].role : null; },
    async clubManage(me, id, m, staff) {
      const role = staff ? 2 : await this.clubRole(me, id);
      if (role === null || role < 1) throw new AcctError('forbidden', 'Only the club owner and officers can do that');
      if (m.op === 'edit') { await q('update kl_clubs set about = $2, open = $3 where id = $1', [id | 0, cleanWords(cleanText(m.about, 200)) || null, m.open !== false]); return { ok: true }; }
      if (m.op === 'kick' || m.op === 'promote' || m.op === 'demote') {
        const t = await this.clubRole(m.uid | 0, id); if (t === null) throw new AcctError('gone', 'Not a member');
        if (t >= role && !staff) throw new AcctError('forbidden', 'You can\'t do that to them');
        if (m.op === 'kick') await q('delete from kl_club_members where club = $1 and uid = $2', [id | 0, m.uid | 0]);
        else { if (role < 2) throw new AcctError('forbidden', 'Only the owner can change roles'); await q('update kl_club_members set role = $3 where club = $1 and uid = $2', [id | 0, m.uid | 0, m.op === 'promote' ? 1 : 0]); }
        return { ok: true };
      }
      if (m.op === 'delete') { if (role < 2) throw new AcctError('forbidden', 'Only the owner can delete the club'); await q('delete from kl_clubs where id = $1', [id | 0]); return { ok: true, deleted: true }; }
      throw new AcctError('bad', 'Unknown action');
    },
    async clubSay(me, id, body) {
      const u = await loadUser(me);
      if (isMuted(u)) throw new AcctError('muted', 'You\'re muted ' + untilText(u.muted_until) + '.');
      if ((await this.clubRole(me, id)) === null) throw new AcctError('forbidden', 'Join the club to chat');
      const text = cleanWords(cleanText(body, 400)); if (!text) throw new AcctError('bad', 'Type a message first');
      const r = await q('insert into kl_club_msgs (club, uid, body) values ($1, $2, $3) returning id, at', [id | 0, me, text]);
      await q('delete from kl_club_msgs where club = $1 and id < (select coalesce(min(id), 0) from (select id from kl_club_msgs where club = $1 order by id desc limit 300) t)', [id | 0]);
      const members = (await q('select uid from kl_club_members where club = $1', [id | 0])).rows.map((x) => x.uid);
      return { msg: { id: +r.rows[0].id, body: text, at: +r.rows[0].at, from: { id: me, name: u.name, av: u.avatar || null, v: isVerified(u) ? 1 : 0 } }, members };
    },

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
          const pid = await punish(u.id, 'warn', { reason: msg, by: adminId, report: m.report, case: m.case });
          log('warn', u.id, msg, { op: 'unwarn', id: u.id, pid });
          return { ok: true, warned: u.id, message: msg };
        }
        case 'unwarn': { if (!m._undo) break; await q('update kl_users set warn_count = greatest(0, warn_count - 1) where id = $1', [id]); if (m.pid) await q('update kl_punishments set status = 3, lifted_at = now() where id = $1', [m.pid]); log('remove-warning', id); return { ok: true }; }
        case 'mute': {
          const u = await target(), hours = Math.min(isAdm ? 24 * 365 : 72, Math.max(1, Math.round(+m.hours || 24)));
          await q('update kl_users set muted_until = now() + make_interval(hours => $2::int) where id = $1', [u.id, hours]);
          const pid = await punish(u.id, 'mute', { reason: cleanText(m.reason, 160) || null, detail: hours + ' h', by: adminId, ends: new Date(Date.now() + hours * 3600e3), report: m.report, case: m.case });
          log('mute', u.id, hours + ' h', { op: 'restoremute', id: u.id, until: u.muted_until && isMuted(u) ? +new Date(u.muted_until) : null, pid });
          return { ok: true, muted: u.id, until: Date.now() + hours * 3600e3 };
        }
        case 'unmute': {
          const u = await target(); await q('update kl_users set muted_until = null where id = $1', [u.id]);
          log('unmute', u.id, null, { op: 'restoremute', id: u.id, until: isMuted(u) ? +new Date(u.muted_until) : null }); return { ok: true, muted: u.id, until: 0 };
        }
        case 'restoremute': {
          if (!m._undo) break;
          await q('update kl_users set muted_until = $2 where id = $1', [id, m.until ? new Date(+m.until) : null]);
          if (m.pid) await q('update kl_punishments set status = 3, lifted_at = now() where id = $1', [m.pid]);
          log('undo-mute', id); return { ok: true, muted: id, until: m.until ? +m.until : 0 };
        }
        case 'ban': {
          const u = await target(), hours = +m.hours || 0, reason = cleanText(m.reason, 120) || null;
          if (!isAdm && (hours <= 0 || hours > 72)) throw new AcctError('forbidden', 'Moderators can suspend for up to 3 days');
          const prev = { op: 'restoreban', id: u.id, until: isBanned(u) ? (u.banned_until === Infinity ? 'infinity' : +new Date(u.banned_until)) : null, reason: u.ban_reason || null };
          if (hours > 0) await q('update kl_users set banned_until = now() + make_interval(hours => $2::int), ban_reason = $3 where id = $1', [u.id, Math.min(Math.round(hours), 24 * 3650), reason]);
          else await q(`update kl_users set banned_until = 'infinity', ban_reason = $2 where id = $1`, [u.id, reason]);
          await q('delete from kl_sessions where user_id = $1', [u.id]);
          prev.pid = await punish(u.id, hours > 0 ? 'suspend' : 'ban', { reason, detail: hours > 0 ? hours + ' h' : 'permanent', by: adminId, ends: hours > 0 ? new Date(Date.now() + Math.round(hours) * 3600e3) : 'infinity', report: m.report, case: m.case });
          log(hours > 0 ? 'suspend' : 'ban', u.id, (hours > 0 ? hours + ' h' : 'permanent') + (reason ? ' — ' + reason : ''), prev);
          return { ok: true, kick: u.id };
        }
        case 'unban': {
          const u = await target();
          await q('update kl_users set banned_until = null, ban_reason = null where id = $1', [u.id]);
          await q(`update kl_punishments set status = 3, lifted_at = now() where uid = $1 and kind in ('suspend','ban') and status = 0`, [u.id]);
          log('unban', u.id, null, { op: 'restoreban', id: u.id, until: isBanned(u) ? (u.banned_until === Infinity ? 'infinity' : +new Date(u.banned_until)) : null, reason: u.ban_reason || null });
          return { ok: true };
        }
        case 'restoreban': {
          if (!m._undo) break;
          const until = m.until === 'infinity' ? 'infinity' : m.until ? new Date(+m.until) : null;
          await q('update kl_users set banned_until = $2, ban_reason = $3 where id = $1', [id, until, m.reason || null]);
          if (until) await q('delete from kl_sessions where user_id = $1', [id]);
          if (m.pid) await q('update kl_punishments set status = 3, lifted_at = now() where id = $1', [m.pid]);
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
          // open reports stay anonymous until someone decides them
          return r.rows.map((row) => {
            const x = reportRow(row); if (!x.open) return x;
            const names = [[row.tname, '[reported player]'], [row.rname, '[reporter]']];
            return { ...x, note: scrub(x.note, names), context: scrub(x.context, names), reporter: x.reporter ? { label: 'Reporter', v: x.reporter.v, staff: x.reporter.staff } : null, target: { label: 'Reported player' }, blind: true };
          });
        }
        case 'queue': {
          const r = await q(`select count(*)::int open, count(*) filter (where priority >= 100)::int high,
            count(*) filter (where claimed_by is not null and claimed_at > now() - interval '15 minutes')::int claimed from kl_reports where status = 0`);
          const c = await q(`select count(*)::int open, count(*) filter (where score >= 75)::int high from kl_cases where status = 0`);
          const a = await q(`select count(*)::int open from kl_appeals where status = 0`);
          return { ...r.rows[0], cases: c.rows[0].open, casesHigh: c.rows[0].high, appeals: a.rows[0].open };
        }

        /* ---- anticheat cases: staff always decide, nothing is punished automatically ---- */
        case 'casenext': case 'caseopen': {
          let cid = +m.case | 0;
          if (op === 'casenext') {
            const c = await pool.connect();
            try {
              await c.query('begin');
              const r = await c.query(`select id from kl_cases where status = 0 and (claimed_by is null or claimed_by = $1 or claimed_at < now() - interval '15 minutes')
                order by (claimed_by = $1) desc nulls last, score desc, id limit 1 for update skip locked`, [adminId]);
              cid = r.rows.length ? +r.rows[0].id : 0;
              if (cid) await c.query('update kl_cases set claimed_by = $2, claimed_at = now() where id = $1', [cid, adminId]);
              await c.query('commit');
            } catch (e) { await c.query('rollback').catch(() => { }); throw e; } finally { c.release(); }
            if (!cid) return { none: true };
          } else await q(`update kl_cases set claimed_by = $2, claimed_at = now() where id = $1 and status = 0 and (claimed_by is null or claimed_at < now() - interval '15 minutes')`, [cid, adminId]);
          return this.caseEvidence(cid, adminId);
        }
        case 'caserelease': { await q('update kl_cases set claimed_by = null, claimed_at = null where id = $1 and claimed_by = $2', [+m.case | 0, adminId]); return { ok: true }; }
        case 'cases': {
          const r = await q(`select c.id, c.score, c.status, c.outcome, c.created_at, c.source, h.name hname from kl_cases c left join kl_users h on h.id = c.handled_by order by c.status, c.score desc, c.id desc limit 60`);
          return r.rows.map((x) => ({ id: +x.id, score: x.score, open: x.status === 0, outcome: x.outcome, at: +x.created_at, source: x.source, by: x.hname }));
        }
        case 'caseresolve': {
          const cid = +m.case | 0, cr = await q('select * from kl_cases where id = $1', [cid]);
          if (!cr.rows.length || cr.rows[0].status !== 0) throw new AcctError('gone', 'That case was already handled');
          const C = cr.rows[0];
          if (C.claimed_by && C.claimed_by !== adminId && C.claimed_at && Date.now() - +new Date(C.claimed_at) < 15 * 60e3) throw new AcctError('claimed', 'Another staff member is handling this case');
          const act = String(m.action || 'clear'), out = { ok: true }, reason = cleanText(m.reason, 160) || 'Fair play: engine use or other help in online games';
          let outcome = act === 'clear' ? 'Cleared (no cheating found)' : '';
          if (m.removePoints && C.game_id) {
            if (!isAdm) throw new AcctError('forbidden', 'Only admins can remove rating points');
            await this.admin(adminId, { op: 'void', game: +C.game_id, on: true, id: C.uid, reason, case: cid });
            outcome += (outcome ? ', ' : '') + 'rating points removed';
          }
          if (act !== 'clear') {
            const sub = await this.admin(adminId, { op: act === 'suspend' ? 'ban' : act, id: C.uid, hours: m.hours, message: m.message || 'Our fair-play review found signs of outside help in your games. Please play on your own.', reason, case: cid });
            Object.assign(out, sub);
            outcome = (act === 'warn' ? 'Warned' : act === 'mute' ? 'Muted' : act === 'suspend' ? 'Suspended ' + (+m.hours || 24) + ' h' : 'Banned') + (outcome ? ', ' + outcome : '');
          }
          if (m.note) outcome += ' — ' + cleanText(m.note, 100);
          const ids = (await q('select id from kl_cases where uid = $1 and status = 0', [C.uid])).rows.map((x) => +x.id);
          await q('update kl_cases set status = 1, handled_by = $2, handled_at = now(), outcome = $3, claimed_by = null where id = any($1)', [ids, adminId, outcome]);
          log('resolve-case', C.uid, outcome, { op: 'reopencase', cases: ids });
          out.closed = ids.length; out.cleared = act === 'clear' && !m.removePoints;
          return out;
        }
        case 'reopencase': { if (!m._undo) break; await q('update kl_cases set status = 0, handled_by = null, handled_at = null, outcome = null where id = any($1)', [(m.cases || []).map((x) => +x | 0)]); log('reopen-cases', null); return { ok: true }; }

        /* ---- appeals: any staff member can decide; the player's name is never shown ---- */
        case 'appealnext': case 'appealopen': {
          let aid = +m.appeal | 0;
          if (op === 'appealnext') {
            const c = await pool.connect();
            try {
              await c.query('begin');
              const r = await c.query(`select a.id from kl_appeals a join kl_punishments p on p.id = a.pid where a.status = 0 and (a.claimed_by is null or a.claimed_by = $1 or a.claimed_at < now() - interval '15 minutes')
                order by (a.claimed_by = $1) desc nulls last, (p.kind in ('ban','suspend')) desc, a.id limit 1 for update of a skip locked`, [adminId]);
              aid = r.rows.length ? +r.rows[0].id : 0;
              if (aid) await c.query('update kl_appeals set claimed_by = $2, claimed_at = now() where id = $1', [aid, adminId]);
              await c.query('commit');
            } catch (e) { await c.query('rollback').catch(() => { }); throw e; } finally { c.release(); }
            if (!aid) return { none: true };
          } else await q(`update kl_appeals set claimed_by = $2, claimed_at = now() where id = $1 and status = 0 and (claimed_by is null or claimed_at < now() - interval '15 minutes')`, [aid, adminId]);
          return this.appealEvidence(aid, adminId);
        }
        case 'appealrelease': { await q('update kl_appeals set claimed_by = null, claimed_at = null where id = $1 and claimed_by = $2', [+m.appeal | 0, adminId]); return { ok: true }; }
        case 'appeals': {
          const r = await q(`select a.id, a.status, a.created_at, a.handled_at, p.kind, h.name hname from kl_appeals a join kl_punishments p on p.id = a.pid left join kl_users h on h.id = a.handled_by order by a.status, a.id desc limit 60`);
          return r.rows.map((x) => ({ id: +x.id, open: x.status === 0, accepted: x.status === 1, kind: PUN_NAMES[x.kind] || x.kind, at: +x.created_at, by: x.hname }));
        }
        case 'appealresolve': {
          const aid = +m.appeal | 0, ar = await q('select a.*, p.kind, p.uid puid, p.game_id, p.status pstatus, p.id ppid from kl_appeals a join kl_punishments p on p.id = a.pid where a.id = $1', [aid]);
          if (!ar.rows.length || ar.rows[0].status !== 0) throw new AcctError('gone', 'That appeal was already decided');
          const A = ar.rows[0], accept = m.accept === true, reply = cleanText(m.reply, 400);
          if (A.claimed_by && A.claimed_by !== adminId && A.claimed_at && Date.now() - +new Date(A.claimed_at) < 15 * 60e3) throw new AcctError('claimed', 'Another staff member is deciding this appeal');
          if (!accept && !reply) throw new AcctError('bad', 'Tell the player why the appeal was denied');
          const out = { ok: true, appealed: A.uid, accepted: accept };
          if (accept && A.pstatus === 0) {
            // lift the punishment
            if (A.kind === 'warn') await q('update kl_users set warn_count = greatest(0, warn_count - 1) where id = $1', [A.uid]);
            if (A.kind === 'mute') { await q('update kl_users set muted_until = null where id = $1', [A.uid]); out.muted = A.uid; out.until = 0; }
            if (A.kind === 'suspend' || A.kind === 'ban') await q('update kl_users set banned_until = null, ban_reason = null where id = $1', [A.uid]);
            if (A.kind === 'void' && A.game_id) {
              const gr = await q('select * from kl_games where id = $1 and voided', [A.game_id]);
              const g = gr.rows[0];
              if (g) {
                if (g.speed && g.w_old !== null && g.w_new !== null) for (const [uid, o, n] of [[g.white, g.w_old, g.w_new], [g.black, g.b_old, g.b_new]]) if (uid) await q(`update kl_users set r_${g.speed} = greatest(100, least(3500, r_${g.speed} + $2)), n_${g.speed} = n_${g.speed} + 1 where id = $1`, [uid, n - o]);
                await q('update kl_games set voided = false where id = $1', [A.game_id]);
              }
            }
            await q('update kl_punishments set status = 1, lifted_at = now() where id = $1', [A.ppid]);
          }
          await q('update kl_appeals set status = $2, reply = $3, handled_by = $4, handled_at = now(), claimed_by = null where id = $1', [aid, accept ? 1 : 2, reply || null, adminId]);
          await this.notify(A.uid, 'appeal', { accepted: accept, kind: PUN_NAMES[A.kind] || A.kind, reply: reply || '' });
          log(accept ? 'accept-appeal' : 'deny-appeal', A.uid, (PUN_NAMES[A.kind] || A.kind) + (reply ? ' — ' + reply : ''));
          return out;
        }

        /* ---- numbers for the admin dashboard ---- */
        case 'stats2': {
          const days = Math.max(7, Math.min(90, +m.days || 30));
          const [sign, act, games, hours, len, rep, app, cs, chk, staff] = await Promise.all([
            q(`select to_char(d, 'YYYY-MM-DD') as day, (select count(*)::int from kl_users where created_at::date = d) n from generate_series(current_date - ($1::int - 1), current_date, '1 day') d order by d`, [days]),
            q(`select to_char(d, 'YYYY-MM-DD') as day, count(a.uid)::int as active, count(a.uid) filter (where u.created_at::date < d)::int as ret from generate_series(current_date - ($1::int - 1), current_date, '1 day') d
                left join kl_activity a on a.day = d left join kl_users u on u.id = a.uid group by d order by d`, [days]),
            q(`select to_char(d, 'YYYY-MM-DD') as day, count(g.id) filter (where g.speed = 'bullet')::int bullet, count(g.id) filter (where g.speed = 'blitz')::int blitz, count(g.id) filter (where g.speed = 'rapid')::int rapid, count(g.id) filter (where g.speed = 'classical')::int classical, count(g.id) filter (where g.speed is null)::int casual
                from generate_series(current_date - ($1::int - 1), current_date, '1 day') d left join kl_games g on g.at::date = d group by d order by d`, [days]),
            q(`select extract(hour from at)::int h, count(*)::int n from kl_games where at > now() - make_interval(days => $1::int) group by h order by h`, [days]),
            q(`select coalesce(round(avg(plies))::int, 0) plies, count(*)::int n, count(*) filter (where speed is not null)::int rated from kl_games where at > now() - make_interval(days => $1::int)`, [days]),
            q(`select count(*)::int opened, count(*) filter (where status = 1)::int handled, coalesce(round(extract(epoch from avg(handled_at - at)) / 3600, 1), 0)::float hrs from kl_reports where at > now() - make_interval(days => $1::int)`, [days]),
            q(`select count(*)::int opened, count(*) filter (where status = 1)::int accepted, count(*) filter (where status = 2)::int denied, coalesce(round(extract(epoch from avg(handled_at - created_at)) / 3600, 1), 0)::float hrs from kl_appeals where created_at > now() - make_interval(days => $1::int)`, [days]),
            q(`select count(*)::int opened, count(*) filter (where status = 1 and outcome not like 'Cleared%')::int confirmed, count(*) filter (where status = 1 and outcome like 'Cleared%')::int cleared, coalesce(round(extract(epoch from avg(handled_at - created_at)) / 3600, 1), 0)::float hrs from kl_cases where created_at > now() - make_interval(days => $1::int)`, [days]),
            q(`select count(*)::int checked, count(*) filter (where flagged)::int flagged from kl_checks where at > now() - make_interval(days => $1::int)`, [days]),
            q(`select a.name, count(*)::int n, count(*) filter (where l.action like 'resolve%')::int cases, count(*) filter (where l.action like '%appeal')::int appeals from kl_audit l join kl_users a on a.id = l.admin_id where l.at > now() - make_interval(days => $1::int) group by a.name order by n desc limit 12`, [days])
          ]);
          const C = cs.rows[0];
          return { days, signups: sign.rows, active: act.rows, games: games.rows, hours: hours.rows, len: len.rows[0], reports: rep.rows[0], appeals: app.rows[0],
            cases: { ...C, falsePos: C.confirmed + C.cleared ? Math.round(100 * C.cleared / (C.confirmed + C.cleared)) : null }, checks: chk.rows[0], staff: staff.rows };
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
            const sub = await this.admin(adminId, { op: act === 'suspend' ? 'ban' : act, id: R.target, hours: m.hours, message: m.message, reason: m.reason || 'Reported by other players', report: rid });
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
            friends: fr.friends, games: games.rows.map((g) => ({ ...gameRow(g), voided: !!g.voided })), punishments: await this.punishmentsOf(id, true),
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
          const u = await target(true), sp = SPEEDS.includes(m.speed) ? m.speed : null; if (!sp) throw new AcctError('bad', 'Pick bullet, blitz, rapid or classical');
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
          const who = id && (g.white === id || g.black === id) ? id : g.white;
          let pid = null;
          if (on && who) pid = await punish(who, 'void', { reason: cleanText(m.reason, 160) || null, detail: 'Game #' + gid, by: adminId, game: gid, report: m.report, case: m.case });
          if (!on) await q('update kl_punishments set status = case when status = 0 then 3 else status end, lifted_at = now() where game_id = $1 and kind = \'void\'', [gid]);
          log(on ? 'void-game' : 'restore-game', who, 'Game #' + gid, { op: 'void', game: gid, on: !on, id: who });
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
        case 'punishments': return this.punishmentsOf(id, true);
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
        R.reporter ? q(`select m.id, m.uid a, case when m.deleted then '(deleted) ' || m.body else m.body end body, m.at from kl_msgs m join kl_convs c on c.id = m.conv where c.dm_key = least($1::int, $2::int) || '-' || greatest($1::int, $2::int) and not m.sys and m.body is not null order by m.id desc limit 40`, [R.reporter, R.target]) : { rows: [] }
      ]);
      out.past = past.rows.map((x) => ({ id: +x.id, reason: REPORT_REASONS[x.reason] || x.reason, outcome: x.outcome, at: +x.at, open: x.status === 0 }));
      // blind review: no names, ids or pictures, and names inside messages are replaced
      const names = [[R.tname, '[reported player]'], [R.rname, '[reporter]']];
      out.games = games.rows.map((g) => { const x = { ...gameRow(g), voided: !!g.voided }; for (const side of ['white', 'black']) { const isT = x[side].id === R.target; x[side] = { label: isT ? 'Reported player' : 'Reporter', old: x[side].old, new: x[side].new, target: isT }; } x.moves = g.moves || ''; return x; });
      out.dms = dms.rows.reverse().map((x) => ({ from: x.a === R.target ? 'target' : 'reporter', body: scrub(x.body, names), at: +x.at }));
      out.note = scrub(out.note, names); out.context = scrub(out.context, names);
      out.target = { label: 'Reported player', v: out.target.v, info: out.target.info, punishments: (await q('select kind, status from kl_punishments where uid = $1', [R.target])).rows.length };
      out.reporter = { label: 'Reporter', v: !!(R.rbadges || '').split(',').includes('verified'), staff: (R.rrole | 0) >= 1 };
      out.blind = true;
      return out;
    },
    // everything needed to judge an anticheat case, without saying who it is
    async caseEvidence(cid, viewer) {
      const r = await q(`select c.*, u.name, u.created_at ujoined, u.st_g, u.warn_count, u.r_bullet, u.r_blitz, u.r_rapid, u.r_classical, u.n_bullet, u.n_blitz, u.n_rapid, u.n_classical, cl.name cname from kl_cases c join kl_users u on u.id = c.uid left join kl_users cl on cl.id = c.claimed_by where c.id = $1`, [cid]);
      if (!r.rows.length) throw new AcctError('gone', 'Case not found');
      const C = r.rows[0];
      const [g, other, pun, chk] = await Promise.all([
        C.game_id ? q('select * from kl_games where id = $1', [C.game_id]) : { rows: [] },
        q('select id, score, created_at, game_id from kl_cases where uid = $1 and status = 0 and id <> $2 order by id desc limit 10', [C.uid, cid]),
        q('select kind, status, created_at from kl_punishments where uid = $1 order by id desc limit 20', [C.uid]),
        q('select count(*)::int n, count(*) filter (where flagged)::int f from kl_checks where uid = $1', [C.uid])
      ]);
      const G = g.rows[0];
      return {
        id: +C.id, score: C.score, source: C.source, at: +C.created_at, open: C.status === 0, outcome: C.outcome, claimedBy: C.claimed_by && C.claimed_by !== viewer ? C.cname : null,
        player: { label: 'Player', joined: +C.ujoined, games: C.st_g | 0, warns: C.warn_count | 0, ratings: ratingsOf(C), punishments: pun.rows.map((p) => ({ kind: PUN_NAMES[p.kind] || p.kind, status: p.status, at: +p.created_at })), checks: chk.rows[0] },
        game: G ? { id: +G.id, at: +G.at, speed: G.speed, tc: G.tc, result: G.result === 1 ? '1-0' : G.result === 2 ? '0-1' : '1/2-1/2', reason: G.reason, plies: G.plies, moves: G.moves || '', voided: !!G.voided,
          side: G.white === C.uid ? 'white' : 'black', rating: G.white === C.uid ? G.w_old : G.b_old, oppRating: G.white === C.uid ? G.b_old : G.w_old } : null,
        signals: C.signals || {}, deep: C.deep || null,
        others: other.rows.map((x) => ({ id: +x.id, score: x.score, at: +x.created_at, game: x.game_id ? +x.game_id : null }))
      };
    },
    async appealEvidence(aid, viewer) {
      const r = await q(`select a.*, p.kind, p.reason preason, p.detail pdetail, p.created_at pat, p.ends_at pends, p.status pstatus, p.report_id, p.case_id, p.game_id, u.name uname, cl.name cname
        from kl_appeals a join kl_punishments p on p.id = a.pid join kl_users u on u.id = a.uid left join kl_users cl on cl.id = a.claimed_by where a.id = $1`, [aid]);
      if (!r.rows.length) throw new AcctError('gone', 'Appeal not found');
      const A = r.rows[0], names = [[A.uname, '[player]']];
      const [prev, others] = await Promise.all([
        q('select body, reply, status, created_at, handled_at from kl_appeals where pid = $1 and id <> $2 order by id', [A.pid, aid]),
        q('select kind, status, created_at from kl_punishments where uid = $1 and id <> $2 order by id desc limit 20', [A.uid, A.pid])
      ]);
      let evidence = null;
      try {
        if (A.report_id) evidence = { type: 'report', ...(await this.reportEvidence(+A.report_id)) };
        else if (A.case_id) evidence = { type: 'case', ...(await this.caseEvidence(+A.case_id, viewer)) };
        else if (A.game_id) { const g = await q('select * from kl_games where id = $1', [A.game_id]); if (g.rows[0]) evidence = { type: 'game', game: { id: +g.rows[0].id, moves: g.rows[0].moves || '', result: g.rows[0].result === 1 ? '1-0' : g.rows[0].result === 2 ? '0-1' : '1/2-1/2', speed: g.rows[0].speed, side: g.rows[0].white === A.uid ? 'white' : 'black' } }; }
      } catch (e) { evidence = null; }
      return {
        id: +A.id, at: +A.created_at, open: A.status === 0, claimedBy: A.claimed_by && A.claimed_by !== viewer ? A.cname : null,
        punishment: { kind: A.kind, name: PUN_NAMES[A.kind] || A.kind, reason: scrub(A.preason, names), detail: A.pdetail || '', at: +A.pat, ends: A.pends === Infinity ? 0 : A.pends ? +A.pends : null, active: A.pstatus === 0 },
        body: scrub(A.body, names),
        previous: prev.rows.map((x) => ({ body: scrub(x.body, names), reply: x.reply || '', status: x.status, at: +x.created_at })),
        history: others.rows.map((p) => ({ kind: PUN_NAMES[p.kind] || p.kind, status: p.status, at: +p.created_at })),
        evidence
      };
    },
    // a player's own punishments (also used by the ban screen, through an appeal token)
    async punishmentsOf(uid, staffView) {
      const r = await q('select * from kl_punishments where uid = $1 order by id desc limit 40', [uid | 0]);
      if (!r.rows.length) return [];
      const ap = await q('select id, pid, body, status, reply, created_at, handled_at from kl_appeals where pid = any($1) order by id', [r.rows.map((p) => p.id)]);
      return r.rows.map((p) => {
        const out = punRow(p);
        out.appeals = ap.rows.filter((a) => +a.pid === +p.id).map((a) => ({ id: +a.id, body: a.body, status: a.status === 0 ? 'open' : a.status === 1 ? 'accepted' : 'denied', reply: a.reply || '', at: +a.created_at, decided: a.handled_at ? +a.handled_at : null }));
        out.canAppeal = out.status === 'active' && !out.appeals.some((a) => a.status === 'open');
        if (!staffView) delete out.detail;
        return out;
      });
    },
    appealUid,
    async appeal(uid, pid, body) {
      const text = cleanText(body, 1000);
      if (!text || text.length < 15) throw new AcctError('bad', 'Explain what happened in a few sentences');
      const p = await q('select * from kl_punishments where id = $1 and uid = $2', [pid | 0, uid]);
      if (!p.rows.length) throw new AcctError('gone', 'Punishment not found');
      if (punRow(p.rows[0]).status !== 'active') throw new AcctError('over', 'This punishment isn\'t active anymore');
      const open = await q('select 1 from kl_appeals where pid = $1 and status = 0', [pid | 0]);
      if (open.rows.length) throw new AcctError('open', 'You already have an appeal waiting for this. Staff will review it soon.');
      await q('insert into kl_appeals (pid, uid, body) values ($1, $2, $3)', [pid | 0, uid, text]);
      return { ok: true };
    },
    // anticheat bookkeeping
    async ratingsFor(ids) { const r = await q('select id, r_bullet, r_blitz, r_rapid, r_classical, n_bullet, n_blitz, n_rapid, n_classical, created_at, role from kl_users where id = any($1)', [ids]); return r.rows; },
    async recentChecks(uid) { const r = await q(`select score from kl_checks where uid = $1 and at > now() - interval '30 days' order by id desc limit 8`, [uid]); return r.rows.map((x) => x.score | 0); },
    async logCheck(uid, gameId, score, flagged, why) { await q('insert into kl_checks (uid, game_id, score, flagged, why) values ($1,$2,$3,$4,$5)', [uid, gameId || null, score | 0, !!flagged, why ? String(why).slice(0, 200) : null]); },
    async openCase(uid, gameId, score, source, signals, deep) {
      const ex = await q('select id from kl_cases where uid = $1 and game_id is not distinct from $2 and status = 0', [uid, gameId || null]);
      if (ex.rows.length) { await q('update kl_cases set score = greatest(score, $2), deep = coalesce($3, deep), signals = coalesce($4, signals) where id = $1', [ex.rows[0].id, score | 0, deep ? JSON.stringify(deep) : null, signals ? JSON.stringify(signals) : null]); return +ex.rows[0].id; }
      const r = await q('insert into kl_cases (uid, game_id, score, source, signals, deep) values ($1,$2,$3,$4,$5,$6) returning id', [uid, gameId || null, Math.max(0, Math.min(100, score | 0)), source || 'auto', signals ? JSON.stringify(signals) : null, deep ? JSON.stringify(deep) : null]);
      return +r.rows[0].id;
    },
    async recentRated(uid, other, n) {
      const r = await q(`select * from kl_games where (white = $1 or black = $1) ${other ? 'and (white = $2 or black = $2)' : ''} and speed is not null and plies >= 20 order by id desc limit ${Math.min(5, n | 0 || 3)}`, other ? [uid, other] : [uid]);
      return r.rows;
    },
    async seen(uid) { await q('insert into kl_activity (uid) values ($1) on conflict do nothing', [uid | 0]).catch(() => { }); },
    async check() { await q('select 1'); }
  };
}
