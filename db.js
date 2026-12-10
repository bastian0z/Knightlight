// Knightlight accounts + cloud saves, stored in Postgres (e.g. a free Neon database).
// Storage is kept small: password hashes and session tokens are raw bytes, and each
// player's save is one compressed blob (games are already packed ~1 byte per move by the app).
import pg from 'pg';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { promisify } from 'node:util';

const scrypt = promisify(crypto.scrypt);
const deflate = promisify(zlib.deflateRaw), inflate = promisify(zlib.inflateRaw);
const NAME_RE = /^[A-Za-z0-9_]{3,16}$/;
const MAX_SAVE = 96 * 1024;      // max compressed save per player
const MAX_SESSIONS = 5;          // signed-in devices per player
const SCHEMA = `
create table if not exists kl_users (
  id         serial primary key,
  name       text not null,
  name_key   text not null unique,
  pass       bytea not null,
  data       bytea,
  data_hash  bytea,
  data_ver   integer not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists kl_sessions (
  token   bytea primary key,
  user_id integer not null references kl_users(id) on delete cascade,
  seen_at timestamptz not null default now()
);
create index if not exists kl_sessions_user on kl_sessions(user_id);`;

export class AcctError extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const sha = (b) => crypto.createHash('sha256').update(b).digest();

async function hashPass(pass, salt = crypto.randomBytes(16)) {
  const h = await scrypt(pass, salt, 32, { N: 16384, r: 8, p: 1 });
  return Buffer.concat([Buffer.from([1]), salt, h]); // 49 bytes: version, salt, hash
}
async function checkPass(pass, stored) {
  if (!stored || stored.length !== 49) return false;
  const h = await hashPass(pass, stored.subarray(1, 17));
  return crypto.timingSafeEqual(h, stored);
}
function checkCreds(name, pass) {
  if (typeof name !== 'string' || !NAME_RE.test(name)) throw new AcctError('name', 'Usernames are 3–16 letters, numbers or _');
  if (typeof pass !== 'string' || pass.length < 6 || pass.length > 128) throw new AcctError('pass', 'Passwords need at least 6 characters');
}

export function createAccounts(url) {
  if (!url) return null;
  const pool = new pg.Pool({ connectionString: url, max: 3, idleTimeoutMillis: 10000, connectionTimeoutMillis: 20000 });
  pool.on('error', () => { });
  let ready = null;
  const q = async (sql, args) => {
    if (!ready) ready = pool.query(SCHEMA).catch((e) => { ready = null; throw e; });
    await ready;
    return pool.query(sql, args);
  };
  async function newSession(userId) {
    const token = crypto.randomBytes(24);
    await q('insert into kl_sessions (token, user_id) values ($1, $2)', [sha(token), userId]);
    // keep only the newest few devices, and forget sessions unused for 90 days
    await q(`delete from kl_sessions where (user_id = $1 and token not in (select token from kl_sessions where user_id = $1 order by seen_at desc limit ${MAX_SESSIONS})) or seen_at < now() - interval '90 days'`, [userId]);
    return token.toString('base64url');
  }
  async function unpack(row) {
    let data = null;
    if (row.data) { try { data = JSON.parse((await inflate(row.data)).toString()); } catch (e) { data = null; } }
    return { user: { id: row.id, name: row.name }, data, ver: row.data_ver };
  }
  const tokenHash = (t) => sha(Buffer.from(String(t || ''), 'base64url'));

  return {
    async signup(name, pass) {
      checkCreds(name, pass);
      const hp = await hashPass(pass);
      try {
        const r = await q('insert into kl_users (name, name_key, pass) values ($1, $2, $3) returning id, name, data, data_ver', [name, name.toLowerCase(), hp]);
        return { ...(await unpack(r.rows[0])), token: await newSession(r.rows[0].id) };
      } catch (e) { if (e.code === '23505') throw new AcctError('taken', 'That username is taken'); throw e; }
    },
    async login(name, pass) {
      if (typeof name !== 'string' || typeof pass !== 'string') throw new AcctError('bad', 'Wrong username or password');
      const r = await q('select id, name, pass, data, data_ver from kl_users where name_key = $1', [name.toLowerCase()]);
      if (!r.rows.length || !(await checkPass(pass, r.rows[0].pass))) throw new AcctError('bad', 'Wrong username or password');
      return { ...(await unpack(r.rows[0])), token: await newSession(r.rows[0].id) };
    },
    async resume(token) {
      const th = tokenHash(token);
      const r = await q('select u.id, u.name, u.data, u.data_ver, s.seen_at < now() - interval \'1 day\' as stale from kl_sessions s join kl_users u on u.id = s.user_id where s.token = $1', [th]);
      if (!r.rows.length) throw new AcctError('expired', 'Please sign in again');
      if (r.rows[0].stale) await q('update kl_sessions set seen_at = now() where token = $1', [th]); // at most one write a day
      return unpack(r.rows[0]);
    },
    async logout(token) { await q('delete from kl_sessions where token = $1', [tokenHash(token)]); },
    // optimistic save: only succeeds if the client saw the latest version; skips identical saves
    async save(userId, ver, data) {
      const buf = await deflate(Buffer.from(JSON.stringify(data)), { level: 9 });
      if (buf.length > MAX_SAVE) throw new AcctError('big', 'Save is too large');
      const h = sha(buf).subarray(0, 12);
      const r = await q('update kl_users set data = $1, data_hash = $2, data_ver = data_ver + 1, updated_at = now() where id = $3 and data_ver = $4 and data_hash is distinct from $2 returning data_ver', [buf, h, userId, ver | 0]);
      if (r.rows.length) return { ver: r.rows[0].data_ver, bytes: buf.length };
      const cur = await q('select id, name, data, data_hash, data_ver from kl_users where id = $1', [userId]);
      if (!cur.rows.length) throw new AcctError('gone', 'Account not found');
      const row = cur.rows[0];
      if (row.data_ver === (ver | 0)) return { ver: row.data_ver, same: true }; // nothing changed
      return { conflict: true, ...(await unpack(row)) };
    },
    async passwd(userId, oldPass, newPass, keepToken) {
      checkCreds('ok_name', newPass);
      const r = await q('select pass from kl_users where id = $1', [userId]);
      if (!r.rows.length || !(await checkPass(String(oldPass || ''), r.rows[0].pass))) throw new AcctError('bad', 'Current password is wrong');
      await q('update kl_users set pass = $1 where id = $2', [await hashPass(newPass), userId]);
      await q('delete from kl_sessions where user_id = $1 and token <> $2', [userId, tokenHash(keepToken)]); // sign out other devices
    },
    async remove(userId, pass) {
      const r = await q('select pass from kl_users where id = $1', [userId]);
      if (!r.rows.length || !(await checkPass(String(pass || ''), r.rows[0].pass))) throw new AcctError('bad', 'Wrong password');
      await q('delete from kl_users where id = $1', [userId]);
    },
    async check() { await q('select 1'); }
  };
}
