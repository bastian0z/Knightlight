// Knightlight fair-play checks.
// Every online game gets a cheap screen (server-measured move times, tab switching reported by the
// players' apps, big upsets, plus a small random sample). Screened games get a deep check: Stockfish
// (the same build that ships inside index.html) looks at every position and measures how often the
// player found the engine's top move and how much they lost per move, compared with their rating.
// Suspicious results open a case for staff. Nothing is ever punished automatically.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

const DEPTH = Math.max(8, Math.min(16, +process.env.AC_DEPTH || 11));
const SAMPLE = Math.max(0, Math.min(1, process.env.AC_SAMPLE === undefined ? 0.1 : +process.env.AC_SAMPLE));
const clamp = (x, a, b) => Math.max(a, Math.min(b, x));

export function createAnticheat({ accounts, pageFile, onCase }) {
  let eng = null, engReady = null, buf = '', cur = null;
  const jobs = [], queue = [];
  let busy = false;

  function prepare() {
    if (engReady) return engReady;
    engReady = new Promise((res, rej) => {
      try {
        const html = fs.readFileSync(pageFile, 'utf8');
        const get = (id) => { const m = new RegExp('id="' + id + '"[^>]*>([^<]*)<').exec(html); if (!m) throw new Error('engine missing from page'); return zlib.gunzipSync(Buffer.from(m[1].trim(), 'base64')); };
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kl-sf-'));
        fs.writeFileSync(path.join(dir, 'stockfish.js'), get('eng-sf19-js'));
        fs.writeFileSync(path.join(dir, 'stockfish.wasm'), get('eng-sf19-wasm'));
        eng = spawn(process.execPath, [path.join(dir, 'stockfish.js')], { cwd: dir, stdio: ['pipe', 'pipe', 'ignore'] });
        eng.on('exit', () => { eng = null; engReady = null; if (cur) { cur.done(null); cur = null; } });
        eng.stdout.on('data', (d) => {
          buf += d.toString();
          let i;
          while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1); onLine(line); }
        });
        let started = false;
        const t = setTimeout(() => { if (!started) rej(new Error('engine start timeout')); }, 30000);
        cur = { ready: true, done: () => { started = true; clearTimeout(t); res(); } };
        eng.stdin.write('uci\nsetoption name Hash value 16\nisready\n');
      } catch (e) { rej(e); }
    });
    engReady.catch(() => { engReady = null; });
    return engReady;
  }
  function onLine(line) {
    if (!cur) return;
    if (cur.ready) { if (line === 'readyok') { const c = cur; cur = null; c.done(); pump(); } return; }
    if (line.startsWith('info') && line.includes(' pv ') && !line.includes('bound')) {
      const t = line.split(' '); let mpv = 1, cp = null, mate = null;
      for (let i = 1; i < t.length; i++) {
        if (t[i] === 'multipv') mpv = +t[++i];
        else if (t[i] === 'score') { const k = t[++i], v = +t[++i]; if (k === 'cp') cp = v; else mate = v; }
        else if (t[i] === 'pv') break;
      }
      if (mpv === 1) { cur.cp = cp; cur.mate = mate; }
    } else if (line.startsWith('info') && / mate 0\b/.test(line)) { cur.mate = 0; }
    else if (line.startsWith('bestmove')) {
      const best = line.split(' ')[1];
      const c = cur; cur = null; clearTimeout(c.timer);
      // score from the side to move: mates count as ±1500, other scores are capped at ±1000
      let s = c.mate !== null && c.mate !== undefined ? (c.mate > 0 ? 1500 : -1500) : clamp(c.cp || 0, -1000, 1000);
      if (best === '(none)') s = c.mate === 0 ? -1500 : 0;
      c.done({ s, best: best === '(none)' ? null : best });
      pump();
    }
  }
  function pump() {
    if (cur || !jobs.length || !eng) return;
    cur = jobs.shift();
    cur.timer = setTimeout(() => { if (eng) eng.stdin.write('stop\n'); }, 5000);
    eng.stdin.write('position startpos' + (cur.moves.length ? ' moves ' + cur.moves.join(' ') : '') + '\ngo depth ' + DEPTH + '\n');
  }
  function analyse(moves) { return prepare().then(() => new Promise((res) => { jobs.push({ moves, cp: null, mate: null, done: res }); pump(); })); }

  // how good a player of this rating usually is (average loss per move in centipawns)
  const expectedLoss = (r) => clamp(130 - (r || 1200) * 0.05, 15, 110);

  async function deepCheck(moves, color, rating) {
    const n = moves.length, start = 8, sc = [], best = [];
    for (let k = start; k <= n; k++) { const r = await analyse(moves.slice(0, k)); if (!r) return null; sc[k] = r.s; best[k] = r.best; }
    const mine = color === 'white' ? 0 : 1, per = [];
    let counted = 0, match = 0, near = 0, lossSum = 0, lossN = 0;
    for (let k = start; k < n; k++) {
      if (k % 2 !== mine) continue;
      const before = sc[k], after = -sc[k + 1], loss = clamp(before - after, 0, 1000), top = best[k] === moves[k];
      per.push({ ply: k + 1, played: moves[k], best: best[k], loss: Math.round(loss), top });
      if (Math.abs(before) <= 1000) { lossSum += Math.min(loss, 400); lossN++; }
      if (Math.abs(before) <= 700) { counted++; if (top) match++; if (loss <= 15) near++; }
    }
    const acpl = lossN ? Math.round(lossSum / lossN) : null, rate = counted ? match / counted : 0, exp = expectedLoss(rating);
    // top-move matching is the main signal; low loss alone happens in quiet games, so it only counts alongside matching
    // three views of "plays like an engine": near-best moves (lost 15 centipawns or less), exact top-move matches,
    // and average loss compared with what players of this rating usually lose
    const nearRate = counted ? near / counted : 0;
    const nScore = clamp((nearRate - 0.6) / 0.3, 0, 1), mScore = clamp((rate - 0.5) / 0.3, 0, 1), aScore = acpl === null ? 0 : clamp((exp * 0.6 - acpl) / (exp * 0.6 - 5), 0, 1);
    return { counted, match: Math.round(rate * 100), near: Math.round(nearRate * 100), acpl, expected: Math.round(exp), engineLike: 0.4 * nScore + 0.35 * aScore * Math.min(1, nScore * 2) + 0.25 * mScore, per, depth: DEPTH };
  }

  function screen(g, color) {
    const why = [], t = (g.times && g.times[color]) || [], sig = (g.sig && g.sig[color]) || null, mine = Math.ceil((g.plies - (color === 'white' ? 0 : 1)) / 2);
    const think = t.slice(5).filter((x) => x > 0 && x < 600000);
    let timing = null;
    if (think.length >= 15) {
      const mean = think.reduce((a, b) => a + b, 0) / think.length, sd = Math.sqrt(think.reduce((a, b) => a + (b - mean) * (b - mean), 0) / think.length), med = think.slice().sort((a, b) => a - b)[think.length >> 1];
      timing = { mean: Math.round(mean), cv: Math.round(sd / mean * 100) / 100, median: med };
      if (timing.cv < 0.35 && med >= 1500) why.push('Very steady move times');
    }
    if (sig) {
      if (sig.back >= 3 && sig.back / Math.max(1, mine) >= 0.2) why.push('Often moved right after coming back to the tab');
      else if (sig.blur >= 6) why.push('Left the game tab ' + sig.blur + ' times');
    }
    const my = g.ratings && g.ratings[color], opp = g.ratings && g.ratings[color === 'white' ? 'black' : 'white'];
    const won = (g.score === 1 && color === 'white') || (g.score === 0 && color === 'black');
    if (won && my && opp && opp - my >= 250 && g.plies >= 30) why.push('Beat a player ' + (opp - my) + ' points higher');
    return { why, timing, sig, sample: !why.length && g.plies >= 30 && Math.random() < SAMPLE };
  }

  async function run(task) {
    const { g, color, source } = task, uid = g[color];
    const moves = String(g.moves || '').trim().split(/\s+/).filter(Boolean);
    if (moves.length < 20) return;
    const rating = g.ratings && g.ratings[color];
    const deep = await deepCheck(moves, color, rating);
    if (!deep) return;
    const sigs = task.screen || {}, boost = Math.min(0.3, (sigs.why || []).filter((w) => !/^Beat/.test(w)).length * 0.15);
    const score = Math.round(100 * Math.min(1, deep.engineLike + boost));
    const flagged = deep.counted >= 10 && score >= (source === 'report' ? 40 : 55);
    await accounts.logCheck(uid, g.gameId, score, flagged, (sigs.why || []).join('; ') || (sigs.sample ? 'Random check' : source));
    // a pattern across games: several checks in the last month that each look a bit engine-like
    let pattern = null;
    if (!flagged) {
      const recent = await accounts.recentChecks(uid);
      if (recent.length >= 3) { const avg = recent.reduce((a, b) => a + b, 0) / recent.length; if (avg >= 45) pattern = Math.round(avg); }
    }
    if (flagged || pattern) {
      const signals = { why: (sigs.why || []).concat(pattern ? ['Engine-like play across several recent games (average ' + pattern + ')'] : []), timing: sigs.timing || null, tab: sigs.sig || null, times: (g.times && g.times[color]) || [], rating: rating || null, source };
      const cid = await accounts.openCase(uid, g.gameId, Math.max(score, pattern || 0), pattern && !flagged ? 'pattern' : source, signals, deep);
      if (onCase) onCase(cid, score);
    }
  }
  async function drain() {
    if (busy) return; busy = true;
    try { while (queue.length) { const t = queue.shift(); try { await run(t); } catch (e) { console.error('anticheat', e.message); } } }
    finally { busy = false; }
  }
  function enqueue(t) { if (queue.length < 60) { queue.push(t); drain(); } }

  return {
    // g: { gameId, white, black, score, plies, moves, times: {white:[], black:[]}, sig: {white, black}, ratings: {white, black} }
    afterGame(g) {
      if (!g || !g.gameId || g.plies < 20) return;
      for (const color of ['white', 'black']) {
        if (!g[color]) continue;
        const s = screen(g, color);
        if (s.why.length || s.sample) enqueue({ g, color, source: s.why.length ? 'auto' : 'sample', screen: s });
      }
    },
    // a cheating report: look at the reported player's recent rated games (with the reporter first)
    async onReport(reporter, target) {
      let games = await accounts.recentRated(target, reporter, 2);
      if (!games.length) games = await accounts.recentRated(target, null, 2);
      for (const G of games) {
        const color = G.white === target ? 'white' : 'black';
        enqueue({ g: { gameId: +G.id, white: G.white, black: G.black, score: G.result === 1 ? 1 : G.result === 2 ? 0 : 0.5, plies: G.plies, moves: G.moves, ratings: { white: G.w_old, black: G.b_old } }, color, source: 'report', screen: { why: ['Reported for cheating'] } });
      }
    },
    status() { return { queue: queue.length, busy, engine: !!eng }; },
    _deep: deepCheck, _prepare: prepare
  };
}
