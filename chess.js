/* ===== Chess core: 0x88 rules, SAN/FEN/PGN, SEE ===== */
var CC = (function () {
  'use strict';
  var WHITE = 0, BLACK = 1;
  var PAWN = 1, KNIGHT = 2, BISHOP = 3, ROOK = 4, QUEEN = 5, KING = 6;
  var F_CAP = 1, F_EP = 2, F_CASTLE = 4, F_DOUBLE = 8, F_PROMO = 16;
  var N_OFF = [-33, -31, -18, -14, 14, 18, 31, 33];
  var B_OFF = [-17, -15, 15, 17];
  var R_OFF = [-16, -1, 1, 16];
  var K_OFF = [-17, -16, -15, -1, 1, 15, 16, 17];
  var VAL = [0, 100, 320, 330, 500, 900, 20000];
  var START = 'rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1';
  var CMASK = new Int8Array(128);
  for (var i = 0; i < 128; i++) CMASK[i] = 15;
  CMASK[0] = 15 & ~2; CMASK[7] = 15 & ~1; CMASK[4] = 15 & ~3;
  CMASK[112] = 15 & ~8; CMASK[119] = 15 & ~4; CMASK[116] = 15 & ~12;

  function sqName(s) { return 'abcdefgh'[s & 7] + ((s >> 4) + 1); }
  function sqParse(n) { return (n.charCodeAt(1) - 49) * 16 + (n.charCodeAt(0) - 97); }
  function colorOf(p) { return p >> 3; }
  function typeOf(p) { return p & 7; }

  function Position(fen) { this.board = new Int8Array(128); this.load(fen || START); }
  var P = Position.prototype;

  P.load = function (fen) {
    var parts = fen.trim().split(/\s+/), b = this.board;
    b.fill(0); this.kings = [-1, -1];
    var rows = parts[0].split('/');
    if (rows.length !== 8) throw new Error('Bad FEN');
    for (var r = 0; r < 8; r++) {
      var f = 0, rank = 7 - r;
      for (var c of rows[r]) {
        if (c >= '1' && c <= '8') { f += +c; continue; }
        var idx = 'pnbrqk'.indexOf(c.toLowerCase());
        if (idx < 0 || f > 7) throw new Error('Bad FEN');
        var col = c === c.toLowerCase() ? BLACK : WHITE;
        var sq = rank * 16 + f;
        b[sq] = (col << 3) | (idx + 1);
        if (idx === 5) this.kings[col] = sq;
        f++;
      }
    }
    if (this.kings[0] < 0 || this.kings[1] < 0) throw new Error('FEN needs both kings');
    this.turn = parts[1] === 'b' ? BLACK : WHITE;
    var cs = parts[2] || '-'; this.castling = 0;
    if (cs.indexOf('K') >= 0) this.castling |= 1;
    if (cs.indexOf('Q') >= 0) this.castling |= 2;
    if (cs.indexOf('k') >= 0) this.castling |= 4;
    if (cs.indexOf('q') >= 0) this.castling |= 8;
    this.ep = parts[3] && parts[3] !== '-' ? sqParse(parts[3]) : -1;
    this.half = parseInt(parts[4] || '0', 10) || 0;
    this.full = parseInt(parts[5] || '1', 10) || 1;
  };

  P.fen = function () {
    var s = '', b = this.board;
    for (var r = 7; r >= 0; r--) {
      var e = 0;
      for (var f = 0; f < 8; f++) {
        var p = b[r * 16 + f];
        if (!p) { e++; continue; }
        if (e) { s += e; e = 0; }
        var ch = 'pnbrqk'[typeOf(p) - 1];
        s += colorOf(p) === WHITE ? ch.toUpperCase() : ch;
      }
      if (e) s += e;
      if (r) s += '/';
    }
    var c = '';
    if (this.castling & 1) c += 'K'; if (this.castling & 2) c += 'Q';
    if (this.castling & 4) c += 'k'; if (this.castling & 8) c += 'q';
    // only print ep square if a capture is actually possible (keeps FENs canonical)
    var ep = '-';
    if (this.ep >= 0) {
      var dir = this.turn === WHITE ? -16 : 16, pawn = (this.turn << 3) | PAWN;
      var a = this.ep + dir - 1, bq = this.ep + dir + 1;
      if ((!(a & 0x88) && b[a] === pawn) || (!(bq & 0x88) && b[bq] === pawn)) ep = sqName(this.ep);
    }
    return s + ' ' + (this.turn ? 'b' : 'w') + ' ' + (c || '-') + ' ' + ep + ' ' + this.half + ' ' + this.full;
  };

  P.clone = function () {
    var p = Object.create(Position.prototype);
    p.board = new Int8Array(this.board); p.kings = this.kings.slice();
    p.turn = this.turn; p.castling = this.castling; p.ep = this.ep; p.half = this.half; p.full = this.full;
    return p;
  };

  function attacked(b, sq, by) {
    var i, t, p;
    if (by === WHITE) {
      t = sq - 15; if (!(t & 0x88) && b[t] === PAWN) return true;
      t = sq - 17; if (!(t & 0x88) && b[t] === PAWN) return true;
    } else {
      t = sq + 15; if (!(t & 0x88) && b[t] === (8 | PAWN)) return true;
      t = sq + 17; if (!(t & 0x88) && b[t] === (8 | PAWN)) return true;
    }
    var bc = by << 3;
    for (i = 0; i < 8; i++) { t = sq + N_OFF[i]; if (!(t & 0x88) && b[t] === (bc | KNIGHT)) return true; }
    for (i = 0; i < 8; i++) { t = sq + K_OFF[i]; if (!(t & 0x88) && b[t] === (bc | KING)) return true; }
    for (i = 0; i < 4; i++) {
      t = sq + B_OFF[i];
      while (!(t & 0x88)) { p = b[t]; if (p) { if (p === (bc | BISHOP) || p === (bc | QUEEN)) return true; break; } t += B_OFF[i]; }
      t = sq + R_OFF[i];
      while (!(t & 0x88)) { p = b[t]; if (p) { if (p === (bc | ROOK) || p === (bc | QUEEN)) return true; break; } t += R_OFF[i]; }
    }
    return false;
  }

  // list of squares of pieces of color `by` attacking sq (on board b)
  function attackers(b, sq, by) {
    var out = [], i, t, p, bc = by << 3;
    var pd = by === WHITE ? [-15, -17] : [15, 17];
    for (i = 0; i < 2; i++) { t = sq + pd[i]; if (!(t & 0x88) && b[t] === (bc | PAWN)) out.push(t); }
    for (i = 0; i < 8; i++) { t = sq + N_OFF[i]; if (!(t & 0x88) && b[t] === (bc | KNIGHT)) out.push(t); }
    for (i = 0; i < 4; i++) {
      t = sq + B_OFF[i];
      while (!(t & 0x88)) { p = b[t]; if (p) { if (p === (bc | BISHOP) || p === (bc | QUEEN)) out.push(t); break; } t += B_OFF[i]; }
      t = sq + R_OFF[i];
      while (!(t & 0x88)) { p = b[t]; if (p) { if (p === (bc | ROOK) || p === (bc | QUEEN)) out.push(t); break; } t += R_OFF[i]; }
    }
    for (i = 0; i < 8; i++) { t = sq + K_OFF[i]; if (!(t & 0x88) && b[t] === (bc | KING)) out.push(t); }
    return out;
  }

  // squares a piece on `from` attacks (pseudo, ignores pins)
  function attacksFrom(b, from) {
    var p = b[from], out = [], t, i, ty = typeOf(p), c = colorOf(p);
    if (!p) return out;
    if (ty === PAWN) {
      var d = c === WHITE ? [15, 17] : [-15, -17];
      for (i = 0; i < 2; i++) { t = from + d[i]; if (!(t & 0x88)) out.push(t); }
    } else if (ty === KNIGHT || ty === KING) {
      var offs = ty === KNIGHT ? N_OFF : K_OFF;
      for (i = 0; i < 8; i++) { t = from + offs[i]; if (!(t & 0x88)) out.push(t); }
    } else {
      var dirs = ty === BISHOP ? B_OFF : ty === ROOK ? R_OFF : K_OFF;
      for (i = 0; i < dirs.length; i++) {
        t = from + dirs[i];
        while (!(t & 0x88)) { out.push(t); if (b[t]) break; t += dirs[i]; }
      }
    }
    return out;
  }

  P.inCheck = function (c) { if (c === undefined) c = this.turn; return attacked(this.board, this.kings[c], c ^ 1); };

  P.pseudo = function (capsOnly) {
    var moves = [], b = this.board, us = this.turn, them = us ^ 1, sq, p, t, i, d;
    for (sq = 0; sq < 128; sq++) {
      if (sq & 0x88) { sq += 7; continue; }
      p = b[sq]; if (!p || colorOf(p) !== us) continue;
      var ty = typeOf(p);
      if (ty === PAWN) {
        var dir = us === WHITE ? 16 : -16, rank = sq >> 4;
        var startR = us === WHITE ? 1 : 6, promoR = us === WHITE ? 6 : 1;
        t = sq + dir;
        if (!capsOnly && !b[t]) {
          if (rank === promoR) for (var pr = QUEEN; pr >= KNIGHT; pr--) moves.push({ from: sq, to: t, piece: p, captured: 0, promo: pr, flags: F_PROMO });
          else {
            moves.push({ from: sq, to: t, piece: p, captured: 0, promo: 0, flags: 0 });
            if (rank === startR && !b[t + dir]) moves.push({ from: sq, to: t + dir, piece: p, captured: 0, promo: 0, flags: F_DOUBLE });
          }
        } else if (capsOnly && rank === promoR && !b[t]) {
          moves.push({ from: sq, to: t, piece: p, captured: 0, promo: QUEEN, flags: F_PROMO });
        }
        for (i = -1; i <= 1; i += 2) {
          t = sq + dir + i; if (t & 0x88) continue;
          if (b[t] && colorOf(b[t]) === them) {
            if (rank === promoR) for (var pr2 = QUEEN; pr2 >= KNIGHT; pr2--) { if (capsOnly && pr2 !== QUEEN) continue; moves.push({ from: sq, to: t, piece: p, captured: b[t], promo: pr2, flags: F_CAP | F_PROMO }); }
            else moves.push({ from: sq, to: t, piece: p, captured: b[t], promo: 0, flags: F_CAP });
          } else if (t === this.ep) {
            moves.push({ from: sq, to: t, piece: p, captured: (them << 3) | PAWN, promo: 0, flags: F_CAP | F_EP });
          }
        }
      } else if (ty === KNIGHT || ty === KING) {
        var offs = ty === KNIGHT ? N_OFF : K_OFF;
        for (i = 0; i < 8; i++) {
          t = sq + offs[i]; if (t & 0x88) continue;
          if (!b[t]) { if (!capsOnly) moves.push({ from: sq, to: t, piece: p, captured: 0, promo: 0, flags: 0 }); }
          else if (colorOf(b[t]) === them) moves.push({ from: sq, to: t, piece: p, captured: b[t], promo: 0, flags: F_CAP });
        }
      } else {
        var dirs = ty === BISHOP ? B_OFF : ty === ROOK ? R_OFF : K_OFF;
        for (i = 0; i < dirs.length; i++) {
          d = dirs[i]; t = sq + d;
          while (!(t & 0x88)) {
            if (!b[t]) { if (!capsOnly) moves.push({ from: sq, to: t, piece: p, captured: 0, promo: 0, flags: 0 }); }
            else { if (colorOf(b[t]) === them) moves.push({ from: sq, to: t, piece: p, captured: b[t], promo: 0, flags: F_CAP }); break; }
            t += d;
          }
        }
      }
    }
    // castling
    if (!capsOnly) {
      var k = this.kings[us], home = us === WHITE ? 4 : 116;
      if (k === home && !attacked(b, k, them)) {
        var ks = us === WHITE ? 1 : 4, qs = us === WHITE ? 2 : 8;
        if ((this.castling & ks) && !b[k + 1] && !b[k + 2] && b[k + 3] === ((us << 3) | ROOK) && !attacked(b, k + 1, them) && !attacked(b, k + 2, them))
          moves.push({ from: k, to: k + 2, piece: b[k], captured: 0, promo: 0, flags: F_CASTLE });
        if ((this.castling & qs) && !b[k - 1] && !b[k - 2] && !b[k - 3] && b[k - 4] === ((us << 3) | ROOK) && !attacked(b, k - 1, them) && !attacked(b, k - 2, them))
          moves.push({ from: k, to: k - 2, piece: b[k], captured: 0, promo: 0, flags: F_CASTLE });
      }
    }
    return moves;
  };

  P.make = function (m) {
    var b = this.board, us = this.turn;
    var u = { castling: this.castling, ep: this.ep, half: this.half, full: this.full };
    b[m.to] = m.promo ? ((us << 3) | m.promo) : m.piece;
    b[m.from] = 0;
    if (m.flags & F_EP) b[m.to + (us === WHITE ? -16 : 16)] = 0;
    if (m.flags & F_CASTLE) {
      if (m.to > m.from) { b[m.to - 1] = b[m.to + 1]; b[m.to + 1] = 0; }
      else { b[m.to + 1] = b[m.to - 2]; b[m.to - 2] = 0; }
    }
    if (typeOf(m.piece) === KING) this.kings[us] = m.to;
    this.castling &= CMASK[m.from] & CMASK[m.to];
    this.ep = (m.flags & F_DOUBLE) ? (m.from + m.to) >> 1 : -1;
    this.half = (typeOf(m.piece) === PAWN || m.captured) ? 0 : this.half + 1;
    if (us === BLACK) this.full++;
    this.turn = us ^ 1;
    return u;
  };

  P.unmake = function (m, u) {
    var b = this.board, us = this.turn ^ 1;
    this.turn = us;
    b[m.from] = m.piece;
    if (m.flags & F_EP) { b[m.to] = 0; b[m.to + (us === WHITE ? -16 : 16)] = m.captured; }
    else b[m.to] = m.captured;
    if (m.flags & F_CASTLE) {
      if (m.to > m.from) { b[m.to + 1] = b[m.to - 1]; b[m.to - 1] = 0; }
      else { b[m.to - 2] = b[m.to + 1]; b[m.to + 1] = 0; }
    }
    if (typeOf(m.piece) === KING) this.kings[us] = m.from;
    this.castling = u.castling; this.ep = u.ep; this.half = u.half; this.full = u.full;
  };

  P.legal = function (capsOnly) {
    var ps = this.pseudo(capsOnly), out = [], us = this.turn;
    for (var i = 0; i < ps.length; i++) {
      var u = this.make(ps[i]);
      if (!attacked(this.board, this.kings[us], us ^ 1)) out.push(ps[i]);
      this.unmake(ps[i], u);
    }
    return out;
  };

  P.isCheckmate = function () { return this.inCheck() && this.legal().length === 0; };
  P.isStalemate = function () { return !this.inCheck() && this.legal().length === 0; };
  P.insufficient = function () {
    var minors = 0, b = this.board;
    for (var s = 0; s < 128; s++) {
      if (s & 0x88) { s += 7; continue; }
      var t = typeOf(b[s]);
      if (t === PAWN || t === ROOK || t === QUEEN) return false;
      if (t === KNIGHT || t === BISHOP) minors++;
    }
    return minors <= 1;
  };

  function uci(m) { return sqName(m.from) + sqName(m.to) + (m.promo ? 'nbrq'[m.promo - 2] : ''); }

  P.san = function (m, legalList) {
    var s;
    if (m.flags & F_CASTLE) s = m.to > m.from ? 'O-O' : 'O-O-O';
    else {
      var ty = typeOf(m.piece);
      if (ty === PAWN) {
        s = (m.flags & F_CAP) ? 'abcdefgh'[m.from & 7] + 'x' : '';
        s += sqName(m.to);
        if (m.promo) s += '=' + 'NBRQ'[m.promo - 2];
      } else {
        s = 'NBRQK'[ty - 2];
        var list = legalList || this.legal(), amb = false, sameF = false, sameR = false;
        for (var i = 0; i < list.length; i++) {
          var o = list[i];
          if (o.to === m.to && o.piece === m.piece && o.from !== m.from) {
            amb = true;
            if ((o.from & 7) === (m.from & 7)) sameF = true;
            if ((o.from >> 4) === (m.from >> 4)) sameR = true;
          }
        }
        if (amb) {
          if (!sameF) s += 'abcdefgh'[m.from & 7];
          else if (!sameR) s += (m.from >> 4) + 1;
          else s += sqName(m.from);
        }
        if (m.flags & F_CAP) s += 'x';
        s += sqName(m.to);
      }
    }
    var u = this.make(m);
    if (this.inCheck()) s += this.legal().length ? '+' : '#';
    this.unmake(m, u);
    return s;
  };

  function normSan(s) { return s.replace(/[+#!?]/g, '').replace(/=/, '').replace(/0/g, 'O').replace(/^([NBRQK])x?/, '$1').replace(/ep$|e\.p\./, ''); }

  P.parseMove = function (str) {
    str = str.trim();
    var list = this.legal();
    // UCI
    if (/^[a-h][1-8][a-h][1-8][qrbn]?$/.test(str)) {
      for (var i = 0; i < list.length; i++) if (uci(list[i]) === str) return list[i];
    }
    var target = normSan(str).replace('x', '');
    for (var j = 0; j < list.length; j++) {
      var s = normSan(this.san(list[j], list)).replace('x', '');
      if (s === target) return list[j];
    }
    // lenient: promotion without piece letter defaults to queen
    if (/^[a-h](x?[a-h])?[18]$/.test(str.replace(/[+#!?x]/g, ''))) {
      for (var k = 0; k < list.length; k++) {
        var s2 = normSan(this.san(list[k], list)).replace('x', '');
        if (s2 === target + 'Q') return list[k];
      }
    }
    return null;
  };

  P.material = function (c) {
    var sum = 0, b = this.board;
    for (var s = 0; s < 128; s++) {
      if (s & 0x88) { s += 7; continue; }
      var p = b[s]; if (p && colorOf(p) === c && typeOf(p) !== KING) sum += VAL[typeOf(p)];
    }
    return sum;
  };
  P.nonPawnMaterial = function () {
    var sum = 0, b = this.board;
    for (var s = 0; s < 128; s++) {
      if (s & 0x88) { s += 7; continue; }
      var t = typeOf(b[s]); if (t >= KNIGHT && t <= QUEEN) sum += VAL[t];
    }
    return sum;
  };

  // static exchange: what does `side` gain by starting a capture sequence on sq
  function leastAttacker(b, sq, side) {
    var a = attackers(b, sq, side), best = -1, bv = 1e9;
    for (var i = 0; i < a.length; i++) { var v = VAL[typeOf(b[a[i]])]; if (v < bv) { bv = v; best = a[i]; } }
    return best;
  }
  function see(board, sq, side) {
    var b = new Int8Array(board);
    if (!b[sq]) return 0;
    var gains = [], d = 0, s = side;
    var a = leastAttacker(b, sq, s);
    if (a < 0) return 0;
    gains[0] = VAL[typeOf(b[sq])];
    var cur = VAL[typeOf(b[a])]; b[sq] = b[a]; b[a] = 0;
    while (true) {
      s ^= 1;
      a = leastAttacker(b, sq, s);
      if (a < 0) break;
      d++;
      gains[d] = cur - gains[d - 1];
      cur = VAL[typeOf(b[a])]; b[sq] = b[a]; b[a] = 0;
    }
    while (d > 0) { gains[d - 1] = -Math.max(-gains[d - 1], gains[d]); d--; }
    return gains[0];
  }

  function parsePGN(text) {
    var tags = {}, m, re = /\[\s*(\w+)\s+"((?:[^"\\]|\\.)*)"\s*\]/g;
    while ((m = re.exec(text))) tags[m[1]] = m[2];
    var body = text.replace(re, ' ');
    // strip comments and variations
    body = body.replace(/\{[^}]*\}/g, ' ').replace(/;[^\n]*/g, ' ');
    var out = '', depth = 0;
    for (var i = 0; i < body.length; i++) {
      var ch = body[i];
      if (ch === '(') depth++;
      else if (ch === ')') depth = Math.max(0, depth - 1);
      else if (!depth) out += ch;
    }
    body = out.replace(/\$\d+/g, ' ').replace(/\d+\.(\.\.)?/g, ' ').replace(/…/g, ' ');
    var tokens = body.split(/\s+/).filter(function (t) { return t && !/^(1-0|0-1|1\/2-1\/2|\*|½-½)$/.test(t) && !/^\.+$/.test(t); });
    var pos = new Position(tags.FEN || START), startFen = pos.fen(), moves = [];
    for (var k = 0; k < tokens.length; k++) {
      var mv = pos.parseMove(tokens[k]);
      if (!mv) throw new Error('Illegal or unreadable move "' + tokens[k] + '" at move ' + (pos.full) + (pos.turn ? '...' : '.'));
      moves.push(uci(mv));
      pos.make(mv);
    }
    return { tags: tags, startFen: startFen, moves: moves };
  }

  function moveFromUci(pos, u) {
    var list = pos.legal();
    for (var i = 0; i < list.length; i++) if (uci(list[i]) === u) return list[i];
    return null;
  }

  function perft(pos, d) {
    if (d === 0) return 1;
    var ms = pos.legal(), n = 0;
    if (d === 1) return ms.length;
    for (var i = 0; i < ms.length; i++) { var u = pos.make(ms[i]); n += perft(pos, d - 1); pos.unmake(ms[i], u); }
    return n;
  }

  return {
    Position: Position, START: START, WHITE: WHITE, BLACK: BLACK,
    PAWN: PAWN, KNIGHT: KNIGHT, BISHOP: BISHOP, ROOK: ROOK, QUEEN: QUEEN, KING: KING,
    F_CAP: F_CAP, F_EP: F_EP, F_CASTLE: F_CASTLE, F_DOUBLE: F_DOUBLE, F_PROMO: F_PROMO,
    VAL: VAL, N_OFF: N_OFF, B_OFF: B_OFF, R_OFF: R_OFF, K_OFF: K_OFF,
    sqName: sqName, sqParse: sqParse, colorOf: colorOf, typeOf: typeOf,
    attacked: attacked, attackers: attackers, attacksFrom: attacksFrom, see: see,
    uci: uci, moveFromUci: moveFromUci, parsePGN: parsePGN, perft: perft
  };
})();
export default CC;
