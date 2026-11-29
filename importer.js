/* Pocket Cloud: import Terraform (.tf), Bicep (.bicep) and ARM (.json) files as packet tracer items.
   Flow: parse the file -> ARM-shaped records { type, name, location, sku, props } -> canvas items.
   Bicep and ARM give ARM-shaped records directly; Terraform blocks are translated to the same shape,
   so one mapper turns all three formats into items.
   SECURITY: the file is untrusted. The lexers are linear (no regex built from input), objects built
   from file keys have no prototype, and the size and item counts are capped.
   Browser: window.PocketImport. Node: require('./importer.js'). */
(function (root) {
  'use strict';
  const MAX_CHARS = 5e6, MAX_ITEMS = 3000, MAX_RECORDS = 30000, MAX_DEPTH = 32, MAX_STEPS = 2e6, MAX_LIST = 1e5, MAX_TEXT = 1e6;
  // Work budget for one import: loops and functions in a small file can multiply. Reset in importFiles().
  let steps = 0;
  function spend() { if (++steps > MAX_STEPS) throw new Error('the file needs too much work to evaluate: its loops or functions make values that are too large.'); }
  const nproto = o => Object.assign(Object.create(null), o); // lookup tables: a key such as "constructor" finds nothing

  class Unk { constructor(why) { this.why = why; } }          // a value the importer cannot work out
  class IRef { constructor(type, name) { this.type = type; this.name = name; } } // the ID of a resource
  class H { constructor(o) { Object.assign(this, o); } }      // handle: resource symbol, var./local. prefix, path
  const U = why => new Unk(why);
  const isU = v => v instanceof Unk;
  const lc = s => String(s ?? '').toLowerCase();
  const obj = () => Object.create(null);
  const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Unk) && !(v instanceof IRef) && !(v instanceof H);
  const prim = v => ['string', 'number', 'boolean'].includes(typeof v);
  const err = (msg, line) => new Error(line ? `line ${line}: ${msg}` : msg);

  // ---------------------------------------------------------------- lexer (HCL, Bicep and ARM expressions)
  const PUNCT3 = ['...'], PUNCT2 = ['==', '!=', '<=', '>=', '&&', '||', '=>', '??', '.?', '::', '=~', '!~'];
  // Find the "}" that closes an interpolation that starts at i (just after "${"). Skips nested strings.
  function closeBrace(src, i, quote, line, nest = 0) {
    if (nest > MAX_DEPTH) throw err('interpolations are nested too deeply', line);
    let depth = 1;
    while (i < src.length) {
      const c = src[i];
      if (c === quote) { i = skipString(src, i, quote, line, nest); continue; }
      if (c === '{') depth++;
      else if (c === '}' && --depth === 0) return i;
      i++;
    }
    throw err('unclosed ${ in a string', line);
  }
  function skipString(src, i, quote, line, nest) { // i at the opening quote; returns the index after the closing quote
    for (i++; i < src.length; i++) {
      if (src[i] === '\\' && quote === '"') { i++; continue; }
      if (src[i] === '\\' && quote === "'") { i++; continue; }
      if (src[i] === '$' && src[i + 1] === '{') { i = closeBrace(src, i + 2, quote, line, nest + 1); continue; }
      if (src[i] === quote) return i + 1;
      if (src[i] === '\n') break;
    }
    throw err('unclosed string', line);
  }
  const ESC = nproto({ n: '\n', r: '\r', t: '\t', '\\': '\\', '"': '"', "'": "'", $: '$' });
  // A template string: text parts and { expr: source } parts. mode: 'hcl' ("..."), 'bicep' ('...'), 'arm' ('' escapes).
  function readString(src, i, mode, line) {
    const quote = mode === 'hcl' ? '"' : "'", parts = [];
    let buf = '';
    for (i++; i < src.length; i++) {
      const c = src[i];
      if (mode === 'arm') {
        if (c === "'") { if (src[i + 1] === "'") { buf += "'"; i++; continue; } return { parts: [buf], end: i + 1 }; }
        buf += c; continue;
      }
      if (c === '\\') {
        const e = src[++i];
        if (e === 'u' && src[i + 1] === '{') { const j = src.indexOf('}', i); buf += String.fromCodePoint(parseInt(src.slice(i + 2, j), 16) || 0xfffd); i = j; continue; }
        if (e === 'u') { buf += String.fromCharCode(parseInt(src.slice(i + 1, i + 5), 16) || 0xfffd); i += 4; continue; }
        buf += ESC[e] ?? e; continue;
      }
      if (mode === 'hcl' && (c === '$' || c === '%') && src[i + 1] === c && src[i + 2] === '{') { buf += c + '{'; i += 2; continue; } // $${ and %%{ are literal
      if ((c === '$' || (mode === 'hcl' && c === '%')) && src[i + 1] === '{') {
        const j = closeBrace(src, i + 2, quote, line);
        if (buf) parts.push(buf);
        buf = '';
        parts.push(c === '%' ? { unk: 'template directive' } : { expr: src.slice(i + 2, j).replace(/^~|~$/g, '') });
        i = j; continue;
      }
      if (c === quote) { if (buf || !parts.length) parts.push(buf); return { parts, end: i + 1 }; }
      if (c === '\n') break;
      buf += c;
    }
    throw err('unclosed string', line);
  }
  function lex(src, mode) {
    const toks = [];
    let i = 0, line = 1;
    const push = (t, v, extra) => toks.push({ t, v, line, ...extra });
    while (i < src.length) {
      const c = src[i], d = src[i + 1];
      if (c === '\n') { push('nl'); i++; line++; continue; }
      if (c === ' ' || c === '\t' || c === '\r' || c === '﻿') { i++; continue; }
      if ((c === '#' && mode === 'hcl') || (c === '/' && d === '/')) { while (i < src.length && src[i] !== '\n') i++; continue; }
      if (c === '/' && d === '*') {
        const j = src.indexOf('*/', i + 2);
        if (j < 0) throw err('unclosed /* comment', line);
        for (let k = i; k < j; k++) if (src[k] === '\n') line++;
        i = j + 2; continue;
      }
      if (mode === 'hcl' && c === '<' && d === '<') { // heredoc
        const m = /^<<(-?)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?\n/.exec(src.slice(i, i + 300));
        if (m) {
          const lines = [];
          let k = i + m[0].length, found = false;
          while (k <= src.length) {
            const e = src.indexOf('\n', k), ln = src.slice(k, e < 0 ? src.length : e).replace(/\r$/, '');
            if (ln.trim() === m[2]) { found = true; k = e < 0 ? src.length : e; break; }
            lines.push(ln);
            if (e < 0) break;
            k = e + 1;
          }
          if (!found) throw err(`heredoc ${m[2]} has no end marker`, line);
          let body = lines;
          if (m[1]) { const ind = Math.min(...lines.filter(l => l.trim()).map(l => /^[ \t]*/.exec(l)[0].length)); body = lines.map(l => l.slice(Number.isFinite(ind) ? ind : 0)); }
          const text = body.join('\n') + '\n';
          const s = readString('"' + text.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n') + '"', 0, 'hcl', line);
          push('str', s.parts);
          line += lines.length + 1; i = k; continue;
        }
      }
      if (mode === 'bicep' && c === "'" && d === "'" && src[i + 2] === "'") { // ''' multi-line string: no escapes, no interpolation
        const j = src.indexOf("'''", i + 3);
        if (j < 0) throw err("unclosed ''' string", line);
        let text = src.slice(i + 3, j);
        if (text.startsWith('\r\n')) text = text.slice(2); else if (text.startsWith('\n')) text = text.slice(1);
        push('str', [text]);
        for (let k = i; k < j; k++) if (src[k] === '\n') line++;
        i = j + 3; continue;
      }
      if (c === (mode === 'hcl' ? '"' : "'")) { const s = readString(src, i, mode, line); push('str', s.parts); i = s.end; continue; }
      if (c >= '0' && c <= '9') { const m = /^[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(src.slice(i, i + 40)); push('num', Number(m[0])); i += m[0].length; continue; }
      if (/[A-Za-z_]/.test(c)) {
        let j = i + 1;
        while (j < src.length && (/[A-Za-z0-9_]/.test(src[j]) || (mode === 'hcl' && src[j] === '-'))) j++;
        push('id', src.slice(i, j)); i = j; continue;
      }
      const p3 = src.slice(i, i + 3), p2 = src.slice(i, i + 2);
      if (PUNCT3.includes(p3)) { push(p3); i += 3; continue; }
      if (PUNCT2.includes(p2) && !(p2 === '.?' && mode === 'hcl')) { push(p2); i += 2; continue; }
      if ('{}[]()=,:.?!<>+-*/%@|&~'.includes(c)) { push(c); i++; continue; }
      throw err(`unexpected character ${JSON.stringify(c)}`, line);
    }
    push('eof');
    return toks;
  }

  // ---------------------------------------------------------------- expression parser (shared)
  const BINOPS = new Set(['==', '!=', '<', '>', '<=', '>=', '&&', '||', '+', '-', '*', '/', '%', '??', '=~', '!~']);
  class Parser {
    constructor(toks, mode) { this.t = toks; this.p = 0; this.mode = mode; }
    get peek() { return this.t[this.p]; }
    at(t, v) { const k = this.t[this.p]; return k.t === t && (v === undefined || k.v === v); }
    next() { return this.t[this.p++]; }
    eat(t, v) { if (this.at(t, v)) return this.next(); return null; }
    expect(t, v) { const k = this.eat(t, v); if (!k) throw err(`expected ${v || t}, found ${this.peek.v ?? this.peek.t}`, this.peek.line); return k; }
    nl() { while (this.at('nl')) this.p++; }
    sep() { while (this.at('nl') || this.at(',')) this.p++; }
    expr() {
      let left = this.unary();
      while (BINOPS.has(this.peek.t)) { const op = this.next().t; this.nl(); left = { k: 'op', op, a: left, b: this.unary() }; }
      if (this.at('?')) { this.next(); this.nl(); const a = this.expr(); this.nl(); this.expect(':'); this.nl(); return { k: 'cond', c: left, a, b: this.expr() }; }
      return left;
    }
    unary() {
      if (this.at('!') || this.at('-')) { const op = this.next().t; return { k: 'un', op, a: this.unary() }; }
      return this.postfix(this.primary());
    }
    postfix(n) {
      for (;;) {
        if (this.at('.') || this.at('.?')) {
          this.next();
          if (this.eat('*')) { n = { k: 'unk', why: 'splat expression' }; continue; }
          if (this.at('num')) { n = { k: 'idx', o: n, i: { k: 'lit', v: this.next().v } }; continue; }
          n = { k: 'mem', o: n, n: this.expect('id').v };
        } else if (this.at('::')) { this.next(); n = { k: 'mem', o: n, n: '::' + this.expect('id').v };
        } else if (this.at('[')) {
          this.next(); this.nl();
          if (this.eat('*')) { this.expect(']'); n = { k: 'unk', why: 'splat expression' }; continue; }
          if (this.eat('?')) this.nl();
          const i = this.expr(); this.nl(); this.expect(']');
          n = { k: 'idx', o: n, i };
        } else if (this.at('(') && (n.k === 'id' || n.k === 'mem')) {
          this.next(); this.sep();
          const args = [];
          while (!this.at(')')) { args.push(this.expr()); if (this.eat('...')) args.at(-1).expand = true; this.sep(); }
          this.next();
          n = { k: 'call', f: n, args };
        } else if (this.at('!') && this.mode === 'bicep' && ['.', '[', 'nl', ',', ')', ']', '}', 'eof'].includes(this.t[this.p + 1].t)) { this.next();
        } else return n;
      }
    }
    primary() {
      const k = this.next();
      if (k.t === 'num') return { k: 'lit', v: k.v };
      if (k.t === 'str') return k.v.length === 1 && typeof k.v[0] === 'string' ? { k: 'lit', v: k.v[0] }
        : { k: 'tpl', parts: k.v.map(p => (typeof p === 'string' ? p : p.unk ? { k: 'unk', why: p.unk } : subExpr(p.expr, this.mode, k.line))) };
      if (k.t === 'id') {
        if ((k.v === 'true' || k.v === 'false') && this.mode !== 'arm') return { k: 'lit', v: k.v === 'true' };
        if (k.v === 'null' && this.mode !== 'arm') return { k: 'lit', v: null };
        if (this.at('=>')) { this.next(); this.nl(); this.expr(); return { k: 'unk', why: 'lambda' }; }
        return { k: 'id', n: k.v };
      }
      if (k.t === '(') {
        this.nl();
        if (this.mode === 'bicep' && this.at('id') && (this.t[this.p + 1].t === ',' || (this.t[this.p + 1].t === ')' && this.t[this.p + 2].t === '=>'))) { // (a, b) => lambda
          while (!this.at(')')) this.next();
          this.next(); this.expect('=>'); this.nl(); this.expr();
          return { k: 'unk', why: 'lambda' };
        }
        const e = this.expr(); this.nl(); this.expect(')');
        return e;
      }
      if (k.t === '[') return this.list();
      if (k.t === '{') return this.object();
      throw err(`unexpected ${k.v ?? k.t}`, k.line);
    }
    forHead(close) { // after "for": vars "in" iterable ":"
      const vars = [];
      if (this.eat('(')) { while (!this.at(')')) { if (this.at('id')) vars.push(this.next().v); else this.next(); } this.next(); }
      else { vars.push(this.expect('id').v); if (this.eat(',')) vars.push(this.expect('id').v); }
      this.expect('id', 'in');
      const iter = this.expr(); this.nl(); this.expect(':'); this.nl();
      return { vars, iter, close };
    }
    list() {
      this.sep();
      if (this.eat('id', 'for')) {
        const f = this.forHead(']');
        let cond = null, body;
        if (this.mode === 'bicep' && this.eat('id', 'if')) { this.expect('('); cond = this.expr(); this.expect(')'); this.nl(); }
        body = this.expr(); this.nl();
        if (this.mode === 'hcl' && this.eat('id', 'if')) { cond = this.expr(); this.nl(); }
        this.expect(']');
        return { k: 'for', ...f, body, cond };
      }
      const items = [];
      while (!this.at(']')) {
        if (this.at('@')) { this.decorator(); continue; }
        items.push(this.expr()); this.sep();
      }
      this.next();
      return { k: 'arr', items };
    }
    decorator() { this.next(); this.postfix(this.primary()); this.nl(); }
    object(onNested) {
      this.sep();
      if (this.mode === 'hcl' && this.eat('id', 'for')) {
        const f = this.forHead('}');
        const key = this.expr(); this.expect('=>'); const body = this.expr();
        let cond = null;
        if (this.eat('...')) { /* grouping mode */ }
        if (this.eat('id', 'if')) cond = this.expr();
        this.nl(); this.expect('}');
        return { k: 'for', ...f, key, body, cond };
      }
      const props = [];
      while (!this.at('}')) {
        if (this.at('@')) { this.decorator(); continue; }
        if (this.mode === 'bicep' && this.at('id', 'resource') && this.t[this.p + 1].t === 'id' && onNested) { this.next(); onNested(this.resourceDecl()); this.sep(); continue; }
        if (this.at('...')) { this.next(); props.push([{ k: 'unk', why: 'spread' }, this.expr()]); this.sep(); continue; }
        const kt = this.next();
        let key;
        if (kt.t === 'id' || kt.t === 'num') key = String(kt.v);
        else if (kt.t === 'str') key = kt.v.length === 1 && typeof kt.v[0] === 'string' ? kt.v[0] : { k: 'tpl', parts: kt.v.map(p => (typeof p === 'string' ? p : subExpr(p.expr, this.mode, kt.line))) };
        else if (kt.t === '(' && this.mode === 'hcl') { key = this.expr(); this.expect(')'); }
        else throw err(`unexpected ${kt.v ?? kt.t} in an object`, kt.line);
        if (this.mode === 'hcl' && typeof key === 'string' && this.at('.')) { // a traversal used as a key: var.x = 1
          let n = { k: 'id', n: key };
          while (this.eat('.')) n = { k: 'mem', o: n, n: this.expect('id').v };
          key = n;
        }
        if (!this.eat('=')) this.expect(':');
        this.nl();
        props.push([key, this.expr()]);
        this.sep();
      }
      this.next();
      return { k: 'obj', props };
    }
    // Bicep: resource sym 'type@api' [existing] = value
    resourceDecl() {
      const sym = this.expect('id').v, tt = this.expect('str');
      const type = String(tt.v[0]).split('@')[0];
      const existing = !!this.eat('id', 'existing');
      this.expect('=');
      this.nl();
      const decl = { sym, type, existing, nested: [], line: tt.line };
      const nestedFn = d => decl.nested.push(d);
      if (this.eat('id', 'if')) { this.expect('('); decl.cond = this.expr(); this.expect(')'); this.nl(); }
      if (this.at('[')) {
        this.next(); this.sep(); this.expect('id', 'for');
        decl.loop = this.forHead(']');
        if (this.eat('id', 'if')) { this.expect('('); decl.cond = this.expr(); this.expect(')'); this.nl(); }
        this.expect('{'); decl.body = this.object(nestedFn); this.nl(); this.expect(']');
      } else { this.expect('{'); decl.body = this.object(nestedFn); }
      return decl;
    }
  }
  let subDepth = 0;
  function subExpr(src, mode, line) {
    if (++subDepth > MAX_DEPTH) { subDepth = 0; throw err('interpolations are nested too deeply', line); }
    try {
    const P = new Parser(lex(src, mode).map(t => ({ ...t, line })), mode);
    P.nl();
    const e = P.expr();
    P.nl();
    if (!P.at('eof')) throw err(`cannot read the interpolation \${${src}}`, line);
    return e;
    } finally { subDepth = Math.max(0, subDepth - 1); }
  }

  // ---------------------------------------------------------------- evaluator (shared)
  function child(cx, locals) { const c = Object.create(cx); c.locals = new Map([...cx.locals, ...locals]); return c; }
  function ev(n, cx) {
    spend();
    switch (n.k) {
      case 'lit': return n.v;
      case 'unk': return U(n.why);
      case 'tpl': {
        if (n.parts.length === 1 && typeof n.parts[0] !== 'string') return ev(n.parts[0], cx); // "${x}" is x itself
        let s = '';
        for (const p of n.parts) {
          const v = typeof p === 'string' ? p : textOf(ev(p, cx));
          if (isU(v)) return v;
          if (!prim(v)) return U('a non-text value inside a string');
          s += String(v);
        }
        return s;
      }
      case 'id': return cx.locals.has(n.n) ? cx.locals.get(n.n) : cx.ident(n.n);
      case 'mem': return member(ev(n.o, cx), n.n, cx);
      case 'idx': return index(ev(n.o, cx), ev(n.i, cx), cx);
      case 'call': {
        const f = n.f, name = f.k === 'id' ? f.n : f.k === 'mem' && f.o.k === 'id' && ['sys', 'az'].includes(f.o.n) ? f.n : null;
        if (!name) return U('a method call');
        if (name === 'try' || name === 'coalesce') { for (const a of n.args) { const v = ev(a, cx); if (!isU(v) && v !== null && v !== '') return v; } return U(name); }
        const args = n.args.map(a => ev(a, cx));
        const out = cx.call(name, args, cx);
        if ((typeof out === 'string' && out.length > MAX_TEXT) || (Array.isArray(out) && out.length > MAX_LIST)) return U(`${name}() made a value that is too large`);
        return out;
      }
      case 'obj': {
        const o = obj();
        for (const [k, v] of n.props) {
          const key = typeof k === 'string' ? k : k.k === 'id' ? k.n : ev(k, cx);
          if (typeof key !== 'string') continue;
          o[key] = ev(v, cx);
        }
        return o;
      }
      case 'arr': return n.items.map(x => ev(x, cx));
      case 'for': {
        const it = ev(n.iter, cx);
        if (isU(it)) return it;
        const pairs = Array.isArray(it) ? it.map((v, i) => [i, v]) : isObj(it) ? Object.entries(it) : null;
        if (!pairs) return U('a loop over a value that is not a list');
        const out = n.close === '}' ? obj() : [];
        for (const [k, v] of pairs) {
          // HCL: "for v in" binds the value, "for k, v in" binds both. Bicep: "(item, index)".
          const binds = n.vars.length === 1 ? [[n.vars[0], v]] : cx.mode === 'bicep' ? [[n.vars[0], v], [n.vars[1], k]] : [[n.vars[0], k], [n.vars[1], v]];
          const c = child(cx, binds);
          if (n.cond) { const ok = ev(n.cond, c); if (ok === false) continue; }
          if (n.close === '}') { const key = ev(n.key, c); if (typeof key === 'string') out[key] = ev(n.body, c); } else out.push(ev(n.body, c));
        }
        return out;
      }
      case 'cond': { const c = ev(n.c, cx); return typeof c === 'boolean' ? ev(c ? n.a : n.b, cx) : U('a condition that depends on an unknown value'); }
      case 'un': {
        const a = ev(n.a, cx);
        if (n.op === '!' && typeof a === 'boolean') return !a;
        if (n.op === '-' && typeof a === 'number') return -a;
        return U('an operator');
      }
      case 'op': {
        const a = ev(n.a, cx);
        if (n.op === '??') return a === null || a === undefined || isU(a) ? ev(n.b, cx) : a;
        if (n.op === '&&' && a === false) return false;
        if (n.op === '||' && a === true) return true;
        const b = ev(n.b, cx);
        if (isU(a)) return a;
        if (isU(b)) return b;
        switch (n.op) {
          case '==': return prim(a) || a === null ? a === b : U('==');
          case '!=': return prim(a) || a === null ? a !== b : U('!=');
          case '&&': case '||': return typeof a === 'boolean' && typeof b === 'boolean' ? (n.op === '&&' ? a && b : a || b) : U(n.op);
          case '+': return typeof a === 'number' && typeof b === 'number' ? a + b : U('+');
          case '-': return typeof a === 'number' && typeof b === 'number' ? a - b : U('-');
          case '*': return typeof a === 'number' && typeof b === 'number' ? a * b : U('*');
          case '<': case '>': case '<=': case '>=': return typeof a === 'number' && typeof b === 'number' ? { '<': a < b, '>': a > b, '<=': a <= b, '>=': a >= b }[n.op] : U(n.op);
          default: return U(n.op);
        }
      }
      default: return U('an expression');
    }
  }
  function member(v, name, cx) {
    if (isU(v)) return v;
    if (v instanceof H) return cx.hmember(v, name);
    if (isObj(v)) return Object.hasOwn(v, name) ? v[name] : U(`no "${name}"`);
    return U(`no "${name}"`);
  }
  function index(v, i, cx) {
    if (isU(v)) return v;
    if (isU(i)) return i;
    if (v instanceof H) return cx.hindex(v, i);
    if (Array.isArray(v) && typeof i === 'number') return i >= 0 && i < v.length ? v[i] : U('index out of range');
    if (isObj(v) && typeof i === 'string') return Object.hasOwn(v, i) ? v[i] : U(`no "${i}"`);
    return U('an index');
  }
  // Parse ".../providers/Microsoft.Network/virtualNetworks/vnet1/subnets/snet1" into a reference.
  function idToRef(s) {
    const m = /\/providers\/([^/]+)\/(.+)$/i.exec(s);
    if (!m) return null;
    const seg = m[2].split('/');
    if (seg.length % 2) return null;
    return new IRef([m[1], ...seg.filter((_, i) => i % 2 === 0)].join('/'), seg.filter((_, i) => i % 2 === 1).join('/'));
  }
  const asRef = v => (v instanceof IRef ? (typeof v.type === 'string' && typeof v.name === 'string' ? v : null) : typeof v === 'string' ? idToRef(v) : null);
  // An ID used as text ("${vnet.id}/subnets/x", concat(resourceId(...), ...)) becomes an Azure ID string, which idToRef reads back.
  function idText(r) {
    const t = r.type.split('/'), n = r.name.split('/');
    return t.length < 2 ? `/aws/${r.type}/${r.name}` : `/providers/${t[0]}/${t.slice(1).map((x, i) => `${x}/${n[i] ?? ''}`).join('/')}`;
  }
  const textOf = v => (v instanceof IRef ? (asRef(v) ? idText(v) : U('an ID with an unknown name')) : v);
  function fmt(f, args) { return f.replace(/\{(\d+)(:[^}]*)?\}/g, (m, i) => (prim(args[+i]) ? String(args[+i]) : m)); }
  // Functions that Bicep and ARM share.
  function azCall(name, args) {
    const n = lc(name);
    if (['resourceid', 'subscriptionresourceid', 'tenantresourceid', 'extensionresourceid'].includes(n)) {
      if (args.some(isU)) return args.find(isU);
      const t = n === 'extensionresourceid' ? 1 : args.findIndex(a => typeof a === 'string' && a.includes('/'));
      return t < 0 ? U('resourceId') : new IRef(args[t], args.slice(t + 1).join('/'));
    }
    if (args.some(isU)) return args.find(isU);
    if (['concat', 'format'].includes(n)) args = args.map(textOf);
    switch (n) {
      case 'concat': return args.every(Array.isArray) ? args.flat() : args.every(prim) ? args.join('') : U('concat');
      case 'format': return typeof args[0] === 'string' ? fmt(args[0], args.slice(1)) : U('format');
      case 'tolower': return typeof args[0] === 'string' ? args[0].toLowerCase() : U(n);
      case 'toupper': return typeof args[0] === 'string' ? args[0].toUpperCase() : U(n);
      case 'string': return prim(args[0]) ? String(args[0]) : U(n);
      case 'int': return Number.isFinite(Number(args[0])) ? Math.trunc(Number(args[0])) : U(n);
      case 'bool': return typeof args[0] === 'boolean' ? args[0] : lc(args[0]) === 'true';
      case 'add': case 'sub': case 'mul': case 'div': case 'mod': case 'min': case 'max': {
        if (!args.length || !args.every(a => typeof a === 'number')) return U(n);
        const [a, b] = args;
        return { add: a + b, sub: a - b, mul: a * b, div: b ? Math.trunc(a / b) : U('div by 0'), mod: b ? a % b : U('mod by 0'), min: Math.min(...args), max: Math.max(...args) }[n];
      }
      case 'if': return typeof args[0] === 'boolean' ? (args[0] ? args[1] : args[2]) : U(n);
      case 'equals': return prim(args[0]) || args[0] === null ? args[0] === args[1] : U(n);
      case 'not': return typeof args[0] === 'boolean' ? !args[0] : U(n);
      case 'and': case 'or': return args.every(a => typeof a === 'boolean') ? (n === 'and' ? args.every(Boolean) : args.some(Boolean)) : U(n);
      case 'true': return true;
      case 'false': return false;
      case 'null': return null;
      case 'range': return Number.isInteger(args[0]) && Number.isInteger(args[1]) && args[1] >= 0 && args[1] <= MAX_ITEMS ? Array.from({ length: args[1] }, (_, i) => args[0] + i) : U(n);
      case 'length': return Array.isArray(args[0]) || typeof args[0] === 'string' ? args[0].length : isObj(args[0]) ? Object.keys(args[0]).length : U(n);
      case 'empty': return args[0] === null || args[0] === '' || (Array.isArray(args[0]) && !args[0].length) || (isObj(args[0]) && !Object.keys(args[0]).length);
      case 'first': return Array.isArray(args[0]) ? args[0][0] ?? null : typeof args[0] === 'string' ? args[0][0] ?? '' : U(n);
      case 'last': return Array.isArray(args[0]) ? args[0].at(-1) ?? null : typeof args[0] === 'string' ? args[0].at(-1) ?? '' : U(n);
      case 'split': return typeof args[0] === 'string' && typeof args[1] === 'string' ? args[0].split(args[1]) : U(n);
      case 'replace': return args.slice(0, 3).every(a => typeof a === 'string') ? args[0].split(args[1]).join(args[2]) : U(n);
      case 'contains': return Array.isArray(args[0]) ? args[0].includes(args[1]) : typeof args[0] === 'string' ? args[0].includes(args[1]) : isObj(args[0]) ? Object.hasOwn(args[0], args[1]) : U(n);
      case 'union': return args.every(isObj) ? Object.assign(obj(), ...args) : args.every(Array.isArray) ? [...new Set(args.flat())] : U(n);
      case 'json': try { return typeof args[0] === 'string' ? JSON.parse(args[0]) : U(n); } catch { return U(n); }
      case 'environment': { // the public Azure cloud: the names the simulator uses for PaaS and private DNS zones
        const o = obj(), sfx = obj();
        Object.assign(sfx, { storage: 'core.windows.net', sqlServerHostname: '.database.windows.net', keyvaultDns: '.vault.azure.net', acrLoginServer: '.azurecr.io' });
        o.name = 'AzureCloud'; o.suffixes = sfx;
        return o;
      }
      case 'resourcegroup': case 'subscription': case 'deployment': case 'tenant': {
        const o = obj(); for (const k of ['id', 'name', 'location', 'subscriptionId', 'tenantId']) o[k] = U(`${name}().${k}`); return o;
      }
      default: return U(`${name}()`);
    }
  }

  // ---------------------------------------------------------------- ARM and Bicep
  function armValue(v, cx) { // evaluate "[expression]" strings everywhere in a template value
    spend();
    if (typeof v === 'string') {
      if (v.startsWith('[[')) return v.slice(1);
      if (v.startsWith('[') && v.endsWith(']')) {
        const P = new Parser(lex(v.slice(1, -1), 'arm'), 'arm');
        const e = P.expr();
        if (!P.at('eof')) return U('an ARM expression');
        return ev(e, cx);
      }
      return v;
    }
    if (Array.isArray(v)) return v.map(x => armValue(x, cx));
    if (v && typeof v === 'object') {
      const o = obj();
      for (const [k, x] of Object.entries(v)) {
        if (k === 'copy' && Array.isArray(x)) { // property loop: "copy": [{ name, count, input }] makes the array property <name>
          for (const c of x) {
            const n = c && armValue(c.count, cx);
            if (typeof c?.name !== 'string') continue;
            o[c.name] = Number.isInteger(n) && n >= 0 && n <= MAX_ITEMS ? Array.from({ length: n }, (_, i) => armValue(c.input, child(cx, [['$copy:' + lc(c.name), i]]))) : U('a copy loop');
          }
          continue;
        }
        o[k] = armValue(x, cx);
      }
      return o;
    }
    return v;
  }
  function fromArm(text, note) {
    let t;
    try { t = JSON.parse(text); } catch (e) { throw err('not valid JSON: ' + e.message); }
    if (!t || typeof t !== 'object' || !t.resources || typeof t.resources !== 'object') throw err('not an ARM template: it has no "resources".');
    const params = t.parameters && typeof t.parameters === 'object' ? t.parameters : {}, vars = t.variables && typeof t.variables === 'object' ? t.variables : {};
    const memo = new Map(), busy = new Set();
    const lazy = (kind, name, get) => {
      const k = kind + ':' + lc(name);
      if (memo.has(k)) return memo.get(k);
      if (busy.has(k)) return U(`${kind} ${name} refers to itself`);
      busy.add(k);
      const v = get();
      busy.delete(k); memo.set(k, v);
      return v;
    };
    const findKey = (o, name) => Object.keys(o).find(k => lc(k) === lc(name));
    const cx = {
      mode: 'arm', locals: new Map(), copy: obj(),
      ident: n => U(n),
      // reference(resourceId(...)) gives the properties of a resource in the template: reference(vnet).subnets[0].id
      hmember(h, name) {
        const path = [...h.path, name], props = propsOf(h.ref);
        if (name === 'id' && path.length >= 3 && typeof path.at(-2) === 'number') {
          const o = valueAt(props, path.slice(0, -1));
          if (isObj(o) && typeof o.name === 'string') return new IRef(`${h.ref.type}/${path.at(-3)}`, `${h.ref.name}/${o.name}`);
        }
        const v = valueAt(props, path);
        return v === undefined || isObj(v) || Array.isArray(v) ? new H({ ref: h.ref, path }) : v;
      },
      hindex(h, i) { return this.hmember({ ...h, path: h.path }, i); },
      call(name, args) {
        const n = lc(name);
        const sym = typeof args[0] === 'string' && !Array.isArray(t.resources) && Object.hasOwn(t.resources, args[0]) && !args[0].includes('/') ? t.resources[args[0]] : null;
        const symRef = sym && lazy('symbol', args[0], () => { const ty = armValue(sym.type, cx), nm = armValue(sym.name, cx); return typeof ty === 'string' && typeof nm === 'string' ? new IRef(ty, nm) : U(args[0]); });
        if (n === 'resourceinfo') { if (!(symRef instanceof IRef)) return U('resourceInfo()'); const o = obj(); o.id = symRef; o.name = symRef.name; o.type = symRef.type; return o; }
        if (n === 'reference') { const r = symRef || args[0]; return r instanceof IRef ? new H({ ref: r, path: [] }) : U('reference()'); }
        if (n === 'createarray') return args;
        if (n === 'createobject') { const o = obj(); for (let i = 0; i + 1 < args.length; i += 2) if (typeof args[i] === 'string') o[args[i]] = args[i + 1]; return o; }
        if (n === 'parameters') {
          const k = findKey(params, args[0]);
          if (!k) return U(`parameter ${args[0]}`);
          return lazy('parameter', k, () => (Object.hasOwn(params[k], 'defaultValue') ? armValue(params[k].defaultValue, cx) : U(`parameter ${k}`)));
        }
        if (n === 'variables') { const k = findKey(vars, args[0]); return k ? lazy('variable', k, () => armValue(vars[k], cx)) : U(`variable ${args[0]}`); }
        if (n === 'copyindex') { const c = this.locals.get(typeof args[0] === 'string' ? '$copy:' + lc(args[0]) : '$copy'); return typeof c === 'number' ? c + (typeof args.at(-1) === 'number' ? args.at(-1) : 0) : U('copyIndex()'); }
        return azCall(name, args);
      },
    };
    const valueAt = (o, path) => { for (const k of path) { if (o === null || typeof o !== 'object' || !Object.hasOwn(o, k)) return undefined; o = o[k]; } return o; };
    const propsOf = ref => lazy('reference', `${ref.type}|${ref.name}`, () => {
      const r0 = (Array.isArray(t.resources) ? t.resources : Object.values(t.resources)).find(r => r && !r.copy && lc(armValue(r.type, cx)) === lc(ref.type) && lc(armValue(r.name, cx)) === lc(ref.name));
      return r0 && isObj(r0.properties) ? armValue(r0.properties, cx) : obj();
    });
    const recs = [];
    const walk = (list, parent) => {
      for (const r0 of Array.isArray(list) ? list : Object.values(list)) {
        if (!r0 || typeof r0 !== 'object' || r0.existing === true) continue;
        let copies = [null];
        if (r0.copy) {
          const n = armValue(r0.copy.count, cx);
          if (Number.isInteger(n) && n >= 0 && n <= MAX_ITEMS) copies = Array.from({ length: n }, (_, i) => i);
          else note(`"${r0.name}" has a copy loop with an unknown count. One copy was imported.`);
        }
        for (const ci of copies) {
          const c = ci === null ? cx : child(cx, [['$copy', ci], ['$copy:' + lc(r0.copy.name), ci]]);
          if (r0.condition !== undefined && armValue(r0.condition, c) === false) continue;
          const r = armValue({ ...r0, resources: undefined }, c);
          let type = r.type, name = r.name;
          if (typeof type !== 'string') continue;
          if (parent && !type.includes('/')) type = parent.type + '/' + type;
          if (parent && typeof name === 'string' && name.split('/').length < type.split('/').length - 1) name = parent.name + '/' + name;
          const rec = { type, name, location: r.location, sku: r.sku, kind: r.kind, props: isObj(r.properties) ? r.properties : obj() };
          recs.push(rec);
          if (recs.length > MAX_RECORDS) throw err(`the file has more than ${MAX_RECORDS} resources`);
          if (r0.resources) walk(r0.resources, rec);
        }
      }
    };
    walk(t.resources, null);
    return { recs, patches: [] };
  }

  function fromBicep(text, note) {
    const P = new Parser(lex(text, 'bicep'), 'bicep');
    const params = new Map(), vars = new Map(), decls = [];
    for (P.nl(); !P.at('eof'); P.nl()) {
      if (P.at('@')) { P.decorator(); continue; }
      const kw = P.expect('id').v;
      if (kw === 'param') {
        const name = P.expect('id').v;
        let depth = 0;
        while (!P.at('eof') && !(depth === 0 && (P.at('=') || P.at('nl')))) { const t = P.next().t; if ('{[('.includes(t)) depth++; if ('}])'.includes(t)) depth--; }
        params.set(name, P.eat('=') ? P.expr() : null);
      } else if (kw === 'var') { const name = P.expect('id').v; P.expect('='); P.nl(); vars.set(name, P.expr()); }
      else if (kw === 'resource') decls.push(P.resourceDecl());
      else if (kw === 'module') { P.resourceDecl(); note('A Bicep module was not imported. Import the module file itself.'); }
      else { // targetScope, output, type, import, metadata, func, extension: skip the statement
        let depth = 0;
        while (!P.at('eof') && !(depth === 0 && P.at('nl'))) { const t = P.next().t; if ('{[('.includes(t)) depth++; if ('}])'.includes(t)) depth--; }
      }
    }
    // Resource symbols: top level, nested (parent::child), and the bare name of a nested resource.
    const syms = new Map();
    const reg = (d, parent) => { d.parent = parent; syms.set(parent ? `${parent.qsym}::${d.sym}` : d.sym, d); d.qsym = parent ? `${parent.qsym}::${d.sym}` : d.sym; if (!syms.has(d.sym)) syms.set(d.sym, d); d.nested.forEach(c => reg(c, d)); };
    decls.forEach(d => reg(d, null));
    const memo = new Map(), busy = new Set();
    const cx = {
      mode: 'bicep', locals: new Map(),
      ident(n) {
        if (params.has(n)) {
          if (memo.has('p:' + n)) return memo.get('p:' + n);
          const e = params.get(n);
          const v = e ? ev(e, cx) : U(`parameter ${n}`);
          memo.set('p:' + n, v); return v;
        }
        if (vars.has(n)) {
          if (memo.has('v:' + n)) return memo.get('v:' + n);
          if (busy.has('v:' + n)) return U(`variable ${n} refers to itself`);
          busy.add('v:' + n); const v = ev(vars.get(n), cx); busy.delete('v:' + n); memo.set('v:' + n, v); return v;
        }
        if (syms.has(n)) return new H({ kind: 'res', d: syms.get(n) });
        return U(n);
      },
      call: (name, args) => azCall(name, args),
      hmember(h, name) {
        if (h.kind === 'res' && name.startsWith('::')) { const d = syms.get(`${h.d.qsym}${name}`); return d ? new H({ kind: 'res', d }) : U(name); }
        let rec = h.kind === 'res' ? recOf(h.d) : h.rec;
        if (Array.isArray(rec)) { if (h.i === undefined) return U('a resource loop without an index'); rec = rec[h.i]; }
        if (!rec || isU(rec)) return U('a resource that was not deployed');
        if (h.kind === 'res') {
          if (name === 'id') return new IRef(rec.type, rec.name);
          if (name === 'name') return rec.short ?? rec.name;
          if (name === 'type') return rec.type;
          return new H({ kind: 'path', rec, path: [name] });
        }
        const path = [...h.path, name];
        if (name === 'id' && path.length >= 3 && typeof path.at(-2) === 'number') { // vnet.properties.subnets[0].id
          const o = valueAt(rec, path.slice(0, -1));
          if (isObj(o) && typeof o.name === 'string') return new IRef(`${rec.type}/${path.at(-3)}`, `${rec.name}/${o.name}`);
        }
        const v = valueAt(rec, path);
        return v === undefined ? new H({ kind: 'path', rec, path }) : isObj(v) || Array.isArray(v) ? new H({ kind: 'path', rec, path }) : v;
      },
      hindex(h, i) {
        if (h.kind === 'res') return new H({ kind: 'res', d: h.d, i });
        const path = [...h.path, i], v = valueAt(h.rec, path);
        return isObj(v) || Array.isArray(v) || v === undefined ? new H({ kind: 'path', rec: h.rec, path }) : v;
      },
    };
    const valueAt = (rec, path) => { let o = { properties: rec.props, sku: rec.sku, kind: rec.kind, location: rec.location }; for (const k of path) { if (o === null || typeof o !== 'object' || !Object.hasOwn(o, k)) return undefined; o = o[k]; } return o; };
    function build(d, c) {
      if (d.cond) { const ok = ev(d.cond, c); if (ok === false) return null; if (ok !== true) note(`"${d.sym}" has a condition that depends on an unknown value. It was imported.`); }
      const b = ev(d.body, c);
      let type = d.type, name = b.name;
      const par = d.parent ? recOf(d.parent) : b.parent instanceof H && b.parent.kind === 'res' ? recOf(b.parent.d) : null;
      const prec = Array.isArray(par) ? par[b.parent?.i ?? 0] : par;
      if (prec && !isU(prec) && !type.includes('/')) type = `${prec.type}/${type}`;
      if (prec && !isU(prec) && typeof name === 'string') name = `${prec.name}/${name}`;
      return { type, name, short: b.name, location: b.location, sku: b.sku, kind: b.kind, props: isObj(b.properties) ? b.properties : obj(), existing: d.existing, sym: d.sym, line: d.line };
    }
    function recOf(d) {
      if (memo.has(d)) return memo.get(d);
      if (busy.has(d)) return U('a resource that refers to itself');
      busy.add(d);
      let r;
      if (d.loop) {
        const it = ev(d.loop.iter, cx);
        if (!Array.isArray(it)) { note(`"${d.sym}" is a loop over an unknown list. It was not imported.`); r = U('loop'); }
        else r = it.map((v, i) => build(d, child(cx, d.loop.vars.length > 1 ? [[d.loop.vars[0], v], [d.loop.vars[1], i]] : [[d.loop.vars[0], v]]))).filter(Boolean);
      } else r = build(d, cx);
      busy.delete(d); memo.set(d, r);
      return r;
    }
    const out = [];
    for (const d of new Set(syms.values())) { const r = recOf(d); for (const x of [].concat(isU(r) ? [] : r ?? [])) if (x && !x.existing) out.push(x); }
    return { recs: out, patches: [] };
  }

  // ---------------------------------------------------------------- Terraform
  function parseHcl(text) {
    const P = new Parser(lex(text, 'hcl'), 'hcl');
    const body = () => {
      const attrs = new Map(), blocks = [];
      for (P.nl(); !P.at('}') && !P.at('eof'); P.nl()) {
        const name = P.expect('id');
        if (P.eat('=')) { attrs.set(name.v, P.expr()); continue; }
        const labels = [];
        while (P.at('str') || P.at('id')) { const t = P.next(); labels.push(t.t === 'id' ? t.v : t.v.join('')); }
        P.expect('{');
        const b = body();
        P.expect('}');
        blocks.push({ type: name.v, labels, ...b, line: name.line });
      }
      return { attrs, blocks };
    };
    const b = body();
    if (!P.at('eof')) throw err('unexpected }', P.peek.line);
    return b.blocks;
  }
  const AZ = {
    vnet: 'Microsoft.Network/virtualNetworks', nsg: 'Microsoft.Network/networkSecurityGroups', rt: 'Microsoft.Network/routeTables', nat: 'Microsoft.Network/natGateways',
    pip: 'Microsoft.Network/publicIPAddresses', nic: 'Microsoft.Network/networkInterfaces', vm: 'Microsoft.Compute/virtualMachines', fw: 'Microsoft.Network/azureFirewalls',
    fwpol: 'Microsoft.Network/firewallPolicies', bas: 'Microsoft.Network/bastionHosts', vng: 'Microsoft.Network/virtualNetworkGateways', pe: 'Microsoft.Network/privateEndpoints',
    pdz: 'Microsoft.Network/privateDnsZones', sa: 'Microsoft.Storage/storageAccounts', sql: 'Microsoft.Sql/servers', kv: 'Microsoft.KeyVault/vaults', site: 'Microsoft.Web/sites',
    rg: 'Microsoft.Resources/resourceGroups', plan: 'Microsoft.Web/serverfarms', law: 'Microsoft.OperationalInsights/workspaces',
    lb: 'Microsoft.Network/loadBalancers', appgw: 'Microsoft.Network/applicationGateways', asg: 'Microsoft.Network/applicationSecurityGroups',
    wafag: 'Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies', waffd: 'Microsoft.Network/FrontDoorWebApplicationFirewallPolicies',
    afd: 'Microsoft.Cdn/profiles', tm: 'Microsoft.Network/trafficManagerProfiles', lng: 'Microsoft.Network/localNetworkGateways', conn: 'Microsoft.Network/connections',
    erc: 'Microsoft.Network/expressRouteCircuits', vhub: 'Microsoft.Network/virtualHubs', vwan: 'Microsoft.Network/virtualWans', resolver: 'Microsoft.Network/dnsResolvers',
    ruleset: 'Microsoft.Network/dnsForwardingRulesets', pls: 'Microsoft.Network/privateLinkServices',
  };
  const def = v => (v === undefined || isU(v) ? undefined : v);
  const ids = v => [].concat(def(v) || []);
  const idObj = v => (def(v) !== undefined && v !== null ? { id: v } : null);
  const pn = v => asRef(v)?.name ?? '?'; // the name of the parent resource that an ID points to
  const tfRuleset = (b, kind, row) => b(kind).map(c => ({ name: c('name'), priority: c('priority'), action: { type: c('action') }, rules: c.blocksOf('rule').map(row) }));
  const pna = v => (v === false ? 'Disabled' : 'Enabled');
  const tfRule = r => ({ name: r('name'), properties: { priority: r('priority'), direction: r('direction'), access: r('access'), protocol: r('protocol'),
    sourceAddressPrefix: def(r('source_address_prefix')), sourceAddressPrefixes: def(r('source_address_prefixes')),
    destinationAddressPrefix: def(r('destination_address_prefix')), destinationAddressPrefixes: def(r('destination_address_prefixes')),
    destinationPortRange: def(r('destination_port_range')), destinationPortRanges: def(r('destination_port_ranges')),
    sourceApplicationSecurityGroups: ids(r('source_application_security_group_ids')).map(id => ({ id })), destinationApplicationSecurityGroups: ids(r('destination_application_security_group_ids')).map(id => ({ id })) } });
  const tfRoute = r => ({ name: r('name'), properties: { addressPrefix: r('address_prefix'), nextHopType: r('next_hop_type'), nextHopIpAddress: def(r('next_hop_in_ip_address')) } });
  const ipcfg = b => b('ip_configuration').map(c => ({ properties: { subnet: { id: c('subnet_id') }, privateIPAddress: def(c('private_ip_address')), publicIPAddress: def(c('public_ip_address_id')) ? { id: c('public_ip_address_id') } : null } }));
  const awsName = (a, label) => (isObj(a('tags')) && typeof a('tags').Name === 'string' ? a('tags').Name : label);
  const sgRules = (a, b) => [['ingress', 'Inbound'], ['egress', 'Outbound']].flatMap(([k, dir]) => b(k).map(r => ({ dir, proto: r('protocol'), from: r('from_port'), to: r('to_port'),
    cidrs: [].concat(def(r('cidr_blocks')) || []), sgs: [].concat(def(r('security_groups')) || []), self: r('self') === true, description: def(r('description')) || '' })));
  // Terraform type -> (attribute getter, block getter, name) -> { rec } or { patch }. Patches change another record (associations).
  const TF = nproto({
    azurerm_resource_group: (a, b, n) => ({ rec: { type: AZ.rg, name: n } }),
    azurerm_virtual_network: (a, b, n) => ({ rec: { type: AZ.vnet, name: n, location: a('location'), props: { addressSpace: { addressPrefixes: a('address_space') },
      subnets: b('subnet').map(s => ({ name: s('name'), properties: { addressPrefix: [].concat(def(s('address_prefixes')) ?? def(s('address_prefix')) ?? [])[0], networkSecurityGroup: def(s('security_group')) ? { id: s('security_group') } : null } })) } } }),
    azurerm_subnet: (a, b, n) => ({ rec: { type: AZ.vnet + '/subnets', name: `${a('virtual_network_name')}/${n}`, props: { addressPrefix: [].concat(def(a('address_prefixes')) ?? [])[0],
      serviceEndpoints: [].concat(def(a('service_endpoints')) || []).map(s => ({ service: s })), delegations: b('delegation').map(d => ({ properties: { serviceName: d.blocksOf('service_delegation')[0]?.('name') } })),
      privateEndpointNetworkPolicies: def(a('private_endpoint_network_policies')), defaultOutboundAccess: def(a('default_outbound_access_enabled')) } } }),
    azurerm_network_security_group: (a, b, n) => ({ rec: { type: AZ.nsg, name: n, props: { securityRules: b('security_rule').map(tfRule) } } }),
    azurerm_network_security_rule: (a, b, n) => ({ rec: { type: AZ.nsg + '/securityRules', name: `${a('network_security_group_name')}/${n}`, props: tfRule(a).properties } }),
    azurerm_subnet_network_security_group_association: a => ({ patch: { target: a('subnet_id'), key: 'networkSecurityGroup', value: { id: a('network_security_group_id') } } }),
    azurerm_route_table: (a, b, n) => ({ rec: { type: AZ.rt, name: n, props: { disableBgpRoutePropagation: a('bgp_route_propagation_enabled') === false || a('disable_bgp_route_propagation') === true, routes: b('route').map(tfRoute) } } }),
    azurerm_route: (a, b, n) => ({ rec: { type: AZ.rt + '/routes', name: `${a('route_table_name')}/${n}`, props: tfRoute(a).properties } }),
    azurerm_subnet_route_table_association: a => ({ patch: { target: a('subnet_id'), key: 'routeTable', value: { id: a('route_table_id') } } }),
    azurerm_nat_gateway: (a, b, n) => ({ rec: { type: AZ.nat, name: n, sku: { name: def(a('sku_name')) } } }),
    azurerm_subnet_nat_gateway_association: a => ({ patch: { target: a('subnet_id'), key: 'natGateway', value: { id: a('nat_gateway_id') } } }),
    azurerm_public_ip: (a, b, n) => ({ rec: { type: AZ.pip, name: n } }),
    azurerm_network_interface: (a, b, n) => ({ rec: { type: AZ.nic, name: n, props: { ipConfigurations: ipcfg(b), enableIPForwarding: def(a('ip_forwarding_enabled')) ?? def(a('enable_ip_forwarding')) } } }),
    azurerm_network_interface_security_group_association: a => ({ patch: { target: a('network_interface_id'), key: 'networkSecurityGroup', value: { id: a('network_security_group_id') } } }),
    azurerm_linux_virtual_machine: (a, b, n) => ({ rec: { type: AZ.vm, name: n, props: { networkProfile: { networkInterfaces: [].concat(def(a('network_interface_ids')) || []).map(id => ({ id })) } } } }),
    azurerm_firewall: (a, b, n) => ({ rec: { type: AZ.fw, name: n, sku: { tier: def(a('sku_tier')) }, props: { ipConfigurations: ipcfg(b), firewallPolicy: def(a('firewall_policy_id')) ? { id: a('firewall_policy_id') } : null, virtualHub: idObj(b('virtual_hub')[0]?.('virtual_hub_id')) } } }),
    azurerm_firewall_policy: (a, b, n) => ({ rec: { type: AZ.fwpol, name: n, props: { threatIntelMode: def(a('threat_intelligence_mode')), basePolicy: idObj(a('base_policy_id')), intrusionDetection: { mode: b('intrusion_detection')[0]?.('mode') } } } }),
    azurerm_bastion_host: (a, b, n) => ({ rec: { type: AZ.bas, name: n, sku: { name: def(a('sku')) }, props: { ipConfigurations: ipcfg(b) } } }),
    azurerm_virtual_network_gateway: (a, b, n) => ({ rec: { type: AZ.vng, name: n, sku: { name: def(a('sku')) }, props: { gatewayType: def(a('type')), vpnType: def(a('vpn_type')), activeActive: def(a('active_active')),
      enableBgp: def(a('bgp_enabled')) ?? def(a('enable_bgp')), bgpSettings: b('bgp_settings')[0] ? { asn: def(b('bgp_settings')[0]('asn')) } : null, ipConfigurations: ipcfg(b) } } }),
    azurerm_virtual_network_peering: (a, b, n) => ({ rec: { type: AZ.vnet + '/virtualNetworkPeerings', name: `${a('virtual_network_name')}/${n}`, props: { remoteVirtualNetwork: { id: a('remote_virtual_network_id') },
      allowGatewayTransit: def(a('allow_gateway_transit')), useRemoteGateways: def(a('use_remote_gateways')), allowForwardedTraffic: def(a('allow_forwarded_traffic')) } } }),
    azurerm_storage_account: (a, b, n) => {
      const nr = b('network_rules')[0];
      return { rec: { type: AZ.sa, name: n, props: { publicNetworkAccess: pna(a('public_network_access_enabled')),
        networkAcls: nr ? { defaultAction: nr('default_action'), virtualNetworkRules: [].concat(def(nr('virtual_network_subnet_ids')) || []).map(id => ({ id })), ipRules: [].concat(def(nr('ip_rules')) || []).map(value => ({ value })) } : null } } };
    },
    azurerm_key_vault: (a, b, n) => ({ rec: { type: AZ.kv, name: n, props: { publicNetworkAccess: pna(a('public_network_access_enabled')) } } }),
    azurerm_mssql_server: (a, b, n) => ({ rec: { type: AZ.sql, name: n, props: { publicNetworkAccess: pna(a('public_network_access_enabled')) } } }),
    azurerm_linux_web_app: (a, b, n) => ({ rec: { type: AZ.site, name: n, props: { publicNetworkAccess: pna(a('public_network_access_enabled')) } } }),
    azurerm_private_endpoint: (a, b, n) => {
      const c = b('private_service_connection')[0], z = b('private_dns_zone_group')[0];
      return { rec: { type: AZ.pe, name: n, props: { subnet: { id: a('subnet_id') }, privateLinkServiceConnections: c ? [{ properties: { privateLinkServiceId: c('private_connection_resource_id') } }] : [],
        dnsZone: z ? [].concat(def(z('private_dns_zone_ids')) || [])[0] : undefined } } };
    },
    azurerm_private_dns_zone: (a, b, n) => ({ rec: { type: AZ.pdz, name: n } }),
    azurerm_private_dns_zone_virtual_network_link: (a, b, n) => ({ rec: { type: AZ.pdz + '/virtualNetworkLinks', name: `${a('private_dns_zone_name')}/${n}`, props: { virtualNetwork: { id: a('virtual_network_id') }, registrationEnabled: def(a('registration_enabled')) } } }),
    azurerm_private_dns_a_record: (a, b, n) => ({ rec: { type: AZ.pdz + '/A', name: `${a('zone_name')}/${n}`, props: { aRecords: [].concat(def(a('records')) || []).map(ip => ({ ipv4Address: ip })) } } }),
    aws_vpc: (a, b, n, l) => ({ rec: { type: 'aws_vpc', name: awsName(a, l), props: { cidr: a('cidr_block'), dnsSupport: def(a('enable_dns_support')), dnsHostnames: def(a('enable_dns_hostnames')) } } }),
    aws_subnet: (a, b, n, l) => ({ rec: { type: 'aws_subnet', name: awsName(a, l), props: { vpc: a('vpc_id'), cidr: a('cidr_block'), az: def(a('availability_zone')) } } }),
    aws_instance: (a, b, n, l) => ({ rec: { type: 'aws_instance', name: awsName(a, l), props: { subnet: a('subnet_id'), ip: def(a('private_ip')), publicIp: a('associate_public_ip_address') === true,
      sgs: [].concat(def(a('vpc_security_group_ids')) || []), sourceDestCheck: def(a('source_dest_check')) } } }),
    aws_security_group: (a, b, n, l) => ({ rec: { type: 'aws_security_group', name: typeof a('name') === 'string' ? a('name') : awsName(a, l), props: { rules: sgRules(a, b) } } }),
    aws_internet_gateway: (a, b, n, l) => ({ rec: { type: 'aws_internet_gateway', name: awsName(a, l) }, patch: { target: a('vpc_id'), key: 'igw', value: true } }),
    aws_vpn_gateway: (a, b, n, l) => ({ rec: { type: 'aws_vpn_gateway', name: awsName(a, l), props: { vpc: a('vpc_id') } }, patch: { target: a('vpc_id'), key: 'vgw', value: true } }),
    aws_nat_gateway: (a, b, n, l) => ({ rec: { type: 'aws_nat_gateway', name: awsName(a, l), props: { subnet: a('subnet_id'), connectivity: def(a('connectivity_type')) } } }),
    aws_route_table: (a, b, n, l) => ({ rec: { type: 'aws_route_table', name: awsName(a, l), props: { propagate: [].concat(def(a('propagating_vgws')) || []).length > 0,
      routes: b('route').map(r => ({ cidr: r('cidr_block'), gw: r('gateway_id'), nat: r('nat_gateway_id'), pcx: r('vpc_peering_connection_id'), tgw: r('transit_gateway_id'), vpce: r('vpc_endpoint_id') })) } } }),
    aws_route_table_association: a => ({ patch: { target: a('subnet_id'), key: 'routeTable', value: a('route_table_id') } }),
    aws_route: a => ({ patch: { target: a('route_table_id'), push: 'routes', value: { cidr: a('destination_cidr_block'), gw: a('gateway_id'), nat: a('nat_gateway_id'), pcx: a('vpc_peering_connection_id'), tgw: a('transit_gateway_id'), vpce: a('vpc_endpoint_id') } } }),
    aws_security_group_rule: a => ({ patch: { target: a('security_group_id'), push: 'rules', value: { dir: a('type') === 'egress' ? 'Outbound' : 'Inbound', proto: a('protocol'), from: a('from_port'), to: a('to_port'),
      cidrs: ids(a('cidr_blocks')), sgs: ids(a('source_security_group_id')), self: a('self') === true, description: def(a('description')) || '' } } }),
    aws_vpc_security_group_ingress_rule: a => ({ patch: { target: a('security_group_id'), push: 'rules', value: { dir: 'Inbound', proto: a('ip_protocol'), from: a('from_port'), to: a('to_port'), cidrs: ids(a('cidr_ipv4')), sgs: ids(a('referenced_security_group_id')), self: false, description: def(a('description')) || '' } } }),
    aws_vpc_security_group_egress_rule: a => ({ patch: { target: a('security_group_id'), push: 'rules', value: { dir: 'Outbound', proto: a('ip_protocol'), from: a('from_port'), to: a('to_port'), cidrs: ids(a('cidr_ipv4')), sgs: ids(a('referenced_security_group_id')), self: false, description: def(a('description')) || '' } } }),
    aws_vpc_peering_connection: (a, b, n, l) => ({ rec: { type: 'aws_vpc_peering_connection', name: awsName(a, l), props: { from: a('vpc_id'), to: a('peer_vpc_id') } } }),
    aws_ec2_transit_gateway: (a, b, n, l) => ({ rec: { type: 'aws_ec2_transit_gateway', name: awsName(a, l), props: { asn: def(a('amazon_side_asn')), defAssoc: a('default_route_table_association') !== 'disable', defProp: a('default_route_table_propagation') !== 'disable' } } }),
    aws_ec2_transit_gateway_route_table: (a, b, n, l) => ({ rec: { type: 'aws_ec2_transit_gateway_route_table', name: awsName(a, l), props: { tgw: a('transit_gateway_id'), routes: [] } } }),
    aws_ec2_transit_gateway_route: a => ({ patch: { target: a('transit_gateway_route_table_id'), push: 'routes', value: { cidr: a('destination_cidr_block'), att: a('transit_gateway_attachment_id'), blackhole: a('blackhole') === true } } }),
    aws_ec2_transit_gateway_vpc_attachment: (a, b, n, l) => ({ rec: { type: 'aws_ec2_transit_gateway_vpc_attachment', name: awsName(a, l), props: { tgw: a('transit_gateway_id'), vpc: a('vpc_id'), subnets: ids(a('subnet_ids')),
      defAssoc: a('transit_gateway_default_route_table_association') !== false, defProp: a('transit_gateway_default_route_table_propagation') !== false, propagateTo: [] } } }),
    aws_ec2_transit_gateway_route_table_association: a => ({ patch: { target: a('transit_gateway_attachment_id'), key: 'routeTable', value: a('transit_gateway_route_table_id') } }),
    aws_ec2_transit_gateway_route_table_propagation: a => ({ patch: { target: a('transit_gateway_attachment_id'), push: 'propagateTo', value: a('transit_gateway_route_table_id') } }),
    aws_customer_gateway: (a, b, n, l) => ({ rec: { type: 'aws_customer_gateway', name: awsName(a, l), props: { ip: a('ip_address') } } }),
    aws_vpn_connection: (a, b, n, l) => ({ rec: { type: 'aws_vpn_connection', name: awsName(a, l), props: { cgw: a('customer_gateway_id'), vgw: a('vpn_gateway_id'), tgw: a('transit_gateway_id'), staticOnly: a('static_routes_only') === true, routes: [] } } }),
    aws_vpn_connection_route: a => ({ patch: { target: a('vpn_connection_id'), push: 'routes', value: a('destination_cidr_block') } }),
    aws_dx_gateway: (a, b, n) => ({ rec: { type: 'aws_dx_gateway', name: n, props: { asn: def(a('amazon_side_asn')) } } }),
    aws_dx_gateway_association: (a, b, n) => ({ rec: { type: 'aws_dx_gateway_association', name: n, props: { dxgw: a('dx_gateway_id'), gw: a('associated_gateway_id'), allowed: ids(a('allowed_prefixes')) } } }),
    aws_dx_private_virtual_interface: (a, b, n) => ({ rec: { type: 'aws_dx_vif', name: n } }),
    aws_route53_zone: (a, b, n) => ({ rec: { type: 'aws_route53_zone', name: n, props: { zone: n, vpcs: b('vpc').map(v => v('vpc_id')), records: [] } } }),
    aws_route53_zone_association: a => ({ patch: { target: a('zone_id'), push: 'vpcs', value: a('vpc_id') } }),
    aws_route53_record: a => ({ patch: { target: a('zone_id'), push: 'records', value: { name: a('name'), type: a('type'), records: ids(a('records')) } } }),
    aws_route53_resolver_endpoint: (a, b, n, l) => ({ rec: { type: 'aws_route53_resolver_endpoint', name: typeof a('name') === 'string' ? a('name') : awsName(a, l), props: { direction: a('direction'), ips: b('ip_address').map(x => ({ subnet: x('subnet_id'), ip: def(x('ip')) })) } } }),
    aws_route53_resolver_rule: (a, b, n) => ({ rec: { type: 'aws_route53_resolver_rule', name: n, props: { domain: a('domain_name'), endpoint: a('resolver_endpoint_id'), targets: b('target_ip').map(x => x('ip')), vpcs: [] } } }),
    aws_route53_resolver_rule_association: a => ({ patch: { target: a('resolver_rule_id'), push: 'vpcs', value: a('vpc_id') } }),
    aws_vpc_endpoint: (a, b, n, l) => ({ rec: { type: 'aws_vpc_endpoint', name: awsName(a, l), props: { vpc: a('vpc_id'), service: a('service_name'), kind: def(a('vpc_endpoint_type')), rts: ids(a('route_table_ids')),
      subnets: ids(a('subnet_ids')), sgs: ids(a('security_group_ids')), privateDns: def(a('private_dns_enabled')) } } }),
    aws_vpc_endpoint_route_table_association: a => ({ patch: { target: a('vpc_endpoint_id'), push: 'rts', value: a('route_table_id') } }),
    // Azure: load balancing, application delivery and security groups
    azurerm_application_security_group: (a, b, n) => ({ rec: { type: AZ.asg, name: n } }),
    azurerm_network_interface_application_security_group_association: a => ({ patch: { target: a('network_interface_id'), push: '$asgs', value: a('application_security_group_id') } }),
    azurerm_lb: (a, b, n) => ({ rec: { type: AZ.lb, name: n, sku: { name: def(a('sku')), tier: def(a('sku_tier')) }, props: { frontendIPConfigurations: b('frontend_ip_configuration').map(f => ({ name: f('name'), properties: {
      subnet: idObj(f('subnet_id')), privateIPAddress: def(f('private_ip_address')), publicIPAddress: idObj(f('public_ip_address_id')), gatewayLoadBalancer: idObj(f('gateway_load_balancer_frontend_ip_configuration_id')) } })) } } }),
    azurerm_lb_backend_address_pool: (a, b, n) => ({ rec: { type: AZ.lb + '/backendAddressPools', name: `${pn(a('loadbalancer_id'))}/${n}` } }),
    azurerm_lb_probe: (a, b, n) => ({ rec: { type: AZ.lb + '/probes', name: `${pn(a('loadbalancer_id'))}/${n}`, props: { port: a('port') } } }),
    azurerm_lb_rule: (a, b, n) => ({ rec: { type: AZ.lb + '/loadBalancingRules', name: `${pn(a('loadbalancer_id'))}/${n}`, props: { protocol: a('protocol'), frontendPort: a('frontend_port'), backendPort: a('backend_port'), probe: idObj(a('probe_id')) } } }),
    azurerm_lb_outbound_rule: (a, b, n) => ({ rec: { type: AZ.lb + '/outboundRules', name: `${pn(a('loadbalancer_id'))}/${n}` } }),
    azurerm_lb_backend_address_pool_address: a => ({ patch: { target: a('backend_address_pool_id'), push: 'loadBalancerBackendAddresses', value: { properties: { ipAddress: a('ip_address') } } } }),
    azurerm_network_interface_backend_address_pool_association: a => ({ patch: { target: a('network_interface_id'), push: '$lbPools', value: a('backend_address_pool_id') } }),
    azurerm_network_interface_application_gateway_backend_address_pool_association: a => ({ patch: { target: a('network_interface_id'), push: '$agPools', value: a('backend_address_pool_id') } }),
    azurerm_application_gateway: (a, b, n) => ({ rec: { type: AZ.appgw, name: n, props: {
      sku: { name: b('sku')[0]?.('name') }, firewallPolicy: idObj(a('firewall_policy_id')),
      gatewayIPConfigurations: b('gateway_ip_configuration').map(g => ({ name: g('name'), properties: { subnet: idObj(g('subnet_id')) } })),
      frontendIPConfigurations: b('frontend_ip_configuration').map(f => ({ name: f('name'), properties: { publicIPAddress: idObj(f('public_ip_address_id')), privateIPAddress: def(f('private_ip_address')) } })),
      frontendPorts: b('frontend_port').map(f => ({ name: f('name'), properties: { port: f('port') } })),
      httpListeners: b('http_listener').map(l => ({ name: l('name'), properties: { frontendPort: { id: l('frontend_port_name') }, protocol: l('protocol'), hostName: def(l('host_name')), hostNames: def(l('host_names')) } })),
      backendAddressPools: b('backend_address_pool').map(x => ({ name: x('name'), properties: { backendAddresses: [...ids(x('ip_addresses')).map(ipAddress => ({ ipAddress })), ...ids(x('fqdns')).map(fqdn => ({ fqdn }))] } })),
      backendHttpSettingsCollection: b('backend_http_settings').map(x => ({ name: x('name'), properties: { port: x('port') } })),
      requestRoutingRules: b('request_routing_rule').map(x => ({ name: x('name'), properties: { priority: def(x('priority')), httpListener: { id: x('http_listener_name') },
        backendAddressPool: idObj(x('backend_address_pool_name')), backendHttpSettings: idObj(x('backend_http_settings_name')), urlPathMap: idObj(x('url_path_map_name')) } })),
      urlPathMaps: b('url_path_map').map(m => ({ name: m('name'), properties: { defaultBackendAddressPool: idObj(m('default_backend_address_pool_name')), defaultBackendHttpSettings: idObj(m('default_backend_http_settings_name')),
        pathRules: m.blocksOf('path_rule').map(r => ({ name: r('name'), properties: { paths: r('paths'), backendAddressPool: idObj(r('backend_address_pool_name')), backendHttpSettings: idObj(r('backend_http_settings_name')) } })) } })),
    } } }),
    azurerm_web_application_firewall_policy: (a, b, n) => ({ rec: { type: AZ.wafag, name: n, props: {
      policySettings: { mode: b('policy_settings')[0]?.('mode') ?? 'Prevention' }, managedRules: { managedRuleSets: (b('managed_rules')[0]?.blocksOf('managed_rule_set') || []).map(() => ({})),
        exclusions: (b('managed_rules')[0]?.blocksOf('exclusion') || []).map(e => ({ matchVariable: e('match_variable'), selector: e('selector') })) },
      customRules: b('custom_rules').map(c => ({ name: c('name'), priority: c('priority'), action: c('action'), matchConditions: c.blocksOf('match_conditions').map(m => ({
        matchVariables: m.blocksOf('match_variables').map(v => ({ variableName: v('variable_name'), selector: def(v('selector')) })), matchValues: m('match_values') })) })) } } }),
    azurerm_cdn_frontdoor_firewall_policy: (a, b, n) => ({ rec: { type: AZ.waffd, name: n, props: { policySettings: { mode: a('mode') }, managedRules: { managedRuleSets: b('managed_rule').map(() => ({})) },
      customRules: { rules: b('custom_rule').map(c => ({ name: c('name'), priority: c('priority'), action: c('action'), matchConditions: c.blocksOf('match_condition').map(m => ({ matchVariable: m('match_variable'), selector: def(m('selector')), matchValue: m('match_values') })) })) } } } }),
    azurerm_cdn_frontdoor_profile: (a, b, n) => ({ rec: { type: AZ.afd, name: n, sku: { name: a('sku_name') } } }),
    azurerm_cdn_frontdoor_endpoint: (a, b, n) => ({ rec: { type: AZ.afd + '/afdEndpoints', name: `${pn(a('cdn_frontdoor_profile_id'))}/${n}` } }),
    azurerm_cdn_frontdoor_origin_group: (a, b, n) => ({ rec: { type: AZ.afd + '/originGroups', name: `${pn(a('cdn_frontdoor_profile_id'))}/${n}` } }),
    azurerm_cdn_frontdoor_origin: (a, b, n) => ({ rec: { type: AZ.afd + '/originGroups/origins', name: `${pn(a('cdn_frontdoor_origin_group_id'))}/${n}`, props: { hostName: a('host_name'), priority: def(a('priority')), weight: def(a('weight')),
      enabledState: a('enabled') === false ? 'Disabled' : 'Enabled', sharedPrivateLinkResource: b('private_link').length ? {} : undefined } } }),
    azurerm_cdn_frontdoor_route: (a, b, n) => ({ rec: { type: AZ.afd + '/afdEndpoints/routes', name: `${pn(a('cdn_frontdoor_endpoint_id'))}/${n}`, props: { originGroup: idObj(a('cdn_frontdoor_origin_group_id')),
      patternsToMatch: a('patterns_to_match'), forwardingProtocol: def(a('forwarding_protocol')) } } }),
    azurerm_cdn_frontdoor_security_policy: (a, b, n) => ({ rec: { type: AZ.afd + '/securityPolicies', name: `${pn(a('cdn_frontdoor_profile_id'))}/${n}`,
      props: { parameters: { wafPolicy: idObj(b('security_policies')[0]?.blocksOf('firewall')[0]?.('cdn_frontdoor_firewall_policy_id')) } } } }),
    azurerm_traffic_manager_profile: (a, b, n) => ({ rec: { type: AZ.tm, name: n, props: { trafficRoutingMethod: a('traffic_routing_method'), dnsConfig: { relativeName: b('dns_config')[0]?.('relative_name') } } } }),
    azurerm_traffic_manager_external_endpoint: (a, b, n) => ({ rec: { type: AZ.tm + '/externalEndpoints', name: `${pn(a('profile_id'))}/${n}`, props: { target: a('target'), priority: def(a('priority')), weight: def(a('weight')),
      endpointLocation: def(a('endpoint_location')), endpointStatus: a('enabled') === false ? 'Disabled' : 'Enabled' } } }),
    azurerm_traffic_manager_azure_endpoint: (a, b, n) => ({ rec: { type: AZ.tm + '/azureEndpoints', name: `${pn(a('profile_id'))}/${n}`, props: { targetResourceId: a('target_resource_id'), priority: def(a('priority')), weight: def(a('weight')),
      endpointStatus: a('enabled') === false ? 'Disabled' : 'Enabled' } } }),
    // Azure: hybrid connectivity, Virtual WAN, DNS, Private Link and firewall rules
    azurerm_local_network_gateway: (a, b, n) => ({ rec: { type: AZ.lng, name: n, props: { gatewayIpAddress: def(a('gateway_address')), fqdn: def(a('gateway_fqdn')), localNetworkAddressSpace: { addressPrefixes: ids(a('address_space')) } } } }),
    azurerm_virtual_network_gateway_connection: (a, b, n) => ({ rec: { type: AZ.conn, name: n, props: { connectionType: a('type'), virtualNetworkGateway1: idObj(a('virtual_network_gateway_id')),
      localNetworkGateway2: idObj(a('local_network_gateway_id')), peer: idObj(a('express_route_circuit_id')), enableBgp: def(a('bgp_enabled')) ?? def(a('enable_bgp')),
      expressRouteGatewayBypass: def(a('express_route_gateway_bypass')), ipsecPolicies: b('ipsec_policy').map(q => ({ ipsecEncryption: q('ipsec_encryption'), ipsecIntegrity: q('ipsec_integrity'), dhGroup: q('dh_group') })) } } }),
    azurerm_express_route_circuit: (a, b, n) => ({ rec: { type: AZ.erc, name: n, sku: { tier: b('sku')[0]?.('tier') }, props: { serviceProviderProperties: { bandwidthInMbps: a('bandwidth_in_mbps') } } } }),
    azurerm_express_route_circuit_peering: (a, b, n) => ({ rec: { type: AZ.erc + '/peerings', name: `${a('express_route_circuit_name')}/${a('peering_type')}`, props: { peeringType: a('peering_type'), routeFilter: idObj(a('route_filter_id')) } } }),
    azurerm_virtual_wan: (a, b, n) => ({ rec: { type: AZ.vwan, name: n } }),
    azurerm_virtual_hub: (a, b, n) => ({ rec: { type: AZ.vhub, name: n, location: a('location'), props: { addressPrefix: a('address_prefix'), sku: def(a('sku')), virtualWan: idObj(a('virtual_wan_id')) } } }),
    azurerm_virtual_hub_connection: (a, b, n) => ({ rec: { type: AZ.vhub + '/hubVirtualNetworkConnections', name: `${pn(a('virtual_hub_id'))}/${n}`, props: { remoteVirtualNetwork: idObj(a('remote_virtual_network_id')) } } }),
    azurerm_virtual_hub_routing_intent: (a, b, n) => ({ rec: { type: AZ.vhub + '/routingIntent', name: `${pn(a('virtual_hub_id'))}/${n}`, props: { routingPolicies: b('routing_policy').map(r => ({ destinations: ids(r('destinations')) })) } } }),
    azurerm_route_server: (a, b, n) => ({ rec: { type: AZ.vhub, name: n, props: { subnetId: a('subnet_id'), allowBranchToBranchTraffic: def(a('branch_to_branch_traffic_enabled')) } } }),
    azurerm_route_server_bgp_connection: (a, b, n) => ({ rec: { type: AZ.vhub + '/bgpConnections', name: `${pn(a('route_server_id'))}/${n}`, props: { peerIp: a('peer_ip') } } }),
    azurerm_private_dns_resolver: (a, b, n) => ({ rec: { type: AZ.resolver, name: n } }),
    azurerm_private_dns_resolver_inbound_endpoint: (a, b, n) => ({ rec: { type: AZ.resolver + '/inboundEndpoints', name: `${pn(a('private_dns_resolver_id'))}/${n}`,
      props: { ipConfigurations: b('ip_configurations').map(c => ({ subnet: idObj(c('subnet_id')), privateIpAddress: def(c('private_ip_address')) })) } } }),
    azurerm_private_dns_resolver_outbound_endpoint: (a, b, n) => ({ rec: { type: AZ.resolver + '/outboundEndpoints', name: `${pn(a('private_dns_resolver_id'))}/${n}`, props: { subnet: idObj(a('subnet_id')) } } }),
    azurerm_private_dns_resolver_dns_forwarding_ruleset: (a, b, n) => ({ rec: { type: AZ.ruleset, name: n, props: { dnsResolverOutboundEndpoints: ids(a('private_dns_resolver_outbound_endpoint_ids')).map(id => ({ id })) } } }),
    azurerm_private_dns_resolver_forwarding_rule: (a, b, n) => ({ rec: { type: AZ.ruleset + '/forwardingRules', name: `${pn(a('dns_forwarding_ruleset_id'))}/${n}`,
      props: { domainName: a('domain_name'), targetDnsServers: b('target_dns_servers').map(t => ({ ipAddress: t('ip_address') })) } } }),
    azurerm_private_dns_resolver_virtual_network_link: (a, b, n) => ({ rec: { type: AZ.ruleset + '/virtualNetworkLinks', name: `${pn(a('dns_forwarding_ruleset_id'))}/${n}`, props: { virtualNetwork: idObj(a('virtual_network_id')) } } }),
    azurerm_private_link_service: (a, b, n) => ({ rec: { type: AZ.pls, name: n, props: { ipConfigurations: b('nat_ip_configuration').map(c => ({ properties: { subnet: idObj(c('subnet_id')), privateIPAddress: def(c('private_ip_address')) } })),
      loadBalancerFrontendIpConfigurations: ids(a('load_balancer_frontend_ip_configuration_ids')).map(id => ({ id })) } } }),
    azurerm_firewall_policy_rule_collection_group: (a, b, n) => ({ rec: { type: AZ.fwpol + '/ruleCollectionGroups', name: `${pn(a('firewall_policy_id'))}/${n}`, props: { priority: a('priority'), ruleCollections: [
      ...tfRuleset(b, 'nat_rule_collection', r => ({ ruleType: 'NatRule', name: r('name'), ipProtocols: r('protocols'), sourceAddresses: r('source_addresses'), destinationPorts: r('destination_ports'), translatedAddress: r('translated_address'), translatedPort: r('translated_port') })),
      ...tfRuleset(b, 'network_rule_collection', r => ({ ruleType: 'NetworkRule', name: r('name'), ipProtocols: r('protocols'), sourceAddresses: r('source_addresses'), destinationAddresses: r('destination_addresses'), destinationFqdns: r('destination_fqdns'), destinationPorts: r('destination_ports') })),
      ...tfRuleset(b, 'application_rule_collection', r => ({ ruleType: 'ApplicationRule', name: r('name'), sourceAddresses: r('source_addresses'), targetFqdns: r('destination_fqdns'), protocols: r.blocksOf('protocols').map(q => ({ protocolType: q('type'), port: q('port') })) })),
    ] } } }),
  });
  TF.aws_dx_transit_virtual_interface = TF.aws_dx_private_virtual_interface;
  TF.azurerm_windows_virtual_machine = TF.azurerm_virtual_machine = TF.azurerm_linux_virtual_machine;
  TF.azurerm_windows_web_app = TF.azurerm_linux_web_app;
  TF.azurerm_sql_server = TF.azurerm_mssql_server;

  function fromTerraform(text, note) {
    const blocks = parseHcl(text);
    const vars = new Map(), locals = new Map(), res = new Map(); // res: "type.label" or "data.type.label" -> block
    for (const b of blocks) {
      if (b.type === 'variable' && b.labels[0]) vars.set(b.labels[0], b.attrs.get('default') || null);
      else if (b.type === 'locals') for (const [k, v] of b.attrs) locals.set(k, v);
      else if (b.type === 'resource' && b.labels.length === 2) res.set(`${b.labels[0]}.${b.labels[1]}`, b);
      else if (b.type === 'data' && b.labels.length === 2) res.set(`data.${b.labels[0]}.${b.labels[1]}`, b);
      else if (b.type === 'module') note(`Module "${b.labels[0]}" was not imported. Import the module files themselves.`);
    }
    const types = new Set([...res.keys()].map(k => k.split('.').slice(0, -1).join('.')));
    const memo = new Map(), busy = new Set();
    const once = (k, f) => { if (memo.has(k)) return memo.get(k); if (busy.has(k)) return U(`${k} refers to itself`); busy.add(k); const v = f(); busy.delete(k); memo.set(k, v); return v; };
    const cidr = (p, bits, num, host) => {
      const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(String(p));
      if (!m || !Number.isInteger(bits) || !Number.isInteger(num)) return U('cidrsubnet');
      const base = ((+m[1] << 24) | (+m[2] << 16) | (+m[3] << 8) | +m[4]) >>> 0, len = +m[5] + (host ? 0 : bits);
      if (len > 32) return U('cidrsubnet');
      const n = host ? (base + num) >>> 0 : (base + num * 2 ** (32 - len)) >>> 0;
      const ip = [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
      return host ? ip : `${ip}/${len}`;
    };
    const cx = {
      mode: 'hcl', locals: new Map(),
      ident(n) {
        if (n === 'var' || n === 'local' || n === 'data') return new H({ kind: n });
        if (types.has(n)) return new H({ kind: 'type', t: n });
        return U(n);
      },
      call(name, a) {
        if (name === 'format' && typeof a[0] === 'string') { let i = 1; return a[0].replace(/%[sd%]/g, m => (m === '%%' ? '%' : (v => (prim(v) ? String(v) : '?'))(a[i++]))); }
        if (a.some(isU)) return a.find(isU);
        switch (name) {
          case 'lower': case 'upper': return typeof a[0] === 'string' ? (name === 'lower' ? a[0].toLowerCase() : a[0].toUpperCase()) : U(name);
          case 'format': { let i = 1; return typeof a[0] === 'string' ? a[0].replace(/%[sd%]/g, m => (m === '%%' ? '%' : String(a[i++]))) : U(name); }
          case 'join': return typeof a[0] === 'string' && Array.isArray(a[1]) ? a[1].join(a[0]) : U(name);
          case 'concat': return a.every(Array.isArray) ? a.flat() : U(name);
          case 'tolist': case 'toset': return a[0] instanceof H ? a[0] : Array.isArray(a[0]) ? [...a[0]] : U(name);
          case 'one': return a[0] instanceof H ? a[0] : Array.isArray(a[0]) && a[0].length <= 1 ? a[0][0] ?? null : U(name);
          case 'tostring': return prim(a[0]) ? String(a[0]) : U(name);
          case 'tonumber': return Number.isFinite(Number(a[0])) ? Number(a[0]) : U(name);
          case 'element': return Array.isArray(a[0]) && Number.isInteger(a[1]) && a[0].length ? a[0][a[1] % a[0].length] : U(name);
          case 'length': return Array.isArray(a[0]) || typeof a[0] === 'string' ? a[0].length : isObj(a[0]) ? Object.keys(a[0]).length : U(name);
          case 'merge': return a.every(isObj) ? Object.assign(obj(), ...a) : U(name);
          case 'lookup': return isObj(a[0]) && typeof a[1] === 'string' ? (Object.hasOwn(a[0], a[1]) ? a[0][a[1]] : a.length > 2 ? a[2] : U(name)) : U(name);
          case 'replace': return a.slice(0, 3).every(x => typeof x === 'string') ? a[0].split(a[1]).join(a[2]) : U(name);
          case 'split': return typeof a[0] === 'string' && typeof a[1] === 'string' ? a[1].split(a[0]) : U(name);
          case 'trimspace': return typeof a[0] === 'string' ? a[0].trim() : U(name);
          case 'trimprefix': return typeof a[0] === 'string' && typeof a[1] === 'string' ? (a[0].startsWith(a[1]) ? a[0].slice(a[1].length) : a[0]) : U(name);
          case 'trimsuffix': return typeof a[0] === 'string' && typeof a[1] === 'string' ? (a[1] && a[0].endsWith(a[1]) ? a[0].slice(0, -a[1].length) : a[0]) : U(name);
          case 'cidrsubnet': return cidr(a[0], a[1], a[2], false);
          case 'cidrhost': return cidr(a[0], 0, a[1], true);
          default: return U(`${name}()`);
        }
      },
      hmember(h, name) {
        switch (h.kind) {
          case 'var': return once('var.' + name, () => { if (!vars.has(name)) return U(`var.${name}`); const e = vars.get(name); return e ? ev(e, cx) : U(`var.${name}`); });
          case 'local': return once('local.' + name, () => (locals.has(name) ? ev(locals.get(name), cx) : U(`local.${name}`)));
          case 'data': return types.has('data.' + name) ? new H({ kind: 'type', t: 'data.' + name }) : U(`data.${name}`);
          case 'type': { const b = res.get(`${h.t}.${name}`); return b ? new H({ kind: 'res', b }) : U(`${h.t}.${name}`); }
          case 'res': {
            const t = translate(h.b);
            if (t?.rec && h.b.labels[0] === 'aws_ec2_transit_gateway' && /^(association|propagation)_default_route_table_id$/.test(name)) return new IRef('aws_tgw_default_rt', t.rec.name);
            // id, and computed IDs that the block does not set (aws_route53_zone.x.zone_id, .arn), refer to the resource
            if (name === 'id' || (!h.b.attrs.has(name) && /(^|_)id$|^arn$/.test(name))) return t?.rec ? new IRef(t.rec.type, t.rec.name) : U(`${h.b.labels.join('.')}.${name}`);
            if (name === 'name' && t?.rec) return t.rec.name.split('/').at(-1);
            if (t?.rec && h.b.blocks.some(x => x.type === name)) return new H({ kind: 'blk', b: h.b, block: name, rec: t.rec }); // azurerm_lb.x.frontend_ip_configuration[0].id
            const e = h.b.attrs.get(name);
            return e ? ev(e, cx) : U(`${h.b.labels.join('.')}.${name}`);
          }
          case 'blk': { // the ID of a nested block: "<parent>/<block name attribute>"
            if (name !== 'id') return U(`${h.block}.${name}`);
            const bl = h.b.blocks.filter(x => x.type === h.block)[typeof h.i === 'number' ? h.i : 0], nm = bl?.attrs.get('name');
            const v = nm ? ev(nm, cx) : undefined;
            return typeof v === 'string' ? new IRef(`${h.rec.type}/${h.block}`, `${h.rec.name}/${v}`) : new IRef(h.rec.type, h.rec.name);
          }
          default: return U(name);
        }
      },
      hindex: (h, i) => (h.kind === 'blk' ? new H({ ...h, i }) : h), // count and for_each instances: the importer makes one item
    };
    function first(b) { // count and for_each: the values of the first instance, which is the one the importer makes
      const binds = [];
      if (b.attrs.has('count')) { const o = obj(); o.index = 0; binds.push(['count', o]); }
      if (b.attrs.has('for_each')) {
        const f = ev(b.attrs.get('for_each'), cx), o = obj();
        const e = Array.isArray(f) ? (f.length ? [f[0], f[0]] : null) : isObj(f) ? Object.entries(f)[0] : null;
        if (e) { o.key = e[0]; o.value = e[1]; binds.push(['each', o]); }
      }
      return binds.length ? child(cx, binds) : cx;
    }
    function getters(b, c = first(b)) { // a(key) = attribute value; a.blocksOf(type) = getters of the nested blocks
      const a = k => { const e = b.attrs.get(k); return e ? ev(e, c) : undefined; };
      a.blocksOf = k => b.blocks.filter(x => x.type === k).map(x => getters(x, c));
      return a;
    }
    function translate(b) {
      return once(b, () => {
        const f = TF[b.labels[0]];
        if (!f) return null;
        if (b.attrs.has('count') || b.attrs.has('for_each')) note(`${b.labels.join('.')} uses count or for_each. One item was imported.`);
        if (b.blocks.some(x => x.type === 'dynamic')) note(`${b.labels.join('.')} has a dynamic block. It was not imported.`);
        const g = getters(b), nm = g('name');
        const out = f(g, g.blocksOf, typeof nm === 'string' ? nm : b.labels[1], b.labels[1]);
        if (out.rec) { out.rec.existing = b.type === 'data'; out.rec.line = b.line; out.rec.props ??= obj(); }
        return out;
      });
    }
    const recs = [], patches = [];
    for (const b of res.values()) {
      const t = translate(b);
      if (!t) { if (b.type === 'resource') recs.push({ type: b.labels[0], name: b.labels[1], unsupported: true }); continue; }
      if (t.patch) patches.push(t.patch);
      if (t.rec && !t.rec.existing) recs.push(t.rec);
    }
    return { recs, patches };
  }

  // ---------------------------------------------------------------- records -> canvas items
  const T = Object.fromEntries(Object.entries({
    vnet: AZ.vnet, subnet: AZ.vnet + '/subnets', peer: AZ.vnet + '/virtualNetworkPeerings', nsg: AZ.nsg, rule: AZ.nsg + '/securityRules', rt: AZ.rt, route: AZ.rt + '/routes',
    nat: AZ.nat, pip: AZ.pip, nic: AZ.nic, vm: AZ.vm, fw: AZ.fw, fwpol: AZ.fwpol, bas: AZ.bas, vng: AZ.vng, pe: AZ.pe, pezg: AZ.pe + '/privateDnsZoneGroups',
    pdz: AZ.pdz, pdzlink: AZ.pdz + '/virtualNetworkLinks', pdza: AZ.pdz + '/A', sa: AZ.sa, sql: AZ.sql, kv: AZ.kv, site: AZ.site,
    lb: AZ.lb, appgw: AZ.appgw, asg: AZ.asg, wafag: AZ.wafag, waffd: AZ.waffd, afd: AZ.afd, tm: AZ.tm, lng: AZ.lng, conn: AZ.conn, erc: AZ.erc, vhub: AZ.vhub,
    resolver: AZ.resolver, ruleset: AZ.ruleset, pls: AZ.pls,
  }).map(([k, v]) => [k, v.toLowerCase()]));
  const PAAS = nproto({ [T.sa]: ['Storage', 'blob.core.windows.net'], [T.sql]: ['SQL', 'database.windows.net'], [T.kv]: ['KeyVault', 'vault.azure.net'], [T.site]: ['AppService', 'azurewebsites.net'] });
  const CANVAS = nproto({ [T.vnet]: 'vnet', [T.subnet]: 'subnet', [T.nsg]: 'nsg', [T.rt]: 'routeTable', [T.nat]: 'natGateway', [T.fwpol]: 'firewallPolicy', [T.pdz]: 'privateDnsZone',
    [T.sa]: 'paas', [T.sql]: 'paas', [T.kv]: 'paas', [T.site]: 'paas', aws_vpc: 'vpc', aws_subnet: 'subnet', aws_security_group: 'securityGroup', aws_route_table: 'awsRouteTable', aws_nat_gateway: 'natGw',
    [T.lb]: 'lb', [T.appgw]: 'appgw', [T.asg]: 'asg', [T.wafag]: 'wafPolicy', [T.waffd]: 'wafPolicy', [T.afd]: 'frontDoor', [T.tm]: 'trafficManager', [T.lng]: 'onprem',
    [T.erc]: 'erCircuit', [T.vhub]: 'vwanHub', [T.resolver]: 'dnsResolver', [T.pls]: 'pls',
    aws_vpc_peering_connection: 'vpcPeering', aws_ec2_transit_gateway: 'tgw', aws_ec2_transit_gateway_route_table: 'tgwRouteTable', aws_ec2_transit_gateway_vpc_attachment: 'tgwAttachment',
    aws_customer_gateway: 'onprem', aws_vpn_connection: 'awsVpnConnection', aws_dx_gateway: 'dxGateway', aws_route53_zone: 'privateHostedZone', aws_route53_resolver_rule: 'r53Rule' });
  // Types that the mapper reads but that are not in CANVAS (they are found through other records, or make items of several kinds).
  const READ = new Set([T.peer, T.vm, T.fw, T.bas, T.vng, T.pe, T.conn, T.ruleset, 'aws_instance', 'aws_dx_gateway_association', 'aws_route53_resolver_endpoint', 'aws_vpc_endpoint', 'aws_dx_vif']);
  // Known types that have no item on the canvas: no warning, only a note.
  const NOT_DRAWN = /^(microsoft\.resources\/|microsoft\.web\/serverfarms|microsoft\.network\/(publicipaddresses|networkinterfaces)$|microsoft\.sql\/servers\/|microsoft\.storage\/storageaccounts\/|microsoft\.keyvault\/vaults\/|microsoft\.operationalinsights\/|microsoft\.securityinsights\/|microsoft\.insights\/|microsoft\.authorization\/|microsoft\.managedidentity\/|microsoft\.web\/sites\/|aws_internet_gateway$|aws_vpn_gateway$|microsoft\.network\/virtualwans$|azurerm_virtual_wan$|azurerm_(resource_group|service_plan|mssql_database|log_analytics_workspace|sentinel_\w+|monitor_\w+|role_\w+|user_assigned_identity|key_vault_\w+|storage_(container|blob|share|queue|table)\w*|application_insights|public_ip|nat_gateway_public_ip_association)$)/;
  const key = (type, name) => `${lc(type)}|${lc(name)}`;
  const last = n => String(n).split('/').at(-1);
  const str = v => (typeof v === 'string' ? v : '');
  const list = v => (Array.isArray(v) ? v.filter(x => typeof x === 'string') : typeof v === 'string' ? [v] : []);

  function toItems(parsed, topo, E, note) {
    const ctx = { items: [...topo.items] }, made = new Map(), out = [], recs = new Map();
    const unsupported = new Map(), notDrawn = new Map();
    // Index the records; fold child records (rules, routes, DNS links) and inline subnets into one shape.
    for (const r of parsed.recs) {
      if (r.unsupported) { const m = NOT_DRAWN.test(r.type) ? notDrawn : unsupported; m.set(r.type, (m.get(r.type) || 0) + 1); continue; }
      if (typeof r.name !== 'string' || typeof r.type !== 'string') { note(`A ${r.type || 'resource'} has a name that depends on an unknown value. It was not imported.`); continue; }
      const t = lc(r.type);
      r.props = isObj(r.props) ? r.props : obj();
      recs.set(key(t, r.name), { ...r, t });
      if (t === T.vnet) for (const s of Array.isArray(r.props.subnets) ? r.props.subnets : []) if (isObj(s) && typeof s.name === 'string') recs.set(key(T.subnet, `${r.name}/${s.name}`), { type: T.subnet, t: T.subnet, name: `${r.name}/${s.name}`, props: isObj(s.properties) ? s.properties : obj() });
    }
    const byType = t => [...recs.values()].filter(r => r.t === t);
    const parentRec = (r, t) => recs.get(key(t, r.name.split('/').slice(0, -1).join('/')));
    // Child resources (rules, routes, probes, origins, endpoints...) go into their parent as props.$<child type>, the same shape as inline children.
    for (const r of [...recs.values()]) {
      const seg = r.t.split('/');
      if (seg.length < 3) continue;
      const pt = seg.slice(0, -1).join('/'), p = parentRec(r, pt);
      if (p) { (p.props['$' + seg.at(-1)] ||= []).push(r); r.folded = true; }
      else if ((CANVAS[pt] || READ.has(pt)) && r.t !== T.subnet && r.t !== T.peer) note(`${last(r.name)} (${r.type}) has no parent in the file. It was not imported.`);
    }
    for (const p of parsed.patches) {
      let ref = asRef(p.target);
      if (ref?.type === 'aws_tgw_default_rt' && p.push === 'routes') ref = new IRef('aws_ec2_transit_gateway', ref.name), p.push = '$defaultRoutes'; // a route in the default table
      const r = ref && recs.get(key(ref.type, ref.name));
      if (!r) { note(`An association to ${ref ? last(ref.name) : 'an unknown resource'} was skipped: that resource is not in the file.`); continue; }
      if (p.push) (r.props[p.push] = Array.isArray(r.props[p.push]) ? r.props[p.push] : []).push(p.value); else r.props[p.key] = p.value;
    }
    // Find the item for a reference: first the items made from this file, then the canvas (by name).
    const find = v => {
      const ref = asRef(v);
      if (!ref) return null;
      const t = lc(ref.type), k = key(t, ref.name);
      if (made.has(k)) return made.get(k);
      if (t === 'aws_tgw_default_rt') { const tg = recs.get(key('aws_ec2_transit_gateway', ref.name)); return tg ? defaultRt(tg) : null; }
      const ct = CANVAS[t], seg = ref.name.split('/'), nm = lc(seg.at(-1));
      if (!ct) return null;
      return topo.items.find(i => i.type === ct && lc(i.name) === nm && (ct !== 'subnet' || seg.length < 2 || lc(topo.items.find(p => p.id === i.parent)?.name) === lc(seg.at(-2)))
        && (ct !== 'paas' || i.kind === PAAS[t][0])) || null;
    };
    const idOf = v => find(v)?.id || '';
    const recOf = v => { const r = asRef(v); return r ? recs.get(key(r.type, r.name)) : null; };
    const add = (type, props, r) => {
      if (out.length >= MAX_ITEMS) throw err(`the file makes more than ${MAX_ITEMS} items`);
      const it = E.createItem(ctx, type, Object.fromEntries(Object.entries(props).filter(([, v]) => v !== undefined && !isU(v))));
      ctx.items.push(it); out.push(it);
      if (r) made.set(key(r.t, r.name), it);
      return it;
    };
    const inSubnet = (r, subnetRef, what) => {
      const sn = find(subnetRef);
      if (!sn) { note(`${last(r.name)} (${what}) was not imported: its subnet is not in the file or on the canvas.`); return null; }
      return sn;
    };
    // A static IP must be in the subnet, not one of the 4 addresses Azure reserves at the start or the broadcast address, and not in use.
    const pickIp = (want, sn, who) => {
      const c = E.util.parseCidr(sn.prefix), ip = str(want), n = E.util.ipToInt(ip);
      if (!ip) return E.nextFreeIp(ctx, sn.id);
      const why = !c || n === null || !E.util.inCidr(ip, c) ? `is not in subnet ${sn.name}` : n - c.net < 4 || n === c.net + 2 ** (32 - c.len) - 1 ? 'is a reserved address'
        : ctx.items.some(i => i.ip === ip) ? 'is already in use' : null;
      if (!why) return ip;
      const alt = E.nextFreeIp(ctx, sn.id);
      note(`${who}: static IP ${ip} ${why}. It got ${alt || 'no address'} instead.`);
      return alt;
    };
    const opt = (v, options) => (options.includes(v) ? v : undefined);
    const upProto = p => (typeof p === 'string' ? (p === '*' ? '*' : p.toUpperCase()) : '*');
    const joinList = (one, many, dflt) => (typeof one === 'string' ? one : list(many).length ? list(many).join(', ') : dflt);
    const arr = v => (Array.isArray(v) ? v : []);
    const P = x => (isObj(x?.properties) ? x.properties : obj());
    const kidsP = (p, k) => (isObj(p) ? [...arr(p[k]).filter(isObj), ...(p['$' + lc(k)] || []).map(c => ({ name: last(c.name), properties: c.props }))] : []);
    const kids = (r, k) => kidsP(r?.props, k);
    const lastOf = v => { const r = asRef(v); return r ? last(r.name) : typeof v === 'string' ? last(v) : ''; };
    const lbOf = v => { const r = asRef(v); return r ? new IRef(AZ.lb, r.name.split('/')[0]) : null; }; // a frontend or pool ID -> its load balancer
    const num = v => (Number.isFinite(Number(v)) && v !== null && v !== '' ? Number(v) : undefined);
    // Shared keys are secrets: they are never copied from a file. Both ends of a tunnel get the same placeholder, so the tunnel still works.
    const PSK = 'imported-psk';
    const psk = () => { note(`Shared keys are not imported. Both ends of each VPN got the placeholder "${PSK}". Change it in the inspector if you need to.`); return PSK; };
    const IPSEC = E.SCHEMA.vpnConnection.fields.find(f => f.key === 'ipsecPolicy').options;
    const ipsecOf = (q, who) => {
      if (!isObj(q)) return 'Default';
      const enc = str(q.ipsecEncryption), dh = str(q.dhGroup).replace(/^DHGroup/i, 'DH'), s = enc.startsWith('GCM') ? `${enc}-${dh}` : `${enc}-${str(q.ipsecIntegrity)}-${dh}`;
      if (IPSEC.includes(s)) return s;
      note(`${who}: the IPsec policy ${s} is not one that the simulator models. The connection uses Default.`);
      return 'Default';
    };
    const vmByNic = new Map(), pipOwner = new Map();
    // Indexes built once, so lookups in the loops below stay linear: pool -> VMs, IP -> VM, FQDN -> item.
    const poolVms = new Map();
    const indexPools = () => {
      const put = (k, vm) => { if (!poolVms.has(k)) poolVms.set(k, new Set()); poolVms.get(k).add(vm); };
      for (const [nic, vm] of vmByNic) {
        const lbIds = [...arr(nic.props.ipConfigurations).flatMap(c => arr(P(c).loadBalancerBackendAddressPools).map(x => x?.id)), ...arr(nic.props.$lbPools)];
        const agIds = [...arr(nic.props.ipConfigurations).flatMap(c => arr(P(c).applicationGatewayBackendAddressPools).map(x => x?.id)), ...arr(nic.props.$agPools)];
        for (const x of lbIds) { spend(); const r = lbOf(x); if (r) put('lb|' + lc(r.name), vm); }
        for (const x of agIds) { spend(); const r = asRef(x); if (r) put('ag|' + lc(r.name), vm); }
      }
    };
    const membersOf = k => [...(poolVms.get(k) || [])];
    let byIpMap = null, byFqdnMap = null;
    const vmAt = ip => { if (!byIpMap) byIpMap = new Map(ctx.items.filter(i => i.type === 'vm' && i.ip).map(i => [i.ip, i])); return byIpMap.get(ip); };
    const itemAt = host => { // a host name or public IP -> the item that owns it (a Front Door origin)
      if (!byFqdnMap) { byFqdnMap = new Map(); for (const i of ctx.items) for (const h of [i.fqdn, i.publicIp]) if (typeof h === 'string' && h && !byFqdnMap.has(lc(h))) byFqdnMap.set(lc(h), i); }
      return byFqdnMap.get(lc(host));
    };

    // NICs and public IPs that a VM, firewall, Bastion or gateway uses are drawn as that item's IP fields.
    const used = new Set(), cfgs = r => (Array.isArray(r?.props.ipConfigurations) ? r.props.ipConfigurations : []);
    for (const r of [...byType(T.vm), ...byType(T.fw), ...byType(T.bas), ...byType(T.vng)]) {
      const nics = r.t === T.vm ? (Array.isArray(r.props.networkProfile?.networkInterfaces) ? r.props.networkProfile.networkInterfaces : []).map(n => recOf(n?.id)) : [r];
      for (const n of nics) { if (n && n !== r) used.add(n); for (const c of cfgs(n)) { const p = recOf(c?.properties?.publicIPAddress?.id); if (p) used.add(p); } }
    }
    for (const r of [...byType(T.lb), ...byType(T.appgw)]) for (const f of kids(r, 'frontendIPConfigurations')) { const p = recOf(P(f).publicIPAddress?.id); if (p) used.add(p); }
    for (const r of byType(T.nat)) for (const x of arr(r.props.publicIpAddresses)) { const p = recOf(x?.id); if (p) used.add(p); }
    for (const r of recs.values()) if (!used.has(r) && !r.folded && !CANVAS[r.t] && !PAAS[r.t] && !READ.has(r.t)) {
      if (NOT_DRAWN.test(r.t) || r.t === T.nic) notDrawn.set(r.type, (notDrawn.get(r.type) || 0) + 1);
      else unsupported.set(r.type, (unsupported.get(r.type) || 0) + 1);
    }
    // 1. networks
    for (const r of byType(T.vnet)) add('vnet', { name: last(r.name), region: str(r.location) || undefined, addressSpace: list(r.props.addressSpace?.addressPrefixes).join(', ') || undefined, ddosProtection: r.props.enableDdosProtection === true }, r);
    for (const r of byType('aws_vpc')) add('vpc', { name: r.name, addressSpace: str(r.props.cidr) || undefined, igw: r.props.igw === true, vgw: r.props.vgw === true, enableDnsSupport: r.props.dnsSupport ?? true, enableDnsHostnames: r.props.dnsHostnames ?? false }, r);
    const rsSubnet = r => r.props.subnetId ?? P(kids(r, 'ipConfigurations')[0]).subnet?.id;
    const isRouteServer = r => rsSubnet(r) !== undefined && !r.props.addressPrefix;
    for (const r of byType(T.vhub).filter(h => !isRouteServer(h))) {
      const dest = kids(r, 'routingIntent').flatMap(x => arr(P(x).routingPolicies)).flatMap(x => list(x?.destinations)), inet = dest.includes('Internet'), priv = dest.includes('PrivateTraffic');
      add('vwanHub', { name: last(r.name), region: str(r.location) || undefined, sku: opt(r.props.sku, ['Standard', 'Basic']), addressSpace: str(r.props.addressPrefix) || undefined,
        routingIntent: inet && priv ? 'Both' : inet ? 'Internet' : priv ? 'Private' : 'None' }, r);
    }
    for (const r of byType(T.lng)) add('onprem', { name: last(r.name), addressSpace: list(r.props.localNetworkAddressSpace?.addressPrefixes).join(', ') || undefined, publicIp: str(r.props.gatewayIpAddress) || str(r.props.fqdn) }, r);
    const cgwRoutes = new Map(); // customer gateway -> the static routes of its VPN connections
    for (const c of byType('aws_vpn_connection')) { const g = recOf(c.props.cgw); if (g) cgwRoutes.set(g, [...(cgwRoutes.get(g) || []), ...list(c.props.routes)]); }
    for (const r of byType('aws_customer_gateway')) {
      const routes = cgwRoutes.get(r) || [];
      add('onprem', { name: r.name, publicIp: str(r.props.ip), addressSpace: routes.join(', ') || undefined }, r);
    }
    // 2. policies
    for (const r of byType(T.asg)) add('asg', { name: last(r.name) }, r);
    const MV = nproto({ RemoteAddr: 'RemoteAddr', SocketAddr: 'RemoteAddr', RequestUri: 'RequestUri' });
    for (const r of [...byType(T.wafag), ...byType(T.waffd)]) {
      const p = r.props, fd = r.t === T.waffd;
      add('wafPolicy', { name: last(r.name), mode: opt(p.policySettings?.mode, ['Detection', 'Prevention']), managedRules: arr(p.managedRules?.managedRuleSets).length > 0,
        exclusions: arr(p.managedRules?.exclusions).map(e => [e?.matchVariable, e?.selector].filter(x => typeof x === 'string').join(' ')).filter(Boolean).join(', '),
        customRules: arr(fd ? p.customRules?.rules : p.customRules).filter(isObj).map(c => {
          const m = isObj(arr(c.matchConditions)[0]) ? c.matchConditions[0] : obj(), v = fd ? m : isObj(arr(m.matchVariables)[0]) ? m.matchVariables[0] : obj();
          const variable = str(fd ? v.matchVariable : v.variableName);
          return { name: str(c.name), priority: num(c.priority) ?? 0, matchVariable: lc(v.selector) === 'host' ? 'Host' : MV[variable] || variable,
            value: list(fd ? m.matchValue : m.matchValues).join(', '), action: opt(c.action, ['Block', 'Allow', 'Log']) || 'Block' };
        }) }, r);
    }
    for (const r of byType(T.nsg)) {
      const rows = kids(r, 'securityRules');
      add('nsg', { name: last(r.name), rules: rows.filter(isObj).map(x => { const p = isObj(x.properties) ? x.properties : obj(); return {
        name: str(x.name), priority: Number(p.priority) || 0, direction: str(p.direction) || 'Inbound', access: str(p.access) || 'Allow', protocol: upProto(p.protocol),
        source: joinList(p.sourceAddressPrefix, p.sourceAddressPrefixes, arr(p.sourceApplicationSecurityGroups).map(x => lastOf(x?.id)).filter(Boolean).join(', ') || '*'),
        destination: joinList(p.destinationAddressPrefix, p.destinationAddressPrefixes, arr(p.destinationApplicationSecurityGroups).map(x => lastOf(x?.id)).filter(Boolean).join(', ') || '*'),
        ports: joinList(p.destinationPortRange, p.destinationPortRanges, '*') }; }) }, r);
    }
    for (const r of byType(T.rt)) {
      const rows = kids(r, 'routes');
      add('routeTable', { name: last(r.name), propagateGatewayRoutes: r.props.disableBgpRoutePropagation !== true, routes: rows.filter(isObj).map(x => { const p = isObj(x.properties) ? x.properties : obj();
        return { name: str(x.name), prefix: str(p.addressPrefix), nextHopType: p.nextHopType === 'VnetLocal' ? 'VirtualNetwork' : str(p.nextHopType) || 'None', nextHopIp: str(p.nextHopIpAddress) }; }) }, r);
    }
    for (const r of byType(T.nat)) add('natGateway', { name: last(r.name), sku: opt(r.sku?.name, ['Standard', 'StandardV2']), publicIp: E.nextPublicIp(ctx) }, r);
    for (const r of byType(T.fwpol)) {
      const dnat = [], net = [], app = [];
      const groups = kids(r, 'ruleCollectionGroups');
      // Azure runs rule collection groups by group priority, then collections by their priority. With several groups the
      // simulator's single number is group priority x 100000 + collection priority (both are at most 65000).
      if (groups.length > 1) note(`${last(r.name)}: rules from several rule collection groups have priority = group priority × 100000 + collection priority.`);
      for (const g of groups) for (const c of arr(P(g).ruleCollections).filter(isObj)) {
        const pri = (groups.length > 1 ? (num(P(g).priority) ?? 0) * 100000 : 0) + (num(c.priority) ?? num(P(g).priority) ?? 0), action = opt(c.action?.type, ['Allow', 'Deny']) || 'Allow'; // the simulator orders rules by rule collection priority
        for (const x of arr(c.rules).filter(isObj)) {
          const src = list(x.sourceAddresses).join(', ') || '*', protos = list(x.ipProtocols);
          if (x.ruleType === 'NatRule') dnat.push({ name: str(x.name), priority: pri, protocol: lc(protos[0]) === 'udp' ? 'UDP' : 'TCP', source: src, port: num(list(x.destinationPorts)[0]) ?? 0,
            translatedAddress: str(x.translatedAddress) || str(x.translatedFqdn), translatedPort: num(x.translatedPort) ?? 0 });
          else if (x.ruleType === 'NetworkRule') net.push({ name: str(x.name), priority: pri, action, protocol: protos.length === 1 && lc(protos[0]) !== 'any' ? upProto(protos[0]) : '*', source: src,
            destination: [...list(x.destinationAddresses), ...list(x.destinationFqdns)].join(', ') || '*', ports: list(x.destinationPorts).join(', ') || '*' });
          else if (x.ruleType === 'ApplicationRule') app.push({ name: str(x.name), priority: pri, action, source: src, fqdns: [...list(x.targetFqdns), ...list(x.fqdnTags)].join(', '),
            protocols: arr(x.protocols).filter(isObj).map(q => `${str(q.protocolType)}:${q.port}`).join(', ') || 'Http:80, Https:443' });
        }
      }
      add('firewallPolicy', { name: last(r.name), threatIntel: opt(r.props.threatIntelMode, ['Alert', 'Deny', 'Off']), idps: opt(r.props.intrusionDetection?.mode, ['Off', 'Alert', 'Deny']),
        dnatRules: dnat, networkRules: net, appRules: app }, r);
    }
    for (const r of byType(T.fwpol)) { const it = made.get(key(r.t, r.name)), base = idOf(r.props.basePolicy?.id); if (it && base) it.parent = base; } // parent policies run first
    // AWS transit gateways and their route tables. A transit gateway with default association or propagation gets a default route table.
    for (const r of byType('aws_ec2_transit_gateway')) add('tgw', { name: r.name, asn: num(r.props.asn) }, r);
    const defaults = new Map();
    const tgwRoutes = rs => arr(rs).map(x => ({ destination: str(x.cidr), attachment: x.blackhole ? 'blackhole' : recOf(x.att)?.name || lastOf(x.att) }));
    const defaultRt = tg => { if (!defaults.has(tg)) defaults.set(tg, add('tgwRouteTable', { name: `${tg.name}-default`, tgw: made.get(key(tg.t, tg.name))?.id, routes: tgwRoutes(tg.props.$defaultRoutes) })); return defaults.get(tg); };
    for (const r of byType('aws_ec2_transit_gateway')) if (arr(r.props.$defaultRoutes).length) defaultRt(r);
    for (const r of byType('aws_ec2_transit_gateway_route_table')) add('tgwRouteTable', { name: r.name, tgw: idOf(r.props.tgw), routes: tgwRoutes(r.props.routes) }, r);
    for (const r of byType('aws_dx_gateway')) add('dxGateway', { name: r.name, asn: num(r.props.asn) }, r);
    for (const r of byType('aws_route53_zone')) {
      const zone = str(r.props.zone).replace(/\.$/, ''), vpcs = arr(r.props.vpcs).map(idOf).filter(Boolean);
      if (!vpcs.length) { note(`Route 53 zone ${zone} is public (no VPC). Only private hosted zones are drawn.`); continue; }
      add('privateHostedZone', { name: zone, vpcs, records: arr(r.props.records).filter(x => lc(x?.type) === 'a').map(x => {
        const n = str(x.name).replace(/\.$/, '');
        return { name: lc(n) === lc(zone) ? '@' : lc(n).endsWith('.' + lc(zone)) ? n.slice(0, -zone.length - 1) : n, ip: list(x.records)[0] || '' };
      }) }, r);
    }
    for (const r of byType(T.pdz)) {
      const links = kids(r, 'virtualNetworkLinks').map(P);
      add('privateDnsZone', { name: last(r.name), links: links.map(l => idOf(l.virtualNetwork?.id)).filter(Boolean), autoRegistration: links.some(l => l.registrationEnabled === true),
        records: kids(r, 'A').map(a => ({ name: str(a.name), ip: str(arr(P(a).aRecords)[0]?.ipv4Address) })) }, r);
    }
    for (const r of byType('aws_security_group')) add('securityGroup', { name: r.name, rules: r.props.rules.map(x => {
      const all = x.proto === '-1' || x.proto === -1 || lc(x.proto) === 'all';
      const ports = all || (x.from === 0 && x.to === 0) ? '*' : x.from === x.to ? String(x.from) : `${x.from}-${x.to}`;
      const peers = [...list(x.cidrs), ...x.sgs.map(s => recOf(s)?.name || (typeof s === 'string' ? s : '')).filter(Boolean), ...(x.self ? [r.name] : [])];
      return { direction: x.dir, protocol: all ? '*' : upProto(x.proto), ports, peer: peers.join(', ') || '*', description: str(x.description) }; }) }, r);
    for (const r of byType('aws_route_table')) add('awsRouteTable', { name: r.name, propagateVgw: r.props.propagate, routes: r.props.routes.map(x => ({ destination: str(x.cidr),
      target: x.gw !== undefined ? (asRef(x.gw)?.type === 'aws_vpn_gateway' ? 'vgw' : 'igw') : [x.nat, x.pcx, x.tgw, x.vpce].map(v => (v === undefined ? null : recOf(v)?.name || asRef(v)?.name || '')).find(v => v !== null) ?? '' })) }, r);
    // 3. subnets
    const SE = nproto({ 'microsoft.storage': 'Storage', 'microsoft.sql': 'SQL', 'microsoft.keyvault': 'KeyVault', 'microsoft.web': 'AppService' });
    for (const r of byType(T.subnet)) {
      const p = r.props, vnet = find(new IRef(T.vnet, r.name.split('/').slice(0, -1).join('/')));
      if (!vnet) { note(`Subnet ${last(r.name)} was not imported: its VNet is not in the file or on the canvas.`); continue; }
      const prefix = str(p.addressPrefix) || list(p.addressPrefixes)[0] || '';
      if (!prefix) note(`Subnet ${last(r.name)} has no prefix that the importer can read. Set it in the inspector.`);
      add('subnet', { name: last(r.name), parent: vnet.id, prefix, nsg: idOf(p.networkSecurityGroup?.id), routeTable: idOf(p.routeTable?.id), natGateway: idOf(p.natGateway?.id),
        privateSubnet: p.defaultOutboundAccess === true ? false : undefined, peNetworkPolicies: p.privateEndpointNetworkPolicies === 'Enabled' || undefined,
        serviceEndpoints: (Array.isArray(p.serviceEndpoints) ? p.serviceEndpoints : []).map(s => SE[lc(s?.service)]).filter(Boolean),
        delegation: opt((Array.isArray(p.delegations) ? p.delegations : [])[0]?.properties?.serviceName, E.SCHEMA.subnet.fields.find(f => f.key === 'delegation').options) }, r);
    }
    for (const r of byType('aws_subnet')) {
      const vpc = find(r.props.vpc);
      if (!vpc) { note(`Subnet ${r.name} was not imported: its VPC is not in the file or on the canvas.`); continue; }
      const az = str(r.props.az).slice(-1);
      add('subnet', { name: r.name, parent: vpc.id, prefix: str(r.props.cidr), az: ['a', 'b', 'c'].includes(az) ? az : undefined, awsRouteTable: idOf(r.props.routeTable) }, r);
    }
    // 4. PaaS services
    for (const r of [...recs.values()].filter(x => PAAS[x.t])) {
      const [kind, dom] = PAAS[r.t], acl = isObj(r.props.networkAcls) ? r.props.networkAcls : null;
      const access = r.props.publicNetworkAccess === 'Disabled' ? 'Disabled' : acl?.defaultAction === 'Deny' ? 'SelectedNetworks' : 'Enabled';
      add('paas', { name: last(r.name), kind, fqdn: `${lc(last(r.name))}.${dom}`, publicIp: E.nextPublicIp(ctx), publicNetworkAccess: access,
        allowedSubnets: (Array.isArray(acl?.virtualNetworkRules) ? acl.virtualNetworkRules : []).map(x => idOf(x?.id)).filter(Boolean),
        allowedIps: (Array.isArray(acl?.ipRules) ? acl.ipRules : []).map(x => str(x?.value)).filter(Boolean).join(', ') }, r);
    }
    const BW = nproto({ 50: '50 Mbps', 200: '200 Mbps', 1000: '1 Gbps', 10000: '10 Gbps' });
    for (const r of byType(T.erc)) {
      const peer = kids(r, 'peerings').map(P), has = t => peer.some(x => x.peeringType === t);
      add('erCircuit', { name: last(r.name), sku: opt(r.sku?.tier, ['Standard', 'Premium', 'Local']), bandwidth: BW[r.props.serviceProviderProperties?.bandwidthInMbps],
        privatePeering: has('AzurePrivatePeering'), microsoftPeering: has('MicrosoftPeering'), routeFilter: peer.some(x => x.peeringType === 'MicrosoftPeering' && x.routeFilter) }, r);
    }
    // 5. resources in subnets
    const firstSubnet = r => (Array.isArray(r.props.ipConfigurations) ? r.props.ipConfigurations : [])[0]?.properties?.subnet?.id;
    for (const r of byType(T.vm)) {
      const nic = recOf((Array.isArray(r.props.networkProfile?.networkInterfaces) ? r.props.networkProfile.networkInterfaces : [])[0]?.id);
      if (!nic) { note(`VM ${last(r.name)} was not imported: its network interface is not in the file.`); continue; }
      const cfg = (Array.isArray(nic.props.ipConfigurations) ? nic.props.ipConfigurations : [])[0]?.properties || obj();
      const sn = inSubnet(r, cfg.subnet?.id, 'VM');
      if (!sn) continue;
      const vm = add('vm', { name: last(r.name), subnet: sn.id, ip: pickIp(cfg.privateIPAddress, sn, last(r.name)), publicIp: cfg.publicIPAddress ? E.nextPublicIp(ctx) : '', nsg: idOf(nic.props.networkSecurityGroup?.id),
        ipForwarding: nic.props.enableIPForwarding === true, asgs: [...arr(cfg.applicationSecurityGroups).map(x => x?.id), ...arr(nic.props.$asgs)].map(idOf).filter(Boolean) }, r);
      vmByNic.set(nic, vm);
      if (recOf(cfg.publicIPAddress?.id)) pipOwner.set(recOf(cfg.publicIPAddress.id), vm);
    }
    indexPools();
    // Load balancers: gateway load balancers first, so a chained one can point to them. A public one sits in the subnet of its first backend.
    for (const r of byType(T.lb).sort((a, b) => (b.sku?.name === 'Gateway') - (a.sku?.name === 'Gateway'))) {
      const name = last(r.name), fe = P(kids(r, 'frontendIPConfigurations')[0]), internal = !!fe.subnet;
      const byPool = membersOf('lb|' + lc(name));
      const byIp = kids(r, 'backendAddressPools').flatMap(b => arr(P(b).loadBalancerBackendAddresses)).map(x => str(P(x).ipAddress)).filter(Boolean).map(vmAt).filter(Boolean);
      const backs = [...new Set([...byPool, ...byIp])];
      const sn = internal ? find(fe.subnet.id) : ctx.items.find(i => i.id === backs[0]?.subnet);
      if (!sn) { note(`${name} (Load Balancer) was not imported: ${internal ? 'its frontend subnet is not in the file or on the canvas' : 'a public load balancer is drawn in the subnet of its first backend VM, and it has none'}.`); continue; }
      const probes = kids(r, 'probes');
      const rules = kids(r, 'loadBalancingRules').map(x => { const q = P(x), pb = probes.find(o => lc(o.name) === lc(lastOf(q.probe?.id)));
        return { name: str(x.name), protocol: lc(q.protocol) === 'udp' ? 'UDP' : 'TCP', frontendPort: num(q.frontendPort) ?? 0, backendPort: num(q.backendPort) ?? 0, probePort: num(P(pb).port) ?? num(q.backendPort) ?? 0 }; });
      const lb = add('lb', { name, subnet: sn.id, ip: internal ? pickIp(fe.privateIPAddress, sn, name) : pickIp(null, sn), publicIp: internal ? '' : E.nextPublicIp(ctx), kind: internal ? 'Internal' : 'Public',
        tier: r.sku?.tier === 'Global' ? 'Global' : 'Regional', gatewayLb: r.sku?.name === 'Gateway', chain: idOf(lbOf(fe.gatewayLoadBalancer?.id)), backends: backs.map(v => v.id),
        outboundRule: kids(r, 'outboundRules').length > 0, rules }, r);
      if (recOf(fe.publicIPAddress?.id)) pipOwner.set(recOf(fe.publicIPAddress.id), lb);
    }
    for (const r of byType(T.appgw)) {
      const name = last(r.name), p = r.props, sn = inSubnet(r, P(kids(r, 'gatewayIPConfigurations')[0]).subnet?.id, 'Application Gateway');
      if (!sn) continue;
      const named = (k, v) => kids(r, k).find(x => lc(x.name) === lc(lastOf(v)));
      const pool = v => {
        const b = named('backendAddressPools', v);
        if (!b) return '';
        const vms = membersOf('ag|' + lc(`${name}/${b.name}`));
        // an address that belongs to a VM on the canvas is written as the VM name, as on a hand-made canvas
        return [...arr(P(b).backendAddresses).map(x => (str(x?.ipAddress) && vmAt(x.ipAddress)?.name) || str(x?.ipAddress) || str(x?.fqdn)).filter(Boolean), ...vms.map(x => x.name)].join(', ');
      };
      const port = v => num(P(named('backendHttpSettingsCollection', v)).port) ?? 80;
      const listeners = kids(r, 'httpListeners').map(l => { const q = P(l); return { name: str(l.name), port: num(P(named('frontendPorts', q.frontendPort?.id)).port) ?? 80,
        protocol: lc(q.protocol) === 'https' ? 'HTTPS' : 'HTTP', host: str(q.hostName) || list(q.hostNames)[0] || '' }; });
      const rules = kids(r, 'requestRoutingRules').flatMap(x => {
        const q = P(x), base = { name: str(x.name), priority: num(q.priority) ?? 100, listener: lastOf(q.httpListener?.id) }, map = named('urlPathMaps', q.urlPathMap?.id);
        if (!map) return [{ ...base, path: '', backends: pool(q.backendAddressPool?.id), backendPort: port(q.backendHttpSettings?.id) }];
        const m = P(map); // path rules first, then the default: the simulator takes the first rule whose path matches
        return [...arr(m.pathRules).filter(isObj).map(pr => ({ ...base, name: `${base.name}/${str(pr.name)}`, path: list(P(pr).paths).join(', '), backends: pool(P(pr).backendAddressPool?.id), backendPort: port(P(pr).backendHttpSettings?.id) })),
          { ...base, name: `${base.name}/default`, path: '', backends: pool(m.defaultBackendAddressPool?.id), backendPort: port(m.defaultBackendHttpSettings?.id) }];
      });
      const fes = kids(r, 'frontendIPConfigurations').map(P), pub = fes.find(f => f.publicIPAddress);
      const gw = add('appgw', { name, subnet: sn.id, ip: pickIp(fes.map(f => f.privateIPAddress).find(x => typeof x === 'string'), sn, name), publicIp: pub ? E.nextPublicIp(ctx) : '',
        sku: opt(p.sku?.name ?? r.sku?.name, ['WAF_v2', 'Standard_v2']), wafPolicy: idOf(p.firewallPolicy?.id), listeners, rules }, r);
      if (recOf(pub?.publicIPAddress?.id)) pipOwner.set(recOf(pub.publicIPAddress.id), gw);
    }
    for (const r of byType(T.pls)) {
      const ip = P(kids(r, 'ipConfigurations')[0]), sn = inSubnet(r, ip.subnet?.id, 'Private Link service');
      if (sn) add('pls', { name: last(r.name), subnet: sn.id, ip: pickIp(ip.privateIPAddress, sn, last(r.name)), lb: idOf(lbOf(arr(r.props.loadBalancerFrontendIpConfigurations)[0]?.id)) }, r);
    }
    for (const r of byType(T.vhub).filter(isRouteServer)) {
      const sn = inSubnet(r, rsSubnet(r), 'Route Server');
      if (!sn) continue;
      const peers = kids(r, 'bgpConnections').map(c => vmAt(str(P(c).peerIp))?.id).filter(Boolean);
      add('routeServer', { name: last(r.name), subnet: sn.id, ip: pickIp(null, sn), peers, branchToBranch: r.props.allowBranchToBranchTraffic === true }, r);
    }
    const resolverOf = s => arr(s.props.dnsResolverOutboundEndpoints).map(e => lc(asRef(e?.id)?.name.split('/')[0] ?? '')); // ruleset -> resolver names
    const rulesets = byType(T.ruleset), setsBy = new Map();
    for (const s of rulesets) for (const n of new Set(resolverOf(s))) { if (!setsBy.has(n)) setsBy.set(n, []); setsBy.get(n).push(s); }
    const resolvers = byType(T.resolver), resolverNames = new Set(resolvers.map(x => lc(last(x.name))));
    for (const r of resolvers) {
      const name = last(r.name), inb = kids(r, 'inboundEndpoints')[0], ipc = isObj(arr(P(inb).ipConfigurations)[0]) ? P(inb).ipConfigurations[0] : obj();
      const sn = inSubnet(r, ipc.subnet?.id ?? P(kids(r, 'outboundEndpoints')[0]).subnet?.id, 'DNS Private Resolver');
      if (!sn) continue;
      const sets = setsBy.get(lc(name)) || [];
      add('dnsResolver', { name, subnet: sn.id, ip: inb ? pickIp(ipc.privateIpAddress, sn, name) : '',
        rulesetVnets: sets.flatMap(s => kids(s, 'virtualNetworkLinks').map(l => idOf(P(l).virtualNetwork?.id))).filter(Boolean),
        forwardingRules: sets.flatMap(s => kids(s, 'forwardingRules').map(f => ({ domain: str(P(f).domainName).replace(/\.$/, ''), targetIp: str(arr(P(f).targetDnsServers)[0]?.ipAddress) }))) }, r);
    }
    for (const r of rulesets) if (!resolverOf(r).some(n => resolverNames.has(n)))
      note(`DNS forwarding ruleset ${last(r.name)} was not imported: its resolver is not in the file.`);
    for (const r of byType(T.fw)) {
      if (r.props.virtualHub) { // secured Virtual WAN hub
        const hub = find(r.props.virtualHub.id);
        if (hub && out.includes(hub)) Object.assign(hub, { firewall: true, firewallSku: opt(r.props.sku?.tier ?? r.sku?.tier, ['Standard', 'Premium']) || 'Standard', firewallPolicy: idOf(r.props.firewallPolicy?.id), publicIp: E.nextPublicIp(ctx) });
        else note(`${last(r.name)} (Azure Firewall) was not imported: its Virtual WAN hub is not in the file.`);
        continue;
      }
      const sn = inSubnet(r, firstSubnet(r), 'Azure Firewall'); if (sn) add('firewall', { name: last(r.name), subnet: sn.id, ip: pickIp(null, sn), publicIp: E.nextPublicIp(ctx), sku: opt(r.props.sku?.tier ?? r.sku?.tier, ['Standard', 'Premium', 'Basic']), policy: idOf(r.props.firewallPolicy?.id) }, r);
    }
    for (const r of byType(T.bas)) { const sn = inSubnet(r, firstSubnet(r), 'Bastion'); if (sn) add('bastion', { name: last(r.name), subnet: sn.id, ip: pickIp(null, sn), publicIp: E.nextPublicIp(ctx), sku: opt(r.sku?.name, ['Standard', 'Basic', 'Premium']) }, r); }
    for (const r of byType(T.vng)) {
      const sn = inSubnet(r, firstSubnet(r), 'virtual network gateway');
      if (!sn) continue;
      const p = r.props;
      if (lc(p.gatewayType) === 'expressroute') add('erGateway', { name: last(r.name), subnet: sn.id, ip: pickIp(null, sn), sku: opt(r.props.sku?.name ?? r.sku?.name, ['ErGw1AZ', 'ErGw2AZ', 'ErGw3AZ', 'ErGwScale']) }, r);
      else add('vpnGateway', { name: last(r.name), subnet: sn.id, ip: pickIp(null, sn), publicIp: E.nextPublicIp(ctx), gatewayType: opt(p.vpnType, ['RouteBased', 'PolicyBased']),
        sku: opt(r.props.sku?.name ?? r.sku?.name, E.SCHEMA.vpnGateway.fields.find(f => f.key === 'sku').options), activeActive: p.activeActive === true, bgp: p.enableBgp === true, asn: Number.isInteger(p.bgpSettings?.asn) ? p.bgpSettings.asn : undefined }, r);
    }
    for (const r of byType(T.pe)) {
      const sn = inSubnet(r, r.props.subnet?.id, 'private endpoint');
      if (!sn) continue;
      const conns = [...(Array.isArray(r.props.privateLinkServiceConnections) ? r.props.privateLinkServiceConnections : []), ...(Array.isArray(r.props.manualPrivateLinkServiceConnections) ? r.props.manualPrivateLinkServiceConnections : [])];
      const zg = P(kids(r, 'privateDnsZoneGroups')[0]), zone = r.props.dnsZone ?? P(arr(zg.privateDnsZoneConfigs)[0]).privateDnsZoneId;
      add('privateEndpoint', { name: last(r.name), subnet: sn.id, ip: pickIp(null, sn), target: idOf(conns[0]?.properties?.privateLinkServiceId), dnsZone: idOf(zone) }, r);
    }
    for (const r of byType('aws_nat_gateway')) { const sn = inSubnet(r, r.props.subnet, 'NAT gateway'); if (sn) { const pub = lc(r.props.connectivity) !== 'private'; add('natGw', { name: r.name, subnet: sn.id, ip: pickIp(null, sn), connectivity: pub ? 'Public' : 'Private', publicIp: pub ? E.nextPublicIp(ctx) : undefined }, r); } }
    for (const r of byType('aws_route53_resolver_endpoint')) {
      const ip0 = isObj(arr(r.props.ips)[0]) ? r.props.ips[0] : obj(), sn = inSubnet(r, ip0.subnet, 'Route 53 Resolver endpoint');
      if (sn) add(lc(r.props.direction) === 'inbound' ? 'r53Inbound' : 'r53Outbound', { name: r.name, subnet: sn.id, ip: pickIp(ip0.ip, sn, r.name) }, r);
    }
    for (const r of byType('aws_route53_resolver_rule')) add('r53Rule', { name: r.name, domain: str(r.props.domain).replace(/\.$/, ''), targetIps: list(r.props.targets).join(', '),
      outbound: idOf(r.props.endpoint), vpcs: arr(r.props.vpcs).map(idOf).filter(Boolean) }, r);
    const SVC = nproto({ s3: 'S3', dynamodb: 'DynamoDB', sqs: 'SQS', secretsmanager: 'Secrets Manager', sts: 'STS' });
    const service = s => { // one AWS service item per service, on the canvas or new
      const m = /^com\.amazonaws\.([a-z0-9-]{1,30})\.([a-z0-9-]{1,30})$/.exec(lc(s)), svc = m && SVC[m[2]];
      if (!svc) return null;
      return ctx.items.find(i => i.type === 'awsService' && i.service === svc)
        || add('awsService', { name: `aws-${m[2]}`, service: svc, fqdn: svc === 'S3' ? `bucket.s3.${m[1]}.amazonaws.com` : `${m[2]}.${m[1]}.amazonaws.com`, publicIp: E.nextPublicIp(ctx) });
    };
    for (const r of byType('aws_vpc_endpoint')) {
      const svc = service(r.props.service);
      if (!svc) { note(`VPC endpoint ${r.name} was not imported: the simulator models S3, DynamoDB, SQS, Secrets Manager and STS only.`); continue; }
      if (lc(r.props.kind ?? 'gateway') === 'gateway') add('vpceGateway', { name: r.name, vpc: idOf(r.props.vpc), service: svc.id, routeTables: arr(r.props.rts).map(idOf).filter(Boolean) }, r);
      else { const sn = inSubnet(r, arr(r.props.subnets)[0], 'interface VPC endpoint'); if (sn) add('vpceInterface', { name: r.name, subnet: sn.id, ip: pickIp(null, sn), service: svc.id, privateDns: r.props.privateDns !== false, securityGroups: arr(r.props.sgs).map(idOf).filter(Boolean) }, r); }
    }
    for (const r of byType('aws_instance')) { const sn = inSubnet(r, r.props.subnet, 'EC2 instance'); if (sn) add('ec2', { name: r.name, subnet: sn.id, ip: pickIp(r.props.ip, sn, r.name), publicIp: r.props.publicIp ? E.nextPublicIp(ctx) : '', securityGroups: r.props.sgs.map(idOf).filter(Boolean), sourceDestCheck: r.props.sourceDestCheck ?? true }, r); }
    // 6. peerings: one item per VNet pair. The side that allows gateway transit is the hub (A).
    const pairs = new Map();
    for (const r of byType(T.peer)) {
      const a = find(new IRef(T.vnet, r.name.split('/').slice(0, -1).join('/'))), b = find(r.props.remoteVirtualNetwork?.id), p = r.props;
      if (!a || !b) { note(`Peering ${last(r.name)} was not imported: one of its VNets is not in the file or on the canvas.`); continue; }
      const k = [a.id, b.id].sort().join('|');
      let it = pairs.get(k);
      if (!it) { it = add('peering', { name: last(r.name), from: a.id, to: b.id }); pairs.set(k, it); }
      if (p.allowGatewayTransit === true) { it.from = a.id; it.to = b.id; it.allowGatewayTransit = true; }
      if (p.useRemoteGateways === true) { it.from = b.id; it.to = a.id; it.useRemoteGateways = true; }
      if (p.allowForwardedTraffic === true) it.allowForwardedTraffic = true;
    }
    // 7. hybrid links, hubs, global services
    for (const r of byType(T.vhub).filter(h => !isRouteServer(h))) {
      const hub = made.get(key(r.t, r.name));
      for (const c of kids(r, 'hubVirtualNetworkConnections')) { const v = find(P(c).remoteVirtualNetwork?.id); if (hub && v) add('hubConnection', { name: str(c.name), hub: hub.id, vnet: v.id }); else note(`Hub connection ${str(c.name)} was not imported: its VNet is not in the file or on the canvas.`); }
    }
    for (const r of byType(T.conn)) {
      const p = r.props, name = last(r.name), gw = find(p.virtualNetworkGateway1?.id), type = lc(p.connectionType);
      if (type === 'expressroute') {
        const c = find(p.peer?.id);
        if (gw && c) add('erConnection', { name, gateway: gw.id, circuit: c.id, fastPath: p.expressRouteGatewayBypass === true }, r); else note(`${name} (ExpressRoute connection) was not imported: its gateway or circuit is not in the file or on the canvas.`);
        continue;
      }
      if (type !== 'ipsec') { note(`${name} (${str(p.connectionType) || 'unknown'} connection) was not imported: only site-to-site (IPsec) and ExpressRoute connections are modelled.`); continue; }
      const site = find(p.localNetworkGateway2?.id);
      if (!gw || !site) { note(`${name} (VPN connection) was not imported: its gateway or local network gateway is not in the file or on the canvas.`); continue; }
      const pol = ipsecOf(arr(p.ipsecPolicies)[0], name), mine = out.includes(site);
      if (mine) Object.assign(site, { vpnSharedKey: psk(), ipsecPolicy: pol });
      add('vpnConnection', { name, gateway: gw.id, site: site.id, sharedKey: mine ? PSK : site.vpnSharedKey || psk(), ipsecPolicy: pol, bgp: p.enableBgp === true }, r);
    }
    for (const r of byType(T.afd)) {
      const eps = kids(r, 'afdEndpoints'), waf = kids(r, 'securityPolicies').map(s => P(s).parameters?.wafPolicy?.id).find(Boolean);
      const routes = eps.flatMap(e => kidsP(P(e), 'routes').map(P)).map(q => ({ host: '', path: list(q.patternsToMatch).join(', ') || '/*', group: lastOf(q.originGroup?.id), forwardingProtocol: q.forwardingProtocol === 'HttpOnly' ? 'HTTP' : 'HTTPS' }));
      const origins = kids(r, 'originGroups').flatMap(g => kidsP(P(g), 'origins').map(o => { const q = P(o), host = str(q.hostName);
        return { target: (host && itemAt(host)?.name) || host, group: str(g.name), priority: num(q.priority) ?? 1, weight: num(q.weight) ?? 1000, enabled: q.enabledState !== 'Disabled', healthy: true, privateLink: !!q.sharedPrivateLinkResource }; }));
      add('frontDoor', { name: last(r.name), sku: /premium/i.test(str(r.sku?.name)) ? 'Premium' : 'Standard', fqdn: eps[0] ? `${lc(eps[0].name)}.azurefd.net` : undefined, wafPolicy: idOf(waf), routes, origins }, r);
    }
    const TM_REGIONS = E.SCHEMA.trafficManager.fields.find(f => f.key === 'endpoints').columns.find(c => c.key === 'region').options;
    for (const r of byType(T.tm)) {
      const eps = ['endpoints', 'azureEndpoints', 'externalEndpoints', 'nestedEndpoints'].flatMap(k => kids(r, k));
      add('trafficManager', { name: last(r.name), fqdn: typeof r.props.dnsConfig?.relativeName === 'string' ? `${lc(r.props.dnsConfig.relativeName)}.trafficmanager.net` : undefined,
        method: opt(r.props.trafficRoutingMethod, ['Priority', 'Weighted', 'Performance', 'Geographic']), endpoints: eps.map(e => { const q = P(e), tr = recOf(q.targetResourceId);
          return { target: (str(q.target) && itemAt(q.target)?.name) || str(q.target) || (tr && (pipOwner.get(tr) || find(q.targetResourceId))?.name) || lastOf(q.targetResourceId), priority: num(q.priority) ?? 1, weight: num(q.weight) ?? 1,
            region: opt(lc(q.endpointLocation).replace(/\s/g, ''), TM_REGIONS) || '', enabled: q.endpointStatus !== 'Disabled', healthy: true }; }) }, r);
    }
    // AWS links
    for (const r of byType('aws_vpc_peering_connection')) { const a = find(r.props.from), b = find(r.props.to); if (a && b) add('vpcPeering', { name: r.name, from: a.id, to: b.id }, r); else note(`VPC peering ${r.name} was not imported: one of its VPCs is not in the file or on the canvas.`); }
    const attach = (name, a, target, extra = {}) => {
      const tg = recOf(a.tgw), tgw = find(a.tgw);
      if (!tgw) { note(`Transit gateway attachment ${name} was not imported: its transit gateway is not in the file or on the canvas.`); return null; }
      const props = { name, tgw: tgw.id, target, routeTable: idOf(a.routeTable), propagateTo: arr(a.propagateTo).map(idOf).filter(Boolean), ...extra };
      if (tg && !a.routeTable && tg.props.defAssoc && a.defAssoc !== false) props.routeTable = defaultRt(tg).id;
      if (tg && tg.props.defProp && a.defProp !== false) props.propagateTo = [...new Set([...props.propagateTo, defaultRt(tg).id])];
      return add('tgwAttachment', props);
    };
    for (const r of byType('aws_ec2_transit_gateway_vpc_attachment')) { const vpc = find(r.props.vpc); if (vpc) { const it = attach(r.name, r.props, vpc.id, { subnets: arr(r.props.subnets).map(idOf).filter(Boolean) }); if (it) made.set(key(r.t, r.name), it); } else note(`Transit gateway attachment ${r.name} was not imported: its VPC is not in the file or on the canvas.`); }
    for (const r of byType('aws_vpn_connection')) {
      const cust = find(r.props.cgw), vg = recOf(r.props.vgw), vpc = vg ? find(vg.props.vpc) : null, onTgw = asRef(r.props.tgw) !== null;
      if (!cust || (!vpc && !onTgw)) { note(`AWS VPN ${r.name} was not imported: its customer gateway, VPN gateway or transit gateway is not in the file.`); continue; }
      const mine = out.includes(cust);
      if (mine) cust.vpnSharedKey = psk();
      const it = add('awsVpnConnection', { name: r.name, vpc: vpc?.id || '', customer: cust.id, gatewayType: onTgw ? 'Transit gateway' : 'VGW', tgw: onTgw ? idOf(r.props.tgw) : '',
        routing: r.props.staticOnly ? 'Static' : 'BGP', staticRoutes: list(r.props.routes).join(', '), sharedKey: mine ? PSK : cust.vpnSharedKey || psk() }, r);
      if (onTgw) attach(`${r.name}-attachment`, { tgw: r.props.tgw }, it.id); // AWS makes this attachment by itself
    }
    for (const r of byType('aws_dx_gateway_association')) {
      const dx = find(r.props.dxgw), gw = recOf(r.props.gw), allowed = list(r.props.allowed).join(', ');
      if (dx && gw?.t === 'aws_vpn_gateway' && find(gw.props.vpc)) add('dxAssociation', { name: r.name, dxGateway: dx.id, vpc: find(gw.props.vpc).id, allowedPrefixes: allowed }, r);
      else if (dx && gw?.t === 'aws_ec2_transit_gateway') attach(r.name, { tgw: r.props.gw }, dx.id, { allowedPrefixes: allowed });
      else note(`Direct Connect gateway association ${r.name} was not imported: its gateways are not in the file.`);
    }
    for (const r of byType('aws_dx_vif')) note(`Direct Connect VIF ${r.name} was not imported: Terraform does not name the on-premises site. Add a Direct Connect VIF on the canvas.`);
    if (notDrawn.size) note(`Not drawn (no canvas item): ${[...notDrawn].map(([t, n]) => `${t}${n > 1 ? ' ×' + n : ''}`).join(', ')}.`);
    if (unsupported.size) note(`Not supported yet, skipped: ${[...unsupported].map(([t, n]) => `${t}${n > 1 ? ' ×' + n : ''}`).join(', ')}.`);
    return out;
  }

  // ---------------------------------------------------------------- entry point
  function formatOf(name, text) {
    const n = lc(name);
    if (n.endsWith('.tf')) return 'terraform';
    if (n.endsWith('.bicep')) return 'bicep';
    if (n.endsWith('.json')) return 'arm';
    return /^\s*\{/.test(text) ? 'arm' : /^\s*(resource|param|targetScope|var)\b/m.test(text) && /'\S+@\d{4}-/.test(text) ? 'bicep' : 'terraform';
  }
  // files: [{ name, text }]. Terraform files are read together (one module); the others one by one.
  function importFiles(files, topo, E) {
    const notes = [], seen = new Set(), MAX_NOTES = 200;
    const note = m => { if (seen.has(m)) return; seen.add(m); if (notes.length < MAX_NOTES) notes.push(m); };
    steps = 0; subDepth = 0;
    const total = files.reduce((s, f) => s + f.text.length, 0);
    if (total > MAX_CHARS) throw err('the files are larger than 5 MB.');
    files = files.map(f => ({ name: f.name, text: f.text.replace(/^﻿/, '') })); // editors on Windows can write a byte order mark
    const groups = [];
    const tf = files.filter(f => formatOf(f.name, f.text) === 'terraform');
    if (tf.length) groups.push(['terraform', tf.map(f => f.name).join(', '), tf.map(f => f.text).join('\n')]);
    for (const f of files) { const k = formatOf(f.name, f.text); if (k !== 'terraform') groups.push([k, f.name, f.text]); }
    let parsed = { recs: [], patches: [] };
    for (const [kind, label, text] of groups) {
      try {
        const p = { terraform: fromTerraform, bicep: fromBicep, arm: fromArm }[kind](text, note);
        parsed = { recs: [...parsed.recs, ...p.recs], patches: [...parsed.patches, ...p.patches] };
      } catch (e) {
        throw err(`${label}: ${e instanceof RangeError ? (/call stack/i.test(e.message) ? 'the file is nested too deeply' : 'a value in the file is too large') : e instanceof TypeError ? `part of the file has a shape the importer cannot read (${e.message})` : e.message}`);
      }
    }
    try {
      const items = toItems(parsed, topo, E, note);
      if (seen.size > MAX_NOTES) notes.push(`…and ${seen.size - MAX_NOTES} more notes.`);
      return { items, notes };
    } catch (e) {
      throw err(e instanceof RangeError ? (/call stack/i.test(e.message) ? 'the file is nested too deeply' : 'a value in the file is too large') : e instanceof TypeError ? `part of the file has a shape the importer cannot read (${e.message})` : e.message);
    }
  }

  const api = { importFiles, formatOf, internals: { lex, fromArm, fromBicep, fromTerraform, idToRef } };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.PocketImport = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
