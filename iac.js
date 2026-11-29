/* Pocket Cloud: Azure resource catalog and code generators for Terraform, Bicep and ARM.
   A JavaScript port of goose_iac_portal/iac.py. test/iac.test.js checks that the output is byte-identical
   to the Python original, whose output was checked with terraform validate/fmt and az bicep build.
   Each resource in CATALOG has:
   - fields: what the form asks for
   - arm(v): ARM-shaped resource objects. Bicep is rendered from the same objects, so ARM and Bicep cannot drift apart.
   - tf(v):  Terraform (azurerm 4.x) blocks.
   Browser: window.PocketIac. Node: require('./iac.js'). */
(function (root) {
  'use strict';
  const FORMATS = ['Terraform', 'Bicep', 'ARM'];
  const EXTENSIONS = { Terraform: '.tf', Bicep: '.bicep', ARM: '.json' };

  // ---------------------------------------------------------------- building blocks
  class Ref { constructor(sym, type, name, existing = false, rg = null) { Object.assign(this, { sym, type, name, existing, rg }); } }
  class Param { constructor(name, description, secure = false, def = null) { Object.assign(this, { name, description, secure, default: def }); } }
  class Expr { constructor(arm, bicep) { Object.assign(this, { arm, bicep }); } }
  class Raw { constructor(s) { this.s = String(s); } toString() { return this.s; } }       // Terraform expression, not quoted
  class Multiline { constructor(s) { this.s = String(s); } toString() { return this.s; } } // heredoc / ''' string
  class Block { constructor(o) { Object.assign(this, o); } }                                // nested Terraform block
  const str = v => (v instanceof Multiline || v instanceof Raw ? v.s : v);
  const isStr = v => typeof v === 'string' || v instanceof Multiline || v instanceof Raw;
  const entries = v => (v instanceof Map ? [...v.entries()] : Object.entries(v));
  const isDict = v => v instanceof Map || (v && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype) || v instanceof Block;

  // ---------------------------------------------------------------- Python compatibility helpers
  const cp = s => [...s].length; // Python len(): code points
  const PY_WS = '[\\t-\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]';
  const STRIP = new RegExp(`^${PY_WS}+|${PY_WS}+$`, 'gu');
  const strip = s => s.replace(STRIP, '');
  const full = (pattern, s) => new RegExp('^(?:' + pattern + ')$', 'u').test(s);
  function repr(s) { // Python repr() of a str
    const q = s.includes("'") && !s.includes('"') ? '"' : "'";
    let out = q;
    for (const ch of s) {
      if (ch === q || ch === '\\') out += '\\' + ch;
      else if (ch === '\t') out += '\\t';
      else if (ch === '\n') out += '\\n';
      else if (ch === '\r') out += '\\r';
      else if (ch !== ' ' && /[\p{C}\p{Z}]/u.test(ch)) {
        const c = ch.codePointAt(0);
        out += c < 0x100 ? '\\x' + c.toString(16).padStart(2, '0') : c < 0x10000 ? '\\u' + c.toString(16).padStart(4, '0') : '\\U' + c.toString(16).padStart(8, '0');
      } else out += ch;
    }
    return out + q;
  }
  // ipaddress.IPv4Address / IPv4Network(strict=True) with the same error texts.
  function octet(o) {
    if (!o) throw new Error('Empty octet not permitted');
    if (!/^[0-9]+$/.test(o)) throw new Error(`Only decimal digits permitted in ${repr(o)}`);
    if (o.length > 3) throw new Error(`At most 3 characters permitted in ${repr(o)}`);
    if (o !== '0' && o[0] === '0') throw new Error(`Leading zeros are not permitted in ${repr(o)}`);
    const n = parseInt(o, 10);
    if (n > 255) throw new Error(`Octet ${n} (> 255) not permitted`);
    return n;
  }
  function ipInt(s) {
    if (!s) throw new Error('Address cannot be empty');
    const parts = s.split('.');
    if (parts.length !== 4) throw new Error(`Expected 4 octets in ${repr(s)}`);
    try { return parts.reduce((a, o) => a * 256 + octet(o), 0); } catch (e) { throw new Error(`${e.message} in ${repr(s)}`); }
  }
  const ipText = n => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  const maskOf = len => (len === 0 ? 0 : (0xFFFFFFFF << (32 - len)) >>> 0);
  function net4(s) {
    const parts = s.split('/');
    if (parts.length > 2) throw new Error(`Only one '/' permitted in ${repr(s)}`);
    const addr = ipInt(parts[0]);
    const m = parts.length > 1 ? parts[1] : '32';
    if (!/^[0-9]+$/.test(m) || +m > 32) throw new Error(`${repr(m)} is not a valid netmask`);
    const len = +m;
    if (((addr & maskOf(len)) >>> 0) !== addr) throw new Error(`${ipText(addr)}/${len} has host bits set`);
    return { net: addr, len };
  }
  const overlaps = (a, b) => { const m = maskOf(Math.min(a.len, b.len)); return ((a.net & m) >>> 0) === ((b.net & m) >>> 0); };
  const subnetOf = (a, b) => a.len >= b.len && ((a.net & maskOf(b.len)) >>> 0) === b.net;
  const netText = n => `${ipText(n.net)}/${n.len}`;
  // SHA-1 and uuid5, so the Sentinel rule ID is the same as in the Python original.
  function sha1(bytes) {
    const ml = bytes.length, words = [];
    const msg = [...bytes, 0x80];
    while (msg.length % 64 !== 56) msg.push(0);
    const bits = ml * 8;
    for (let i = 7; i >= 0; i--) msg.push(i >= 4 ? Math.floor(bits / 2 ** (8 * i)) & 255 : (bits >>> (8 * i)) & 255);
    let [a, b, c, d, e] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    const rot = (x, n) => (x << n) | (x >>> (32 - n));
    for (let i = 0; i < msg.length; i += 64) {
      for (let j = 0; j < 16; j++) words[j] = (msg[i + 4 * j] << 24) | (msg[i + 4 * j + 1] << 16) | (msg[i + 4 * j + 2] << 8) | msg[i + 4 * j + 3];
      for (let j = 16; j < 80; j++) words[j] = rot(words[j - 3] ^ words[j - 8] ^ words[j - 14] ^ words[j - 16], 1);
      let [A, B, C, D, E] = [a, b, c, d, e];
      for (let j = 0; j < 80; j++) {
        const f = j < 20 ? (B & C) | (~B & D) : j < 40 ? B ^ C ^ D : j < 60 ? (B & C) | (B & D) | (C & D) : B ^ C ^ D;
        const k = j < 20 ? 0x5A827999 : j < 40 ? 0x6ED9EBA1 : j < 60 ? 0x8F1BBCDC : 0xCA62C1D6;
        const t = (rot(A, 5) + f + E + k + words[j]) | 0;
        E = D; D = C; C = rot(B, 30); B = A; A = t;
      }
      a = (a + A) | 0; b = (b + B) | 0; c = (c + C) | 0; d = (d + D) | 0; e = (e + E) | 0;
    }
    return [a, b, c, d, e].flatMap(w => [(w >>> 24) & 255, (w >>> 16) & 255, (w >>> 8) & 255, w & 255]);
  }
  function uuid5url(name) {
    const ns = '6ba7b8119dad11d180b400c04fd430c8'.match(/../g).map(h => parseInt(h, 16)); // uuid.NAMESPACE_URL
    const h = sha1([...ns, ...new TextEncoder().encode(name)]).slice(0, 16);
    h[6] = (h[6] & 0x0f) | 0x50; h[8] = (h[8] & 0x3f) | 0x80;
    const x = h.map(b => b.toString(16).padStart(2, '0')).join('');
    return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
  }
  // json.dumps(indent=2) with ensure_ascii, as Python writes it.
  function pyJson(v, ind = 0) {
    const pad = '  '.repeat(ind + 1), end = '  '.repeat(ind);
    if (v === null || v === undefined) return 'null';
    if (typeof v === 'boolean' || typeof v === 'number') return String(v);
    if (isStr(v)) return JSON.stringify(str(v)).replace(/[\u007f-\uffff]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
    if (Array.isArray(v)) return v.length ? '[\n' + v.map(x => pad + pyJson(x, ind + 1)).join(',\n') + '\n' + end + ']' : '[]';
    const es = entries(v);
    return es.length ? '{\n' + es.map(([k, x]) => pad + pyJson(k) + ': ' + pyJson(x, ind + 1)).join(',\n') + '\n' + end + '}' : '{}';
  }

  // ---------------------------------------------------------------- fields and validation
  // Field(key, label, kind, default, choices, { editable, pattern, help, required, rng, check })
  // kind: text | code (multi-line text) | choice | multi (several choices) | bool | int | lines
  const Fd = (key, label, kind = 'text', def = '', choices = [], o = {}) => ({ key, label, kind, default: def, choices, editable: false, pattern: '', help: '', required: true, rng: null, check: null, ...o });
  const Res = (name, category, fields, arm, tf, o = {}) => ({ name, category, fields, arm, tf, scope: 'resourceGroup', check: null, notes: '', warn: null, ...o });

  const BAD_ONE = /[\x00-\x1f\x7f\x85\u2028\u2029]/, BAD_MULTI = /[\x00-\x08\x0b-\x1f\x7f\x85\u2028\u2029]/;
  function validate(res, raw) {
    const values = {}, errors = [];
    for (const f of res.fields) {
      let v = Object.hasOwn(raw, f.key) ? raw[f.key] : f.default;
      if (f.kind === 'bool') { values[f.key] = !!v; continue; }
      if (f.kind === 'multi') {
        const items = (typeof v === 'string' ? v.split('\n') : v || []).map(x => strip(String(x))).filter(Boolean);
        for (const x of items) if (!f.choices.includes(x)) errors.push(`${f.label}: ${repr(x)} is not one of the choices`);
        if (f.required && !items.length) errors.push(`${f.label}: pick at least one`);
        values[f.key] = f.choices.filter(c => items.includes(c));
        continue;
      }
      v = v === null || v === undefined ? '' : strip(String(v).replaceAll('\r\n', '\n').replaceAll('\r', '\n'));
      const multi = f.kind === 'code' || f.kind === 'lines';
      if ((multi ? BAD_MULTI : BAD_ONE).test(v)) { errors.push(`${f.label}: has a control character or line break that is not permitted`); continue; }
      if (f.kind === 'lines') {
        const items = v.split('\n').map(strip).filter(Boolean);
        if (f.required && !items.length) errors.push(`${f.label}: required`);
        for (const it of items) { const e = f.check && f.check(it); if (e) errors.push(`${f.label}: ${e}`); }
        values[f.key] = items;
        continue;
      }
      if (!v) { if (f.required) errors.push(`${f.label}: required`); values[f.key] = null; continue; }
      if (f.kind === 'int') {
        if (!/^-?[0-9]{1,9}$/.test(v)) { errors.push(`${f.label}: must be a whole number`); continue; }
        const n = parseInt(v, 10);
        if (f.rng && !(f.rng[0] <= n && n <= f.rng[1])) errors.push(`${f.label}: must be ${f.rng[0]}-${f.rng[1]}`);
        values[f.key] = n;
        continue;
      }
      if (f.kind === 'choice' && !f.editable && !f.choices.includes(v)) errors.push(`${f.label}: pick one of ${f.choices.join(', ')}`);
      if (f.pattern && !full(f.pattern, v)) errors.push(`${f.label}: ${f.help || 'invalid value'}`);
      else if (f.check) { const e = f.check(v); if (e) errors.push(`${f.label}: ${e}`); }
      values[f.key] = v;
    }
    if (!errors.length && res.check) errors.push(...res.check(values));
    return { values, errors };
  }
  function generate(res, raw, formats) {
    const { values, errors } = validate(res, raw);
    if (errors.length) return { code: {}, errors };
    const render = { Terraform: terraform, Bicep: bicep, ARM: armJson };
    return { code: Object.fromEntries(formats.map(f => [f, render[f](res, values)])), errors: [] };
  }

  // ---------------------------------------------------------------- ARM
  const armStr = s => "'" + s.replaceAll("'", "''") + "'";
  // A Ref name is text, or an Expr (Pocket Cloud: a private DNS zone named from environment()), written in the target language.
  const armId = (ref, lang = 'arm') => 'resourceId(' + [...(ref.rg ? [ref.rg] : []), ref.type, ...(ref.name instanceof Expr ? [ref.name] : ref.name.split('/'))]
    .map(p => (p instanceof Expr ? p[lang] : armStr(p))).join(', ') + ')';
  function toArm(v, deps, params) {
    if (v instanceof Ref) { if (!v.existing) deps.set(`[${armId(v)}]`, 1); return `[${armId(v)}]`; }
    if (v instanceof Param) { params.set(v.name, v); return `[parameters(${armStr(v.name)})]`; }
    if (v instanceof Expr) return `[${v.arm}]`;
    if (isStr(v)) { v = str(v); return v.startsWith('[') ? '[' + v : v; } // ARM reads "[..." as an expression; "[[" keeps it a literal
    if (Array.isArray(v)) return v.map(x => toArm(x, deps, params));
    if (isDict(v)) { const o = new Map(); for (const [k, x] of entries(v)) if (x !== null && x !== undefined) o.set(k, toArm(x, deps, params)); return o; }
    return v;
  }
  function armTemplate(res, v) {
    const params = new Map(), out = [];
    for (let r of res.arm(v)) {
      if (r.existing) continue; // only Bicep declares existing resources; ARM refers to them by ID
      r = { ...r }; delete r.sym;
      const deps = new Map(), parent = r.parent, scope = r.scope;
      for (const d of r.$armDependsOn || []) deps.set(`[${armId(d)}]`, 1); // ARM only: Bicep sees the dependency in the expression that uses it
      for (const d of r.$dependsOn || []) deps.set(`[${armId(d)}]`, 1);     // both: an order that no reference shows
      delete r.parent; delete r.scope; delete r.$armDependsOn; delete r.$dependsOn;
      if (parent) {
        r.name = parent.name instanceof Expr ? new Expr(`format('{0}/{1}', ${parent.name.arm}, ${armStr(r.name)})`, null) : `${parent.name}/${r.name}`;
        if (!parent.existing) deps.set(`[${armId(parent)}]`, 1); // a parent outside the template (an existing VNet) is not a dependency
      }
      let body = toArm(r, deps, params);
      if (scope) {
        body = new Map([['scope', `${scope.type}/${scope.name}`], ...body]);
        if (!scope.existing) deps.set(`[${armId(scope)}]`, 1);
      }
      if (deps.size) body.set('dependsOn', [...deps.keys()]);
      out.push(body);
    }
    const tpl = new Map([['$schema', res.scope === 'subscription'
      ? 'https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#'
      : 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#'], ['contentVersion', '1.0.0.0']]);
    if (params.size) tpl.set('parameters', new Map([...params.values()].map(p => [p.name, new Map([
      ['type', p.secure ? 'securestring' : 'string'], ['metadata', new Map([['description', p.description]])],
      ...(p.default !== null ? [['defaultValue', p.default]] : [])])])));
    tpl.set('resources', out);
    return tpl;
  }
  const armJson = (res, v) => pyJson(armTemplate(res, v)) + '\n';

  // ---------------------------------------------------------------- Bicep
  const bicepStr = s => "'" + s.replaceAll('\\', '\\\\').replaceAll("'", "\\'").replaceAll('\n', '\\n').replaceAll('${', () => '\\${') + "'";
  function bic(v, ind, params, key = null) {
    const pad = '  '.repeat(ind);
    if (v instanceof Ref) { if (key === 'parent' || key === 'scope') return v.sym; return v.existing ? armId(v, 'bicep') : `${v.sym}.id`; }
    if (v instanceof Multiline && !v.s.includes("'''")) return "'''\n" + v.s + "'''"; // no escapes and no ${} inside ''' strings
    if (v instanceof Param) { params.set(v.name, v); return v.name; }
    if (v instanceof Expr) return v.bicep;
    if (v instanceof Raw) return v.s; // only the dependsOn list of the canvas export
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (typeof v === 'number') return String(v);
    if (isStr(v)) return bicepStr(str(v));
    if (Array.isArray(v)) return '[\n' + v.map(x => `${pad}  ${bic(x, ind + 1, params)}\n`).join('') + pad + ']';
    if (isDict(v)) {
      let rows = '';
      for (const [k, x] of entries(v)) {
        if (x === null || x === undefined) continue;
        rows += `${pad}  ${full('[A-Za-z_][A-Za-z0-9_]*', k) ? k : bicepStr(k)}: ${bic(x, ind + 1, params, k)}\n`;
      }
      return '{\n' + rows + pad + '}';
    }
    throw new TypeError(`cannot render ${typeof v}`);
  }
  function bicep(res, v) {
    const params = new Map(), blocks = [];
    for (let r of res.arm(v)) {
      r = { ...r };
      const { sym, type, apiVersion, existing } = r;
      const after = r.$dependsOn;
      delete r.sym; delete r.type; delete r.apiVersion; delete r.existing; delete r.$armDependsOn; delete r.$dependsOn;
      if (after?.length) r.dependsOn = new Raw('[\n' + after.map(d => `    ${d.sym}\n`).join('') + '  ]'); // Bicep takes resource symbols here
      if (existing) { blocks.push(`resource ${sym} '${type}@${apiVersion}' existing = {\n  name: ${bicepStr(r.name)}\n}\n`); continue; }
      blocks.push(`resource ${sym} '${type}@${apiVersion}' = ${bic(r, 0, params)}\n`);
    }
    const head = [res.scope === 'subscription'
      ? `// Deploy: az deployment sub create -l ${v.location} -f main.bicep\ntargetScope = 'subscription'\n`
      : `// Deploy: az deployment group create -g '${v.rg}' -f main.bicep\n`];
    const w = res.warn && res.warn(v);
    if (w) head[0] = `// WARNING: ${w}\n` + head[0];
    for (const p of params.values()) head.push((p.secure ? '@secure()\n' : '') + `@description(${bicepStr(p.description)})\nparam ${p.name} string` + (p.default !== null ? ` = ${bicepStr(p.default)}` : '') + '\n');
    return [...head, ...blocks].join('\n');
  }

  // ---------------------------------------------------------------- Terraform
  const tpl = s => s.replaceAll('${', () => '$${').replaceAll('%{', () => '%%{'); // a function: in a replacement string "$$" means one "$"
  const q = s => '"' + tpl(s.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll('\n', '\\n')) + '"';
  function hcl(v, ind) {
    const pad = '  '.repeat(ind);
    if (v instanceof Raw) return v.s;
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (typeof v === 'number') return String(v);
    if (v instanceof Multiline && !v.s.split('\n').some(l => strip(l) === 'QUERY')) return '<<QUERY\n' + tpl(v.s) + '\nQUERY';
    if (isStr(v)) return q(str(v));
    if (Array.isArray(v)) return '[' + v.map(x => hcl(x, ind)).join(', ') + ']';
    if (isDict(v)) return '{\n' + entries(v).map(([k, x]) => `${pad}  ${q(k)} = ${hcl(x, ind + 1)}\n`).join('') + pad + '}';
    throw new TypeError(`cannot render ${typeof v}`);
  }
  function hclBody(attrs, ind) {
    const pad = '  '.repeat(ind);
    let out = '';
    for (const [k, v] of entries(attrs)) {
      if (v === null || v === undefined) continue;
      const blocks = v instanceof Block ? [v] : Array.isArray(v) && v.length && v.every(b => b instanceof Block) ? v : null;
      if (blocks === null) out += `${pad}${k} = ${hcl(v, ind)}\n`;
      else for (const b of blocks) out += `${pad}${k} {\n${hclBody(b, ind + 1)}${pad}}\n`;
    }
    return out;
  }
  const TF_HEADER = `terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.81"
    }
  }
}

# azurerm 4.x needs a subscription: set ARM_SUBSCRIPTION_ID or add subscription_id here.
provider "azurerm" {
  features {}
}
`;
  function terraform(res, v) {
    const parts = [TF_HEADER], w = res.warn && res.warn(v);
    if (w) parts[0] = `# WARNING: ${w}\n` + TF_HEADER;
    for (const [kind, typ, label, attrs] of res.tf(v)) parts.push(`${kind} "${typ}"${label ? ` "${label}"` : ''} {\n${hclBody(attrs, 1)}}\n`);
    return align(parts.join('\n'));
  }
  const ATTR = /^( *)("(?:[^"\\]|\\.)*"|[A-Za-z_][\w-]*) = (.*)$/u;
  function align(text) { // line up '=' in runs of attributes, like terraform fmt does
    const out = [], group = []; // group: attribute matches, plus heredoc lines as plain strings
    const flush = () => {
      const width = Math.max(0, ...group.filter(m => typeof m !== 'string').map(m => cp(m[2])));
      for (const m of group) out.push(typeof m === 'string' ? m : `${m[1]}${m[2]}${' '.repeat(Math.max(0, width - cp(m[2])))} = ${m[3]}`);
      group.length = 0;
    };
    let heredoc = null;
    for (const line of text.split('\n')) {
      if (heredoc) { group.push(line); if (strip(line) === heredoc) heredoc = null; continue; } // never touch heredoc content
      const m = ATTR.exec(line);
      if (m && group.length && m[1] !== group[0][1]) flush();
      if (m && m[3].startsWith('<<')) { group.push(m); heredoc = m[3].replace(/^[<-]+/, ''); continue; }
      if (!m || m[3].endsWith('{') || m[3].endsWith('[')) { flush(); out.push(line); continue; } // a multi-line value stands alone
      group.push(m);
    }
    flush();
    return out.join('\n');
  }
  function tfLabel(name) {
    const l = name.replace(/[^A-Za-z0-9_]/gu, '_').toLowerCase();
    return /^[a-z_]/.test(l) ? l : '_' + l;
  }

  // ---------------------------------------------------------------- field helpers
  const LOCATIONS = ['eastus', 'eastus2', 'centralus', 'westus2', 'westus3', 'northcentralus', 'southcentralus', 'canadacentral', 'northeurope', 'westeurope', 'uksouth'];
  const NAME_80 = String.raw`[A-Za-z0-9]([A-Za-z0-9_.-]{0,78}[A-Za-z0-9_])?`;
  const NAME_80_HELP = '1-80 letters, numbers, _ . -; start with a letter or number; do not end with . or -';
  const tagCheck = line => (line.startsWith('[') || !full(String.raw`[^<>%&\\?/=]{1,512}=[^\n]{0,256}`, line)
    ? `${repr(line)} must be key=value (key has no < > % & \\ ? / and does not start with [)` : null);
  function cidrCheck(s) {
    if (!full('[0-9.]+/[0-9]{1,2}', s)) return `${repr(s)} must be a CIDR such as 10.0.0.0/16`;
    try { net4(s); } catch (e) { return `${repr(s)} is not a valid IPv4 CIDR (${e.message})`; }
    return null;
  }
  const ipCheck = s => { try { ipInt(s); return null; } catch { return `${repr(s)} is not an IPv4 address`; } };
  const RG_PAT = String.raw`[A-Za-z0-9_.()-]{0,89}[A-Za-z0-9_()-]`, RG_HELP = '1-90 letters, numbers, _ . ( ) -; do not end with .';
  const common = (label, def, pattern, help) => [
    Fd('name', label, 'text', def, [], { pattern, help }),
    Fd('rg', 'Resource group', 'text', 'rg-goose-dev', [], { pattern: RG_PAT, help: RG_HELP }),
    Fd('location', 'Location', 'choice', 'eastus', LOCATIONS, { editable: true, pattern: '[a-z0-9]+', help: 'Azure region short name, such as eastus' }),
  ];
  const TAGS = Fd('tags', 'Tags (key=value, one per line)', 'lines', 'environment=dev\nowner=security', [], { required: false, check: tagCheck });
  const tagMap = v => { const m = new Map((v.tags || []).map(t => { const i = t.indexOf('='); return [t.slice(0, i), t.slice(i + 1)]; })); return m.size ? m : null; };
  const base = (v, sym, type, apiVersion, name = null) => ({ sym, type, apiVersion, name: name || v.name, location: v.location, tags: tagMap(v) });
  const tfCommon = (v, name = null) => ({ name: name || v.name, resource_group_name: v.rg, location: v.location, tags: tagMap(v) });
  const tagsLast = a => { const t = a.tags; delete a.tags; a.tags = t; return a; };
  const NET_API = '2023-11-01';

  // 1. Resource group
  const rgFields = [
    Fd('name', 'Resource group name', 'text', 'rg-goose-dev', [], { pattern: RG_PAT, help: RG_HELP }),
    Fd('location', 'Location', 'choice', 'eastus', LOCATIONS, { editable: true, pattern: '[a-z0-9]+', help: 'Azure region short name, such as eastus' }),
    TAGS,
  ];
  const rgArm = v => [base(v, 'rg', 'Microsoft.Resources/resourceGroups', '2022-09-01')];
  const rgTf = v => [['resource', 'azurerm_resource_group', 'this', { name: v.name, location: v.location, tags: tagMap(v) }]];

  // 2. Virtual network
  function subnetCheck(line) {
    const i = line.indexOf('=');
    const name = i < 0 ? line : line.slice(0, i), prefix = i < 0 ? '' : strip(line.slice(i + 1));
    if (i < 0 || !full(NAME_80, strip(name))) return `${repr(line)} must be name=prefix, such as snet-app=10.0.1.0/24`;
    if (!full('[0-9.]+/[0-9]{1,2}', prefix)) return `${repr(prefix)} must be a CIDR with a prefix length, such as 10.0.1.0/24`;
    const e = cidrCheck(prefix);
    if (e) return e;
    if (net4(prefix).len > 29) return `${repr(prefix)}: Azure subnets must be /29 or larger`;
    return null;
  }
  const subnets = v => v.subnets.map(s => { const i = s.indexOf('='); return [strip(s.slice(0, i)), strip(s.slice(i + 1))]; });
  const dupNames = names => [...new Set(names.filter(n => names.filter(x => x === n).length > 1))].sort();
  function vnetCheck(v) {
    const errors = [], spaces = v.address_space.map(net4);
    spaces.forEach((a, i) => { for (const b of spaces.slice(i + 1)) if (overlaps(a, b)) errors.push(`Address spaces ${netText(a)} and ${netText(b)} overlap`); });
    for (const n of dupNames(subnets(v).map(([n]) => n.toLowerCase()))) errors.push(`Subnet name ${n} is used more than once`);
    const seen = [];
    for (const [name, prefix] of subnets(v)) {
      const net = net4(prefix);
      if (!spaces.some(s => subnetOf(net, s))) errors.push(`Subnet ${name} (${prefix}) is not inside the address space`);
      for (const [other, o] of seen) if (overlaps(net, o)) errors.push(`Subnet ${name} overlaps subnet ${other}`);
      seen.push([name, net]);
    }
    return errors;
  }
  const vnetFields = [...common('VNet name', 'vnet-goose-dev', String.raw`[A-Za-z0-9][A-Za-z0-9_.-]{0,62}[A-Za-z0-9_]`, '2-64 letters, numbers, _ . -; start with a letter or number'),
    Fd('address_space', 'Address space (one CIDR per line)', 'lines', '10.0.0.0/16', [], { check: cidrCheck }),
    Fd('subnets', 'Subnets (name=prefix, one per line)', 'lines', 'snet-app=10.0.1.0/24\nsnet-data=10.0.2.0/24', [], { check: subnetCheck }),
    Fd('dns', 'Custom DNS servers (one per line, blank = Azure DNS)', 'lines', '', [], { required: false, check: ipCheck }),
    TAGS];
  function vnetArm(v) {
    const r = base(v, 'vnet', 'Microsoft.Network/virtualNetworks', NET_API);
    r.properties = { addressSpace: { addressPrefixes: v.address_space }, dhcpOptions: v.dns.length ? { dnsServers: v.dns } : null,
      subnets: subnets(v).map(([n, p]) => ({ name: n, properties: { addressPrefix: p } })) };
    return [r];
  }
  function vnetTf(v) {
    const out = [['resource', 'azurerm_virtual_network', 'this', tagsLast({ ...tfCommon(v), address_space: v.address_space, dns_servers: v.dns.length ? v.dns : null })]];
    const labels = new Set();
    for (const [n, p] of subnets(v)) {
      let label = tfLabel(n);
      while (labels.has(label)) label += '_'; // snet-a and snet_a both map to snet_a
      labels.add(label);
      out.push(['resource', 'azurerm_subnet', label, { name: n, resource_group_name: v.rg, virtual_network_name: new Raw('azurerm_virtual_network.this.name'), address_prefixes: [p] }]);
    }
    return out;
  }

  // 3. Network security group
  const NSG_HELP = 'name,priority,direction,access,protocol,source,destination port';
  function ruleCheck(line) {
    const parts = line.split(',').map(strip);
    if (parts.length !== 7) return `${repr(line)} needs 7 comma-separated values: ${NSG_HELP}`;
    const [name, prio, direction, access, proto, src, port] = parts;
    if (!full(NAME_80, name)) return `rule name ${repr(name)}: ${NAME_80_HELP}`;
    if (!full('[0-9]{1,5}', prio) || !(+prio >= 100 && +prio <= 4096)) return `rule ${name}: priority must be 100-4096`;
    if (!['Inbound', 'Outbound'].includes(direction)) return `rule ${name}: direction must be Inbound or Outbound`;
    if (!['Allow', 'Deny'].includes(access)) return `rule ${name}: access must be Allow or Deny`;
    if (!['Tcp', 'Udp', 'Icmp', '*'].includes(proto)) return `rule ${name}: protocol must be Tcp, Udp, Icmp or *`;
    if (!full(String.raw`\*|[A-Za-z][A-Za-z0-9.]*|[0-9./]+`, src)) return `rule ${name}: source must be *, a service tag (such as Internet) or an IP/CIDR`;
    if (full('[0-9./]+', src)) { const e = (src.includes('/') ? cidrCheck : ipCheck)(src); if (e) return `rule ${name}: ${e}`; }
    const ports = (port.match(/[0-9]+/g) || []).map(Number);
    if (!full(String.raw`\*|[0-9]{1,5}(-[0-9]{1,5})?`, port) || ports.some(p => p > 65535) || ports.some((p, i) => i && p < ports[i - 1]))
      return `rule ${name}: port must be *, a port (443) or a low-high range (8000-8080)`;
    return null;
  }
  const rules = v => v.rules.map(r => r.split(',').map(strip));
  function nsgCheck(v) {
    const errors = [], seen = new Map();
    for (const n of dupNames(rules(v).map(r => r[0].toLowerCase()))) errors.push(`Rule name ${n} is used more than once`);
    for (const [name, prio, direction] of rules(v)) {
      const key = `${+prio}|${direction}`;
      if (seen.has(key)) errors.push(`Rules ${seen.get(key)} and ${name} share ${direction} priority ${+prio}`);
      seen.set(key, name);
    }
    return errors;
  }
  const nsgFields = [...common('NSG name', 'nsg-goose-dev', NAME_80, NAME_80_HELP),
    Fd('rules', `Security rules (${NSG_HELP})`, 'lines', 'AllowHttpsFromVnet,100,Inbound,Allow,Tcp,VirtualNetwork,443\nDenyRdpFromInternet,4000,Inbound,Deny,Tcp,Internet,3389', [],
      { required: false, check: ruleCheck, help: 'Source port and destination address are * (any).' }),
    TAGS];
  function nsgArm(v) {
    const r = base(v, 'nsg', 'Microsoft.Network/networkSecurityGroups', NET_API);
    r.properties = { securityRules: rules(v).map(([n, p, d, a, pr, src, port]) => ({ name: n, properties: {
      priority: +p, direction: d, access: a, protocol: pr, sourcePortRange: '*', destinationPortRange: port, sourceAddressPrefix: src, destinationAddressPrefix: '*' } })) };
    return [r];
  }
  function nsgTf(v) {
    const rs = rules(v).map(([n, p, d, a, pr, src, port]) => new Block({ name: n, priority: +p, direction: d, access: a, protocol: pr, source_port_range: '*',
      destination_port_range: port, source_address_prefix: src, destination_address_prefix: '*' }));
    return [['resource', 'azurerm_network_security_group', 'this', tagsLast({ ...tfCommon(v), security_rule: rs.length ? rs : null })]];
  }

  // 4. Public IP
  const pipFields = [...common('Public IP name', 'pip-goose-dev', NAME_80, NAME_80_HELP),
    Fd('zones', 'Zone-redundant (zones 1, 2, 3)', 'bool', true, [], { help: 'Turn off for regions without availability zones.' }),
    Fd('dns_label', 'DNS label (optional)', 'text', '', [], { required: false, pattern: '[a-z][a-z0-9-]{1,61}[a-z0-9]', help: '3-63 lowercase letters, numbers, -; start with a letter' }),
    Fd('idle', 'Idle timeout (minutes)', 'int', 4, [], { rng: [4, 30] }),
    TAGS];
  function pipArm(v) {
    const r = base(v, 'pip', 'Microsoft.Network/publicIPAddresses', NET_API);
    r.sku = { name: 'Standard', tier: 'Regional' };
    r.zones = v.zones ? ['1', '2', '3'] : null;
    r.properties = { publicIPAllocationMethod: 'Static', publicIPAddressVersion: 'IPv4', idleTimeoutInMinutes: v.idle, dnsSettings: v.dns_label ? { domainNameLabel: v.dns_label } : null };
    return [r];
  }
  const pipTf = v => [['resource', 'azurerm_public_ip', 'this', tagsLast({ ...tfCommon(v), allocation_method: 'Static', sku: 'Standard',
    zones: v.zones ? ['1', '2', '3'] : null, idle_timeout_in_minutes: v.idle, domain_name_label: v.dns_label })]];

  // 5. Storage account
  const saFields = [...common('Storage account name', 'stgoosedev001', '[a-z0-9]{3,24}', '3-24 lowercase letters and numbers, globally unique'),
    Fd('sku', 'Redundancy (SKU)', 'choice', 'Standard_LRS', ['Standard_LRS', 'Standard_ZRS', 'Standard_GRS', 'Standard_RAGRS', 'Standard_GZRS']),
    Fd('tier', 'Access tier', 'choice', 'Hot', ['Hot', 'Cool']),
    Fd('public_network', 'Allow public network access', 'bool', false, [], { help: 'Off = reach it through a private endpoint only.' }),
    Fd('blob_public', 'Allow anonymous blob access', 'bool', false, [], { help: 'Leave off unless you host public files.' }),
    Fd('shared_key', 'Allow account key (shared key) access', 'bool', true, [], { help: 'Turn off to force Entra ID auth. Some tools still need keys.' }),
    TAGS];
  function saArm(v) {
    const r = base(v, 'sa', 'Microsoft.Storage/storageAccounts', '2023-01-01');
    r.sku = { name: v.sku }; r.kind = 'StorageV2';
    r.properties = { accessTier: v.tier, minimumTlsVersion: 'TLS1_2', supportsHttpsTrafficOnly: true, allowBlobPublicAccess: v.blob_public,
      allowSharedKeyAccess: v.shared_key, publicNetworkAccess: v.public_network ? 'Enabled' : 'Disabled' };
    return [r];
  }
  function saTf(v) {
    const [tier, repl] = v.sku.split('_');
    return [['resource', 'azurerm_storage_account', 'this', tagsLast({ ...tfCommon(v), account_kind: 'StorageV2', account_tier: tier, account_replication_type: repl,
      access_tier: v.tier, min_tls_version: 'TLS1_2', https_traffic_only_enabled: true, allow_nested_items_to_be_public: v.blob_public,
      shared_access_key_enabled: v.shared_key, public_network_access_enabled: v.public_network })]];
  }

  // 6. Key Vault
  const kvFields = [...common('Key Vault name', 'kv-goose-dev', '[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]', '3-24 letters, numbers, -; start with a letter; globally unique'),
    Fd('tenant', 'Tenant ID (blank = current tenant)', 'text', '', [], { required: false, pattern: '[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}', help: 'must be a GUID' }),
    Fd('sku', 'SKU', 'choice', 'standard', ['standard', 'premium'], { help: 'premium = HSM-backed keys' }),
    Fd('retention', 'Soft-delete retention (days)', 'int', 90, [], { rng: [7, 90] }),
    Fd('purge', 'Purge protection', 'bool', true, [], { help: 'Cannot be turned off again once on.' }),
    Fd('rbac', 'Use Azure RBAC for data access', 'bool', true, [], { help: 'Off = access policies (none are created).' }),
    Fd('public_network', 'Allow public network access', 'bool', false, [], { help: 'Off = reach it through a private endpoint only.' }),
    TAGS];
  const kvCheck = v => (v.name.includes('--') ? ['Key Vault name: no consecutive hyphens'] : []);
  function kvArm(v) {
    const r = base(v, 'kv', 'Microsoft.KeyVault/vaults', '2023-07-01');
    r.properties = { tenantId: v.tenant || new Expr('subscription().tenantId', 'subscription().tenantId'), sku: { family: 'A', name: v.sku },
      enableRbacAuthorization: v.rbac, enableSoftDelete: true, softDeleteRetentionInDays: v.retention,
      enablePurgeProtection: v.purge ? true : null, // Azure only accepts true or no value
      publicNetworkAccess: v.public_network ? 'Enabled' : 'Disabled', accessPolicies: [] };
    return [r];
  }
  function kvTf(v) {
    const out = v.tenant ? [] : [['data', 'azurerm_client_config', 'current', {}]];
    out.push(['resource', 'azurerm_key_vault', 'this', tagsLast({ ...tfCommon(v), tenant_id: v.tenant || new Raw('data.azurerm_client_config.current.tenant_id'),
      sku_name: v.sku, soft_delete_retention_days: v.retention, purge_protection_enabled: v.purge, rbac_authorization_enabled: v.rbac,
      public_network_access_enabled: v.public_network })]);
    return out;
  }

  // 7. Linux VM
  const IMAGES = { 'Ubuntu 24.04 LTS': ['Canonical', 'ubuntu-24_04-lts', 'server'], 'Ubuntu 22.04 LTS': ['Canonical', '0001-com-ubuntu-server-jammy', '22_04-lts-gen2'] };
  const RESERVED_USERS = new Set(['admin', 'administrator', 'root', 'guest', 'user', 'test', 'sys', 'support', 'owner']);
  const vmFields = [...common('VM name', 'vm-goose-dev', String.raw`[A-Za-z0-9]([A-Za-z0-9.-]{0,62}[A-Za-z0-9])?`, '1-64 letters, numbers, . -; do not end with . or -'),
    Fd('size', 'VM size', 'choice', 'Standard_B2s', ['Standard_B1s', 'Standard_B2s', 'Standard_B2ms', 'Standard_D2s_v5', 'Standard_D4s_v5'], { editable: true, pattern: 'Standard_[A-Za-z0-9_]+', help: 'such as Standard_B2s' }),
    Fd('image', 'Image', 'choice', 'Ubuntu 24.04 LTS', Object.keys(IMAGES)),
    Fd('user', 'Admin username', 'text', 'azureuser', [], { pattern: '[a-z_][a-z0-9_-]{0,31}', help: '1-32 lowercase letters, numbers, _ -', check: s => (RESERVED_USERS.has(s.toLowerCase()) ? `${repr(s)} is reserved by Azure` : null) }),
    Fd('vnet', 'Existing VNet name', 'text', 'vnet-goose-dev', [], { pattern: String.raw`[A-Za-z0-9][A-Za-z0-9_.-]{0,62}[A-Za-z0-9_]`, help: 'VNet in the same resource group' }),
    Fd('subnet', 'Existing subnet name', 'text', 'snet-app', [], { pattern: NAME_80, help: NAME_80_HELP }),
    Fd('public_ip', 'Add a public IP', 'bool', false, [], { help: 'Leave off; use Bastion or a VPN to connect.' }),
    Fd('disk', 'OS disk type', 'choice', 'StandardSSD_LRS', ['StandardSSD_LRS', 'Premium_LRS', 'Standard_LRS']),
    TAGS];
  const SSH_KEY = new Param('adminSshPublicKey', 'SSH public key for the admin user');
  function vmArm(v) {
    const n = v.name;
    const pip = new Ref('pip', 'Microsoft.Network/publicIPAddresses', `${n}-pip`), nic = new Ref('nic', 'Microsoft.Network/networkInterfaces', `${n}-nic`);
    const out = [];
    if (v.public_ip) { const r = base(v, 'pip', pip.type, NET_API, pip.name); r.sku = { name: 'Standard' }; r.properties = { publicIPAllocationMethod: 'Static' }; out.push(r); }
    let r = base(v, 'nic', nic.type, NET_API, nic.name);
    r.properties = { ipConfigurations: [{ name: 'ipconfig1', properties: { privateIPAllocationMethod: 'Dynamic',
      subnet: { id: new Ref('subnet', 'Microsoft.Network/virtualNetworks/subnets', `${v.vnet}/${v.subnet}`, true) },
      publicIPAddress: v.public_ip ? { id: pip } : null } }] };
    out.push(r);
    const [pub, offer, sku] = IMAGES[v.image], user = new Param('adminUsername', 'Admin username', false, v.user);
    r = base(v, 'vm', 'Microsoft.Compute/virtualMachines', '2024-03-01');
    r.properties = {
      hardwareProfile: { vmSize: v.size },
      osProfile: { computerName: [...n].slice(0, 64).join(''), adminUsername: user, linuxConfiguration: { disablePasswordAuthentication: true,
        ssh: { publicKeys: [{ keyData: SSH_KEY, path: new Expr("format('/home/{0}/.ssh/authorized_keys', parameters('adminUsername'))", "'/home/${adminUsername}/.ssh/authorized_keys'") }] } } },
      storageProfile: { imageReference: { publisher: pub, offer, sku, version: 'latest' }, osDisk: { createOption: 'FromImage', managedDisk: { storageAccountType: v.disk } } },
      networkProfile: { networkInterfaces: [{ id: nic }] },
    };
    out.push(r);
    return out;
  }
  function vmTf(v) {
    const n = v.name, [pub, offer, sku] = IMAGES[v.image];
    const out = [['variable', 'admin_username', null, { type: new Raw('string'), description: 'Admin username', default: v.user }],
      ['variable', 'admin_ssh_public_key', null, { type: new Raw('string'), description: SSH_KEY.description }],
      ['data', 'azurerm_subnet', 'this', { name: v.subnet, virtual_network_name: v.vnet, resource_group_name: v.rg }]];
    if (v.public_ip) out.push(['resource', 'azurerm_public_ip', 'this', tagsLast({ ...tfCommon(v, `${n}-pip`), allocation_method: 'Static', sku: 'Standard' })]);
    out.push(['resource', 'azurerm_network_interface', 'this', tagsLast({ ...tfCommon(v, `${n}-nic`), ip_configuration: new Block({
      name: 'ipconfig1', subnet_id: new Raw('data.azurerm_subnet.this.id'), private_ip_address_allocation: 'Dynamic',
      public_ip_address_id: v.public_ip ? new Raw('azurerm_public_ip.this.id') : null }) })]);
    out.push(['resource', 'azurerm_linux_virtual_machine', 'this', tagsLast({ ...tfCommon(v), size: v.size, admin_username: new Raw('var.admin_username'),
      network_interface_ids: [new Raw('azurerm_network_interface.this.id')], disable_password_authentication: true,
      admin_ssh_key: new Block({ username: new Raw('var.admin_username'), public_key: new Raw('var.admin_ssh_public_key') }),
      os_disk: new Block({ caching: 'ReadWrite', storage_account_type: v.disk }),
      source_image_reference: new Block({ publisher: pub, offer, sku, version: 'latest' }) })]);
    return out;
  }

  // 8. App Service (Linux web app)
  const STACKS = { 'PYTHON|3.12': ['python_version', '3.12'], 'NODE|20-lts': ['node_version', '20-lts'], 'DOTNETCORE|8.0': ['dotnet_version', '8.0'] };
  const appFields = [...common('Web app name', 'app-goose-dev', '[A-Za-z0-9][A-Za-z0-9-]{0,58}[A-Za-z0-9]', '2-60 letters, numbers, -; globally unique'),
    Fd('plan_sku', 'App Service plan SKU', 'choice', 'B1', ['B1', 'B2', 'S1', 'P0v3', 'P1v3']),
    Fd('stack', 'Runtime stack', 'choice', 'PYTHON|3.12', Object.keys(STACKS)),
    Fd('always_on', 'Always on', 'bool', true),
    Fd('identity', 'System-assigned managed identity', 'bool', true),
    TAGS];
  function appArm(v) {
    const plan = new Ref('plan', 'Microsoft.Web/serverfarms', `${v.name}-plan`);
    const p = base(v, 'plan', plan.type, '2022-09-01', plan.name);
    p.sku = { name: v.plan_sku }; p.kind = 'linux'; p.properties = { reserved: true };
    const s = base(v, 'site', 'Microsoft.Web/sites', '2022-09-01');
    s.kind = 'app,linux';
    s.identity = v.identity ? { type: 'SystemAssigned' } : null;
    s.properties = { serverFarmId: plan, httpsOnly: true, siteConfig: { linuxFxVersion: v.stack, minTlsVersion: '1.2', ftpsState: 'Disabled', alwaysOn: v.always_on } };
    return [p, s];
  }
  function appTf(v) {
    const [key, ver] = STACKS[v.stack];
    return [['resource', 'azurerm_service_plan', 'this', tagsLast({ ...tfCommon(v, `${v.name}-plan`), os_type: 'Linux', sku_name: v.plan_sku })],
      ['resource', 'azurerm_linux_web_app', 'this', tagsLast({ ...tfCommon(v), service_plan_id: new Raw('azurerm_service_plan.this.id'), https_only: true,
        identity: v.identity ? new Block({ type: 'SystemAssigned' }) : null,
        site_config: new Block({ always_on: v.always_on, minimum_tls_version: '1.2', ftps_state: 'Disabled', application_stack: new Block({ [key]: ver }) }) })]];
  }

  // 9. Log Analytics + Sentinel
  const lawFields = [...common('Workspace name', 'log-goose-dev', '[A-Za-z0-9][A-Za-z0-9-]{2,61}[A-Za-z0-9]', '4-63 letters, numbers, -; start and end with a letter or number'),
    Fd('retention', 'Retention (days)', 'int', 90, [], { rng: [30, 730] }),
    Fd('cap', 'Daily cap in GB (blank = no cap)', 'int', '', [], { required: false, rng: [1, 10000] }),
    Fd('sentinel', 'Turn on Microsoft Sentinel', 'bool', true),
    TAGS];
  function lawArm(v) {
    const w = base(v, 'law', 'Microsoft.OperationalInsights/workspaces', '2022-10-01');
    w.properties = { sku: { name: 'PerGB2018' }, retentionInDays: v.retention, workspaceCapping: v.cap ? { dailyQuotaGb: v.cap } : null };
    const out = [w];
    if (v.sentinel) out.push({ sym: 'sentinel', type: 'Microsoft.SecurityInsights/onboardingStates', apiVersion: '2024-03-01', name: 'default', scope: new Ref('law', w.type, v.name), properties: {} });
    return out;
  }
  function lawTf(v) {
    const out = [['resource', 'azurerm_log_analytics_workspace', 'this', tagsLast({ ...tfCommon(v), sku: 'PerGB2018', retention_in_days: v.retention, daily_quota_gb: v.cap })]];
    if (v.sentinel) out.push(['resource', 'azurerm_sentinel_log_analytics_workspace_onboarding', 'this', { workspace_id: new Raw('azurerm_log_analytics_workspace.this.id') }]);
    return out;
  }

  // 10. Azure SQL
  const DB_SKUS = { Basic: 'Basic', S0: 'Standard', S1: 'Standard', S2: 'Standard', P1: 'Premium' };
  const RESERVED_SQL = new Set(['admin', 'administrator', 'sa', 'root', 'dbmanager', 'loginmanager', 'dbo', 'guest', 'public']);
  const sqlFields = [...common('SQL server name', 'sql-goose-dev', '[a-z0-9][a-z0-9-]{1,61}[a-z0-9]', '3-63 lowercase letters, numbers, -; globally unique'),
    Fd('db', 'Database name', 'text', 'sqldb-goose', [], { pattern: '[A-Za-z0-9_-]{1,128}', help: '1-128 letters, numbers, _ -' }),
    Fd('login', 'Admin login', 'text', 'gooseadmin', [], { pattern: '[A-Za-z][A-Za-z0-9_]{0,127}', help: 'start with a letter; letters, numbers, _', check: s => (RESERVED_SQL.has(s.toLowerCase()) ? `${repr(s)} is reserved` : null) }),
    Fd('db_sku', 'Database SKU', 'choice', 'S0', Object.keys(DB_SKUS)),
    Fd('public_network', 'Allow public network access', 'bool', false, [], { help: 'Off = reach it through a private endpoint only.' }),
    TAGS];
  const SQL_PW = new Param('sqlAdminPassword', 'SQL admin password', true);
  function sqlArm(v) {
    const srv = new Ref('sql', 'Microsoft.Sql/servers', v.name);
    const s = base(v, 'sql', srv.type, '2021-11-01');
    s.properties = { administratorLogin: v.login, administratorLoginPassword: SQL_PW, version: '12.0', minimalTlsVersion: '1.2', publicNetworkAccess: v.public_network ? 'Enabled' : 'Disabled' };
    const d = base(v, 'db', 'Microsoft.Sql/servers/databases', '2021-11-01', v.db);
    d.parent = srv;
    d.sku = { name: v.db_sku, tier: DB_SKUS[v.db_sku] };
    return [s, d];
  }
  const sqlTf = v => [
    ['variable', 'sql_admin_password', null, { type: new Raw('string'), sensitive: true, description: SQL_PW.description }],
    ['resource', 'azurerm_mssql_server', 'this', tagsLast({ ...tfCommon(v), version: '12.0', administrator_login: v.login,
      administrator_login_password: new Raw('var.sql_admin_password'), minimum_tls_version: '1.2', public_network_access_enabled: v.public_network })],
    ['resource', 'azurerm_mssql_database', 'this', tagsLast({ name: v.db, server_id: new Raw('azurerm_mssql_server.this.id'), sku_name: v.db_sku, tags: tagMap(v) })]];

  // 11. Sentinel scheduled analytics rule
  const TACTICS = ['Reconnaissance', 'ResourceDevelopment', 'InitialAccess', 'Execution', 'Persistence', 'PrivilegeEscalation', 'DefenseEvasion', 'CredentialAccess',
    'Discovery', 'LateralMovement', 'Collection', 'Exfiltration', 'CommandAndControl', 'Impact'];
  const ENTITIES = { // entity type -> identifiers that Sentinel accepts for it
    Account: ['Name', 'FullName', 'NTDomain', 'DnsDomain', 'UPNSuffix', 'Sid', 'AadTenantId', 'AadUserId', 'PUID', 'IsDomainJoined', 'DisplayName', 'ObjectGuid', 'CloudAppAccountId'],
    Host: ['DnsDomain', 'NTDomain', 'HostName', 'FullName', 'NetBiosName', 'AzureID', 'OMSAgentID', 'OSFamily', 'OSVersion', 'IsDomainJoined'],
    IP: ['Address'], URL: ['Url'], DNS: ['DomainName'], AzureResource: ['ResourceId'], File: ['Directory', 'Name'], FileHash: ['Algorithm', 'Value'],
    Process: ['ProcessId', 'CommandLine', 'ElevationToken', 'CreationTimeUtc'], CloudApplication: ['AppId', 'Name', 'InstanceName'],
    RegistryKey: ['Hive', 'Key'], RegistryValue: ['Name', 'Value', 'ValueType'], SecurityGroup: ['DistinguishedName', 'SID', 'ObjectGuid'],
    Mailbox: ['MailboxPrimaryAddress', 'DisplayName', 'Upn', 'ExternalDirectoryObjectId', 'RiskLevel'],
  };
  const DURATIONS = ['PT5M', 'PT15M', 'PT30M', 'PT1H', 'PT5H', 'PT12H', 'P1D', 'P7D', 'P14D'];
  const SAMPLE_KQL = 'SigninLogs\n| where ResultType != "0"\n| summarize FailedAttempts = count() by UserPrincipalName, IPAddress\n| where FailedAttempts > 10';
  function minutes(s) {
    const m = /^(?:PT([0-9]{1,5})([MH])|P([0-9]{1,2})D)$/.exec(s);
    if (!m) return null;
    return m[1] ? +m[1] * (m[2] === 'H' ? 60 : 1) : +m[3] * 1440;
  }
  const duration = (lo, hi, hiText) => s => {
    const n = minutes(s);
    if (n === null) return `${repr(s)} must be an ISO 8601 duration such as PT5M, PT1H or P1D`;
    return lo <= n && n <= hi ? null : `${repr(s)} must be 5 minutes to ${hiText}`;
  };
  function entityCheck(line) {
    const m = /^([A-Za-z]+):([A-Za-z]+)=([A-Za-z_][A-Za-z0-9_]{0,127})$/.exec(line);
    if (!m) return `${repr(line)} must be Type:Identifier=Column, such as Account:FullName=UserPrincipalName`;
    if (!Object.hasOwn(ENTITIES, m[1])) return `${repr(m[1])} is not an entity type (${Object.keys(ENTITIES).join(', ')})`;
    if (!ENTITIES[m[1]].includes(m[2])) return `${m[1]} has no identifier ${repr(m[2])} (use ${ENTITIES[m[1]].join(', ')})`;
    return null;
  }
  function entityMap(v) { // group 'Type:Identifier=Column' lines by entity type, keep order
    const out = new Map();
    for (const line of v.entities) {
      const i = line.indexOf(':'), typ = line.slice(0, i), rest = line.slice(i + 1), j = rest.indexOf('=');
      if (!out.has(typ)) out.set(typ, []);
      out.get(typ).push([rest.slice(0, j), rest.slice(j + 1)]);
    }
    return out;
  }
  function sentinelCheck(v) {
    const errors = [], ents = entityMap(v);
    if (ents.size > 10) errors.push('Entity mappings: Sentinel allows at most 10 entity types');
    for (const [t, ids] of ents) if (ids.length > 3) errors.push(`Entity mappings: ${t} has more than 3 identifiers`);
    for (const [t, ids] of ents) { const ks = ids.map(([i]) => i); for (const i of new Set(ks.filter(x => ks.filter(y => y === x).length > 1))) errors.push(`Entity mappings: ${t}:${i} is used twice`); }
    return errors;
  }
  const maxLen = (n, text) => s => (cp(s) > n ? `must be ${n} characters or fewer` : null);
  const ruleFields = [
    Fd('workspace', 'Existing Log Analytics workspace (with Sentinel on)', 'text', 'log-goose-dev', [], { pattern: '[A-Za-z0-9][A-Za-z0-9-]{2,61}[A-Za-z0-9]', help: '4-63 letters, numbers, -' }),
    Fd('rg', 'Workspace resource group', 'text', 'rg-goose-dev', [], { pattern: RG_PAT, help: RG_HELP }),
    Fd('name', 'Rule name', 'text', 'Many failed sign-ins from one IP', [], { pattern: String.raw`[A-Za-z0-9][A-Za-z0-9 _.,()\[\]:'-]{0,255}`, help: "1-256 letters, numbers, spaces and _ . , ( ) [ ] : ' -" }),
    Fd('description', 'Description', 'text', 'More than 10 failed Entra ID sign-ins for one user and IP.', [], { required: false, check: maxLen(5000) }),
    Fd('severity', 'Severity', 'choice', 'Medium', ['High', 'Medium', 'Low', 'Informational']),
    Fd('query', 'KQL query', 'code', SAMPLE_KQL, [], { check: maxLen(10000), help: 'Columns used in entity mappings must be in the query output.' }),
    Fd('frequency', 'Run query every', 'choice', 'PT1H', DURATIONS, { editable: true, check: duration(5, 20160, '14 days'), help: 'ISO 8601: PT5M = 5 minutes, PT1H = 1 hour, P1D = 1 day' }),
    Fd('period', 'Look up data from the last', 'choice', 'PT1H', DURATIONS, { editable: true, check: duration(5, 20160, '14 days') }),
    Fd('operator', 'Alert when result count is', 'choice', 'GreaterThan', ['GreaterThan', 'LessThan', 'Equal', 'NotEqual']),
    Fd('threshold', 'Threshold', 'int', 0, [], { rng: [0, 10000] }),
    Fd('tactics', 'MITRE ATT&CK tactics', 'multi', ['CredentialAccess'], TACTICS, { required: false }),
    Fd('techniques', 'MITRE techniques (one per line, such as T1110)', 'lines', 'T1110', [], { required: false, check: s => (/^T[0-9]{4}$/.test(s) ? null : `${repr(s)} must be like T1110`) }),
    Fd('entities', 'Entity mappings (Type:Identifier=Column, one per line)', 'lines', 'Account:FullName=UserPrincipalName\nIP:Address=IPAddress', [], { required: false, check: entityCheck }),
    Fd('per_row', 'One alert per result row', 'bool', false, [], { help: 'Off = one alert for all results of a run.' }),
    Fd('incident', 'Create incidents', 'bool', true),
    Fd('grouping', 'Group related alerts into one incident', 'bool', false, [], { help: 'Groups alerts with the same entities within the look-up period.' }),
    Fd('suppress', 'Stop the query after an alert', 'bool', false),
    Fd('suppress_for', 'Stop for', 'choice', 'PT5H', DURATIONS.slice(0, 7), { editable: true, check: duration(5, 1440, '24 hours') }),
    Fd('enabled', 'Rule enabled', 'bool', true),
  ];
  // Stable rule ID: the same workspace and rule name always give the same ID, so a redeploy updates the rule. Azure names ignore case.
  const ruleId = v => uuid5url(`goose-iac/${v.rg.toLowerCase()}/${v.workspace.toLowerCase()}/${v.name}`);
  function sentinelArm(v) {
    const law = new Ref('law', 'Microsoft.OperationalInsights/workspaces', v.workspace, true), ents = entityMap(v);
    return [{ sym: 'law', type: law.type, apiVersion: '2022-10-01', name: law.name, existing: true },
      { sym: 'rule', type: 'Microsoft.SecurityInsights/alertRules', apiVersion: '2024-03-01', name: ruleId(v), scope: law, kind: 'Scheduled', properties: {
        displayName: v.name, description: v.description, severity: v.severity, enabled: v.enabled, query: new Multiline(v.query),
        queryFrequency: v.frequency, queryPeriod: v.period, triggerOperator: v.operator, triggerThreshold: v.threshold,
        suppressionEnabled: v.suppress, suppressionDuration: v.suppress_for,
        tactics: v.tactics.length ? v.tactics : null, techniques: v.techniques.length ? v.techniques : null,
        entityMappings: ents.size ? [...ents].map(([t, ids]) => ({ entityType: t, fieldMappings: ids.map(([i, c]) => ({ identifier: i, columnName: c })) })) : null,
        eventGroupingSettings: { aggregationKind: v.per_row ? 'AlertPerResult' : 'SingleAlert' },
        incidentConfiguration: { createIncident: v.incident, groupingConfiguration: { enabled: v.grouping, reopenClosedIncident: false, lookbackDuration: v.period, matchingMethod: 'AllEntities' } },
      } }];
  }
  function sentinelTf(v) {
    const ents = entityMap(v);
    return [['data', 'azurerm_log_analytics_workspace', 'this', { name: v.workspace, resource_group_name: v.rg }],
      ['resource', 'azurerm_sentinel_alert_rule_scheduled', 'this', {
        name: ruleId(v), log_analytics_workspace_id: new Raw('data.azurerm_log_analytics_workspace.this.id'),
        display_name: v.name, description: v.description, severity: v.severity, enabled: v.enabled, query: new Multiline(v.query),
        query_frequency: v.frequency, query_period: v.period, trigger_operator: v.operator, trigger_threshold: v.threshold,
        suppression_enabled: v.suppress, suppression_duration: v.suppress_for,
        tactics: v.tactics.length ? v.tactics : null, techniques: v.techniques.length ? v.techniques : null,
        event_grouping: new Block({ aggregation_method: v.per_row ? 'AlertPerResult' : 'SingleAlert' }),
        incident: new Block({ create_incident_enabled: v.incident, grouping: new Block({ enabled: v.grouping, lookback_duration: v.period, reopen_closed_incidents: false, entity_matching_method: 'AllEntities' }) }),
        entity_mapping: ents.size ? [...ents].map(([t, ids]) => new Block({ entity_type: t, field_mapping: ids.map(([i, c]) => new Block({ identifier: i, column_name: c })) })) : null,
      }]];
  }

  // 12-15. Azure Monitor: action group and alert rules
  const ALERT_NAME = String.raw`[A-Za-z0-9]([A-Za-z0-9 _.()-]{0,258}[A-Za-z0-9_)])?`, ALERT_NAME_HELP = '1-260 letters, numbers, spaces and _ . ( ) -';
  const AG_TYPE = 'Microsoft.Insights/actionGroups', SEVERITIES = ['0', '1', '2', '3', '4'], SEV_HELP = '0 = Critical, 1 = Error, 2 = Warning, 3 = Informational, 4 = Verbose';
  const OPERATORS = ['GreaterThan', 'GreaterThanOrEqual', 'LessThan', 'LessThanOrEqual', 'Equal'];
  // Terraform expression for the ID of an existing resource in this subscription. User values go through q().
  const tfId = (typ, rg, name) => new Raw(`format("/subscriptions/%s/resourceGroups/%s/providers/%s/%s", data.azurerm_client_config.current.subscription_id, ${q(rg)}, ${q(typ)}, ${q(name)})`);
  const TF_CLIENT = ['data', 'azurerm_client_config', 'current', {}];
  const number = s => (/^-?[0-9]{1,12}$/.test(s) ? parseInt(s, 10) : new Expr(`json('${s}')`, `json('${s}')`)); // Bicep has no decimal literals
  const NUMBER_PAT = String.raw`-?(0|[1-9][0-9]{0,11})(\.[0-9]{1,6})?`; // no leading zeros: strict JSON rejects them
  const noAgWarning = v => (v.action_group ? null : 'no action group, so this alert notifies nobody.');
  const ACTION_GROUP = Fd('action_group', 'Existing action group name (same resource group, optional)', 'text', '', [], { required: false, pattern: '[A-Za-z0-9][A-Za-z0-9_.-]{0,259}', help: 'Blank = the alert fires with no notification.' });
  const agRef = v => (v.action_group ? new Ref('ag', AG_TYPE, v.action_group, true) : null);
  const windowCheck = v => (minutes(v.window) < minutes(v.frequency) ? ['Look-back window must be the same as or longer than the check frequency'] : []);

  // 12. Action group
  const EMAIL = String.raw`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`;
  const agFields = [
    Fd('name', 'Action group name', 'text', 'ag-goose-secops', [], { pattern: '[A-Za-z0-9][A-Za-z0-9_.-]{0,259}', help: '1-260 letters, numbers, _ . -' }),
    Fd('rg', 'Resource group', 'text', 'rg-goose-dev', [], { pattern: RG_PAT, help: RG_HELP }),
    Fd('short', 'Short name (in SMS and email)', 'text', 'GooseSecOps', [], { pattern: '[A-Za-z0-9 _-]{1,12}', help: '1-12 letters, numbers, spaces, _ -' }),
    Fd('emails', 'Email receivers (one address per line)', 'lines', 'secops@example.com', [], { help: 'Replace the example address with a team mailbox. Do not use personal addresses in a shared repo.',
      check: s => (full(EMAIL, s) ? null : `${repr(s)} is not an email address`) }),
    TAGS];
  const receivers = v => v.emails.map((e, i) => [`email${i + 1}`, e]);
  function agArm(v) {
    const r = base({ ...v, location: 'Global' }, 'ag', AG_TYPE, '2023-01-01');
    r.properties = { groupShortName: v.short, enabled: true, emailReceivers: receivers(v).map(([n, e]) => ({ name: n, emailAddress: e, useCommonAlertSchema: true })) };
    return [r];
  }
  const agTf = v => [['resource', 'azurerm_monitor_action_group', 'this', tagsLast({ name: v.name, resource_group_name: v.rg, short_name: v.short,
    email_receiver: receivers(v).map(([n, e]) => new Block({ name: n, email_address: e, use_common_alert_schema: true })), tags: tagMap(v) })]];
  function agCheck(v) {
    const low = v.emails.map(e => e.toLowerCase());
    return [...dupNames(low).map(e => `Email receivers: ${e} is in the list more than once`), ...(v.emails.length > 1000 ? ['Email receivers: Azure allows at most 1000'] : [])];
  }

  // 13. Metric alert
  const METRIC_TARGETS = { // resource type -> common metrics
    'Microsoft.Compute/virtualMachines': ['Percentage CPU', 'Available Memory Bytes', 'Network In Total'],
    'Microsoft.Storage/storageAccounts': ['Availability', 'Transactions', 'UsedCapacity'],
    'Microsoft.KeyVault/vaults': ['Availability', 'ServiceApiHit', 'ServiceApiLatency'],
    'Microsoft.Web/sites': ['Http5xx', 'Http4xx', 'HttpResponseTime'],
    'Microsoft.Network/publicIPAddresses': ['IfUnderDDoSAttack', 'PacketsInDDoS', 'VipAvailability'],
  };
  const METRIC_FREQ = ['PT1M', 'PT5M', 'PT15M', 'PT30M', 'PT1H'], METRIC_WINDOW = ['PT1M', 'PT5M', 'PT15M', 'PT30M', 'PT1H', 'PT6H', 'PT12H', 'P1D'];
  const metricFields = [
    Fd('name', 'Alert rule name', 'text', 'High CPU on vm-goose-dev', [], { pattern: ALERT_NAME, help: ALERT_NAME_HELP }),
    Fd('rg', 'Resource group (alert rule and action group)', 'text', 'rg-goose-dev', [], { pattern: RG_PAT, help: RG_HELP }),
    Fd('description', 'Description', 'text', 'CPU above 90% for 15 minutes.', [], { required: false, check: maxLen(2048) }),
    Fd('severity', 'Severity', 'choice', '2', SEVERITIES, { help: SEV_HELP }),
    Fd('target_type', 'Target resource type', 'choice', 'Microsoft.Compute/virtualMachines', Object.keys(METRIC_TARGETS)),
    Fd('target', 'Existing target resource name', 'text', 'vm-goose-dev', [], { pattern: '[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', help: '1-80 letters, numbers, _ . -' }),
    Fd('target_rg', 'Target resource group', 'text', 'rg-goose-dev', [], { pattern: RG_PAT, help: RG_HELP }),
    Fd('metric', 'Metric name', 'choice', 'Percentage CPU', [...new Set(Object.values(METRIC_TARGETS).flat())], { editable: true, pattern: '[A-Za-z0-9][A-Za-z0-9 _./-]{0,99}', help: 'As Azure Monitor shows it, such as Percentage CPU' }),
    Fd('aggregation', 'Aggregation', 'choice', 'Average', ['Average', 'Minimum', 'Maximum', 'Total', 'Count']),
    Fd('operator', 'Operator', 'choice', 'GreaterThan', OPERATORS.slice(0, 4)),
    Fd('threshold', 'Threshold', 'text', '90', [], { pattern: NUMBER_PAT, help: 'a number, such as 90 or 99.9' }),
    Fd('frequency', 'Check every', 'choice', 'PT5M', METRIC_FREQ),
    Fd('window', 'Look-back window', 'choice', 'PT15M', METRIC_WINDOW),
    ACTION_GROUP,
    Fd('auto_resolve', 'Resolve the alert automatically', 'bool', true),
    Fd('enabled', 'Rule enabled', 'bool', true),
    TAGS];
  function metricArm(v) {
    const target = new Ref('target', v.target_type, v.target, true, v.target_rg), ag = agRef(v);
    const r = base({ ...v, location: 'global' }, 'alert', 'Microsoft.Insights/metricAlerts', '2018-03-01');
    r.properties = { description: v.description, severity: +v.severity, enabled: v.enabled, scopes: [target], evaluationFrequency: v.frequency, windowSize: v.window,
      criteria: { 'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria', allOf: [{ name: 'Metric1', criterionType: 'StaticThresholdCriterion',
        metricNamespace: v.target_type, metricName: v.metric, operator: v.operator, threshold: number(v.threshold), timeAggregation: v.aggregation }] },
      autoMitigate: v.auto_resolve, actions: ag ? [{ actionGroupId: ag }] : null };
    return [r];
  }
  const metricTf = v => [TF_CLIENT, ['resource', 'azurerm_monitor_metric_alert', 'this', tagsLast({ name: v.name, resource_group_name: v.rg,
    scopes: [tfId(v.target_type, v.target_rg, v.target)], description: v.description, severity: +v.severity, enabled: v.enabled,
    frequency: v.frequency, window_size: v.window, auto_mitigate: v.auto_resolve,
    criteria: new Block({ metric_namespace: v.target_type, metric_name: v.metric, aggregation: v.aggregation, operator: v.operator, threshold: new Raw(v.threshold) }),
    action: v.action_group ? new Block({ action_group_id: tfId(AG_TYPE, v.rg, v.action_group) }) : null, tags: tagMap(v) })]];

  // 14. Log search alert (KQL)
  const LOG_FREQ = ['PT1M', 'PT5M', 'PT10M', 'PT15M', 'PT30M', 'PT45M', 'PT1H', 'PT2H', 'PT3H', 'PT4H', 'PT5H', 'PT6H', 'P1D'];
  const LOG_WINDOW = ['PT5M', 'PT10M', 'PT15M', 'PT30M', 'PT45M', 'PT1H', 'PT2H', 'PT3H', 'PT4H', 'PT5H', 'PT6H', 'P1D', 'P2D'];
  const LOG_KQL = 'AzureActivity\n| where OperationNameValue =~ "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"\n| where ActivityStatusValue == "Success"';
  const logFields = [
    Fd('name', 'Alert rule name', 'text', 'Role assignment created', [], { pattern: ALERT_NAME, help: ALERT_NAME_HELP }),
    Fd('rg', 'Resource group (alert rule and action group)', 'text', 'rg-goose-dev', [], { pattern: RG_PAT, help: RG_HELP }),
    Fd('location', 'Location (same as the workspace)', 'choice', 'eastus', LOCATIONS, { editable: true, pattern: '[a-z0-9]+', help: 'Azure region short name, such as eastus' }),
    Fd('description', 'Description', 'text', 'A new Azure role assignment was created.', [], { required: false, check: maxLen(2048) }),
    Fd('severity', 'Severity', 'choice', '2', SEVERITIES, { help: SEV_HELP }),
    Fd('workspace', 'Existing Log Analytics workspace', 'text', 'log-goose-dev', [], { pattern: '[A-Za-z0-9][A-Za-z0-9-]{2,61}[A-Za-z0-9]', help: '4-63 letters, numbers, -' }),
    Fd('workspace_rg', 'Workspace resource group', 'text', 'rg-goose-dev', [], { pattern: RG_PAT, help: RG_HELP }),
    Fd('query', 'KQL query', 'code', LOG_KQL, [], { check: maxLen(10000), help: 'The alert counts the result rows.' }),
    Fd('operator', 'Alert when row count is', 'choice', 'GreaterThan', OPERATORS),
    Fd('threshold', 'Threshold', 'int', 0, [], { rng: [0, 1000000] }),
    Fd('frequency', 'Check every', 'choice', 'PT5M', LOG_FREQ),
    Fd('window', 'Look-back window', 'choice', 'PT5M', LOG_WINDOW),
    ACTION_GROUP,
    Fd('auto_resolve', 'Resolve the alert automatically', 'bool', false),
    Fd('enabled', 'Rule enabled', 'bool', true),
    TAGS];
  function logArm(v) {
    const ws = new Ref('ws', 'Microsoft.OperationalInsights/workspaces', v.workspace, true, v.workspace_rg), ag = agRef(v);
    const r = base(v, 'alert', 'Microsoft.Insights/scheduledQueryRules', '2023-12-01');
    r.kind = 'LogAlert';
    r.properties = { displayName: v.name, description: v.description, severity: +v.severity, enabled: v.enabled, scopes: [ws], evaluationFrequency: v.frequency, windowSize: v.window,
      criteria: { allOf: [{ query: new Multiline(v.query), timeAggregation: 'Count', operator: v.operator, threshold: v.threshold, failingPeriods: { numberOfEvaluationPeriods: 1, minFailingPeriodsToAlert: 1 } }] },
      autoMitigate: v.auto_resolve, actions: ag ? { actionGroups: [ag] } : null };
    return [r];
  }
  const logTf = v => [TF_CLIENT, ['resource', 'azurerm_monitor_scheduled_query_rules_alert_v2', 'this', tagsLast({ ...tfCommon(v), display_name: v.name, description: v.description,
    severity: +v.severity, enabled: v.enabled, scopes: [tfId('Microsoft.OperationalInsights/workspaces', v.workspace_rg, v.workspace)],
    evaluation_frequency: v.frequency, window_duration: v.window, auto_mitigation_enabled: v.auto_resolve,
    criteria: new Block({ query: new Multiline(v.query), time_aggregation_method: 'Count', operator: v.operator, threshold: v.threshold,
      failing_periods: new Block({ minimum_failing_periods_to_trigger_alert: 1, number_of_evaluation_periods: 1 }) }),
    action: v.action_group ? new Block({ action_groups: [tfId(AG_TYPE, v.rg, v.action_group)] }) : null })]];

  // 15. Activity log alert
  const OPERATIONS = ['Microsoft.Authorization/roleAssignments/write', 'Microsoft.Authorization/roleAssignments/delete', 'Microsoft.Authorization/policyAssignments/delete',
    'Microsoft.Network/networkSecurityGroups/securityRules/write', 'Microsoft.Network/networkSecurityGroups/securityRules/delete',
    'Microsoft.Network/networkSecurityGroups/write', 'Microsoft.Network/networkSecurityGroups/delete', 'Microsoft.KeyVault/vaults/delete', 'Microsoft.KeyVault/vaults/write',
    'Microsoft.Storage/storageAccounts/listKeys/action', 'Microsoft.Sql/servers/firewallRules/write', 'Microsoft.Security/securityContacts/delete'];
  const activityFields = [
    Fd('name', 'Alert rule name', 'text', 'NSG rule changed', [], { pattern: ALERT_NAME, help: ALERT_NAME_HELP }),
    Fd('rg', 'Resource group (alert rule and action group)', 'text', 'rg-goose-dev', [], { pattern: RG_PAT, help: RG_HELP }),
    Fd('description', 'Description', 'text', 'Someone created or changed an NSG security rule.', [], { required: false, check: maxLen(2048) }),
    Fd('operation', 'Operation', 'choice', OPERATIONS[3], OPERATIONS, { editable: true, pattern: String.raw`Microsoft\.[A-Za-z]+(/[A-Za-z]+){1,6}`, help: 'Resource provider operation, such as Microsoft.Network/networkSecurityGroups/securityRules/write' }),
    Fd('only_rg', 'Only in this resource group (blank = whole subscription)', 'text', '', [], { required: false, pattern: RG_PAT, help: RG_HELP }),
    Fd('succeeded', 'Only successful operations', 'bool', true),
    ACTION_GROUP,
    Fd('enabled', 'Rule enabled', 'bool', true),
    TAGS];
  function activityArm(v) {
    const ag = agRef(v), cond = [{ field: 'category', equals: 'Administrative' }, { field: 'operationName', equals: v.operation }];
    if (v.only_rg) cond.push({ field: 'resourceGroup', equals: v.only_rg });
    if (v.succeeded) cond.push({ field: 'status', equals: 'Succeeded' });
    const r = base({ ...v, location: 'Global' }, 'alert', 'Microsoft.Insights/activityLogAlerts', '2020-10-01');
    r.properties = { description: v.description, enabled: v.enabled, scopes: [new Expr('subscription().id', 'subscription().id')], condition: { allOf: cond },
      actions: { actionGroups: ag ? [{ actionGroupId: ag }] : [] } };
    return [r];
  }
  const activityTf = v => [TF_CLIENT, ['resource', 'azurerm_monitor_activity_log_alert', 'this', tagsLast({ name: v.name, resource_group_name: v.rg, location: 'global',
    scopes: [new Raw('format("/subscriptions/%s", data.azurerm_client_config.current.subscription_id)')], description: v.description, enabled: v.enabled,
    criteria: new Block({ category: 'Administrative', operation_name: v.operation, resource_group: v.only_rg, status: v.succeeded ? 'Succeeded' : null }),
    action: v.action_group ? new Block({ action_group_id: tfId(AG_TYPE, v.rg, v.action_group) }) : null, tags: tagMap(v) })]];

  // ---------------------------------------------------------------- 16-25. Networking (Pocket Cloud additions, not in goose iac.py)
  // These build the items that the packet tracer simulates. Child resources of a VNet use an existing VNet by name.
  const VNET_PAT = String.raw`[A-Za-z0-9][A-Za-z0-9_.-]{0,62}[A-Za-z0-9_]`;
  const VNET_FIELD = Fd('vnet', 'Existing VNet name', 'text', 'vnet-goose-dev', [], { pattern: VNET_PAT, help: 'VNet in the same resource group' });
  const SUBNET_FIELD = (def, help = NAME_80_HELP) => Fd('subnet', 'Existing subnet name', 'text', def, [], { pattern: NAME_80, help });
  const VNET_TYPE = 'Microsoft.Network/virtualNetworks', SUBNET_TYPE = 'Microsoft.Network/virtualNetworks/subnets';
  const vnetRef = (v, sym = 'vnet', name = v.vnet) => new Ref(sym, VNET_TYPE, name, true);
  const subnetRef = (v, name) => new Ref('subnet', SUBNET_TYPE, `${v.vnet}/${name}`, true);
  const existingVnet = (sym, name) => ({ sym, type: VNET_TYPE, apiVersion: NET_API, name, existing: true });
  const tfSubnet = (v, name, label = 'this') => ['data', 'azurerm_subnet', label, { name, virtual_network_name: v.vnet, resource_group_name: v.rg }];
  const tfVnet = (v, name, label = 'this') => ['data', 'azurerm_virtual_network', label, { name, resource_group_name: v.rg }];
  const optName = (key, label) => Fd(key, label, 'text', '', [], { required: false, pattern: NAME_80, help: NAME_80_HELP });
  const pipOf = (v, name, sym = 'pip') => { const r = base(v, sym, 'Microsoft.Network/publicIPAddresses', NET_API, name); r.sku = { name: 'Standard' }; r.properties = { publicIPAllocationMethod: 'Static' }; return r; };
  const pipRef = (name, sym = 'pip') => new Ref(sym, 'Microsoft.Network/publicIPAddresses', name);
  const tfPip = (v, name, label = 'this') => ['resource', 'azurerm_public_ip', label, tagsLast({ ...tfCommon(v, name), allocation_method: 'Static', sku: 'Standard' })];
  const prefixCheck = s => { const e = cidrCheck(s); return e || (net4(s).len > 29 ? `${repr(s)}: Azure subnets must be /29 or larger` : null); };
  const portField = (key, label, def) => Fd(key, label, 'int', def, [], { rng: [1, 65535] });
  const addrCheck = s => (s === '*' || full('[0-9./]+', s) ? (s === '*' ? null : (s.includes('/') ? cidrCheck : ipCheck)(s)) : `${repr(s)} must be *, an IP address or a CIDR`);
  const portsCheck = s => {
    const ps = (s.match(/[0-9]+/g) || []).map(Number);
    return full(String.raw`\*|[0-9]{1,5}(-[0-9]{1,5})?`, s) && !ps.some(p => p > 65535) && !(ps.length === 2 && ps[1] < ps[0]) ? null : `${repr(s)} must be *, a port (443) or a low-high range (8000-8080)`;
  };
  const dupes = (lines, at, what) => dupNames(lines.map(l => strip(l.split(',')[at] ?? '').toLowerCase())).map(n => `${what} ${n} is used more than once`);

  // 16. Subnet in an existing VNet
  const SERVICE_ENDPOINTS = ['Microsoft.Storage', 'Microsoft.Sql', 'Microsoft.KeyVault', 'Microsoft.Web'];
  const subnetFields = [
    Fd('name', 'Subnet name', 'text', 'snet-app', [], { pattern: NAME_80, help: NAME_80_HELP + '. Some services need an exact name, such as AzureFirewallSubnet.' }),
    Fd('rg', 'Resource group', 'text', 'rg-goose-dev', [], { pattern: RG_PAT, help: RG_HELP }),
    VNET_FIELD,
    Fd('prefix', 'Address prefix', 'text', '10.0.1.0/24', [], { check: prefixCheck, help: 'A CIDR inside the VNet address space, /29 or larger' }),
    optName('nsg', 'Existing NSG name (optional)'),
    optName('route_table', 'Existing route table name (optional)'),
    optName('nat_gateway', 'Existing NAT gateway name (optional)'),
    Fd('service_endpoints', 'Service endpoints', 'multi', [], SERVICE_ENDPOINTS, { required: false }),
    Fd('private_subnet', 'Private subnet (no default outbound access)', 'bool', true, [], { help: 'On = VMs need a NAT gateway, a public IP or a firewall to reach the internet.' }),
  ];
  const subnetArm = v => [existingVnet('vnet', v.vnet), { sym: 'subnet', type: SUBNET_TYPE, apiVersion: NET_API, name: v.name, parent: vnetRef(v), properties: {
    addressPrefix: v.prefix,
    networkSecurityGroup: v.nsg ? { id: new Ref('nsg', 'Microsoft.Network/networkSecurityGroups', v.nsg, true) } : null,
    routeTable: v.route_table ? { id: new Ref('rt', 'Microsoft.Network/routeTables', v.route_table, true) } : null,
    natGateway: v.nat_gateway ? { id: new Ref('nat', 'Microsoft.Network/natGateways', v.nat_gateway, true) } : null,
    serviceEndpoints: v.service_endpoints.length ? v.service_endpoints.map(service => ({ service })) : null,
    defaultOutboundAccess: !v.private_subnet,
  } }];
  function subnetTf(v) {
    const out = [['resource', 'azurerm_subnet', 'this', { name: v.name, resource_group_name: v.rg, virtual_network_name: v.vnet, address_prefixes: [v.prefix],
      service_endpoints: v.service_endpoints.length ? v.service_endpoints : null, default_outbound_access_enabled: !v.private_subnet }]];
    for (const [key, data, assoc, attr] of [['nsg', 'azurerm_network_security_group', 'azurerm_subnet_network_security_group_association', 'network_security_group_id'],
      ['route_table', 'azurerm_route_table', 'azurerm_subnet_route_table_association', 'route_table_id'], ['nat_gateway', 'azurerm_nat_gateway', 'azurerm_subnet_nat_gateway_association', 'nat_gateway_id']]) {
      if (!v[key]) continue;
      out.push(['data', data, 'this', { name: v[key], resource_group_name: v.rg }], ['resource', assoc, 'this', { subnet_id: new Raw('azurerm_subnet.this.id'), [attr]: new Raw(`data.${data}.this.id`) }]);
    }
    return out;
  }

  // 17. Route table (UDRs)
  const NEXT_HOPS = ['VirtualAppliance', 'VirtualNetworkGateway', 'VnetLocal', 'Internet', 'None'];
  const ROUTE_HELP = 'name,prefix,next hop type[,next hop IP]';
  function routeCheck(line) {
    const p = line.split(',').map(strip);
    if (p.length < 3 || p.length > 4) return `${repr(line)} needs 3 or 4 comma-separated values: ${ROUTE_HELP}`;
    const [name, prefix, hop, ip] = p;
    if (!full(NAME_80, name)) return `route name ${repr(name)}: ${NAME_80_HELP}`;
    const e = cidrCheck(prefix);
    if (e) return `route ${name}: ${e}`;
    if (!NEXT_HOPS.includes(hop)) return `route ${name}: next hop type must be one of ${NEXT_HOPS.join(', ')}`;
    if (hop === 'VirtualAppliance') return ip ? (ipCheck(ip) ? `route ${name}: ${ipCheck(ip)}` : null) : `route ${name}: VirtualAppliance needs a next hop IP`;
    return ip ? `route ${name}: only VirtualAppliance takes a next hop IP` : null;
  }
  const routes = v => v.routes.map(l => l.split(',').map(strip));
  const rtFields = [...common('Route table name', 'rt-goose-dev', NAME_80, NAME_80_HELP),
    Fd('propagate', 'Propagate gateway (BGP) routes', 'bool', true, [], { help: 'Off = routes from a VPN or ExpressRoute gateway are not used in the subnets.' }),
    Fd('routes', `Routes (${ROUTE_HELP})`, 'lines', 'to-firewall,0.0.0.0/0,VirtualAppliance,10.0.1.4', [], { required: false, check: routeCheck }),
    TAGS];
  const rtCheck = v => [...dupes(v.routes, 0, 'Route name'), ...dupes(v.routes, 1, 'Prefix')];
  function rtArm(v) {
    const r = base(v, 'rt', 'Microsoft.Network/routeTables', NET_API);
    r.properties = { disableBgpRoutePropagation: !v.propagate, routes: routes(v).map(([name, prefix, hop, ip]) => ({ name, properties: { addressPrefix: prefix, nextHopType: hop, nextHopIpAddress: ip || null } })) };
    return [r];
  }
  const rtTf = v => [['resource', 'azurerm_route_table', 'this', tagsLast({ ...tfCommon(v), bgp_route_propagation_enabled: v.propagate,
    route: routes(v).length ? routes(v).map(([name, prefix, hop, ip]) => new Block({ name, address_prefix: prefix, next_hop_type: hop, next_hop_in_ip_address: ip || null })) : null })]];

  // 18. NAT gateway
  const natFields = [...common('NAT gateway name', 'ng-goose-dev', NAME_80, NAME_80_HELP),
    Fd('idle', 'Idle timeout (minutes)', 'int', 4, [], { rng: [4, 120] }),
    TAGS];
  function natArm(v) {
    const r = base(v, 'nat', 'Microsoft.Network/natGateways', NET_API);
    r.sku = { name: 'Standard' };
    r.properties = { idleTimeoutInMinutes: v.idle, publicIpAddresses: [{ id: pipRef(`${v.name}-pip`) }] };
    return [pipOf(v, `${v.name}-pip`), r];
  }
  const natTf = v => [tfPip(v, `${v.name}-pip`),
    ['resource', 'azurerm_nat_gateway', 'this', tagsLast({ ...tfCommon(v), sku_name: 'Standard', idle_timeout_in_minutes: v.idle })],
    ['resource', 'azurerm_nat_gateway_public_ip_association', 'this', { nat_gateway_id: new Raw('azurerm_nat_gateway.this.id'), public_ip_address_id: new Raw('azurerm_public_ip.this.id') }]];

  // 19. VNet peering (both VNets in the same resource group)
  const peeringFields = [
    Fd('rg', 'Resource group of both VNets', 'text', 'rg-goose-dev', [], { pattern: RG_PAT, help: RG_HELP }),
    Fd('vnet', 'VNet A (hub side, existing)', 'text', 'vnet-hub', [], { pattern: VNET_PAT, help: '2-64 letters, numbers, _ . -' }),
    Fd('remote_vnet', 'VNet B (spoke side, existing)', 'text', 'vnet-spoke', [], { pattern: VNET_PAT, help: '2-64 letters, numbers, _ . -' }),
    Fd('both', 'Create both directions (A to B and B to A)', 'bool', true, [], { help: 'Traffic flows only when both directions exist.' }),
    Fd('allow_gateway_transit', 'A: allow gateway transit', 'bool', false, [], { help: 'A shares its VPN or ExpressRoute gateway with B.' }),
    Fd('use_remote_gateways', "B: use A's gateway (remote gateways)", 'bool', false),
    Fd('allow_forwarded', 'Allow forwarded traffic (from an NVA or firewall)', 'bool', true),
  ];
  function peeringCheck(v) {
    const e = [];
    if (v.vnet.toLowerCase() === v.remote_vnet.toLowerCase()) e.push('VNet B must be a different VNet');
    if (v.use_remote_gateways && !v.allow_gateway_transit) e.push("B can use A's gateway only when A allows gateway transit");
    if (v.use_remote_gateways && !v.both) e.push("B: use A's gateway is set on the B to A peering, so create both directions");
    return e;
  }
  function peeringArm(v) {
    const a = vnetRef(v, 'vnetA', v.vnet), b = vnetRef(v, 'vnetB', v.remote_vnet);
    const peer = (sym, parent, name, remote, transit, remoteGw) => ({ sym, type: `${VNET_TYPE}/virtualNetworkPeerings`, apiVersion: NET_API, name, parent, properties: {
      remoteVirtualNetwork: { id: remote }, allowVirtualNetworkAccess: true, allowForwardedTraffic: v.allow_forwarded, allowGatewayTransit: transit, useRemoteGateways: remoteGw } });
    const out = [existingVnet('vnetA', v.vnet), peer('aToB', a, `${v.vnet}-to-${v.remote_vnet}`, new Ref('vnetB', VNET_TYPE, v.remote_vnet, true), v.allow_gateway_transit, false)];
    if (v.both) out.splice(1, 0, existingVnet('vnetB', v.remote_vnet)), out.push(peer('bToA', b, `${v.remote_vnet}-to-${v.vnet}`, new Ref('vnetA', VNET_TYPE, v.vnet, true), false, v.use_remote_gateways));
    return out;
  }
  function peeringTf(v) {
    const peer = (label, from, to, transit, remoteGw) => ['resource', 'azurerm_virtual_network_peering', label, { name: `${from}-to-${to}`, resource_group_name: v.rg,
      virtual_network_name: from, remote_virtual_network_id: new Raw(`data.azurerm_virtual_network.${from === v.vnet ? 'b' : 'a'}.id`), allow_virtual_network_access: true,
      allow_forwarded_traffic: v.allow_forwarded, allow_gateway_transit: transit, use_remote_gateways: remoteGw }];
    return [...(v.both ? [tfVnet(v, v.vnet, 'a')] : []), tfVnet(v, v.remote_vnet, 'b'), peer('a_to_b', v.vnet, v.remote_vnet, v.allow_gateway_transit, false),
      ...(v.both ? [peer('b_to_a', v.remote_vnet, v.vnet, false, v.use_remote_gateways)] : [])];
  }

  // 20. Azure Firewall with a firewall policy
  const FW_RULE_HELP = 'name,protocol,source,destination,ports';
  function fwRuleCheck(line) {
    const p = line.split(',').map(strip);
    if (p.length !== 5) return `${repr(line)} needs 5 comma-separated values: ${FW_RULE_HELP}`;
    const [name, proto, src, dst, ports] = p;
    if (!full(NAME_80, name)) return `rule name ${repr(name)}: ${NAME_80_HELP}`;
    if (!['TCP', 'UDP', 'ICMP', 'Any'].includes(proto)) return `rule ${name}: protocol must be TCP, UDP, ICMP or Any`;
    for (const x of [src, dst]) { const e = addrCheck(x); if (e) return `rule ${name}: ${e}`; }
    const e = portsCheck(ports);
    return e ? `rule ${name}: ${e}` : null;
  }
  const fwRules = v => v.rules.map(l => l.split(',').map(strip));
  const fwFields = [...common('Firewall name', 'afw-goose-dev', NAME_80, NAME_80_HELP),
    VNET_FIELD,
    Fd('tier', 'Tier', 'choice', 'Standard', ['Standard', 'Premium'], { help: 'Premium adds IDPS and TLS inspection. The VNet needs a subnet named AzureFirewallSubnet (/26).' }),
    Fd('threat_intel', 'Threat intelligence mode', 'choice', 'Alert', ['Alert', 'Deny', 'Off']),
    Fd('rules', `Allow network rules (${FW_RULE_HELP})`, 'lines', 'allow-dns,UDP,10.0.0.0/16,168.63.129.16,53', [], { required: false, check: fwRuleCheck, help: 'The firewall denies everything that no rule allows.' }),
    TAGS];
  const fwCheck = v => dupes(v.rules, 0, 'Rule name');
  function fwArm(v) {
    const policy = new Ref('policy', 'Microsoft.Network/firewallPolicies', `${v.name}-policy`);
    const pol = base(v, 'policy', policy.type, NET_API, policy.name);
    pol.properties = { sku: { tier: v.tier }, threatIntelMode: v.threat_intel };
    const out = [pipOf(v, `${v.name}-pip`), pol];
    if (v.rules.length) out.push({ sym: 'rules', type: `${policy.type}/ruleCollectionGroups`, apiVersion: NET_API, name: 'network-rules', parent: policy, properties: { priority: 200, ruleCollections: [{
      ruleCollectionType: 'FirewallPolicyFilterRuleCollection', name: 'allow-network', priority: 200, action: { type: 'Allow' },
      rules: fwRules(v).map(([name, proto, src, dst, ports]) => ({ ruleType: 'NetworkRule', name, ipProtocols: [proto], sourceAddresses: [src], destinationAddresses: [dst], destinationPorts: [ports] })) }] } });
    const fw = base(v, 'fw', 'Microsoft.Network/azureFirewalls', NET_API);
    fw.properties = { sku: { name: 'AZFW_VNet', tier: v.tier }, firewallPolicy: { id: policy },
      ipConfigurations: [{ name: 'ipconfig', properties: { subnet: { id: subnetRef(v, 'AzureFirewallSubnet') }, publicIPAddress: { id: pipRef(`${v.name}-pip`) } } }] };
    out.push(fw);
    return out;
  }
  function fwTf(v) {
    const out = [tfSubnet(v, 'AzureFirewallSubnet'), tfPip(v, `${v.name}-pip`),
      ['resource', 'azurerm_firewall_policy', 'this', tagsLast({ ...tfCommon(v, `${v.name}-policy`), sku: v.tier, threat_intelligence_mode: v.threat_intel })]];
    if (v.rules.length) out.push(['resource', 'azurerm_firewall_policy_rule_collection_group', 'this', { name: 'network-rules', firewall_policy_id: new Raw('azurerm_firewall_policy.this.id'), priority: 200,
      network_rule_collection: new Block({ name: 'allow-network', priority: 200, action: 'Allow', rule: fwRules(v).map(([name, proto, src, dst, ports]) => new Block({
        name, protocols: [proto], source_addresses: [src], destination_addresses: [dst], destination_ports: [ports] })) }) }]);
    out.push(['resource', 'azurerm_firewall', 'this', tagsLast({ ...tfCommon(v), sku_name: 'AZFW_VNet', sku_tier: v.tier, firewall_policy_id: new Raw('azurerm_firewall_policy.this.id'),
      ip_configuration: new Block({ name: 'ipconfig', subnet_id: new Raw('data.azurerm_subnet.this.id'), public_ip_address_id: new Raw('azurerm_public_ip.this.id') }) })]);
    return out;
  }

  // 21. Azure Bastion
  const basFields = [...common('Bastion name', 'bas-goose-dev', NAME_80, NAME_80_HELP),
    VNET_FIELD,
    Fd('sku', 'SKU', 'choice', 'Standard', ['Basic', 'Standard', 'Premium'], { help: 'The VNet needs a subnet named AzureBastionSubnet (/26 or larger).' }),
    TAGS];
  function basArm(v) {
    const r = base(v, 'bastion', 'Microsoft.Network/bastionHosts', NET_API);
    r.sku = { name: v.sku };
    r.properties = { ipConfigurations: [{ name: 'ipconfig', properties: { subnet: { id: subnetRef(v, 'AzureBastionSubnet') }, publicIPAddress: { id: pipRef(`${v.name}-pip`) } } }] };
    return [pipOf(v, `${v.name}-pip`), r];
  }
  const basTf = v => [tfSubnet(v, 'AzureBastionSubnet'), tfPip(v, `${v.name}-pip`), ['resource', 'azurerm_bastion_host', 'this', tagsLast({ ...tfCommon(v), sku: v.sku,
    ip_configuration: new Block({ name: 'ipconfig', subnet_id: new Raw('data.azurerm_subnet.this.id'), public_ip_address_id: new Raw('azurerm_public_ip.this.id') }) })]];

  // 22. VPN gateway, optionally with a site-to-site connection to an on-premises site
  const VPN_KEY = new Param('vpnSharedKey', 'Shared key (PSK) of the site-to-site connection', true);
  const vpnFields = [...common('VPN gateway name', 'vgw-goose-dev', NAME_80, NAME_80_HELP),
    VNET_FIELD,
    Fd('sku', 'SKU', 'choice', 'VpnGw1AZ', ['VpnGw1AZ', 'VpnGw2AZ', 'VpnGw3AZ', 'VpnGw4AZ', 'VpnGw5AZ'], { help: 'The VNet needs a subnet named GatewaySubnet (/27 or larger).' }),
    Fd('bgp', 'BGP', 'bool', false),
    Fd('asn', 'BGP ASN (when BGP is on)', 'int', 65010, [], { rng: [64512, 65534], help: 'A private ASN. Azure reserves 65515-65520.' }),
    optName('site', 'On-premises site name (optional: adds a local network gateway and a connection)'),
    Fd('site_ip', 'On-premises VPN device public IP', 'text', '', [], { required: false, check: ipCheck }),
    Fd('site_prefixes', 'On-premises address prefixes (one CIDR per line)', 'lines', '', [], { required: false, check: cidrCheck }),
    TAGS];
  const vpnCheck = v => [ // int fields run no per-field check, so the reserved range is a cross-field check
    ...(v.bgp && v.asn >= 65515 && v.asn <= 65520 ? [`BGP ASN: ${v.asn} is reserved by Azure (65515-65520)`] : []),
    ...(v.site && (!v.site_ip || !v.site_prefixes.length) ? ['On-premises site: give the VPN device IP and at least one prefix'] : [])];
  function vpnArm(v) {
    const gw = base(v, 'gw', 'Microsoft.Network/virtualNetworkGateways', NET_API);
    gw.properties = { gatewayType: 'Vpn', vpnType: 'RouteBased', sku: { name: v.sku, tier: v.sku }, enableBgp: v.bgp, bgpSettings: v.bgp ? { asn: v.asn } : null,
      ipConfigurations: [{ name: 'default', properties: { privateIPAllocationMethod: 'Dynamic', subnet: { id: subnetRef(v, 'GatewaySubnet') }, publicIPAddress: { id: pipRef(`${v.name}-pip`) } } }] };
    const out = [pipOf(v, `${v.name}-pip`), gw];
    if (v.site) {
      const lng = base(v, 'site', 'Microsoft.Network/localNetworkGateways', NET_API, v.site);
      lng.properties = { gatewayIpAddress: v.site_ip, localNetworkAddressSpace: { addressPrefixes: v.site_prefixes } };
      const cn = base(v, 'connection', 'Microsoft.Network/connections', NET_API, `${v.name}-to-${v.site}`);
      cn.properties = { connectionType: 'IPsec', virtualNetworkGateway1: { id: new Ref('gw', gw.type, v.name), properties: {} }, localNetworkGateway2: { id: new Ref('site', lng.type, v.site), properties: {} },
        sharedKey: VPN_KEY, enableBgp: false };
      out.push(lng, cn);
    }
    return out;
  }
  function vpnTf(v) {
    const out = v.site ? [['variable', 'vpn_shared_key', null, { type: new Raw('string'), sensitive: true, description: VPN_KEY.description }]] : [];
    out.push(tfSubnet(v, 'GatewaySubnet'), tfPip(v, `${v.name}-pip`), ['resource', 'azurerm_virtual_network_gateway', 'this', tagsLast({ ...tfCommon(v), type: 'Vpn', vpn_type: 'RouteBased', sku: v.sku,
      bgp_enabled: v.bgp, bgp_settings: v.bgp ? new Block({ asn: v.asn }) : null,
      ip_configuration: new Block({ name: 'default', subnet_id: new Raw('data.azurerm_subnet.this.id'), public_ip_address_id: new Raw('azurerm_public_ip.this.id'), private_ip_address_allocation: 'Dynamic' }) })]);
    if (v.site) out.push(['resource', 'azurerm_local_network_gateway', 'this', tagsLast({ ...tfCommon(v, v.site), gateway_address: v.site_ip, address_space: v.site_prefixes })],
      ['resource', 'azurerm_virtual_network_gateway_connection', 'this', tagsLast({ ...tfCommon(v, `${v.name}-to-${v.site}`), type: 'IPsec',
        virtual_network_gateway_id: new Raw('azurerm_virtual_network_gateway.this.id'), local_network_gateway_id: new Raw('azurerm_local_network_gateway.this.id'), shared_key: new Raw('var.vpn_shared_key') })]);
    return out;
  }

  // 23. Load balancer (Standard, IP-based backend pool)
  const lbFields = [...common('Load balancer name', 'lb-goose-dev', NAME_80, NAME_80_HELP),
    Fd('kind', 'Frontend', 'choice', 'Public', ['Public', 'Internal']),
    VNET_FIELD,
    SUBNET_FIELD('snet-app', 'Internal: the frontend subnet'),
    Fd('private_ip', 'Internal: static frontend IP (blank = dynamic)', 'text', '', [], { required: false, check: ipCheck }),
    Fd('backends', 'Backend VM IPs (one per line, in the VNet)', 'lines', '10.0.1.4', [], { required: false, check: ipCheck }),
    Fd('protocol', 'Protocol', 'choice', 'Tcp', ['Tcp', 'Udp']),
    portField('frontend_port', 'Frontend port', 80), portField('backend_port', 'Backend port', 80), portField('probe_port', 'Health probe port (TCP)', 80),
    TAGS];
  const lbCheck = v => (v.kind === 'Public' && v.private_ip ? ['Frontend IP: only an internal load balancer has a private frontend IP'] : []);
  const lbChild = (v, kind, name) => new Ref(kind, `Microsoft.Network/loadBalancers/${kind}`, `${v.name}/${name}`, true); // own child, by ID
  function lbArm(v) {
    const internal = v.kind === 'Internal', r = base(v, 'lb', 'Microsoft.Network/loadBalancers', NET_API);
    r.sku = { name: 'Standard' };
    r.properties = {
      frontendIPConfigurations: [{ name: 'frontend', properties: internal
        ? { subnet: { id: subnetRef(v, v.subnet) }, privateIPAllocationMethod: v.private_ip ? 'Static' : 'Dynamic', privateIPAddress: v.private_ip }
        : { publicIPAddress: { id: pipRef(`${v.name}-pip`) } } }],
      backendAddressPools: [{ name: 'backend', properties: v.backends.length ? { loadBalancerBackendAddresses: v.backends.map((ip, i) => ({ name: `addr${i + 1}`, properties: { ipAddress: ip, virtualNetwork: { id: vnetRef(v) } } })) } : null }],
      probes: [{ name: 'probe', properties: { protocol: 'Tcp', port: v.probe_port, intervalInSeconds: 5, numberOfProbes: 2 } }],
      loadBalancingRules: [{ name: 'rule', properties: { frontendIPConfiguration: { id: lbChild(v, 'frontendIPConfigurations', 'frontend') }, backendAddressPool: { id: lbChild(v, 'backendAddressPools', 'backend') },
        probe: { id: lbChild(v, 'probes', 'probe') }, protocol: v.protocol, frontendPort: v.frontend_port, backendPort: v.backend_port, enableFloatingIP: false, idleTimeoutInMinutes: 4 } }],
    };
    return internal ? [r] : [pipOf(v, `${v.name}-pip`), r];
  }
  function lbTf(v) {
    const internal = v.kind === 'Internal';
    const out = [tfVnet(v, v.vnet), ...(internal ? [tfSubnet(v, v.subnet)] : [tfPip(v, `${v.name}-pip`)]),
      ['resource', 'azurerm_lb', 'this', tagsLast({ ...tfCommon(v), sku: 'Standard', frontend_ip_configuration: new Block(internal
        ? { name: 'frontend', subnet_id: new Raw('data.azurerm_subnet.this.id'), private_ip_address_allocation: v.private_ip ? 'Static' : 'Dynamic', private_ip_address: v.private_ip }
        : { name: 'frontend', public_ip_address_id: new Raw('azurerm_public_ip.this.id') }) })],
      ['resource', 'azurerm_lb_backend_address_pool', 'this', { name: 'backend', loadbalancer_id: new Raw('azurerm_lb.this.id') }]];
    v.backends.forEach((ip, i) => out.push(['resource', 'azurerm_lb_backend_address_pool_address', `addr${i + 1}`, { name: `addr${i + 1}`,
      backend_address_pool_id: new Raw('azurerm_lb_backend_address_pool.this.id'), virtual_network_id: new Raw('data.azurerm_virtual_network.this.id'), ip_address: ip }]));
    out.push(['resource', 'azurerm_lb_probe', 'this', { name: 'probe', loadbalancer_id: new Raw('azurerm_lb.this.id'), protocol: 'Tcp', port: v.probe_port }],
      ['resource', 'azurerm_lb_rule', 'this', { name: 'rule', loadbalancer_id: new Raw('azurerm_lb.this.id'), protocol: v.protocol, frontend_port: v.frontend_port, backend_port: v.backend_port,
        frontend_ip_configuration_name: 'frontend', backend_address_pool_ids: [new Raw('azurerm_lb_backend_address_pool.this.id')], probe_id: new Raw('azurerm_lb_probe.this.id') }]);
    return out;
  }

  // 24. Application Gateway v2, optionally with a WAF policy
  const HOST_PAT = String.raw`(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+`;
  const backendCheck = s => (full('[0-9.]+', s) ? ipCheck(s) : full(HOST_PAT, s) && !s.startsWith('*') ? null : `${repr(s)} must be an IP address or a host name`);
  const agwFields = [...common('Application gateway name', 'agw-goose-dev', NAME_80, NAME_80_HELP),
    VNET_FIELD,
    SUBNET_FIELD('snet-agw', 'A subnet only for this gateway. Its NSG must allow TCP 65200-65535 from GatewayManager.'),
    Fd('waf', 'Web application firewall (WAF_v2)', 'bool', true),
    Fd('waf_mode', 'WAF mode', 'choice', 'Prevention', ['Prevention', 'Detection'], { help: 'Detection only logs attacks.' }),
    portField('listener_port', 'Listener port (HTTP)', 80),
    Fd('host', 'Host name (blank = basic listener)', 'text', '', [], { required: false, pattern: HOST_PAT, help: 'such as www.contoso.com' }),
    Fd('backends', 'Backend targets (IP or host name, one per line)', 'lines', '10.0.1.4', [], { check: backendCheck }),
    portField('backend_port', 'Backend port (HTTP)', 80),
    Fd('capacity', 'Instance count', 'int', 1, [], { rng: [1, 125] }),
    TAGS];
  const agwChild = (v, kind, name) => new Ref(kind, `Microsoft.Network/applicationGateways/${kind}`, `${v.name}/${name}`, true);
  const isIp = s => full('[0-9.]+', s);
  function agwArm(v) {
    const sku = v.waf ? 'WAF_v2' : 'Standard_v2', out = [pipOf(v, `${v.name}-pip`)];
    const waf = new Ref('waf', 'Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies', `${v.name}-waf`);
    if (v.waf) {
      const w = base(v, 'waf', waf.type, NET_API, waf.name);
      w.properties = { policySettings: { state: 'Enabled', mode: v.waf_mode }, managedRules: { managedRuleSets: [{ ruleSetType: 'OWASP', ruleSetVersion: '3.2' }] } };
      out.push(w);
    }
    const r = base(v, 'agw', 'Microsoft.Network/applicationGateways', NET_API);
    r.properties = {
      sku: { name: sku, tier: sku, capacity: v.capacity }, firewallPolicy: v.waf ? { id: waf } : null,
      gatewayIPConfigurations: [{ name: 'gateway', properties: { subnet: { id: subnetRef(v, v.subnet) } } }],
      frontendIPConfigurations: [{ name: 'frontend', properties: { publicIPAddress: { id: pipRef(`${v.name}-pip`) } } }],
      frontendPorts: [{ name: 'port', properties: { port: v.listener_port } }],
      // IPs, then host names: the Terraform provider keeps them in two lists, so all three formats use that order
      backendAddressPools: [{ name: 'backend', properties: { backendAddresses: [...v.backends.filter(isIp).map(ipAddress => ({ ipAddress })), ...v.backends.filter(b => !isIp(b)).map(fqdn => ({ fqdn }))] } }],
      backendHttpSettingsCollection: [{ name: 'http', properties: { port: v.backend_port, protocol: 'Http', cookieBasedAffinity: 'Disabled', requestTimeout: 30 } }],
      httpListeners: [{ name: 'listener', properties: { frontendIPConfiguration: { id: agwChild(v, 'frontendIPConfigurations', 'frontend') }, frontendPort: { id: agwChild(v, 'frontendPorts', 'port') },
        protocol: 'Http', hostName: v.host } }],
      requestRoutingRules: [{ name: 'rule', properties: { ruleType: 'Basic', priority: 100, httpListener: { id: agwChild(v, 'httpListeners', 'listener') },
        backendAddressPool: { id: agwChild(v, 'backendAddressPools', 'backend') }, backendHttpSettings: { id: agwChild(v, 'backendHttpSettingsCollection', 'http') } } }],
    };
    out.push(r);
    return out;
  }
  function agwTf(v) {
    const sku = v.waf ? 'WAF_v2' : 'Standard_v2', ips = v.backends.filter(isIp), fqdns = v.backends.filter(b => !isIp(b));
    const out = [tfSubnet(v, v.subnet), tfPip(v, `${v.name}-pip`)];
    if (v.waf) out.push(['resource', 'azurerm_web_application_firewall_policy', 'this', tagsLast({ ...tfCommon(v, `${v.name}-waf`),
      policy_settings: new Block({ enabled: true, mode: v.waf_mode }), managed_rules: new Block({ managed_rule_set: new Block({ type: 'OWASP', version: '3.2' }) }) })]);
    out.push(['resource', 'azurerm_application_gateway', 'this', tagsLast({ ...tfCommon(v), firewall_policy_id: v.waf ? new Raw('azurerm_web_application_firewall_policy.this.id') : null,
      sku: new Block({ name: sku, tier: sku, capacity: v.capacity }),
      gateway_ip_configuration: new Block({ name: 'gateway', subnet_id: new Raw('data.azurerm_subnet.this.id') }),
      frontend_ip_configuration: new Block({ name: 'frontend', public_ip_address_id: new Raw('azurerm_public_ip.this.id') }),
      frontend_port: new Block({ name: 'port', port: v.listener_port }),
      backend_address_pool: new Block({ name: 'backend', ip_addresses: ips.length ? ips : null, fqdns: fqdns.length ? fqdns : null }),
      backend_http_settings: new Block({ name: 'http', port: v.backend_port, protocol: 'Http', cookie_based_affinity: 'Disabled', request_timeout: 30 }),
      http_listener: new Block({ name: 'listener', frontend_ip_configuration_name: 'frontend', frontend_port_name: 'port', protocol: 'Http', host_name: v.host }),
      request_routing_rule: new Block({ name: 'rule', rule_type: 'Basic', priority: 100, http_listener_name: 'listener', backend_address_pool_name: 'backend', backend_http_settings_name: 'http' }) })]);
    return out;
  }

  // 25. Private endpoint, optionally with its privatelink DNS zone linked to the VNet
  const PE_TARGETS = { // label -> [resource type, group ID, ARM zone name, Bicep zone name, Terraform zone name]
    'Storage account (blob)': ['Microsoft.Storage/storageAccounts', 'blob', "format('privatelink.blob.{0}', environment().suffixes.storage)", "'privatelink.blob.${environment().suffixes.storage}'", 'privatelink.blob.core.windows.net'],
    'Azure SQL server': ['Microsoft.Sql/servers', 'sqlServer', "format('privatelink{0}', environment().suffixes.sqlServerHostname)", "'privatelink${environment().suffixes.sqlServerHostname}'", 'privatelink.database.windows.net'],
    'Key Vault': ['Microsoft.KeyVault/vaults', 'vault', null, null, 'privatelink.vaultcore.azure.net'],
    'Web app': ['Microsoft.Web/sites', 'sites', null, null, 'privatelink.azurewebsites.net'],
  };
  const peFields = [...common('Private endpoint name', 'pe-goose-dev', NAME_80, NAME_80_HELP),
    VNET_FIELD,
    SUBNET_FIELD('snet-app'),
    Fd('target_type', 'Target service', 'choice', 'Storage account (blob)', Object.keys(PE_TARGETS)),
    Fd('target', 'Existing target resource name', 'text', 'stgoosedev001', [], { pattern: '[A-Za-z0-9][A-Za-z0-9-]{1,62}', help: '2-63 letters, numbers, -' }),
    Fd('target_rg', 'Target resource group (blank = same)', 'text', '', [], { required: false, pattern: RG_PAT, help: RG_HELP }),
    Fd('dns_zone', 'Create the privatelink DNS zone, link it to the VNet and register the endpoint', 'bool', true, [], { help: 'Off = clients still resolve the public IP of the service.' }),
    TAGS];
  function peArm(v) {
    const [type, group, zArm, zBicep, zTf] = PE_TARGETS[v.target_type];
    const zone = new Ref('zone', 'Microsoft.Network/privateDnsZones', zArm ? new Expr(zArm, zBicep) : zTf);
    const pe = base(v, 'pe', 'Microsoft.Network/privateEndpoints', NET_API);
    pe.properties = { subnet: { id: subnetRef(v, v.subnet) }, privateLinkServiceConnections: [{ name: v.name, properties: {
      privateLinkServiceId: new Ref('target', type, v.target, true, v.target_rg && v.target_rg !== v.rg ? v.target_rg : null), groupIds: [group] } }] };
    const out = [pe];
    if (v.dns_zone) {
      out.unshift({ sym: 'zone', type: zone.type, apiVersion: '2020-06-01', name: zone.name, location: 'global', tags: tagMap(v) },
        { sym: 'zoneLink', type: `${zone.type}/virtualNetworkLinks`, apiVersion: '2020-06-01', name: `link-${v.vnet}`, parent: zone, location: 'global',
          properties: { virtualNetwork: { id: vnetRef(v) }, registrationEnabled: false } });
      out.push({ sym: 'zoneGroup', type: 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups', apiVersion: NET_API, name: 'default', parent: new Ref('pe', pe.type, v.name),
        properties: { privateDnsZoneConfigs: [{ name: 'config', properties: { privateDnsZoneId: zone } }] } });
    }
    return out;
  }
  function peTf(v) {
    const [type, group, , , zone] = PE_TARGETS[v.target_type];
    const out = [TF_CLIENT, tfSubnet(v, v.subnet)];
    if (v.dns_zone) out.push(tfVnet(v, v.vnet), ['resource', 'azurerm_private_dns_zone', 'this', { name: zone, resource_group_name: v.rg, tags: tagMap(v) }],
      ['resource', 'azurerm_private_dns_zone_virtual_network_link', 'this', { name: `link-${v.vnet}`, resource_group_name: v.rg, private_dns_zone_name: new Raw('azurerm_private_dns_zone.this.name'),
        virtual_network_id: new Raw('data.azurerm_virtual_network.this.id'), registration_enabled: false, tags: tagMap(v) }]);
    out.push(['resource', 'azurerm_private_endpoint', 'this', tagsLast({ ...tfCommon(v), subnet_id: new Raw('data.azurerm_subnet.this.id'),
      private_service_connection: new Block({ name: v.name, private_connection_resource_id: tfId(type, v.target_rg || v.rg, v.target), subresource_names: [group], is_manual_connection: false }),
      private_dns_zone_group: v.dns_zone ? new Block({ name: 'default', private_dns_zone_ids: [new Raw('azurerm_private_dns_zone.this.id')] }) : null })]);
    return out;
  }

  const CATALOG = [
    Res('Resource Group', 'Management', rgFields, rgArm, rgTf, { scope: 'subscription', notes: 'Bicep/ARM deploy at subscription scope (az deployment sub create).' }),
    Res('Virtual Network', 'Networking', vnetFields, vnetArm, vnetTf, { check: vnetCheck }),
    Res('Network Security Group', 'Networking', nsgFields, nsgArm, nsgTf, { check: nsgCheck }),
    Res('Public IP Address', 'Networking', pipFields, pipArm, pipTf),
    Res('Subnet', 'Networking', subnetFields, subnetArm, subnetTf, { notes: 'Adds a subnet to an existing VNet, with an optional NSG, route table and NAT gateway that exist already.' }),
    Res('Route Table (UDRs)', 'Networking', rtFields, rtArm, rtTf, { check: rtCheck, notes: 'Longest prefix wins. Attach it to a subnet with the Subnet form. 0.0.0.0/0 to a VirtualAppliance sends internet traffic through a firewall or NVA.' }),
    Res('NAT Gateway', 'Networking', natFields, natArm, natTf, { notes: 'Creates the NAT gateway and its public IP. Attach it to subnets with the Subnet form.' }),
    Res('VNet Peering', 'Networking', peeringFields, peeringArm, peeringTf, { check: peeringCheck, notes: 'Connects two existing VNets in one resource group. Peering is not transitive.' }),
    Res('Azure Firewall', 'Networking', fwFields, fwArm, fwTf, { check: fwCheck, warn: v => (fwRules(v).some(([, , src, dst]) => src === '*' && dst === '*') ? 'a rule allows any source to any destination.' : null), notes: 'Creates the firewall, its public IP and a firewall policy with network rules.' }),
    Res('Azure Bastion', 'Networking', basFields, basArm, basTf, { notes: 'Browser RDP and SSH over TLS. Creates Bastion and its public IP.' }),
    Res('VPN Gateway', 'Networking', vpnFields, vpnArm, vpnTf, { check: vpnCheck, notes: 'Route-based VPN gateway. With an on-premises site it also adds a local network gateway and an IPsec connection. The shared key is a secure deploy-time parameter. Terraform keeps it as plain text in the state file: keep the state in a private backend.' }),
    Res('Load Balancer', 'Networking', lbFields, lbArm, lbTf, { check: lbCheck, warn: v => (v.kind === 'Public' ? 'the frontend is public. Only the NSG of the backend subnet limits who can connect.' : null), notes: 'Standard load balancer with one rule, a TCP health probe and an IP-based backend pool.' }),
    Res('Application Gateway', 'Networking', agwFields, agwArm, agwTf, { warn: v => (!v.waf ? 'no WAF: web attacks reach the backends.' : v.waf_mode === 'Detection' ? 'the WAF is in Detection mode, so it only logs attacks.' : null), notes: 'Application Gateway v2 with one HTTP listener and rule, and an optional WAF policy (OWASP 3.2).' }),
    Res('Private Endpoint', 'Networking', peFields, peArm, peTf, { notes: 'Private IP for an existing PaaS resource. The DNS zone makes the service name resolve to that IP inside the VNet.' }),
    Res('Linux Virtual Machine', 'Compute', vmFields, vmArm, vmTf, { notes: 'Uses an existing VNet/subnet. SSH key is a deploy-time parameter; password login is off.' }),
    Res('App Service (Linux Web App)', 'Web', appFields, appArm, appTf, { notes: 'Creates the plan and the app. HTTPS only, TLS 1.2, FTP off.' }),
    Res('Storage Account', 'Storage', saFields, saArm, saTf, { notes: 'HTTPS only, TLS 1.2.' }),
    Res('Azure SQL Database', 'Databases', sqlFields, sqlArm, sqlTf, { notes: 'Creates the server and one database. Password is a secure deploy-time parameter.' }),
    Res('Key Vault', 'Security', kvFields, kvArm, kvTf, { check: kvCheck }),
    Res('Log Analytics Workspace', 'Monitoring', lawFields, lawArm, lawTf, { notes: 'Optionally onboards Microsoft Sentinel.' }),
    Res('Analytics Rule (Scheduled)', 'Microsoft Sentinel', ruleFields, sentinelArm, sentinelTf, { check: sentinelCheck,
      notes: 'Adds a scheduled analytics rule to a workspace that already has Sentinel on. The rule ID comes from the workspace and rule name, so a redeploy updates the same rule.' }),
    Res('Action Group (email)', 'Azure Monitor Alerts', agFields, agArm, agTf, { check: agCheck, notes: 'Who gets told when an alert fires. Alert rules refer to it by name.' }),
    Res('Metric Alert', 'Azure Monitor Alerts', metricFields, metricArm, metricTf, { check: windowCheck, warn: noAgWarning, notes: 'Watches one metric of an existing resource.' }),
    Res('Log Search Alert (KQL)', 'Azure Monitor Alerts', logFields, logArm, logTf, { check: windowCheck, warn: noAgWarning, notes: 'Runs a KQL query on a workspace and alerts on the row count.' }),
    Res('Activity Log Alert', 'Azure Monitor Alerts', activityFields, activityArm, activityTf, { warn: noAgWarning, notes: 'Alerts on a control-plane operation in the subscription, such as a role assignment.' }),
  ];
  const defaults = res => Object.fromEntries(res.fields.map(f => [f.key, f.default]));

  // Render a resource set that is not in the catalog (the canvas export): res = { arm(v), tf(v), scope?, warn? }, v = { rg, location }.
  const render = (res, v, formats) => Object.fromEntries(formats.map(f => [f, ({ Terraform: terraform, Bicep: bicep, ARM: armJson })[f](res, v)]));
  const api = { FORMATS, EXTENSIONS, CATALOG, validate, generate, armTemplate, defaults, pyJson, render, model: { Ref, Param, Expr, Raw, Block, Multiline },
    util: { repr, net4, uuid5url, armStr, bicepStr, tfLabel, SSH_KEY, SQL_PW, IMAGES, TF_CLIENT } };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.PocketIac = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
