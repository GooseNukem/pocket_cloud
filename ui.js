/* Pocket Cloud (AZ-700 Packet Tracer + IaC builder): browser GUI. Plain script, no dependencies.
   SECURITY: topology data is untrusted (JSON import). Never put it in innerHTML; build DOM with el()/textContent only. */
(function () {
  'use strict';
  const E = window.AzEngine, SC = E.SCHEMA, LABS = window.AzScenarios, U = E.util, KEY = 'azpt.topo', I = window.PocketIac, IMP = window.PocketImport, EXP = window.PocketExport;
  const NS = 'http://www.w3.org/2000/svg';
  const $ = id => document.getElementById(id);
  const n = v => +v || 0;
  const trunc = (t, k) => { t = String(t ?? ''); return t.length > k ? t.slice(0, k - 1) + '…' : t; };
  const mark = ok => (ok === true ? '✓' : ok === false ? '✗' : '•');
  const ofCat = cat => Object.keys(SC).filter(t => SC[t].cat === cat);
  const TAGS = { vm: 'VM', lb: 'LB', appgw: 'AGW', firewall: 'FW', vpnGateway: 'VPN', erGateway: 'ER', bastion: 'BAS', privateEndpoint: 'PE', pls: 'PLS', routeServer: 'RS', dnsResolver: 'DNS',
    internet: 'NET', p2sClient: 'P2S', frontDoor: 'AFD', trafficManager: 'TM', erCircuit: 'ERC', paas: 'PaaS', ec2: 'EC2', natGw: 'NAT',
    tgw: 'TGW', dxGateway: 'DXGW', awsService: 'AWS', vpceInterface: 'VPCE', r53Inbound: 'R53 IN', r53Outbound: 'R53 OUT' };
  const tag = i => (i.type === 'vm' && i.ipForwarding ? 'NVA' : TAGS[i.type] || i.type);
  const PUBLIC_IP = ['appgw', 'firewall', 'bastion', 'vpnGateway', 'lb', 'natGw'];
  // Which cloud a subnet belongs to: resources and inspector fields are filtered by it.
  const cloudOf = sn => ({ vpc: 'aws', onprem: 'onprem' })[byId(sn?.parent)?.type] || 'azure';
  const fitsSubnet = (t, sn) => (cloudOf(sn) === 'onprem' ? t === 'vm' : SC[t].cloud === cloudOf(sn));

  // DOM builder: attrs (functions become listeners), kids (strings become text nodes, so safe).
  function el(tagName, a, kids, ns) {
    const e = ns ? document.createElementNS(NS, tagName) : document.createElement(tagName);
    for (const k in a || {}) {
      const v = a[k];
      if (typeof v === 'function') e.addEventListener(k, v);
      else if (v !== null && v !== undefined && v !== false) e.setAttribute(k, v === true ? '' : v);
    }
    for (const c of [].concat(kids ?? [])) if (c !== null && c !== false && c !== undefined) e.append(c);
    return e;
  }
  const h = (t, a, k) => el(t, a, k);
  const s = (t, a, k) => el(t, a, k, true);

  // ---------- state ----------
  let topo = { items: [] }, lab = -1, sel = null, tab = 'inspector';
  let palQuery = '', palClouds = new Set(['azure', 'aws', 'onprem']), pos = Object.create(null), problems = new Map(), timer = 0, uid = 0, toolsFn = null, palKey = null, anim = 0;
  const flowLog = [];
  const byId = id => (id ? topo.items.find(i => i.id === id) : undefined);
  const label = i => (i.name === i.id ? i.name : `${i.name} (${i.id})`);

  function msg(text, bad) {
    const m = $('msg');
    m.textContent = text; m.className = bad ? 'bad' : 'ok';
    clearTimeout(msg.t); msg.t = setTimeout(() => { m.textContent = ''; m.className = ''; }, 7000);
  }

  // ---------- import / export ----------
  function parseTopo(text) {
    let o;
    if (text.length > 5e6) throw new Error('File is larger than 5 MB.');
    try { o = JSON.parse(text); } catch (e) { throw new Error('Not valid JSON: ' + e.message); }
    if (!o || typeof o !== 'object' || !Array.isArray(o.items)) throw new Error('Expected a JSON object with an "items" array.');
    if (o.items.length > 3000) throw new Error('Too many items (more than 3000).');
    const seen = new Set();
    const items = o.items.filter(i => i && typeof i === 'object' && !Array.isArray(i) && typeof i.id === 'string' && Object.hasOwn(SC, i.type) && !seen.has(i.id) && seen.add(i.id));
    if (o.items.length && !items.length) throw new Error('No valid items: each needs a string "id" and a known "type".');
    for (const i of items) {
      if (typeof i.name !== 'string') i.name = i.id;
      for (const f of SC[i.type].fields) {
        if (!['table', 'refs', 'multi'].includes(f.kind) || i[f.key] === undefined) continue;
        i[f.key] = Array.isArray(i[f.key]) ? i[f.key] : [];
        if (f.kind === 'table') i[f.key] = i[f.key].filter(r => r && typeof r === 'object' && !Array.isArray(r));
      }
    }
    return { items, lab: Number.isInteger(o.lab) && LABS[o.lab] ? o.lab : -1 };
  }
  function setTopo(items, labIdx) {
    stopAnim();
    topo = { items }; lab = labIdx; sel = null; palKey = null;
    $('t-res').replaceChildren(h('p', { class: 'hint' }, 'Run a trace to see the hops.'));
    drawFlows(); refresh(true);
  }
  const loadLab = i => setTopo(JSON.parse(JSON.stringify(LABS[i].items)), i);
  function save() { try { localStorage.setItem(KEY, JSON.stringify({ items: topo.items, lab })); } catch (e) { /* storage full or blocked */ } }
  function download() {
    const a = h('a', { href: URL.createObjectURL(new Blob([JSON.stringify({ items: topo.items }, null, 2)], { type: 'application/json' })), download: 'az-topology.json' });
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  // ---------- change handling ----------
  function changed() { clearTimeout(timer); timer = setTimeout(() => refresh(false), 120); }
  function select(id) { sel = id; tab = 'inspector'; refresh(true); }
  function refresh(full) {
    clearTimeout(timer);
    if (sel && !byId(sel)) { sel = null; full = true; }
    let adv = [];
    try { adv = E.validate(topo); } catch (e) { msg('Advisor error: ' + e.message, true); }
    problems = new Map();
    for (const p of adv) if (p.id && p.level !== 'info' && problems.get(p.id) !== 'error') problems.set(p.id, p.level);
    drawCanvas(); drawPalette(); drawAdvisor(adv); drawPolicies(); fillTraffic(); fillIacLists(); setTab();
    if (full) drawInspector(); else if (toolsFn) toolsFn();
    save();
  }
  function setTab() {
    for (const t of ['inspector', 'policies', 'advisor', 'iac']) { $('tab-' + t).setAttribute('aria-selected', t === tab); $('p-' + t).hidden = t !== tab; }
  }

  // ---------- canvas ----------
  const CW = 300, CHIP_W = 138, drawn = { x: 0, y: 0 };
  function startDrag(e, it) {
    if (e.button) return;
    e.preventDefault();
    const sx = e.clientX, sy = e.clientY, ox = n(it.x), oy = n(it.y);
    if (sel !== it.id) select(it.id);
    const mv = ev => { it.x = Math.max(0, Math.round(ox + ev.clientX - sx)); it.y = Math.max(0, Math.round(oy + ev.clientY - sy)); drawCanvas(); };
    const up = () => { window.removeEventListener('pointermove', mv); window.removeEventListener('pointerup', up); window.removeEventListener('pointercancel', up); changed(); };
    window.addEventListener('pointermove', mv); window.addEventListener('pointerup', up); window.addEventListener('pointercancel', up);
  }
  function hot(g, it, text, drag) {
    g.setAttribute('role', 'button'); g.setAttribute('tabindex', '0'); g.setAttribute('aria-label', text);
    g.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(it.id); } });
    g.addEventListener(drag ? 'pointerdown' : 'click', drag ? e => startDrag(e, it) : () => select(it.id));
    return g;
  }
  function drawCanvas() {
    const items = topo.items, links = s('g'), body = s('g'), top = s('g');
    let W = 1400, H = 900;
    pos = Object.create(null);
    const flag = (id, x, y) => { const l = problems.get(id); if (l) top.append(s('circle', { cx: x, cy: y, r: 5, class: 'flag ' + l })); };
    const cls = (base, id) => base + (sel === id ? ' sel' : '');

    for (const c of items.filter(i => SC[i.type].cat === 'container')) {
      const x = n(c.x), y = n(c.y), hub = c.type === 'vwanHub', rows = [];
      let cy = y + 44;
      if (!hub) for (const sn of items.filter(i => i.type === 'subnet' && i.parent === c.id)) {
        const chips = items.filter(r => SC[r.type].cat === 'resource' && r.subnet === sn.id);
        const rh = 26 + Math.ceil(chips.length / 2) * 36;
        rows.push([sn, chips, cy, rh]); cy += rh + 6;
      }
      const ch = hub ? 76 : Math.max(60, cy - y + 2);
      body.append(hot(s('g', {}, s('rect', { x, y, width: CW, height: ch, rx: 10, class: cls('ctr ' + c.type, c.id) })), c, `${SC[c.type].label} ${c.name}`));
      body.append(
        s('text', { x: x + 10, y: y + 16, class: 'ctitle' }, trunc(c.name, 26)),
        s('text', { x: x + 10, y: y + 31, class: 'csub' }, trunc(c.addressSpace + (c.type === 'vpc' ? `${c.igw ? ' · IGW' : ''}${c.vgw ? ' · VGW' : ''}` : ''), 40)),
        s('text', { x: x + CW - 16, y: y + 16, class: 'ctag' }, ({ vwanHub: 'vWAN HUB', vnet: 'VNET', vpc: 'AWS VPC' })[c.type] || 'ON-PREM'),
        s('line', { x1: x + 6, y1: y + 38, x2: x + CW - 6, y2: y + 38, stroke: '#94a3b8', 'stroke-width': 0.5 }));
      if (hub) body.append(s('text', { x: x + 10, y: y + 56, class: 'csub' }, c.firewall ? `secured hub · routing intent ${c.routingIntent || 'None'}` : 'no firewall'));
      body.append(hot(s('g', {}, s('rect', { x, y, width: CW, height: 38, class: 'hdr' })), c, `${c.name}, drag to move`, true));
      pos[c.id] = { x: x + CW / 2, y: y + ch / 2 };
      flag(c.id, x + CW - 6, y + 6);
      W = Math.max(W, x + CW + 60); H = Math.max(H, y + ch + 60);
      for (const [sn, chips, ry, rh] of rows) {
        body.append(hot(s('g', {}, s('rect', { x: x + 6, y: ry, width: CW - 12, height: rh, rx: 6, class: cls('snet', sn.id) })), sn, `Subnet ${sn.name}`));
        body.append(s('text', { x: x + 22, y: ry + 15 }, trunc(`${sn.name}  ${sn.prefix || ''}`, 34)));
        [['nsg', 'NSG'], ['routeTable', 'UDR'], ['natGateway', 'NAT'], ['awsRouteTable', 'RT'], ['nacl', 'NACL']].filter(([k]) => sn[k]).forEach(([k, t], j) => {
          const bx = x + CW - 46 - j * 34;
          body.append(s('rect', { x: bx, y: ry + 4, width: 30, height: 13, rx: 3, class: 'pill' }, s('title', {}, `${t}: ${byId(sn[k])?.name || sn[k]}`)), s('text', { x: bx + 15, y: ry + 14, class: 'ptext' }, t));
        });
        pos[sn.id] = { x: x + CW / 2, y: ry + rh / 2 };
        flag(sn.id, x + 14, ry + 9);
        chips.forEach((r, j) => {
          const px = x + 12 + (j % 2) * (CHIP_W + 6), py = ry + 24 + Math.floor(j / 2) * 36;
          body.append(hot(s('g', {}, [
            s('rect', { x: px, y: py, width: CHIP_W, height: 32, rx: 5, class: cls('chip' + (tag(r) === 'NVA' ? ' nva' : ''), r.id) }),
            s('text', { x: px + 6, y: py + 13 }, `${tag(r)} ${trunc(r.name, 17)}`),
            s('text', { x: px + 6, y: py + 26, class: 'chip2' }, trunc(`${r.ip || 'no IP'}${r.publicIp ? ' · ' + r.publicIp : ''}`, 24)),
            s('title', {}, `${SC[r.type].label}: ${r.name}`)]), r, `${SC[r.type].label} ${r.name}`));
          pos[r.id] = { x: px + CHIP_W / 2, y: py + 16 };
          flag(r.id, px + CHIP_W - 6, py + 6);
        });
      }
    }
    for (const gl of items.filter(i => SC[i.type].cat === 'global')) {
      const x = n(gl.x), y = n(gl.y);
      body.append(hot(s('g', {}, [
        s('rect', { x, y, width: 176, height: 44, rx: 8, class: cls('card', gl.id) }),
        s('text', { x: x + 8, y: y + 17, class: 'ctitle' }, `${tag(gl)} ${trunc(gl.name, 18)}`),
        s('text', { x: x + 8, y: y + 33, class: 'csub' }, trunc(gl.ip || gl.fqdn || gl.os || gl.bandwidth || '', 28))]), gl, `${SC[gl.type].label} ${gl.name}, drag to move`, true));
      pos[gl.id] = { x: x + 88, y: y + 22 };
      flag(gl.id, x + 170, y + 6);
      W = Math.max(W, x + 240); H = Math.max(H, y + 100);
    }
    // links: [owner id, from, to, css class, is a real link item]
    const lines = [];
    for (const i of items) {
      if (i.type === 'peering') lines.push([i.id, i.from, i.to, 'peering', 1]);
      else if (i.type === 'vpnConnection') lines.push([i.id, i.gateway, i.site, 'vpn', 1]);
      else if (i.type === 'erConnection') lines.push([i.id, i.gateway, i.circuit, 'er', 1]);
      else if (i.type === 'hubConnection') lines.push([i.id, i.hub, i.vnet, 'hubc', 1]);
      else if (i.type === 'globalReach') lines.push([i.id, i.a, i.b, 'reach', 1]);
      else if (i.type === 'vpcPeering') lines.push([i.id, i.from, i.to, 'pcx', 1]);
      else if (i.type === 'awsVpnConnection') lines.push([i.id, i.gatewayType === 'Transit gateway' ? i.tgw : i.vpc, i.customer, 'vpn aws', 1]);
      else if (i.type === 'tgwAttachment') { const t = byId(i.target); lines.push([i.id, i.tgw, t?.type === 'awsVpnConnection' ? t.customer : i.target, 'tgwa', 1]); }
      else if (i.type === 'dxVif') lines.push([i.id, i.site, i.dxGateway, 'dx', 1]);
      else if (i.type === 'dxAssociation') lines.push([i.id, i.dxGateway, i.vpc, 'dx', 1]);
      else if (i.type === 'vpceGateway') lines.push([i.id, i.vpc, i.service, 'thin']);
      else if (i.type === 'onprem' && i.erCircuit) lines.push([i.id, i.id, i.erCircuit, 'thin']);
      else if (i.type === 'p2sClient' && i.gateway) lines.push([i.id, i.id, i.gateway, 'thin']);
    }
    for (const [id, a, b, c, real] of lines) {
      let p = pos[a], q = pos[b];
      if (!p || !q) continue;
      if (c.includes('aws')) { p = { x: p.x, y: p.y + 8 }; q = { x: q.x, y: q.y + 8 }; } // keep the AWS side of a VPN visible next to the Azure side
      const pts = { x1: p.x, y1: p.y, x2: q.x, y2: q.y }, it = byId(id);
      links.append(hot(s('g', {}, [s('line', { ...pts, class: cls('ln ' + c, id) }), s('line', { ...pts, class: 'hit' })]), it, `${SC[it.type].label} ${it.name}`));
      if (real) { pos[id] = { x: (p.x + q.x) / 2, y: (p.y + q.y) / 2 }; flag(id, pos[id].x, pos[id].y); }
    }
    $('content').replaceChildren(links, body, top);
    $('svg').setAttribute('width', W); $('svg').setAttribute('height', H);
  }
  const posOf = id => pos[id] || null; // centre of the drawn element; null for policies and unknown ids

  // ---------- palette ----------
  function freePos() {
    const w = $('canvasWrap'), used = topo.items.filter(i => i.x !== undefined);
    for (let k = 0; k < 80; k++) {
      const x = w.scrollLeft + 20 + (k % 3) * 330, y = w.scrollTop + 20 + Math.floor(k / 3) * 280;
      if (!used.some(i => Math.abs(n(i.x) - x) < 160 && Math.abs(n(i.y) - y) < 100)) return { x, y };
    }
    return { x: 20, y: 20 };
  }
  function add(type, props) {
    const it = E.createItem(topo, type, props);
    topo.items.push(it); sel = it.id; tab = 'inspector'; palKey = null; refresh(true);
    return it;
  }
  function addRes(type, subnetId, extra) {
    const props = { subnet: subnetId, ip: E.nextFreeIp(topo, subnetId), ...extra };
    if (PUBLIC_IP.includes(type)) props.publicIp = E.nextPublicIp(topo);
    if (extra?.ipForwarding) props.name = uniqName('nva-');
    if (!props.ip && type !== 'dnsResolver') msg('Subnet has no free address.', true);
    add(type, props);
  }
  function uniqName(base) {
    const names = new Set(topo.items.map(i => i.name));
    let n = 1;
    while (names.has(base + n)) n++;
    return base + n;
  }
  function addSubnet(c) {
    const base = U.parseCidr(String(c.addressSpace || '').split(/[\s,]+/)[0]);
    if (!base || base.len > 24) return msg(`${c.name} needs an address space of /24 or larger.`, true);
    const used = topo.items.filter(i => i.type === 'subnet' && i.parent === c.id).map(i => U.parseCidr(i.prefix)).filter(Boolean);
    for (let a = base.net; a < base.net + 2 ** (32 - base.len); a += 256) {
      const cand = U.parseCidr(U.intToIp(a) + '/24');
      if (!used.some(u => U.overlaps(u, cand))) return add('subnet', { parent: c.id, prefix: cand.text, name: uniqName(c.type === 'vpc' ? 'subnet-' : 'snet-') });
    }
    msg(`No free /24 left in ${c.name}.`, true);
  }
  function drawPalette() {
    const cur = byId(sel);
    const tgt = cur && (cur.type === 'subnet' ? cur.id : byId(cur.subnet)?.type === 'subnet' ? cur.subnet : null);
    const cont = cur && ['vnet', 'onprem', 'vpc'].includes(cur.type) ? cur : null;
    const key = `${tgt}|${cont?.id}`;
    if (key === palKey) return; // keep focus on the buttons while nothing relevant changed
    palKey = key;
    const nav = $('palette'); nav.replaceChildren();
    const search = h('input', { type: 'search', id: 'palsearch', placeholder: 'Search resources (e.g. aws, firewall)', 'aria-label': 'Search the palette', autocomplete: 'off', value: palQuery,
      input: e => { palQuery = e.target.value; filterPalette(); }, keydown: e => { if (e.key === 'Escape') { e.target.value = palQuery = ''; filterPalette(); } } });
    // Cloud filter: show Azure, AWS and/or on-prem items. Items for both clouds (subnet, internet host, P2S client) always show.
    const clouds = h('fieldset', { class: 'clouds' }, [h('legend', {}, 'Show'), ...[['azure', 'Azure'], ['aws', 'AWS'], ['onprem', 'On-prem']].map(([k, t]) =>
      h('label', {}, [h('input', { type: 'checkbox', checked: palClouds.has(k), change: e => { e.target.checked ? palClouds.add(k) : palClouds.delete(k); filterPalette(); } }), t]))]);
    nav.append(search, clouds, h('p', { id: 'palEmpty', class: 'hint', hidden: true }, 'No matching items.'));
    // Search text: label, type, cloud and category, so "aws", "policy" or "gateway" all work.
    const btn = (text, fn, dis, t) => h('button', { type: 'button', disabled: dis, click: fn, 'data-groups': groupsOf(t), 'data-search': [text, t, SC[t]?.cloud, SC[t]?.cat].filter(Boolean).join(' ').toLowerCase() }, text);
    const sec = (title, kids, hint) => { nav.append(h('h2', {}, title), h('div', { class: 'pal' }, kids)); if (hint) nav.append(h('p', { class: 'hint' }, hint)); };
    const simple = (title, cat) => sec(title, ofCat(cat).map(t => btn(SC[t].label, () => add(t, ['container', 'global'].includes(cat) ? freePos() : {}), false, t)));
    simple('Networks', 'container');
    simple('Edge & global', 'global');
    const tsn = byId(tgt);
    sec('Resources', [...ofCat('resource').map(t => btn(SC[t].label, () => addRes(t, tgt), !tgt || !fitsSubnet(t, tsn), t)), btn('NVA', () => addRes('vm', tgt, { ipForwarding: true }), !tgt || cloudOf(tsn) !== 'azure', 'nva appliance azure resource')], tgt ? null : 'Select a subnet (or a resource in one) first. Azure resources go in VNets, AWS resources in VPCs.');
    sec('Subnet', [btn('Subnet', () => addSubnet(cont), !cont, 'subnet')], cont ? null : 'Select a VNet, VPC or on-prem site first.');
    simple('Policies', 'policy');
    simple('Links', 'link');
    filterPalette();
  }
  // Palette groups for the cloud filter. A VM is also how you add an on-prem server, so it belongs to both.
  function groupsOf(t) {
    if (['subnet', 'internet', 'p2sClient'].includes(t)) return 'shared';
    if (t === 'onprem') return 'onprem';
    if (t === 'vm') return 'azure onprem';
    return SC[t]?.cloud === 'aws' ? 'aws' : 'azure'; // NVA (no type) is an Azure VM
  }
  function filterPalette() {
    const nav = $('palette'), words = palQuery.toLowerCase().split(/\s+/).filter(Boolean);
    const cloudOk = b => b.dataset.groups.split(' ').some(g => g === 'shared' || palClouds.has(g));
    for (const b of nav.querySelectorAll('.pal button')) b.hidden = !cloudOk(b) || !words.every(w => b.dataset.search.includes(w));
    let any = false;
    for (const box of nav.querySelectorAll('.pal')) {
      const shown = [...box.children].some(b => !b.hidden);
      any ||= shown;
      box.hidden = box.previousElementSibling.hidden = !shown;
      const hint = box.nextElementSibling;
      if (hint?.classList.contains('hint')) hint.hidden = !shown || words.length > 0 || palClouds.size < 3;
    }
    $('palEmpty').hidden = any;
  }

  // ---------- inspector ----------
  function ctl(o, k, kind, opts, id, aria, dis) {
    const set = v => { o[k] = v; changed(); }, a = { id, 'aria-label': aria, disabled: dis };
    if (kind === 'bool') return h('input', { ...a, type: 'checkbox', checked: !!o[k], change: e => set(e.target.checked) });
    if (kind === 'num') return h('input', { ...a, type: 'number', value: o[k] ?? '', input: e => set(e.target.value === '' ? '' : Number(e.target.value)) });
    if (kind === 'select') {
      const list = o[k] == null || opts.includes(o[k]) ? opts : [...opts, o[k]];
      const e = h('select', { ...a, change: ev => set(ev.target.value) }, list.map(x => h('option', { value: x }, x === '' ? '(none)' : x)));
      e.value = o[k] ?? list[0];
      return e;
    }
    return h('input', { ...a, type: 'text', value: o[k] ?? '', input: e => set(e.target.value) });
  }
  function checks(it, f) {
    const opts = f.kind === 'multi' ? f.options.map(o => [o, o]) : topo.items.filter(i => f.types.includes(i.type)).map(i => [i.id, label(i)]);
    const cur = Array.isArray(it[f.key]) ? it[f.key] : [];
    const fs = h('fieldset', {}, h('legend', {}, f.label || f.key));
    if (!opts.length) fs.append(h('span', { class: 'hint' }, '(none available)'));
    for (const [v, t] of opts) {
      const id = 'f' + ++uid;
      fs.append(h('label', { class: 'chk', for: id }, [h('input', { type: 'checkbox', id, checked: cur.includes(v), change: e => {
        const a = (Array.isArray(it[f.key]) ? it[f.key] : []).filter(x => x !== v);
        if (e.target.checked) a.push(v);
        it[f.key] = a; changed();
      } }), t]));
    }
    return fs;
  }
  function gridFor(it, f) {
    const box = h('div', { class: 'tbl' });
    if (!Array.isArray(it[f.key])) it[f.key] = [];
    const rows = it[f.key];
    const draw = () => {
      box.replaceChildren(
        h('table', { class: 'grid' }, [
          h('thead', {}, h('tr', {}, [...f.columns.map(c => h('th', {}, c.key)), h('th', {}, ''), ])),
          h('tbody', {}, rows.map((r, ri) => h('tr', {}, [
            ...f.columns.map(c => h('td', {}, ctl(r, c.key, c.kind || 'text', c.options, null, `${c.key} row ${ri + 1}`))),
            h('td', {}, h('button', { type: 'button', 'aria-label': `Delete row ${ri + 1}`, click: () => { rows.splice(ri, 1); changed(); draw(); } }, '×'))])))]),
        h('button', { type: 'button', click: () => {
          // New rows get the next free priority (100, 110, ...) and start enabled/healthy, like Azure.
          const small = ['origins', 'endpoints'].includes(f.key); // origin/endpoint priority is 1, 2, 3...
          const nextPri = small ? Math.max(0, ...rows.map(r => Number(r.priority) || 0)) + 1 : Math.max(90, ...rows.map(r => Number(r.priority) || 0)) + 10;
          rows.push(Object.fromEntries(f.columns.map(c => [c.key,
            c.key === 'priority' ? nextPri : c.key === 'weight' ? 1 : c.kind === 'num' ? 0 : c.kind === 'bool' ? ['enabled', 'healthy'].includes(c.key) : c.kind === 'select' ? c.options[0] : ''])));
          changed(); draw();
        } }, 'Add row'));
    };
    draw();
    return box;
  }
  function fieldRow(it, f) {
    const id = 'f' + ++uid, text = f.label || f.key;
    if (f.kind === 'refs' || f.kind === 'multi') return h('div', { class: 'row' }, checks(it, f));
    let c;
    if (f.kind === 'table') c = gridFor(it, f);
    else if (f.kind === 'ref') {
      const cand = topo.items.filter(i => f.types.includes(i.type)), v = it[f.key] || '';
      const o = [h('option', { value: '' }, '(none)'), ...cand.map(i => h('option', { value: i.id }, label(i)))];
      if (v && !cand.some(i => i.id === v)) o.push(h('option', { value: v }, v + ' (missing)'));
      c = h('select', { id, disabled: f.readonly, change: e => { it[f.key] = e.target.value; changed(); } }, o);
      c.value = v;
    } else c = ctl(it, f.key, f.kind, f.options, id, null, f.readonly);
    return h('div', { class: 'row' }, f.kind === 'bool' ? h('label', { class: 'chk', for: id }, [c, text]) : [h('label', { for: id }, text), c]);
  }
  function remove(id) {
    const gone = new Set([id]);
    for (const i of topo.items) if (i.type === 'subnet' && gone.has(i.parent)) gone.add(i.id);
    for (const i of topo.items) if (SC[i.type].cat === 'resource' && gone.has(i.subnet)) gone.add(i.id);
    if (gone.size > 1 && !confirm(`Delete this item and ${gone.size - 1} child item(s)?`)) return;
    topo.items = topo.items.filter(i => !gone.has(i.id));
    for (const i of topo.items) for (const f of SC[i.type].fields) {
      if (f.kind === 'ref' && gone.has(i[f.key])) i[f.key] = '';
      else if (f.kind === 'refs' && Array.isArray(i[f.key])) i[f.key] = i[f.key].filter(x => !gone.has(x));
    }
    palKey = null; refresh(true);
  }
  const tbl = (cols, rows, rowCls) => h('div', { class: 'tbl' }, h('table', { class: 'grid' }, [
    h('thead', {}, h('tr', {}, cols.map(c => h('th', {}, c)))),
    h('tbody', {}, rows.map(r => h('tr', { class: rowCls ? rowCls(r) : null }, cols.map(c => h('td', {}, String(r[c] ?? ''))))))]));
  function drawInspector() {
    const box = $('p-inspector'), it = byId(sel);
    box.replaceChildren(); toolsFn = null;
    if (!it) return box.append(h('p', { class: 'hint' }, 'Select an item on the canvas, or pick one in the Policies or Advisor tab.'));
    const S = SC[it.type];
    box.append(h('h2', {}, S.label), h('p', { class: 'id' }, 'id: ' + it.id), h('p', { class: 'info' }, S.info));
    for (const f of S.fields) if (!f.cloud || it.type !== 'subnet' || f.cloud === cloudOf(it)) box.append(fieldRow(it, f));
    const act = h('div', { class: 'actions' }, h('button', { type: 'button', class: 'danger', click: () => remove(it.id) }, 'Delete'));
    if (['vnet', 'onprem', 'vpc'].includes(it.type)) act.append(h('button', { type: 'button', click: () => addSubnet(it) }, 'Add subnet'));
    if (it.type === 'subnet') {
      const t = h('select', { id: 'addtype', 'aria-label': 'Resource type' }, ofCat('resource').filter(x => fitsSubnet(x, it)).map(x => h('option', { value: x }, SC[x].label)));
      act.append(h('button', { type: 'button', click: () => addRes(t.value, it.id) }, 'Add resource'), t);
    }
    box.append(act);
    if (!['subnet', 'vm', 'ec2', 'tgwRouteTable'].includes(it.type)) return;
    const nw = h('div');
    box.append(h('h2', {}, 'Network Watcher'), nw);
    toolsFn = () => {
      nw.replaceChildren();
      try {
        const sm = E.sim(topo);
        if (it.type === 'subnet' || it.type === 'tgwRouteTable') {
          const rt = sm.effectiveRoutes(it.id);
          nw.append(h('h4', {}, 'Effective routes'), rt.length ? tbl(['prefix', 'nextHop', 'nextHopIp', 'source', 'state', 'name'], rt, r => (r.state === 'Active' ? null : 'off')) : h('p', { class: 'hint' }, 'No routes (only VNet and VPC subnets have them).'));
        } else {
          const groups = sm.effectiveSecurityRules(it.id);
          nw.append(h('h4', {}, 'Effective security rules'));
          if (!groups.length) nw.append(h('p', { class: 'hint' }, 'No rules apply.'));
          for (const g of groups) nw.append(h('h4', {}, g.where), tbl(['name', 'priority', 'direction', 'access', 'protocol', 'source', 'destination', 'ports'], g.rules));
        }
      } catch (e) { nw.append(h('p', { class: 'err' }, 'Error: ' + e.message)); }
    };
    toolsFn();
    if (!['vm', 'ec2'].includes(it.type)) return;
    const f = (text, c) => h('label', {}, [text, c]);
    const dir = h('select', {}, ['Inbound', 'Outbound'].map(x => h('option', {}, x))), pr = h('select', {}, ['TCP', 'UDP', 'ICMP'].map(x => h('option', {}, x)));
    const port = h('input', { type: 'number', value: 443, style: 'width:70px' }), ip = h('input', { type: 'text', value: '203.0.113.10', style: 'width:110px' }), out = h('div');
    box.append(h('h4', {}, 'IP flow verify'), h('form', { class: 'ipf', submit: e => {
      e.preventDefault();
      try {
        const r = E.sim(topo).ipFlowVerify(it.id, dir.value, pr.value, port.value, ip.value.trim());
        out.replaceChildren(h('p', { class: r.ok ? 'ok' : 'bad' }, (r.ok ? 'Allowed: ' : 'Denied: ') + r.msg), h('ul', {}, r.steps.map(x => h('li', {}, `${mark(x.ok)} ${x.msg}`))));
      } catch (er) { out.replaceChildren(h('p', { class: 'err' }, 'Error: ' + er.message)); }
    } }, [f('Direction', dir), f('Protocol', pr), f('Port', port), f('Remote IP', ip), h('button', { type: 'submit' }, 'Check')]), out);
  }

  // ---------- policies and advisor lists ----------
  const pick = i => h('button', { type: 'button', class: sel === i.id ? 'on' : null, click: () => select(i.id) }, label(i));
  function drawPolicies() {
    const box = $('p-policies'); box.replaceChildren();
    for (const t of [...ofCat('policy'), ...ofCat('link')]) {
      const its = topo.items.filter(i => i.type === t);
      if (its.length) box.append(h('h3', {}, `${SC[t].label} (${its.length})`), h('ul', { class: 'list' }, its.map(i => h('li', {}, pick(i)))));
    }
    if (!box.firstChild) box.append(h('p', { class: 'hint' }, 'No policies or links yet. Add them from the palette.'));
  }
  function drawAdvisor(adv) {
    const box = $('p-advisor'), names = { error: 'Errors', warn: 'Warnings', info: 'Info' };
    box.replaceChildren();
    for (const lv of ['error', 'warn', 'info']) {
      const l = adv.filter(a => a.level === lv);
      if (!l.length) continue;
      box.append(h('div', { class: 'lvl-' + lv }, [h('h3', {}, `${names[lv]} (${l.length})`), h('ul', { class: 'list' }, l.map(a => h('li', {},
        byId(a.id) ? h('button', { type: 'button', click: () => select(a.id) }, a.msg) : h('span', {}, a.msg))))]));
    }
    if (!adv.length) box.append(h('p', { class: 'ok' }, 'No problems found.'));
    const e = adv.filter(a => a.level === 'error').length, w = adv.filter(a => a.level === 'warn').length;
    $('tab-advisor').textContent = 'Advisor' + (e || w ? ` (${e}E ${w}W)` : '');
  }

  // ---------- traffic ----------
  function fillTraffic() {
    const src = $('t-src'), keep = src.value, names = new Set();
    src.replaceChildren(...topo.items.filter(i => ['vm', 'ec2', 'internet', 'p2sClient'].includes(i.type)).map(i => h('option', { value: i.id }, `${i.name} (${tag(i)})`)));
    src.value = keep;
    if (!src.value && src.options.length) src.selectedIndex = 0;
    for (const i of topo.items) {
      if (['resource', 'global'].includes(SC[i.type].cat)) names.add(i.name);
      if (i.fqdn) names.add(i.fqdn);
      for (const r of ['privateDnsZone', 'privateHostedZone', 'onprem'].includes(i.type) ? i.records || i.dnsRecords || [] : []) if (r.name) names.add(i.type === 'onprem' ? r.name : r.name === '@' ? i.name : `${r.name}.${i.name}`);
    }
    $('t-dl').replaceChildren(...[...names].filter(Boolean).map(x => h('option', { value: x })));
  }
  function stopAnim() {
    anim++;
    $('dot').setAttribute('visibility', 'hidden');
    document.querySelectorAll('#hops li.cur').forEach(li => li.classList.remove('cur'));
  }
  function animate(r) {
    const my = ++anim, dot = $('dot'), steps = [];
    let last;
    r.hops.forEach((hp, i) => { if (posOf(hp.at) && hp.at !== last) steps.push({ i, p: posOf(hp.at) }); last = hp.at; });
    if (!steps.length) return;
    const at = k => {
      document.querySelectorAll('#hops li.cur').forEach(li => li.classList.remove('cur'));
      const li = $('hops')?.children[steps[k].i];
      if (li) { li.classList.add('cur'); li.scrollIntoView({ block: 'nearest' }); }
    };
    dot.setAttribute('class', ''); dot.setAttribute('visibility', 'visible');
    dot.setAttribute('cx', steps[0].p.x); dot.setAttribute('cy', steps[0].p.y); at(0);
    const next = k => {
      if (my !== anim) return;
      if (k >= steps.length) { dot.setAttribute('class', r.result === 'delivered' ? 'ok' : 'bad'); return; }
      const a = steps[k - 1].p, b = steps[k].p, t0 = performance.now();
      const tick = now => {
        if (my !== anim) return;
        const t = Math.min(1, (now - t0) / 350);
        dot.setAttribute('cx', a.x + (b.x - a.x) * t); dot.setAttribute('cy', a.y + (b.y - a.y) * t);
        if (t < 1) requestAnimationFrame(tick); else { at(k); next(k + 1); }
      };
      requestAnimationFrame(tick);
    };
    next(1);
  }
  function runTrace(flow, expect) {
    stopAnim();
    let r;
    try { r = E.trace(topo, flow); } catch (e) { r = { result: 'blocked', hops: [{ at: null, msg: 'Engine error: ' + e.message, ok: false }], alert: null }; }
    const good = r.result === 'delivered';
    $('t-res').replaceChildren(
      h('div', { class: 'banner ' + (good ? 'ok' : 'bad') }, (good ? '✓ Delivered' : '✗ Blocked') + (expect && expect !== r.result ? ` (lab expected ${expect})` : '')),
      ...(r.alert ? [h('div', { class: 'alert' }, '⚠ ' + r.alert)] : []),
      h('ol', { id: 'hops' }, r.hops.map(hp => h('li', { class: hp.ok === false ? 'bad' : hp.ok ? 'ok' : null }, h('button', { type: 'button', click: () => byId(hp.at) && select(hp.at) }, [h('span', { class: 'mk' }, mark(hp.ok)), hp.msg])))));
    flowLog.unshift({ t: new Date().toLocaleTimeString(), text: `${byId(flow.src)?.name || flow.src} → ${flow.dst}`, result: r.result });
    flowLog.length = Math.min(flowLog.length, 50);
    $('log').replaceChildren(...flowLog.map(l => h('li', { class: l.result }, `${l.t} ${l.text}: ${l.result}`)));
    animate(r);
  }
  function drawFlows() {
    const box = $('flows'), L = LABS[lab];
    box.replaceChildren();
    $('labdesc').textContent = L ? L.description : '';
    if (L) for (const f of L.flows) box.append(h('button', { type: 'button', click: () => {
      const fl = f.flow;
      $('t-src').value = fl.src; $('t-dst').value = fl.dst; $('t-proto').value = fl.protocol || 'TCP'; $('t-port').value = fl.port ?? '';
      $('t-host').value = fl.host || ''; $('t-path').value = fl.path || ''; $('t-pay').value = fl.payload || 'normal'; $('t-bas').checked = !!fl.bastion;
      runTrace({ ...fl }, f.expect);
    } }, `${f.label} — expect: ${f.expect}`));
  }

  // ---------- IaC: goose-style builder and file import ----------
  // New items go into the topology one by one, so freePos() sees the ones placed before.
  function addItems(items) {
    if (topo.items.length + items.length > 3000) throw new Error('the canvas would have more than 3000 items.');
    const placed = items.filter(it => ['container', 'global'].includes(SC[it.type].cat));
    if (placed.length > 1) { // several boxes: columns below the current drawing, by the height each box will have (as drawCanvas draws it)
      const all = [...topo.items, ...items];
      const height = it => {
        if (SC[it.type].cat !== 'container') return 44;
        if (it.type === 'vwanHub') return 76;
        let h = 46;
        for (const sn of all.filter(i => i.type === 'subnet' && i.parent === it.id)) h += 32 + Math.ceil(all.filter(r => SC[r.type].cat === 'resource' && r.subnet === sn.id).length / 2) * 36;
        return Math.max(60, h);
      };
      const top = Math.max(0, ...topo.items.filter(i => i.y !== undefined).map(i => n(i.y) + height(i))) + 20, bottom = [top, top, top, top];
      for (const it of placed) {
        const c = bottom.indexOf(Math.min(...bottom));
        Object.assign(it, { x: 20 + c * 330, y: bottom[c] });
        bottom[c] += height(it) + 30;
      }
    }
    for (const it of items) {
      if (placed.length === 1 && it === placed[0]) Object.assign(it, freePos());
      topo.items.push(it);
    }
    palKey = null;
    if (items.length) sel = items[0].id;
    refresh(true);
  }
  const report = (box, head, notes, bad) => box.replaceChildren(h('p', { class: bad ? 'err' : 'ok' }, head), ...(notes.length ? [h('ul', { class: 'notes' }, notes.map(t => h('li', {}, t)))] : []));
  function importIac(files) {
    const box = $('iac-report');
    tab = 'iac'; setTab();
    try {
      const r = IMP.importFiles(files, topo, E);
      addItems(r.items);
      tab = 'iac'; setTab();
      report(box, `Imported ${r.items.length} item(s) from ${files.map(f => f.name).join(', ')}.`, r.notes, !r.items.length);
      msg(`Imported ${r.items.length} item(s).`, !r.items.length);
    } catch (er) { report(box, 'Import failed: ' + er.message, [], true); msg('Import failed.', true); }
  }
  const iacState = { res: null, inputs: {}, code: {}, fmt: I.FORMATS[0] };
  // Form fields that name an existing resource get the names of matching canvas items as suggestions.
  const CANVAS_LISTS = { vnet: 'vnet', remote_vnet: 'vnet', subnet: 'subnet', nsg: 'nsg', route_table: 'routeTable', nat_gateway: 'natGateway', target: 'paas' };
  function fillIacLists() {
    for (const t of new Set(Object.values(CANVAS_LISTS)))
      $('iac-canvas-' + t)?.replaceChildren(...[...new Set(topo.items.filter(i => i.type === t).map(i => i.name))].map(v => h('option', { value: v })));
  }
  function iacField(f) {
    const id = 'iac-' + f.key, help = f.help ? h('p', { class: 'hint' }, f.help) : null;
    let c, get;
    if (f.kind === 'bool') {
      c = h('input', { type: 'checkbox', id, checked: !!f.default });
      get = () => c.checked;
      return { row: h('div', { class: 'row' }, [h('label', { class: 'chk', for: id }, [c, f.label]), help]), get };
    }
    if (f.kind === 'multi') {
      const boxes = f.choices.map(x => [x, h('input', { type: 'checkbox', checked: f.default.includes(x) })]);
      get = () => boxes.filter(([, b]) => b.checked).map(([x]) => x);
      return { row: h('div', { class: 'row' }, [h('fieldset', {}, [h('legend', {}, f.label), ...boxes.map(([x, b]) => h('label', { class: 'chk' }, [b, x]))]), help]), get };
    }
    if (f.kind === 'lines' || f.kind === 'code') c = h('textarea', { id, rows: Math.max(f.kind === 'code' ? 7 : 3, String(f.default).split('\n').length + 1), spellcheck: 'false', class: 'mono' });
    else if (f.kind === 'choice' && !f.editable) c = h('select', { id }, f.choices.map(x => h('option', { value: x }, x)));
    else {
      const dl = f.kind === 'choice' ? 'iac-dl-' + f.key : Object.hasOwn(CANVAS_LISTS, f.key) ? 'iac-canvas-' + CANVAS_LISTS[f.key] : null;
      c = h('input', { id, type: 'text', autocomplete: 'off', list: dl });
    }
    c.value = String(f.default ?? '');
    get = () => c.value;
    const kids = [h('label', { for: id }, f.label + (f.required ? '' : ' (optional)')), c];
    if (f.kind === 'choice' && f.editable) kids.push(h('datalist', { id: 'iac-dl-' + f.key }, f.choices.map(x => h('option', { value: x }))));
    return { row: h('div', { class: 'row' }, [...kids, help]), get };
  }
  function pickRes(res) {
    iacState.res = res; iacState.inputs = {}; iacState.code = {};
    const form = $('iac-form');
    form.replaceChildren(h('p', { class: 'info' }, res.notes || `${res.category}: ${res.name}.`));
    for (const f of res.fields) { const x = iacField(f); iacState.inputs[f.key] = x.get; form.append(x.row); }
    fillIacLists(); showCode(); $('iac-out').replaceChildren();
  }
  function showCode() {
    const fmt = iacState.fmt;
    for (const f of I.FORMATS) $('iac-t-' + f).setAttribute('aria-selected', f === fmt);
    $('iac-code').value = iacState.code[fmt] ?? (Object.keys(iacState.code).length ? `(not selected: tick ${fmt} and press Honk)` : '');
  }
  function honk() {
    const res = iacState.res, out = $('iac-out');
    const formats = I.FORMATS.filter(f => $('iac-f-' + f).checked), raw = Object.fromEntries(Object.entries(iacState.inputs).map(([k, g]) => [k, g()]));
    if (!formats.length && !$('iac-canvas').checked) return report(out, 'Honk? Tick an output format or "Add to canvas".', [], true);
    const { code, errors } = I.generate(res, raw, formats);
    iacState.code = code; showCode(); // stale code is never shown: errors clear it
    if (errors.length) return report(out, 'HONK! Fix these first:', errors, true);
    if (formats.length && !formats.includes(iacState.fmt)) { iacState.fmt = formats[0]; showCode(); }
    const notes = [], w = res.warn && res.warn(I.validate(res, raw).values);
    if (w) notes.push('Careful: ' + w);
    let made = 0;
    if ($('iac-canvas').checked) {
      // One mapping for both paths: the builder's ARM template goes through the same importer as an uploaded file.
      const tplText = I.pyJson(I.armTemplate(res, I.validate(res, raw).values));
      try { const r = IMP.importFiles([{ name: 'builder.json', text: tplText }], topo, E); addItems(r.items); made = r.items.length; notes.push(...r.notes); tab = 'iac'; setTab(); }
      catch (er) { notes.push('Canvas: ' + er.message); }
    }
    report(out, `Honk! ${formats.length ? `${formats.join(', ')} ready. ` : ''}${$('iac-canvas').checked ? `${made} item(s) added to the canvas.` : ''}`, notes, false);
  }
  // Export the whole canvas. The names go into the code, so they are checked here as Azure checks them.
  function exportCanvas() {
    const out = $('iac-export-report'), rg = $('iac-x-rg').value.trim(), loc = $('iac-x-loc').value.trim();
    if (!/^[A-Za-z0-9_.()-]{0,89}[A-Za-z0-9_()-]$/.test(rg)) return report(out, 'Resource group: 1-90 letters, numbers, _ . ( ) -; do not end with .', [], true);
    if (loc && !/^[a-z0-9]{2,40}$/.test(loc)) return report(out, 'Location: an Azure region short name, such as westeurope (blank = the region of the first VNet).', [], true);
    try {
      const r = EXP.exportTopology(topo, { rg, location: loc || undefined });
      iacState.code = r.code; showCode();
      report(out, `Exported ${r.exported} canvas item(s) as Terraform, Bicep and ARM. Use the code tabs below to copy or save it.`, r.notes, !r.exported);
    } catch (er) { report(out, 'Export failed: ' + er.message, [], true); }
  }
  function drawIac() {
    const pick = h('select', { id: 'iac-res', 'aria-label': 'Resource type', change: e => pickRes(I.CATALOG[+e.target.value]) });
    for (const cat of [...new Set(I.CATALOG.map(r => r.category))])
      pick.append(h('optgroup', { label: cat }, I.CATALOG.map((r, i) => [r, i]).filter(([r]) => r.category === cat).map(([r, i]) => h('option', { value: i }, r.name))));
    const fmts = I.FORMATS.map(f => h('label', { class: 'chk' }, [h('input', { type: 'checkbox', id: 'iac-f-' + f, checked: true }), f]));
    const tabs = h('div', { class: 'codetabs', role: 'tablist' }, I.FORMATS.map(f => h('button', { type: 'button', role: 'tab', id: 'iac-t-' + f, click: () => { iacState.fmt = f; showCode(); } }, f)));
    const copy = () => { const t = $('iac-code').value; if (!t || t.startsWith('(not selected')) return msg('Nothing to copy yet. Press Honk first.', true); navigator.clipboard?.writeText(t).then(() => msg(`${iacState.fmt} copied.`), () => msg('The browser blocked the clipboard. Select the code and copy it.', true)); };
    const saveCode = () => {
      const t = iacState.code[iacState.fmt];
      if (!t) return msg('Nothing to save yet. Press Honk first.', true);
      const a = h('a', { href: URL.createObjectURL(new Blob([t], { type: 'text/plain' })), download: 'main' + I.EXTENSIONS[iacState.fmt] });
      document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    };
    $('p-iac').replaceChildren(
      h('h2', {}, 'Import Terraform, Bicep or ARM'),
      h('p', { class: 'hint' }, 'Adds the networks, subnets, policies and resources in the files to the canvas. Select all .tf files of one module together.'),
      h('div', { class: 'actions' }, h('button', { type: 'button', click: () => $('iacfile').click() }, 'Choose files…')),
      h('div', { id: 'iac-report', 'aria-live': 'polite' }),
      h('h2', {}, 'Export the canvas'),
      h('p', { class: 'hint' }, 'Writes the Azure items on the canvas as one template. Passwords and VPN keys are deploy-time parameters.'),
      h('div', { class: 'row' }, [h('label', { for: 'iac-x-rg' }, 'Resource group'), h('input', { id: 'iac-x-rg', type: 'text', value: 'rg-pocket-cloud', autocomplete: 'off' })]),
      h('div', { class: 'row' }, [h('label', { for: 'iac-x-loc' }, 'Location (blank = region of the first VNet)'), h('input', { id: 'iac-x-loc', type: 'text', autocomplete: 'off' })]),
      h('div', { class: 'actions' }, h('button', { type: 'button', id: 'iac-export', click: exportCanvas }, 'Export canvas')),
      h('div', { id: 'iac-export-report', 'aria-live': 'polite' }),
      h('h2', {}, 'Create a resource'),
      h('div', { class: 'row' }, [h('label', { for: 'iac-res' }, 'Resource'), pick]),
      h('div', { id: 'iac-form' }),
      ...[...new Set(Object.values(CANVAS_LISTS))].map(t => h('datalist', { id: 'iac-canvas-' + t })),
      h('div', { class: 'actions' }, [h('span', {}, 'Output as:'), ...fmts]),
      h('div', { class: 'actions' }, [h('label', { class: 'chk' }, [h('input', { type: 'checkbox', id: 'iac-canvas', checked: true }), 'Add to canvas']), h('button', { type: 'button', class: 'honk', click: honk }, 'Honk! Create')]),
      h('div', { id: 'iac-out', 'aria-live': 'polite' }),
      h('div', { class: 'actions' }, [tabs, h('button', { type: 'button', click: copy }, 'Copy'), h('button', { type: 'button', click: saveCode }, 'Save…')]),
      h('textarea', { id: 'iac-code', class: 'mono code', readonly: true, rows: 16, wrap: 'off', spellcheck: 'false', 'aria-label': 'Generated code' }));
    pickRes(I.CATALOG[0]);
  }

  // ---------- wiring ----------
  drawIac();
  $('importIac').addEventListener('click', () => { tab = 'iac'; setTab(); $('iacfile').click(); });
  $('exportIac').addEventListener('click', () => { tab = 'iac'; setTab(); exportCanvas(); $('iac-export-report').scrollIntoView({ block: 'nearest' }); });
  $('iacfile').addEventListener('change', async e => {
    const files = [...e.target.files];
    e.target.value = '';
    if (!files.length) return;
    if (files.reduce((n, f) => n + f.size, 0) > 5e6) { tab = 'iac'; setTab(); return report($('iac-report'), 'Import failed: the files are larger than 5 MB.', [], true); }
    importIac(await Promise.all(files.map(async f => ({ name: f.name, text: await f.text() }))));
  });
  LABS.forEach((l, i) => $('lab').append(h('option', { value: i }, l.name)));
  $('load').addEventListener('click', () => loadLab(+$('lab').value));
  $('new').addEventListener('click', () => setTopo([], -1));
  $('save').addEventListener('click', download);
  $('open').addEventListener('click', () => $('file').click());
  $('file').addEventListener('change', async e => {
    const f = e.target.files[0];
    e.target.value = '';
    if (!f) return;
    try { const o = parseTopo(await f.text()); setTopo(o.items, -1); msg(`Loaded ${o.items.length} items from ${f.name}.`); } catch (er) { msg('Open failed: ' + er.message, true); }
  });
  $('tabs').addEventListener('click', e => { if (e.target.dataset.tab) { tab = e.target.dataset.tab; setTab(); } });
  $('tform').addEventListener('submit', e => {
    e.preventDefault();
    runTrace({ src: $('t-src').value, dst: $('t-dst').value.trim(), protocol: $('t-proto').value, port: $('t-port').value, host: $('t-host').value.trim(), path: $('t-path').value.trim(), payload: $('t-pay').value, bastion: $('t-bas').checked });
  });
  window.azpt = { posOf, get topo() { return topo; } }; // debugging hook

  let start = null;
  try { const raw = localStorage.getItem(KEY); if (raw) start = parseTopo(raw); } catch (e) { start = null; }
  if (start) { $('lab').value = Math.max(0, start.lab); setTopo(start.items, start.lab); } else loadLab(0);
})();
