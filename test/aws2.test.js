// Edge-case tests for the AWS Phase 2 part of the engine (Transit Gateway, Direct Connect, Route 53 Resolver, VPC endpoints).
// Expected values come from the vault note "AWS - Networking - Service Quick Reference" (sections Transit Gateway, Direct Connect,
// Route 53 Resolver and private hosted zones, VPC endpoints and PrivateLink) and "AWS - Networking - VPC Routing and Filtering" ([D][V]),
// not from what the engine currently does. Test names start with the note section in brackets.
const test = require('node:test');
const assert = require('node:assert');
const E = require('../engine.js');
const SCEN = require('../scenarios.js');

// ---------- helpers ----------
const mk = (type, p) => ({ ...E.createItem({ items: [] }, type), name: p.id, ...p });
const rule = (direction, protocol, ports, peer) => ({ direction, protocol, ports, peer, description: '' });
const sg = (id, rules) => mk('securityGroup', { id, rules });
const clone = o => JSON.parse(JSON.stringify(o));
function apply(items, mods = {}, extra = []) { // mods: id -> props to merge, or null to delete
  const out = [];
  for (const it of clone(items)) {
    if (mods[it.id] === null) continue;
    out.push(mods[it.id] ? { ...it, ...mods[it.id] } : it);
  }
  return [...out, ...extra];
}
const trace = (items, src, dst, port = 443, protocol = 'TCP') => E.trace({ items }, { src, dst, port, protocol });
const res = (...a) => trace(...a).result;
const lastMsg = r => r.hops[r.hops.length - 1].msg;
const allMsgs = r => r.hops.map(h => h.msg).join('\n');
const val = items => E.validate({ items });
const has = (v, level, re) => v.some(x => x.level === level && re.test(x.msg));
const er = (items, id) => E.sim({ items }).effectiveRoutes(id);
const dstIpOf = r => (r.hops[0].msg.match(/\(([\d.]+)\)$/) || [])[1]; // "<src> sends TCP/443 to <name> (<ip>)"
const passedAt = (r, id) => r.hops.some(h => h.at === id);
const ALL = [sg('sg-all', [rule('Inbound', '*', '*', '0.0.0.0/0'), rule('Outbound', '*', '*', '0.0.0.0/0')])];
const L7 = (mods, extra) => apply(SCEN[6].items, mods, extra);

// ---------- Transit gateway lab: vpc a, vpc b, one shared TGW route table ----------
const tg = (mods, extra) => apply([
  mk('tgw', { id: 'tgw' }),
  mk('vpc', { id: 'a', addressSpace: '10.1.0.0/16' }), mk('vpc', { id: 'b', addressSpace: '10.2.0.0/16' }),
  mk('subnet', { id: 'sa', parent: 'a', prefix: '10.1.1.0/24', awsRouteTable: 'rt-a', az: 'a' }),
  mk('subnet', { id: 'sa2', parent: 'a', prefix: '10.1.2.0/24', awsRouteTable: 'rt-a', az: 'b' }),
  mk('subnet', { id: 'sb', parent: 'b', prefix: '10.2.1.0/24', awsRouteTable: 'rt-b', az: 'a' }),
  mk('subnet', { id: 'sb2', parent: 'b', prefix: '10.2.2.0/24', awsRouteTable: 'rt-b', az: 'b' }),
  mk('ec2', { id: 'a1', subnet: 'sa', ip: '10.1.1.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'a2', subnet: 'sa2', ip: '10.1.2.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'b1', subnet: 'sb', ip: '10.2.1.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'b2', subnet: 'sb2', ip: '10.2.2.10', securityGroups: ['sg-all'] }),
  ...ALL,
  mk('awsRouteTable', { id: 'rt-a', routes: [{ destination: '10.0.0.0/8', target: 'tgw' }] }),
  mk('awsRouteTable', { id: 'rt-b', routes: [{ destination: '10.0.0.0/8', target: 'tgw' }] }),
  mk('tgwRouteTable', { id: 'T', tgw: 'tgw' }),
  mk('tgwAttachment', { id: 'att-a', tgw: 'tgw', target: 'a', subnets: ['sa', 'sa2'], routeTable: 'T', propagateTo: ['T'] }),
  mk('tgwAttachment', { id: 'att-b', tgw: 'tgw', target: 'b', subnets: ['sb', 'sb2'], routeTable: 'T', propagateTo: ['T'] }),
], mods, extra);

// ---------- 1. Transit Gateway ----------
test('[TGW] sanity: base lab delivers both ways', () => {
  assert.strictEqual(res(tg(), 'a1', 'b1'), 'delivered');
  assert.strictEqual(res(tg(), 'b1', 'a1'), 'delivered');
  assert.deepStrictEqual(val(tg()).filter(x => x.level === 'error'), []);
});

test('[TGW] an attachment is associated with exactly one route table (schema ref) and propagates into many (schema refs)', () => {
  const f = k => { const x = E.SCHEMA.tgwAttachment.fields.find(y => y.key === k); return x.kind || x.type; };
  assert.strictEqual(f('routeTable'), 'ref');
  assert.strictEqual(f('propagateTo'), 'refs');
});

test('[TGW] association picks the lookup table; propagation into many tables: b is reachable from a and c, a cannot reach c', () => {
  const items = tg({
    T: null,
    'att-a': { routeTable: 'T1', propagateTo: ['T0'] }, 'att-b': { routeTable: 'T0', propagateTo: ['T1', 'T2'] },
  }, [
    mk('tgwRouteTable', { id: 'T0', tgw: 'tgw' }), mk('tgwRouteTable', { id: 'T1', tgw: 'tgw' }), mk('tgwRouteTable', { id: 'T2', tgw: 'tgw' }),
    mk('vpc', { id: 'c', addressSpace: '10.3.0.0/16' }),
    mk('subnet', { id: 'sc', parent: 'c', prefix: '10.3.1.0/24', awsRouteTable: 'rt-c', az: 'a' }),
    mk('ec2', { id: 'c1', subnet: 'sc', ip: '10.3.1.10', securityGroups: ['sg-all'] }),
    mk('awsRouteTable', { id: 'rt-c', routes: [{ destination: '10.0.0.0/8', target: 'tgw' }] }),
    mk('tgwAttachment', { id: 'att-c', tgw: 'tgw', target: 'c', subnets: ['sc'], routeTable: 'T2', propagateTo: ['T0'] }),
  ]);
  assert.strictEqual(res(items, 'a1', 'b1'), 'delivered');
  assert.strictEqual(res(items, 'c1', 'b1'), 'delivered');
  const r = trace(items, 'a1', 'c1');
  assert.strictEqual(r.result, 'blocked', allMsgs(r)); // T1 (a's table) only learned b
});

test('[TGW] a VPC attachment propagates its CIDRs automatically into the tables it propagates to', () => {
  const rows = er(tg(), 'T');
  for (const p of ['10.1.0.0/16', '10.2.0.0/16']) assert.ok(rows.some(r => r.prefix === p && r.source === 'VPC' && r.state === 'Active'), p);
  const none = er(tg({ 'att-b': { propagateTo: [] } }), 'T');
  assert.ok(!none.some(r => r.prefix === '10.2.0.0/16'), 'no propagation, no route');
  assert.strictEqual(res(tg({ 'att-b': { propagateTo: [] } }), 'a1', 'b1'), 'blocked');
});

test('[TGW] static beats propagated for the same CIDR (blackhole static wins over VPC-propagated)', () => {
  const items = tg({ T: { routes: [{ destination: '10.2.0.0/16', attachment: 'blackhole' }] } });
  const rows = er(items, 'T').filter(r => r.prefix === '10.2.0.0/16');
  assert.strictEqual(rows.find(r => r.source === 'static').state, 'Blackhole');
  assert.strictEqual(rows.find(r => r.source === 'VPC').state, 'Invalid');
  assert.strictEqual(res(items, 'a1', 'b1'), 'blocked');
});

test('[TGW] static route to an attachment name works even when nothing propagates', () => {
  const items = tg({ T: { routes: [{ destination: '10.2.0.0/16', attachment: 'att-b' }, { destination: '10.1.0.0/16', attachment: 'att-a' }] }, 'att-a': { propagateTo: [] }, 'att-b': { propagateTo: [] } });
  assert.strictEqual(res(items, 'a1', 'b1'), 'delivered');
});

// Four sources for the same /16: static, VPC attachment, DX gateway attachment, VPN attachment.
const tgRank = (mods, extra) => apply([
  mk('tgw', { id: 'tgw' }),
  mk('vpc', { id: 'a', addressSpace: '10.1.0.0/16' }), mk('vpc', { id: 'd', addressSpace: '172.16.0.0/16' }),
  mk('subnet', { id: 'sa', parent: 'a', prefix: '10.1.1.0/24', awsRouteTable: 'rt-a', az: 'a' }),
  mk('subnet', { id: 'sd', parent: 'd', prefix: '172.16.1.0/24', az: 'a' }),
  mk('ec2', { id: 'a1', subnet: 'sa', ip: '10.1.1.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'd1', subnet: 'sd', ip: '172.16.1.10', securityGroups: ['sg-all'] }),
  ...ALL,
  mk('awsRouteTable', { id: 'rt-a', routes: [{ destination: '10.0.0.0/8', target: 'tgw' }, { destination: '172.16.0.0/12', target: 'tgw' }] }),
  mk('onprem', { id: 'dc', addressSpace: '172.16.0.0/16', publicIp: '198.51.100.50', vpnSharedKey: 'k' }),
  mk('subnet', { id: 'lan', parent: 'dc', prefix: '172.16.1.0/24' }),
  mk('vm', { id: 'dcvm', subnet: 'lan', ip: '172.16.1.10' }),
  mk('dxGateway', { id: 'dxgw' }),
  mk('dxVif', { id: 'vif', site: 'dc', kind: 'Transit', dxGateway: 'dxgw' }),
  mk('awsVpnConnection', { id: 'vpn', gatewayType: 'Transit gateway', tgw: 'tgw', customer: 'dc', routing: 'Static', staticRoutes: '172.16.0.0/16', sharedKey: 'k' }),
  mk('tgwRouteTable', { id: 'T', tgw: 'tgw', routes: [{ destination: '172.16.0.0/16', attachment: 'att-a' }] }),
  mk('tgwRouteTable', { id: 'Tback', tgw: 'tgw' }),
  mk('tgwAttachment', { id: 'att-a', tgw: 'tgw', target: 'a', subnets: ['sa'], routeTable: 'T', propagateTo: ['T'] }),
  mk('tgwAttachment', { id: 'att-d', tgw: 'tgw', target: 'd', subnets: ['sd'], routeTable: 'Tback', propagateTo: ['T'] }),
  mk('tgwAttachment', { id: 'att-dx', tgw: 'tgw', target: 'dxgw', routeTable: 'Tback', propagateTo: ['T'], allowedPrefixes: '10.1.0.0/16' }),
  mk('tgwAttachment', { id: 'att-vpn', tgw: 'tgw', target: 'vpn', routeTable: 'Tback', propagateTo: ['T'] }),
], mods, extra);
const winner = items => er(items, 'T').filter(r => r.prefix === '172.16.0.0/16').find(r => r.state !== 'Invalid');

test('[TGW] equal prefix order: static > VPC > DX > VPN (each removed in turn)', () => {
  const rows = er(tgRank(), 'T').filter(r => r.prefix === '172.16.0.0/16');
  assert.deepStrictEqual(rows.map(r => r.source).sort(), ['DX', 'VPC', 'VPN', 'static']);
  assert.strictEqual(winner(tgRank()).source, 'static');
  assert.strictEqual(winner(tgRank({ T: { routes: [] } })).source, 'VPC');
  assert.strictEqual(winner(tgRank({ T: { routes: [] }, 'att-d': { propagateTo: [] } })).source, 'DX');
  assert.strictEqual(winner(tgRank({ T: { routes: [] }, 'att-d': { propagateTo: [] }, 'att-dx': { propagateTo: [] } })).source, 'VPN');
  assert.strictEqual(er(tgRank(), 'T').filter(r => r.prefix === '172.16.0.0/16' && r.state !== 'Invalid').length, 1);
});

test('[TGW] equal prefix: DX path is used before VPN (and VPN once DX BGP is down)', () => {
  const base = { T: { routes: [] }, 'att-d': { propagateTo: [] } };
  const r = trace(tgRank(base), 'a1', 'dcvm');
  assert.strictEqual(r.result, 'delivered', allMsgs(r));
  assert.ok(passedAt(r, 'vif') && !passedAt(r, 'vpn'), allMsgs(r));
  const r2 = trace(tgRank({ ...base, vif: { bgpUp: false } }), 'a1', 'dcvm');
  assert.strictEqual(r2.result, 'delivered', allMsgs(r2));
  assert.ok(passedAt(r2, 'vpn') && !passedAt(r2, 'vif'), allMsgs(r2));
});

test('[TGW] longest prefix first: a /16 propagated route beats a static /8 blackhole; a static /24 blackhole beats the /16', () => {
  const wide = tg({ T: { routes: [{ destination: '10.0.0.0/8', attachment: 'blackhole' }] } });
  assert.strictEqual(res(wide, 'a1', 'b1'), 'delivered');
  const narrow = tg({ T: { routes: [{ destination: '10.2.1.0/24', attachment: 'blackhole' }] } });
  assert.strictEqual(res(narrow, 'a1', 'b1'), 'blocked');
  assert.strictEqual(res(narrow, 'a1', 'b2'), 'delivered'); // 10.2.2.10 is outside the /24
});

test('[TGW] blackhole drops (message names the blackhole) and a missing destination has no route', () => {
  const items = tg({ T: { routes: [{ destination: '10.2.0.0/16', attachment: 'blackhole' }] } });
  const r = trace(items, 'a1', 'b1');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /blackhole/i);
  assert.strictEqual(res(tg({ T: { routes: [] }, 'att-b': { propagateTo: [] } }), 'a1', 'b1'), 'blocked');
});

test('[TGW] an attachment with no associated route table drops its traffic (and validate warns)', () => {
  const items = tg({ 'att-a': { routeTable: '' } });
  assert.strictEqual(res(items, 'a1', 'b1'), 'blocked');
  assert.ok(has(val(items), 'warn', /att-a.*not associated/));
  assert.ok(!has(val(tg()), 'warn', /not associated/));
});

test('[TGW] unassociated destination attachment: the return traffic is dropped, so the flow is not delivered', () => {
  const r = trace(tg({ 'att-b': { routeTable: '' } }), 'a1', 'b1');
  assert.strictEqual(r.result, 'blocked', 'the reply from b has no TGW table to use: ' + allMsgs(r));
});

test('[TGW] a subnet in an AZ with no attachment subnet cannot use the TGW (and validate warns)', () => {
  const items = tg({ 'att-a': { subnets: ['sa'] } });
  assert.strictEqual(res(items, 'a1', 'b1'), 'delivered');
  assert.strictEqual(res(items, 'a2', 'b1'), 'blocked');
  assert.ok(has(val(items), 'warn', /sa2.*no subnet in AZ b/));
  assert.ok(!has(val(tg()), 'warn', /no subnet in AZ/));
});

test('[TGW] reply from a subnet in an AZ with no attachment subnet cannot leave the VPC (traffic leaves only through the same AZ)', () => {
  const items = tg({ 'att-b': { subnets: ['sb'] } }); // vpc b has an attachment subnet in AZ a only
  assert.strictEqual(res(items, 'b2', 'a1'), 'blocked'); // b2 is in AZ b
  const r = trace(items, 'a1', 'b2');
  assert.strictEqual(r.result, 'blocked', 'b2 (AZ b) cannot send the reply through an attachment in AZ a: ' + allMsgs(r));
});

test('[TGW] reply route: the source CIDR missing in the destination attachment table blocks the flow', () => {
  const sep = mods => tg({ T: null, 'att-a': { routeTable: 'Ta', propagateTo: ['Tb'] }, 'att-b': { routeTable: 'Tb', propagateTo: ['Ta'] }, ...mods },
    [mk('tgwRouteTable', { id: 'Ta', tgw: 'tgw' }), mk('tgwRouteTable', { id: 'Tb', tgw: 'tgw' })]);
  assert.strictEqual(res(sep(), 'a1', 'b1'), 'delivered');
  const r = trace(sep({ 'att-a': { propagateTo: [] } }), 'a1', 'b1');
  assert.strictEqual(r.result, 'blocked', allMsgs(r));
});

test('[TGW] reply route: the destination VPC route table without a route back to the source blocks the flow', () => {
  const r = trace(tg({ 'rt-b': { routes: [{ destination: '10.9.0.0/16', target: 'tgw' }] } }), 'a1', 'b1');
  assert.strictEqual(r.result, 'blocked', allMsgs(r));
});

test('[TGW] a VPC route to a TGW the VPC is not attached to is blocked (and validate errors)', () => {
  const items = tg({ 'att-a': null });
  assert.strictEqual(res(items, 'a1', 'b1'), 'blocked');
  assert.ok(has(val(items), 'error', /rt-a.*no attachment/));
});

test('[TGW] loop: a destination missing in the target VPC bounces between TGW and VPC and ends blocked quickly', () => {
  const t0 = Date.now();
  const r = trace(tg(), 'a1', '10.2.9.9');
  assert.strictEqual(r.result, 'blocked');
  assert.ok(r.hops.length < 200 && Date.now() - t0 < 1000);
});

// ----- peering: static routes only -----
const pg = (mods, extra) => apply([
  mk('tgw', { id: 'g1', region: 'us-east-1' }), mk('tgw', { id: 'g2', region: 'eu-west-1' }),
  mk('vpc', { id: 'a', addressSpace: '10.1.0.0/16' }), mk('vpc', { id: 'c', addressSpace: '10.3.0.0/16' }),
  mk('subnet', { id: 'sa', parent: 'a', prefix: '10.1.1.0/24', awsRouteTable: 'rt-a', az: 'a' }),
  mk('subnet', { id: 'sc', parent: 'c', prefix: '10.3.1.0/24', awsRouteTable: 'rt-c', az: 'a' }),
  mk('ec2', { id: 'a1', subnet: 'sa', ip: '10.1.1.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'c1', subnet: 'sc', ip: '10.3.1.10', securityGroups: ['sg-all'] }),
  ...ALL,
  mk('awsRouteTable', { id: 'rt-a', routes: [{ destination: '10.0.0.0/8', target: 'g1' }] }),
  mk('awsRouteTable', { id: 'rt-c', routes: [{ destination: '10.0.0.0/8', target: 'g2' }] }),
  mk('tgwRouteTable', { id: 'Ta', tgw: 'g1', routes: [{ destination: '10.3.0.0/16', attachment: 'att-peer' }] }),
  mk('tgwRouteTable', { id: 'Tc', tgw: 'g2', routes: [{ destination: '10.1.0.0/16', attachment: 'att-peer' }] }),
  mk('tgwAttachment', { id: 'att-a', tgw: 'g1', target: 'a', subnets: ['sa'], routeTable: 'Ta', propagateTo: ['Ta'] }),
  mk('tgwAttachment', { id: 'att-c', tgw: 'g2', target: 'c', subnets: ['sc'], routeTable: 'Tc', propagateTo: ['Tc'] }),
  mk('tgwAttachment', { id: 'att-peer', tgw: 'g1', target: 'g2', routeTable: 'Ta', peerRouteTable: 'Tc' }),
], mods, extra);
const noStatic = { Ta: { routes: [] }, Tc: { routes: [] } };

test('[TGW] peering works with static routes on both sides', () => {
  assert.strictEqual(res(pg(), 'a1', 'c1'), 'delivered');
  assert.strictEqual(res(pg(), 'c1', 'a1'), 'delivered');
  assert.deepStrictEqual(val(pg()).filter(x => x.level === 'error' || x.level === 'warn'), []);
});

test('[TGW] peering with no static routes does not work (VPC propagation does not cross a peering)', () => {
  assert.strictEqual(res(pg(noStatic), 'a1', 'c1'), 'blocked');
});

test('[TGW] peering needs the static route on both sides (return route missing)', () => {
  assert.strictEqual(res(pg({ Tc: { routes: [] } }), 'a1', 'c1'), 'blocked');
  assert.strictEqual(res(pg({ Ta: { routes: [] } }), 'a1', 'c1'), 'blocked');
});

test('[TGW] propagation into a peering attachment does nothing (routes and path) and validate warns', () => {
  const items = pg({ ...noStatic, 'att-peer': { propagateTo: ['Ta', 'Tc'] } });
  assert.strictEqual(res(items, 'a1', 'c1'), 'blocked');
  assert.ok(!er(items, 'Ta').some(r => r.nextHop === 'att-peer'));
  assert.ok(has(val(items), 'warn', /peering supports static routes only/));
});

test('[TGW] propagation across TGWs does nothing: an attachment on tgw 2 propagating into a table of tgw 1 adds no route', () => {
  const items = pg({ ...noStatic, 'att-c': { propagateTo: ['Tc', 'Ta'] } });
  const r = trace(items, 'a1', 'c1');
  assert.strictEqual(r.result, 'blocked', 'only a static route can cross a peering: ' + allMsgs(r));
});

// ----- central egress -----
test('[TGW] a VPC attachment as next hop for non-local traffic: central egress through a NAT (lab 7), and each missing piece blocks it', () => {
  assert.strictEqual(res(L7(), 'app-a', 'client'), 'delivered');
  assert.strictEqual(res(L7({ 'tgwrt-spokes': { routes: [] } }), 'app-a', 'client'), 'blocked'); // no default route in the spoke table
  assert.strictEqual(res(L7({ 'rt-egress-tgw': { routes: [{ destination: '10.0.0.0/8', target: 'tgw-hub' }] } }), 'app-a', 'client'), 'blocked'); // no NAT route
  assert.strictEqual(res(L7({ 'rt-egress-public': { routes: [{ destination: '10.0.0.0/8', target: 'tgw-hub' }] } }), 'app-a', 'client'), 'blocked'); // NAT subnet has no igw route
  assert.strictEqual(res(L7({ 'rt-egress-public': { routes: [{ destination: '0.0.0.0/0', target: 'igw' }] } }), 'app-a', 'client'), 'blocked'); // no return route to the spoke
});

// ---------- 2. Direct Connect ----------
const dxp = (mods, extra) => apply([
  mk('vpc', { id: 'v', addressSpace: '10.2.0.0/16', vgw: true, mainRouteTable: 'rt-main' }),
  mk('subnet', { id: 's', parent: 'v', prefix: '10.2.1.0/24' }),
  mk('ec2', { id: 'app', subnet: 's', ip: '10.2.1.10', securityGroups: ['sg-all'] }),
  ...ALL,
  mk('awsRouteTable', { id: 'rt-main', propagateVgw: true, routes: [] }),
  mk('onprem', { id: 'dc', addressSpace: '172.16.0.0/16' }),
  mk('subnet', { id: 'lan', parent: 'dc', prefix: '172.16.1.0/24' }),
  mk('vm', { id: 'dcvm', subnet: 'lan', ip: '172.16.1.10' }),
  mk('dxGateway', { id: 'dxgw' }),
  mk('dxVif', { id: 'vif', site: 'dc', kind: 'Private', dxGateway: 'dxgw' }),
  mk('dxAssociation', { id: 'assoc', dxGateway: 'dxgw', vpc: 'v' }),
], mods, extra);

test('[DX] private VIF -> DX gateway -> VGW association reaches the VPC, both ways', () => {
  assert.strictEqual(res(dxp(), 'dcvm', 'app'), 'delivered');
  assert.strictEqual(res(dxp(), 'app', 'dcvm'), 'delivered');
  assert.deepStrictEqual(val(dxp()).filter(x => x.level !== 'info'), []);
});

test('[DX] without the association the private VIF reaches nothing (and validate warns)', () => {
  const items = dxp({ assoc: null });
  assert.strictEqual(res(items, 'dcvm', 'app'), 'blocked');
  assert.strictEqual(res(items, 'app', 'dcvm'), 'blocked');
  assert.ok(has(val(items), 'warn', /private VIF reaches VGWs/));
});

test('[DX] the VPC route table without propagation has no DX route (return path blocked)', () => {
  assert.strictEqual(res(dxp({ 'rt-main': { propagateVgw: false } }), 'app', 'dcvm'), 'blocked');
});

test('[DX] VGW association without a virtual private gateway on the VPC is an error and does not work', () => {
  const items = dxp({ v: { vgw: false } });
  assert.ok(has(val(items), 'error', /no virtual private gateway/));
  assert.strictEqual(res(items, 'dcvm', 'app'), 'blocked');
});

test('[DX] transit VIF -> DX gateway -> TGW attachment reaches a VPC behind the TGW (lab 7)', () => {
  assert.strictEqual(res(L7(), 'dc-srv', 'db'), 'delivered');
  assert.strictEqual(res(L7(), 'dc-srv', 'app-a'), 'delivered');
});

test('[DX] a private VIF to a DX gateway that has only TGW attachments does not work (and validate warns)', () => {
  const items = L7({ 'vif-transit': { kind: 'Private' } });
  assert.strictEqual(res(items, 'dc-srv', 'db'), 'blocked');
  assert.ok(has(val(items), 'warn', /private VIF reaches VGWs/));
});

test('[DX] a transit VIF to a DX gateway that has only a VGW association does not work (and validate warns)', () => {
  const items = dxp({ vif: { kind: 'Transit' } });
  assert.strictEqual(res(items, 'dcvm', 'app'), 'blocked');
  assert.ok(has(val(items), 'warn', /transit VIF reaches transit gateways/));
});

test('[DX] VGW allowed prefixes: a /24 inside the /16 VPC advertises nothing (blocked + warn); equal and a /15 containing it work', () => {
  const inside = dxp({ assoc: { allowedPrefixes: '10.2.1.0/24' } });
  assert.strictEqual(res(inside, 'dcvm', 'app'), 'blocked');
  assert.ok(has(val(inside), 'warn', /no allowed prefix equals or contains/));
  for (const p of ['10.2.0.0/16', '10.2.0.0/15', '0.0.0.0/0', '192.0.2.0/24, 10.2.0.0/15']) {
    const items = dxp({ assoc: { allowedPrefixes: p } });
    assert.strictEqual(res(items, 'dcvm', 'app'), 'delivered', p);
    assert.ok(!has(val(items), 'warn', /no allowed prefix/), p);
  }
});

test('[DX] VGW allowed prefixes: an unrelated prefix advertises nothing; blank means the VPC CIDRs', () => {
  assert.strictEqual(res(dxp({ assoc: { allowedPrefixes: '192.168.0.0/16' } }), 'dcvm', 'app'), 'blocked');
  assert.strictEqual(res(dxp({ assoc: { allowedPrefixes: '' } }), 'dcvm', 'app'), 'delivered');
});

test('[DX] TGW allowed prefixes: only the listed prefixes are reachable from on-prem', () => {
  assert.strictEqual(res(L7(), 'dc-srv', 'db'), 'delivered');
  assert.strictEqual(res(L7(), 'dc-srv', 'proxy'), 'blocked'); // 10.30/16 not listed
  const more = L7({ 'att-dx': { allowedPrefixes: '10.10.0.0/16, 10.20.0.0/16, 10.30.0.0/16' }, 'att-egress': { propagateTo: ['tgwrt-onprem'] }, 'rt-egress-public': { routes: [{ destination: '0.0.0.0/0', target: 'igw' }, { destination: '10.0.0.0/8', target: 'tgw-hub' }, { destination: '172.16.0.0/12', target: 'tgw-hub' }] } });
  assert.strictEqual(res(more, 'dc-srv', 'proxy'), 'delivered');
  assert.strictEqual(res(L7({ 'att-dx': { allowedPrefixes: '10.20.0.0/16' } }), 'dc-srv', 'app-a'), 'blocked'); // only vpc-b listed
  assert.strictEqual(res(L7({ 'att-dx': { allowedPrefixes: '10.20.0.0/16' } }), 'dc-srv', 'db'), 'delivered');
});

test('[DX] TGW allowed prefixes: blank advertises nothing (blocked) and validate warns', () => {
  const items = L7({ 'att-dx': { allowedPrefixes: '' } });
  assert.strictEqual(res(items, 'dc-srv', 'db'), 'blocked');
  assert.ok(has(val(items), 'warn', /no allowed prefixes/));
});

test('[DX] BGP down: no path (private VIF and transit VIF, both directions)', () => {
  assert.strictEqual(res(dxp({ vif: { bgpUp: false } }), 'dcvm', 'app'), 'blocked');
  assert.strictEqual(res(dxp({ vif: { bgpUp: false } }), 'app', 'dcvm'), 'blocked');
  assert.strictEqual(res(L7({ 'vif-transit': { bgpUp: false } }), 'dc-srv', 'db'), 'blocked');
  assert.strictEqual(res(L7({ 'vif-transit': { bgpUp: false } }), 'app-a', 'dc-srv'), 'blocked');
});

test('[DX] transit VIF: AWS side reaches on-prem through the DX attachment when BGP is up', () => {
  assert.strictEqual(res(L7(), 'app-a', 'dc-srv'), 'delivered');
});

test('[DX] VGW-to-VGW does not transit a DX gateway: two VPCs on one DX gateway do not reach each other', () => {
  const two = dxp({}, [
    mk('vpc', { id: 'v2', addressSpace: '10.3.0.0/16', vgw: true, mainRouteTable: 'rt-main2' }),
    mk('subnet', { id: 's2', parent: 'v2', prefix: '10.3.1.0/24' }),
    mk('ec2', { id: 'app2', subnet: 's2', ip: '10.3.1.10', securityGroups: ['sg-all'] }),
    mk('awsRouteTable', { id: 'rt-main2', propagateVgw: true, routes: [] }),
    mk('dxAssociation', { id: 'assoc2', dxGateway: 'dxgw', vpc: 'v2' }),
  ]);
  assert.strictEqual(res(two, 'dcvm', 'app'), 'delivered');
  assert.strictEqual(res(two, 'dcvm', 'app2'), 'delivered');
  assert.strictEqual(res(two, 'app', 'app2'), 'blocked');
  const withRoute = apply(two, { 'rt-main': { routes: [{ destination: '10.3.0.0/16', target: 'vgw' }] } });
  assert.strictEqual(res(withRoute, 'app', 'app2'), 'blocked');
  assert.ok(has(val(two), 'info', /do not reach each other/));
});

// route priority in a VPC route table: DX > VPN static > VPN BGP [D][V]
const dxVpn = (mods = {}) => dxp({ dc: { publicIp: '198.51.100.50', vpnSharedKey: 'k' }, ...mods }, [
  mk('awsVpnConnection', { id: 'vpn-bgp', vpc: 'v', customer: 'dc', routing: 'BGP', sharedKey: 'k' }),
  mk('awsVpnConnection', { id: 'vpn-static', vpc: 'v', customer: 'dc', routing: 'Static', staticRoutes: '172.16.0.0/16', sharedKey: 'k' }),
]);
const routeStates = items => er(items, 's').filter(r => r.prefix === '172.16.0.0/16').map(r => `${r.source}:${r.state}`).sort();

test('[D][V] in a VPC route table propagated DX beats VPN static and VPN BGP for the same prefix', () => {
  assert.deepStrictEqual(routeStates(dxVpn()), ['propagated BGP:Invalid', 'propagated DX:Active', 'propagated static:Invalid']);
  const r = trace(dxVpn(), 'app', 'dcvm');
  assert.strictEqual(r.result, 'delivered', allMsgs(r));
  assert.ok(passedAt(r, 'vif') && !passedAt(r, 'vpn-static') && !passedAt(r, 'vpn-bgp'), allMsgs(r));
});

test('[D][V] with DX gone, VPN static beats VPN BGP; with DX BGP down the DX route is gone', () => {
  assert.deepStrictEqual(routeStates(dxVpn({ vif: { bgpUp: false } })), ['propagated BGP:Invalid', 'propagated static:Active']);
  const r = trace(dxVpn({ assoc: null }), 'app', 'dcvm');
  assert.ok(passedAt(r, 'vpn-static') && !passedAt(r, 'vpn-bgp'), allMsgs(r));
});

test('[D][V] DX beats VPN regardless of item order (VPN items listed first)', () => {
  const items = dxVpn();
  const re = [...items.filter(i => i.type === 'awsVpnConnection'), ...items.filter(i => i.type !== 'awsVpnConnection')];
  assert.deepStrictEqual(routeStates(re), ['propagated BGP:Invalid', 'propagated DX:Active', 'propagated static:Invalid']);
});

// ---------- 3. Route 53 Resolver and private hosted zones ----------
// vpc a (zone associated) peered to vpc b (not associated); on-prem over VGW VPN with a conditional forwarder to the inbound endpoint.
const dn = (mods, extra) => apply([
  mk('vpc', { id: 'a', addressSpace: '10.1.0.0/16', vgw: true, enableDnsHostnames: true, mainRouteTable: 'rt-a' }),
  mk('vpc', { id: 'b', addressSpace: '10.2.0.0/16', enableDnsHostnames: true, mainRouteTable: 'rt-b' }),
  mk('subnet', { id: 'sa', parent: 'a', prefix: '10.1.1.0/24' }),
  mk('subnet', { id: 'sb', parent: 'b', prefix: '10.2.1.0/24' }),
  mk('ec2', { id: 'a1', subnet: 'sa', ip: '10.1.1.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'srv', subnet: 'sa', ip: '10.1.1.20', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'b1', subnet: 'sb', ip: '10.2.1.10', securityGroups: ['sg-all'] }),
  mk('r53Inbound', { id: 'r53-in', subnet: 'sa', ip: '10.1.1.53' }),
  ...ALL,
  mk('awsRouteTable', { id: 'rt-a', propagateVgw: true, routes: [{ destination: '10.2.0.0/16', target: 'pcx' }] }),
  mk('awsRouteTable', { id: 'rt-b', routes: [{ destination: '10.1.0.0/16', target: 'pcx' }] }),
  mk('vpcPeering', { id: 'pcx', from: 'a', to: 'b' }),
  mk('privateHostedZone', { id: 'phz', name: 'corp.aws', vpcs: ['a'], records: [{ name: 'srv', ip: '10.1.1.20' }, { name: '@', ip: '10.1.1.20' }] }),
  mk('onprem', { id: 'dc', addressSpace: '172.16.0.0/16', publicIp: '198.51.100.50', vpnSharedKey: 'k', dnsForwarder: 'r53-in' }),
  mk('subnet', { id: 'lan', parent: 'dc', prefix: '172.16.1.0/24' }),
  mk('vm', { id: 'dcvm', subnet: 'lan', ip: '172.16.1.10' }),
  mk('awsVpnConnection', { id: 'vpn', vpc: 'a', customer: 'dc', routing: 'Static', staticRoutes: '172.16.0.0/16', sharedKey: 'k' }),
], mods, extra);

test('[R53] sanity: zone resolves inside the associated VPC; control: peered and on-prem hosts reach srv by IP', () => {
  const r = trace(dn(), 'a1', 'srv.corp.aws');
  assert.strictEqual(r.result, 'delivered', allMsgs(r));
  assert.strictEqual(dstIpOf(r), '10.1.1.20');
  assert.strictEqual(res(dn(), 'b1', '10.1.1.20'), 'delivered');
  assert.strictEqual(res(dn(), 'dcvm', '10.1.1.20'), 'delivered');
  assert.strictEqual(res(dn(), 'a1', 'corp.aws'), 'delivered'); // apex record
});

test('[R53] a private hosted zone answers only associated VPCs: a peered VPC that is not associated does not resolve', () => {
  assert.strictEqual(res(dn(), 'b1', 'srv.corp.aws'), 'blocked');
  assert.strictEqual(res(dn({ phz: { vpcs: ['a', 'b'] } }), 'b1', 'srv.corp.aws'), 'delivered'); // associating b fixes it
  assert.strictEqual(res(dn({ phz: { vpcs: [] } }), 'a1', 'srv.corp.aws'), 'blocked');
});

test('[R53] a private hosted zone is not transitive over VPN: on-prem without a forwarder does not resolve', () => {
  assert.strictEqual(res(dn({ dc: { dnsForwarder: '' } }), 'dcvm', 'srv.corp.aws'), 'blocked');
});

test('[R53] private hosted zone needs enableDnsSupport and enableDnsHostnames (and validate warns)', () => {
  assert.strictEqual(res(dn({ a: { enableDnsHostnames: false } }), 'a1', 'srv.corp.aws'), 'blocked');
  assert.strictEqual(res(dn({ a: { enableDnsSupport: false } }), 'a1', 'srv.corp.aws'), 'blocked');
  assert.ok(has(val(dn({ a: { enableDnsHostnames: false } })), 'warn', /enableDnsSupport and enableDnsHostnames/));
  assert.ok(has(val(dn({ a: { enableDnsSupport: false } })), 'warn', /enableDnsSupport and enableDnsHostnames/));
  assert.ok(!has(val(dn()), 'warn', /enableDns/));
});

test('[R53] defaults: enableDnsSupport true, enableDnsHostnames false for a new VPC', () => {
  const v = E.createItem({ items: [] }, 'vpc');
  assert.strictEqual(v.enableDnsSupport, true);
  assert.strictEqual(v.enableDnsHostnames, false);
});

test('[R53] zone with no associated VPC: validate warns', () => {
  assert.ok(has(val(dn({ phz: { vpcs: [] } })), 'warn', /not associated with any VPC/));
});

test('[R53] inbound endpoint lets on-prem resolve the zone when the path is up', () => {
  const r = trace(dn(), 'dcvm', 'srv.corp.aws');
  assert.strictEqual(r.result, 'delivered', allMsgs(r));
  assert.strictEqual(dstIpOf(r), '10.1.1.20');
});

test('[R53] inbound endpoint: on-prem cannot resolve when the VPN to the inbound endpoint is down (wrong key)', () => {
  const r = trace(dn({ vpn: { sharedKey: 'wrong' } }), 'dcvm', 'srv.corp.aws');
  assert.strictEqual(r.result, 'blocked', allMsgs(r));
  assert.notStrictEqual(dstIpOf(r), '10.1.1.20');
});

test('[R53] inbound endpoint: on-prem cannot resolve when the endpoint is not advertised / BGP is down (DX transit, lab 7)', () => {
  assert.strictEqual(res(L7(), 'dc-srv', 'db.corp.aws'), 'delivered');
  assert.strictEqual(res(L7({ 'att-dx': { allowedPrefixes: '10.20.0.0/16' } }), 'dc-srv', 'db.corp.aws'), 'blocked'); // 10.10.1.53 not advertised
  assert.strictEqual(res(L7({ 'vif-transit': { bgpUp: false } }), 'dc-srv', 'db.corp.aws'), 'blocked');
});

// forwarding rules: two on-prem sites with different answers for the same name
const fw = (mods, extra) => apply([
  mk('vpc', { id: 'a', addressSpace: '10.1.0.0/16', vgw: true, enableDnsHostnames: true, mainRouteTable: 'rt-a' }),
  mk('vpc', { id: 'b', addressSpace: '10.2.0.0/16', enableDnsHostnames: true }),
  mk('subnet', { id: 'sa', parent: 'a', prefix: '10.1.1.0/24' }),
  mk('subnet', { id: 'sb', parent: 'b', prefix: '10.2.1.0/24' }),
  mk('ec2', { id: 'a1', subnet: 'sa', ip: '10.1.1.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'b1', subnet: 'sb', ip: '10.2.1.10', securityGroups: ['sg-all'] }),
  mk('r53Outbound', { id: 'r53-out', subnet: 'sa', ip: '10.1.1.54' }),
  ...ALL,
  mk('awsRouteTable', { id: 'rt-a', propagateVgw: true, routes: [] }),
  mk('onprem', { id: 'dc1', addressSpace: '172.16.0.0/16', publicIp: '198.51.100.51', vpnSharedKey: 'k1', dnsRecords: [{ name: 'x.sub.dc.local', ip: '172.16.0.100' }, { name: 'y.dc.local', ip: '172.16.0.101' }] }),
  mk('onprem', { id: 'dc2', addressSpace: '172.17.0.0/16', publicIp: '198.51.100.52', vpnSharedKey: 'k2', dnsRecords: [{ name: 'x.sub.dc.local', ip: '172.17.0.100' }] }),
  mk('awsVpnConnection', { id: 'vpn1', vpc: 'a', customer: 'dc1', routing: 'Static', staticRoutes: '172.16.0.0/16', sharedKey: 'k1' }),
  mk('awsVpnConnection', { id: 'vpn2', vpc: 'a', customer: 'dc2', routing: 'Static', staticRoutes: '172.17.0.0/16', sharedKey: 'k2' }),
  mk('r53Rule', { id: 'rule-dc', domain: 'dc.local', targetIps: '172.16.0.53', outbound: 'r53-out', vpcs: ['a'] }),
  mk('r53Rule', { id: 'rule-sub', domain: 'sub.dc.local', targetIps: '172.17.0.53', outbound: 'r53-out', vpcs: ['a'] }),
], mods, extra);

test('[R53] forwarding rule: most specific domain wins (sub.dc.local to dc2, dc.local to dc1), independent of rule order', () => {
  assert.strictEqual(dstIpOf(trace(fw(), 'a1', 'x.sub.dc.local')), '172.17.0.100');
  assert.strictEqual(dstIpOf(trace(fw(), 'a1', 'y.dc.local')), '172.16.0.101');
  const items = fw(); const rev = [...items.filter(i => i.type !== 'r53Rule'), ...items.filter(i => i.type === 'r53Rule').reverse()];
  assert.strictEqual(dstIpOf(trace(rev, 'a1', 'x.sub.dc.local')), '172.17.0.100');
});

test('[R53] forwarding rule applies to subdomains (and to the domain itself) but not to a different domain that merely ends the same', () => {
  const base = fw({ 'rule-dc': { targetIps: '172.18.0.53' }, 'rule-sub': null }, [mk('onprem', { id: 'dc3', addressSpace: '172.18.0.0/16', publicIp: '198.51.100.53', vpnSharedKey: 'k3', dnsRecords: [{ name: 'a.b.dc.local', ip: '172.18.0.1' }, { name: 'dc.local', ip: '172.18.0.2' }, { name: 'notdc.local', ip: '172.18.0.3' }] }),
    mk('awsVpnConnection', { id: 'vpn3', vpc: 'a', customer: 'dc3', routing: 'Static', staticRoutes: '172.18.0.0/16', sharedKey: 'k3' })]);
  assert.strictEqual(dstIpOf(trace(base, 'a1', 'a.b.dc.local')), '172.18.0.1'); // two labels below the rule domain
  assert.strictEqual(dstIpOf(trace(base, 'a1', 'dc.local')), '172.18.0.2');
  const r = trace(base, 'a1', 'notdc.local'); // not a subdomain of dc.local: the rule must not catch it (dc3 has a record for it)
  assert.strictEqual(r.result, 'blocked', allMsgs(r));
  assert.notStrictEqual(dstIpOf(r), '172.18.0.3');
});

test('[R53] forwarding rule applies only to associated VPCs', () => {
  assert.strictEqual(dstIpOf(trace(fw(), 'a1', 'y.dc.local')), '172.16.0.101');
  assert.strictEqual(res(fw(), 'b1', 'y.dc.local'), 'blocked'); // vpc b is associated with no rule
  assert.notStrictEqual(dstIpOf(trace(fw(), 'b1', 'y.dc.local')), '172.16.0.101');
  assert.strictEqual(res(fw({ 'rule-dc': { vpcs: [] } }), 'a1', 'y.dc.local'), 'blocked');
});

test('[R53] outbound endpoint must reach the target: no route to the on-prem DNS server blocks the lookup', () => {
  assert.strictEqual(dstIpOf(trace(fw(), 'a1', 'x.sub.dc.local')), '172.17.0.100');
  for (const mods of [{ vpn2: null }, { vpn2: { sharedKey: 'bad' } }, { 'rt-a': { propagateVgw: false } }]) {
    const r = trace(fw(mods), 'a1', 'x.sub.dc.local');
    assert.strictEqual(r.result, 'blocked', JSON.stringify(mods));
    assert.notStrictEqual(dstIpOf(r), '172.17.0.100', JSON.stringify(mods));
  }
});

test('[R53] a more specific private hosted zone domain beats a broader forwarding rule (note: system rules override forwarding for sub-domains)', () => {
  const items = fw({}, [mk('privateHostedZone', { id: 'z', name: 'app.dc.local', vpcs: ['a'], records: [{ name: 'www', ip: '10.1.1.10' }] })]);
  const r = trace(items, 'a1', 'www.app.dc.local');
  assert.strictEqual(dstIpOf(r), '10.1.1.10', allMsgs(r));
});

test('[R53] validate: rule without targets / outbound endpoint is an error; without VPCs a warning', () => {
  assert.ok(has(val(fw({ 'rule-dc': { targetIps: '' } })), 'error', /no target DNS servers/));
  assert.ok(has(val(fw({ 'rule-dc': { outbound: '' } })), 'error', /no outbound endpoint/));
  assert.ok(has(val(fw({ 'rule-dc': { vpcs: [] } })), 'warn', /not associated with any VPC/));
  assert.deepStrictEqual(val(fw()).filter(x => x.level !== 'info'), []);
  assert.strictEqual(res(fw({ 'rule-dc': { outbound: '' } }), 'a1', 'y.dc.local'), 'blocked');
  assert.strictEqual(res(fw({ 'rule-dc': { targetIps: '' } }), 'a1', 'y.dc.local'), 'blocked');
});

test('[R53] DNS forwarding loop (rule sends the domain to an inbound endpoint of the same VPC) ends blocked without throwing', () => {
  const items = fw({ 'rule-dc': { targetIps: '10.1.1.53' } }, [mk('r53Inbound', { id: 'r53-in', subnet: 'sa', ip: '10.1.1.53' })]);
  assert.strictEqual(res(items, 'a1', 'y.dc.local'), 'blocked');
});

// ----- cross-cloud with Azure (lab like Phase 1 hy) -----
const xc = (mods, extra) => apply([
  mk('vnet', { id: 'az', addressSpace: '10.5.0.0/16' }),
  mk('subnet', { id: 'gwsub', parent: 'az', name: 'GatewaySubnet', prefix: '10.5.0.0/27' }),
  mk('subnet', { id: 'azapp', parent: 'az', prefix: '10.5.1.0/24' }),
  mk('subnet', { id: 'azdns', parent: 'az', prefix: '10.5.2.0/28', delegation: 'Microsoft.Network/dnsResolvers' }),
  mk('vpnGateway', { id: 'gw', subnet: 'gwsub', ip: '10.5.0.4', publicIp: '20.0.0.60', bgp: true, activeActive: true, asn: 65000 }),
  mk('vm', { id: 'vm-az', subnet: 'azapp', ip: '10.5.1.4' }),
  mk('vpc', { id: 'v', addressSpace: '10.2.0.0/16', igw: true, vgw: true, vgwAsn: 64512, enableDnsHostnames: true, mainRouteTable: 'rt-main' }),
  mk('subnet', { id: 'priv', parent: 'v', prefix: '10.2.1.0/24' }),
  mk('ec2', { id: 'app', subnet: 'priv', ip: '10.2.1.10', securityGroups: ['sg-all'] }),
  mk('r53Inbound', { id: 'r53-in', subnet: 'priv', ip: '10.2.1.53' }),
  mk('r53Outbound', { id: 'r53-out', subnet: 'priv', ip: '10.2.1.54' }),
  ...ALL,
  mk('awsRouteTable', { id: 'rt-main', propagateVgw: true, routes: [] }),
  mk('vpnConnection', { id: 'az-conn', gateway: 'gw', site: 'v', sharedKey: 'az-key', bgp: true }),
  mk('awsVpnConnection', { id: 'aws-az', vpc: 'v', customer: 'gw', routing: 'BGP', sharedKey: 'az-key' }),
  mk('privateHostedZone', { id: 'phz', name: 'corp.aws', vpcs: ['v'], records: [{ name: 'app', ip: '10.2.1.10' }] }),
  mk('dnsResolver', { id: 'azr', subnet: 'azdns', ip: '10.5.2.4', rulesetVnets: ['az'], forwardingRules: [{ domain: 'corp.aws', targetIp: '10.2.1.53' }] }),
  mk('privateDnsZone', { id: 'pz', name: 'corp.azure', links: ['az'], records: [{ name: 'web', ip: '10.5.1.4' }] }),
  mk('r53Rule', { id: 'rule-az', domain: 'corp.azure', targetIps: '10.5.2.4', outbound: 'r53-out', vpcs: ['v'] }),
], mods, extra);

test('[R53] cross-cloud: sanity, network path works by IP both ways', () => {
  assert.strictEqual(res(xc(), 'vm-az', '10.2.1.10'), 'delivered');
  assert.strictEqual(res(xc(), 'app', '10.5.1.4'), 'delivered');
});

test('[R53] cross-cloud: Azure DNS forwarding rule -> Route 53 inbound endpoint resolves the private hosted zone', () => {
  const r = trace(xc(), 'vm-az', 'app.corp.aws');
  assert.strictEqual(r.result, 'delivered', allMsgs(r));
  assert.strictEqual(dstIpOf(r), '10.2.1.10');
  assert.strictEqual(res(xc({ azr: { forwardingRules: [] } }), 'vm-az', 'app.corp.aws'), 'blocked'); // no rule
  assert.strictEqual(res(xc({ azr: { rulesetVnets: [] } }), 'vm-az', 'app.corp.aws'), 'blocked'); // ruleset not linked
  assert.strictEqual(res(xc({ phz: { vpcs: [] } }), 'vm-az', 'app.corp.aws'), 'blocked'); // zone not associated with the endpoint's VPC
});

test('[R53] cross-cloud: Route 53 forwarding rule -> Azure DNS Private Resolver inbound endpoint resolves the Azure private zone', () => {
  const r = trace(xc(), 'app', 'web.corp.azure');
  assert.strictEqual(r.result, 'delivered', allMsgs(r));
  assert.strictEqual(dstIpOf(r), '10.5.1.4');
  assert.strictEqual(res(xc({ 'rule-az': { vpcs: [] } }), 'app', 'web.corp.azure'), 'blocked');
  assert.strictEqual(res(xc({ pz: { links: [] } }), 'app', 'web.corp.azure'), 'blocked'); // zone not linked to the resolver's VNet
});

test('[R53] cross-cloud: the outbound endpoint must reach the Azure resolver (VPN down -> blocked)', () => {
  const r = trace(xc({ 'aws-az': { sharedKey: 'bad' } }), 'app', 'web.corp.azure');
  assert.strictEqual(r.result, 'blocked', allMsgs(r));
});

test('[R53] cross-cloud: Azure and Route 53 rules pointing at each other end blocked (no hang)', () => {
  const items = xc({ azr: { forwardingRules: [{ domain: 'loop.test', targetIp: '10.2.1.53' }] } }, [
    mk('r53Rule', { id: 'rule-loop', domain: 'loop.test', targetIps: '10.5.2.4', outbound: 'r53-out', vpcs: ['v'] })]);
  assert.strictEqual(res(items, 'vm-az', 'x.loop.test'), 'blocked');
});

// ---------- 4. VPC endpoints and PrivateLink ----------
const ep = (mods, extra) => apply([
  mk('vpc', { id: 'v', addressSpace: '10.2.0.0/16', vgw: true, enableDnsHostnames: true, mainRouteTable: 'rt-ep' }),
  mk('vpc', { id: 'c', addressSpace: '10.4.0.0/16', igw: true, enableDnsHostnames: true, mainRouteTable: 'rt-c' }),
  mk('subnet', { id: 's', parent: 'v', prefix: '10.2.1.0/24', az: 'a' }),
  mk('subnet', { id: 's-noep', parent: 'v', prefix: '10.2.2.0/24', awsRouteTable: 'rt-noep', az: 'a' }),
  mk('subnet', { id: 'sc', parent: 'c', prefix: '10.4.1.0/24' }),
  mk('ec2', { id: 'app', subnet: 's', ip: '10.2.1.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'app-noep', subnet: 's-noep', ip: '10.2.2.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'cpeer', subnet: 'sc', ip: '10.4.1.10', publicIp: '54.0.0.40', securityGroups: ['sg-all'] }),
  mk('internet', { id: 'net', ip: '203.0.113.10' }),
  mk('awsService', { id: 's3', name: 's3', service: 'S3', fqdn: 'b.s3.us-east-1.amazonaws.com', publicIp: '52.216.0.10' }),
  ...ALL,
  mk('awsRouteTable', { id: 'rt-ep', routes: [] }),
  mk('awsRouteTable', { id: 'rt-noep', routes: [] }),
  mk('awsRouteTable', { id: 'rt-c', routes: [{ destination: '0.0.0.0/0', target: 'igw' }, { destination: '10.2.0.0/16', target: 'pcx' }] }),
  mk('vpcPeering', { id: 'pcx', from: 'v', to: 'c' }),
  mk('vpceGateway', { id: 'vpce-s3', vpc: 'v', service: 's3', routeTables: ['rt-ep'] }),
], mods, extra);

test('[VPCE] gateway endpoint: adds a prefix-list route to the selected route table only; traffic stays on the AWS network', () => {
  assert.ok(er(ep(), 's').some(r => r.prefix === '52.216.0.10/32' && r.source === 'prefix list' && r.state === 'Active'));
  assert.ok(!er(ep(), 's-noep').some(r => r.source === 'prefix list'));
  const r = trace(ep(), 'app', 's3');
  assert.strictEqual(r.result, 'delivered', allMsgs(r));
  assert.ok(passedAt(r, 'vpce-s3'));
  const other = trace(ep(), 'app-noep', 's3'); // route table not selected: no route (no igw, no nat)
  assert.strictEqual(other.result, 'blocked');
  assert.ok(!passedAt(other, 'vpce-s3'));
});

test('[VPCE] gateway endpoint: only S3 and DynamoDB (validate error for SQS, Secrets Manager, STS; S3 and DynamoDB are fine)', () => {
  const sqs = [mk('awsService', { id: 'sqs', service: 'SQS', fqdn: 'sqs.x.amazonaws.com', publicIp: '52.94.0.10' }), mk('vpceGateway', { id: 'bad', vpc: 'v', service: 'sqs', routeTables: ['rt-ep'] })];
  assert.ok(has(val(ep({}, sqs)), 'error', /gateway endpoints exist only for S3 and DynamoDB/));
  const ddb = [mk('awsService', { id: 'ddb', service: 'DynamoDB', fqdn: 'dynamodb.x.amazonaws.com', publicIp: '52.94.0.11' }), mk('vpceGateway', { id: 'good', vpc: 'v', service: 'ddb', routeTables: ['rt-ep'] })];
  assert.ok(!has(val(ep({}, ddb)), 'error', /only for S3/));
  assert.ok(!has(val(ep()), 'error', /only for S3/));
  for (const bad of ['Secrets Manager', 'STS']) assert.ok(has(val(ep({ s3: { service: bad } })), 'error', /only for S3 and DynamoDB/), bad);
});

test('[VPCE] validate: gateway endpoint without VPC/service, or with a route table of another VPC, is an error', () => {
  assert.ok(has(val(ep({ 'vpce-s3': { vpc: '' } })), 'error', /needs a VPC and a service/));
  assert.ok(has(val(ep({ 'vpce-s3': { service: 'ghost' } })), 'error', /needs a VPC and a service/));
  assert.ok(has(val(ep({ 'vpce-s3': { routeTables: ['rt-c'] } })), 'error', /not used by/));
  assert.ok(has(val(ep({ 'vpce-s3': { routeTables: ['ghost'] } })), 'error', /not used by/));
});

test('[VPCE] gateway endpoint route ranks below static (same prefix) and above propagated', () => {
  const statics = ep({ 'rt-ep': { routes: [{ destination: '52.216.0.10/32', target: 'ghost' }] } });
  const rows = er(statics, 's').filter(r => r.prefix === '52.216.0.10/32');
  assert.strictEqual(rows.find(r => r.source === 'prefix list').state, 'Invalid');
  assert.notStrictEqual(rows.find(r => r.source === 'static').state, 'Invalid');
  assert.strictEqual(res(statics, 'app', 's3'), 'blocked'); // the static (blackhole) route wins
  // propagated: on-prem advertises the /32 over a VPN (static)
  const prop = ep({ 'rt-ep': { propagateVgw: true } }, [
    mk('onprem', { id: 'dc', addressSpace: '172.16.0.0/16', publicIp: '198.51.100.50', vpnSharedKey: 'k' }),
    mk('awsVpnConnection', { id: 'vpn', vpc: 'v', customer: 'dc', routing: 'Static', staticRoutes: '52.216.0.10/32', sharedKey: 'k' })]);
  const p = er(prop, 's').filter(r => r.prefix === '52.216.0.10/32');
  assert.strictEqual(p.find(r => r.source === 'prefix list').state, 'Active');
  assert.strictEqual(p.find(r => r.source === 'propagated static').state, 'Invalid');
  const r = trace(prop, 'app', 's3');
  assert.ok(passedAt(r, 'vpce-s3') && !passedAt(r, 'vpn'), allMsgs(r));
});

test('[VPCE] gateway endpoint is not usable from a peered VPC (traffic goes elsewhere and requireVpce blocks it)', () => {
  const r = trace(ep({ s3: { requireVpce: true } }), 'cpeer', 's3');
  assert.strictEqual(r.result, 'blocked', allMsgs(r));
  assert.ok(!passedAt(r, 'vpce-s3'));
  const open = trace(ep(), 'cpeer', 's3'); // control: without the policy it reaches S3 over its own internet gateway
  assert.strictEqual(open.result, 'delivered');
  assert.ok(!passedAt(open, 'vpce-s3'), allMsgs(open));
  // a route to S3 over the peering does not help (no edge-to-edge routing)
  assert.strictEqual(res(ep({ 'rt-c': { routes: [{ destination: '52.216.0.10/32', target: 'pcx' }] } }), 'cpeer', 's3'), 'blocked');
});

test('[VPCE] gateway endpoint is not usable from on-prem (requireVpce S3 blocks the on-prem internet path)', () => {
  const items = ep({ s3: { requireVpce: true } }, [
    mk('onprem', { id: 'dc', addressSpace: '172.16.0.0/16', publicIp: '198.51.100.50', vpnSharedKey: 'k' }),
    mk('subnet', { id: 'lan', parent: 'dc', prefix: '172.16.1.0/24' }), mk('vm', { id: 'dcvm', subnet: 'lan', ip: '172.16.1.10' }),
    mk('awsVpnConnection', { id: 'vpn', vpc: 'v', customer: 'dc', routing: 'Static', staticRoutes: '172.16.0.0/16', sharedKey: 'k' })]);
  const r = trace(items, 'dcvm', 's3');
  assert.strictEqual(r.result, 'blocked', allMsgs(r));
  assert.ok(!passedAt(r, 'vpce-s3'));
});

test('[VPCE] gateway endpoint is not usable through a transit gateway (lab 7: static TGW route steers S3 traffic into vpc-b)', () => {
  // vpc-b has the gateway endpoint; spoke vpc-a must not use it by sending S3 traffic through the TGW into vpc-b.
  const items = L7({ 'tgwrt-spokes': { routes: [{ destination: '0.0.0.0/0', attachment: 'att-egress' }, { destination: '52.216.0.10/32', attachment: 'att-b' }] } });
  const r = trace(items, 'app-a', 's3-reports');
  assert.strictEqual(r.result, 'blocked', 'the S3 policy requires a VPC endpoint; this request came through a TGW: ' + allMsgs(r));
  assert.match(lastMsg(r), /not usable|transit gateway/i);
});

test('[VPCE] gateway endpoint is not usable from on-prem through a DX/TGW path either (lab 7)', () => {
  const items = L7({ 'att-dx': { allowedPrefixes: '10.10.0.0/16, 10.20.0.0/16' }, 'tgwrt-onprem': { routes: [{ destination: '52.216.0.10/32', attachment: 'att-b' }] }, dc: { publicIp: '198.51.100.99' } });
  const r = trace(items, 'dc-srv', 's3-reports');
  assert.strictEqual(r.result, 'blocked', allMsgs(r));
  assert.ok(!passedAt(r, 'vpce-s3'), allMsgs(r));
});

test('[VPCE] requireVpce (aws:SourceVpce): internet requests blocked, endpoint requests allowed, open service allows the internet', () => {
  const on = ep({ s3: { requireVpce: true } });
  assert.strictEqual(res(on, 'net', '52.216.0.10'), 'blocked');
  assert.strictEqual(res(on, 'app', 's3'), 'delivered'); // through the gateway endpoint
  assert.strictEqual(res(on, 'app-noep', 's3'), 'blocked');
  assert.strictEqual(res(ep(), 'net', '52.216.0.10'), 'delivered');
});

// interface endpoint
const ie = (mods, extra) => ep({ 'rt-ep': { propagateVgw: true, routes: [{ destination: '10.4.0.0/16', target: 'pcx' }] }, ...mods }, [
  mk('awsService', { id: 'sqs', name: 'sqs', service: 'SQS', fqdn: 'sqs.us-east-1.amazonaws.com', publicIp: '52.94.0.10' }),
  mk('vpceInterface', { id: 'vpce-sqs', subnet: 's', ip: '10.2.1.60', service: 'sqs', securityGroups: ['sg-ep'] }),
  mk('securityGroup', { id: 'sg-ep', rules: [rule('Inbound', 'TCP', '443', '10.0.0.0/8, 172.16.0.0/12')] }),
  mk('onprem', { id: 'dc', addressSpace: '172.16.0.0/16', publicIp: '198.51.100.50', vpnSharedKey: 'k' }),
  mk('subnet', { id: 'lan', parent: 'dc', prefix: '172.16.1.0/24' }), mk('vm', { id: 'dcvm', subnet: 'lan', ip: '172.16.1.10' }),
  mk('awsVpnConnection', { id: 'vpn', vpc: 'v', customer: 'dc', routing: 'Static', staticRoutes: '172.16.0.0/16', sharedKey: 'k' }),
  ...(extra || []),
]);
// ie() applies mods only to the base items; use iem() to also change the endpoint items.
const iem = mods => { const items = ie(); return apply(items, mods); };

test('[VPCE] interface endpoint: private DNS answers the service name with the endpoint IP inside the VPC', () => {
  const r = trace(ie(), 'app', 'sqs.us-east-1.amazonaws.com');
  assert.strictEqual(dstIpOf(r), '10.2.1.60', allMsgs(r));
  assert.strictEqual(r.result, 'delivered', allMsgs(r));
});

test('[VPCE] interface endpoint: split view, outside the VPC the name resolves to the public IP', () => {
  assert.strictEqual(dstIpOf(trace(ie(), 'cpeer', 'sqs.us-east-1.amazonaws.com')), '52.94.0.10'); // peered VPC without its own endpoint
  assert.strictEqual(dstIpOf(trace(ie(), 'net', 'sqs.us-east-1.amazonaws.com')), '52.94.0.10');
});

test('[VPCE] interface endpoint: private DNS off, or the VPC DNS flags off, gives the public IP (validate warns for the flags)', () => {
  assert.strictEqual(dstIpOf(trace(iem({ 'vpce-sqs': { privateDns: false } }), 'app', 'sqs.us-east-1.amazonaws.com')), '52.94.0.10');
  assert.strictEqual(dstIpOf(trace(iem({ v: { enableDnsHostnames: false } }), 'app', 'sqs.us-east-1.amazonaws.com')), '52.94.0.10');
  assert.strictEqual(dstIpOf(trace(iem({ v: { enableDnsSupport: false } }), 'app', 'sqs.us-east-1.amazonaws.com')), '52.94.0.10');
  assert.ok(has(val(iem({ v: { enableDnsHostnames: false } })), 'warn', /private DNS needs enableDnsSupport and enableDnsHostnames/));
  assert.ok(!has(val(iem({ 'vpce-sqs': { privateDns: false }, v: { enableDnsHostnames: false } })), 'warn', /private DNS needs/));
});

test('[VPCE] interface endpoint: security groups apply (no rule, wrong port, no group, wrong source)', () => {
  assert.strictEqual(res(ie(), 'app', '10.2.1.60', 443), 'delivered');
  assert.strictEqual(res(ie(), 'app', '10.2.1.60', 80), 'blocked');
  assert.strictEqual(res(iem({ 'sg-ep': { rules: [] } }), 'app', '10.2.1.60', 443), 'blocked');
  assert.strictEqual(res(iem({ 'vpce-sqs': { securityGroups: [] } }), 'app', '10.2.1.60', 443), 'blocked');
  assert.strictEqual(res(iem({ 'sg-ep': { rules: [rule('Inbound', 'TCP', '443', '192.0.2.0/24')] } }), 'app', '10.2.1.60', 443), 'blocked');
});

test('[VPCE] interface endpoint: ping (ICMP) is not answered even when the security group allows everything', () => {
  const open = iem({ 'sg-ep': { rules: [rule('Inbound', '*', '*', '0.0.0.0/0')] } });
  assert.strictEqual(res(open, 'app', '10.2.1.60', 443, 'TCP'), 'delivered');
  const r = trace(open, 'app', '10.2.1.60', undefined, 'ICMP');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /ping/i);
});

test('[VPCE] interface endpoint: reachable from on-prem over VPN by IP, and from a peered VPC; VPN down blocks it', () => {
  assert.strictEqual(res(ie(), 'dcvm', '10.2.1.60', 443), 'delivered');
  assert.strictEqual(res(ie(), 'cpeer', '10.2.1.60', 443), 'delivered');
  assert.strictEqual(res(iem({ vpn: { sharedKey: 'bad' } }), 'dcvm', '10.2.1.60', 443), 'blocked');
});

test('[VPCE] interface endpoint: reachable from on-prem over Direct Connect by IP (lab 7), blocked when BGP is down', () => {
  assert.strictEqual(res(L7(), 'dc-srv', '10.10.1.60', 443), 'delivered');
  assert.strictEqual(res(L7({ 'vif-transit': { bgpUp: false } }), 'dc-srv', '10.10.1.60', 443), 'blocked');
});

test('[VPCE] interface endpoint: lab 7 private DNS in vpc-a (endpoint) versus vpc-b (public path)', () => {
  assert.strictEqual(dstIpOf(trace(L7(), 'app-a', 'sqs.us-east-1.amazonaws.com')), '10.10.1.60');
  assert.strictEqual(dstIpOf(trace(L7(), 'db', 'sqs.us-east-1.amazonaws.com')), '52.94.0.10');
});

test('[VPCE] validate: interface endpoint without a service is an error', () => {
  assert.ok(has(val(iem({ 'vpce-sqs': { service: '' } })), 'error', /has no service/));
  assert.ok(!has(val(ie()), 'error', /has no service/));
});

// ---------- 5. validate for every Phase 2 check ----------
test('[TGW] validate: attachment without a TGW or target is an error', () => {
  assert.ok(has(val(tg({ 'att-a': { tgw: '' } })), 'error', /att-a.*needs a transit gateway/));
  assert.ok(has(val(tg({ 'att-a': { target: 'ghost' } })), 'error', /needs a transit gateway and something attached/));
});

test('[TGW] validate: VPC attachment subnets (none, wrong VPC, two in one AZ)', () => {
  assert.ok(has(val(tg({ 'att-a': { subnets: [] } })), 'error', /needs one subnet per AZ/));
  assert.ok(has(val(tg({ 'att-a': { subnets: ['sb'] } })), 'error', /attachment subnets must be in/));
  assert.ok(has(val(tg({ 'att-a': { subnets: ['sa', 'sa3'] } }, [mk('subnet', { id: 'sa3', parent: 'a', prefix: '10.1.3.0/24', az: 'a' })])), 'error', /only one attachment subnet per AZ/));
});

test('[TGW] validate: TGW route table static routes (bad CIDR, missing attachment; blackhole is fine)', () => {
  assert.ok(has(val(tg({ T: { routes: [{ destination: 'banana', attachment: 'att-a' }] } })), 'error', /invalid destination/));
  assert.ok(has(val(tg({ T: { routes: [{ destination: '10.9.0.0/16', attachment: 'ghost' }] } })), 'error', /attachment "ghost" does not exist/));
  assert.ok(has(val(tg({ T: { routes: [{ destination: '10.9.0.0/16', attachment: '' }] } })), 'error', /does not exist/));
  assert.ok(!has(val(tg({ T: { routes: [{ destination: '10.9.0.0/16', attachment: 'blackhole' }, { destination: '10.8.0.0/16', attachment: 'att-b' }] } })), 'error', /./));
});

test('[TGW] validate: TGW VPN without an attachment is an error; with one it is fine', () => {
  assert.ok(has(val(tgRank({ 'att-vpn': null })), 'error', /transit gateway VPN needs a TGW attachment/));
  assert.ok(!has(val(tgRank()), 'error', /transit gateway VPN/));
});

test('[DX] validate: VIF without site or gateway is an error', () => {
  assert.ok(has(val(dxp({ vif: { site: '' } })), 'error', /needs an on-prem site and a Direct Connect gateway/));
  assert.ok(has(val(dxp({ vif: { dxGateway: 'ghost' } })), 'error', /needs an on-prem site and a Direct Connect gateway/));
});

test('[DX] validate: association without a DX gateway or VPC is an error', () => {
  assert.ok(has(val(dxp({ assoc: { dxGateway: 'ghost' } })), 'error', /needs a DX gateway and a VPC/));
  assert.ok(has(val(dxp({ assoc: { vpc: '' } })), 'error', /needs a DX gateway and a VPC/));
});

test('validate: the Phase 2 labs have no errors', () => {
  for (const items of [L7(), dxp(), dn(), xc(), ep(), ie(), tg(), pg(), fw()]) assert.deepStrictEqual(val(items).filter(x => x.level === 'error'), []);
});

// ---------- 6. robustness ----------
const GARBAGE = ['ghost', '', null, undefined, -1, true, [], ['ghost'], [null], {}, '999.1.1.1/99', 'a/b/c'];
const NEW_TYPES = ['tgw', 'tgwRouteTable', 'tgwAttachment', 'dxGateway', 'dxVif', 'dxAssociation', 'awsService', 'vpceGateway', 'vpceInterface', 'privateHostedZone', 'r53Inbound', 'r53Outbound', 'r53Rule'];

function exerciseAll(items) {
  const out = [E.validate({ items })];
  const s = E.sim({ items });
  for (const it of items) if (['tgwRouteTable', 'subnet'].includes(it.type)) out.push(s.effectiveRoutes(it.id));
  for (const f of SCEN[6].flows) out.push(E.trace({ items }, f.flow));
  for (const d of ['db.corp.aws', 'files.dc.local', 'sqs.us-east-1.amazonaws.com', '10.10.1.60', '10.20.1.10', '172.16.1.10', '52.216.0.10'])
    for (const src of ['app-a', 'dc-srv', 'db', 'proxy']) out.push(E.trace({ items }, { src, dst: d, port: 443, protocol: 'TCP' }));
  return out;
}

test('robustness: every field of every new item type set to garbage never throws; blocked traces carry a message', () => {
  const base = SCEN[6].items;
  let n = 0; const bad = new Map();
  for (let k = 0; k < base.length; k++) {
    const it = base[k];
    if (!NEW_TYPES.includes(it.type)) continue;
    for (const key of Object.keys(it)) {
      if (['id', 'type'].includes(key)) continue;
      for (const g of GARBAGE) {
        const items = clone(base); items[k][key] = g; if (g === undefined) delete items[k][key];
        let out;
        try { out = exerciseAll(items); } catch (e) { const site = (e.stack.split(String.fromCharCode(10))[1] || '').trim(); const k2 = `${it.type}.${key} = ${JSON.stringify(g)}: ${e.message} @ ${site}`; if (![...bad.keys()].some(x => x.startsWith(`${it.type}.${key} `) && x.endsWith(site))) bad.set(k2, 1); continue; }
        for (const r of out) if (r && r.result) {
          assert.ok(['delivered', 'blocked'].includes(r.result));
          if (r.result === 'blocked') assert.ok(typeof lastMsg(r) === 'string' && lastMsg(r).length > 0, `blocked without message for ${it.id}.${key}`);
        }
        n++;
      }
    }
  }
  assert.deepStrictEqual([...bad.keys()], [], 'threw for garbage input');
  assert.ok(n > 500);
});

test('robustness: deleting each new item in turn (dangling refs) never throws', () => {
  const base = SCEN[6].items;
  for (const it of base) {
    if (!NEW_TYPES.includes(it.type)) continue;
    try { exerciseAll(base.filter(x => x.id !== it.id)); } catch (e) { assert.fail(`threw after deleting ${it.id}: ${e.stack.split('\n').slice(0, 3).join(' | ')}`); }
  }
});

test('robustness: garbage flows against the Phase 2 lab never throw', () => {
  const items = SCEN[6].items;
  for (const dst of ['', ' ', 'ghost', '..', 'a..b', '.corp.aws', 'corp.aws.', '10.20.1.10/32', '256.1.1.1', '0.0.0.0', '\u{1F600}', 'x'.repeat(5000)])
    for (const src of ['app-a', 'dc-srv', 'tgw', 'att-a', 'phz', 'vpce-s3', 'r53-in', 'dxgw', '', undefined])
      for (const port of [443, 0, -1, 65536, 'x', undefined]) {
        const r = E.trace({ items }, { src, dst, port, protocol: 'TCP' });
        assert.ok(['delivered', 'blocked'].includes(r.result));
      }
});

test('robustness: effectiveRoutes for a tgwRouteTable with garbage routes / missing TGW never throws', () => {
  for (const routes of [undefined, null, [], [{}], [{ destination: null, attachment: null }], [{ destination: '10.0.0.0/8' }], [{ destination: 7, attachment: {} }], [{ destination: '10.0.0.0/8', attachment: 'tgwrt-spokes' }]]) {
    const items = L7({ 'tgwrt-spokes': { routes }, 'tgwrt-egress': { tgw: 'ghost' } });
    assert.ok(Array.isArray(er(items, 'tgwrt-spokes')));
    assert.ok(Array.isArray(er(items, 'tgwrt-egress')));
    E.validate({ items });
    E.trace({ items }, { src: 'app-a', dst: 'client', port: 443, protocol: 'TCP' });
  }
  assert.deepStrictEqual(er(L7(), 'no-such-id'), []);
});

test('robustness: self-referencing / looping Phase 2 items end blocked, no hang and no stack overflow', () => {
  assert.strictEqual(res(pg({ 'att-peer': { tgw: 'g1', target: 'g1' } }), 'a1', 'c1'), 'blocked');
  const t0 = Date.now();
  const r = trace(pg({ Tc: { routes: [{ destination: '10.9.0.0/16', attachment: 'att-peer' }] }, Ta: { routes: [{ destination: '10.9.0.0/16', attachment: 'att-peer' }] }, 'rt-a': { routes: [{ destination: '10.9.0.0/16', target: 'g1' }] } }), 'a1', '10.9.9.9');
  assert.strictEqual(r.result, 'blocked');
  assert.ok(Date.now() - t0 < 1000);
});

// ---------- hostile size ----------
test('robustness: 300 TGW route tables x 300 attachments propagating everywhere: validate, trace and effectiveRoutes stay fast', () => {
  const N = 300, items = [mk('tgw', { id: 'tgw' }), ...ALL];
  for (let i = 0; i < N; i++) items.push(mk('tgwRouteTable', { id: `T${i}`, tgw: 'tgw' }));
  const all = Array.from({ length: N }, (_, i) => `T${i}`);
  for (let i = 0; i < N; i++) {
    const hi = Math.floor(i / 200), lo = i % 200;
    items.push(mk('vpc', { id: `v${i}`, addressSpace: `10.${100 + hi}.${lo}.0/24` }));
    items.push(mk('subnet', { id: `s${i}`, parent: `v${i}`, prefix: `10.${100 + hi}.${lo}.0/25`, awsRouteTable: `rt${i}`, az: 'a' }));
    items.push(mk('ec2', { id: `e${i}`, subnet: `s${i}`, ip: `10.${100 + hi}.${lo}.10`, securityGroups: ['sg-all'] }));
    items.push(mk('awsRouteTable', { id: `rt${i}`, routes: [{ destination: '10.0.0.0/8', target: 'tgw' }] }));
    items.push(mk('tgwAttachment', { id: `at${i}`, tgw: 'tgw', target: `v${i}`, subnets: [`s${i}`], routeTable: `T${i}`, propagateTo: all }));
  }
  let t = Date.now();
  const v = E.validate({ items });
  const tv = Date.now() - t;
  t = Date.now();
  const r = E.trace({ items }, { src: 'e0', dst: `e${N - 1}`, port: 443, protocol: 'TCP' });
  const tt = Date.now() - t;
  t = Date.now();
  const rows = E.sim({ items }).effectiveRoutes('T5');
  const te = Date.now() - t;
  console.log(`# hostile size: validate ${tv} ms (${v.length} findings), trace ${tt} ms (${r.result}), effectiveRoutes(T5) ${te} ms (${rows.length} rows)`);
  assert.strictEqual(r.result, 'delivered', allMsgs(r));
  assert.strictEqual(rows.length, N);
  assert.ok(tv < 1000, `validate took ${tv} ms`);
  assert.ok(tt < 1000, `trace took ${tt} ms`);
  assert.ok(te < 1000, `effectiveRoutes took ${te} ms`);
});

test('robustness: 5000 static routes in one TGW route table: validate and trace stay fast', () => {
  const routes = Array.from({ length: 5000 }, (_, i) => ({ destination: `100.${i >> 8}.${i & 255}.0/24`, attachment: 'att-b' }));
  const items = tg({ T: { routes } });
  const t = Date.now();
  E.validate({ items });
  const r = E.trace({ items }, { src: 'a1', dst: 'b1', port: 443, protocol: 'TCP' });
  const dt = Date.now() - t;
  console.log(`# 5000 static routes: validate+trace ${dt} ms`);
  assert.strictEqual(r.result, 'delivered');
  assert.ok(dt < 1000, `took ${dt} ms`);
});
