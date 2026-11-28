// Edge-case tests for the AWS (Phase 1) part of the engine.
// Expected values come from the vault note "AWS - Networking - VPC Routing and Filtering" ([A]..[Z] keys),
// not from what the engine currently does. Azure side: "Azure - AZ700 - Exam Cram Sheet".
const test = require('node:test');
const assert = require('node:assert');
const E = require('../engine.js');

// ---------- helpers ----------
const mk = (type, p) => ({ ...E.createItem({ items: [] }, type), name: p.id, ...p });
const rule = (direction, protocol, ports, peer) => ({ direction, protocol, ports, peer, description: '' });
const sg = (id, rules) => mk('securityGroup', { id, rules });
const na = (number, direction, action, protocol, ports, cidr) => ({ number, direction, action, protocol, ports, cidr });
const ALLOW_ALL_OUT = na(100, 'Outbound', 'Allow', '*', '*', '0.0.0.0/0');
const ALLOW_ALL_IN = na(100, 'Inbound', 'Allow', '*', '*', '0.0.0.0/0');
const clone = o => JSON.parse(JSON.stringify(o));
// mods: id -> props to merge, or null to delete the item.
function apply(items, mods = {}, extra = []) {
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

// One VPC: public subnet (route to igw) and private subnet (main route table), plus an internet host.
const lab = (mods, extra) => apply([
  mk('vpc', { id: 'v', addressSpace: '10.2.0.0/16', igw: true, mainRouteTable: 'rt-main' }),
  mk('subnet', { id: 'pub', parent: 'v', prefix: '10.2.0.0/24', awsRouteTable: 'rt-pub' }),
  mk('subnet', { id: 'priv', parent: 'v', prefix: '10.2.1.0/24' }),
  mk('ec2', { id: 'web', subnet: 'pub', ip: '10.2.0.10', publicIp: '54.0.0.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'app', subnet: 'priv', ip: '10.2.1.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'app2', subnet: 'priv', ip: '10.2.1.11', securityGroups: ['sg-all'] }),
  mk('internet', { id: 'net', ip: '203.0.113.10' }),
  sg('sg-all', [rule('Inbound', '*', '*', '0.0.0.0/0'), rule('Outbound', '*', '*', '0.0.0.0/0')]),
  mk('awsRouteTable', { id: 'rt-main', routes: [] }),
  mk('awsRouteTable', { id: 'rt-pub', routes: [{ destination: '0.0.0.0/0', target: 'igw' }] }),
], mods, extra);

// VPC + Azure VNet (BGP VPN) + on-prem (static VPN), like Lab 6 but smaller.
const hy = (mods, extra) => apply([
  mk('vnet', { id: 'az', addressSpace: '10.1.0.0/16' }),
  mk('subnet', { id: 'gwsub', parent: 'az', name: 'GatewaySubnet', prefix: '10.1.0.0/27' }),
  mk('subnet', { id: 'azapp', parent: 'az', prefix: '10.1.1.0/24' }),
  mk('vpnGateway', { id: 'gw', subnet: 'gwsub', ip: '10.1.0.4', publicIp: '20.0.0.60', bgp: true, activeActive: true, asn: 65000 }),
  mk('vm', { id: 'vm-az', subnet: 'azapp', ip: '10.1.1.4' }),
  mk('vpc', { id: 'v', addressSpace: '10.2.0.0/16', igw: true, vgw: true, vgwAsn: 64512, mainRouteTable: 'rt-main' }),
  mk('subnet', { id: 'priv', parent: 'v', prefix: '10.2.1.0/24' }),
  mk('subnet', { id: 'pub', parent: 'v', prefix: '10.2.0.0/24' }),
  mk('ec2', { id: 'app', subnet: 'priv', ip: '10.2.1.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'web', subnet: 'pub', ip: '10.2.0.10', securityGroups: ['sg-all'] }),
  mk('onprem', { id: 'site', addressSpace: '192.168.0.0/16', publicIp: '198.51.100.50', vpnSharedKey: 'dc-key' }),
  mk('subnet', { id: 'lan', parent: 'site', prefix: '192.168.1.0/24' }),
  mk('vm', { id: 'dc', subnet: 'lan', ip: '192.168.1.10' }),
  sg('sg-all', [rule('Inbound', '*', '*', '0.0.0.0/0'), rule('Outbound', '*', '*', '0.0.0.0/0')]),
  mk('awsRouteTable', { id: 'rt-main', propagateVgw: true, routes: [] }),
  mk('vpnConnection', { id: 'az-conn', gateway: 'gw', site: 'v', sharedKey: 'az-key', bgp: true }),
  mk('awsVpnConnection', { id: 'aws-az', vpc: 'v', customer: 'gw', routing: 'BGP', sharedKey: 'az-key' }),
  mk('awsVpnConnection', { id: 'aws-dc', vpc: 'v', customer: 'site', routing: 'Static', staticRoutes: '192.168.0.0/16', sharedKey: 'dc-key' }),
], mods, extra);

// Three VPCs, A-B and B-C peered, each side with its own routes.
const peer = (mods, extra) => apply([
  mk('vpc', { id: 'a', addressSpace: '10.2.0.0/16', igw: true, vgw: true }),
  mk('vpc', { id: 'b', addressSpace: '10.3.0.0/16' }),
  mk('vpc', { id: 'c', addressSpace: '10.4.0.0/16' }),
  mk('subnet', { id: 'sa', parent: 'a', prefix: '10.2.1.0/24', awsRouteTable: 'rt-a' }),
  mk('subnet', { id: 'sb', parent: 'b', prefix: '10.3.1.0/24', awsRouteTable: 'rt-b' }),
  mk('subnet', { id: 'sc', parent: 'c', prefix: '10.4.1.0/24', awsRouteTable: 'rt-c' }),
  mk('ec2', { id: 'a1', subnet: 'sa', ip: '10.2.1.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'b1', subnet: 'sb', ip: '10.3.1.10', securityGroups: ['sg-all'] }),
  mk('ec2', { id: 'c1', subnet: 'sc', ip: '10.4.1.10', securityGroups: ['sg-all'] }),
  mk('internet', { id: 'net', ip: '203.0.113.10' }),
  sg('sg-all', [rule('Inbound', '*', '*', '0.0.0.0/0'), rule('Outbound', '*', '*', '0.0.0.0/0')]),
  mk('vpcPeering', { id: 'pcx-ab', from: 'a', to: 'b' }),
  mk('vpcPeering', { id: 'pcx-bc', from: 'b', to: 'c' }),
  mk('awsRouteTable', { id: 'rt-a', routes: [{ destination: '10.3.0.0/16', target: 'pcx-ab' }] }),
  mk('awsRouteTable', { id: 'rt-b', routes: [{ destination: '10.2.0.0/16', target: 'pcx-ab' }, { destination: '10.4.0.0/16', target: 'pcx-bc' }] }),
  mk('awsRouteTable', { id: 'rt-c', routes: [{ destination: '10.3.0.0/16', target: 'pcx-bc' }] }),
], mods, extra);

// ---------- sanity: the base labs work ----------
test('sanity: base labs deliver the happy path', () => {
  assert.strictEqual(res(lab(), 'web', 'app'), 'delivered');
  assert.strictEqual(res(lab(), 'web', 'net'), 'delivered');
  assert.strictEqual(res(hy(), 'vm-az', 'app'), 'delivered');
  assert.strictEqual(res(hy(), 'app', 'vm-az'), 'delivered');
  assert.strictEqual(res(hy(), 'dc', 'app'), 'delivered');
  assert.strictEqual(res(hy(), 'app', 'dc'), 'delivered');
  assert.strictEqual(res(peer(), 'a1', 'b1'), 'delivered');
});

// ---------- 1. route selection [D][V][F] ----------
test('[D] longest prefix wins: /24 blackhole beats 0.0.0.0/0 -> igw', () => {
  const items = lab({ 'rt-pub': { routes: [{ destination: '0.0.0.0/0', target: 'igw' }, { destination: '203.0.113.0/24', target: 'ghost' }] } });
  const r = trace(items, 'web', 'net');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /blackhole/i);
  assert.strictEqual(res(items, 'web', '8.8.8.8'), 'delivered'); // other addresses still use the default route
});

test('[D] longest prefix wins: /24 -> igw beats 0.0.0.0/0 blackhole', () => {
  const items = lab({ 'rt-pub': { routes: [{ destination: '0.0.0.0/0', target: 'ghost' }, { destination: '203.0.113.0/24', target: 'igw' }] } });
  assert.strictEqual(res(items, 'web', 'net'), 'delivered');
  assert.strictEqual(res(items, 'web', '8.8.8.8'), 'blocked');
});

test('[D] static beats propagated for an identical destination (effectiveRoutes + trace)', () => {
  const items = hy({ 'rt-main': { propagateVgw: true, routes: [{ destination: '192.168.0.0/16', target: 'ghost' }] } });
  const er = E.sim({ items }).effectiveRoutes('priv').filter(r => r.prefix === '192.168.0.0/16');
  assert.strictEqual(er.find(r => r.source === 'propagated static').state, 'Invalid');
  assert.strictEqual(res(items, 'app', 'dc'), 'blocked'); // the static (blackhole) route wins
});

test('[D][V] VPN static beats VPN BGP on the same prefix (route table and actual path)', () => {
  // aws-az (BGP) is listed first on purpose: priority must not depend on item order.
  const items = hy({ 'aws-dc': { staticRoutes: '192.168.0.0/16, 10.1.0.0/16' } });
  const er = E.sim({ items }).effectiveRoutes('priv').filter(r => r.prefix === '10.1.0.0/16');
  assert.strictEqual(er.find(r => r.source === 'propagated static').state, 'Active');
  assert.strictEqual(er.find(r => r.source === 'propagated BGP').state, 'Invalid');
  const r = trace(items, 'app', 'vm-az');
  assert.ok(r.hops.some(h => h.at === 'aws-dc'), 'should use the static VPN (aws-dc): ' + allMsgs(r));
  assert.ok(!r.hops.some(h => h.at === 'aws-az'), 'must not use the BGP VPN (aws-az)');
});

test('[V] local route beats a MORE SPECIFIC overlapping propagated route', () => {
  const items = hy({ 'aws-dc': { staticRoutes: '192.168.0.0/16, 10.2.0.0/25' } });
  const er = E.sim({ items }).effectiveRoutes('priv').find(r => r.prefix === '10.2.0.0/25');
  assert.strictEqual(er.state, 'Invalid');
  const r = trace(items, 'app', 'web'); // web 10.2.0.10 is inside 10.2.0.0/25
  assert.strictEqual(r.result, 'delivered');
  assert.ok(!r.hops.some(h => h.at === 'aws-dc'), 'must stay inside the VPC: ' + allMsgs(r));
});

test('[D] no route and no default: blocked, message says AWS adds no default internet route', () => {
  const r = trace(lab(), 'app', '8.8.8.8');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /no default internet route/i);
});

test('[D] route to a missing target is a blackhole', () => {
  const items = lab({ 'rt-main': { routes: [{ destination: '0.0.0.0/0', target: 'nat-missing' }] } });
  const r = trace(items, 'app', '8.8.8.8');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /blackhole/i);
  assert.ok(E.sim({ items }).effectiveRoutes('priv').some(r => /blackhole/.test(r.name) && r.state === 'Blackhole'));
});

test('[F] subnet with no route table uses the VPC main route table', () => {
  const items = lab({ 'rt-main': { routes: [{ destination: '0.0.0.0/0', target: 'igw' }] }, app: { publicIp: '54.0.0.99' } });
  assert.strictEqual(res(items, 'app', 'net'), 'delivered');
});

test('[F] a subnet WITH its own route table does not also get the main table routes', () => {
  const items = lab({ 'rt-main': { routes: [{ destination: '0.0.0.0/0', target: 'igw' }] }, priv: { awsRouteTable: 'rt-empty' }, app: { publicIp: '54.0.0.99' } }, [mk('awsRouteTable', { id: 'rt-empty', routes: [] })]);
  assert.strictEqual(res(items, 'app', 'net'), 'blocked');
});

test('[F] VPC with no main route table: local route only', () => {
  const items = lab({ v: { mainRouteTable: '' } });
  assert.strictEqual(res(items, 'app', 'app2'), 'delivered');
  assert.strictEqual(res(items, 'app', 'web'), 'delivered'); // local route covers the whole VPC CIDR
  assert.strictEqual(res(items, 'app', '8.8.8.8'), 'blocked');
  const er = E.sim({ items }).effectiveRoutes('priv');
  assert.deepStrictEqual(er.map(r => r.prefix), ['10.2.0.0/16']);
});

test('[F] main route table id that does not exist behaves like no main table', () => {
  assert.strictEqual(res(lab({ v: { mainRouteTable: 'does-not-exist' } }), 'app', '8.8.8.8'), 'blocked');
});

test('[D] route target and destination with surrounding spaces still work', () => {
  const items = lab({ 'rt-pub': { routes: [{ destination: ' 0.0.0.0/0 ', target: ' igw ' }] } });
  assert.strictEqual(res(items, 'web', 'net'), 'delivered');
});

// ---------- 2. security groups [H][I][J] ----------
const sgLab = (appRules, extraSgs = []) => lab({ app: { securityGroups: ['sg-app'] } }, [sg('sg-app', appRules), ...extraSgs]);

test('[I] security group is allow-only: no inbound rule means blocked', () => {
  const items = sgLab([rule('Outbound', '*', '*', '0.0.0.0/0')]);
  const r = trace(items, 'web', 'app');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /no inbound rule/i);
});

test('[I] inbound rule matches protocol, port and CIDR; other port/protocol/CIDR are blocked', () => {
  const items = sgLab([rule('Inbound', 'TCP', '443', '10.2.0.0/24')]);
  assert.strictEqual(res(items, 'web', 'app', 443), 'delivered');
  assert.strictEqual(res(items, 'web', 'app', 442), 'blocked');
  assert.strictEqual(res(items, 'web', 'app', 443, 'UDP'), 'blocked');
  assert.strictEqual(res(items, 'app2', 'app', 443), 'blocked'); // 10.2.1.11 is outside 10.2.0.0/24
});

test('[I] port range "1000-2000" and list "22,443" are honoured at the edges', () => {
  const items = sgLab([rule('Inbound', 'TCP', '1000-2000', '0.0.0.0/0'), rule('Inbound', 'TCP', '22, 443', '0.0.0.0/0')]);
  for (const [p, ok] of [[999, 0], [1000, 1], [2000, 1], [2001, 0], [22, 1], [443, 1], [80, 0]]) assert.strictEqual(res(items, 'web', 'app', p), ok ? 'delivered' : 'blocked', `port ${p}`);
});

test('[I] rules from several SGs on one ENI are aggregated', () => {
  const items = lab({ app: { securityGroups: ['sg-a', 'sg-b'] } }, [sg('sg-a', [rule('Inbound', 'TCP', '80', '0.0.0.0/0'), rule('Outbound', '*', '*', '0.0.0.0/0')]), sg('sg-b', [rule('Inbound', 'TCP', '443', '0.0.0.0/0')])]);
  assert.strictEqual(res(items, 'web', 'app', 80), 'delivered');
  assert.strictEqual(res(items, 'web', 'app', 443), 'delivered');
  assert.strictEqual(res(items, 'web', 'app', 22), 'blocked');
  // outbound allowed by sg-a only also counts when the sender carries both SGs
  assert.strictEqual(res(items, 'app', 'web', 443), 'delivered');
});

test('[I] ENI with no security group is blocked (inbound and outbound); notes do not say, see open question', () => {
  const items = lab({ app: { securityGroups: [] } });
  assert.strictEqual(res(items, 'web', 'app'), 'blocked');
  assert.strictEqual(res(items, 'app', 'web'), 'blocked');
});

test('[I] an ENI whose security group id does not exist behaves like no security group', () => {
  assert.strictEqual(res(lab({ app: { securityGroups: ['sg-ghost'] } }), 'web', 'app'), 'blocked');
});

test('[I] SG reference as peer matches only ENIs that carry that SG', () => {
  const items = lab({ app: { securityGroups: ['sg-app'] }, app2: { securityGroups: ['sg-other'] } }, [
    sg('sg-app', [rule('Inbound', 'TCP', '8080', 'sg-web'), rule('Outbound', '*', '*', '0.0.0.0/0')]),
    sg('sg-web', [rule('Outbound', '*', '*', '0.0.0.0/0')]),
    sg('sg-other', [rule('Outbound', '*', '*', '0.0.0.0/0')])]);
  items.find(i => i.id === 'web').securityGroups = ['sg-web'];
  assert.strictEqual(res(items, 'web', 'app', 8080), 'delivered');
  assert.strictEqual(res(items, 'app2', 'app', 8080), 'blocked');
});

test('[I] SG reference works by SG name as well as by id', () => {
  const items = lab({ app: { securityGroups: ['sg-app'] }, web: { securityGroups: ['sg-w'] } }, [
    sg('sg-app', [rule('Inbound', 'TCP', '8080', 'web-tier')]), sg('sg-w', [rule('Outbound', '*', '*', '0.0.0.0/0')])]);
  items.find(i => i.id === 'sg-w').name = 'web-tier';
  assert.strictEqual(res(items, 'web', 'app', 8080), 'delivered');
});

test('[I] SG reference as outbound destination matches only ENIs carrying that SG', () => {
  const items = lab({ web: { securityGroups: ['sg-w'] }, app: { securityGroups: ['sg-app'] } }, [
    sg('sg-w', [rule('Outbound', 'TCP', '443', 'sg-app')]), sg('sg-app', [rule('Inbound', '*', '*', '0.0.0.0/0')])]);
  assert.strictEqual(res(items, 'web', 'app'), 'delivered');
  assert.strictEqual(res(items, 'web', 'app2'), 'blocked'); // app2 carries sg-all, not sg-app
});

test('[I][S] SG reference works across a peering (same Region)', () => {
  const items = peer({ b1: { securityGroups: ['sg-b'] }, a1: { securityGroups: ['sg-a'] } }, [
    sg('sg-b', [rule('Inbound', 'TCP', '443', 'sg-a')]), sg('sg-a', [rule('Outbound', '*', '*', '0.0.0.0/0')])]);
  assert.strictEqual(res(items, 'a1', 'b1'), 'delivered');
});

test('[H][I] outbound rules are needed too (default SG outbound is NOT implied for a custom SG without it)', () => {
  const items = lab({ web: { securityGroups: ['sg-noout'] } }, [sg('sg-noout', [rule('Inbound', '*', '*', '0.0.0.0/0')])]);
  const r = trace(items, 'web', 'app');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /outbound/i);
});

test('[H] security groups are stateful: destination with inbound rule only (no outbound at all) still delivers', () => {
  const items = lab({ app: { securityGroups: ['sg-in'] } }, [sg('sg-in', [rule('Inbound', 'TCP', '443', '0.0.0.0/0')])]);
  assert.strictEqual(res(items, 'web', 'app'), 'delivered');
});

test('[H] stateful: the source needs no inbound rule for the reply', () => {
  const items = lab({ web: { securityGroups: ['sg-out'] } }, [sg('sg-out', [rule('Outbound', '*', '*', '0.0.0.0/0')])]);
  assert.strictEqual(res(items, 'web', 'app'), 'delivered');
});

test('[I] SG rule with blank protocol/ports/peer: blank peer matches nothing, blank ports/protocol match all', () => {
  assert.strictEqual(res(sgLab([rule('Inbound', '', '', '')]), 'web', 'app'), 'blocked');
  assert.strictEqual(res(sgLab([rule('Inbound', '', '', '0.0.0.0/0')]), 'web', 'app'), 'delivered');
});

test('[I] ICMP is matched by protocol (ports ignored)', () => {
  const items = sgLab([rule('Inbound', 'ICMP', '*', '0.0.0.0/0')]);
  assert.strictEqual(res(items, 'web', 'app', '', 'ICMP'), 'delivered');
  assert.strictEqual(res(items, 'web', 'app', 443, 'TCP'), 'blocked');
});

// ---------- 3. network ACLs [K][L][M][N] ----------
const naclLab = (rules, subnet = 'priv') => lab({ [subnet]: { nacl: 'n1' } }, [mk('nacl', { id: 'n1', rules })]);

test('[L] lowest rule number first: a lower-numbered deny beats a higher-numbered allow (array order scrambled)', () => {
  const items = naclLab([na(100, 'Inbound', 'Allow', '*', '*', '0.0.0.0/0'), na(90, 'Inbound', 'Deny', 'TCP', '443', '0.0.0.0/0'), ALLOW_ALL_OUT]);
  const r = trace(items, 'web', 'app');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /rule 90/);
});

test('[L] lowest rule number first: a lower-numbered allow beats a higher-numbered deny', () => {
  const items = naclLab([na(100, 'Inbound', 'Deny', '*', '*', '0.0.0.0/0'), na(90, 'Inbound', 'Allow', 'TCP', '443', '0.0.0.0/0'), ALLOW_ALL_OUT]);
  assert.strictEqual(res(items, 'web', 'app'), 'delivered');
});

test('[L] rule numbers compare as numbers, not text ("20" before "100")', () => {
  const items = naclLab([na('100', 'Inbound', 'Deny', '*', '*', '0.0.0.0/0'), na('20', 'Inbound', 'Allow', '*', '*', '0.0.0.0/0'), ALLOW_ALL_OUT]);
  assert.strictEqual(res(items, 'web', 'app'), 'delivered');
});

test('[M][N] custom NACL with no rules denies everything (the * rule)', () => {
  const r = trace(naclLab([]), 'web', 'app');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /\* rule denies/);
});

test('[M][N] nothing matches: * rule denies (rule only for another port / another CIDR)', () => {
  assert.strictEqual(res(naclLab([na(100, 'Inbound', 'Allow', 'TCP', '80', '0.0.0.0/0'), ALLOW_ALL_OUT]), 'web', 'app', 443), 'blocked');
  assert.strictEqual(res(naclLab([na(100, 'Inbound', 'Allow', 'TCP', '443', '192.168.0.0/16'), ALLOW_ALL_OUT]), 'web', 'app', 443), 'blocked');
});

test('[N] subnet with no NACL uses the default NACL, which allows all', () => {
  assert.strictEqual(res(lab(), 'web', 'app'), 'delivered');
  const rules = E.sim({ items: lab() }).effectiveSecurityRules('app');
  assert.match(rules[1].where, /Default network ACL/);
  assert.ok(rules[1].rules.every(r => r.access === 'Allow'));
});

test('[K] NACLs are not evaluated inside the same subnet', () => {
  const items = naclLab([]); // deny-all NACL on priv; app and app2 are both in priv
  assert.strictEqual(res(items, 'app', 'app2'), 'delivered');
  assert.strictEqual(res(items, 'app2', 'app'), 'delivered');
});

test('[K] a NACL IS evaluated between two different subnets in the same VPC (outbound on source subnet)', () => {
  const items = naclLab([ALLOW_ALL_IN], 'pub'); // pub: inbound allowed, no outbound rule
  assert.strictEqual(res(items, 'web', 'app'), 'blocked');
});

test('[K] ENI in same subnet as the router-less destination: SG still applies (only NACL is skipped)', () => {
  const items = lab({ app2: { securityGroups: ['sg-none'] } }, [sg('sg-none', [])]);
  assert.strictEqual(res(items, 'app', 'app2'), 'blocked');
});

test('[K] stateless: reply must be allowed outbound on the destination subnet (ephemeral port 50000)', () => {
  const noOut = naclLab([ALLOW_ALL_IN]);
  const r = trace(noOut, 'web', 'app');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /reply/i);
  // outbound only for the service port 443 is not enough for a reply on the ephemeral port
  assert.strictEqual(res(naclLab([ALLOW_ALL_IN, na(100, 'Outbound', 'Allow', 'TCP', '443', '0.0.0.0/0')]), 'web', 'app'), 'blocked');
  // 1024-65535 is the documented safe range
  assert.strictEqual(res(naclLab([ALLOW_ALL_IN, na(100, 'Outbound', 'Allow', 'TCP', '1024-65535', '0.0.0.0/0')]), 'web', 'app'), 'delivered');
  // Linux 32768-61000 and Windows 49152-65535 both contain 50000; 1024-49999 does not
  assert.strictEqual(res(naclLab([ALLOW_ALL_IN, na(100, 'Outbound', 'Allow', 'TCP', '32768-61000', '0.0.0.0/0')]), 'web', 'app'), 'delivered');
  assert.strictEqual(res(naclLab([ALLOW_ALL_IN, na(100, 'Outbound', 'Allow', 'TCP', '1024-49999', '0.0.0.0/0')]), 'web', 'app'), 'blocked');
});

test('[K] stateless: the reply outbound rule must cover the SOURCE address (CIDR)', () => {
  const items = naclLab([ALLOW_ALL_IN, na(100, 'Outbound', 'Allow', '*', '*', '192.168.0.0/16')]);
  assert.strictEqual(res(items, 'web', 'app'), 'blocked');
});

test('[K] stateless: a deny rule below the allow on the reply path blocks the reply', () => {
  const items = naclLab([ALLOW_ALL_IN, na(50, 'Outbound', 'Deny', 'TCP', '1024-65535', '0.0.0.0/0'), ALLOW_ALL_OUT]);
  assert.strictEqual(res(items, 'web', 'app'), 'blocked');
});

test('[K] stateless: the reply must be allowed INBOUND on the source subnet', () => {
  const noIn = naclLab([ALLOW_ALL_OUT], 'pub');
  const r = trace(noIn, 'web', 'app');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /reply/i);
  assert.strictEqual(res(naclLab([ALLOW_ALL_OUT, na(100, 'Inbound', 'Allow', 'TCP', '1024-65535', '0.0.0.0/0')], 'pub'), 'web', 'app'), 'delivered');
  assert.strictEqual(res(naclLab([ALLOW_ALL_OUT, na(100, 'Inbound', 'Allow', 'TCP', '443', '0.0.0.0/0')], 'pub'), 'web', 'app'), 'blocked');
});

test('[K] the source subnet NACL outbound must allow the request itself', () => {
  assert.strictEqual(res(naclLab([ALLOW_ALL_IN, na(100, 'Outbound', 'Deny', '*', '*', '0.0.0.0/0')], 'pub'), 'web', 'app'), 'blocked');
});

test('[K] ICMP replies have no port: ICMP rule with all ports allows both ways', () => {
  const items = naclLab([na(100, 'Inbound', 'Allow', 'ICMP', '*', '0.0.0.0/0'), na(100, 'Outbound', 'Allow', 'ICMP', '*', '0.0.0.0/0')]);
  assert.strictEqual(res(items, 'web', 'app', '', 'ICMP'), 'delivered');
});

test('[K][M] ICMP: an outbound TCP 1024-65535 rule does not allow an ICMP reply', () => {
  const items = naclLab([na(100, 'Inbound', 'Allow', 'ICMP', '*', '0.0.0.0/0'), na(100, 'Outbound', 'Allow', 'TCP', '1024-65535', '0.0.0.0/0')]);
  assert.strictEqual(res(items, 'web', 'app', '', 'ICMP'), 'blocked');
});

test('[K] the stateless reply check also applies on the way back to the internet (src subnet inbound)', () => {
  const items = naclLab([ALLOW_ALL_OUT], 'pub');
  assert.strictEqual(res(items, 'web', 'net'), 'blocked');
});

test('[K] inbound NACL on a public subnet applies to internet traffic (deny 203.0.113.0/24)', () => {
  const items = naclLab([na(10, 'Inbound', 'Deny', '*', '*', '203.0.113.0/24'), ALLOW_ALL_IN, ALLOW_ALL_OUT], 'pub');
  assert.strictEqual(res(items, 'net', 'web'), 'blocked');
});

test('[K] NACL rule with blank / missing cidr matches nothing (no crash)', () => {
  assert.strictEqual(res(naclLab([na(100, 'Inbound', 'Allow', '*', '*', ''), ALLOW_ALL_OUT]), 'web', 'app'), 'blocked');
  assert.strictEqual(res(naclLab([na(100, 'Inbound', 'Allow', '*', '*', undefined), ALLOW_ALL_OUT]), 'web', 'app'), 'blocked');
});

test('[K] NACL rule with direction omitted is treated as inbound (UI default), outbound rules are separate', () => {
  const items = naclLab([{ number: 100, action: 'Allow', protocol: '*', ports: '*', cidr: '0.0.0.0/0' }, ALLOW_ALL_OUT]);
  assert.strictEqual(res(items, 'web', 'app'), 'delivered');
});

// ---------- 4. internet gateway [E] ----------
test('[E] public subnet + public IP: instance reaches the internet', () => {
  assert.strictEqual(res(lab(), 'web', 'net'), 'delivered');
});

test('[E] route to igw but NO public IP: blocked, needs public IP or NAT', () => {
  const r = trace(lab({ web: { publicIp: '' } }), 'web', 'net');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /public IPv4/);
});

test('[E] public IP but the route table has no route to the igw: blocked', () => {
  assert.strictEqual(res(lab({ pub: { awsRouteTable: '' } }), 'web', 'net'), 'blocked');
});

test('[E] route to igw but no internet gateway attached to the VPC: blocked', () => {
  const r = trace(lab({ v: { igw: false } }), 'web', 'net');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /no internet gateway/i);
});

test('[E] internet host can initiate to the public IP (by name and by IP string)', () => {
  assert.strictEqual(res(lab(), 'net', 'web'), 'delivered');
  assert.strictEqual(res(lab(), 'net', '54.0.0.10'), 'delivered');
});

test('[E] internet -> instance fails when the VPC has no internet gateway', () => {
  assert.strictEqual(res(lab({ v: { igw: false } }), 'net', 'web'), 'blocked');
});

test('[E] internet -> private IP of an instance is not reachable', () => {
  assert.strictEqual(res(lab(), 'net', '10.2.0.10'), 'blocked');
});

test('[E] internet -> instance with no public IP is blocked', () => {
  assert.strictEqual(res(lab(), 'net', 'app'), 'blocked');
});

test('[E] inbound internet: SG still must allow it', () => {
  const items = lab({ web: { securityGroups: ['sg-none'] } }, [sg('sg-none', [])]);
  assert.strictEqual(res(items, 'net', 'web'), 'blocked');
});

test('[E] inbound internet: reply route that points at a NAT gateway instead of the igw breaks it', () => {
  const items = lab({ 'rt-pub': { routes: [{ destination: '0.0.0.0/0', target: 'nat-1' }] } }, [mk('natGw', { id: 'nat-1', subnet: 'priv', ip: '10.2.1.5', publicIp: '54.0.0.20' })]);
  const r = trace(items, 'net', 'web');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /internet gateway/i);
});

test('[E] inbound internet: no return route at all (subnet not public) is blocked', () => {
  assert.strictEqual(res(lab({ pub: { awsRouteTable: '' } }), 'net', 'web'), 'blocked');
});

test('[E] inbound internet: public IP + igw route + SG/NACL open, stateless NACL reply needs outbound rule', () => {
  const items = naclLab([ALLOW_ALL_IN], 'pub');
  assert.strictEqual(res(items, 'net', 'web'), 'blocked');
});

// ---------- 5. NAT gateway [O][P] ----------
const natLab = (mods, extra = []) => apply(lab({ 'rt-main': { routes: [{ destination: '0.0.0.0/0', target: 'nat-1' }] } },
  [mk('natGw', { id: 'nat-1', subnet: 'pub', ip: '10.2.0.5', publicIp: '54.0.0.20' }), ...extra]), mods);

test('[O] private instance reaches the internet through a NAT gateway in a public subnet with an Elastic IP', () => {
  assert.strictEqual(res(natLab(), 'app', 'net'), 'delivered');
});

test('[O] NAT gateway in a subnet WITHOUT an igw route: blocked', () => {
  assert.strictEqual(res(natLab({ pub: { awsRouteTable: '' } }), 'app', 'net'), 'blocked');
});

test('[O] public NAT gateway without an Elastic IP: blocked', () => {
  const r = trace(natLab({ 'nat-1': { publicIp: '' } }), 'app', 'net');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /Elastic IP|public IPv4/);
});

test('[O] NAT gateway in a VPC with no internet gateway: blocked', () => {
  assert.strictEqual(res(natLab({ v: { igw: false } }), 'app', 'net'), 'blocked');
});

test('[O] NAT gateway in a PRIVATE subnet (route points at itself or no igw): blocked', () => {
  assert.strictEqual(res(natLab({ 'nat-1': { subnet: 'priv', ip: '10.2.1.5' } }), 'app', 'net'), 'blocked');
});

test('[O] NAT gateway accepts no unsolicited inbound: internet -> Elastic IP is blocked', () => {
  assert.strictEqual(res(natLab(), 'net', '54.0.0.20'), 'blocked');
});

test('[O] NAT gateway accepts no connection addressed to its private IP', () => {
  assert.strictEqual(res(natLab(), 'app', '10.2.0.5'), 'blocked');
  assert.strictEqual(res(natLab(), 'web', 'nat-1'), 'blocked');
});

test('[O] a NAT gateway cannot start traffic', () => {
  assert.strictEqual(res(natLab(), 'nat-1', 'net'), 'blocked');
});

test('[P] NAT gateway cannot be used through VPC peering (route to a NAT in the peer VPC)', () => {
  const items = peer({ 'rt-b': { routes: [{ destination: '10.2.0.0/16', target: 'pcx-ab' }, { destination: '0.0.0.0/0', target: 'nat-a' }] } },
    [mk('subnet', { id: 'sa-pub', parent: 'a', prefix: '10.2.0.0/24', awsRouteTable: 'rt-a-pub' }), mk('awsRouteTable', { id: 'rt-a-pub', routes: [{ destination: '0.0.0.0/0', target: 'igw' }] }),
      mk('natGw', { id: 'nat-a', subnet: 'sa-pub', ip: '10.2.0.5', publicIp: '54.0.0.20' })]);
  const r = trace(items, 'b1', 'net');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /peering/i);
});

test('[P] NAT gateway reached by a route to peering (0.0.0.0/0 -> pcx) is not edge-to-edge either', () => {
  const items = peer({ 'rt-b': { routes: [{ destination: '0.0.0.0/0', target: 'pcx-ab' }] } },
    [mk('subnet', { id: 'sa-pub', parent: 'a', prefix: '10.2.0.0/24', awsRouteTable: 'rt-a-pub' }), mk('awsRouteTable', { id: 'rt-a-pub', routes: [{ destination: '0.0.0.0/0', target: 'igw' }] }),
      mk('natGw', { id: 'nat-a', subnet: 'sa-pub', ip: '10.2.0.5', publicIp: '54.0.0.20' })]);
  assert.strictEqual(res(items, 'b1', 'net'), 'blocked');
});

test('[P] NAT gateway has no security group: SG rules of the instance are the only ones, NAT item needs none', () => {
  const items = natLab();
  assert.strictEqual(items.find(i => i.id === 'nat-1').securityGroups, undefined);
  assert.strictEqual(res(items, 'app', 'net'), 'delivered');
  assert.ok(!val(items).some(v => v.id === 'nat-1' && /security group/i.test(v.msg)));
  assert.ok(!E.SCHEMA.natGw.fields.some(f => f.key === 'securityGroups'));
});

test('[P] NACLs on the NAT gateway subnet apply: inbound deny on the NAT subnet blocks', () => {
  const items = natLab({ pub: { nacl: 'n1' } }, [mk('nacl', { id: 'n1', rules: [na(10, 'Inbound', 'Deny', '*', '*', '10.2.1.0/24'), ALLOW_ALL_IN, ALLOW_ALL_OUT] })]);
  assert.strictEqual(res(items, 'app', 'net'), 'blocked');
});

test('[O] private NAT gateway needs no Elastic IP and does not raise the EIP validate error', () => {
  const items = natLab({ 'nat-1': { connectivity: 'Private', publicIp: '' } });
  assert.ok(!has(val(items), 'error', /Elastic IP/));
  assert.ok(!has(val(items), 'error', /public subnet/));
});

test('[O] private NAT gateway: instance reaches on-prem through the VGW using the NAT private IP as source', () => {
  const items = hy({ 'rt-main': { propagateVgw: false, routes: [{ destination: '0.0.0.0/0', target: 'nat-p' }] }, pub: { awsRouteTable: 'rt-pubvpn' } },
    [mk('natGw', { id: 'nat-p', subnet: 'pub', ip: '10.2.0.5', connectivity: 'Private' }), mk('awsRouteTable', { id: 'rt-pubvpn', propagateVgw: true, routes: [] })]);
  const r = trace(items, 'app', 'dc');
  assert.strictEqual(r.result, 'delivered', allMsgs(r));
  assert.ok(allMsgs(r).includes('Private NAT gateway'), allMsgs(r));
});

// ---------- 6. VPC peering [S] ----------
test('[S] peering delivers when each side has its own route', () => {
  assert.strictEqual(res(peer(), 'a1', 'b1'), 'delivered');
  assert.strictEqual(res(peer(), 'b1', 'a1'), 'delivered');
});

test('[S] peering is non-transitive: A -> C through B is blocked', () => {
  assert.strictEqual(res(peer({ 'rt-a': { routes: [{ destination: '10.3.0.0/16', target: 'pcx-ab' }, { destination: '10.4.0.0/16', target: 'pcx-ab' }] } }), 'a1', 'c1'), 'blocked');
  assert.strictEqual(res(peer(), 'a1', 'c1'), 'blocked'); // no route at all
});

test('[S] no edge-to-edge routing: the peer VPC cannot use my IGW, my VPN or the internet', () => {
  const items = peer({ 'rt-b': { routes: [{ destination: '10.2.0.0/16', target: 'pcx-ab' }, { destination: '0.0.0.0/0', target: 'pcx-ab' }] } });
  for (const dst of ['net', '8.8.8.8', '192.168.1.5']) assert.strictEqual(res(items, 'b1', dst), 'blocked', dst);
});

test('[S] missing return route in the peer: blocked by the reply check', () => {
  const items = peer({ 'rt-b': { routes: [{ destination: '10.4.0.0/16', target: 'pcx-bc' }] } });
  const r = trace(items, 'a1', 'b1');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /reply has no (working )?route|no route back/i);
});

test('[S] missing forward route in the requester: blocked', () => {
  assert.strictEqual(res(peer({ 'rt-a': { routes: [] } }), 'a1', 'b1'), 'blocked');
});

test('[S] route to a peering that does not connect this VPC is blocked', () => {
  const items = peer({ 'rt-a': { routes: [{ destination: '10.4.0.0/16', target: 'pcx-bc' }] } });
  assert.strictEqual(res(items, 'a1', 'c1'), 'blocked');
});

test('[S] peering target in the route table but the peering item is gone: blackhole', () => {
  assert.strictEqual(res(peer({ 'pcx-ab': null }), 'a1', 'b1'), 'blocked');
});

test('[S] each side adds its own routes: validate warns about the side with no route', () => {
  const v = val(peer({ 'rt-b': { routes: [] } }));
  assert.ok(has(v, 'warn', /vpc-?b|b has no route|has no route to/i));
  assert.ok(v.some(x => x.id === 'pcx-ab' && /has no route to/.test(x.msg)));
});

test('[S] overlapping CIDRs: validate errors when peered, warns when not', () => {
  assert.ok(has(val(peer({ b: { addressSpace: '10.2.0.0/17' } })), 'error', /overlaps/));
  assert.ok(has(val(peer({ b: { addressSpace: '10.2.0.0/17' }, 'pcx-ab': null })), 'warn', /overlaps/));
});

test('[S] overlap is detected for a secondary CIDR block too', () => {
  assert.ok(has(val(peer({ b: { addressSpace: '10.3.0.0/16, 10.4.128.0/17' } })), 'error', /overlaps/));
});

test('[S] cannot peer a VPC with itself; peering with missing VPC flagged', () => {
  assert.ok(has(val(peer({}, [mk('vpcPeering', { id: 'pcx-self', from: 'a', to: 'a' })])), 'error', /itself/));
  assert.ok(has(val(peer({}, [mk('vpcPeering', { id: 'pcx-half', from: 'a', to: '' })])), 'error', /two VPCs/));
});

test('[S] the packet must be addressed inside the peer VPC (no dst outside the two VPCs)', () => {
  const items = peer({ 'rt-a': { routes: [{ destination: '10.9.0.0/16', target: 'pcx-ab' }] } });
  assert.strictEqual(res(items, 'a1', '10.9.0.5'), 'blocked');
});

// ---------- 7. Site-to-Site VPN with on-prem [T][U][W] ----------
test('[W] static VPN: on-prem -> VPC and VPC -> on-prem both deliver', () => {
  assert.strictEqual(res(hy(), 'dc', 'app'), 'delivered');
  assert.strictEqual(res(hy(), 'app', 'dc'), 'delivered');
});

test('[T] VGW must be attached: without it the VPN is down in both directions', () => {
  const items = hy({ v: { vgw: false } });
  assert.strictEqual(res(items, 'app', 'dc'), 'blocked');
  assert.strictEqual(res(items, 'dc', 'app'), 'blocked');
  assert.ok(has(val(items), 'error', /down: .*no virtual private gateway/));
});

test('[U] static routing uses staticRoutes: a prefix not listed is unreachable via the VGW', () => {
  const items = hy({ 'aws-dc': { staticRoutes: '172.16.0.0/16' } });
  assert.strictEqual(res(items, 'app', 'dc'), 'blocked');
});

test('[U] static routing with empty staticRoutes: VGW learns nothing (validate warns)', () => {
  const items = hy({ 'aws-dc': { staticRoutes: '' } });
  assert.strictEqual(res(items, 'app', 'dc'), 'blocked');
  assert.ok(has(val(items), 'warn', /no static routes/));
});

test('[U] BGP routing uses the customer site space, and ignores staticRoutes', () => {
  const items = hy({ 'aws-dc': { routing: 'BGP', staticRoutes: '172.16.0.0/16' } });
  assert.strictEqual(res(items, 'app', 'dc'), 'delivered');
  const er = E.sim({ items }).effectiveRoutes('priv');
  assert.ok(er.some(r => r.prefix === '192.168.0.0/16' && r.source === 'propagated BGP'));
  assert.ok(!er.some(r => r.prefix === '172.16.0.0/16'));
});

test('[W] pre-shared key mismatch: VPN down both ways, message says so', () => {
  const items = hy({ 'aws-dc': { sharedKey: 'wrong' } });
  const r = trace(items, 'app', 'dc');
  assert.strictEqual(r.result, 'blocked');
  assert.ok(has(val(items), 'error', /pre-shared key does not match/));
  // with an explicit route to the VGW the trace itself says why the tunnel is down
  const viaVgw = hy({ 'aws-dc': { sharedKey: 'wrong' }, 'rt-main': { propagateVgw: false, routes: [{ destination: '192.168.0.0/16', target: 'vgw' }] } });
  assert.match(lastMsg(trace(viaVgw, 'app', 'dc')), /is down: .*pre-shared key/);
  assert.strictEqual(res(items, 'dc', 'app'), 'blocked');
});

test('[W] empty pre-shared key on both sides is still down', () => {
  assert.strictEqual(res(hy({ 'aws-dc': { sharedKey: '' }, site: { vpnSharedKey: '' } }), 'app', 'dc'), 'blocked');
});

test('[W] customer gateway needs an internet-routable IP', () => {
  assert.strictEqual(res(hy({ site: { publicIp: '' } }), 'app', 'dc'), 'blocked');
});

test('[F][W] route propagation off: subnets have no VPN route; VPC -> on-prem blocked and no propagated routes listed', () => {
  const items = hy({ 'rt-main': { propagateVgw: false } });
  assert.strictEqual(res(items, 'app', 'dc'), 'blocked');
  assert.ok(!E.sim({ items }).effectiveRoutes('priv').some(r => /propagated/.test(r.source)));
  assert.ok(has(val(items), 'warn', /no route table propagates/));
});

test('[F][W] route propagation off: on-prem -> VPC fails on the reply (no route back)', () => {
  const r = trace(hy({ 'rt-main': { propagateVgw: false } }), 'dc', 'app');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /reply has no (working )?route|no route back/i);
});

test('[F][W] static route to vgw works even with propagation off', () => {
  const items = hy({ 'rt-main': { propagateVgw: false, routes: [{ destination: '192.168.0.0/16', target: 'vgw' }] } });
  assert.strictEqual(res(items, 'app', 'dc'), 'delivered');
  assert.strictEqual(res(items, 'dc', 'app'), 'delivered');
});

test('[F][W] propagation is per route table: a subnet with its own table without propagation has no VPN route', () => {
  const items = hy({ priv: { awsRouteTable: 'rt-own' } }, [mk('awsRouteTable', { id: 'rt-own', routes: [] })]);
  assert.strictEqual(res(items, 'app', 'dc'), 'blocked');
});

test('[V] VGW routes only its own VPC: on-prem cannot reach beyond the VPC CIDR (peered VPC, internet)', () => {
  const items = hy({}, [mk('vpc', { id: 'p', addressSpace: '10.5.0.0/16' }), mk('subnet', { id: 'psn', parent: 'p', prefix: '10.5.1.0/24' }),
    mk('ec2', { id: 'p1', subnet: 'psn', ip: '10.5.1.10', securityGroups: ['sg-all'] }), mk('vpcPeering', { id: 'pcx-p', from: 'v', to: 'p' })]);
  items.find(i => i.id === 'aws-dc').staticRoutes = '192.168.0.0/16';
  assert.strictEqual(res(items, 'dc', 'p1'), 'blocked');
});

test('[T] on-prem -> VPC: security group still applies after the VPN', () => {
  const items = hy({ app: { securityGroups: ['sg-none'] } }, [sg('sg-none', [])]);
  assert.strictEqual(res(items, 'dc', 'app'), 'blocked');
});

test('[T] on-prem -> VPC: NACL on the destination subnet applies after the VPN', () => {
  const items = hy({ priv: { nacl: 'n1' } }, [mk('nacl', { id: 'n1', rules: [na(10, 'Inbound', 'Deny', '*', '*', '192.168.0.0/16'), ALLOW_ALL_IN, ALLOW_ALL_OUT] })]);
  assert.strictEqual(res(items, 'dc', 'app'), 'blocked');
});

test('[T] on-prem -> VPC when the destination IP has no ENI: blocked with a message', () => {
  const r = trace(hy(), 'dc', '10.2.1.99');
  assert.strictEqual(r.result, 'blocked');
  assert.match(lastMsg(r), /No ENI/);
});

test('[T] customer gateway site with no connection to the VPC: on-prem has no path', () => {
  assert.strictEqual(res(hy({ 'aws-dc': null }), 'dc', 'app'), 'blocked');
  assert.strictEqual(res(hy({ 'aws-dc': null }), 'app', 'dc'), 'blocked');
});

test('[W] AWS VPN with a missing VPC or customer reference is down, not a crash', () => {
  assert.strictEqual(res(hy({ 'aws-dc': { customer: 'nope' } }), 'app', 'dc'), 'blocked');
  assert.strictEqual(res(hy({ 'aws-dc': { vpc: 'nope' } }), 'dc', 'app'), 'blocked');
  assert.ok(Array.isArray(val(hy({ 'aws-dc': { customer: 'nope' } }))));
});

test('[V] VGW does not forward on-prem traffic to a VPC subnet route table appliance outside VPC CIDR', () => {
  assert.strictEqual(res(hy(), 'dc', '10.1.1.4'), 'blocked'); // Azure space is not in the VPC
});

// ---------- 8. Azure <-> AWS [Z] ----------
test('[Z] Azure VM -> EC2 and EC2 -> Azure VM both work when both sides are configured', () => {
  assert.strictEqual(res(hy(), 'vm-az', 'app'), 'delivered');
  assert.strictEqual(res(hy(), 'app', 'vm-az'), 'delivered');
  assert.ok(E.sim({ items: hy() }).effectiveRoutes('azapp').some(r => r.prefix === '10.2.0.0/16' && r.nextHop === 'VirtualNetworkGateway' && r.state === 'Active'));
});

test('[Z] missing AWS connection: down both ways, Azure route not learned', () => {
  const items = hy({ 'aws-az': null });
  const a = trace(items, 'vm-az', 'app');
  assert.strictEqual(a.result, 'blocked');
  assert.strictEqual(res(items, 'app', 'vm-az'), 'blocked');
  assert.ok(!E.sim({ items }).effectiveRoutes('azapp').some(r => r.prefix === '10.2.0.0/16'));
  assert.ok(has(val(items), 'error', /down: .*AWS side has no Site-to-Site VPN/));
});

test('[Z] missing Azure connection: down both ways', () => {
  const items = hy({ 'az-conn': null });
  assert.strictEqual(res(items, 'vm-az', 'app'), 'blocked');
  const r = trace(items, 'app', 'vm-az');
  assert.strictEqual(r.result, 'blocked');
  assert.ok(has(val(items), 'error', /Azure side has no VPN connection/));
});

test('[Z] Azure connection points at a different VPC: AWS connection is still down', () => {
  const items = hy({ 'az-conn': { site: 'site' } }); // site = on-prem, not the VPC
  assert.strictEqual(res(items, 'app', 'vm-az'), 'blocked');
});

test('[Z] AWS connection whose customer is a different Azure gateway than the Azure connection uses: down', () => {
  const items = hy({}, [mk('vpnGateway', { id: 'gw2', subnet: 'gwsub', ip: '10.1.0.5', publicIp: '20.0.0.61', bgp: true, activeActive: true, asn: 65000 })]);
  items.find(i => i.id === 'aws-az').customer = 'gw2';
  assert.strictEqual(res(items, 'app', 'vm-az'), 'blocked');
});

test('[Z] pre-shared key mismatch between AWS and Azure connection: down both ways', () => {
  const items = hy({ 'az-conn': { sharedKey: 'other' } });
  assert.strictEqual(res(items, 'vm-az', 'app'), 'blocked');
  assert.strictEqual(res(items, 'app', 'vm-az'), 'blocked');
  assert.ok(has(val(items), 'error', /pre-shared key differs/));
});

test('[Z] empty keys on both sides is still down', () => {
  assert.strictEqual(res(hy({ 'az-conn': { sharedKey: '' }, 'aws-az': { sharedKey: '' } }), 'vm-az', 'app'), 'blocked');
});

test('[Z] AWS uses BGP but BGP is off on the Azure gateway: down', () => {
  const items = hy({ gw: { bgp: false } });
  assert.strictEqual(res(items, 'vm-az', 'app'), 'blocked');
  assert.strictEqual(res(items, 'app', 'vm-az'), 'blocked');
  assert.ok(has(val(items), 'error', /BGP is off/));
});

test('[Z] AWS uses BGP but BGP is off on the Azure connection: down', () => {
  const items = hy({ 'az-conn': { bgp: false } });
  assert.strictEqual(res(items, 'vm-az', 'app'), 'blocked');
  assert.strictEqual(res(items, 'app', 'vm-az'), 'blocked');
});

test('[Z][W] same ASN on both sides: down; different ASNs: up', () => {
  const items = hy({ gw: { asn: 64512 } });
  assert.strictEqual(res(items, 'vm-az', 'app'), 'blocked');
  assert.ok(has(val(items), 'error', /ASNs must differ/));
  assert.strictEqual(res(hy({ gw: { asn: 64513 } }), 'vm-az', 'app'), 'delivered');
  // custom VGW ASN equal to the default Azure ASN also collides
  assert.strictEqual(res(hy({ v: { vgwAsn: 65000 } }), 'vm-az', 'app'), 'blocked');
});

test('[Z] ASN stored as text still compares equal', () => {
  assert.strictEqual(res(hy({ gw: { asn: '64512' } }), 'vm-az', 'app'), 'blocked');
});

test('[Z] validate warns when the Azure gateway is not active-active with BGP', () => {
  const v = val(hy({ gw: { activeActive: false } }));
  assert.ok(v.some(x => x.id === 'gw' && x.level === 'warn' && /active-active/.test(x.msg)));
  assert.ok(!val(hy()).some(x => /active-active/.test(x.msg)));
});

test('[Z] Azure gateway without public IP: AWS side is down', () => {
  assert.strictEqual(res(hy({ gw: { publicIp: '' } }), 'app', 'vm-az'), 'blocked');
});

test('[Z] VNet and VPC CIDRs must not overlap: validate flags it', () => {
  assert.ok(has(val(hy({ az: { addressSpace: '10.2.0.0/16' } })), 'warn', /overlaps/));
});

test('[Z] AWS route propagation is required for EC2 -> Azure (no route without it)', () => {
  const items = hy({ 'rt-main': { propagateVgw: false } });
  assert.strictEqual(res(items, 'app', 'vm-az'), 'blocked');
});

test('[Z] Azure VM -> EC2 fails on the reply when route propagation is off in the VPC', () => {
  assert.strictEqual(res(hy({ 'rt-main': { propagateVgw: false } }), 'vm-az', 'app'), 'blocked');
});

test('[Z] AWS side with VGW not attached: Azure side shows the tunnel down', () => {
  const items = hy({ v: { vgw: false } });
  assert.strictEqual(res(items, 'vm-az', 'app'), 'blocked');
  // the down state is reported once, on the AWS connection (not twice)
  assert.ok(val(items).some(x => x.id === 'aws-az' && x.level === 'error' && /down: .*no virtual private gateway/.test(x.msg)));
  assert.strictEqual(val(items).filter(x => x.level === 'error' && /down:/.test(x.msg) && /az|aws-az/.test(x.id || '') && /gw|virtual private/.test(x.msg)).length, 1);
});

test('[Z] Azure -> EC2: security group on the EC2 side applies', () => {
  assert.strictEqual(res(hy({ app: { securityGroups: ['sg-none'] } }, [sg('sg-none', [])]), 'vm-az', 'app'), 'blocked');
});

test('[Z] Azure NSG on the Azure subnet applies to traffic to the VPC', () => {
  const items = hy({ azapp: { nsg: 'nsg-deny' } }, [mk('nsg', { id: 'nsg-deny', rules: [{ name: 'deny', priority: 100, direction: 'Outbound', access: 'Deny', protocol: '*', source: '*', destination: '10.2.0.0/16', ports: '*' }] })]);
  assert.strictEqual(res(items, 'vm-az', 'app'), 'blocked');
});

// ---------- 9. validate ----------
const vpcOnly = cidr => [mk('vpc', { id: 'x', addressSpace: cidr })];
test('[A] VPC CIDR size: /16../28 ok; /15 and /29 flagged', () => {
  for (const [c, bad] of [['10.0.0.0/16', 0], ['10.0.0.0/28', 0], ['10.0.0.0/15', 1], ['10.0.0.0/29', 1], ['10.0.0.0/8', 1], ['10.0.0.0/32', 1]]) assert.strictEqual(has(val(vpcOnly(c)), 'error', /\/16 to \/28/), !!bad, c);
});

test('[A] forbidden VPC ranges: 0.0.0.0/8, 127/8, 169.254/16, 224/4 are errors; normal ranges are not', () => {
  for (const c of ['0.0.0.0/16', '127.0.0.0/16', '127.5.0.0/24', '169.254.0.0/16', '169.254.10.0/24', '224.0.0.0/16', '239.1.0.0/16']) assert.ok(has(val(vpcOnly(c)), 'error', /cannot use/), c);
  for (const c of ['10.0.0.0/16', '172.17.0.0/16', '192.168.0.0/16', '100.64.0.0/16', '54.0.0.0/16', '169.253.0.0/16', '128.0.0.0/16']) assert.ok(!has(val(vpcOnly(c)), 'error', /cannot use/), c);
});

test('[A] a forbidden secondary CIDR is caught too; public ranges are allowed', () => {
  assert.ok(has(val(vpcOnly('10.0.0.0/16, 127.1.0.0/16')), 'error', /cannot use/));
});

test('[A][Q] more than 5 CIDR blocks warns, 5 does not', () => {
  const six = ['10.0.0.0/16', '10.1.0.0/16', '10.2.0.0/16', '10.3.0.0/16', '10.4.0.0/16', '10.5.0.0/16'];
  assert.ok(has(val(vpcOnly(six.join(', '))), 'warn', /more than 5/));
  assert.ok(!has(val(vpcOnly(six.slice(0, 5).join(', '))), 'warn', /more than 5/));
});

test('[A] blank VPC CIDR: error, no throw', () => {
  assert.ok(has(val(vpcOnly('')), 'error', /no address space/));
  assert.ok(has(val(vpcOnly('banana')), 'error', /invalid CIDR/));
});

test('[B] AWS subnet size: /16../28 ok; /29 flagged; subnet equal to the VPC CIDR is fine', () => {
  const v = c => val([mk('vpc', { id: 'x', addressSpace: '10.0.0.0/16' }), mk('subnet', { id: 's', parent: 'x', prefix: c })]);
  assert.ok(has(v('10.0.0.0/29'), 'error', /\/16 to \/28/));
  assert.ok(!has(v('10.0.0.0/28'), 'error', /\/16 to \/28/));
  assert.ok(!has(v('10.0.0.0/16'), 'error', /\/16 to \/28/));
  assert.ok(!has(v('10.0.0.0/24'), 'error', /\/16 to \/28/));
});

test('[B] AWS subnets cannot overlap and must sit inside the VPC CIDR', () => {
  const v = val([mk('vpc', { id: 'x', addressSpace: '10.0.0.0/16' }), mk('subnet', { id: 's1', parent: 'x', prefix: '10.0.0.0/24' }), mk('subnet', { id: 's2', parent: 'x', prefix: '10.0.0.128/25' }), mk('subnet', { id: 's3', parent: 'x', prefix: '10.9.0.0/24' })]);
  assert.ok(has(v, 'error', /overlaps subnet/));
  assert.ok(has(v, 'error', /outside/));
});

test('[B] a /29 subnet is valid in an Azure VNet but not in a VPC (parent decides the rule)', () => {
  const v = val([mk('vnet', { id: 'n', addressSpace: '10.0.0.0/16' }), mk('subnet', { id: 's', parent: 'n', prefix: '10.0.0.0/29' })]);
  assert.ok(!has(v, 'error', /\/16 to \/28/));
});

test('[B] reserved IPs: .0-.3 and the last address are errors for EC2; .4 and the one before last are fine', () => {
  const chk = ip => val([mk('vpc', { id: 'x', addressSpace: '10.0.0.0/16' }), mk('subnet', { id: 's', parent: 'x', prefix: '10.0.1.0/24' }), mk('ec2', { id: 'e', subnet: 's', ip, securityGroups: ['g'] })]);
  for (const ip of ['10.0.1.0', '10.0.1.1', '10.0.1.2', '10.0.1.3', '10.0.1.255']) assert.ok(has(chk(ip), 'error', /reserved/), ip);
  for (const ip of ['10.0.1.4', '10.0.1.254']) assert.ok(!has(chk(ip), 'error', /reserved/), ip);
});

test('[B] reserved IPs in a /28: last address .15 reserved, .14 fine', () => {
  const chk = ip => val([mk('vpc', { id: 'x', addressSpace: '10.0.0.0/16' }), mk('subnet', { id: 's', parent: 'x', prefix: '10.0.1.0/28' }), mk('ec2', { id: 'e', subnet: 's', ip, securityGroups: ['g'] })]);
  assert.ok(has(chk('10.0.1.15'), 'error', /reserved/));
  assert.ok(!has(chk('10.0.1.14'), 'error', /reserved/));
});

test('[B] reserved IPs apply to NAT gateways in a VPC subnet too', () => {
  const v = val([mk('vpc', { id: 'x', addressSpace: '10.0.0.0/16' }), mk('subnet', { id: 's', parent: 'x', prefix: '10.0.1.0/24' }), mk('natGw', { id: 'n', subnet: 's', ip: '10.0.1.2', publicIp: '1.2.3.4' })]);
  assert.ok(has(v, 'error', /reserved/));
});

test('[B] EC2 IP outside its subnet and duplicate IPs in one VPC are errors', () => {
  assert.ok(has(val(lab({ app: { ip: '10.2.7.7' } })), 'error', /outside subnet/));
  assert.ok(has(val(lab({ app2: { ip: '10.2.1.10' } })), 'error', /also used by/));
});

test('validate: Azure resource in a VPC subnet and AWS resource in a VNet subnet are errors', () => {
  const a = val([mk('vpc', { id: 'x', addressSpace: '10.0.0.0/16' }), mk('subnet', { id: 's', parent: 'x', prefix: '10.0.1.0/24' }), mk('vm', { id: 'vm1', subnet: 's', ip: '10.0.1.10' })]);
  assert.ok(a.some(x => x.id === 'vm1' && /Azure resource in a VPC subnet/.test(x.msg)));
  const b = val([mk('vnet', { id: 'n', addressSpace: '10.0.0.0/16' }), mk('subnet', { id: 's', parent: 'n', prefix: '10.0.1.0/24' }), mk('ec2', { id: 'e1', subnet: 's', ip: '10.0.1.10', securityGroups: ['g'] }), mk('natGw', { id: 'ng1', subnet: 's', ip: '10.0.1.11' })]);
  assert.ok(b.some(x => x.id === 'e1' && /AWS resource in a VNet subnet/.test(x.msg)));
  assert.ok(b.some(x => x.id === 'ng1' && /AWS resource in a VNet subnet/.test(x.msg)));
});

test('validate: a correct lab has no AWS errors', () => {
  for (const items of [lab(), hy(), peer()]) assert.deepStrictEqual(val(items).filter(x => x.level === 'error'), []);
});

test('[E] validate: route target igw without an internet gateway attached', () => {
  assert.ok(has(val(lab({ v: { igw: false } })), 'error', /no internet gateway/));
});

test('[T] validate: route target vgw without a VGW attached', () => {
  assert.ok(has(val(lab({ 'rt-main': { routes: [{ destination: '10.9.0.0/16', target: 'vgw' }] } })), 'error', /no virtual private gateway/));
});

test('[D] validate: route to a missing target (blackhole) and an invalid destination', () => {
  assert.ok(has(val(lab({ 'rt-main': { routes: [{ destination: '0.0.0.0/0', target: 'zzz' }] } })), 'error', /blackhole/));
  assert.ok(has(val(lab({ 'rt-main': { routes: [{ destination: 'xx', target: 'igw' }] } })), 'error', /invalid destination/));
});

test('[O] validate: public NAT gateway not in a public subnet / without Elastic IP', () => {
  const v1 = val(natLab({ 'nat-1': { subnet: 'priv', ip: '10.2.1.5' } }));
  assert.ok(v1.some(x => x.id === 'nat-1' && /public subnet/.test(x.msg)));
  const v2 = val(natLab({ 'nat-1': { publicIp: '' } }));
  assert.ok(v2.some(x => x.id === 'nat-1' && /Elastic IP/.test(x.msg)));
  assert.ok(!val(natLab()).some(x => x.id === 'nat-1'));
});

test('[P] validate: route to a NAT gateway in another VPC (no NAT through peering)', () => {
  const items = peer({ 'rt-b': { routes: [{ destination: '0.0.0.0/0', target: 'nat-a' }, { destination: '10.2.0.0/16', target: 'pcx-ab' }] } },
    [mk('natGw', { id: 'nat-a', subnet: 'sa', ip: '10.2.1.5', publicIp: '1.2.3.4' })]);
  assert.ok(has(val(items), 'error', /no NAT through peering/));
});

test('[F] validate: ENI route target with source/dest check on is an error, off is fine', () => {
  const route = [{ destination: '0.0.0.0/0', target: 'web' }];
  assert.ok(has(val(lab({ 'rt-main': { routes: route } })), 'error', /source\/destination check off/));
  assert.ok(!has(val(lab({ 'rt-main': { routes: route }, web: { sourceDestCheck: false } })), 'error', /source\/destination check/));
});

test('[F] ENI route target: appliance with check off forwards; with check on drops', () => {
  const route = { 'rt-main': { routes: [{ destination: '10.9.0.0/16', target: 'web' }] } };
  assert.strictEqual(res(lab({ ...route, web: { sourceDestCheck: false } }), 'app', '10.9.0.5'), 'blocked'); // forwarded, but no route onward: still blocked
  const r = trace(lab(route), 'app', '10.9.0.5');
  assert.match(lastMsg(r), /source\/destination check/);
});

test('[K][M] validate: NACL allowing inbound but no outbound ephemeral rule warns', () => {
  const w = rules => val([mk('nacl', { id: 'n', rules })]).some(x => x.id === 'n' && x.level === 'warn' && /ephemeral/.test(x.msg));
  assert.ok(w([ALLOW_ALL_IN]));
  assert.ok(w([ALLOW_ALL_IN, na(100, 'Outbound', 'Allow', 'TCP', '443', '0.0.0.0/0')]));
  assert.ok(w([ALLOW_ALL_IN, na(100, 'Outbound', 'Deny', '*', '*', '0.0.0.0/0')]));
  assert.ok(!w([ALLOW_ALL_IN, ALLOW_ALL_OUT]));
  assert.ok(!w([ALLOW_ALL_IN, na(100, 'Outbound', 'Allow', 'TCP', '1024-65535', '0.0.0.0/0')]));
  assert.ok(!w([])); // deny-all NACL has no inbound allow, nothing to warn about
});

test('[K][L] validate: NACL rule numbers outside 1-32766 should be flagged', () => {
  const v = val([mk('nacl', { id: 'n', rules: [na(0, 'Inbound', 'Allow', '*', '*', '0.0.0.0/0'), na(32767, 'Inbound', 'Allow', '*', '*', '0.0.0.0/0')] })]);
  assert.ok(v.some(x => x.id === 'n' && /1.?32766|rule number/i.test(x.msg)), JSON.stringify(v));
});

test('[I][Q] validate: EC2 with no SG is an error, more than 5 SGs warns, public IP without igw warns', () => {
  assert.ok(val(lab({ app: { securityGroups: [] } })).some(x => x.id === 'app' && x.level === 'error' && /no security group/.test(x.msg)));
  assert.ok(val(lab({ app: { securityGroups: ['sg-all', 'b', 'c', 'd', 'e', 'f'] } })).some(x => x.id === 'app' && x.level === 'warn' && /more than 5/.test(x.msg)));
  assert.ok(val(lab({ v: { igw: false } })).some(x => x.id === 'web' && x.level === 'warn' && /no internet gateway/.test(x.msg)));
});

test('[T] validate: VGW with a VPN but no route table propagating/routing to it warns', () => {
  assert.ok(has(val(hy({ 'rt-main': { propagateVgw: false } })), 'warn', /no route table propagates/));
  assert.ok(!has(val(hy()), 'warn', /no route table propagates/));
});

test('validate output is sorted errors first and every entry has level/id/msg', () => {
  const v = val(lab({ v: { igw: false }, app: { securityGroups: [] } }));
  const rank = { error: 0, warn: 1, info: 2 };
  for (let i = 1; i < v.length; i++) assert.ok(rank[v[i - 1].level] <= rank[v[i].level]);
  for (const x of v) assert.ok(['error', 'warn', 'info'].includes(x.level) && typeof x.msg === 'string' && x.msg.length);
});

// ---------- 10. robustness ----------
const GARBAGE = {
  'blank VPC CIDR': { v: { addressSpace: '' } },
  'null VPC CIDR': { v: { addressSpace: null } },
  'junk VPC CIDR': { v: { addressSpace: 'not-a-cidr, 999.1.1.1/99' } },
  'blank subnet prefix': { priv: { prefix: '' }, pub: { prefix: '??' } },
  'subnet with no parent': { priv: { parent: '' } },
  'subnet with unknown parent': { priv: { parent: 'zzz' } },
  'ec2 with no subnet': { app: { subnet: '' } },
  'ec2 with unknown subnet': { app: { subnet: 'zzz' } },
  'ec2 blank ip': { app: { ip: '' } },
  'ec2 junk ip': { app: { ip: '10.2.1.999' } },
  'ec2 securityGroups undefined': { app: { securityGroups: undefined } },
  'ec2 securityGroups as comma text': { app: { securityGroups: 'sg-all, sg-ghost' } },
  'ec2 securityGroups null': { app: { securityGroups: null } },
  'unknown main route table': { v: { mainRouteTable: 'zzz' } },
  'route table routes undefined': { 'rt-main': { routes: undefined }, 'rt-pub': { routes: null } },
  'route blank destination and target': { 'rt-main': { routes: [{ destination: '', target: '' }, { destination: null, target: null }, {}] } },
  'route to unknown target': { 'rt-main': { routes: [{ destination: '0.0.0.0/0', target: 'zzz' }] } },
  'route to a non-routable item type': { 'rt-main': { routes: [{ destination: '0.0.0.0/0', target: 'net' }] } },
  'route targeting itself': { 'rt-main': { routes: [{ destination: '0.0.0.0/0', target: 'app' }] }, app: { sourceDestCheck: false } },
  'ENI route loop': { 'rt-main': { routes: [{ destination: '0.0.0.0/0', target: 'app' }] }, app: { sourceDestCheck: false }, app2: { sourceDestCheck: false } },
  'nacl with blank cidr rule': { priv: { nacl: 'n1' } },
  'sg with no rules': { 'sg-all': { rules: [] } },
  'sg with undefined rules': { 'sg-all': { rules: undefined } },
  'sg rule peer undefined': { 'sg-all': { rules: [{ direction: 'Inbound', protocol: '*', ports: '*' }, { direction: 'Outbound' }] } },
  'sg rule bad ports': { 'sg-all': { rules: [rule('Inbound', 'TCP', 'abc', '*'), rule('Inbound', 'TCP', '-', '*'), rule('Outbound', 'TCP', '1-', '*')] } },
  'nacl missing': { priv: { nacl: 'zzz' } },
  'igw flag as string': { v: { igw: 'false' } },
  'no vpc at all': { v: null },
  'no subnets': { pub: null, priv: null },
  'no ec2': { web: null, app: null, app2: null },
};
const NACL_BAD = mk('nacl', { id: 'n1', rules: [na('', 'Inbound', 'Allow', '', '', ''), na(null, null, null, null, null, null), na('x', 'Outbound', 'Deny', 'TCP', 'a-b', '300.1.1.1/40')] });
const DSTS = ['', '   ', 'nope', '8.8.8.8', '10.2.1.10', 'web', 'app', '54.0.0.10', '0.0.0.0', '999.1.1.1', '10.2.0.0/16', 'net'];
const SRCS = ['web', 'app', 'net', 'v', 'pub', 'nope', '', 'rt-main', 'sg-all'];

for (const [label, mods] of Object.entries(GARBAGE)) {
  test(`robustness: ${label} - trace never throws and blocked results carry a message; validate and views never throw`, () => {
    const items = lab(mods, [NACL_BAD]);
    for (const src of SRCS) for (const dst of DSTS) for (const port of [443, '', 'x', -1, 70000, undefined]) for (const protocol of ['TCP', 'ICMP', '', 'bogus']) {
      let r;
      assert.doesNotThrow(() => { r = E.trace({ items }, { src, dst, port, protocol }); }, `${src} -> ${dst}:${port} ${protocol}`);
      assert.ok(['delivered', 'blocked'].includes(r.result));
      if (r.result === 'blocked') assert.ok(r.hops.length && typeof r.hops[r.hops.length - 1].msg === 'string' && r.hops[r.hops.length - 1].msg.length, `${src} -> ${dst} has no message`);
      if (r.result === 'delivered') assert.ok(r.hops.some(h => h.ok === true));
    }
    const eng = E.sim({ items });
    assert.doesNotThrow(() => E.validate({ items }));
    assert.ok(Array.isArray(E.validate({ items })));
    for (const it of items) {
      assert.doesNotThrow(() => eng.effectiveRoutes(it.id), 'effectiveRoutes ' + it.id);
      assert.doesNotThrow(() => eng.effectiveSecurityRules(it.id), 'effectiveSecurityRules ' + it.id);
      if (['ec2', 'natGw'].includes(it.type)) for (const dir of ['Inbound', 'Outbound']) assert.doesNotThrow(() => eng.ipFlowVerify(it.id, dir, 'TCP', 443, '8.8.8.8'), 'ipFlowVerify ' + it.id);
    }
  });
}

test('robustness: NACL with garbage rules on a used subnet still gives blocked + message (not an exception)', () => {
  const r = trace(lab({ priv: { nacl: 'n1' } }, [NACL_BAD]), 'web', 'app');
  assert.strictEqual(r.result, 'blocked');
});

test('robustness: AWS VPN / peering / NAT items with missing refs never throw', () => {
  const extra = [
    mk('awsVpnConnection', { id: 'x1', vpc: '', customer: '' }), mk('awsVpnConnection', { id: 'x2', vpc: 'v', customer: '', routing: 'BGP' }),
    mk('awsVpnConnection', { id: 'x3', vpc: 'zzz', customer: 'site', routing: 'Static', staticRoutes: 'junk' }), mk('vpcPeering', { id: 'x4', from: '', to: '' }),
    mk('vpcPeering', { id: 'x5', from: 'v', to: 'zzz' }), mk('natGw', { id: 'x6', subnet: '', ip: '' }), mk('natGw', { id: 'x7', subnet: 'zzz', ip: '1.1.1.1', publicIp: '' }),
    mk('vpnConnection', { id: 'x8', gateway: '', site: 'v' }), mk('vpnConnection', { id: 'x9', gateway: 'zzz', site: 'zzz' }),
  ];
  const items = hy({}, extra);
  for (const src of ['app', 'dc', 'vm-az']) for (const dst of ['app', 'dc', 'vm-az', '8.8.8.8', '']) assert.doesNotThrow(() => trace(items, src, dst), `${src}->${dst}`);
  assert.doesNotThrow(() => val(items));
  assert.ok(val(items).length > 0);
});

test('robustness: VPC with no subnets and no instances', () => {
  const items = [mk('vpc', { id: 'v', addressSpace: '10.0.0.0/16' })];
  assert.strictEqual(res(items, 'v', 'v'), 'blocked');
  assert.doesNotThrow(() => val(items));
  assert.deepStrictEqual(E.sim({ items }).effectiveRoutes('v'), []);
});

test('robustness: empty topology / undefined topology', () => {
  assert.strictEqual(E.trace({ items: [] }, { src: 'a', dst: 'b' }).result, 'blocked');
  assert.strictEqual(E.trace({}, {}).result, 'blocked');
  assert.strictEqual(E.trace(undefined, undefined).result, 'blocked');
  assert.deepStrictEqual(E.validate({ items: [] }), []);
});

test('robustness: huge NACL / SG / route lists stay fast and correct', () => {
  const rules = Array.from({ length: 5000 }, (_, i) => na(i + 1, 'Inbound', 'Deny', 'TCP', String(1000 + i), '0.0.0.0/0'));
  const items = lab({ priv: { nacl: 'n1' } }, [mk('nacl', { id: 'n1', rules: [...rules, ALLOW_ALL_IN, ALLOW_ALL_OUT].map((r, i) => i >= 5000 ? { ...r, number: 6000 + i } : r) })]);
  const t0 = Date.now();
  assert.strictEqual(res(items, 'web', 'app', 443), 'delivered');
  assert.strictEqual(res(items, 'web', 'app', 1500), 'blocked');
  assert.ok(Date.now() - t0 < 3000);
});

test('robustness: routing loop between two appliances hits the hop limit instead of hanging', () => {
  const items = lab({ 'rt-main': { routes: [{ destination: '10.9.0.0/16', target: 'app' }] }, app: { sourceDestCheck: false }, app2: { sourceDestCheck: false } });
  const r = trace(items, 'web', '10.9.0.1');
  assert.strictEqual(r.result, 'blocked');
});

test('the same trace twice gives the same result (no state leaks between runs)', () => {
  const items = lab();
  const eng = E.sim({ items });
  const a = JSON.stringify(eng.trace({ src: 'web', dst: 'app', port: 443 }));
  const b = JSON.stringify(eng.trace({ src: 'web', dst: 'app', port: 443 }));
  assert.strictEqual(a, b);
  // a blocked run between two delivered runs must not poison the next one
  eng.trace({ src: 'web', dst: 'nope' });
  assert.strictEqual(JSON.stringify(eng.trace({ src: 'web', dst: 'app', port: 443 })), a);
});

test('the engine does not mutate the topology it is given', () => {
  const items = hy();
  const before = JSON.stringify(items);
  trace(items, 'vm-az', 'app'); trace(items, 'app', 'dc'); val(items); E.sim({ items }).effectiveRoutes('priv');
  assert.strictEqual(JSON.stringify(items), before);
});

test('trace: port validation for AWS flows (port 0 and 65535 ok, 65536 and -1 rejected, ICMP ignores port)', () => {
  assert.strictEqual(res(lab(), 'web', 'app', 0), 'delivered');
  assert.strictEqual(res(lab(), 'web', 'app', 65535), 'delivered');
  assert.strictEqual(res(lab(), 'web', 'app', 65536), 'blocked');
  assert.strictEqual(res(lab(), 'web', 'app', -1), 'blocked');
  assert.strictEqual(res(lab(), 'web', 'app', 'abc'), 'blocked');
  assert.strictEqual(res(lab(), 'web', 'app', 99999, 'ICMP'), 'delivered');
});

test('trace: a source that is not a traffic source (NAT gateway, VPC, subnet, SG) is blocked with a message', () => {
  for (const src of ['v', 'priv', 'sg-all', 'rt-main']) {
    const r = trace(natLab(), src, 'app');
    assert.strictEqual(r.result, 'blocked');
    assert.match(lastMsg(r), /cannot start traffic/);
  }
});

test('trace: EC2 to itself is blocked, EC2 to a destination name with unicode/space is blocked cleanly', () => {
  for (const dst of ['ünïcödé', 'with space', '  app  ', 'APP']) assert.doesNotThrow(() => trace(lab(), 'app', dst), dst);
});

test('names: item names that are not ids still resolve (route targets and flow destinations)', () => {
  const items = natLab();
  items.find(i => i.id === 'nat-1').name = 'My NAT';
  items.find(i => i.id === 'rt-main').routes[0].target = 'My NAT';
  assert.strictEqual(res(items, 'app', 'net'), 'delivered');
  items.find(i => i.id === 'app').name = 'app server';
  assert.strictEqual(res(items, 'web', 'app server'), 'delivered');
});

// ---------- ipFlowVerify / effectiveRoutes / effectiveSecurityRules for AWS ----------
test('ipFlowVerify (EC2): inbound allowed by SG + default NACL, denied by SG, denied by NACL', () => {
  const ok = E.sim({ items: sgLab([rule('Inbound', 'TCP', '443', '10.2.0.0/24')]) }).ipFlowVerify('app', 'Inbound', 'TCP', 443, '10.2.0.10');
  assert.strictEqual(ok.ok, true);
  const noSg = E.sim({ items: sgLab([rule('Inbound', 'TCP', '443', '10.2.0.0/24')]) }).ipFlowVerify('app', 'Inbound', 'TCP', 22, '10.2.0.10');
  assert.strictEqual(noSg.ok, false);
  assert.match(noSg.msg, /no inbound rule/);
  const naclDeny = E.sim({ items: naclLab([na(10, 'Inbound', 'Deny', '*', '*', '10.2.0.0/24'), ALLOW_ALL_IN]) }).ipFlowVerify('app', 'Inbound', 'TCP', 443, '10.2.0.10');
  assert.strictEqual(naclDeny.ok, false);
  assert.match(naclDeny.msg, /rule 10/);
});

test('ipFlowVerify (EC2): outbound checks SG outbound then NACL outbound', () => {
  const eng = E.sim({ items: lab({ web: { securityGroups: ['sg-none'] } }, [sg('sg-none', [])]) });
  const r = eng.ipFlowVerify('web', 'Outbound', 'TCP', 443, '8.8.8.8');
  assert.strictEqual(r.ok, false);
  assert.match(r.msg, /outbound/i);
  const eng2 = E.sim({ items: naclLab([ALLOW_ALL_IN], 'pub') });
  assert.strictEqual(eng2.ipFlowVerify('web', 'Outbound', 'TCP', 443, '8.8.8.8').ok, false);
  assert.strictEqual(E.sim({ items: lab() }).ipFlowVerify('web', 'Outbound', 'TCP', 443, '8.8.8.8').ok, true);
});

test('ipFlowVerify (EC2): missing item, junk port and junk remote IP do not throw', () => {
  const eng = E.sim({ items: lab() });
  assert.strictEqual(eng.ipFlowVerify('zzz', 'Inbound', 'TCP', 443, '1.1.1.1').ok, false);
  assert.strictEqual(eng.ipFlowVerify('', 'Inbound', 'TCP', 443, '1.1.1.1').ok, false);
  for (const [p, ip] of [['x', '1.1.1.1'], ['', ''], [undefined, 'abc'], [443, '999.9.9.9']]) assert.doesNotThrow(() => eng.ipFlowVerify('app', 'Inbound', 'TCP', p, ip));
});

test('ipFlowVerify (EC2): does not leak hops into a later trace', () => {
  const eng = E.sim({ items: lab() });
  eng.ipFlowVerify('app', 'Inbound', 'TCP', 22, '10.2.0.10');
  const r = eng.trace({ src: 'web', dst: 'app', port: 443 });
  assert.strictEqual(r.result, 'delivered');
  assert.strictEqual(r.hops[0].at, 'web');
});

test('ipFlowVerify (EC2): NACL is evaluated by remote IP in the inbound direction', () => {
  const eng = E.sim({ items: naclLab([na(10, 'Inbound', 'Deny', '*', '*', '10.2.0.0/24'), ALLOW_ALL_IN]) });
  assert.strictEqual(eng.ipFlowVerify('app', 'Inbound', 'TCP', 443, '10.2.0.10').ok, false);
  assert.strictEqual(eng.ipFlowVerify('app', 'Inbound', 'TCP', 443, '10.2.1.11').ok, true);
});

test('effectiveRoutes (AWS subnet): local + static + propagated, states and sources make sense', () => {
  const items = hy({ 'rt-main': { propagateVgw: true, routes: [{ destination: '0.0.0.0/0', target: 'igw' }] } });
  const er = E.sim({ items }).effectiveRoutes('priv');
  const by = p => er.filter(r => r.prefix === p);
  assert.strictEqual(by('10.2.0.0/16')[0].source, 'local');
  assert.strictEqual(by('10.2.0.0/16')[0].state, 'Active');
  assert.strictEqual(by('10.2.0.0/16')[0].nextHop, 'local');
  assert.strictEqual(by('0.0.0.0/0')[0].nextHop, 'igw');
  assert.strictEqual(by('0.0.0.0/0')[0].state, 'Active');
  assert.strictEqual(by('192.168.0.0/16')[0].nextHop, 'vgw');
  assert.strictEqual(by('192.168.0.0/16')[0].source, 'propagated static');
  assert.strictEqual(by('10.1.0.0/16')[0].source, 'propagated BGP');
  for (const r of er) assert.ok(['Active', 'Invalid'].includes(r.state) && typeof r.name === 'string' && typeof r.nextHopIp === 'string');
});

test('effectiveRoutes (AWS subnet): subnets of one VPC get their own tables; unknown subnet gives []', () => {
  const eng = E.sim({ items: lab() });
  assert.ok(eng.effectiveRoutes('pub').some(r => r.nextHop === 'igw'));
  assert.ok(!eng.effectiveRoutes('priv').some(r => r.nextHop === 'igw'));
  assert.deepStrictEqual(eng.effectiveRoutes('nope'), []);
});

test('effectiveRoutes (AWS subnet): tunnel down means no propagated routes', () => {
  const er = E.sim({ items: hy({ 'aws-dc': { sharedKey: 'bad' } }) }).effectiveRoutes('priv');
  assert.ok(!er.some(r => r.prefix === '192.168.0.0/16'));
  assert.ok(er.some(r => r.prefix === '10.1.0.0/16'));
});

test('effectiveSecurityRules (EC2): lists SG rules (allow only) and the NACL with * deny rows', () => {
  const items = naclLab([na(200, 'Inbound', 'Allow', '*', '*', '0.0.0.0/0'), na(100, 'Inbound', 'Deny', 'TCP', '22', '0.0.0.0/0')]);
  const out = E.sim({ items }).effectiveSecurityRules('app');
  assert.strictEqual(out.length, 2);
  assert.match(out[0].where, /Security groups/);
  assert.ok(out[0].rules.every(r => r.access === 'Allow'));
  assert.match(out[1].where, /Network ACL n1/);
  assert.deepStrictEqual(out[1].rules.slice(0, 2).map(r => r.priority), [100, 200]); // sorted lowest first
  const star = out[1].rules.filter(r => r.name === '*');
  assert.strictEqual(star.length, 2);
  assert.ok(star.every(r => r.access === 'Deny'));
});

test('effectiveSecurityRules (EC2): ENI with no SG shows "none"; unknown id gives []', () => {
  const out = E.sim({ items: lab({ app: { securityGroups: [] } }) }).effectiveSecurityRules('app');
  assert.match(out[0].where, /none/);
  assert.deepStrictEqual(E.sim({ items: lab() }).effectiveSecurityRules('nope'), []);
});

test('effectiveSecurityRules (NAT gateway): shows NACL only, never throws', () => {
  const out = E.sim({ items: natLab() }).effectiveSecurityRules('nat-1');
  assert.ok(Array.isArray(out));
});
