// Edge-case tests for the simulation engine. Azure rules come from the AZ-700 study notes
// (Service Quick Reference = "QR", Exam Cram Sheet = "CRAM"). Run: node --test
const { describe, it } = require('node:test');
const assert = require('node:assert');
const E = require('../engine.js');
const S = require('../scenarios.js');
const U = E.util;

// ---------- builders ----------
const mk = (type, id, p = {}) => E.createItem({ items: [] }, type, { id, name: id, ...p });
const vnet = (id, space = '10.0.0.0/16', p) => mk('vnet', id, { addressSpace: space, ...p });
const sn = (id, parent, prefix, p) => mk('subnet', id, { parent, prefix, ...p });
const vm = (id, subnet, ip, p) => mk('vm', id, { subnet, ip, ...p });
const inet = (id, ip = '203.0.113.10', p) => mk('internet', id, { ip, ...p });
const arule = (name, priority, direction, action, protocol, source, destination, ports) => ({ name, priority, direction, action, protocol, source, destination, ports });
const rule = (name, priority, direction, access, protocol, source, destination, ports) => ({ name, priority, direction, access, protocol, source, destination, ports });
const nsg = (id, rules) => mk('nsg', id, { rules });
const flow = (src, dst, port = 80, p) => ({ src, dst, protocol: 'TCP', port, ...p });
const T = (items, f) => E.trace({ items }, f);
const msgs = r => r.hops.map(h => h.msg).join('\n');
const why = r => msgs(r);
const delivered = (r, extra) => assert.strictEqual(r.result, 'delivered', why(r) + (extra || ''));
const blocked = (r, re) => { assert.strictEqual(r.result, 'blocked', why(r)); if (re) assert.match(msgs(r), re); };
const V = items => E.validate({ items });
const hasF = (fs, level, re) => fs.some(f => f.level === level && re.test(f.msg));

// base: one VNet, two subnets, VMs a (s1) and b (s2)
const base = (o = {}) => [
  vnet('v'),
  sn('s1', 'v', '10.0.1.0/24', { nsg: o.s1 }),
  sn('s2', 'v', '10.0.2.0/24', { nsg: o.s2 }),
  vm('a', 's1', '10.0.1.4', { nsg: o.a, asgs: o.aAsgs || [], publicIp: o.aPip || '' }),
  vm('b', 's2', '10.0.2.4', { nsg: o.b, asgs: o.bAsgs || [], publicIp: o.bPip || '' }),
  ...(o.extra || []),
];

// ============================================================ 1. IP helpers
describe('util: ipToInt / parseCidr / portMatch', () => {
  it('ipToInt rejects malformed input', () => {
    for (const bad of ['256.1.1.1', '1.2.3', '', null, undefined, ' 1.2.3.4 x', '١.2.3.4', '1.2.3.4.5', '1..2.3', 'a.b.c.d', '1.2.3.-4', '1.2.3.4/24', '1,2,3,4'])
      assert.strictEqual(U.ipToInt(bad), null, `ipToInt(${JSON.stringify(bad)})`);
  });
  it('ipToInt accepts valid addresses and trims whitespace', () => {
    assert.strictEqual(U.ipToInt('0.0.0.0'), 0);
    assert.strictEqual(U.ipToInt('255.255.255.255'), 4294967295);
    assert.strictEqual(U.ipToInt(' 10.0.0.1 '), 167772161);
  });
  it('parseCidr rejects bad prefix lengths and garbage', () => {
    for (const bad of ['/33', '10.0.0.0/33', '10.0.0.0/', '10.0.0.0/-1', '10.0.0.0/abc', 'abc', '', null, '10.0.0/24', '10.0.0.0/24/8', '300.0.0.0/8'])
      assert.strictEqual(U.parseCidr(bad), null, `parseCidr(${JSON.stringify(bad)})`);
  });
  it('parseCidr normalises host bits and handles /0 and /32', () => {
    assert.strictEqual(U.parseCidr('10.1.2.3/16').text, '10.1.0.0/16');
    const all = U.parseCidr('0.0.0.0/0');
    assert.strictEqual(all.text, '0.0.0.0/0');
    assert.ok(U.inCidr('8.8.8.8', all) && U.inCidr('255.255.255.255', all));
    assert.strictEqual(U.parseCidr('1.2.3.4').text, '1.2.3.4/32');
    assert.ok(U.inCidr('10.1.255.255', U.parseCidr('10.1.2.3/16')));
    assert.ok(!U.inCidr('10.2.0.0', U.parseCidr('10.1.2.3/16')));
  });
  it('inCidr with an invalid ip or null cidr is false, not a throw', () => {
    assert.strictEqual(U.inCidr('abc', U.parseCidr('10.0.0.0/8')), false);
    assert.strictEqual(U.inCidr('10.0.0.1', null), false);
  });
  it('portMatch: wildcard, single, range, list', () => {
    assert.ok(U.portMatch('*', 80) && U.portMatch('', 80) && U.portMatch(undefined, 80) && U.portMatch('Any', 80));
    assert.ok(U.portMatch('80', 80) && !U.portMatch('80', 81));
    assert.ok(U.portMatch('80-90', 80) && U.portMatch('80-90', 90) && U.portMatch('80-90', 85));
    assert.ok(!U.portMatch('80-90', 79) && !U.portMatch('80-90', 91));
    assert.ok(U.portMatch('80,443', 443) && U.portMatch('80, 443', 443) && !U.portMatch('80,443', 8080));
    assert.ok(U.portMatch('22,80-90,443', 85));
    assert.ok(!U.portMatch('abc', 80));
    assert.ok(!U.portMatch('90-80', 85));
  });
  it('portMatch: ICMP (undefined port) only matches *', () => {
    assert.ok(U.portMatch('*', undefined));
    for (const spec of ['80', '80-90', '0-65535', '80,443']) assert.ok(!U.portMatch(spec, undefined), spec);
    assert.ok(!U.portMatch('80', NaN));
  });
  it('wild: * wildcard and regex metacharacters in the pattern are literal', () => {
    assert.ok(U.wild('*.microsoft.com', 'learn.microsoft.com'));
    assert.ok(!U.wild('*.microsoft.com', 'microsoft.com'));
    assert.ok(!U.wild('a.b', 'aXb'));
    assert.ok(U.wild('a(b', 'a(b'));
    assert.ok(U.wild('[x]+', '[x]+'));
    assert.ok(U.wild('*.Microsoft.COM', 'LEARN.microsoft.com'));
  });
  it('overlaps / isPrivate', () => {
    assert.ok(U.overlaps(U.parseCidr('10.0.0.0/16'), U.parseCidr('10.0.5.0/24')));
    assert.ok(!U.overlaps(U.parseCidr('10.0.0.0/16'), U.parseCidr('10.1.0.0/16')));
    assert.ok(U.isPrivate('10.1.1.1') && U.isPrivate('172.31.255.255') && U.isPrivate('192.168.0.1') && U.isPrivate('100.64.0.1'));
    assert.ok(!U.isPrivate('172.32.0.1') && !U.isPrivate('8.8.8.8') && !U.isPrivate('100.128.0.1'));
  });
});

// ============================================================ 2. NSG
describe('NSG', () => {
  it('lowest priority number wins (Deny 100 beats Allow 200, whatever the array order) [QR NSG / CRAM NSG]', () => {
    const n = nsg('n', [rule('allow', 200, 'Inbound', 'Allow', 'TCP', '*', '*', '80'), rule('deny', 100, 'Inbound', 'Deny', 'TCP', '*', '*', '80')]);
    blocked(T(base({ s2: 'n', extra: [n] }), flow('a', 'b', 80)), /rule 100 "deny"/);
  });
  it('lowest priority number wins (Allow 100 beats Deny 200)', () => {
    const n = nsg('n', [rule('deny', 200, 'Inbound', 'Deny', 'TCP', '*', '*', '80'), rule('allow', 100, 'Inbound', 'Allow', 'TCP', '*', '*', '80')]);
    delivered(T(base({ s2: 'n', extra: [n] }), flow('a', 'b', 80)));
  });
  it('a custom rule at 65000 or above does not shadow a lower number; default 65000 allows VNet traffic [CRAM NSG default rules]', () => {
    const r = T(base({ s2: 'n', extra: [nsg('n', [])] }), flow('a', 'b', 80));
    delivered(r);
    assert.match(msgs(r), /rule 65000 "AllowVnetInBound"/);
  });
  it('default rules 65000/65001/65500 exist for both directions in effectiveSecurityRules [QR NSG: default rules 65000/65001/65500]', () => {
    const rows = E.sim({ items: base({ s2: 'n', extra: [nsg('n', [])] }) }).effectiveSecurityRules('b').flatMap(g => g.rules);
    const find = (name, pri) => assert.ok(rows.some(r => r.name === name && r.priority === pri), `${name} ${pri}`);
    find('AllowVnetInBound', 65000); find('AllowAzureLoadBalancerInBound', 65001); find('DenyAllInBound', 65500);
    find('AllowVnetOutBound', 65000); find('AllowInternetOutBound', 65001); find('DenyAllOutBound', 65500);
    assert.ok(rows.filter(r => r.direction === 'Outbound').length >= 3 && rows.filter(r => r.direction === 'Inbound').length >= 3);
  });
  it('default inbound denies the internet (DenyAllInBound 65500) [CRAM: default inbound denies all except VNet and LB]', () => {
    const items = base({ s2: 'n', bPip: '20.0.0.5', extra: [nsg('n', []), inet('c')] });
    blocked(T(items, flow('c', 'b', 80)), /65500/);
  });
  it('default outbound: Internet allowed (65001), non-VNet private range denied (65500) [CRAM: default outbound allows only Internet and VNet]', () => {
    const items = base({ s1: 'n', extra: [nsg('n', [])] });
    const s = E.sim({ items });
    assert.strictEqual(s.ipFlowVerify('a', 'Outbound', 'TCP', 443, '8.8.8.8').ok, true);
    assert.strictEqual(s.ipFlowVerify('a', 'Outbound', 'TCP', 443, '10.0.2.4').ok, true);
    const r = s.ipFlowVerify('a', 'Outbound', 'TCP', 443, '192.168.1.1');
    assert.strictEqual(r.ok, false);
    assert.match(r.msg, /65500/);
  });
  it('ipFlowVerify on a missing item and on garbage args does not throw', () => {
    const s = E.sim({ items: base() });
    assert.strictEqual(s.ipFlowVerify('nope', 'Inbound', 'TCP', 80, '1.1.1.1').ok, false);
    assert.doesNotThrow(() => s.ipFlowVerify('a', 'Inbound', 'TCP', 'abc', 'x'));
    assert.doesNotThrow(() => s.ipFlowVerify('a', 'Sideways', 'ICMP', undefined, ''));
  });
  it('inbound order is subnet NSG first, then NIC NSG [CRAM: inbound subnet then NIC]', () => {
    const deny = n => nsg(n, [rule('d', 100, 'Inbound', 'Deny', 'TCP', '*', '*', '80')]);
    const r = T(base({ s2: 'nS', b: 'nN', extra: [deny('nS'), deny('nN')] }), flow('a', 'b', 80));
    blocked(r, /NSG nS on subnet/);
    assert.doesNotMatch(msgs(r), /NSG nN/);
  });
  it('outbound order is NIC NSG first, then subnet NSG [CRAM: outbound NIC then subnet]', () => {
    const deny = n => nsg(n, [rule('d', 100, 'Outbound', 'Deny', 'TCP', '*', '*', '80')]);
    const r = T(base({ s1: 'nS', a: 'nN', extra: [deny('nS'), deny('nN')] }), flow('a', 'b', 80));
    blocked(r, /NSG nN on NIC/);
    assert.doesNotMatch(msgs(r), /NSG nS/);
  });
  it('both NSGs must allow: either one denying blocks (inbound and outbound) [CRAM: both must allow]', () => {
    const deny = (n, dir) => nsg(n, [rule('d', 100, dir, 'Deny', 'TCP', '*', '*', '80')]);
    const ok = n => nsg(n, []);
    blocked(T(base({ s2: 'x', b: 'y', extra: [ok('x'), deny('y', 'Inbound')] }), flow('a', 'b', 80)));
    blocked(T(base({ s2: 'x', b: 'y', extra: [deny('x', 'Inbound'), ok('y')] }), flow('a', 'b', 80)));
    blocked(T(base({ s1: 'x', a: 'y', extra: [ok('x'), deny('y', 'Outbound')] }), flow('a', 'b', 80)));
    blocked(T(base({ s1: 'x', a: 'y', extra: [deny('x', 'Outbound'), ok('y')] }), flow('a', 'b', 80)));
    delivered(T(base({ s1: 'x', a: 'y', s2: 'p', b: 'q', extra: [ok('x'), ok('y'), ok('p'), ok('q')] }), flow('a', 'b', 80)));
  });
  it('an inbound rule does not apply to outbound and vice versa; a rule with a bogus direction is ignored', () => {
    const n = nsg('n', [rule('d', 100, 'Inbound', 'Deny', 'TCP', '*', '*', '80'), rule('e', 90, 'Sideways', 'Deny', '*', '*', '*', '*')]);
    delivered(T(base({ s1: 'n', extra: [n] }), flow('a', 'b', 80)));
  });
  it('protocol: a TCP deny does not hit UDP; ICMP has no port so only port * rules hit it', () => {
    const n = nsg('n', [rule('d', 100, 'Inbound', 'Deny', 'TCP', '*', '*', '80')]);
    delivered(T(base({ s2: 'n', extra: [n] }), { src: 'a', dst: 'b', protocol: 'UDP', port: 80 }));
    const n2 = nsg('n', [rule('d', 100, 'Inbound', 'Deny', '*', '*', '*', '80')]);
    delivered(T(base({ s2: 'n', extra: [n2] }), { src: 'a', dst: 'b', protocol: 'ICMP' }));
    const n3 = nsg('n', [rule('d', 100, 'Inbound', 'Deny', 'ICMP', '*', '*', '*')]);
    blocked(T(base({ s2: 'n', extra: [n3] }), { src: 'a', dst: 'b', protocol: 'ICMP' }));
    delivered(T(base({ s2: 'n', extra: [n3] }), flow('a', 'b', 80)));
  });
  it('ASG as rule source: only NICs in the ASG match [CRAM ASGs]', () => {
    const asg = mk('asg', 'asg-web');
    const n = nsg('n', [rule('d', 100, 'Inbound', 'Deny', 'TCP', 'asg-web', '*', '80')]);
    blocked(T(base({ s2: 'n', aAsgs: ['asg-web'], extra: [asg, n] }), flow('a', 'b', 80)));
    delivered(T(base({ s2: 'n', aAsgs: [], extra: [asg, n] }), flow('a', 'b', 80)));
  });
  it('ASG as rule destination, referenced by name when id differs', () => {
    const asg = mk('asg', 'asg1', { name: 'db-asg' });
    const n = nsg('n', [rule('d', 100, 'Inbound', 'Deny', 'TCP', '*', 'db-asg', '80')]);
    blocked(T(base({ s2: 'n', bAsgs: ['asg1'], extra: [asg, n] }), flow('a', 'b', 80)));
    delivered(T(base({ s2: 'n', bAsgs: [], extra: [asg, n] }), flow('a', 'b', 80)));
  });
  it('ASG rule referencing an ASG that does not exist matches nothing (no throw)', () => {
    const n = nsg('n', [rule('d', 100, 'Inbound', 'Deny', 'TCP', 'ghost', '*', '80')]);
    delivered(T(base({ s2: 'n', extra: [n] }), flow('a', 'b', 80)));
  });
  it('service tag Internet matches public sources only, never 168.63.129.16 or private IPs [QR NSG service tags]', () => {
    const n = nsg('n', [rule('d', 100, 'Inbound', 'Deny', '*', 'Internet', '*', '*')]);
    const s = E.sim({ items: base({ s2: 'n', extra: [n] }) });
    assert.strictEqual(s.ipFlowVerify('b', 'Inbound', 'TCP', 80, '203.0.113.5').ok, false);
    assert.strictEqual(s.ipFlowVerify('b', 'Inbound', 'TCP', 80, '168.63.129.16').ok, true);
    assert.strictEqual(s.ipFlowVerify('b', 'Inbound', 'TCP', 80, '10.0.1.4').ok, true);
  });
  it('service tag AzureLoadBalancer: default 65001 lets the probe in; a Deny * at 100 blocks it [CRAM: LB probe from 168.63.129.16]', () => {
    const items = base({ s2: 'n', extra: [nsg('n', [])] });
    const ok = E.sim({ items }).ipFlowVerify('b', 'Inbound', 'TCP', 80, '168.63.129.16');
    assert.ok(ok.ok);
    assert.match(ok.steps.map(s => s.msg).join(), /65001/);
    const items2 = base({ s2: 'n', extra: [nsg('n', [rule('d', 100, 'Inbound', 'Deny', '*', '*', '*', '*')])] });
    assert.strictEqual(E.sim({ items: items2 }).ipFlowVerify('b', 'Inbound', 'TCP', 80, '168.63.129.16').ok, false);
  });
  it('service tag VirtualNetwork includes a peered VNet but not an unpeered address', () => {
    const n = nsg('n', [rule('a', 100, 'Inbound', 'Allow', 'TCP', 'VirtualNetwork', '*', '80'), rule('x', 200, 'Inbound', 'Deny', '*', '*', '*', '*')]);
    const items = [vnet('v'), vnet('w', '10.9.0.0/16'), sn('s', 'v', '10.0.1.0/24', { nsg: 'n' }), vm('b', 's', '10.0.1.4'), n, mk('peering', 'p', { from: 'v', to: 'w' })];
    const s = E.sim({ items });
    assert.strictEqual(s.ipFlowVerify('b', 'Inbound', 'TCP', 80, '10.9.0.5').ok, true);
    assert.strictEqual(s.ipFlowVerify('b', 'Inbound', 'TCP', 80, '10.77.0.5').ok, false);
  });
  it('Internet source allowed by an explicit rule reaches a VM with a public IP', () => {
    const n = nsg('n', [rule('a', 100, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '80')]);
    delivered(T(base({ s2: 'n', bPip: '20.0.0.5', extra: [n, inet('c')] }), flow('c', 'b', 80)));
  });
});

// ============================================================ 3. AVNM
describe('AVNM', () => {
  const admin = (...rules) => mk('avnm', 'm', { members: ['v'], deployed: true, adminRules: rules });
  const denyRdp = arule('deny-rdp', 10, 'Inbound', 'Deny', 'TCP', 'Internet', '*', '3389');
  const allowRdpNsg = nsg('n', [rule('allow-rdp', 100, 'Inbound', 'Allow', 'TCP', '*', '*', '3389')]);
  const lab = (avnm, nsgItem = allowRdpNsg) => base({ s2: 'n', bPip: '20.0.0.5', extra: [nsgItem, inet('c'), avnm] });
  const rdp = items => T(items, flow('c', 'b', 3389));

  it('Deny stops traffic even though the NSG allows [QR AVNM: Deny is final]', () => blocked(rdp(lab(admin(denyRdp))), /AVNM security admin rule "deny-rdp"/));
  it('nothing applies when deployed:false [QR AVNM: nothing takes effect until deployed]', () => {
    delivered(rdp(lab({ ...admin(denyRdp), deployed: false })));
    assert.ok(hasF(V(lab({ ...admin(denyRdp), deployed: false })), 'warn', /not deployed/));
    assert.deepStrictEqual(E.sim({ items: lab({ ...admin(denyRdp), deployed: false }) }).effectiveSecurityRules('b').filter(g => /AVNM/.test(g.where)), []);
  });
  it('a VNet that is not a member is not affected', () => delivered(rdp(lab({ ...admin(denyRdp), members: [] }))));
  it('AlwaysAllow skips an NSG that denies [CRAM: AlwaysAllow is final]', () => {
    const denyNsg = nsg('n', [rule('deny', 100, 'Inbound', 'Deny', '*', '*', '*', '*')]);
    delivered(rdp(lab(admin(arule('aa', 10, 'Inbound', 'AlwaysAllow', 'TCP', 'Internet', '*', '3389')), denyNsg)));
  });
  it('plain Allow still lets the NSG deny [CRAM #28: AVNM Allow is overridable by an NSG]', () => {
    const denyNsg = nsg('n', [rule('deny', 100, 'Inbound', 'Deny', '*', '*', '*', '*')]);
    const r = rdp(lab(admin(arule('al', 10, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '3389')), denyNsg));
    blocked(r, /NSG n on subnet/);
    assert.doesNotMatch(msgs(r), /AVNM security admin rule .* denies/);
  });
  it('admin rules are evaluated by priority: Allow 5 before Deny 10 hands off to the NSG; Deny 5 before AlwaysAllow 10 blocks', () => {
    delivered(rdp(lab(admin(denyRdp, arule('al', 5, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '3389')))));
    blocked(rdp(lab(admin(arule('aa', 10, 'Inbound', 'AlwaysAllow', 'TCP', 'Internet', '*', '3389'), arule('d', 5, 'Inbound', 'Deny', 'TCP', 'Internet', '*', '3389')))));
  });
  it('an Outbound admin Deny does not affect inbound traffic; a Deny on another port does not either', () => {
    delivered(rdp(lab(admin({ ...denyRdp, direction: 'Outbound' }))));
    delivered(rdp(lab(admin({ ...denyRdp, ports: '22' }))));
  });
  it('an Outbound admin Deny blocks traffic leaving the VM', () => {
    blocked(T(lab(admin(arule('d', 10, 'Outbound', 'Deny', 'TCP', '*', '8.8.8.8', '443'))).concat([inet('g', '8.8.8.8')]).map(i => i.id === 's2' ? { ...i, privateSubnet: false } : i), flow('b', 'g', 443)), /AVNM/);
  });
  it('admin rules do not apply in AzureBastionSubnet but do in an ordinary subnet [CRAM AVNM: not applied to Bastion/GatewaySubnet/etc subnets]', () => {
    const mkLab = subnetName => [vnet('v'), sn('bs', 'v', '10.0.0.0/26', { name: subnetName }), mk('bastion', 'bas', { name: 'bas', subnet: 'bs', ip: '10.0.0.4', publicIp: '20.0.0.9' }), inet('c'),
      admin(arule('d', 10, 'Inbound', 'Deny', 'TCP', 'Internet', '*', '443'))];
    delivered(T(mkLab('AzureBastionSubnet'), flow('c', 'bas', 443)));
    blocked(T(mkLab('snet-other'), flow('c', 'bas', 443)), /AVNM/);
  });
  it('admin rules are not shown/applied for every exempt subnet name', () => {
    for (const nm of ['GatewaySubnet', 'AzureBastionSubnet', 'AzureFirewallSubnet', 'AzureFirewallManagementSubnet', 'RouteServerSubnet']) {
      const items = [vnet('v'), sn('x', 'v', '10.0.0.0/26', { name: nm }), vm('q', 'x', '10.0.0.4'), admin(denyRdp)];
      const s = E.sim({ items });
      assert.strictEqual(s.ipFlowVerify('q', 'Inbound', 'TCP', 3389, '203.0.113.5').ok, true, nm);
      assert.deepStrictEqual(s.effectiveSecurityRules('q').filter(g => /AVNM/.test(g.where)), [], nm);
    }
  });
  it('Mesh is transitive: 3 member VNets reach each other with no peering [CRAM: AVNM mesh is transitive]', () => {
    const items = [vnet('v1', '10.1.0.0/16'), vnet('v2', '10.2.0.0/16'), vnet('v3', '10.3.0.0/16'),
      sn('s1', 'v1', '10.1.1.0/24'), sn('s2', 'v2', '10.2.1.0/24'), sn('s3', 'v3', '10.3.1.0/24'),
      vm('a', 's1', '10.1.1.4'), vm('b', 's2', '10.2.1.4'), vm('c', 's3', '10.3.1.4'),
      mk('avnm', 'm', { members: ['v1', 'v2', 'v3'], connectivity: 'Mesh', deployed: true })];
    for (const [x, y] of [['a', 'b'], ['a', 'c'], ['c', 'a'], ['b', 'c'], ['c', 'b']]) delivered(T(items, flow(x, y, 443)), ` ${x}->${y}`);
  });
  it('Mesh: a non-member VNet is not reachable; undeployed mesh gives no connectivity', () => {
    const items = (deployed, members) => [vnet('v1', '10.1.0.0/16'), vnet('v2', '10.2.0.0/16'), vnet('v3', '10.3.0.0/16'),
      sn('s1', 'v1', '10.1.1.0/24'), sn('s2', 'v2', '10.2.1.0/24'), sn('s3', 'v3', '10.3.1.0/24'),
      vm('a', 's1', '10.1.1.4'), vm('b', 's2', '10.2.1.4'), vm('c', 's3', '10.3.1.4'),
      mk('avnm', 'm', { members, connectivity: 'Mesh', deployed })];
    blocked(T(items(true, ['v1', 'v2']), flow('a', 'c', 443)));
    delivered(T(items(true, ['v1', 'v2']), flow('a', 'b', 443)));
    blocked(T(items(false, ['v1', 'v2', 'v3']), flow('a', 'b', 443)));
  });
  it('HubAndSpoke: spokes reach the hub; spoke-to-spoke only with direct connectivity', () => {
    const items = direct => [vnet('h', '10.0.0.0/16'), vnet('v1', '10.1.0.0/16'), vnet('v2', '10.2.0.0/16'),
      sn('sh', 'h', '10.0.1.0/24'), sn('s1', 'v1', '10.1.1.0/24'), sn('s2', 'v2', '10.2.1.0/24'),
      vm('hv', 'sh', '10.0.1.4'), vm('a', 's1', '10.1.1.4'), vm('b', 's2', '10.2.1.4'),
      mk('avnm', 'm', { members: ['v1', 'v2'], hub: 'h', connectivity: 'HubAndSpoke', deployed: true, directConnectivity: direct })];
    delivered(T(items(false), flow('a', 'hv', 443)));
    delivered(T(items(false), flow('hv', 'a', 443)));
    blocked(T(items(false), flow('a', 'b', 443)));
    delivered(T(items(true), flow('a', 'b', 443)));
    assert.ok(hasF(V([...items(false).slice(0, -1), mk('avnm', 'm', { members: ['v1'], connectivity: 'HubAndSpoke', deployed: true })]), 'error', /hub/));
  });
});

// ============================================================ 4. Routing
describe('Routing', () => {
  const rtab = (id, routes, p) => mk('routeTable', id, { routes, ...p });
  const udr = (name, prefix, nextHopType, nextHopIp = '') => ({ name, prefix, nextHopType, nextHopIp });
  const nvaLab = (o = {}) => [vnet('v'), sn('s1', 'v', '10.0.1.0/24', { routeTable: o.rt1 }), sn('s2', 'v', '10.0.2.0/24'), sn('s3', 'v', '10.0.3.0/24', { routeTable: o.rt3 }), sn('s4', 'v', '10.0.4.0/24', { routeTable: o.rt4 }),
    vm('a', 's1', '10.0.1.4'), vm('b', 's2', '10.0.2.4'), vm('nva', 's3', '10.0.3.4', { ipForwarding: o.fwd ?? true, publicIp: o.nvaPip ?? '20.0.0.51' }), vm('nva2', 's4', '10.0.4.4', { ipForwarding: true, publicIp: '20.0.0.52' }), ...(o.extra || [])];
  const hop = (items, sub, ip) => E.sim({ items }).nextHop(sub, ip);

  it('longest prefix wins over a shorter UDR [CRAM routing: longest prefix first]', () => {
    const items = nvaLab({ rt1: 'rt', extra: [rtab('rt', [udr('all', '10.0.0.0/16', 'VirtualAppliance', '10.0.3.4'), udr('b', '10.0.2.0/24', 'None')])] });
    assert.strictEqual(hop(items, 's1', '10.0.2.4').nextHop, 'None');
    assert.strictEqual(hop(items, 's1', '10.0.2.4').prefix, '10.0.2.0/24');
    assert.strictEqual(hop(items, 's1', '10.0.5.4').nextHop, 'VirtualAppliance');
    blocked(T(items, flow('a', 'b')), /Next hop None/);
  });
  it('same prefix: UDR beats the system VNet route [CRAM: UDR > BGP > system]', () => {
    const items = nvaLab({ rt1: 'rt', extra: [rtab('rt', [udr('x', '10.0.0.0/16', 'None')])] });
    const r = hop(items, 's1', '10.0.5.4');
    assert.strictEqual(r.source, 'User'); assert.strictEqual(r.nextHop, 'None');
  });
  const rsLab = (adv, rt1Routes) => nvaLab({ rt1: rt1Routes ? 'rt' : undefined, extra: [sn('rss', 'v', '10.0.9.0/27', { name: 'RouteServerSubnet' }), mk('routeServer', 'rs', { subnet: 'rss', ip: '10.0.9.4', peers: ['nva'] }), ...(rt1Routes ? [rtab('rt', rt1Routes)] : [])].map(i => i).concat([]) }).map(i => i.id === 'nva' ? { ...i, bgpAdvertise: adv } : i);
  it('same prefix: BGP beats the system 0.0.0.0/0 Internet route; a UDR beats BGP [CRAM: UDR > BGP > system]', () => {
    assert.deepStrictEqual([hop(rsLab('0.0.0.0/0'), 's1', '8.8.8.8').source, hop(rsLab('0.0.0.0/0'), 's1', '8.8.8.8').nextHop], ['BGP', 'VirtualAppliance']);
    const r = hop(rsLab('0.0.0.0/0', [udr('x', '0.0.0.0/0', 'None')]), 's1', '8.8.8.8');
    assert.deepStrictEqual([r.source, r.nextHop], ['User', 'None']);
  });
  it('a VNet system route beats a MORE specific BGP route [CRAM routing exception, #30]', () => {
    assert.strictEqual(hop(rsLab('10.0.2.0/25'), 's1', '10.0.2.4').nextHop, 'VirtualNetwork');
  });
  it('a VNet-peering system route beats a more specific BGP route [CRAM routing exception, #30]', () => {
    const items = rsLab('10.1.2.0/24').concat([vnet('w', '10.1.0.0/16'), mk('peering', 'p', { from: 'v', to: 'w' })]);
    assert.strictEqual(hop(items, 's1', '10.1.2.4').nextHop, 'VNetPeering');
  });
  it('a UDR more specific than the BGP/system route still wins', () => {
    const items = rsLab('10.0.2.0/25', [udr('x', '10.0.2.0/26', 'None')]);
    assert.strictEqual(hop(items, 's1', '10.0.2.4').nextHop, 'None');
  });
  it('a service endpoint route cannot be overridden by a UDR, and exists only on the enabled subnet [CRAM: SE route can\'t be overridden]', () => {
    const paas = mk('paas', 'st', { kind: 'Storage', fqdn: 'x.blob.core.windows.net', publicIp: '20.60.0.10' });
    const items = [vnet('v'), sn('s1', 'v', '10.0.1.0/24', { serviceEndpoints: ['Storage'], routeTable: 'rt' }), sn('s2', 'v', '10.0.2.0/24'), vm('a', 's1', '10.0.1.4'),
      rtab('rt', [udr('x', '20.60.0.10/32', 'None'), udr('y', '0.0.0.0/0', 'None')]), paas];
    assert.strictEqual(hop(items, 's1', '20.60.0.10').nextHop, 'VirtualNetworkServiceEndpoint');
    assert.strictEqual(hop(items, 's2', '20.60.0.10').nextHop, 'Internet');
    delivered(T(items, flow('a', 'x.blob.core.windows.net', 443)));
  });
  it('UDR next hop None drops [CRAM: None = blackhole]', () => {
    const items = nvaLab({ rt1: 'rt', extra: [rtab('rt', [udr('drop', '10.0.2.0/24', 'None')])] });
    blocked(T(items, flow('a', 'b')), /dropped/);
  });
  it('an unknown nextHopType is treated as a drop, not a crash', () => {
    const items = nvaLab({ rt1: 'rt', extra: [rtab('rt', [udr('weird', '10.0.2.0/24', 'Banana')])] });
    blocked(T(items, flow('a', 'b')));
  });
  it('system routes: RFC 1918 and 100.64/10 ranges with no VNet are None [CRAM default system routes]', () => {
    const items = nvaLab();
    for (const ip of ['192.168.5.5', '172.16.0.1', '10.200.0.1', '100.64.1.1']) assert.strictEqual(hop(items, 's1', ip).nextHop, 'None', ip);
    assert.strictEqual(hop(items, 's1', '8.8.8.8').nextHop, 'Internet');
  });
  it('peering is non-transitive: A-B-C, A cannot reach C [CRAM peering: not transitive]', () => {
    const items = [vnet('A', '10.1.0.0/16'), vnet('B', '10.2.0.0/16'), vnet('C', '10.3.0.0/16'), sn('sa', 'A', '10.1.1.0/24'), sn('sb', 'B', '10.2.1.0/24'), sn('sc', 'C', '10.3.1.0/24'),
      vm('va', 'sa', '10.1.1.4'), vm('vb', 'sb', '10.2.1.4'), vm('vc', 'sc', '10.3.1.4'), mk('peering', 'p1', { from: 'A', to: 'B' }), mk('peering', 'p2', { from: 'B', to: 'C' })];
    delivered(T(items, flow('va', 'vb')));
    delivered(T(items, flow('vb', 'vc')));
    delivered(T(items, flow('vc', 'vb')));
    blocked(T(items, flow('va', 'vc')));
    blocked(T(items, flow('vc', 'va')));
  });

  // gateway transit
  const gwLab = (o = {}) => {
    const { transit = true, remote = true, hubGw = true, propagate = true, gwType = 'vpnGateway', second } = o;
    const spokeRt = propagate ? undefined : 'rt';
    return [vnet('hub', '10.0.0.0/16'), vnet('spoke', '10.1.0.0/16'),
      sn('gs', 'hub', '10.0.0.0/27', { name: 'GatewaySubnet' }), sn('hs', 'hub', '10.0.1.0/24', { routeTable: o.hubRt }), sn('sp', 'spoke', '10.1.1.0/24', { routeTable: spokeRt }),
      ...(hubGw ? [mk(gwType, 'gw', { subnet: 'gs', ip: '10.0.0.4', publicIp: '20.0.0.10', ...(o.gw || {}) })] : []),
      vm('hv', 'hs', '10.0.1.4'), vm('sv', 'sp', '10.1.1.4'),
      mk('onprem', 'site', { addressSpace: '192.168.0.0/16', publicIp: '198.51.100.20', vpnSharedKey: 'k', ...(o.site || {}) }), sn('lan', 'site', '192.168.1.0/24'), vm('ov', 'lan', '192.168.1.10'),
      mk('vpnConnection', 'c', { gateway: 'gw', site: 'site', sharedKey: 'k', ...(o.conn || {}) }),
      mk('peering', 'p', { from: 'hub', to: 'spoke', allowGatewayTransit: transit, useRemoteGateways: remote }),
      ...(propagate ? [] : [rtab('rt', [], { propagateGatewayRoutes: false })]),
      ...(o.extra || [])];
  };
  it('gateway transit works end to end only with both flags set and a gateway in the hub [CRAM peering: gateway transit + use remote gateway]', () => {
    const items = gwLab();
    delivered(T(items, flow('sv', 'ov', 443)));
    delivered(T(items, flow('ov', 'sv', 443)));
    delivered(T(items, flow('hv', 'ov', 443)));
    delivered(T(items, flow('ov', 'hv', 443)));
  });
  it('gateway transit: missing one or both flags blocks spoke to on-prem', () => {
    for (const [transit, remote] of [[false, false], [true, false], [false, true]]) blocked(T(gwLab({ transit, remote }), flow('sv', 'ov', 443)), undefined);
  });
  it('gateway transit: on-prem cannot reach the spoke without both flags', () => {
    for (const [transit, remote] of [[false, false], [true, false], [false, true]]) blocked(T(gwLab({ transit, remote }), flow('ov', 'sv', 443)));
  });
  it('use remote gateways with no gateway in the hub is blocked and flagged', () => {
    const items = gwLab({ hubGw: false });
    blocked(T(items, flow('sv', 'ov', 443)));
    assert.ok(hasF(V(items), 'error', /use remote gateways/));
  });
  it('use remote gateways without allow gateway transit is flagged', () => assert.ok(hasF(V(gwLab({ transit: false, remote: true })), 'error', /use remote gateways/)));
  it('a spoke cannot use a remote gateway and own one [CRAM: a VNet has only one gateway]', () => {
    const items = gwLab({ extra: [sn('gs2', 'spoke', '10.1.0.0/27', { name: 'GatewaySubnet' }), mk('vpnGateway', 'gw2', { subnet: 'gs2', ip: '10.1.0.4', publicIp: '20.0.0.11' })] });
    assert.ok(hasF(V(items), 'error', /only one gateway/));
  });
  it('propagateGatewayRoutes:false removes gateway routes from the subnet [CRAM: BGP route propagation]', () => {
    const r = E.sim({ items: gwLab({ propagate: false }) }).effectiveRoutes('sp');
    assert.ok(!r.some(x => x.nextHop === 'VirtualNetworkGateway'));
    assert.ok(E.sim({ items: gwLab() }).effectiveRoutes('sp').some(x => x.nextHop === 'VirtualNetworkGateway' && x.prefix === '192.168.0.0/16'));
    blocked(T(gwLab({ propagate: false }), flow('sv', 'ov', 443)));
  });
  it('a down connection removes its prefixes from the route table', () => {
    const r = E.sim({ items: gwLab({ conn: { sharedKey: 'wrong' } }) }).effectiveRoutes('sp');
    assert.ok(!r.some(x => x.nextHop === 'VirtualNetworkGateway'));
  });
  it('UDR next hop VirtualNetworkGateway works with a VPN gateway even when propagation is off', () => {
    const items = gwLab({ hubRt: 'hrt', extra: [rtab('hrt', [udr('onprem', '192.168.0.0/16', 'VirtualNetworkGateway')], { propagateGatewayRoutes: false })] });
    delivered(T(items, flow('hv', 'ov', 443)));
  });
  it('UDR next hop VirtualNetworkGateway fails when the VNet gateway is ExpressRoute [CRAM: Virtual network gateway = VPN type only]', () => {
    const items = gwLab({ gwType: 'erGateway', hubRt: 'hrt', extra: [rtab('hrt', [udr('onprem', '192.168.0.0/16', 'VirtualNetworkGateway')], { propagateGatewayRoutes: false })] });
    blocked(T(items, flow('hv', 'ov', 443)), /works only when the VNet gateway is a VPN gateway/);
  });
  it('UDR next hop VirtualNetworkGateway with no gateway in the VNet is blocked', () => {
    const items = gwLab({ hubGw: false, transit: false, remote: false, hubRt: 'hrt', extra: [rtab('hrt', [udr('onprem', '192.168.0.0/16', 'VirtualNetworkGateway')])] });
    blocked(T(items, flow('hv', 'ov', 443)), /no gateway/);
  });
  it('two NVAs whose UDRs point at each other: routing-loop block, not a crash or hang', () => {
    const items = nvaLab({ rt1: 'r1', rt3: 'r3', rt4: 'r4', extra: [rtab('r1', [udr('d', '0.0.0.0/0', 'VirtualAppliance', '10.0.3.4')]), rtab('r3', [udr('d', '0.0.0.0/0', 'VirtualAppliance', '10.0.4.4')]), rtab('r4', [udr('d', '0.0.0.0/0', 'VirtualAppliance', '10.0.3.4')])] });
    const r = T(items, flow('a', '8.8.8.8', 443));
    blocked(r, /Routing loop/);
    assert.ok(r.hops.length < 200);
  });
  it('a NVA whose UDR points at its own IP loops out cleanly', () => {
    const items = nvaLab({ rt1: 'r1', rt3: 'r3', extra: [rtab('r1', [udr('d', '0.0.0.0/0', 'VirtualAppliance', '10.0.3.4')]), rtab('r3', [udr('d', '0.0.0.0/0', 'VirtualAppliance', '10.0.3.4')])] });
    blocked(T(items, flow('a', '8.8.8.8', 443)), /Routing loop/);
  });
  it('a VM UDR pointing at itself (no forwarding) is dropped', () => {
    const items = nvaLab({ rt1: 'r1', extra: [rtab('r1', [udr('d', '0.0.0.0/0', 'VirtualAppliance', '10.0.1.4')])] });
    blocked(T(items, flow('a', '8.8.8.8', 443)));
  });
  it('NVA without IP forwarding drops forwarded traffic [QR UDR: enable IP forwarding on the NVA NIC]', () => {
    const items = nvaLab({ rt1: 'r1', fwd: false, extra: [rtab('r1', [udr('d', '0.0.0.0/0', 'VirtualAppliance', '10.0.3.4')])] });
    blocked(T(items, flow('a', '8.8.8.8', 443)), /IP forwarding is off/);
    assert.ok(hasF(V(items), 'error', /needs IP forwarding/));
  });
  it('NVA with IP forwarding forwards and SNATs out of its own public IP (control)', () => {
    const items = nvaLab({ rt1: 'r1', extra: [rtab('r1', [udr('d', '0.0.0.0/0', 'VirtualAppliance', '10.0.3.4')])] });
    const r = T(items, flow('a', '8.8.8.8', 443));
    delivered(r);
    assert.match(msgs(r), /20\.0\.0\.51/);
  });
  it('UDR to an appliance IP that does not exist is blocked and flagged', () => {
    const items = nvaLab({ rt1: 'r1', extra: [rtab('r1', [udr('d', '0.0.0.0/0', 'VirtualAppliance', '10.0.9.9')])] });
    blocked(T(items, flow('a', '8.8.8.8', 443)), /not a resource/);
    assert.ok(hasF(V(items), 'error', /no resource has next-hop IP/));
  });
  it('UDR VirtualAppliance with a blank next-hop IP is blocked', () => {
    const items = nvaLab({ rt1: 'r1', extra: [rtab('r1', [udr('d', '0.0.0.0/0', 'VirtualAppliance', '')])] });
    blocked(T(items, flow('a', '8.8.8.8', 443)), /no next-hop IP/);
  });
  const hubNva = ff => [vnet('h', '10.0.0.0/16'), vnet('s1', '10.1.0.0/16'), vnet('s2', '10.2.0.0/16'),
    sn('hn', 'h', '10.0.3.0/24'), sn('a1', 's1', '10.1.1.0/24', { routeTable: 'rt' }), sn('a2', 's2', '10.2.1.0/24'),
    vm('nva', 'hn', '10.0.3.4', { ipForwarding: true }), vm('v1', 'a1', '10.1.1.4'), vm('v2', 'a2', '10.2.1.4'),
    rtab('rt', [udr('to-s2', '10.2.0.0/16', 'VirtualAppliance', '10.0.3.4')]),
    mk('peering', 'p1', { from: 'h', to: 's1', allowForwardedTraffic: true }), mk('peering', 'p2', { from: 'h', to: 's2', allowForwardedTraffic: ff })];
  it('peering without allowForwardedTraffic drops NVA-forwarded traffic [peering note: forwarded traffic needs allow forwarded traffic]', () => {
    blocked(T(hubNva(false), flow('v1', 'v2')), /forwarded traffic/);
    delivered(T(hubNva(true), flow('v1', 'v2')));
  });
  it('a hub VM\'s own traffic needs no allowForwardedTraffic', () => {
    const items = [...hubNva(false), vm('hv', 'hn', '10.0.3.5')];
    delivered(T(items, flow('hv', 'v2')));
  });
  it('effectiveRoutes: unknown subnet gives [], invalid routes are marked Invalid not thrown', () => {
    assert.deepStrictEqual(E.sim({ items: base() }).effectiveRoutes('nope'), []);
    assert.strictEqual(E.sim({ items: base() }).nextHop('nope', '1.1.1.1'), null);
    const items = nvaLab({ rt1: 'r1', extra: [rtab('r1', [udr('d', '0.0.0.0/0', 'VirtualAppliance', '10.0.3.4')])] });
    const rows = E.sim({ items }).effectiveRoutes('s1');
    assert.ok(rows.filter(r => r.prefix === '10.0.0.0/8').every(r => r.state === 'Invalid'));
    assert.ok(rows.some(r => r.prefix === '0.0.0.0/0' && r.source === 'User' && r.state === 'Active'));
  });
});

// ============================================================ 5. Egress
describe('Egress', () => {
  const lab = (o = {}) => [vnet('v'), sn('s', 'v', '10.0.1.0/24', { natGateway: o.nat, routeTable: o.rt, ...(o.sub || {}) }), vm('a', 's', '10.0.1.4', { publicIp: o.pip || '', ...(o.vm || {}) }), inet('c'), ...(o.extra || [])];
  const natgw = (ip = '20.0.0.52') => mk('natGateway', 'nat', { publicIp: ip });
  it('private subnet (default) with no NAT / public IP / LB outbound / UDR is blocked [CRAM #26: new VNets are private by default]', () => {
    blocked(T(lab(), flow('a', 'c', 443)), /private/);
  });
  it('NAT Gateway gives egress and the SNAT IP is shown [QR NAT Gateway]', () => {
    const r = T(lab({ nat: 'nat', extra: [natgw()] }), flow('a', 'c', 443));
    delivered(r);
    assert.match(msgs(r), /source NAT to 20\.0\.0\.52 by NAT Gateway/);
  });
  it('NAT Gateway beats the instance public IP [CRAM NAT precedence: NAT > instance PIP]', () => {
    const r = T(lab({ nat: 'nat', pip: '20.0.0.50', extra: [natgw()] }), flow('a', 'c', 443));
    delivered(r);
    assert.match(msgs(r), /20\.0\.0\.52/);
    assert.doesNotMatch(msgs(r), /20\.0\.0\.50/);
  });
  it('instance public IP alone gives egress from that IP', () => {
    const r = T(lab({ pip: '20.0.0.50' }), flow('a', 'c', 443));
    delivered(r);
    assert.match(msgs(r), /source NAT to 20\.0\.0\.50/);
  });
  it('instance public IP beats a load balancer outbound rule [CRAM NAT precedence: instance PIP > LB outbound]', () => {
    const slb = mk('lb', 'slb', { subnet: 's', ip: '10.0.1.10', publicIp: '20.0.0.60', outboundRule: true, backends: ['a'] });
    const r = T(lab({ pip: '20.0.0.50', extra: [slb] }), flow('a', 'c', 443));
    assert.match(msgs(r), /20\.0\.0\.50/);
    assert.doesNotMatch(msgs(r), /20\.0\.0\.60/);
  });
  it('load balancer outbound rule gives egress when nothing else does', () => {
    const slb = mk('lb', 'slb', { subnet: 's', ip: '10.0.1.10', publicIp: '20.0.0.60', outboundRule: true, backends: ['a'] });
    const r = T(lab({ extra: [slb] }), flow('a', 'c', 443));
    delivered(r);
    assert.match(msgs(r), /load balancer slb outbound rule/);
  });
  it('an LB without an outbound rule, or a VM that is not in its pool, gives no egress', () => {
    blocked(T(lab({ extra: [mk('lb', 'slb', { subnet: 's', ip: '10.0.1.10', publicIp: '20.0.0.60', outboundRule: false, backends: ['a'] })] }), flow('a', 'c', 443)));
    blocked(T(lab({ extra: [mk('lb', 'slb', { subnet: 's', ip: '10.0.1.10', publicIp: '20.0.0.60', outboundRule: true, backends: [] })] }), flow('a', 'c', 443)));
  });
  it('a NAT Gateway with no public IP gives no egress and is flagged', () => {
    const items = lab({ nat: 'nat', extra: [natgw('')] });
    blocked(T(items, flow('a', 'c', 443)));
    assert.ok(hasF(V(items), 'warn', /no public IP/));
  });
  it('a UDR to an NVA beats the NAT Gateway [CRAM: UDR > NAT Gateway]', () => {
    const items = lab({ nat: 'nat', rt: 'rt', extra: [natgw(), mk('routeTable', 'rt', { routes: [{ name: 'd', prefix: '0.0.0.0/0', nextHopType: 'VirtualAppliance', nextHopIp: '10.0.2.4' }] }),
      sn('s2', 'v', '10.0.2.0/24'), vm('nva', 's2', '10.0.2.4', { ipForwarding: true, publicIp: '20.0.0.77' })] });
    const r = T(items, flow('a', 'c', 443));
    delivered(r);
    assert.match(msgs(r), /20\.0\.0\.77/);
    assert.doesNotMatch(msgs(r), /20\.0\.0\.52/);
  });
  it('a UDR with next hop Internet in a private subnet still has no egress [CRAM NAT gotcha]', () => {
    blocked(T(lab({ rt: 'rt', extra: [mk('routeTable', 'rt', { routes: [{ name: 'd', prefix: '0.0.0.0/0', nextHopType: 'Internet' }] })] }), flow('a', 'c', 443)), /private/);
  });
  it('privateSubnet:false falls back to default outbound access with a warning', () => {
    const items = lab({ sub: { privateSubnet: false } });
    const r = T(items, flow('a', 'c', 443));
    delivered(r);
    assert.match(msgs(r), /198\.51\.100\.1/);
    assert.match(msgs(r), /default outbound access/);
    // The notes call the retired default outbound access a trap; the user brief asks for a warning (hop ok:false or an advisor finding).
    const flagged = r.hops.some(h => h.ok === false && /default outbound/.test(h.msg)) || V(items).some(f => f.level !== 'info' && /default outbound|privateSubnet|private subnet/i.test(f.msg));
    assert.ok(flagged, 'neither the trace nor validate() warns about relying on default outbound access');
  });
  it('a destination in an RFC 1918 range with no route is dropped, not sent to the internet', () => {
    blocked(T(lab({ pip: '20.0.0.50', extra: [inet('p', '192.168.50.5')] }), flow('a', 'p', 443)));
  });
  it('internet to a VM that has no public IP is blocked', () => blocked(T(lab(), flow('c', 'a', 22)), /no public IP/));
  it('internet to a VM public IP is DNATed to the NIC IP when the NSG allows', () => {
    const items = lab({ pip: '20.0.0.50', sub: { nsg: 'n' }, extra: [nsg('n', [rule('a', 100, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '22')])] });
    delivered(T(items, flow('c', 'a', 22)));
    blocked(T(items, flow('c', 'a', 23)));
  });
});

// ============================================================ 6. VPN / ExpressRoute
describe('VPN site-to-site', () => {
  const gw = o => {
    const base_ = [vnet('hub', '10.0.0.0/16'), sn('gs', 'hub', '10.0.0.0/27', { name: 'GatewaySubnet' }), sn('hs', 'hub', '10.0.1.0/24'),
      mk('vpnGateway', 'gw', { subnet: 'gs', ip: '10.0.0.4', publicIp: '20.0.0.10', ...(o.gw || {}) }), vm('hv', 'hs', '10.0.1.4'),
      mk('onprem', 'site', { addressSpace: '192.168.0.0/16', publicIp: '198.51.100.20', vpnSharedKey: 'k', ...(o.site || {}) }), sn('lan', 'site', '192.168.1.0/24'), vm('ov', 'lan', '192.168.1.10'),
      mk('vpnConnection', 'c', { gateway: 'gw', site: 'site', sharedKey: 'k', ...(o.conn || {}) })];
    return [...base_, ...(o.extra || [])];
  };
  const both = (items, re) => { blocked(T(items, flow('hv', 'ov', 443)), re); blocked(T(items, flow('ov', 'hv', 443)), re); };
  it('control: a matching tunnel carries traffic both ways', () => { const i = gw({}); delivered(T(i, flow('hv', 'ov', 443))); delivered(T(i, flow('ov', 'hv', 443))); });
  it('shared-key mismatch takes the tunnel down [QR S2S: shared key on the connection]', () => {
    both(gw({ conn: { sharedKey: 'wrong' } }));
    blocked(T(gw({ conn: { sharedKey: 'wrong' } }), flow('ov', 'hv', 443)), /shared key/);
    assert.ok(hasF(V(gw({ conn: { sharedKey: 'wrong' } })), 'error', /shared key/));
  });
  it('shared key is case sensitive and whitespace sensitive', () => { both(gw({ conn: { sharedKey: 'K' } })); both(gw({ conn: { sharedKey: 'k ' } })); });
  it('a blank shared key keeps the tunnel down [QR S2S: connection (shared key)]', () => blocked(T(gw({ conn: { sharedKey: '' }, site: { vpnSharedKey: '' } }), flow('hv', 'ov', 443))));
  it('IPsec/IKE policy mismatch takes the tunnel down [CRAM: custom IPsec policy per connection must match]', () => {
    blocked(T(gw({ conn: { ipsecPolicy: 'GCMAES256-DH24' } }), flow('ov', 'hv', 443)), /IPsec\/IKE policy/);
    both(gw({ site: { ipsecPolicy: 'AES256-SHA256-DH14' } }));
    delivered(T(gw({ site: { ipsecPolicy: 'GCMAES256-DH24' }, conn: { ipsecPolicy: 'GCMAES256-DH24' } }), flow('hv', 'ov', 443)));
  });
  it('a site without a public IP cannot terminate a tunnel [QR S2S: local network gateway has on-prem public IP]', () => {
    const i = gw({ site: { publicIp: '' } });
    blocked(T(i, flow('ov', 'hv', 443)), /no VPN device public IP/);
    assert.ok(hasF(V(i), 'error', /public IP/));
  });
  it('connection with a missing gateway or missing site is down and flagged, no throw', () => {
    const i = gw({ conn: { gateway: 'ghost' } });
    both(i);
    assert.ok(hasF(V(i), 'error', /no gateway/));
    const j = gw({ conn: { site: 'ghost' } });
    both(j);
    assert.ok(hasF(V(j), 'error', /no on-prem site/));
  });
  const second = [mk('onprem', 'site2', { addressSpace: '172.16.0.0/16', publicIp: '198.51.100.21', vpnSharedKey: '' }), mk('vpnConnection', 'c2', { gateway: 'gw', site: 'site2', sharedKey: '' })];
  it('policy-based gateway with 1 connection works [CRAM: policy-based = one tunnel]', () => delivered(T(gw({ gw: { gatewayType: 'PolicyBased', sku: 'Basic' } }), flow('hv', 'ov', 443))));
  it('policy-based gateway with 2 connections is down and flagged [CRAM: policy-based = one tunnel]', () => {
    const i = gw({ gw: { gatewayType: 'PolicyBased', sku: 'Basic' }, extra: second });
    both(i);
    blocked(T(i, flow('ov', 'hv', 443)), /policy-based gateway supports only 1 tunnel/);
    assert.ok(hasF(V(i), 'error', /only 1 S2S tunnel/));
  });
  it('route-based gateway with 2 connections works (control)', () => delivered(T(gw({ extra: second }), flow('hv', 'ov', 443))));
  it('policy-based gateway cannot have P2S, BGP or active-active [CRAM #7]', () => {
    for (const p of [{ p2sEnabled: true }, { bgp: true }, { activeActive: true }])
      assert.ok(hasF(V(gw({ gw: { gatewayType: 'PolicyBased', sku: 'Basic', ...p } })), 'error', /policy-based gateways support no P2S/), JSON.stringify(p));
  });
  it('Basic SKU with BGP is flagged [CRAM #7: Basic VPN has no BGP]', () => assert.ok(hasF(V(gw({ gw: { sku: 'Basic', bgp: true } })), 'error', /Basic SKU/)));
  it('localPrefixes restrict what the gateway learns (BGP off)', () => {
    const i = gw({ conn: { localPrefixes: '10.99.0.0/24' } });
    blocked(T(i, flow('hv', 'ov', 443)));
  });
  it('forced tunnel: on-prem sends non-private traffic out its own edge when 0.0.0.0/0 is learned', () => {
    const i = gw({ conn: { localPrefixes: '0.0.0.0/0' } });
    assert.ok(E.sim({ items: i }).effectiveRoutes('hs').some(r => r.prefix === '0.0.0.0/0' && r.nextHop === 'VirtualNetworkGateway'));
  });
});

describe('ExpressRoute', () => {
  const er = (o = {}) => [vnet('v'), sn('gs', 'v', '10.0.0.0/27', { name: 'GatewaySubnet' }), sn('s', 'v', '10.0.1.0/24'),
    mk('erGateway', 'erg', { subnet: 'gs', ip: '10.0.0.4', ...(o.gw || {}) }), vm('a', 's', '10.0.1.4'),
    mk('erCircuit', 'ck', { ...(o.ck || {}) }), mk('onprem', 'site', { addressSpace: '172.20.0.0/16', erCircuit: 'ck' }), sn('lan', 'site', '172.20.1.0/24'), vm('ov', 'lan', '172.20.1.10'),
    mk('erConnection', 'ec', { gateway: 'erg', circuit: 'ck', ...(o.conn || {}) }), ...(o.extra || [])];
  it('control: provisioned circuit with private peering carries traffic both ways [CRAM ER: Enabled + Provisioned]', () => { delivered(T(er(), flow('a', 'ov', 443))); delivered(T(er(), flow('ov', 'a', 443))); });
  it('circuit not provisioned blocks [CRAM ER troubleshooting: provider status = Provisioned]', () => {
    const i = er({ ck: { provisioned: false } });
    blocked(T(i, flow('ov', 'a', 443)), /not Provisioned/);
    blocked(T(i, flow('a', 'ov', 443)));
    assert.ok(hasF(V(i), 'error', /not Provisioned/));
  });
  it('circuit without private peering blocks VNet traffic [CRAM ER: private peering = VNets]', () => {
    const i = er({ ck: { privatePeering: false, microsoftPeering: true, routeFilter: true } });
    blocked(T(i, flow('ov', 'a', 443)), /private peering/);
    assert.ok(hasF(V(i), 'error', /no private peering/));
  });
  it('Microsoft peering without a route filter is flagged [CRAM: no route filter = advertises nothing]', () => {
    assert.ok(hasF(V(er({ ck: { microsoftPeering: true, routeFilter: false } })), 'warn', /route filter/));
    assert.ok(!hasF(V(er({ ck: { microsoftPeering: true, routeFilter: true } })), 'warn', /route filter/));
  });
  it('erConnection with no circuit is down and flagged, no throw', () => {
    const i = er({ conn: { circuit: 'ghost' } });
    blocked(T(i, flow('a', 'ov', 443)));
    assert.ok(hasF(V(i), 'error', /no circuit/));
  });
  it('FastPath on a small ER gateway SKU is flagged [CRAM: FastPath needs Ultra/ErGw3AZ/ErGwScale]', () => {
    assert.ok(hasF(V(er({ conn: { fastPath: true } })), 'warn', /FastPath/));
    assert.ok(!hasF(V(er({ conn: { fastPath: true }, gw: { sku: 'ErGw3AZ' } })), 'warn', /FastPath/));
  });
  const gr = (o = {}) => er({ ck: o.ck, extra: [mk('erCircuit', 'ck2', { ...(o.ck2 || {}) }), mk('onprem', 'site2', { addressSpace: '172.24.0.0/16', erCircuit: 'ck2' }), sn('lan2', 'site2', '172.24.1.0/24'), vm('ov2', 'lan2', '172.24.1.10'),
    ...(o.noGr ? [] : [mk('globalReach', 'gr', { a: 'ck', b: 'ck2' })])] });
  it('Global Reach joins two on-prem sites, both directions [CRAM: Global Reach = on-prem sites reach each other]', () => {
    delivered(T(gr(), flow('ov', 'ov2', 443)));
    delivered(T(gr(), flow('ov2', 'ov', 443)));
  });
  it('without Global Reach the sites cannot reach each other', () => blocked(T(gr({ noGr: true }), flow('ov', 'ov2', 443))));
  it('Global Reach needs both circuits provisioned', () => {
    blocked(T(gr({ ck2: { provisioned: false } }), flow('ov', 'ov2', 443)), /both circuits provisioned/);
    blocked(T(gr({ ck: { provisioned: false } }), flow('ov2', 'ov', 443)), undefined);
  });
  it('Global Reach gives the unconnected site no path into the VNet', () => blocked(T(gr(), flow('ov2', 'a', 443))));
});

describe('Point-to-site', () => {
  const p2s = ({ tunnel = 'OpenVPN', auth = 'Certificate', sku = 'VpnGw1AZ', os = 'Windows', cauth, g = {}, client = {}, extra = [] } = {}) => [vnet('v'), sn('gs', 'v', '10.0.0.0/27', { name: 'GatewaySubnet' }), sn('s', 'v', '10.0.1.0/24'),
    mk('vpnGateway', 'gw', { subnet: 'gs', ip: '10.0.0.4', publicIp: '20.0.0.10', p2sEnabled: true, p2sTunnel: tunnel, p2sAuth: auth, sku, ...g }), vm('a', 's', '10.0.1.4'),
    mk('p2sClient', 'pc', { os, auth: cauth || auth, gateway: 'gw', ...client }), ...extra];
  const go = o => T(p2s(o), flow('pc', 'a', 3389));
  it('control: OpenVPN + certificate + Windows connects and reaches the VNet', () => delivered(go()));
  it('OpenVPN works on every OS [QR P2S: OpenVPN = all platforms]', () => { for (const os of ['Windows', 'macOS', 'Linux', 'iOS', 'Android']) delivered(go({ tunnel: 'OpenVPN', os }), ' ' + os); });
  it('SSTP works on Windows only [QR P2S: SSTP = Windows only]', () => {
    delivered(go({ tunnel: 'SSTP', os: 'Windows' }));
    for (const os of ['macOS', 'Linux', 'iOS', 'Android']) blocked(go({ tunnel: 'SSTP', os }), /SSTP is Windows only/);
  });
  it('IKEv2 works on Windows and macOS only [CRAM P2S table: IKEv2 = Windows, macOS]', () => {
    for (const os of ['Windows', 'macOS']) delivered(go({ tunnel: 'IKEv2', os }), ' ' + os);
    for (const os of ['Linux', 'iOS', 'Android']) blocked(go({ tunnel: 'IKEv2', os }), undefined);
  });
  it('combined tunnel types: the client uses whichever its OS supports', () => {
    delivered(go({ tunnel: 'IKEv2+OpenVPN', os: 'Linux' }));
    delivered(go({ tunnel: 'IKEv2+SSTP', os: 'macOS' }));
    delivered(go({ tunnel: 'IKEv2+SSTP', os: 'Windows' }));
    blocked(go({ tunnel: 'IKEv2+SSTP', os: 'Linux' }));
  });
  it('Entra ID needs OpenVPN: IKEv2 or SSTP alone is blocked and flagged [QR P2S: Entra ID needs OpenVPN]', () => {
    for (const tunnel of ['IKEv2', 'SSTP']) { blocked(go({ tunnel, auth: 'EntraID' })); assert.ok(hasF(V(p2s({ tunnel, auth: 'EntraID' })), 'error', /Entra ID authentication needs the OpenVPN/), tunnel); }
    delivered(go({ tunnel: 'OpenVPN', auth: 'EntraID', os: 'macOS' }));
  });
  it('Entra ID with a combined IKEv2+OpenVPN tunnel type is valid, and a Windows client can connect via OpenVPN [QR P2S: Entra ID = OpenVPN + Azure VPN Client]', () => {
    assert.ok(!hasF(V(p2s({ tunnel: 'IKEv2+OpenVPN', auth: 'EntraID' })), 'error', /Entra ID/));
    delivered(go({ tunnel: 'IKEv2+OpenVPN', auth: 'EntraID', os: 'Windows' }));
  });
  it('Basic SKU: no OpenVPN, RADIUS or Entra ID [CRAM #7]', () => {
    blocked(go({ sku: 'Basic', tunnel: 'OpenVPN' }), /Basic SKU/);
    blocked(go({ sku: 'Basic', tunnel: 'IKEv2', auth: 'RADIUS' }), /Basic SKU/);
    blocked(go({ sku: 'Basic', tunnel: 'IKEv2', auth: 'EntraID' }), /Basic SKU/);
    blocked(go({ sku: 'Basic', tunnel: 'IKEv2+OpenVPN' }), /Basic SKU/);
    assert.ok(hasF(V(p2s({ sku: 'Basic', tunnel: 'OpenVPN' })), 'error', /Basic SKU/));
  });
  it('Basic SKU still does P2S IKEv2 with certificate auth [CRAM #7: "but P2S IKEv2 does work"]', () => delivered(go({ sku: 'Basic', tunnel: 'IKEv2', os: 'Windows' })));
  it('client auth must match the gateway auth [QR P2S: regenerate the client package]', () => {
    blocked(go({ auth: 'Certificate', cauth: 'RADIUS' }), /expects Certificate/);
    blocked(go({ auth: 'RADIUS', cauth: 'Certificate' }), /expects RADIUS/);
    delivered(go({ auth: 'RADIUS', cauth: 'RADIUS' }));
  });
  it('P2S disabled / policy-based gateway / missing gateway are all blocked [CRAM #7: policy-based rules out P2S]', () => {
    blocked(go({ g: { p2sEnabled: false } }), /not configured/);
    blocked(go({ g: { gatewayType: 'PolicyBased', sku: 'Basic' }, tunnel: 'IKEv2' }), /Policy-based/);
    blocked(go({ client: { gateway: '' } })); // engine message is about the destination having no public IP, not the missing gateway
    blocked(go({ client: { gateway: 'ghost' } }));
  });
  it('invalid P2S pool: blocked, flagged; pool overlapping a network is flagged', () => {
    blocked(go({ g: { p2sPool: 'junk' } }), /valid P2S address pool/);
    assert.ok(hasF(V(p2s({ g: { p2sPool: 'junk' } })), 'error', /pool is invalid/));
    assert.ok(hasF(V(p2s({ g: { p2sPool: '10.0.5.0/24' } })), 'error', /overlaps/));
  });
  it('P2S client cannot reach a spoke that has no gateway transit, can with it [CRAM peering: gateway transit]', () => {
    const spoke = (transit, remote) => [vnet('w', '10.1.0.0/16'), sn('ws', 'w', '10.1.1.0/24'), vm('sp', 'ws', '10.1.1.4'), mk('peering', 'p', { from: 'v', to: 'w', allowGatewayTransit: transit, useRemoteGateways: remote })];
    blocked(T(p2s({ extra: spoke(false, false) }), flow('pc', 'sp', 3389)), /no route/);
    delivered(T(p2s({ extra: spoke(true, true) }), flow('pc', 'sp', 3389)));
  });
  it('P2S client NSG: a deny from the pool IP blocks, the pool is not "VirtualNetwork" [NSG default rules]', () => {
    const items = p2s({ extra: [nsg('n', [rule('d', 100, 'Inbound', 'Deny', '*', '172.31.0.0/24', '*', '*')])] }).map(i => i.id === 's' ? { ...i, nsg: 'n' } : i);
    blocked(T(items, flow('pc', 'a', 3389)), /NSG n/);
  });
});

// ============================================================ 7. App delivery
describe('Load Balancer', () => {
  const lbLab = (o = {}) => [vnet('v'), sn('sb', 'v', '10.0.1.0/24', { nsg: o.nsg }),
    vm('v1', 'sb', '10.0.1.4', { nsg: o.nic1 }), vm('v2', 'sb', '10.0.1.5', { nsg: o.nic2 }),
    mk('lb', 'lb', { subnet: 'sb', ip: '10.0.1.10', publicIp: '20.0.0.21', backends: o.backends || ['v1', 'v2'], rules: o.rules || [{ name: 'http', protocol: 'TCP', frontendPort: 80, backendPort: 80, probePort: 80 }], ...(o.lb || {}) }),
    inet('c'), ...(o.extra || [])];
  const allowWeb = rule('web', 100, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '80');
  const denyRest = rule('deny', 200, 'Inbound', 'Deny', '*', '*', '*', '*');
  const allowLb = rule('lbprobe', 150, 'Inbound', 'Allow', '*', 'AzureLoadBalancer', '*', '*');
  it('control: public LB delivers to a healthy backend [QR LB]', () => delivered(T(lbLab(), flow('c', 'lb', 80))));
  it('all probes blocked (Deny * covers AzureLoadBalancer) -> blocked [CRAM: don\'t block 168.63.129.16]', () => {
    const r = T(lbLab({ nsg: 'n', extra: [nsg('n', [allowWeb, denyRest])] }), flow('c', 'lb', 80));
    blocked(r, /No healthy backends/);
    assert.match(msgs(r), /0\/2 backends healthy/);
  });
  it('allowing AzureLoadBalancer fixes it', () => delivered(T(lbLab({ nsg: 'n', extra: [nsg('n', [allowWeb, allowLb, denyRest])] }), flow('c', 'lb', 80))));
  it('1 of 2 backends unhealthy: still delivered, via the healthy one', () => {
    const r = T(lbLab({ nic2: 'n2', extra: [nsg('n2', [rule('d', 100, 'Inbound', 'Deny', '*', 'AzureLoadBalancer', '*', '*')])] }), flow('c', 'lb', 80));
    delivered(r);
    assert.match(msgs(r), /1\/2 backends healthy/);
    assert.match(msgs(r), /to v1 /);
  });
  it('probe port blocked while the app port is open -> blocked', () => {
    const rules = [{ name: 'http', protocol: 'TCP', frontendPort: 80, backendPort: 80, probePort: 8080 }];
    blocked(T(lbLab({ rules, nsg: 'n', extra: [nsg('n', [allowWeb, rule('d', 160, 'Inbound', 'Deny', 'TCP', '*', '*', '8080'), denyRest])] }), flow('c', 'lb', 80)), /No healthy backends/);
  });
  it('LB rule port mismatch: no rule for the frontend port -> blocked', () => {
    blocked(T(lbLab(), flow('c', 'lb', 8080)), /no load-balancing rule/);
    blocked(T(lbLab(), { src: 'c', dst: 'lb', protocol: 'UDP', port: 80 }), /no load-balancing rule/);
    blocked(T(lbLab(), { src: 'c', dst: 'lb', protocol: 'ICMP' }), /no load-balancing rule/);
  });
  it('backend port differs from frontend: traffic arrives on the backend port', () => {
    const rules = [{ name: 'r', protocol: 'TCP', frontendPort: 80, backendPort: 8080, probePort: 8080 }];
    const nsgOk = nsg('n', [rule('a', 100, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '8080'), rule('p', 110, 'Inbound', 'Allow', '*', 'AzureLoadBalancer', '*', '*')]);
    const r = T(lbLab({ rules, nsg: 'n', extra: [nsgOk] }), flow('c', 'lb', 80));
    delivered(r);
    assert.match(msgs(r), /:8080/);
    blocked(T(lbLab({ rules, nsg: 'n', extra: [nsg('n', [rule('a', 100, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '80'), rule('p', 110, 'Inbound', 'Allow', '*', 'AzureLoadBalancer', '*', '*'), denyRest])] }), flow('c', 'lb', 80)));
  });
  it('empty backend pool is blocked', () => blocked(T(lbLab({ backends: [] }), flow('c', 'lb', 80)), /No healthy backends/));
  it('internal LB cannot be reached from the internet; Gateway LB cannot be addressed directly', () => {
    blocked(T(lbLab({ lb: { kind: 'Internal' } }), flow('c', 'lb', 80)));
    blocked(T(lbLab({ lb: { gatewayLb: true } }), flow('c', 'lb', 80)), /Gateway Load Balancer/);
  });
  it('Global tier LB with no regional LB in its pool is blocked; with one it forwards', () => {
    blocked(T(lbLab({ lb: { tier: 'Global' } }), flow('c', 'lb', 80)), /regional public load balancers/);
    const items = lbLab({ extra: [mk('lb', 'glb', { subnet: 'sb', ip: '10.0.1.11', publicIp: '20.0.0.99', tier: 'Global', backends: ['lb'], rules: [{ name: 'r', protocol: 'TCP', frontendPort: 80, backendPort: 80, probePort: 80 }] })] });
    delivered(T(items, flow('c', 'glb', 80)));
  });
  it('chained Gateway LB with an empty pool is blocked', () => {
    blocked(T(lbLab({ lb: { chain: 'g' }, extra: [mk('lb', 'g', { subnet: 'sb', ip: '10.0.1.12', kind: 'Internal', gatewayLb: true, backends: [] })] }), flow('c', 'lb', 80)), /no NVA/);
  });
  it('public LB with no public IP is flagged; probe-blocked backends are warned in the advisor', () => {
    assert.ok(hasF(V(lbLab({ lb: { publicIp: '' } })), 'error', /no public IP/));
    assert.ok(hasF(V(lbLab({ nsg: 'n', extra: [nsg('n', [allowWeb, denyRest])] })), 'warn', /probe 80 is blocked/));
  });
});

describe('Application Gateway', () => {
  const gwNsg = (...extra) => nsg('nag', [rule('gm', 100, 'Inbound', 'Allow', 'TCP', 'GatewayManager', '*', '65200-65535'), rule('web', 110, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '80,443'), ...extra]);
  const agw = (o = {}) => [vnet('v'), sn('ag', 'v', '10.0.0.0/24', { nsg: 'nag' }), sn('ws', 'v', '10.0.1.0/24'),
    vm('web', 'ws', '10.0.1.4'), vm('img', 'ws', '10.0.1.5'), vm('basicvm', 'ws', '10.0.1.6'), vm('multivm', 'ws', '10.0.1.7'),
    o.nsg || gwNsg(), inet('c'),
    mk('appgw', 'gw', { subnet: 'ag', ip: '10.0.0.4', publicIp: '20.0.0.20', sku: 'WAF_v2', wafPolicy: o.waf, listeners: o.listeners || [{ name: 'http', port: 80, protocol: 'HTTP', host: '' }],
      rules: o.rules || [{ name: 'img', priority: 100, listener: 'http', path: '/images/*', backends: 'img', backendPort: 80 }, { name: 'def', priority: 200, listener: 'http', path: '/*', backends: 'web', backendPort: 80 }], ...(o.gw || {}) }),
    ...(o.waf ? [mk('wafPolicy', o.waf, o.wafProps || {})] : []), ...(o.extra || [])];
  it('control: delivered through the gateway', () => delivered(T(agw(), flow('c', 'gw', 80))));
  it('NSG missing GatewayManager 65200-65535 -> blocked (gateway unhealthy) [QR AppGW / CRAM #15]', () => {
    blocked(T(agw({ nsg: nsg('nag', [rule('web', 110, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '80')]) }), flow('c', 'gw', 80)), /GatewayManager/);
  });
  it('GatewayManager allowed on the wrong ports -> blocked', () => {
    blocked(T(agw({ nsg: nsg('nag', [rule('gm', 100, 'Inbound', 'Allow', 'TCP', 'GatewayManager', '*', '443'), rule('web', 110, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '80')]) }), flow('c', 'gw', 80)), /GatewayManager/);
  });
  it('a Deny that sits above the GatewayManager allow blocks the gateway', () => {
    blocked(T(agw({ nsg: nsg('nag', [rule('d', 50, 'Inbound', 'Deny', '*', '*', '*', '65200-65535'), rule('gm', 100, 'Inbound', 'Allow', 'TCP', 'GatewayManager', '*', '65200-65535'), rule('web', 110, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '80')]) }), flow('c', 'gw', 80)), /GatewayManager/);
  });
  it('multi-site listener beats a basic listener regardless of order [CRAM AppGW: multi-site]', () => {
    const listeners = [{ name: 'basic', port: 80, protocol: 'HTTP', host: '' }, { name: 'multi', port: 80, protocol: 'HTTP', host: 'app.contoso.com' }];
    const rules = [{ name: 'rb', priority: 100, listener: 'basic', path: '/*', backends: 'basicvm', backendPort: 80 }, { name: 'rm', priority: 200, listener: 'multi', path: '/*', backends: 'multivm', backendPort: 80 }];
    const m = T(agw({ listeners, rules }), flow('c', 'gw', 80, { host: 'app.contoso.com' }));
    delivered(m); assert.match(msgs(m), /Listener "multi"/); assert.match(msgs(m), /backend multivm/);
    const b = T(agw({ listeners, rules }), flow('c', 'gw', 80, { host: 'other.com' }));
    delivered(b); assert.match(msgs(b), /Listener "basic"/); assert.match(msgs(b), /backend basicvm/);
    const n = T(agw({ listeners, rules }), flow('c', 'gw', 80));
    assert.match(msgs(n), /Listener "basic"/);
  });
  it('multi-site only listener with a different host -> no listener, blocked', () => {
    const listeners = [{ name: 'multi', port: 80, protocol: 'HTTP', host: 'app.contoso.com' }];
    blocked(T(agw({ listeners }), flow('c', 'gw', 80, { host: 'other.com' })), /No listener/);
    delivered(T(agw({ listeners, rules: [{ name: 'rm', priority: 1, listener: 'multi', path: '/*', backends: 'web' }] }), flow('c', 'gw', 80, { host: 'APP.Contoso.com' })));
  });
  it('wildcard multi-site host (*.contoso.com)', () => {
    const listeners = [{ name: 'w', port: 80, protocol: 'HTTP', host: '*.contoso.com' }];
    const rules = [{ name: 'r', priority: 1, listener: 'w', path: '/*', backends: 'web', backendPort: 80 }];
    delivered(T(agw({ listeners, rules }), flow('c', 'gw', 80, { host: 'a.contoso.com' })));
    blocked(T(agw({ listeners, rules }), flow('c', 'gw', 80, { host: 'contoso.com' })));
  });
  it('listener port mismatch -> blocked', () => blocked(T(agw(), flow('c', 'gw', 443)), /No listener/));
  it('path rules route /images/* to the image pool, everything else to default', () => {
    const a = T(agw(), flow('c', 'gw', 80, { path: '/images/logo.png' })); delivered(a); assert.match(msgs(a), /backend img /);
    const b = T(agw(), flow('c', 'gw', 80, { path: '/other' })); delivered(b); assert.match(msgs(b), /backend web /);
    const c = T(agw(), flow('c', 'gw', 80)); delivered(c); assert.match(msgs(c), /backend web /);
  });
  it('no routing rule matches the path -> blocked; empty backend pool -> blocked; unknown backend name -> blocked', () => {
    const only = [{ name: 'img', priority: 100, listener: 'http', path: '/images/*', backends: 'img', backendPort: 80 }];
    blocked(T(agw({ rules: only }), flow('c', 'gw', 80, { path: '/x' })), /No routing rule/);
    blocked(T(agw({ rules: [{ name: 'e', priority: 1, listener: 'http', path: '/*', backends: '' }] }), flow('c', 'gw', 80)), /empty backend pool/);
    blocked(T(agw({ rules: [{ name: 'e', priority: 1, listener: 'http', path: '/*', backends: 'ghost-vm' }] }), flow('c', 'gw', 80)), /NXDOMAIN|does not resolve/);
  });
  it('rules priority: lowest number wins when two rules match the same path', () => {
    const rules = [{ name: 'late', priority: 200, listener: 'http', path: '/*', backends: 'web' }, { name: 'early', priority: 100, listener: 'http', path: '/*', backends: 'img' }];
    assert.match(msgs(T(agw({ rules }), flow('c', 'gw', 80))), /Rule "early"/);
  });
  it('backend NSG denying the gateway subnet blocks delivery', () => {
    const items = agw({ extra: [nsg('nws', [rule('d', 100, 'Inbound', 'Deny', 'TCP', '10.0.0.0/24', '*', '80')])] }).map(i => i.id === 'ws' ? { ...i, nsg: 'nws' } : i);
    blocked(T(items, flow('c', 'gw', 80)));
  });
  const wafLab = (mode, o = {}) => agw({ waf: 'waf', wafProps: { mode, ...(o.wp || {}) }, gw: o.gw });
  it('WAF Detection lets SQL injection through and raises an alert [CRAM WAF: Detection = logs only]', () => {
    const r = T(wafLab('Detection'), flow('c', 'gw', 80, { payload: 'sqli' }));
    delivered(r);
    assert.ok(r.alert, 'expected an alert');
    assert.match(msgs(r), /DETECTION mode/);
  });
  it('WAF Prevention blocks SQL injection and XSS [CRAM WAF: Prevention blocks]', () => {
    for (const payload of ['sqli', 'xss']) { const r = T(wafLab('Prevention'), flow('c', 'gw', 80, { payload })); blocked(r, /Prevention/); }
  });
  it('WAF Prevention passes normal traffic with no alert', () => { const r = T(wafLab('Prevention'), flow('c', 'gw', 80)); delivered(r); assert.strictEqual(r.alert, null); });
  it('falsePositive is blocked in Prevention unless exclusions are set [CRAM: fix false positive with an exclusion]', () => {
    blocked(T(wafLab('Prevention'), flow('c', 'gw', 80, { payload: 'falsePositive' })), /exclusion/);
    delivered(T(wafLab('Prevention', { wp: { exclusions: 'RequestArgNames comment' } }), flow('c', 'gw', 80, { payload: 'falsePositive' })));
    blocked(T(wafLab('Prevention', { wp: { exclusions: '   ' } }), flow('c', 'gw', 80, { payload: 'falsePositive' })));
  });
  it('an exclusion does not excuse a real SQL injection', () => blocked(T(wafLab('Prevention', { wp: { exclusions: 'x' } }), flow('c', 'gw', 80, { payload: 'sqli' }))));
  it('managedRules:false means nothing is inspected', () => delivered(T(wafLab('Prevention', { wp: { managedRules: false } }), flow('c', 'gw', 80, { payload: 'sqli' }))));
  it('no WAF policy on a WAF_v2 gateway inspects nothing; Standard_v2 ignores an attached policy', () => {
    delivered(T(agw({}), flow('c', 'gw', 80, { payload: 'sqli' })));
    delivered(T(wafLab('Prevention', { gw: { sku: 'Standard_v2' } }), flow('c', 'gw', 80, { payload: 'sqli' })));
    assert.ok(hasF(V(wafLab('Prevention', { gw: { sku: 'Standard_v2' } })), 'warn', /Standard_v2 SKU ignores it/));
  });
  it('custom rules run before managed rules: Allow skips managed, Block blocks in Prevention, Block only logs in Detection [CRAM WAF: custom rules first; Allow/Block stop evaluation]', () => {
    const allow = { customRules: [{ name: 'trusted', priority: 1, matchVariable: 'RemoteAddr', value: '203.0.113.0/24', action: 'Allow' }] };
    delivered(T(wafLab('Prevention', { wp: allow }), flow('c', 'gw', 80, { payload: 'sqli' })));
    const block = { customRules: [{ name: 'geo', priority: 1, matchVariable: 'RemoteAddr', value: '203.0.113.0/24', action: 'Block' }] };
    blocked(T(wafLab('Prevention', { wp: block }), flow('c', 'gw', 80)), /custom rule "geo" blocks/);
    delivered(T(wafLab('Detection', { wp: block }), flow('c', 'gw', 80)));
    const miss = { customRules: [{ name: 'geo', priority: 1, matchVariable: 'RemoteAddr', value: '198.51.100.0/24', action: 'Block' }] };
    delivered(T(wafLab('Prevention', { wp: miss }), flow('c', 'gw', 80)));
  });
  it('custom rule with an empty value never matches (no accidental match-all)', () => {
    const wp = { customRules: [{ name: 'e', priority: 1, matchVariable: 'RequestUri', value: '', action: 'Block' }] };
    delivered(T(wafLab('Prevention', { wp }), flow('c', 'gw', 80)));
  });
  it('custom Log action lets the managed rules still run [CRAM: Log lets remaining rules run]', () => {
    const wp = { customRules: [{ name: 'l', priority: 1, matchVariable: 'RemoteAddr', value: '203.0.113.0/24', action: 'Log' }] };
    blocked(T(wafLab('Prevention', { wp }), flow('c', 'gw', 80, { payload: 'sqli' })));
  });
  it('WAF Detection mode is flagged as a warning [CRAM #9]', () => {
    assert.ok(hasF(V(wafLab('Detection')), 'warn', /Detection mode/));
    assert.ok(!hasF(V(wafLab('Prevention')), 'warn', /Detection mode/));
  });
});

describe('Front Door', () => {
  const fdLab = (o = {}) => [inet('c'), mk('frontDoor', 'fd', { fqdn: 'app.azurefd.net', ip: '13.107.246.10', sku: 'Premium', wafPolicy: o.waf, origins: o.origins || [{ target: '20.0.0.99', group: 'default', priority: 1, weight: 1000, enabled: true, healthy: true, privateLink: false }], ...(o.fd || {}) }),
    ...(o.waf ? [mk('wafPolicy', o.waf, o.wafProps || {})] : []), ...(o.extra || [])];
  const go = (items, p) => T(items, flow('c', 'fd', 443, p));
  it('control: delivered to an external IP origin', () => delivered(go(fdLab())));
  it('Standard SKU ignores managed rules; Premium blocks them [QR FD / CRAM FD table: managed WAF rule sets = Premium]', () => {
    const wp = { mode: 'Prevention', managedRules: true };
    const std = go(fdLab({ waf: 'w', wafProps: wp, fd: { sku: 'Standard' } }), { payload: 'sqli' });
    delivered(std); assert.ok(std.alert);
    assert.match(msgs(std), /need Front Door Premium/);
    blocked(go(fdLab({ waf: 'w', wafProps: wp }), { payload: 'sqli' }), /Prevention/);
  });
  it('Standard SKU still runs custom WAF rules [CRAM FD table: custom WAF rules on both]', () => {
    const wp = { mode: 'Prevention', customRules: [{ name: 'c', priority: 1, matchVariable: 'RemoteAddr', value: '203.0.113.10', action: 'Block' }] };
    blocked(go(fdLab({ waf: 'w', wafProps: wp, fd: { sku: 'Standard' } })), /custom rule "c"/);
  });
  it('Standard SKU with a managed WAF policy is flagged in the advisor', () => assert.ok(hasF(V(fdLab({ waf: 'w', wafProps: { mode: 'Prevention' }, fd: { sku: 'Standard' } })), 'warn', /Premium/)));
  it('Private Link origin needs Premium [CRAM FD: Private Link origins = Premium]', () => {
    const st = mk('paas', 'st', { kind: 'Storage', fqdn: 'x.blob.core.windows.net', publicIp: '20.60.0.10', publicNetworkAccess: 'Disabled' });
    const origins = [{ target: 'st', group: 'default', priority: 1, weight: 1, enabled: true, healthy: true, privateLink: true }];
    blocked(go(fdLab({ origins, extra: [st], fd: { sku: 'Standard' } })), /Private Link origins need Front Door Premium/);
    delivered(go(fdLab({ origins, extra: [st] })));
    assert.ok(hasF(V(fdLab({ origins, extra: [st], fd: { sku: 'Standard' } })), 'error', /Private Link origins need Premium/));
  });
  it('Private Link origin pointing at a non-PaaS item is blocked (lab limitation, no throw)', () => {
    const origins = [{ target: 'ghost', group: 'default', enabled: true, healthy: true, privateLink: true }];
    blocked(go(fdLab({ origins })));
  });
  it('origin priority failover: unhealthy / disabled origin is skipped; none left -> blocked', () => {
    const o = (target, priority, p = {}) => ({ target, group: 'default', priority, weight: 1, enabled: true, healthy: true, privateLink: false, ...p });
    const r = go(fdLab({ origins: [o('20.0.0.1', 1, { healthy: false }), o('20.0.0.2', 2)] }));
    delivered(r); assert.match(msgs(r), /origin 20\.0\.0\.2/);
    assert.match(msgs(go(fdLab({ origins: [o('20.0.0.1', 1, { enabled: false }), o('20.0.0.2', 2)] }))), /origin 20\.0\.0\.2/);
    blocked(go(fdLab({ origins: [o('20.0.0.1', 1, { healthy: false })] })), /no enabled, healthy origins/);
    blocked(go(fdLab({ origins: [] })), /no enabled, healthy origins/);
  });
  it('same priority: heaviest weight wins', () => {
    const o = (target, weight) => ({ target, group: 'default', priority: 1, weight, enabled: true, healthy: true, privateLink: false });
    assert.match(msgs(go(fdLab({ origins: [o('20.0.0.1', 100), o('20.0.0.2', 900)] }))), /origin 20\.0\.0\.2/);
  });
  it('route matching: no route for the host/path -> blocked; most specific path wins', () => {
    const routes = [{ host: 'a.example.com', path: '/*', group: 'default', forwardingProtocol: 'HTTPS' }];
    blocked(go(fdLab({ fd: { routes } }), { host: 'b.example.com' }), /No Front Door route/);
    delivered(go(fdLab({ fd: { routes } }), { host: 'a.example.com' }));
    const two = [{ host: '', path: '/*', group: 'g1', forwardingProtocol: 'HTTPS' }, { host: '', path: '/api/*', group: 'g2', forwardingProtocol: 'HTTPS' }];
    const origins = ['g1', 'g2'].map((g, i) => ({ target: `20.0.0.${i + 1}`, group: g, priority: 1, weight: 1, enabled: true, healthy: true, privateLink: false }));
    assert.match(msgs(go(fdLab({ fd: { routes: two }, origins }), { path: '/api/x' })), /group "g2"/);
    assert.match(msgs(go(fdLab({ fd: { routes: two }, origins }), { path: '/' })), /group "g1"/);
  });
  it('forwarding protocol HTTP goes to port 80', () => {
    assert.match(msgs(go(fdLab({ fd: { routes: [{ host: '', path: '/*', group: 'default', forwardingProtocol: 'HTTP' }] } }))), /:80 from the AzureFrontDoor\.Backend/);
  });
  it('origin that resolves to an item with no public IP is blocked', () => {
    const items = [...fdLab({ origins: [{ target: 'priv', group: 'default', enabled: true, healthy: true }] }), vnet('v'), sn('s', 'v', '10.0.1.0/24'), vm('priv', 's', '10.0.1.4')];
    blocked(go(items), /no public address/);
  });
  it('flow src = Front Door by fqdn name resolves (DNS)', () => {
    const r = T(fdLab(), { src: 'c', dst: 'app.azurefd.net', protocol: 'TCP', port: 443 });
    delivered(r);
    assert.match(msgs(r), /anycast 13\.107\.246\.10/);
  });
});

describe('Traffic Manager', () => {
  const ep = (target, p = {}) => ({ target, priority: 1, weight: 1, region: 'eastus', enabled: true, healthy: true, ...p });
  const tm = (method, endpoints, clientRegion = 'eastus') => [inet('c', '203.0.113.10', { region: clientRegion }), inet('ep-a', '198.51.100.1', { region: 'westeurope' }), inet('ep-b', '198.51.100.2', { region: 'eastus' }), inet('ep-c', '198.51.100.3', { region: 'southeastasia' }),
    mk('trafficManager', 'tm', { fqdn: 'app.trafficmanager.net', method, endpoints })];
  const go = items => T(items, flow('c', 'tm', 443));
  const to = (r, name) => { delivered(r); assert.match(msgs(r), new RegExp(`Delivered to ${name} `)); };
  it('Priority: first endpoint wins; healthy:false fails over to the next [QR TM: Priority = failover]', () => {
    to(go(tm('Priority', [ep('ep-a', { priority: 1 }), ep('ep-b', { priority: 2 })])), 'ep-a');
    to(go(tm('Priority', [ep('ep-a', { priority: 1, healthy: false }), ep('ep-b', { priority: 2 })])), 'ep-b');
    to(go(tm('Priority', [ep('ep-b', { priority: 2 }), ep('ep-a', { priority: 1, healthy: false }), ep('ep-c', { priority: 3 })])), 'ep-b');
    to(go(tm('Priority', [ep('ep-a', { priority: 1, enabled: false }), ep('ep-b', { priority: 2 })])), 'ep-b');
  });
  it('Priority: all endpoints unhealthy or none -> DNS fails -> blocked', () => {
    blocked(go(tm('Priority', [ep('ep-a', { healthy: false }), ep('ep-b', { healthy: false, priority: 2 })])), /no enabled, healthy endpoints/);
    blocked(go(tm('Priority', [])), /no enabled, healthy endpoints/);
  });
  it('Geographic: no endpoint for the client region -> blocked; matching region -> that endpoint [CRAM TM: unmapped region gets NODATA]', () => {
    blocked(go(tm('Geographic', [ep('ep-a', { region: 'westeurope' })], 'eastus')), /Geographic/);
    to(go(tm('Geographic', [ep('ep-a', { region: 'westeurope' }), ep('ep-b', { region: 'eastus' })], 'eastus')), 'ep-b');
    to(go(tm('Geographic', [ep('ep-a', { region: 'westeurope' }), ep('ep-b', { region: 'eastus' })], 'westeurope')), 'ep-a');
  });
  it('Weighted picks the heaviest endpoint and reports the split [QR TM: Weighted]', () => {
    const r = go(tm('Weighted', [ep('ep-a', { weight: 10 }), ep('ep-b', { weight: 90 })]));
    to(r, 'ep-b'); assert.match(msgs(r), /ep-b 90%/);
    to(go(tm('Weighted', [ep('ep-a', { weight: 90 }), ep('ep-b', { weight: 10 })])), 'ep-a');
  });
  it('Weighted: an unhealthy heaviest endpoint is skipped', () => to(go(tm('Weighted', [ep('ep-a', { weight: 10 }), ep('ep-b', { weight: 90, healthy: false })])), 'ep-a'));
  it('Performance picks the endpoint in the client region, else the first [QR TM: Performance = lowest latency]', () => {
    to(go(tm('Performance', [ep('ep-a', { region: 'westeurope' }), ep('ep-b', { region: 'eastus' })], 'eastus')), 'ep-b');
    to(go(tm('Performance', [ep('ep-a', { region: 'westeurope' }), ep('ep-b', { region: 'eastus' })], 'uksouth')), 'ep-a');
  });
  it('endpoint target that does not resolve -> blocked, not a throw', () => blocked(go(tm('Priority', [ep('ghost.example.com')])), /NXDOMAIN/));
  it('Traffic Manager whose endpoint is another Traffic Manager (loop) terminates', () => {
    const items = [inet('c'), mk('trafficManager', 'tm', { fqdn: 'a.trafficmanager.net', endpoints: [ep('b.trafficmanager.net')] }), mk('trafficManager', 'tm2', { fqdn: 'b.trafficmanager.net', endpoints: [ep('a.trafficmanager.net')] })];
    blocked(T(items, { src: 'c', dst: 'a.trafficmanager.net', protocol: 'TCP', port: 443 }));
  });
});

// ============================================================ 8. Azure Firewall
describe('Azure Firewall', () => {
  const netRule = (name, priority, action, ports = '443', source = '10.0.2.0/24', destination = '*', protocol = 'TCP') => ({ name, priority, action, protocol, source, destination, ports });
  const appRule = (name, priority, action, fqdns, protocols = 'Https:443', source = '10.0.2.0/24') => ({ name, priority, action, source, fqdns, protocols });
  const fwLab = (o = {}) => [vnet('v'), sn('fws', 'v', '10.0.1.0/26', { name: 'AzureFirewallSubnet' }), sn('sp', 'v', '10.0.2.0/24', { routeTable: 'rt' }),
    mk('firewall', 'fw', { subnet: 'fws', ip: '10.0.1.4', publicIp: '20.0.0.11', sku: o.sku || 'Standard', policy: o.nopol ? '' : 'pol' }),
    vm('a', 'sp', '10.0.2.4'), inet('c', '203.0.113.10', { malicious: !!o.bad }),
    mk('routeTable', 'rt', { propagateGatewayRoutes: false, routes: [{ name: 'd', prefix: '0.0.0.0/0', nextHopType: 'VirtualAppliance', nextHopIp: '10.0.1.4' }] }),
    ...(o.nopol ? [] : [mk('firewallPolicy', 'pol', { networkRules: [], appRules: [], dnatRules: [], ...(o.pol || {}) })]), ...(o.extra || [])];
  const out = (items, p) => T(items, flow('a', 'c', 443, p));
  it('no policy -> everything denied [CRAM FW: deny by default]', () => {
    blocked(out(fwLab({ nopol: true })), /no firewall policy/);
    assert.ok(hasF(V(fwLab({ nopol: true })), 'warn', /no firewall policy/));
  });
  it('empty policy -> default deny', () => blocked(out(fwLab()), /denies by default/));
  it('network rule allows and application rules are not checked [CRAM FW: a matching network rule skips application rules]', () => {
    const items = fwLab({ pol: { networkRules: [netRule('n', 100, 'Allow')], appRules: [appRule('deny-all', 100, 'Deny', '*')] } });
    const r = out(items, { host: 'evil.example.com' });
    delivered(r); assert.match(msgs(r), /Application rules are not checked/);
  });
  it('network rule: port, protocol and source must match', () => {
    blocked(out(fwLab({ pol: { networkRules: [netRule('n', 100, 'Allow', '80')] } })));
    blocked(out(fwLab({ pol: { networkRules: [netRule('n', 100, 'Allow', '443', '10.9.0.0/16')] } })));
    blocked(out(fwLab({ pol: { networkRules: [netRule('n', 100, 'Allow', '443', '10.0.2.0/24', '*', 'UDP')] } })));
    delivered(out(fwLab({ pol: { networkRules: [netRule('n', 100, 'Allow', '400-500', '10.0.0.0/8', '203.0.113.0/24')] } })));
    blocked(out(fwLab({ pol: { networkRules: [netRule('n', 100, 'Allow', '400-500', '10.0.0.0/8', '198.51.100.0/24')] } })));
  });
  it('network rules by priority: Deny 100 beats Allow 200 and vice versa [CRAM FW: lowest value first]', () => {
    blocked(out(fwLab({ pol: { networkRules: [netRule('a', 200, 'Allow'), netRule('d', 100, 'Deny')] } })), /Network rule "d"/);
    delivered(out(fwLab({ pol: { networkRules: [netRule('a', 100, 'Allow'), netRule('d', 200, 'Deny')] } })));
  });
  it('application rule needs a host name: a bare IP flow does not match it [CRAM FW: application = FQDN]', () => {
    const pol = { appRules: [appRule('a', 100, 'Allow', '*')] };
    blocked(out(fwLab({ pol })), /Application rules need a host name/);
    delivered(out(fwLab({ pol }), { host: 'learn.microsoft.com' }));
  });
  it('application rule: FQDN wildcard, protocol port, source and Deny action', () => {
    const pol = { appRules: [appRule('ms', 100, 'Allow', '*.microsoft.com')] };
    delivered(out(fwLab({ pol }), { host: 'learn.microsoft.com' }));
    blocked(out(fwLab({ pol }), { host: 'microsoft.com' }));
    blocked(out(fwLab({ pol }), { host: 'learn.microsoft.com.evil.net' }));
    blocked(T(fwLab({ pol }), flow('a', 'c', 80, { host: 'learn.microsoft.com' })));
    blocked(out(fwLab({ pol: { appRules: [appRule('ms', 100, 'Allow', '*.microsoft.com', 'Https:443', '10.9.0.0/16')] } }), { host: 'learn.microsoft.com' }));
    blocked(out(fwLab({ pol: { appRules: [appRule('d', 50, 'Deny', 'bad.com'), appRule('all', 100, 'Allow', '*')] } }), { host: 'bad.com' }), /Application rule "d" denies/);
    delivered(out(fwLab({ pol: { appRules: [appRule('d', 50, 'Deny', 'bad.com'), appRule('all', 100, 'Allow', '*')] } }), { host: 'good.com' }));
    delivered(T(fwLab({ pol: { appRules: [appRule('def', 100, 'Allow', 'x.com', '')] } }), flow('a', 'c', 80, { host: 'x.com' })));
  });
  it('parent policy rules are evaluated before child rules even when the child has a lower priority number [CRAM FWM: parent before child]', () => {
    const parent = mk('firewallPolicy', 'par', { networkRules: [netRule('p-deny', 900, 'Deny')] });
    blocked(out(fwLab({ pol: { parent: 'par', networkRules: [netRule('c-allow', 100, 'Allow')] }, extra: [parent] })), /Network rule "p-deny" \(par/);
    const parent2 = mk('firewallPolicy', 'par', { networkRules: [netRule('p-allow', 900, 'Allow')] });
    delivered(out(fwLab({ pol: { parent: 'par', networkRules: [netRule('c-deny', 100, 'Deny')] }, extra: [parent2] })));
  });
  it('child policy inherits the parent allow when it has no rules', () => delivered(out(fwLab({ pol: { parent: 'par' }, extra: [mk('firewallPolicy', 'par', { networkRules: [netRule('p-allow', 900, 'Allow')] })] }))));
  it('policy parent cycles (self or A<->B) do not hang or throw', () => {
    blocked(out(fwLab({ pol: { parent: 'pol' } })));
    blocked(out(fwLab({ pol: { parent: 'b' }, extra: [mk('firewallPolicy', 'b', { parent: 'pol' })] })));
  });
  const dnatLab = (o = {}) => fwLab({ ...o, extra: [...(o.extra || [])], pol: { dnatRules: [{ name: 'web', priority: 100, protocol: 'TCP', source: '*', port: 8080, translatedAddress: '10.0.2.4', translatedPort: 80, ...(o.dnat || {}) }], networkRules: [], ...(o.pol || {}) } });
  const inbound = (items, port = 8080) => T(items, flow('c', 'fw', port));
  it('DNAT on the firewall public IP reaches the VM on the translated port [CRAM FW: DNAT = public IP + port -> private IP + port]', () => {
    const r = inbound(dnatLab());
    delivered(r); assert.match(msgs(r), /10\.0\.2\.4:80/);
  });
  it('DNAT: wrong port, wrong protocol, or source outside the rule -> blocked', () => {
    blocked(inbound(dnatLab(), 9090), /No DNAT rule/);
    blocked(inbound(dnatLab({ dnat: { source: '198.51.100.0/24' } })), /No DNAT rule/);
    blocked(T(dnatLab(), { src: 'c', dst: 'fw', protocol: 'UDP', port: 8080 }), /No DNAT rule/);
    delivered(inbound(dnatLab({ dnat: { source: '203.0.113.0/24' } })));
  });
  it('DNAT to a translated address with nothing there is blocked', () => blocked(inbound(dnatLab({ dnat: { translatedAddress: '10.0.2.99' } })), /No resource has IP 10\.0\.2\.99/));
  it('DNAT is checked after threat intel: a malicious source with Deny is dropped even with a DNAT rule [CRAM FW: threat intel first]', () => {
    blocked(inbound(dnatLab({ bad: true, pol: { threatIntel: 'Deny' } })), /Threat intelligence \(Deny\)/);
    delivered(inbound(dnatLab({ bad: true, pol: { threatIntel: 'Alert' } })));
  });
  it('threat intel Deny blocks a malicious internet destination; Alert logs and lets it through; Off ignores [CRAM FW: threat intel alert and deny]', () => {
    const allow = [netRule('n', 100, 'Allow')];
    blocked(out(fwLab({ bad: true, pol: { threatIntel: 'Deny', networkRules: allow } })), /Threat intelligence \(Deny\)/);
    const al = out(fwLab({ bad: true, pol: { threatIntel: 'Alert', networkRules: allow } }));
    delivered(al); assert.ok(al.hops.some(h => h.ok === false && /Threat intelligence \(Alert\)/.test(h.msg)));
    const off = out(fwLab({ bad: true, pol: { threatIntel: 'Off', networkRules: allow } }));
    delivered(off); assert.ok(!/Threat intelligence/.test(msgs(off)));
    delivered(out(fwLab({ bad: false, pol: { threatIntel: 'Deny', networkRules: allow } })));
  });
  it('threat intel Deny wins over a matching Allow network rule', () => blocked(out(fwLab({ bad: true, pol: { threatIntel: 'Deny', networkRules: [netRule('n', 1, 'Allow')] } }))));
  it('Basic SKU threat intel is alert-only, so a Deny setting must not block [CRAM FW SKU table: Basic = threat intel alert-only]', () => {
    delivered(out(fwLab({ sku: 'Basic', bad: true, pol: { threatIntel: 'Deny', networkRules: [netRule('n', 100, 'Allow')] } })));
  });
  it('IDPS works only on Premium: Deny blocks on Premium, is ignored on Standard [CRAM FW: Premium = IDPS]', () => {
    const allow = [netRule('n', 100, 'Allow')];
    blocked(out(fwLab({ sku: 'Premium', pol: { idps: 'Deny', networkRules: allow } }), { payload: 'sqli' }), /IDPS/);
    const std = out(fwLab({ sku: 'Standard', pol: { idps: 'Deny', networkRules: allow } }), { payload: 'sqli' });
    delivered(std); assert.match(msgs(std), /needs Azure Firewall Premium/); assert.ok(std.alert);
    const alert = out(fwLab({ sku: 'Premium', pol: { idps: 'Alert', networkRules: allow } }), { payload: 'xss' });
    delivered(alert); assert.match(msgs(alert), /IDPS \(Alert\)/);
    delivered(out(fwLab({ sku: 'Premium', pol: { idps: 'Off', networkRules: allow } }), { payload: 'sqli' }));
    delivered(out(fwLab({ sku: 'Premium', pol: { idps: 'Deny', networkRules: allow } }), { payload: 'normal' }));
    assert.ok(hasF(V(fwLab({ sku: 'Standard', pol: { idps: 'Deny' } })), 'warn', /IDPS needs Premium/));
    assert.ok(!hasF(V(fwLab({ sku: 'Premium', pol: { idps: 'Deny' } })), 'warn', /IDPS needs Premium/));
  });
  it('firewall in a subnet with the wrong name is flagged; NSG on AzureFirewallSubnet is flagged', () => {
    const wrong = fwLab().map(i => i.id === 'fws' ? { ...i, name: 'snet-fw' } : i);
    assert.ok(hasF(V(wrong), 'error', /AzureFirewallSubnet/));
    const nsgd = [...fwLab(), nsg('n', [])].map(i => i.id === 'fws' ? { ...i, nsg: 'n' } : i);
    assert.ok(hasF(V(nsgd), 'error', /NSGs are not supported on AzureFirewallSubnet/));
  });
});

// ============================================================ 9. DNS / private access
describe('Private endpoint, DNS and service endpoints', () => {
  const FQDN = 'stdata.blob.core.windows.net';
  const peLab = (o = {}) => [vnet('v'), sn('vs', 'v', '10.0.1.0/24', { privateSubnet: o.vsPrivate ?? false, ...(o.vsProps || {}) }), sn('ps', 'v', '10.0.2.0/24', { peNetworkPolicies: !!o.peNsg, nsg: o.peNsg }),
    vm('a', 'vs', '10.0.1.4'),
    mk('paas', 'st', { kind: 'Storage', fqdn: FQDN, publicIp: '20.60.0.10', publicNetworkAccess: o.access || 'Enabled', allowedIps: o.allowedIps || '', allowedSubnets: o.allowedSubnets || [] }),
    mk('privateEndpoint', 'pe', { subnet: 'ps', ip: '10.0.2.4', target: 'st', dnsZone: 'z', approved: o.approved ?? true }),
    mk('privateDnsZone', 'z', { name: 'privatelink.blob.core.windows.net', links: o.links ?? ['v'] }), inet('c'), ...(o.extra || [])];
  const go = items => T(items, flow('a', FQDN, 443));
  it('zone linked to the client VNet -> resolves to the private endpoint and works even with public access Disabled [QR PE: privatelink zone linked to the client VNet]', () => {
    const r = go(peLab({ access: 'Disabled' }));
    delivered(r); assert.match(msgs(r), /answers 10\.0\.2\.4/); assert.match(msgs(r), /Private Link/);
  });
  it('zone NOT linked to the client VNet -> resolves to the PUBLIC IP [QR PE / QR Private DNS: link to each VNet that resolves it]', () => {
    const r = go(peLab({ links: [] }));
    assert.match(msgs(r), /PUBLIC IP/);
    assert.match(msgs(r), /20\.60\.0\.10/);
    delivered(r);
  });
  it('...and then Disabled public access blocks it', () => blocked(go(peLab({ links: [], access: 'Disabled' })), /Disabled/));
  it('zone linked to a different VNet only -> still public', () => {
    const r = go(peLab({ links: ['other'], extra: [vnet('other', '10.9.0.0/16')], access: 'Disabled' }));
    blocked(r, /PUBLIC IP/);
  });
  it('a zone linked to the VNet but with no matching record/PE falls back to public', () => {
    const items = peLab({ access: 'Disabled' }).map(i => i.id === 'pe' ? { ...i, dnsZone: '' } : i);
    blocked(go(items), /PUBLIC IP/);
    assert.ok(hasF(V(items), 'warn', /no DNS zone group/));
  });
  it('an explicit A record in the zone is used', () => {
    const items = peLab({ access: 'Disabled' }).map(i => i.id === 'z' ? { ...i, records: [{ name: 'stdata', ip: '10.0.2.4' }] } : i);
    delivered(go(items));
  });
  it('unknown name -> NXDOMAIN blocked', () => {
    blocked(T(peLab(), flow('a', 'nothere.example.com', 443)), /NXDOMAIN/);
    blocked(T(peLab(), flow('c', 'nothere.example.com', 443)), /NXDOMAIN/);
    blocked(T(peLab(), flow('a', 'NOTHERE.example.com.', 443)), /NXDOMAIN/);
  });
  it('DNS name case and trailing dot are normalised', () => delivered(T(peLab(), flow('a', 'StData.Blob.Core.Windows.NET.', 443))));
  it('private endpoint approved:false blocks [QR PE: connection approval]', () => blocked(go(peLab({ approved: false })), /Pending/));
  it('private endpoint with no target blocked', () => blocked(T(peLab().map(i => i.id === 'pe' ? { ...i, target: '' } : i), flow('a', 'pe', 443)), /no target/));
  it('private endpoint NSG: ignored when network policies are off, enforced when on [QR PE: NSGs apply only after enabling network policies]', () => {
    const deny = nsg('pn', [rule('d', 100, 'Inbound', 'Deny', '*', '*', '*', '*')]);
    delivered(go(peLab({ extra: [deny], vsProps: {} }).map(i => i.id === 'ps' ? { ...i, nsg: 'pn', peNetworkPolicies: false } : i)));
    blocked(go(peLab({ extra: [deny] }).map(i => i.id === 'ps' ? { ...i, nsg: 'pn', peNetworkPolicies: true } : i)), /NSG pn/);
  });
  it('Internet -> PaaS with public access Disabled is blocked; SelectedNetworks needs the IP in allowedIps', () => {
    blocked(T(peLab({ access: 'Disabled' }), flow('c', FQDN, 443)), /Disabled/);
    blocked(T(peLab({ access: 'SelectedNetworks', allowedIps: '198.51.100.0/24' }), flow('c', FQDN, 443)), /allowed IP ranges/);
    delivered(T(peLab({ access: 'SelectedNetworks', allowedIps: '203.0.113.0/24' }), flow('c', FQDN, 443)));
    delivered(T(peLab({ access: 'SelectedNetworks', allowedIps: '203.0.113.10' }), flow('c', FQDN, 443)));
  });
  it('private-endpoint advisor: public access still Enabled is an info', () => assert.ok(hasF(V(peLab()), 'info', /public access Enabled/)));
  it('privatelink zone with auto-registration is flagged [CRAM: never auto-register on privatelink]', () => assert.ok(hasF(V(peLab().map(i => i.id === 'z' ? { ...i, autoRegistration: true } : i)), 'warn', /auto-registration/)));
  it('unlinked zone is flagged', () => assert.ok(hasF(V(peLab({ links: [] })), 'warn', /not linked to any VNet/)));

  // service endpoints
  const seLab = (o = {}) => [vnet('v'), sn('vs', 'v', '10.0.1.0/24', { serviceEndpoints: o.se ?? ['Storage'], serviceEndpointPolicy: o.sep ?? [], privateSubnet: true }), sn('os', 'v', '10.0.5.0/24', { privateSubnet: true }),
    vm('a', 'vs', '10.0.1.4'), vm('o', 'os', '10.0.5.4'),
    mk('paas', 'ok', { kind: 'Storage', fqdn: 'ok.blob.core.windows.net', publicIp: '20.60.0.11', publicNetworkAccess: o.access || 'Enabled', allowedSubnets: o.allowed || [] }),
    mk('paas', 'other', { kind: 'Storage', fqdn: 'other.blob.core.windows.net', publicIp: '20.60.0.12', publicNetworkAccess: o.access || 'Enabled', allowedSubnets: o.allowed || [] }),
    mk('paas', 'sql', { kind: 'Sql', fqdn: 'x.database.windows.net', publicIp: '20.60.0.13' }), ...(o.extra || [])];
  it('service endpoint gives private-subnet VMs a path to Storage without any egress method [QR SE: route VirtualNetworkServiceEndpoint]', () => {
    const r = T(seLab(), flow('a', 'ok.blob.core.windows.net', 443));
    delivered(r); assert.match(msgs(r), /Service endpoint/);
  });
  it('a subnet without the service endpoint has no such route (private subnet -> blocked)', () => blocked(T(seLab(), flow('o', 'ok.blob.core.windows.net', 443)), /private/));
  it('the endpoint is per service: Storage endpoint does not help SQL', () => blocked(T(seLab(), flow('a', 'x.database.windows.net', 1433)), /private/));
  it('service endpoint policy blocks an unlisted account [QR SE: policy allow-lists accounts]', () => {
    const items = seLab({ sep: ['ok'] });
    delivered(T(items, flow('a', 'ok.blob.core.windows.net', 443)));
    blocked(T(items, flow('a', 'other.blob.core.windows.net', 443)), /Service endpoint policy/);
  });
  it('service endpoint policy lists a SQL server only -> advisor error; policy without the Storage endpoint -> warn [QR SE: policies are Storage only]', () => {
    assert.ok(hasF(V(seLab({ sep: ['sql'] })), 'error', /Azure Storage only/));
    assert.ok(hasF(V(seLab({ sep: ['ok'], se: [] })), 'warn', /does nothing without/));
  });
  it('SelectedNetworks without the VNet rule blocks; with it allows [QR SE: add a VNet rule]', () => {
    blocked(T(seLab({ access: 'SelectedNetworks' }), flow('a', 'ok.blob.core.windows.net', 443)), /virtual network rules/);
    blocked(T(seLab({ access: 'SelectedNetworks', allowed: ['os'] }), flow('a', 'ok.blob.core.windows.net', 443)), /virtual network rules/);
    delivered(T(seLab({ access: 'SelectedNetworks', allowed: ['vs'] }), flow('a', 'ok.blob.core.windows.net', 443)));
  });
  it('service endpoint to a Disabled public endpoint is blocked (only private endpoints work)', () => blocked(T(seLab({ access: 'Disabled' }), flow('a', 'ok.blob.core.windows.net', 443)), /Disabled/));
  it('a VNet rule alone, with no service endpoint, does not let a public-egress VM in [QR SE: enable on the subnet first]', () => {
    const items = seLab({ se: [], access: 'SelectedNetworks', allowed: ['vs'] }).map(i => i.id === 'vs' ? { ...i, privateSubnet: false } : i);
    blocked(T(items, flow('a', 'ok.blob.core.windows.net', 443)), /allowed IP ranges/);
  });
  it('service endpoints are not usable from on-prem [QR SE: not usable from on-prem]', () => {
    const items = [...seLab({ access: 'SelectedNetworks', allowed: ['vs'] }), mk('onprem', 'site', { addressSpace: '192.168.0.0/16', publicIp: '198.51.100.20' }), sn('lan', 'site', '192.168.1.0/24'), vm('ov', 'lan', '192.168.1.10')];
    blocked(T(items, flow('ov', 'ok.blob.core.windows.net', 443)));
  });

  // on-prem DNS
  const hybrid = (o = {}) => [...peLab({ access: 'Disabled', links: ['v'] }),
    sn('gs', 'v', '10.0.0.0/27', { name: 'GatewaySubnet' }), sn('ds', 'v', '10.0.3.0/28', { delegation: 'Microsoft.Network/dnsResolvers' }),
    mk('vpnGateway', 'gw', { subnet: 'gs', ip: '10.0.0.4', publicIp: '20.0.0.10' }),
    mk('dnsResolver', 'res', { subnet: 'ds', ip: '10.0.3.4' }),
    mk('onprem', 'site', { addressSpace: '192.168.0.0/16', publicIp: '198.51.100.20', vpnSharedKey: 'k', dnsForwarder: o.fwd === undefined ? 'res' : o.fwd, dnsRecords: o.records || [] }), sn('lan', 'site', '192.168.1.0/24'), vm('ov', 'lan', '192.168.1.10'),
    mk('vpnConnection', 'c', { gateway: 'gw', site: 'site', sharedKey: o.key ?? 'k' })];
  it('on-prem conditional forwarder to the resolver inbound endpoint resolves the private endpoint over VPN [QR Resolver: on-prem forwarders point at the inbound endpoint]', () => {
    const r = T(hybrid(), flow('ov', FQDN, 443));
    delivered(r); assert.match(msgs(r), /conditional forwarder/);
  });
  it('on-prem without a forwarder resolves the public IP, and Disabled public access then blocks', () => {
    const r = T(hybrid({ fwd: '' }), flow('ov', FQDN, 443));
    blocked(r, /Disabled/);
    assert.doesNotMatch(msgs(r), /conditional forwarder/);
  });
  it('forwarder set but the tunnel is down: falls back to public DNS and is blocked', () => {
    const r = T(hybrid({ key: 'wrong' }), flow('ov', FQDN, 443));
    blocked(r); assert.match(msgs(r), /not reachable over VPN/);
  });
  it('forwarder points at a missing resolver: public DNS fallback, no throw', () => blocked(T(hybrid({ fwd: 'ghost' }), flow('ov', FQDN, 443))));
  it('on-prem local DNS record is answered before any forwarder; unknown on-prem name is NXDOMAIN', () => {
    const r = T(hybrid({ records: [{ name: 'srv.corp.local', ip: '192.168.1.10' }] }), flow('ov', 'srv.corp.local', 443));
    delivered(r); assert.match(msgs(r), /On-prem DNS answers/);
    blocked(T(hybrid(), flow('ov', 'unknown.corp.local', 443)), /NXDOMAIN/);
  });
  it('Azure -> on-prem forwarding ruleset: matching domain resolves; link missing -> NXDOMAIN; on-prem has no record -> blocked [QR Resolver: outbound endpoint + ruleset linked to VNets]', () => {
    const mkI = (linked, rec) => [...hybrid({ records: rec ? [{ name: 'app.corp.local', ip: '192.168.1.10' }] : [] }).map(i => i.id === 'res' ? { ...i, rulesetVnets: linked ? ['v'] : [], forwardingRules: [{ domain: 'corp.local', targetIp: '192.168.1.53' }] } : i)];
    delivered(T(mkI(true, true), flow('a', 'app.corp.local', 443)));
    blocked(T(mkI(false, true), flow('a', 'app.corp.local', 443)), /NXDOMAIN/);
    blocked(T(mkI(true, false), flow('a', 'app.corp.local', 443)), /no record/);
  });
  it('DNS resolver subnet must be delegated and /28 or bigger', () => {
    assert.ok(!hasF(V(hybrid()), 'error', /delegated/));
    assert.ok(hasF(V(hybrid().map(i => i.id === 'ds' ? { ...i, delegation: '' } : i)), 'error', /delegated/));
    assert.ok(hasF(V(hybrid().map(i => i.id === 'ds' ? { ...i, prefix: '10.0.3.0/29' } : i)), 'error', /\/28/));
  });
  it('Private Link service path: PE -> PLS -> internal LB -> backend', () => {
    const items = [vnet('c', '10.0.0.0/16'), vnet('p', '10.1.0.0/16'), sn('cs', 'c', '10.0.1.0/24'), sn('pe-s', 'c', '10.0.2.0/24'), sn('ps', 'p', '10.1.1.0/24'), sn('ns', 'p', '10.1.2.0/24'),
      vm('a', 'cs', '10.0.1.4'), vm('back', 'ps', '10.1.1.4'), mk('lb', 'ilb', { subnet: 'ps', ip: '10.1.1.10', kind: 'Internal', backends: ['back'] }),
      mk('pls', 'pls', { subnet: 'ns', ip: '10.1.2.4', lb: 'ilb' }), mk('privateEndpoint', 'pe', { subnet: 'pe-s', ip: '10.0.2.4', target: 'pls' })];
    delivered(T(items, flow('a', 'pe', 80)));
    blocked(T(items.map(i => i.id === 'pe' ? { ...i, approved: false } : i), flow('a', 'pe', 80)), /Pending/);
    blocked(T(items.map(i => i.id === 'pls' ? { ...i, lb: '' } : i), flow('a', 'pe', 80)), /no internal load balancer/);
    blocked(T(items, flow('a', 'pls', 80)));
  });
});

// ============================================================ 10. Robustness and advisor
describe('Robustness: trace never throws on bad input', () => {
  const isVerdict = r => r && ['delivered', 'blocked'].includes(r.result) && Array.isArray(r.hops);
  const blockedWithMsg = r => { assert.strictEqual(r.result, 'blocked'); const last = r.hops[r.hops.length - 1]; assert.ok(last && typeof last.msg === 'string' && last.msg.length > 0 && last.ok === false, JSON.stringify(last)); };
  it('empty topology and empty flow', () => blockedWithMsg(E.trace({ items: [] }, {})));
  it('null / missing topology', () => { blockedWithMsg(E.trace(null, {})); blockedWithMsg(E.trace({}, {})); blockedWithMsg(E.trace(undefined, { src: 'a', dst: 'b' })); });
  it('missing flow object (undefined / null) is a blocked verdict, not a TypeError', () => {
    blockedWithMsg(E.trace({ items: [] }));
    blockedWithMsg(E.trace({ items: base() }, null));
  });
  it('unknown src and dst ids', () => {
    blockedWithMsg(T(base(), flow('ghost', 'b')));
    blockedWithMsg(T(base(), flow('a', 'ghost')));
    blockedWithMsg(T(base(), flow('a', '')));
    blockedWithMsg(T(base(), flow('a', '   ')));
    blockedWithMsg(T(base(), flow('a', 12345)));
  });
  it('src that cannot start traffic (a subnet, an NSG)', () => { blockedWithMsg(T(base(), flow('s1', 'b'))); blockedWithMsg(T(base(), flow('v', 'b'))); });
  it('weird flow fields: port as string, port 0, huge or negative port, junk protocol/path/host/payload', () => {
    for (const f of [flow('a', 'b', '80'), flow('a', 'b', 0), flow('a', 'b', -1), flow('a', 'b', 99999999), flow('a', 'b', 'abc'), { src: 'a', dst: 'b', protocol: 'weird', port: 80 }, { src: 'a', dst: 'b', protocol: '', port: 80 }, flow('a', 'b', 80, { path: null, host: null, payload: 'nonsense' }), flow('a', 'b', 80, { path: '(((', host: '[[[' }), { src: 'a', dst: 'b' }])
      assert.ok(isVerdict(T(base(), f)), JSON.stringify(f));
  });
  it('port 0 is treated as 0, not silently as 80', () => {
    const n = nsg('n', [rule('d', 100, 'Inbound', 'Deny', 'TCP', '*', '*', '80')]);
    const r = T(base({ s2: 'n', extra: [n] }), flow('a', 'b', 0));
    // Port 0 is falsy, so the engine substitutes 80 and the deny on 80 fires.
    assert.strictEqual(r.result, 'delivered', 'flow port 0 was rewritten to port 80');
  });
  it('subnet with prefix "abc": trace blocked/delivered without throwing, advisor reports it', () => {
    const items = base().map(i => i.id === 's2' ? { ...i, prefix: 'abc' } : i);
    assert.ok(isVerdict(T(items, flow('a', 'b'))));
    assert.ok(hasF(V(items), 'error', /invalid prefix "abc"/));
  });
  it('VM with ip "x" and VM with empty ip', () => {
    for (const ip of ['x', '', null, undefined, '999.1.1.1']) {
      const items = base().map(i => i.id === 'b' ? { ...i, ip } : i);
      assert.ok(isVerdict(T(items, flow('a', 'b'))), String(ip));
      assert.ok(V(items).length >= 0);
    }
    assert.ok(hasF(V(base().map(i => i.id === 'b' ? { ...i, ip: 'x' } : i)), 'error', /invalid IP "x"/));
    assert.ok(hasF(V(base().map(i => i.id === 'b' ? { ...i, ip: '' } : i)), 'error', /no private IP/));
  });
  it('route table with a bad prefix is ignored by routing and flagged', () => {
    const items = base().map(i => i.id === 's1' ? { ...i, routeTable: 'rt' } : i).concat([mk('routeTable', 'rt', { routes: [{ name: 'bad', prefix: '10.0.2.0/99', nextHopType: 'None' }, { name: 'bad2', prefix: '', nextHopType: 'None' }, { name: 'bad3', prefix: 'junk', nextHopType: 'VirtualAppliance', nextHopIp: 'x' }] })]);
    delivered(T(items, flow('a', 'b')));
    assert.ok(V(items).filter(f => /invalid prefix/.test(f.msg)).length >= 3);
  });
  it('peering to a missing VNet, peering with both ends missing, and a self-peering', () => {
    for (const p of [{ from: 'v', to: 'ghost' }, { from: 'ghost', to: 'ghost2' }, { from: 'v', to: 'v' }, { from: '', to: '' }]) {
      const items = [...base(), mk('peering', 'p', p)];
      assert.ok(isVerdict(T(items, flow('a', 'b'))), JSON.stringify(p));
      assert.ok(Array.isArray(V(items)));
    }
    assert.ok(hasF(V([...base(), mk('peering', 'p', { from: 'v', to: 'ghost' })]), 'error', /needs two VNets/));
  });
  it('items with missing refs: subnet without a parent, VM without a subnet, NSG reference to nothing', () => {
    const items = [sn('orphan', 'ghost', '10.5.0.0/24'), vm('lost', 'orphan', '10.5.0.4'), vm('lost2', 'ghost', '10.5.0.5'), vm('lost3', undefined, '10.5.0.6', { nsg: 'ghost' }), ...base()];
    for (const [x, y] of [['a', 'lost'], ['lost', 'a'], ['lost2', 'a'], ['lost3', 'a'], ['a', 'lost3']]) assert.ok(isVerdict(T(items, flow(x, y))), `${x}->${y}`);
    const f = V(items);
    assert.ok(hasF(f, 'error', /subnet has no network/) && hasF(f, 'error', /is not in a subnet/));
  });
  it('subnet whose parent is another subnet, and a VNet that lists itself in its own refs', () => {
    const items = [...base(), sn('weird', 's1', '10.0.1.0/25'), vm('w', 'weird', '10.0.1.4')];
    assert.ok(isVerdict(T(items, flow('w', 'b'))));
    assert.ok(Array.isArray(V(items)));
  });
  it('duplicate item ids and duplicate IPs do not throw', () => {
    const items = [...base(), vm('a', 's1', '10.0.1.4'), vm('dup', 's1', '10.0.1.4')];
    assert.ok(isVerdict(T([...base(), vm('dup', 's1', '10.0.1.4')], flow('a', 'b'))));
    assert.ok(hasF(V([...base(), vm('dup', 's1', '10.0.1.4')]), 'error', /also used by/));
    assert.ok(isVerdict(T(items, flow('a', 'b'))));
  });
  it('address space blank / a list / junk', () => {
    for (const sp of ['', '   ', 'junk', '10.0.0.0/16, junk', ['10.0.0.0/16', '10.9.0.0/16'], null, undefined]) {
      const items = base().map(i => i.id === 'v' ? { ...i, addressSpace: sp } : i);
      assert.ok(isVerdict(T(items, flow('a', 'b'))), JSON.stringify(sp));
      assert.ok(Array.isArray(V(items)));
    }
    assert.ok(hasF(V(base().map(i => i.id === 'v' ? { ...i, addressSpace: '' } : i)), 'error', /no address space/));
    assert.ok(hasF(V(base().map(i => i.id === 'v' ? { ...i, addressSpace: '10.0.0.0/16, junk' } : i)), 'error', /invalid CIDR junk/));
  });
  it('NSG rules with missing fields, junk priorities, null ports', () => {
    const n = nsg('n', [{}, { name: 'x', priority: 'abc', access: 'Deny' }, { priority: null, direction: 'Inbound', access: 'Allow', protocol: null, source: null, destination: null, ports: null }, rule('r', 50, 'Inbound', 'Deny', 'TCP', '*', '*', '80')]);
    assert.ok(isVerdict(T(base({ s2: 'n', extra: [n] }), flow('a', 'b'))));
    assert.ok(isVerdict(T(base({ s2: 'n', extra: [{ ...n, rules: null }] }), flow('a', 'b'))));
  });
  it('NSG rule with regex metacharacters in address and fqdn fields does not throw', () => {
    const n = nsg('n', [rule('x', 100, 'Inbound', 'Deny', '*', '(((', '[[[', '*')]);
    assert.ok(isVerdict(T(base({ s2: 'n', extra: [n] }), flow('a', 'b'))));
    const pol = [mk('firewallPolicy', 'p', { appRules: [{ name: 'x', priority: 1, action: 'Allow', source: '*', fqdns: '(((,[[[,*.', protocols: 'Https:443' }] })];
    assert.ok(isVerdict(T([...base(), ...pol], flow('a', 'b', 443, { host: '((' }))));
  });
  it('very long paths and hosts', () => {
    const big = 'a'.repeat(5000);
    assert.ok(isVerdict(T(base(), flow('a', 'b', 80, { host: big, path: '/' + big }))));
  });
  it('a large topology (500 VMs) still traces and validates quickly', () => {
    const items = [vnet('v', '10.0.0.0/8'), sn('s', 'v', '10.0.0.0/8')];
    for (let i = 0; i < 500; i++) items.push(vm(`vm${i}`, 's', `10.${1 + (i >> 8)}.${i & 255}.10`));
    const t0 = Date.now();
    delivered(T(items, flow('vm0', 'vm499', 80)));
    assert.ok(Array.isArray(V(items)));
    assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0} ms`);
  });
  it('repeating the same trace twice gives the same result (no state leaks between runs)', () => {
    const s = E.sim({ items: base() });
    const a = s.trace(flow('a', 'b')), b = s.trace(flow('a', 'b'));
    assert.deepStrictEqual(a, b);
    const bad = s.trace(flow('a', 'ghost')), ok = s.trace(flow('a', 'b'));
    assert.strictEqual(bad.result, 'blocked'); assert.strictEqual(ok.result, 'delivered');
  });
  it('alert state does not leak from an attack trace to the next normal trace on the same sim', () => {
    const items = [...base(), inet('c'), vm('pub', 's1', '10.0.1.9', { publicIp: '20.0.0.9' })];
    const s = E.sim({ items });
    assert.ok(s.trace({ src: 'c', dst: 'pub', protocol: 'TCP', port: 80, payload: 'sqli' }).alert);
    assert.strictEqual(s.trace(flow('a', 'b')).alert, null);
  });
  it('self-addressed flow (src == dst) terminates', () => assert.ok(isVerdict(T(base(), flow('a', 'a')))));
  it('ICMP between two VMs works and reports no port', () => {
    const r = T(base(), { src: 'a', dst: 'b', protocol: 'icmp' });
    delivered(r); assert.match(msgs(r), /sends ICMP to b/);
  });
});

describe('Advisor (validate)', () => {
  it('never throws on an empty / missing topology', () => {
    assert.deepStrictEqual(E.validate({ items: [] }), []);
    assert.doesNotThrow(() => E.validate({}));
    assert.doesNotThrow(() => E.validate(null));
  });
  it('findings are sorted errors, then warnings, then info', () => {
    const f = V([...base(), mk('wafPolicy', 'w', {}), vm('bad', 's1', 'x')]);
    const order = { error: 0, warn: 1, info: 2 };
    for (let i = 1; i < f.length; i++) assert.ok(order[f[i - 1].level] <= order[f[i].level]);
    assert.ok(f.length >= 2);
  });
  const named = (type, subnetName, prefix, p = {}) => [vnet('v'), sn('x', 'v', prefix, { name: subnetName }), mk(type, 'r', { subnet: 'x', ip: '10.0.0.4', ...p })];
  it('wrong subnet name for each service that needs an exact name [QR VNet: exact-name subnets]', () => {
    for (const [type, right, bad] of [['vpnGateway', 'GatewaySubnet', 'snet-gw'], ['erGateway', 'GatewaySubnet', 'gatewaysubnet'], ['bastion', 'AzureBastionSubnet', 'snet-bas'], ['firewall', 'AzureFirewallSubnet', 'snet-fw'], ['routeServer', 'RouteServerSubnet', 'snet-rs']]) {
      assert.ok(hasF(V(named(type, bad, '10.0.0.0/24')), 'error', new RegExp(`named exactly ${right}`)), type);
      assert.ok(!hasF(V(named(type, right, '10.0.0.0/24')), 'error', /named exactly/), `${type} correct name`);
    }
  });
  it('subnet too small for the service [QR VNet: GatewaySubnet /27, Bastion /26, Firewall /26, RouteServer /27]', () => {
    assert.ok(hasF(V(named('bastion', 'AzureBastionSubnet', '10.0.0.0/27')), 'error', /\/26 or larger/));
    assert.ok(!hasF(V(named('bastion', 'AzureBastionSubnet', '10.0.0.0/26')), 'error', /\/26 or larger/));
    assert.ok(hasF(V(named('firewall', 'AzureFirewallSubnet', '10.0.0.0/27')), 'error', /\/26 or larger/));
    assert.ok(hasF(V(named('routeServer', 'RouteServerSubnet', '10.0.0.0/28')), 'error', /\/27 or larger/));
    assert.ok(!hasF(V(named('routeServer', 'RouteServerSubnet', '10.0.0.0/27')), 'error', /\/27 or larger/));
    assert.ok(hasF(V(named('vpnGateway', 'GatewaySubnet', '10.0.0.0/28')), 'warn', /\/27 or larger/));
    assert.ok(hasF(V(named('vpnGateway', 'GatewaySubnet', '10.0.0.0/29')), 'warn', /\/27 or larger/));
    assert.ok(!hasF(V(named('vpnGateway', 'GatewaySubnet', '10.0.0.0/27')), 'warn', /\/27 or larger/));
    assert.ok(hasF(V([vnet('v'), sn('x', 'v', '10.0.0.0/30', { name: 'GatewaySubnet' }), mk('vpnGateway', 'r', { subnet: 'x', ip: '10.0.0.1' })]), 'error', /\/27 or larger/ ) || hasF(V([vnet('v'), sn('x', 'v', '10.0.0.0/30', { name: 'GatewaySubnet' })]), 'error', /\/29 to \/2/));
  });
  it('IPv4 subnet size limits /29../2 [QR VNet]', () => {
    for (const p of ['10.0.0.0/30', '10.0.0.0/31', '10.0.0.0/32']) assert.ok(hasF(V([vnet('v'), sn('x', 'v', p)]), 'error', /\/29 to \/2/), p);
    assert.ok(!hasF(V([vnet('v', '10.0.0.0/8'), sn('x', 'v', '10.0.0.0/29')]), 'error', /\/29 to \/2/));
    assert.ok(!hasF(V([vnet('v', '10.0.0.0/8'), sn('x', 'v', '10.0.0.0/16')]), 'error', /\/29 to \/2/));
  });
  it('subnet outside its VNet, overlapping subnets, subnet bigger than the VNet', () => {
    assert.ok(hasF(V([vnet('v'), sn('x', 'v', '192.168.0.0/24')]), 'error', /outside/));
    assert.ok(hasF(V([vnet('v'), sn('x', 'v', '10.0.0.0/24'), sn('y', 'v', '10.0.0.128/25')]), 'error', /overlaps subnet/));
    assert.ok(hasF(V([vnet('v'), sn('x', 'v', '10.0.0.0/8')]), 'error', /outside/));
    assert.ok(!hasF(V([vnet('v'), sn('x', 'v', '10.0.0.0/24'), sn('y', 'v', '10.0.1.0/24')]), 'error', /overlaps/));
  });
  const ipLab = (prefix, ip) => [vnet('v'), sn('x', 'v', prefix), vm('m', 'x', ip)];
  it('reserved IPs: first four and the last address of a subnet [QR VNet: 5 reserved IPs]', () => {
    for (const ip of ['10.0.1.0', '10.0.1.1', '10.0.1.2', '10.0.1.3', '10.0.1.255']) assert.ok(hasF(V(ipLab('10.0.1.0/24', ip)), 'error', /reserved/), ip);
    for (const ip of ['10.0.1.4', '10.0.1.5', '10.0.1.254']) assert.ok(!hasF(V(ipLab('10.0.1.0/24', ip)), 'error', /reserved|outside/), ip);
  });
  it('reserved IPs in a /29 (3 usable: .4 .5 .6) [CRAM: /29 = 3 usable, 5 reserved]', () => {
    for (const ip of ['10.0.1.0', '10.0.1.3', '10.0.1.7']) assert.ok(hasF(V(ipLab('10.0.1.0/29', ip)), 'error', /reserved/), ip);
    for (const ip of ['10.0.1.4', '10.0.1.5', '10.0.1.6']) assert.ok(!hasF(V(ipLab('10.0.1.0/29', ip)), 'error', /reserved|outside/), ip);
  });
  it('IP outside its subnet, in the neighbour subnet, and duplicate IPs', () => {
    assert.ok(hasF(V(ipLab('10.0.1.0/24', '10.0.2.4')), 'error', /outside subnet/));
    assert.ok(hasF(V(ipLab('10.0.1.0/24', '192.168.0.4')), 'error', /outside subnet/));
    assert.ok(hasF(V([...ipLab('10.0.1.0/24', '10.0.1.4'), vm('n', 'x', '10.0.1.4')]), 'error', /also used by/));
    assert.ok(!hasF(V([...ipLab('10.0.1.0/24', '10.0.1.4'), vm('n', 'x', '10.0.1.5')]), 'error', /also used by/));
  });
  it('non-private IP range for a VNet is an info; overlapping VNets: error when peered, warn when not [CRAM peering: overlapping address spaces are forbidden]', () => {
    assert.ok(hasF(V([vnet('v', '20.0.0.0/16')]), 'info', /outside RFC 1918/));
    const two = [vnet('v1', '10.0.0.0/16'), vnet('v2', '10.0.5.0/24')];
    assert.ok(hasF(V(two), 'warn', /overlaps v2/) && !hasF(V(two), 'error', /overlaps/));
    const peered = [...two, mk('peering', 'p', { from: 'v1', to: 'v2' })];
    assert.ok(hasF(V(peered), 'error', /overlaps v2.*peering cannot work/));
    assert.ok(hasF(V([...two, mk('peering', 'p', { from: 'v2', to: 'v1' })]), 'error', /peering cannot work/));
    assert.ok(!hasF(V([vnet('v1', '10.0.0.0/16'), vnet('v2', '10.1.0.0/16')]), 'warn', /overlaps/));
    assert.ok(hasF(V([vnet('v1', '10.0.0.0/16'), vnet('v1b', '10.0.0.0/16')]), 'warn', /overlaps/));
    assert.ok(hasF(V([vnet('v1', '10.0.0.0/16'), mk('onprem', 'o', { addressSpace: '10.0.1.0/24' })]), 'warn', /overlaps/));
  });
  it('WAF in Detection mode is a warning; unattached WAF is an info', () => {
    assert.ok(hasF(V([mk('wafPolicy', 'w', { mode: 'Detection' })]), 'warn', /Detection mode/));
    assert.ok(hasF(V([mk('wafPolicy', 'w', { mode: 'Prevention' })]), 'info', /not attached/));
  });
  it('GatewaySubnet: NSG, 0.0.0.0/0 UDR, propagation off are warnings [CRAM: GatewaySubnet rules]', () => {
    const gs = extra => [vnet('v'), sn('gs', 'v', '10.0.0.0/27', { name: 'GatewaySubnet', ...extra.sub }), mk('vpnGateway', 'g', { subnet: 'gs', ip: '10.0.0.4', publicIp: '1.1.1.1' }), ...(extra.items || [])];
    assert.ok(hasF(V(gs({ sub: { nsg: 'n' }, items: [nsg('n', [])] })), 'warn', /NSG on GatewaySubnet/));
    assert.ok(hasF(V(gs({ sub: { routeTable: 'rt' }, items: [mk('routeTable', 'rt', { routes: [{ name: 'd', prefix: '0.0.0.0/0', nextHopType: 'VirtualAppliance', nextHopIp: '10.0.0.5' }] })] })), 'warn', /0\.0\.0\.0\/0 UDR on GatewaySubnet/));
    assert.ok(hasF(V(gs({ sub: { routeTable: 'rt' }, items: [mk('routeTable', 'rt', { propagateGatewayRoutes: false })] })), 'warn', /propagation on/));
    assert.ok(!hasF(V(gs({})), 'warn', /GatewaySubnet/));
  });
  it('App Gateway subnet must be dedicated and cannot have a 0.0.0.0/0 UDR to a non-Internet hop [QR AppGW: dedicated subnet]', () => {
    const items = [vnet('v'), sn('x', 'v', '10.0.0.0/24', { routeTable: 'rt' }), mk('appgw', 'g', { subnet: 'x', ip: '10.0.0.4' }), vm('m', 'x', '10.0.0.5'),
      mk('routeTable', 'rt', { routes: [{ name: 'd', prefix: '0.0.0.0/0', nextHopType: 'VirtualAppliance', nextHopIp: '10.0.0.5' }] })];
    const f = V(items);
    assert.ok(hasF(f, 'error', /dedicated subnet/));
    assert.ok(hasF(f, 'error', /0\.0\.0\.0\/0 UDR/));
  });
  it('Bastion subnet NSG must allow 443 from Internet and GatewayManager [QR Bastion NSG]', () => {
    const lab = rules => [vnet('v'), sn('b', 'v', '10.0.0.0/26', { name: 'AzureBastionSubnet', nsg: 'n' }), mk('bastion', 'bas', { subnet: 'b', ip: '10.0.0.4', publicIp: '1.2.3.4' }), nsg('n', rules)];
    const none = V(lab([]));
    assert.ok(hasF(none, 'error', /inbound TCP 443 from Internet/) && hasF(none, 'error', /GatewayManager/));
    const ok = V(lab([rule('i', 100, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '443'), rule('g', 110, 'Inbound', 'Allow', 'TCP', 'GatewayManager', '*', '443')]));
    assert.ok(!hasF(ok, 'error', /Bastion NSG/));
    const denyOut = V(lab([rule('i', 100, 'Inbound', 'Allow', 'TCP', 'Internet', '*', '443'), rule('g', 110, 'Inbound', 'Allow', 'TCP', 'GatewayManager', '*', '443'), rule('o', 100, 'Outbound', 'Deny', 'TCP', '*', 'VirtualNetwork', '3389,22')]));
    assert.ok(hasF(denyOut, 'error', /outbound 3389/));
  });
  it('NAT Gateway spanning two VNets is an error [CRAM NAT: one VNet only]', () => {
    const items = [vnet('v1'), vnet('v2', '10.1.0.0/16'), sn('a', 'v1', '10.0.1.0/24', { natGateway: 'n' }), sn('b', 'v2', '10.1.1.0/24', { natGateway: 'n' }), mk('natGateway', 'n', { publicIp: '1.1.1.1' })];
    assert.ok(hasF(V(items), 'error', /one VNet only/));
  });
  it('vWAN hub size rules and Basic hub limits [CRAM vWAN: /24 minimum, /22 with firewall; Basic = S2S only]', () => {
    const hub = p => [mk('vwanHub', 'h', { addressSpace: '10.100.0.0/24', firewallPolicy: 'p', ...p })];
    assert.ok(hasF(V(hub({ addressSpace: '10.100.0.0/25' })), 'error', /\/24 or larger/));
    assert.ok(hasF(V(hub({ firewall: true })), 'error', /\/22 or larger/));
    assert.ok(!hasF(V(hub({ firewall: true, addressSpace: '10.100.0.0/22' })), 'error', /\/22 or larger/));
    assert.ok(hasF(V(hub({ sku: 'Basic', firewall: true, addressSpace: '10.100.0.0/22' })), 'error', /Basic hubs/));
  });
  it('peering with use-remote-gateways where the spoke has its own gateway is an error [CRAM: spoke cannot use a remote gateway and own one]', () => {
    const items = [vnet('h'), vnet('s', '10.1.0.0/16'), sn('hg', 'h', '10.0.0.0/27', { name: 'GatewaySubnet' }), sn('sg', 's', '10.1.0.0/27', { name: 'GatewaySubnet' }),
      mk('vpnGateway', 'g1', { subnet: 'hg', ip: '10.0.0.4', publicIp: '1.1.1.1' }), mk('vpnGateway', 'g2', { subnet: 'sg', ip: '10.1.0.4', publicIp: '1.1.1.2' }),
      mk('peering', 'p', { from: 'h', to: 's', allowGatewayTransit: true, useRemoteGateways: true })];
    assert.ok(hasF(V(items), 'error', /only one gateway/));
  });
  it('private-subnet VM with no egress method is an info [CRAM #26]', () => assert.ok(hasF(V(base()), 'info', /private subnet/)));
  it('a clean topology has no errors: every preset lab minus its known advisor items', () => {
    for (const sc of S) assert.deepStrictEqual(E.validate(sc).filter(f => f.level === 'error'), [], sc.name);
  });
  it('createItem: unknown type throws a clear error; ids and names are unique per type', () => {
    assert.throws(() => E.createItem({ items: [] }, 'bogus'), /unknown type/);
    const t = { items: [E.createItem({ items: [] }, 'vm')] };
    assert.notStrictEqual(E.createItem(t, 'vm').id, t.items[0].id);
    assert.strictEqual(E.createItem({ items: [] }, 'vm').id, 'vm-1');
  });
  it('nextFreeIp skips reserved addresses and used IPs, and returns "" for full or invalid subnets', () => {
    const items = [vnet('v'), sn('x', 'v', '10.0.1.0/29'), vm('m', 'x', '10.0.1.4')];
    assert.strictEqual(E.nextFreeIp({ items }, 'x'), '10.0.1.5');
    assert.strictEqual(E.nextFreeIp({ items: [vnet('v'), sn('x', 'v', 'junk')] }, 'x'), '');
    assert.strictEqual(E.nextFreeIp({ items }, 'ghost'), '');
    assert.strictEqual(E.nextFreeIp({ items: [vnet('v'), sn('x', 'v', '10.0.1.0/29'), vm('m', 'x', '10.0.1.4'), vm('n', 'x', '10.0.1.5'), vm('o', 'x', '10.0.1.6')] }, 'x'), '');
  });
});

// ============================================================ 11. Mutation fuzz over the preset labs
describe('Fuzz: every schema field of every preset item set to edge values', () => {
  const mutations = (f, item) => {
    switch (f.kind) {
      case 'text': return ['', 'abc', ' 1.2.3.4 x', '999.1.1.1', '10.0.0.0/33', '0.0.0.0/0', '*', '١.2.3.4'];
      case 'bool': return [true, false];
      case 'num': return [0, -1, 99999, ''];
      case 'select': return ['', 'bogus', ...(f.options || [])];
      case 'ref': return ['', 'nonexistent', item.id];
      case 'refs': return [[], ['nonexistent'], [item.id]];
      case 'multi': return [[], ['bogus']];
      case 'table': return [[], [Object.fromEntries((f.columns || []).map(c => [c.key, '']))], [Object.fromEntries((f.columns || []).map(c => [c.key, 'abc']))]];
      default: return [];
    }
  };
  it('validate() and trace() never throw and always return a well-formed verdict', { timeout: 280000 }, () => {
    const failures = new Map();
    const record = (where, e) => { const k = String(e && e.message).slice(0, 120); if (!failures.has(k)) failures.set(k, { where, n: 0, stack: String(e && e.stack).split('\n').slice(1, 3).join(' | ') }); failures.get(k).n++; };
    for (const sc of S) {
      for (let idx = 0; idx < sc.items.length; idx++) {
        const item = sc.items[idx];
        const sch = E.SCHEMA[item.type];
        for (const f of sch.fields) {
          for (const val of mutations(f, item)) {
            const items = sc.items.map((x, i) => (i === idx ? { ...x, [f.key]: val } : x));
            const where = `${sc.name.slice(0, 12)} ${item.id}.${f.key}=${JSON.stringify(val)}`;
            try {
              const v = E.validate({ items });
              if (!Array.isArray(v) || v.some(x => typeof x.msg !== 'string' || !['error', 'warn', 'info'].includes(x.level))) throw new Error('malformed validate result');
            } catch (e) { record(where + ' [validate]', e); }
            for (const fl of sc.flows) {
              try {
                const r = E.trace({ items }, fl.flow);
                if (!['delivered', 'blocked'].includes(r.result) || !Array.isArray(r.hops)) throw new Error('malformed trace result');
                if (r.result === 'blocked' && !(r.hops.length && typeof r.hops[r.hops.length - 1].msg === 'string')) throw new Error('blocked without a message');
              } catch (e) { record(where + ` [trace ${fl.label}]`, e); }
            }
          }
        }
      }
    }
    const lines = [...failures].map(([k, v]) => `${v.n}x ${k}\n   first: ${v.where}\n   ${v.stack}`);
    assert.strictEqual(lines.length, 0, `\n${lines.join('\n')}`);
  });
});
