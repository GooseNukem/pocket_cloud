// Regression tests for bugs found in code review.
const test = require('node:test');
const assert = require('node:assert');
const E = require('../engine.js');
const mk = (type, p) => ({ ...E.createItem({ items: [] }, type), ...p });
const base = () => [
  mk('vnet', { id: 'v', addressSpace: '10.0.0.0/16' }),
  mk('subnet', { id: 's', parent: 'v', prefix: '10.0.1.0/24', privateSubnet: false }),
  mk('subnet', { id: 'pes', parent: 'v', prefix: '10.0.2.0/24' }),
  mk('subnet', { id: 'nvas', parent: 'v', prefix: '10.0.3.0/24' }),
  mk('vm', { id: 'vm', subnet: 's', ip: '10.0.1.4' }),
  mk('vm', { id: 'nva', subnet: 'nvas', ip: '10.0.3.4', ipForwarding: true }),
  mk('paas', { id: 'st', publicIp: '20.60.0.9', fqdn: 'st.blob.core.windows.net' }),
  mk('privateEndpoint', { id: 'pe', subnet: 'pes', ip: '10.0.2.4', target: 'st' }),
];

test('outbound NSG rule with destination service tag Storage matches [QR NSG: service tag]', () => {
  const items = [...base(), mk('nsg', { id: 'n', rules: [
    { name: 'storage', priority: 100, direction: 'Outbound', access: 'Allow', protocol: 'TCP', source: '*', destination: 'Storage', ports: '443' },
    { name: 'no-internet', priority: 200, direction: 'Outbound', access: 'Deny', protocol: '*', source: '*', destination: 'Internet', ports: '*' }] })];
  items.find(i => i.id === 'vm').nsg = 'n';
  assert.strictEqual(E.trace({ items }, { src: 'vm', dst: '20.60.0.9', port: 443 }).result, 'delivered');
  assert.strictEqual(E.trace({ items }, { src: 'vm', dst: '8.8.8.8', port: 443 }).result, 'blocked');
});

test('private endpoint /32 route beats a broader UDR unless network policies are on [CRAM: PE /32 route]', () => {
  const items = [...base(), mk('routeTable', { id: 'rt', routes: [{ name: 'all-via-nva', prefix: '10.0.0.0/16', nextHopType: 'VirtualAppliance', nextHopIp: '10.0.3.4' }] })];
  items.find(i => i.id === 's').routeTable = 'rt';
  const hops = r => r.hops.map(h => h.msg).join('\n');
  const direct = E.trace({ items }, { src: 'vm', dst: '10.0.2.4', port: 443 });
  assert.strictEqual(direct.result, 'delivered');
  assert.doesNotMatch(hops(direct), /NVA nva-/);
  items.find(i => i.id === 'pes').peNetworkPolicies = true;
  assert.match(hops(E.trace({ items }, { src: 'vm', dst: '10.0.2.4', port: 443 })), /forwards the packet/);
});

test('ipFlowVerify returns a message when allowed', () => {
  const r = E.sim({ items: base() }).ipFlowVerify('vm', 'Outbound', 'TCP', 443, '10.0.1.5');
  assert.ok(r.ok && typeof r.msg === 'string' && r.msg.length);
});

// --- AWS Phase 1 review ---
const S = require('../scenarios.js');
const lab6 = () => JSON.parse(JSON.stringify(S[5].items));
const by = (items, id) => items.find(i => i.id === id);

test('[K] EC2 to an address outside the lab still checks the reply NACL on the source subnet', () => {
  const items = lab6();
  items.push(mk('nacl', { id: 'nacl-pub', rules: [{ number: 100, direction: 'Outbound', action: 'Allow', protocol: '*', ports: '*', cidr: '0.0.0.0/0' }] }));
  by(items, 'pub').nacl = 'nacl-pub';
  assert.strictEqual(E.trace({ items }, { src: 'web', dst: '8.8.8.8', port: 443 }).result, 'blocked');
});

test('[F][W] a default igw route cannot carry a reply to a private on-prem address (no propagation on the public subnet)', () => {
  assert.strictEqual(E.trace({ items: lab6() }, { src: 'dc-srv', dst: 'web', port: 443 }).result, 'blocked');
});

test('[P] the reply through a NAT gateway keeps the remote host as its source', () => {
  const items = lab6();
  by(items, 'nacl-private').rules.find(r => r.number === 200).cidr = '203.0.113.10/32';
  assert.strictEqual(E.trace({ items }, { src: 'app', dst: 'client', port: 443 }).result, 'delivered');
  by(items, 'nacl-private').rules.find(r => r.number === 200).cidr = '10.2.0.5/32';
  assert.strictEqual(E.trace({ items }, { src: 'app', dst: 'client', port: 443 }).result, 'blocked');
});

test('validate stays fast on a hostile file (200 subnets x 200 routes x 200 peerings)', () => {
  const items = [mk('vpc', { id: 'v1', addressSpace: '10.0.0.0/16' }), mk('vpc', { id: 'v2', addressSpace: '10.1.0.0/16' }),
    mk('awsRouteTable', { id: 'rt', routes: [...Array(200)].map((_, i) => ({ destination: `10.9.${i}.0/24`, target: 'x' + i })) })];
  for (let i = 0; i < 200; i++) items.push(mk('subnet', { id: 's' + i, parent: 'v1', prefix: `10.0.${i}.0/24`, awsRouteTable: 'rt' }), mk('vpcPeering', { id: 'p' + i, from: 'v1', to: 'v2' }));
  const t = Date.now();
  E.validate({ items });
  assert.ok(Date.now() - t < 3000, `took ${Date.now() - t} ms`);
});

// --- AWS Phase 2 review ---
const lab7 = () => JSON.parse(JSON.stringify(S[6].items));
const T = (items, src, dst, port = 443) => E.trace({ items }, { src, dst, port }).result;

test('[QR endpoints] a gateway endpoint is not usable through a transit gateway', () => {
  const items = lab7();
  items.push(mk('vpceGateway', { id: 'vpce-e', vpc: 've', service: 's3', routeTables: ['rt-egress-tgw'] }));
  assert.strictEqual(T(items, 'app-a', 's3-reports'), 'blocked');
});

// Small VPC + site with both a private VIF and a VPN, for the DX tests below.
const dxLab = () => [
  mk('vpc', { id: 'v', addressSpace: '10.10.0.0/16', vgw: true, mainRouteTable: 'rt' }),
  mk('subnet', { id: 'sn', parent: 'v', prefix: '10.10.1.0/24' }),
  mk('securityGroup', { id: 'sg', rules: [{ direction: 'Inbound', protocol: '*', ports: '*', peer: '0.0.0.0/0' }, { direction: 'Outbound', protocol: '*', ports: '*', peer: '0.0.0.0/0' }] }),
  mk('ec2', { id: 'app', subnet: 'sn', ip: '10.10.1.10', securityGroups: ['sg'] }),
  mk('awsRouteTable', { id: 'rt', propagateVgw: true }),
  mk('onprem', { id: 'dc', addressSpace: '172.16.0.0/12', publicIp: '198.51.100.9', vpnSharedKey: 'k' }),
  mk('subnet', { id: 'lan', parent: 'dc', prefix: '172.16.1.0/24' }),
  mk('vm', { id: 'srv', subnet: 'lan', ip: '172.16.1.10' }),
  mk('dxGateway', { id: 'g' }),
  mk('dxAssociation', { id: 'as', dxGateway: 'g', vpc: 'v' }),
  mk('dxVif', { id: 'vif', site: 'dc', kind: 'Private', dxGateway: 'g' }),
  mk('awsVpnConnection', { id: 'vpn', vpc: 'v', customer: 'dc', routing: 'BGP', sharedKey: 'k' }),
];

test('[QR DX] on-prem fails over to the VPN when the Direct Connect BGP session is down', () => {
  const items = dxLab();
  items.find(i => i.id === 'vif').bgpUp = false;
  const r = E.trace({ items }, { src: 'srv', dst: 'app', port: 443 });
  assert.strictEqual(r.result, 'delivered');
  assert.match(r.hops.map(h => h.msg).join('\n'), /IPsec tunnel/);
});

test('[D][V] a static vgw route follows the longest prefix across DX and VPN', () => {
  const items = dxLab();
  items.find(i => i.id === 'rt').propagateVgw = false;
  items.find(i => i.id === 'rt').routes = [{ destination: '172.16.0.0/12', target: 'vgw' }];
  items.push(mk('onprem', { id: 'dc2', addressSpace: '192.168.50.0/24', publicIp: '198.51.100.10', vpnSharedKey: 'k2' }),
    mk('subnet', { id: 'lan2', parent: 'dc2', prefix: '192.168.50.0/24' }), mk('vm', { id: 'srv2', subnet: 'lan2', ip: '192.168.50.10' }),
    mk('awsVpnConnection', { id: 'vpn2', vpc: 'v', customer: 'dc2', routing: 'Static', staticRoutes: '172.17.1.0/24, 192.168.50.0/24', sharedKey: 'k2' }));
  items.find(i => i.id === 'rt').routes.push({ destination: '172.17.1.0/24', target: 'vgw' });
  const r = E.trace({ items }, { src: 'app', dst: '172.17.1.10', port: 443 });
  assert.match(r.hops.map(h => h.msg).join('\n'), /\(Static, 2 tunnels\)/);
  assert.doesNotMatch(r.hops.map(h => h.msg).join('\n'), /Direct Connect private VIF/);
});

test('[QR TGW] central egress needs a return route from the NAT subnet to the spoke', () => {
  const items = lab7();
  items.find(i => i.id === 'rt-egress-public').routes = [{ destination: '0.0.0.0/0', target: 'igw' }];
  assert.strictEqual(T(items, 'app-a', 'client'), 'blocked');
});

test('[I] an inbound security group reference works through a transit gateway', () => {
  const items = lab7();
  items.find(i => i.id === 'sg-app').rules[0].peer = 'sg-app';
  assert.strictEqual(T(items, 'app-a', 'db'), 'delivered');
});

test('Phase 2 validate stays fast on hostile files', () => {
  const time = items => { const t = Date.now(); E.validate({ items }); return Date.now() - t; };
  let items = [mk('vpc', { id: 'v', addressSpace: '10.0.0.0/16' }), mk('awsService', { id: 'svc' })];
  const rts = [];
  for (let i = 0; i < 1000; i++) { items.push(mk('awsRouteTable', { id: 'rt' + i }), mk('subnet', { id: 's' + i, parent: 'v', prefix: `10.0.${i % 250}.0/28`, awsRouteTable: 'rt' + i })); rts.push('rt' + i); }
  for (let i = 0; i < 500; i++) items.push(mk('vpceGateway', { id: 'e' + i, vpc: 'v', service: 'svc', routeTables: rts }));
  assert.ok(time(items) < 2000, 'gateway endpoints x route tables');
  items = [mk('vpc', { id: 'v', addressSpace: '10.0.0.0/16', vgw: true }), mk('onprem', { id: 'o', addressSpace: '172.16.0.0/16,172.17.0.0/16' }), mk('dxGateway', { id: 'g' }), mk('dxAssociation', { id: 'a', dxGateway: 'g', vpc: 'v' }), mk('awsRouteTable', { id: 'rt', propagateVgw: true })];
  for (let i = 0; i < 1000; i++) items.push(mk('dxVif', { id: 'x' + i, site: 'o', dxGateway: 'g' }));
  for (let i = 0; i < 1900; i++) items.push(mk('subnet', { id: 's' + i, parent: 'v', prefix: `10.0.${i % 250}.0/28`, awsRouteTable: 'rt' }));
  assert.ok(time(items) < 2000, 'DX VIFs x subnets');
  items = [mk('tgw', { id: 't' }), mk('tgwRouteTable', { id: 'T', tgw: 't', routes: [...Array(20000)].map((_, i) => ({ destination: `10.${i >> 8}.${i & 255}.0/24`, attachment: 'blackhole' })) })];
  const t = Date.now(); E.sim({ items }).effectiveRoutes('T');
  assert.ok(Date.now() - t < 2000, 'TGW route table view');
});
