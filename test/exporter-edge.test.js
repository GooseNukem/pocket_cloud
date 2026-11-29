// Edge cases for exporter.js. Canvases are built by hand; expected values come from the canvas or from Azure naming and
// semantic rules (names unique per type, collection priorities unique, VnetLocal, reserved subnet addresses), not from the export.
const test = require('node:test');
const assert = require('node:assert/strict');
const E = require('../engine.js');
const M = require('../importer.js');
const X = require('../exporter.js');

const imp = (name, text) => M.importFiles([{ name, text }], { items: [] }, E).items;
const FMT = [['m.json', 'ARM'], ['m.bicep', 'Bicep'], ['m.tf', 'Terraform']];
const V = (id = 'v', extra = {}) => ({ id, type: 'vnet', name: id, addressSpace: '10.0.0.0/16', ...extra });
const S = (id, parent, prefix, extra = {}) => ({ id, type: 'subnet', name: id, parent, prefix, ...extra });

// Checks that hold for every export: parse, references declared, same items from all three formats, no secrets.
function check(items, secrets = []) {
  const r = X.exportTopology({ items: JSON.parse(JSON.stringify(items)) });
  const arm = JSON.parse(r.code.ARM); // throws when the ARM text is not JSON
  const have = new Set((arm.resources || []).map(x => `${x.type}|${x.name}`.toLowerCase()));
  const walk = o => { if (Array.isArray(o)) o.forEach(walk); else if (o && typeof o === 'object') { for (const d of o.dependsOn || []) {
    const m = /^\[resourceId\('([^']+)',\s*(.+)\)\]$/.exec(d); assert.ok(m, `dependsOn is a resourceId: ${d}`);
    const names = [...m[2].matchAll(/'((?:[^']|'')*)'/g)].map(x => x[1].replace(/''/g, "'")).join('/');
    if (!/format\(|environment\(/.test(m[2])) assert.ok(have.has(`${m[1]}|${names}`.toLowerCase()), `dependsOn names a resource in the template: ${d}`);
  } Object.values(o).forEach(walk); } };
  walk(arm.resources);
  const strip = s => s.replace(/'(?:[^'\\]|\\.)*'/g, "''");
  const decl = new Set([...r.code.Bicep.matchAll(/^(?:resource|param)\s+(\w+)/gm)].map(m => m[1]));
  for (const m of strip(r.code.Bicep).matchAll(/(?<![\w.'$])([A-Za-z_]\w*)\.(?:id|name|properties|apiVersion)\b/g)) assert.ok(decl.has(m[1]), `Bicep symbol ${m[1]} is declared`);
  const tfDecl = new Set([...r.code.Terraform.matchAll(/^resource "(\w+)" "(\w+)"/gm)].map(m => `${m[1]}.${m[2]}`));
  const tfVars = new Set([...r.code.Terraform.matchAll(/^variable "(\w+)"/gm)].map(m => m[1]));
  const tfBody = r.code.Terraform.replace(/"(?:[^"\\]|\\.)*"/g, '""');
  for (const m of tfBody.matchAll(/(?<!data\.)\b(azurerm_\w+)\.(\w+)\b/g)) assert.ok(tfDecl.has(`${m[1]}.${m[2]}`), `Terraform ref ${m[0]} is declared`);
  for (const m of tfBody.matchAll(/\bvar\.(\w+)/g)) assert.ok(tfVars.has(m[1]), `Terraform variable ${m[1]} is declared`);
  const back = FMT.map(([n, f]) => imp(n, r.code[f]));
  assert.deepEqual(back[1], back[0], 'Bicep and ARM import to the same items');
  assert.deepEqual(back[2], back[0], 'Terraform and ARM import to the same items');
  for (const s of secrets) for (const f of Object.values(r.code)) assert.ok(!f.includes(s), `secret ${s} must not be in the code`);
  return { r, arm, back: back[0], names: (type) => arm.resources.filter(x => x.type === type).map(x => x.name) };
}
const byName = (items, type, name) => items.find(i => i.type === type && i.name === name);

test('empty canvas exports valid empty templates', () => {
  const { r } = check([]);
  assert.equal(r.exported, 0);
  check([{ id: 'x', type: 'internet', name: 'internet' }]);
});

test('VNet without a valid address space is not exported, with a note, and nothing dangles', () => {
  for (const space of [undefined, '', 'not-a-cidr', '10.0.0.0/33', '999.0.0.0/16']) {
    const items = [V('v', { addressSpace: space }), S('s', 'v', '10.0.1.0/24'), { id: 'm', type: 'vm', name: 'm', subnet: 's' }, V('ok', { addressSpace: '172.16.0.0/16' })];
    const { r, arm } = check(items);
    assert.ok(!arm.resources.some(x => x.name === 'v'), `space ${space}: VNet v is absent`);
    assert.ok(r.notes.some(n => /^v: .*not exported/.test(n)), `space ${space}: note for v`);
    assert.ok(arm.resources.some(x => x.name === 'ok'), 'the valid VNet is kept');
    assert.ok(!arm.resources.some(x => x.type === 'Microsoft.Compute/virtualMachines'), 'a VM in an unexported subnet is not exported');
  }
});

test('invalid subnet prefixes are dropped; valid siblings stay and the VM in the valid subnet keeps its IP', () => {
  const bad = ['10.0.1.0/33', '300.0.0.0/24', 'abc', '', undefined, '10.0.1.0'];
  const items = [V(), S('good', 'v', '10.0.9.0/24'), ...bad.map((p, k) => S(`bad${k}`, 'v', p)), { id: 'm', type: 'vm', name: 'm', subnet: 'bad0' }, { id: 'm2', type: 'vm', name: 'm2', subnet: 'good', ip: '10.0.9.10' }];
  const { r, back } = check(items);
  const subs = back.filter(i => i.type === 'subnet');
  assert.deepEqual(subs.map(s => s.prefix), ['10.0.9.0/24']);
  assert.ok(byName(back, 'vm', 'm2') && !byName(back, 'vm', 'm'));
  assert.ok(r.notes.some(n => /bad0.*not exported/.test(n)));
});

test('subnet that names a missing NSG, route table or NAT gateway id: no dangling reference', () => {
  const items = [V(), S('s', 'v', '10.0.1.0/24', { nsg: 'nope', routeTable: 'nope2', natGateway: 'nope3' }), S('t', 'v', '10.0.2.0/24', { nsg: 'v', routeTable: 'v' })]; // t points at the wrong type
  const { arm, back } = check(items);
  const text = JSON.stringify(arm);
  assert.ok(!/networkSecurityGroups|routeTables|natGateways/.test(text));
  for (const s of back.filter(i => i.type === 'subnet')) assert.ok(!s.nsg && !s.routeTable && !s.natGateway, `${s.name} has no reference`);
});

test('duplicate item names of one type become unique, and every reference still points at the right resource', () => {
  const items = [V('v1', { name: 'vnet', addressSpace: '10.1.0.0/16' }), V('v2', { name: 'vnet', addressSpace: '10.2.0.0/16' }), V('v3', { name: 'VNET', addressSpace: '10.3.0.0/16' }),
    { id: 'n1', type: 'nsg', name: 'nsg', rules: [{ name: 'allow-a', priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'TCP', source: '*', destination: '*', ports: '1111' }] },
    { id: 'n2', type: 'nsg', name: 'nsg', rules: [{ name: 'allow-b', priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'TCP', source: '*', destination: '*', ports: '2222' }] },
    S('s1', 'v1', '10.1.1.0/24', { name: 'snet', nsg: 'n1' }), S('s2', 'v2', '10.2.1.0/24', { name: 'snet', nsg: 'n2' }), S('s3', 'v3', '10.3.1.0/24', { name: 'snet' }),
    { id: 'm1', type: 'vm', name: 'vm', subnet: 's1', ip: '10.1.1.10' }, { id: 'm2', type: 'vm', name: 'vm', subnet: 's2', ip: '10.2.1.10' }];
  const { arm, back } = check(items);
  for (const t of ['Microsoft.Network/virtualNetworks', 'Microsoft.Network/networkSecurityGroups', 'Microsoft.Compute/virtualMachines']) {
    const n = arm.resources.filter(x => x.type === t).map(x => x.name.toLowerCase());
    assert.equal(new Set(n).size, n.length, `${t} names are unique (case-insensitive)`);
  }
  const vns = back.filter(i => i.type === 'vnet');
  assert.deepEqual(vns.map(v => v.addressSpace).sort(), ['10.1.0.0/16', '10.2.0.0/16', '10.3.0.0/16']);
  const id2 = new Map(back.map(i => [i.id, i]));
  for (const [prefix, space, port] of [['10.1.1.0/24', '10.1.0.0/16', '1111'], ['10.2.1.0/24', '10.2.0.0/16', '2222'], ['10.3.1.0/24', '10.3.0.0/16', null]]) {
    const sn = back.find(i => i.type === 'subnet' && i.prefix === prefix);
    assert.equal(id2.get(sn.parent).addressSpace, space, `subnet ${prefix} is in the right VNet`);
    if (port) assert.equal(String(id2.get(sn.nsg).rules[0].ports), port, `subnet ${prefix} has the right NSG`);
    else assert.ok(!sn.nsg);
  }
  for (const [ip, space] of [['10.1.1.10', '10.1.0.0/16'], ['10.2.1.10', '10.2.0.0/16']]) {
    const m = back.find(i => i.type === 'vm' && i.ip === ip);
    assert.equal(id2.get(id2.get(m.subnet).parent).addressSpace, space, `VM ${ip} is in the right VNet`);
  }
});

test('names that collide after cleaning stay unique, and Azure name rules hold', () => {
  const items = [V(), S('s', 'v', '10.0.1.0/24'), { id: 'a', type: 'nsg', name: 'a b', rules: [] }, { id: 'b', type: 'nsg', name: 'a-b', rules: [] }, { id: 'c', type: 'nsg', name: 'a  b', rules: [] },
    { id: 'u', type: 'nsg', name: 'réseau-ñandú', rules: [] }, { id: 'x', type: 'nsg', name: '!!!', rules: [] }, { id: 'y', type: 'nsg', name: '???', rules: [] }, { id: 'e', type: 'nsg', name: '', rules: [] }];
  const { names } = check(items);
  const n = names('Microsoft.Network/networkSecurityGroups');
  assert.equal(n.length, 7);
  assert.equal(new Set(n.map(x => x.toLowerCase())).size, 7, 'unique');
  for (const x of n) assert.match(x, /^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$/, `valid NSG name: ${x}`);
});

test('a very long VNet name is cut to the Azure limit of 64 characters, and refs survive', () => {
  const long = 'v'.repeat(200);
  const items = [V('v', { name: long }), S('s', 'v', '10.0.1.0/24', { name: 's'.repeat(200) }), { id: 'm', type: 'vm', name: 'm'.repeat(200), subnet: 's' }];
  const { arm, back } = check(items);
  assert.ok(arm.resources.find(x => x.type === 'Microsoft.Network/virtualNetworks').name.length <= 64, 'VNet name <= 64');
  assert.ok(arm.resources.find(x => x.type === 'Microsoft.Network/subnets' || x.type === 'Microsoft.Network/virtualNetworks').properties.subnets[0].name.length <= 80, 'subnet name <= 80');
  assert.ok(arm.resources.find(x => x.type === 'Microsoft.Compute/virtualMachines').name.length <= 64, 'VM name <= 64');
  assert.ok(back.find(i => i.type === 'vm'));
});

test('storage, Key Vault and SQL names: Unicode and clashes still give valid unique names', () => {
  const items = [{ id: 'a', type: 'paas', name: 'Stör ñ!', kind: 'Storage' }, { id: 'b', type: 'paas', name: 'stor-', kind: 'Storage' }, { id: 'c', type: 'paas', name: 'kv_ünï', kind: 'KeyVault' }, { id: 'd', type: 'paas', name: 'KV-ün', kind: 'KeyVault' }];
  const { names } = check(items);
  const st = names('Microsoft.Storage/storageAccounts');
  assert.equal(new Set(st).size, 2);
  for (const n of st) assert.match(n, /^[a-z0-9]{3,24}$/, `storage name ${n}`);
  const kv = names('Microsoft.KeyVault/vaults');
  assert.equal(new Set(kv.map(x => x.toLowerCase())).size, 2);
  for (const n of kv) assert.match(n, /^[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]$/, `key vault name ${n}`); // Azure: starts with a letter, 3-24 characters
});

test('NSG rules: port lists, address lists and ASG names as sources', () => {
  const items = [{ id: 'g', type: 'asg', name: 'web-asg' }, { id: 'g2', type: 'asg', name: 'db-asg' },
    { id: 'n', type: 'nsg', name: 'nsg', rules: [
      { name: 'ports', priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'TCP', source: '10.0.0.0/8, 192.168.0.0/16', destination: '*', ports: '80, 443, 8000-8100' },
      { name: 'asg-src', priority: 110, direction: 'Inbound', access: 'Allow', protocol: 'TCP', source: 'web-asg', destination: 'db-asg', ports: '1433' },
      { name: 'asg-id', priority: 120, direction: 'Outbound', access: 'Deny', protocol: '*', source: 'g', destination: '*', ports: '*' }] }];
  const { arm, back, r } = check(items);
  const rules = arm.resources.find(x => x.type === 'Microsoft.Network/networkSecurityGroups').properties.securityRules;
  assert.deepEqual(rules[0].properties.destinationPortRanges, ['80', '443', '8000-8100']);
  assert.deepEqual(rules[0].properties.sourceAddressPrefixes, ['10.0.0.0/8', '192.168.0.0/16']);
  assert.equal(rules[0].properties.sourceAddressPrefix, undefined);
  assert.equal(rules[1].properties.sourceApplicationSecurityGroups.length, 1);
  assert.equal(rules[1].properties.destinationApplicationSecurityGroups.length, 1);
  assert.equal(rules[1].properties.sourceAddressPrefix, undefined, 'an ASG source is not also a literal prefix');
  const n = back.find(i => i.type === 'nsg');
  assert.equal(n.rules.length, 3);
  assert.deepEqual(String(n.rules[0].ports).split(/[\s,]+/), ['80', '443', '8000-8100']);
  const asgName = v => back.find(i => i.id === v)?.name || v;
  assert.equal(asgName(n.rules[1].source), 'web-asg');
  assert.equal(asgName(n.rules[1].destination), 'db-asg');
  assert.equal(n.rules[2].direction, 'Outbound');
  assert.equal(n.rules[2].access, 'Deny');
  assert.ok(back.filter(i => i.type === 'asg').length === 2 && r.exported >= 3);
});

test('NSG rule priorities: unique per direction and inside 100-4096 (Azure rule)', () => {
  const mk = (name, priority, direction = 'Inbound') => ({ name, priority, direction, access: 'Allow', protocol: 'TCP', source: '*', destination: '*', ports: '80' });
  const { arm } = check([{ id: 'n', type: 'nsg', name: 'nsg', rules: [mk('a', 100), mk('b', 100), mk('c', 100, 'Outbound'), mk('d', 5000), mk('e', 50)] }]);
  const rules = arm.resources[0].properties.securityRules;
  for (const dir of ['Inbound', 'Outbound']) {
    const p = rules.filter(x => x.properties.direction === dir).map(x => x.properties.priority);
    assert.equal(new Set(p).size, p.length, `${dir} priorities are unique: ${p}`);
  }
  for (const x of rules) assert.ok(x.properties.priority >= 100 && x.properties.priority <= 4096, `priority ${x.properties.priority} of ${x.name} is in 100-4096`);
});

test('route table: VirtualNetwork becomes VnetLocal and imports back as VirtualNetwork; the other hops survive', () => {
  const items = [{ id: 'r', type: 'routeTable', name: 'rt', propagateGatewayRoutes: false, routes: [
    { name: 'local', prefix: '10.9.0.0/16', nextHopType: 'VirtualNetwork' }, { name: 'nva', prefix: '0.0.0.0/0', nextHopType: 'VirtualAppliance', nextHopIp: '10.0.0.4' },
    { name: 'drop', prefix: '10.8.0.0/16', nextHopType: 'None' }, { name: 'net', prefix: '1.2.3.0/24', nextHopType: 'Internet' }, { name: 'gw', prefix: '10.7.0.0/16', nextHopType: 'VirtualNetworkGateway' }] }];
  const { arm, back } = check(items);
  const routes = arm.resources[0].properties.routes;
  assert.equal(routes.find(x => x.name === 'local').properties.nextHopType, 'VnetLocal');
  assert.ok(!JSON.stringify(arm).includes('"VirtualNetwork"'), 'VirtualNetwork is not a valid ARM next hop type');
  assert.equal(arm.resources[0].properties.disableBgpRoutePropagation, true);
  const rt = back.find(i => i.type === 'routeTable');
  assert.deepEqual(rt.routes.map(x => [x.name, x.prefix, x.nextHopType]), [['local', '10.9.0.0/16', 'VirtualNetwork'], ['nva', '0.0.0.0/0', 'VirtualAppliance'], ['drop', '10.8.0.0/16', 'None'], ['net', '1.2.3.0/24', 'Internet'], ['gw', '10.7.0.0/16', 'VirtualNetworkGateway']]);
  assert.equal(rt.routes[1].nextHopIp, '10.0.0.4');
  assert.equal(rt.propagateGatewayRoutes, false);
});

test('route with VirtualAppliance and no valid next hop IP is not exported as an appliance route with no address', () => {
  const { arm, r } = check([{ id: 'r', type: 'routeTable', name: 'rt', routes: [{ name: 'bad', prefix: '0.0.0.0/0', nextHopType: 'VirtualAppliance', nextHopIp: 'not-an-ip' }] }]);
  const routes = arm.resources[0].properties.routes;
  const kept = routes.filter(x => x.properties.nextHopType === 'VirtualAppliance' && !x.properties.nextHopIpAddress);
  assert.equal(kept.length, 0, 'Azure rejects a VirtualAppliance route without an IP address');
  if (!routes.length) assert.ok(r.notes.length, 'a note says the route was dropped');
});

test('VM IP outside its subnet, or a reserved address, falls back to Dynamic', () => {
  const cases = ['192.168.1.5', '10.0.1.0', '10.0.1.1', '10.0.1.2', '10.0.1.3', '10.0.1.255', 'garbage', '10.0.1.300'];
  const items = [V(), S('s', 'v', '10.0.1.0/24'), ...cases.map((ip, k) => ({ id: `m${k}`, type: 'vm', name: `m${k}`, subnet: 's', ip })), { id: 'ok', type: 'vm', name: 'okvm', subnet: 's', ip: '10.0.1.4' }];
  const { arm } = check(items);
  for (const nic of arm.resources.filter(x => x.type === 'Microsoft.Network/networkInterfaces')) {
    const c = nic.properties.ipConfigurations[0].properties, name = nic.name.replace('-nic', '');
    if (name === 'okvm') { assert.equal(c.privateIPAllocationMethod, 'Static'); assert.equal(c.privateIPAddress, '10.0.1.4'); } // first usable address in Azure
    else { assert.equal(c.privateIPAllocationMethod, 'Dynamic', `${name} (${cases[+name.slice(1)]})`); assert.equal(c.privateIPAddress, undefined); }
  }
});

test('public load balancer with backends in two VNets', () => {
  const items = [V('v1', { addressSpace: '10.1.0.0/16' }), V('v2', { addressSpace: '10.2.0.0/16' }), S('s1', 'v1', '10.1.1.0/24'), S('s2', 'v2', '10.2.1.0/24'),
    { id: 'a', type: 'vm', name: 'a', subnet: 's1', ip: '10.1.1.10' }, { id: 'b', type: 'vm', name: 'b', subnet: 's2', ip: '10.2.1.10' },
    { id: 'lb', type: 'lb', name: 'lb', kind: 'Public', backends: ['a', 'b'], rules: [{ name: 'http', protocol: 'TCP', frontendPort: 80, backendPort: 8080, probePort: 8081 }] }];
  const { arm, back } = check(items);
  const lb = arm.resources.find(x => x.type === 'Microsoft.Network/loadBalancers');
  const addrs = lb.properties.backendAddressPools[0].properties.loadBalancerBackendAddresses;
  assert.deepEqual(addrs.map(x => x.properties.ipAddress), ['10.1.1.10', '10.2.1.10']);
  assert.notEqual(addrs[0].properties.virtualNetwork.id, addrs[1].properties.virtualNetwork.id);
  assert.equal(lb.dependsOn.filter(d => /virtualNetworks/.test(d)).length, 2, 'depends on both VNets');
  const l = back.find(i => i.type === 'lb');
  assert.deepEqual(l.backends.map(id => back.find(i => i.id === id).ip).sort(), ['10.1.1.10', '10.2.1.10']);
  assert.deepEqual([l.rules[0].frontendPort, l.rules[0].backendPort, l.rules[0].probePort].map(Number), [80, 8080, 8081]);
});

test('App Gateway: path rules on one listener and a basic rule on another', () => {
  const items = [V(), S('gw', 'v', '10.0.5.0/24'), { id: 'vm1', type: 'vm', name: 'web1', subnet: 'gw', ip: '10.0.5.10' }, { id: 'vm2', type: 'vm', name: 'web2', subnet: 'gw', ip: '10.0.5.11' },
    { id: 'g', type: 'appgw', name: 'agw', subnet: 'gw', sku: 'Standard_v2', publicIp: 'x',
      listeners: [{ name: 'lst-a', port: 80, protocol: 'HTTP', host: '' }, { name: 'lst-b', port: 8080, protocol: 'HTTP', host: '' }],
      rules: [{ name: 'default-a', priority: 100, listener: 'lst-a', path: '/*', backends: 'web1', backendPort: 80 }, { name: 'images', priority: 100, listener: 'lst-a', path: '/images/*', backends: 'web2', backendPort: 8081 },
        { name: 'api', priority: 100, listener: 'lst-b', path: '', backends: 'web1,web2', backendPort: 9000 }] }];
  const { arm, back } = check(items);
  const g = arm.resources.find(x => x.type === 'Microsoft.Network/applicationGateways').properties;
  const routing = g.requestRoutingRules.map(x => x.properties);
  assert.equal(routing.filter(x => x.ruleType === 'PathBasedRouting').length, 1);
  assert.equal(routing.filter(x => x.ruleType === 'Basic').length, 1);
  const p = routing.map(x => x.priority);
  assert.equal(new Set(p).size, p.length, `routing rule priorities are unique in Application Gateway v2: ${p}`);
  assert.equal(g.urlPathMaps.length, 1);
  assert.deepEqual(g.urlPathMaps[0].properties.pathRules[0].properties.paths, ['/images/*']);
  const names = [g.httpListeners, g.backendAddressPools, g.requestRoutingRules, g.backendHttpSettingsCollection].map(a => a.map(x => x.name));
  for (const n of names) assert.equal(new Set(n).size, n.length, `unique child names: ${n}`);
  const ag = back.find(i => i.type === 'appgw');
  assert.equal(ag.listeners.length, 2);
  assert.ok(ag.rules.some(r => r.path === '/images/*' && Number(r.backendPort) === 8081), 'path rule survives');
  assert.ok(ag.rules.some(r => Number(r.backendPort) === 9000), 'basic rule survives');
});

test('firewall policy: clashing priorities across kinds get unique collection priorities and a note', () => {
  const items = [V(), S('AzureFirewallSubnet', 'v', '10.0.0.0/26'), { id: 'fw', type: 'firewall', name: 'fw', subnet: 'AzureFirewallSubnet', publicIp: 'x', policy: 'p' },
    { id: 'p', type: 'firewallPolicy', name: 'pol', idps: 'Off',
      dnatRules: [{ name: 'dn', priority: 200, protocol: 'TCP', source: '*', port: 443, translatedAddress: '10.0.1.4', translatedPort: 443 }],
      networkRules: [{ name: 'n1', priority: 200, action: 'Allow', protocol: 'TCP', source: '*', destination: '10.0.1.0/24', ports: '22' }, { name: 'n2', priority: 200, action: 'Deny', protocol: 'UDP', source: '*', destination: '*', ports: '53' }],
      appRules: [{ name: 'a1', priority: 200, action: 'Allow', source: '*', fqdns: 'example.com', protocols: 'Http:80,Https:443' }] }];
  const { arm, r, back } = check(items);
  const grp = arm.resources.find(x => x.type === 'Microsoft.Network/firewallPolicies/ruleCollectionGroups');
  const pri = grp.properties.ruleCollections.map(c => c.priority);
  assert.equal(pri.length, 4);
  assert.equal(new Set(pri).size, 4, `collection priorities are unique: ${pri}`);
  const nm = grp.properties.ruleCollections.map(c => c.name);
  assert.equal(new Set(nm).size, 4, 'collection names are unique');
  assert.ok(r.notes.some(n => /priority/.test(n) && /pol/.test(n)), 'a note says collections moved');
  const pol = back.find(i => i.type === 'firewallPolicy');
  assert.equal(pol.networkRules.length, 2);
  assert.equal(pol.appRules.length, 1);
  assert.equal(pol.dnatRules.length, 1);
  assert.deepEqual(pol.networkRules.map(x => x.action).sort(), ['Allow', 'Deny']);
});

test('firewall policy rules with priority below 100 or above 65000 stay inside Azure limits', () => {
  const items = [{ id: 'p', type: 'firewallPolicy', name: 'pol', idps: 'Off', networkRules: [{ name: 'lo', priority: 1, action: 'Allow', protocol: 'TCP', source: '*', destination: '*', ports: '1' }, { name: 'hi', priority: 99999, action: 'Allow', protocol: 'TCP', source: '*', destination: '*', ports: '2' }] }];
  const { arm } = check(items);
  for (const c of arm.resources.find(x => x.type.endsWith('ruleCollectionGroups')).properties.ruleCollections) assert.ok(c.priority >= 100 && c.priority <= 65000, `priority ${c.priority}`);
});

test('WAF policy used by both Front Door and an App Gateway: the App Gateway does not reference the Front Door policy', () => {
  const items = [V(), S('gw', 'v', '10.0.5.0/24'), { id: 'w', type: 'wafPolicy', name: 'waf', mode: 'Prevention', managedRules: true, customRules: [] },
    { id: 'f', type: 'frontDoor', name: 'fd', sku: 'Premium', fqdn: 'fd.azurefd.net', wafPolicy: 'w', origins: [{ target: 'app.contoso.com', group: 'g1', priority: 1, weight: 100, enabled: true }], routes: [{ host: '*', path: '/*', group: 'g1', forwardingProtocol: 'HTTPS' }] },
    { id: 'g', type: 'appgw', name: 'agw', subnet: 'gw', sku: 'WAF_v2', publicIp: 'x', wafPolicy: 'w', listeners: [{ name: 'l', port: 80, protocol: 'HTTP' }], rules: [{ name: 'r', priority: 100, listener: 'l', path: '', backends: '10.0.5.9', backendPort: 80 }] }];
  const { arm, r } = check(items);
  const types = arm.resources.map(x => x.type);
  assert.equal(types.filter(t => /WebApplicationFirewallPolicies/i.test(t)).length, 1, 'one WAF policy resource, of the Front Door kind');
  const agw = arm.resources.find(x => x.type === 'Microsoft.Network/applicationGateways');
  assert.ok(!/FrontDoorWebApplicationFirewallPolicies/.test(JSON.stringify(agw)), 'the gateway does not point at a Front Door policy');
  assert.equal(agw.properties.sku.name, 'Standard_v2', 'without its own policy the gateway falls back to Standard_v2');
  assert.ok(r.notes.some(n => /agw/.test(n) && /WAF/.test(n)), 'a note explains the fallback');
});

test('peering with one VNet missing or not exported is skipped with a note', () => {
  for (const to of ['ghost', 'bad']) {
    const items = [V('a'), V('bad', { addressSpace: 'x' }), { id: 'p', type: 'peering', name: 'peer-ab', from: 'a', to }];
    const { arm, r } = check(items);
    assert.ok(!arm.resources.some(x => /peerings/i.test(x.type)), `no peering to ${to}`);
    assert.ok(r.notes.some(n => /peer-ab/.test(n)));
  }
  const { arm, back } = check([V('a', { addressSpace: '10.1.0.0/16' }), V('b', { addressSpace: '10.2.0.0/16' }), { id: 'p', type: 'peering', name: 'peer-ab', from: 'a', to: 'b', allowForwardedTraffic: true }]);
  assert.equal(arm.resources.filter(x => /peerings/i.test(x.type)).length, 2, 'both directions');
  assert.equal(back.filter(i => i.type === 'peering').length, 1);
});

test('on-prem site without a public IP referenced by a VPN connection: skipped with a note; the shared key never appears', () => {
  const KEY = 'S3cr3t-PSK-from-canvas!', KEY2 = 'Another-Secret-Key-99';
  const items = [V(), S('GatewaySubnet', 'v', '10.0.255.0/27'), { id: 'g', type: 'vpnGateway', name: 'vgw', subnet: 'GatewaySubnet', sku: 'VpnGw1', gatewayType: 'RouteBased' },
    { id: 'o1', type: 'onprem', name: 'hq', addressSpace: '192.168.0.0/16', publicIp: '', vpnSharedKey: KEY }, { id: 'o2', type: 'onprem', name: 'branch', addressSpace: '172.20.0.0/16', publicIp: '203.0.113.9', vpnSharedKey: KEY2 },
    { id: 'c1', type: 'vpnConnection', name: 'to-hq', gateway: 'g', site: 'o1', sharedKey: KEY }, { id: 'c2', type: 'vpnConnection', name: 'to-branch', gateway: 'g', site: 'o2', sharedKey: KEY2, ipsecPolicy: 'AES256-SHA256-DH14' }];
  const { arm, r, back } = check(items, [KEY, KEY2]);
  const conns = arm.resources.filter(x => x.type === 'Microsoft.Network/connections');
  assert.equal(conns.length, 1);
  assert.equal(arm.resources.filter(x => x.type === 'Microsoft.Network/localNetworkGateways').length, 1);
  assert.match(conns[0].properties.sharedKey, /^\[parameters\(/);
  assert.ok(r.notes.some(n => /hq/.test(n)));
  assert.equal(back.filter(i => i.type === 'vpnConnection').length, 1);
  assert.equal(back.find(i => i.type === 'onprem').name, 'branch');
});

test('SQL admin password text from the canvas never appears in any output', () => {
  const PW = 'P@ssw0rd-From-Canvas-123';
  const { arm } = check([{ id: 's', type: 'paas', name: 'sql1', kind: 'SQL', adminPassword: PW, password: PW, sqlAdminPassword: PW, fqdn: `sql1.database.windows.net` }], [PW]);
  assert.match(JSON.stringify(arm.parameters.sqlAdminPassword), /securestring/);
});

test('Traffic Manager Performance method and endpoint regions', () => {
  const items = [{ id: 't', type: 'trafficManager', name: 'tm', fqdn: 'tm1.trafficmanager.net', method: 'Performance',
    endpoints: [{ target: 'a.contoso.com', priority: 1, weight: 1, region: 'westeurope', enabled: true }, { target: 'b.contoso.com', priority: 2, weight: 1, region: '', enabled: true }, { target: 'c.contoso.com', priority: 3, weight: 1, region: 'eastus', enabled: false }] }];
  const { arm, back } = check(items);
  const p = arm.resources[0].properties;
  assert.equal(p.trafficRoutingMethod, 'Performance');
  for (const e of p.endpoints) assert.ok(e.properties.endpointLocation, 'Performance routing needs an endpoint location on every external endpoint');
  assert.equal(p.endpoints[0].properties.endpointLocation, 'westeurope');
  assert.equal(p.endpoints[2].properties.endpointStatus, 'Disabled');
  const t = back.find(i => i.type === 'trafficManager');
  assert.equal(t.method, 'Performance');
  assert.deepEqual(t.endpoints.map(e => e.target), ['a.contoso.com', 'b.contoso.com', 'c.contoso.com']);
  assert.equal(t.endpoints[0].region, 'westeurope');
});

test('VNets in two regions: one template location, and a note names the moved VNet', () => {
  const items = [V('a', { region: 'westeurope', addressSpace: '10.1.0.0/16' }), V('b', { region: 'eastus', addressSpace: '10.2.0.0/16' })];
  const { arm, r } = check(items);
  assert.ok(arm.resources.every(x => x.location === 'westeurope'), 'all in the first VNet region');
  assert.ok(r.notes.some(n => /^b: /.test(n) && /eastus/.test(n)), 'a note for b');
  assert.ok(!r.notes.some(n => /^a: .*moves/.test(n)));
  const o = X.exportTopology({ items }, { location: 'uksouth', rg: 'my-rg' });
  assert.ok(JSON.parse(o.code.ARM).resources.every(x => x.location === 'uksouth'));
  assert.ok(o.notes.filter(n => /moves from/.test(n)).length === 2, 'both regions differ from the given location');
});

test('exporting twice gives the same code and does not change the canvas', () => {
  const items = [V(), S('s', 'v', '10.0.1.0/24'), { id: 'm', type: 'vm', name: 'm', subnet: 's', publicIp: 'x' }];
  const before = JSON.stringify(items);
  const a = X.exportTopology({ items }), b = X.exportTopology({ items });
  assert.deepEqual(a.code, b.code);
  assert.equal(JSON.stringify(items), before);
});

test('missing or null item fields do not throw', () => {
  const items = [V(), S('s', 'v', '10.0.1.0/24'), { id: 'm', type: 'vm', name: null, subnet: 's', asgs: null, nsg: null }, { id: 'n', type: 'nsg', name: undefined, rules: null }, { id: 'r', type: 'routeTable', routes: 'x' },
    { id: 'l', type: 'lb', name: 'lb', kind: 'Public', backends: null, rules: null }, { id: 'g', type: 'appgw', name: 'g', subnet: 's', listeners: null, rules: null }, { id: 'f', type: 'firewallPolicy', name: 'p', dnatRules: null },
    { id: 't', type: 'trafficManager', name: 't', endpoints: null }, { id: 'fd', type: 'frontDoor', name: 'fd', routes: null, origins: null }, null].filter(x => x !== null);
  check(items);
  assert.doesNotThrow(() => X.exportTopology({}));
  assert.doesNotThrow(() => X.exportTopology({ items: [] }, {}));
});
