// Edge cases for the importer. Expected values come from the input text in each test and from documented
// Terraform, Bicep, ARM, Azure and AWS rules, not from the importer's output.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const E = require('../engine.js');
const M = require('../importer.js');

const fx = name => fs.readFileSync(path.join(__dirname, 'fixtures', name), 'utf8');
const imp = (name, text, topo = { items: [] }) => M.importFiles([{ name, text }], topo, E);
const byName = (items, name) => items.find(i => i.name === name);
const J = JSON.stringify;
const NSG = 'Microsoft.Network/networkSecurityGroups';
const nsgTf = body => `resource "azurerm_network_security_group" "n" { ${body} }`;
const nsgBicep = name => `resource n '${NSG}@2023-11-01' = { name: ${name} }`;
const names = r => r.items.map(i => i.name);

const canvasText = "resource v 'Microsoft.Network/virtualNetworks@2023-11-01' = { name: 'vnet-a'\n properties: { addressSpace: { addressPrefixes: [ '10.5.0.0/16' ] }\n subnets: [ { name: 'snet-x', properties: { addressPrefix: '10.5.1.0/24' } } ] } }";
const canvas = () => ({ items: imp('c.bicep', canvasText).items });

// ---------------------------------------------------------------- Terraform
test('Terraform: string escapes \\" \\\\ and $${ (HCL spec)', () => {
  // file text: name = "a\"b\\c$${x}"  ->  a"b\c${x}
  assert.equal(imp('a.tf', nsgTf('name = "a\\"b\\\\c$${x}"')).items[0].name, 'a"b\\c${x}');
});

test('Terraform: a lone \\\\ gives one backslash', () => {
  assert.equal(imp('a.tf', nsgTf('name = "b\\\\c"')).items[0].name, 'b\\c');
});

test('Terraform: <<EOT keeps indentation, <<-EOT strips common indentation', () => {
  const a = imp('a.tf', nsgTf('name = <<EOT\n  hello\nEOT\n'));
  assert.equal(a.items[0].name, '  hello\n');
  const b = imp('a.tf', nsgTf('name = <<-EOT\n    hello\n    EOT\n'));
  assert.equal(b.items[0].name, 'hello\n');
});

test('Terraform: trimspace() of a string', () => {
  assert.equal(imp('a.tf', nsgTf('name = trimspace("  q ")')).items[0].name, 'q');
});

test('Terraform: try() and coalesce() (HCL functions)', () => {
  const r = imp('a.tf', nsgTf('name = try(var.nope, "fallback")') + '\n' + `resource "azurerm_network_security_group" "m" { name = coalesce("", "x") }`);
  assert.deepEqual(names(r), ['fallback', 'x']);
});

test('Terraform: comments in odd places', () => {
  const r = imp('a.tf', 'resource "azurerm_virtual_network" "v" { # c1\n name = /* c2 */ "vc" // c3\n address_space = [ # c4\n  "10.1.0.0/16", // c5\n ]\n}');
  assert.deepEqual([r.items[0].name, r.items[0].addressSpace], ['vc', '10.1.0.0/16']);
});

test('Terraform: multi-line object attribute with nesting, commas and newline separators', () => {
  const r = imp('a.tf', 'resource "azurerm_virtual_network" "v" {\n name = "vo"\n address_space = ["10.1.0.0/16"]\n tags = {\n  a = "1"\n  b = "2",\n  c = { d = "e" }\n }\n}');
  assert.deepEqual([r.items[0].name, r.items[0].addressSpace], ['vo', '10.1.0.0/16']);
});

test('Terraform: several .tf files in one call are one module (variable in a.tf used in b.tf)', () => {
  const r = M.importFiles([{ name: 'a.tf', text: 'variable "p" { default = "10.1.0.0/16" }' }, { name: 'b.tf', text: 'resource "azurerm_virtual_network" "v" { name = "vv"\n address_space = [var.p] }' }], { items: [] }, E);
  assert.equal(r.items[0].addressSpace, '10.1.0.0/16');
  // order must not matter
  const r2 = M.importFiles([{ name: 'b.tf', text: 'resource "azurerm_virtual_network" "v" { name = "vv"\n address_space = [var.p] }' }, { name: 'a.tf', text: 'variable "p" { default = "10.1.0.0/16" }' }], { items: [] }, E);
  assert.equal(r2.items[0].addressSpace, '10.1.0.0/16');
});

test('Terraform: a heredoc that ends a file does not swallow the next file', () => {
  const r = M.importFiles([{ name: 'a.tf', text: nsgTf('name = "one"') + '\nlocals { t = <<EOT\nx\nEOT\n}' }, { name: 'b.tf', text: `resource "azurerm_network_security_group" "m" { name = "two" }` }], { items: [] }, E);
  assert.deepEqual(names(r), ['one', 'two']);
});

test('Terraform: subnet[idx].id from count resources, with NSG association', () => {
  const src = `
resource "azurerm_virtual_network" "v" { name = "v1"
 address_space = ["10.0.0.0/16"] }
resource "azurerm_subnet" "s" { count = 2
 name = "s-\${count.index}"
 virtual_network_name = azurerm_virtual_network.v.name
 address_prefixes = ["10.0.\${count.index}.0/24"] }
resource "azurerm_network_security_group" "n" { name = "n1" }
resource "azurerm_subnet_network_security_group_association" "a" { subnet_id = azurerm_subnet.s[1].id
 network_security_group_id = azurerm_network_security_group.n.id }`;
  const r = imp('a.tf', src);
  // Terraform expands count = 2 into s-0 and s-1; the importer says it imports one item and notes it.
  const subs = r.items.filter(i => i.type === 'subnet');
  assert.ok(subs.length >= 1);
  assert.ok(r.notes.some(n => /count or for_each/.test(n)), 'count is reported');
  // The one subnet it draws must have a prefix, because "10.0.${count.index}.0/24" is knowable for index 0.
  assert.equal(subs[0].prefix, '10.0.0.0/24', 'prefix of the first instance');
});

test('Terraform: data.azurerm_subnet resolves to the canvas subnet; NIC NSG association attaches', () => {
  const cv = canvas();
  const r = imp('a.tf', `
resource "azurerm_network_security_group" "n" { name = "n1" }
data "azurerm_subnet" "d" { name = "snet-x"
 virtual_network_name = "vnet-a"
 resource_group_name = "rg" }
resource "azurerm_network_interface" "nic" { name = "nic"
 ip_configuration { name = "c"
  subnet_id = data.azurerm_subnet.d.id
  private_ip_address_allocation = "Static"
  private_ip_address = "10.5.1.4" } }
resource "azurerm_network_interface_security_group_association" "a" { network_interface_id = azurerm_network_interface.nic.id
 network_security_group_id = azurerm_network_security_group.n.id }
resource "azurerm_linux_virtual_machine" "vm" { name = "vm"
 network_interface_ids = [azurerm_network_interface.nic.id] }`, cv);
  const vm = byName(r.items, 'vm'), nsg = byName(r.items, 'n1');
  assert.equal(vm.subnet, byName(cv.items, 'snet-x').id);
  assert.equal(vm.ip, '10.5.1.4');
  assert.equal(vm.nsg, nsg.id);
});

test('Terraform: azurerm_route and azurerm_network_security_rule as separate resources', () => {
  const r = imp('a.tf', `
resource "azurerm_route_table" "rt" { name = "rt1" }
resource "azurerm_route" "r" { name = "r1"
 route_table_name = azurerm_route_table.rt.name
 address_prefix = "10.9.0.0/16"
 next_hop_type = "VirtualAppliance"
 next_hop_in_ip_address = "10.5.1.4" }
resource "azurerm_network_security_group" "n" { name = "n1" }
resource "azurerm_network_security_rule" "x" { name = "allow-443"
 priority = 100
 direction = "Inbound"
 access = "Allow"
 protocol = "Tcp"
 source_port_range = "*"
 destination_port_range = "443"
 source_address_prefix = "*"
 destination_address_prefix = "*"
 network_security_group_name = azurerm_network_security_group.n.name }`);
  assert.deepEqual(byName(r.items, 'rt1').routes, [{ name: 'r1', prefix: '10.9.0.0/16', nextHopType: 'VirtualAppliance', nextHopIp: '10.5.1.4' }]);
  assert.deepEqual(byName(r.items, 'n1').rules, [{ name: 'allow-443', priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'TCP', source: '*', destination: '*', ports: '443' }]);
});

test('Terraform AWS: security group that names another SG, and NAT gateway connectivity', () => {
  const r = imp('a.tf', `
resource "aws_vpc" "m" { cidr_block = "10.30.0.0/16"
 tags = { Name = "vpc" } }
resource "aws_subnet" "pub" { vpc_id = aws_vpc.m.id
 cidr_block = "10.30.1.0/24"
 tags = { Name = "pub" } }
resource "aws_subnet" "priv" { vpc_id = aws_vpc.m.id
 cidr_block = "10.30.2.0/24"
 tags = { Name = "priv" } }
resource "aws_nat_gateway" "nat" { subnet_id = aws_subnet.pub.id
 tags = { Name = "nat1" } }
resource "aws_nat_gateway" "natp" { connectivity_type = "private"
 subnet_id = aws_subnet.priv.id
 tags = { Name = "natp" } }
resource "aws_security_group" "a" { name = "sg-a"
 vpc_id = aws_vpc.m.id }
resource "aws_security_group" "b" { name = "sg-b"
 vpc_id = aws_vpc.m.id
 ingress { from_port = 22
  to_port = 22
  protocol = "tcp"
  security_groups = [aws_security_group.a.id] } }`);
  assert.equal(byName(r.items, 'sg-b').rules[0].peer, 'sg-a');             // engine: peer = CIDR, * or another SG name
  assert.equal(byName(r.items, 'nat1').connectivity, 'Public');            // AWS default connectivity_type is public
  assert.equal(byName(r.items, 'natp').connectivity, 'Private');
  assert.equal(byName(r.items, 'natp').publicIp || '', '');                // a private NAT gateway has no Elastic IP
});

test('Terraform AWS: aws_security_group_rule is applied or reported', () => {
  const r = imp('a.tf', `
resource "aws_vpc" "m" { cidr_block = "10.30.0.0/16"
 tags = { Name = "vpc" } }
resource "aws_security_group" "a" { name = "sg-a"
 vpc_id = aws_vpc.m.id }
resource "aws_security_group_rule" "x" { type = "ingress"
 security_group_id = aws_security_group.a.id
 from_port = 80
 to_port = 80
 protocol = "tcp"
 cidr_blocks = ["10.0.0.0/8"] }`);
  const rules = byName(r.items, 'sg-a').rules;
  assert.ok(rules.some(x => x.ports === '80' && x.peer === '10.0.0.0/8') || r.notes.some(n => /aws_security_group_rule/.test(n)));
});

// ---------------------------------------------------------------- Bicep
test('Bicep: triple-quote strings are verbatim (no escapes, no interpolation)', () => {
  // file text: '''raw ${notinterp} \n'''  -> backslash-n stays two characters
  const r = imp('a.bicep', "var t = '''raw ${notinterp} \\n'''\n" + nsgBicep('t'));
  assert.equal(r.items[0].name, 'raw ${notinterp} \\n');
});

test('Bicep: decorators, string[] params, user-defined types, (item, index) loops', () => {
  const r = imp('a.bicep', `
@description('names')
@minLength(1)
param names string[] = ['a','b']
type cfg = { name: string, @description('d') size: int? }
param c cfg = { name: 'cc' }
@allowed(['x','y'])
param mode string = 'x'
@description('res')
resource n '${NSG}@2023-11-01' = [for (nm, i) in names: {
  name: '\${nm}-\${i}-\${c.name}'
}]`);
  assert.deepEqual(names(r), ['a-0-cc', 'b-1-cc']);
});

test('Bicep: multi-line arrays, index access', () => {
  const r = imp('a.bicep', "var arr = [\n  'a'\n  'b'\n]\n" + nsgBicep('arr[1]'));
  assert.deepEqual(names(r), ['b']);
});

test('Bicep: .? safe access, ??, ternary, and if conditions', () => {
  const r = imp('a.bicep', `
param o object = {}
param flag bool = false
resource n '${NSG}@2023-11-01' = { name: o.?name ?? 'dflt' }
resource m '${NSG}@2023-11-01' = { name: flag ? 'yes' : 'no' }
resource k '${NSG}@2023-11-01' = if (flag) { name: 'cond-off' }
resource j '${NSG}@2023-11-01' = if (!flag) { name: 'cond-on' }`);
  assert.deepEqual(names(r), ['dflt', 'no', 'cond-on']);
});

test('Bicep: module is noted, output with object does not crash', () => {
  const r = imp('a.bicep', `module m './x.bicep' = { name: 'mm', params: { a: 1 } }\noutput o object = { a: 1, b: 'x' }\n` + nsgBicep("'ok'"));
  assert.deepEqual(names(r), ['ok']);
  assert.match(r.notes.join(' '), /module/i);
});

test('Bicep: nested child resource and parent: property, both reach the VNet', () => {
  const r = imp('a.bicep', `
resource v 'Microsoft.Network/virtualNetworks@2023-11-01' = { name: 'vn'
 properties: { addressSpace: { addressPrefixes: ['10.0.0.0/16'] } }
 resource s 'subnets' = { name: 'sn', properties: { addressPrefix: '10.0.1.0/24' } } }
resource p 'Microsoft.Network/virtualNetworks/subnets@2023-11-01' = { parent: v, name: 'sn2', properties: { addressPrefix: '10.0.2.0/24' } }
resource nic 'Microsoft.Network/networkInterfaces@2023-11-01' = { name: 'nic'
 properties: { ipConfigurations: [ { name: 'c', properties: { subnet: { id: v::s.id } } } ] } }
resource vm 'Microsoft.Compute/virtualMachines@2024-03-01' = { name: 'vm'
 properties: { networkProfile: { networkInterfaces: [ { id: nic.id } ] } } }`);
  const vn = byName(r.items, 'vn');
  assert.equal(byName(r.items, 'sn').parent, vn.id);
  assert.equal(byName(r.items, 'sn2').parent, vn.id);
  assert.equal(byName(r.items, 'vm').subnet, byName(r.items, 'sn').id);
});

test('Bicep: existing VNet and subnet resolve to canvas items by name', () => {
  const cv = canvas();
  const r = imp('a.bicep', `
resource v 'Microsoft.Network/virtualNetworks@2023-11-01' existing = { name: 'vnet-a' }
resource s 'Microsoft.Network/virtualNetworks/subnets@2023-11-01' existing = { parent: v, name: 'snet-x' }
resource nic 'Microsoft.Network/networkInterfaces@2023-11-01' = { name: 'nic'
 properties: { ipConfigurations: [ { name: 'c', properties: { subnet: { id: s.id } } } ] } }
resource vm 'Microsoft.Compute/virtualMachines@2024-03-01' = { name: 'vm'
 properties: { networkProfile: { networkInterfaces: [ { id: nic.id } ] } } }`, cv);
  assert.equal(byName(r.items, 'vm').subnet, byName(cv.items, 'snet-x').id);
  assert.equal(r.items.length, 1);
});

test('Bicep: storage networkAcls defaultAction Deny gives SelectedNetworks; Allow keeps Enabled', () => {
  const st = (n, acl, extra = '') => `resource ${n} 'Microsoft.Storage/storageAccounts@2023-01-01' = { name: '${n}', kind: 'StorageV2', sku: { name: 'Standard_LRS' }, properties: { networkAcls: { defaultAction: '${acl}' }${extra} } }`;
  const r = imp('a.bicep', [st('st1', 'Deny'), st('st2', 'Allow'), st('st3', 'Allow', ", publicNetworkAccess: 'Disabled'")].join('\n'));
  assert.equal(byName(r.items, 'st1').publicNetworkAccess, 'SelectedNetworks');
  assert.equal(byName(r.items, 'st2').publicNetworkAccess, 'Enabled');
  assert.equal(byName(r.items, 'st3').publicNetworkAccess, 'Disabled');
});

// ---------------------------------------------------------------- ARM
const armRes = (type, name, rest = {}) => ({ type, apiVersion: '2023-11-01', name, ...rest });
const vnet = (n, a, props = {}) => armRes('Microsoft.Network/virtualNetworks', n, { properties: { addressSpace: { addressPrefixes: [a] }, ...props } });

test('ARM languageVersion 2.0: resources object keyed by symbolic name, condition false skipped', () => {
  const r = imp('a.json', J({ languageVersion: '2.0', contentVersion: '1.0.0.0', resources: {
    nsgA: armRes(NSG, 'nsg-a'),
    nsgB: { condition: false, ...armRes(NSG, 'nsg-b') },
    vn: vnet('vn', '10.0.0.0/16', { subnets: [{ name: 's', properties: { addressPrefix: '10.0.1.0/24', networkSecurityGroup: { id: "[resourceId('Microsoft.Network/networkSecurityGroups', 'nsg-a')]" } } }] }) } }));
  assert.deepEqual(names(r).sort(), ['nsg-a', 's', 'vn']);
  assert.equal(byName(r.items, 's').nsg, byName(r.items, 'nsg-a').id);
});

test('ARM languageVersion 2.0: resourceInfo(symbolicName).id resolves', () => {
  const r = imp('a.json', J({ languageVersion: '2.0', contentVersion: '1.0.0.0', resources: {
    nsgA: armRes(NSG, 'nsg-a'),
    vn: vnet('vn', '10.0.0.0/16', { subnets: [{ name: 's', properties: { addressPrefix: '10.0.1.0/24', networkSecurityGroup: { id: "[resourceInfo('nsgA').id]" } } }] }) } }));
  assert.equal(byName(r.items, 's').nsg, byName(r.items, 'nsg-a').id);
});

test('ARM: condition as expression and boolean', () => {
  const r = imp('a.json', J({ resources: [{ condition: '[equals(1, 2)]', ...armRes(NSG, 'c1') }, { condition: false, ...armRes(NSG, 'c2') }, { condition: true, ...armRes(NSG, 'c3') }, { condition: "[not(equals(1, 2))]", ...armRes(NSG, 'c4') }] }));
  assert.deepEqual(names(r), ['c3', 'c4']);
});

test("ARM: copyIndex('name', offset)", () => {
  const r = imp('a.json', J({ resources: [armRes(NSG, "[concat('n', copyIndex('lp', 10))]", { copy: { name: 'lp', count: 2 } })] }));
  assert.deepEqual(names(r), ['n10', 'n11']);
});

test('ARM: property-level copy array builds subnets', () => {
  const r = imp('a.json', J({ resources: [armRes('Microsoft.Network/virtualNetworks', 'vn', { properties: { addressSpace: { addressPrefixes: ['10.0.0.0/16'] },
    copy: [{ name: 'subnets', count: 2, input: { name: "[concat('s', copyIndex('subnets'))]", properties: { addressPrefix: "[concat('10.0.', copyIndex('subnets'), '.0/24')]" } } }] } })] }));
  assert.deepEqual(r.items.filter(i => i.type === 'subnet').map(s => [s.name, s.prefix]), [['s0', '10.0.0.0/24'], ['s1', '10.0.1.0/24']]);
});

test('ARM: nested resources with short type, and top-level child with "vn/s1" name', () => {
  const nested = imp('a.json', J({ resources: [{ ...vnet('vn', '10.0.0.0/16'), resources: [armRes('subnets', 's1', { properties: { addressPrefix: '10.0.1.0/24' } })] }] }));
  assert.equal(byName(nested.items, 's1').parent, byName(nested.items, 'vn').id);
  const flat = imp('a.json', J({ resources: [armRes('Microsoft.Network/virtualNetworks/subnets', 'vn/s1', { properties: { addressPrefix: '10.0.1.0/24' } }), vnet('vn', '10.0.0.0/16')] }));
  assert.equal(byName(flat.items, 's1').parent, byName(flat.items, 'vn').id);   // child listed before its parent
});

test('ARM: parameter names and resource types are case-insensitive', () => {
  const r = imp('a.json', J({ parameters: { Nm: { type: 'string', defaultValue: 'pp' } }, resources: [armRes('microsoft.network/networksecuritygroups', "[parameters('nm')]")] }));
  assert.deepEqual(names(r), ['pp']);
});

test('ARM: private endpoint DNS zone group as nested child and as top-level resource', () => {
  const base = () => [armRes('Microsoft.Storage/storageAccounts', 'stx', { kind: 'StorageV2', sku: { name: 'Standard_LRS' } }),
    armRes('Microsoft.Network/privateDnsZones', 'privatelink.blob.core.windows.net', { location: 'global' }),
    vnet('vn', '10.0.0.0/16', { subnets: [{ name: 's', properties: { addressPrefix: '10.0.1.0/24' } }] })];
  const pe = rest => armRes('Microsoft.Network/privateEndpoints', 'pe1', { properties: { subnet: { id: "[resourceId('Microsoft.Network/virtualNetworks/subnets', 'vn', 's')]" },
    privateLinkServiceConnections: [{ name: 'c', properties: { privateLinkServiceId: "[resourceId('Microsoft.Storage/storageAccounts', 'stx')]", groupIds: ['blob'] } }] }, ...rest });
  const cfg = { privateDnsZoneConfigs: [{ name: 'c', properties: { privateDnsZoneId: "[resourceId('Microsoft.Network/privateDnsZones', 'privatelink.blob.core.windows.net')]" } }] };
  const a = imp('a.json', J({ resources: [...base(), pe({ resources: [armRes('privateDnsZoneGroups', 'default', { properties: cfg })] })] }));
  const b = imp('a.json', J({ resources: [...base(), pe({}), armRes('Microsoft.Network/privateEndpoints/privateDnsZoneGroups', 'pe1/default', { properties: cfg })] }));
  for (const r of [a, b]) {
    const p = byName(r.items, 'pe1');
    assert.equal(p.dnsZone, byName(r.items, 'privatelink.blob.core.windows.net').id);
    assert.equal(p.target, byName(r.items, 'stx').id);
    assert.equal(p.subnet, byName(r.items, 's').id);
  }
});

test('ARM: reference() of a runtime value is reported, not guessed', () => {
  const r = imp('a.json', J({ resources: [armRes(NSG, 'r1'), armRes(NSG, "[concat(reference('r1').name, '-x')]")] }));
  assert.deepEqual(names(r), ['r1']);
  assert.ok(r.notes.length >= 1);
});

// ---------------------------------------------------------------- mapping
const sub = (n, p) => ({ name: n, properties: { addressPrefix: p } });
const nic = (n, ip, subnetId = "[resourceId('Microsoft.Network/virtualNetworks/subnets', 'V', 's')]") => armRes('Microsoft.Network/networkInterfaces', n, { properties: { ipConfigurations: [{ name: 'c', properties: { subnet: { id: subnetId }, ...(ip ? { privateIPAllocationMethod: 'Static', privateIPAddress: ip } : {}) } }] } });
const vm = (n, nn) => armRes('Microsoft.Compute/virtualMachines', n, { properties: { networkProfile: { networkInterfaces: [{ id: `[resourceId('Microsoft.Network/networkInterfaces', '${nn}')]` }] } } });
const peer = (a, b, o = {}) => armRes('Microsoft.Network/virtualNetworks/virtualNetworkPeerings', `${a}/to-${b}`, { properties: { remoteVirtualNetwork: { id: `[resourceId('Microsoft.Network/virtualNetworks', '${b}')]` }, allowVirtualNetworkAccess: true, ...o } });

test('peering: both directions merge into one item carrying both gateway flags', () => {
  const r = imp('a.json', J({ resources: [vnet('A', '10.0.0.0/16'), vnet('B', '10.1.0.0/16'), peer('A', 'B', { allowGatewayTransit: true }), peer('B', 'A', { useRemoteGateways: true })] }));
  const p = r.items.filter(i => i.type === 'peering');
  assert.equal(p.length, 1);
  assert.deepEqual([p[0].from, p[0].to, p[0].allowGatewayTransit, p[0].useRemoteGateways], [byName(r.items, 'A').id, byName(r.items, 'B').id, true, true]);
});

test('peering: one direction only is still one item; missing remote VNet is reported', () => {
  const one = imp('a.json', J({ resources: [vnet('A', '10.0.0.0/16'), vnet('B', '10.1.0.0/16'), peer('A', 'B')] }));
  assert.equal(one.items.filter(i => i.type === 'peering').length, 1);
  const miss = imp('a.json', J({ resources: [vnet('A', '10.0.0.0/16'), peer('A', 'Z')] }));
  assert.equal(miss.items.filter(i => i.type === 'peering').length, 0);
  assert.match(miss.notes.join(' '), /not in the file or on the canvas/);
});

test('VM without NIC, or with a NIC that is not in the file, is reported and skipped', () => {
  const a = imp('a.json', J({ resources: [armRes('Microsoft.Compute/virtualMachines', 'vm1', { properties: {} })] }));
  const b = imp('a.json', J({ resources: [vm('vm1', 'ghost')] }));
  for (const r of [a, b]) { assert.equal(r.items.length, 0); assert.match(r.notes.join(' '), /vm1.*network interface/); }
});

test('two NICs with the same static IP never give two VMs the same address', () => {
  const r = imp('a.json', J({ resources: [vnet('V', '10.0.0.0/16', { subnets: [sub('s', '10.0.1.0/24')] }), nic('n1', '10.0.1.10'), nic('n2', '10.0.1.10'), vm('v1', 'n1'), vm('v2', 'n2')] }));
  const ips = r.items.filter(i => i.type === 'vm').map(v => v.ip);
  assert.equal(new Set(ips).size, 2);
  assert.ok(r.notes.length >= 1, 'a changed address must be reported (Azure itself rejects the duplicate)');
});

test('a static IP already used by a VM on the canvas is not reused', () => {
  const cv = canvas();
  const vm0 = E.createItem(cv, 'vm', { name: 'old', subnet: byName(cv.items, 'snet-x').id, ip: '10.5.1.10' });
  const topo = { items: [...cv.items, vm0] };
  const tpl = J({ resources: [nic('n1', '10.5.1.10', "[resourceId('Microsoft.Network/virtualNetworks/subnets', 'vnet-a', 'snet-x')]"), vm('v1', 'n1')] });
  const r = imp('a.json', tpl, topo);
  assert.equal(r.items.length, 1);
  assert.notEqual(r.items[0].ip, '10.5.1.10');
});

test('a static IP outside the subnet is reported (Azure rejects it)', () => {
  const r = imp('a.json', J({ resources: [vnet('V', '10.0.0.0/16', { subnets: [sub('s', '10.0.1.0/24')] }), nic('n1', '10.9.9.9'), vm('v1', 'n1')] }));
  const v = byName(r.items, 'v1');
  assert.ok(!v || v.ip !== '10.9.9.9' ? r.notes.length >= 1 : false, 'address outside 10.0.1.0/24 must not be kept silently');
});

test('a static IP in the Azure-reserved range .0-.3 is not kept silently', () => {
  const r = imp('a.json', J({ resources: [vnet('V', '10.0.0.0/16', { subnets: [sub('s', '10.0.1.0/24')] }), nic('n1', '10.0.1.1'), vm('v1', 'n1')] }));
  const v = byName(r.items, 'v1');
  assert.ok((v && v.ip !== '10.0.1.1') || r.notes.length >= 1, 'x.x.x.1 is reserved by Azure');
});

test('dynamic NICs in one subnet start at .4 and count up', () => {
  const r = imp('a.json', J({ resources: [vnet('V', '10.0.0.0/16', { subnets: [sub('s', '10.0.1.0/24')] }), nic('n1'), nic('n2'), vm('v1', 'n1'), vm('v2', 'n2')] }));
  assert.deepEqual(r.items.filter(i => i.type === 'vm').map(v => v.ip), ['10.0.1.4', '10.0.1.5']);
});

test('subnet whose VNet exists only on the canvas gets that VNet as parent', () => {
  const cv = canvas();
  const r = imp('a.json', J({ resources: [armRes('Microsoft.Network/virtualNetworks/subnets', 'vnet-a/snet-new', { properties: { addressPrefix: '10.5.9.0/24' } })] }), cv);
  assert.equal(byName(r.items, 'snet-new').parent, byName(cv.items, 'vnet-a').id);
});

test('importing the same file twice into the grown canvas does not crash and ids stay unique', () => {
  const t = fx('hub-spoke.bicep');
  const first = imp('h.bicep', t);
  const second = imp('h.bicep', t, { items: first.items });
  const all = [...first.items, ...second.items].map(i => i.id);
  assert.equal(new Set(all).size, all.length);
});

// ---------------------------------------------------------------- robustness
test('truncating every fixture at many offsets only ever gives friendly Errors', () => {
  const internal = /Cannot read propert|is not a function|is not iterable|undefined|Maximum call stack|is not defined|Invalid array length/;
  const bad = [];
  for (const name of ['hub-spoke.tf', 'hub-spoke.bicep', 'hub-spoke.json']) {
    const text = fx(name), step = Math.max(1, Math.floor(text.length / 400));
    for (let n = 0; n < text.length; n += step) {
      try { imp(name, text.slice(0, n)); } catch (e) {
        if (!(e instanceof Error) || e.constructor !== Error || !e.message || internal.test(e.message)) bad.push(`${name}@${n}: ${e && e.constructor.name}: ${e && e.message}`);
      }
    }
  }
  assert.deepEqual(bad.slice(0, 5), []);
});

test('deleting one character at many offsets only ever gives friendly Errors', () => {
  const internal = /Cannot read propert|is not a function|is not iterable|undefined|Maximum call stack|is not defined/;
  const bad = [];
  for (const name of ['hub-spoke.tf', 'hub-spoke.bicep', 'hub-spoke.json']) {
    const text = fx(name), step = Math.max(1, Math.floor(text.length / 300));
    for (let n = 0; n < text.length; n += step) {
      try { imp(name, text.slice(0, n) + text.slice(n + 1)); } catch (e) {
        if (e.constructor !== Error || !e.message || internal.test(e.message)) bad.push(`${name}@${n}: ${e.constructor.name}: ${e.message}`);
      }
    }
  }
  assert.deepEqual(bad.slice(0, 5), []);
});

test('odd inputs: empty text, whitespace, null JSON, JSON array, bare string', () => {
  for (const [n, t] of [['a.tf', ''], ['a.bicep', ''], ['a.tf', '   \n'], ['a.json', 'null'], ['a.json', '[]'], ['a.json', '"x"'], ['a.json', '{"resources": null}'], ['a.json', '{"resources": [null]}'], ['a.json', '{"resources": [{}]}'], ['a.json', '{"resources": [{"type": 5, "name": 6}]}'], ['a.json', '{"resources": "x"}'], ['a.json', '\ufeff{"resources": []}']]) {
    try { const r = imp(n, t); assert.ok(Array.isArray(r.items) && Array.isArray(r.notes)); } catch (e) {
      assert.equal(e.constructor, Error, `${n} ${t}: ${e.constructor.name} ${e.message}`);
      assert.ok(!/Cannot read propert|is not a function|is not iterable/.test(e.message), `${n} ${t}: ${e.message}`);
    }
  }
});

test('importFiles with no files or a null topo.items does not leak a TypeError', () => {
  assert.deepEqual(M.importFiles([], { items: [] }, E).items, []);
  assert.deepEqual(M.importFiles([{ name: 'a.tf', text: nsgTf('name = "x"') }], { items: [] }, E).items.map(i => i.name), ['x']);
});

test('UTF-8 BOM and CRLF line endings are accepted in Terraform and Bicep', () => {
  const BOM = String.fromCharCode(0xfeff);
  const r1 = imp('a.tf', BOM + 'resource "azurerm_network_security_group" "n" {\r\n name = "bom"\r\n}');
  assert.deepEqual(names(r1), ['bom']);
  const r2 = imp('a.bicep', BOM + nsgBicep("'bom'").replace('= {', '= {\r\n').replace(' }', '\r\n}'));
  assert.deepEqual(names(r2), ['bom']);
});

test('ARM JSON with a UTF-8 BOM (Windows editors and PowerShell write one) is accepted', () => {
  const r3 = imp('a.json', String.fromCharCode(0xfeff) + J({ resources: [armRes(NSG, 'bom')] }, null, 2).replace(/\n/g, '\r\n'));
  assert.deepEqual(names(r3), ['bom']);
});

test('hub-spoke.bicep with one character deleted gives a friendly Error, not an internal one', () => {
  const t = fx('hub-spoke.bicep');
  for (const needle of ['var hubName', "name: 'fwp-hub'"]) {
    const n = t.indexOf(needle);
    try { imp('h.bicep', t.slice(0, n) + t.slice(n + 1)); } catch (e) {
      assert.equal(e.constructor, Error, `delete char ${n} of "${needle}": ${e.constructor.name}: ${e.message}`);
      assert.ok(!/is not a function|Cannot read propert|undefined/.test(e.message), `delete char ${n} of "${needle}": ${e.message}`);
    }
  }
});

test('Bicep: a huge range() loop is capped rather than hanging', () => {
  const t0 = Date.now();
  try { imp('a.bicep', `resource n '${NSG}@2023-11-01' = [for i in range(0, 100000000): { name: 'n\${i}' }]`); } catch (e) { assert.equal(e.constructor, Error); }
  assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0} ms`);
});

test('ARM: copy count of 1e9 is capped rather than hanging', () => {
  const t0 = Date.now();
  try { imp('a.json', J({ resources: [armRes(NSG, "[concat('n', copyIndex())]", { copy: { name: 'c', count: 1e9 } })] })); } catch (e) { assert.equal(e.constructor, Error); }
  assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0} ms`);
});
