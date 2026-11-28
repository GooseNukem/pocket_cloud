// Import of Terraform, Bicep and ARM files into canvas items.
// Expected values come from the fixture files themselves and from Azure and AWS networking rules, not from the importer's output.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const E = require('../engine.js');
const I = require('../iac.js');
const M = require('../importer.js');

const fx = name => fs.readFileSync(path.join(__dirname, 'fixtures', name), 'utf8');
const imp = (name, text, topo = { items: [] }) => M.importFiles([{ name, text }], topo, E);
const byName = (items, name) => items.find(i => i.name === name);

// ---------------------------------------------------------------- same network, three formats
// hub-spoke.json was compiled from hub-spoke.bicep by the real Bicep CLI (az bicep build, 0.49.2).
const hub = { tf: imp('hub-spoke.tf', fx('hub-spoke.tf')), bicep: imp('hub-spoke.bicep', fx('hub-spoke.bicep')), arm: imp('hub-spoke.json', fx('hub-spoke.json')) };

test('hub-spoke: Terraform, Bicep and compiled ARM give the same items', () => {
  assert.deepEqual(hub.tf.items, hub.bicep.items);
  assert.deepEqual(hub.arm.items, hub.bicep.items);
  assert.equal(hub.bicep.items.length, 21);
});

test('hub-spoke: item values match the fixture source', () => {
  const it = hub.bicep.items, get = n => byName(it, n);
  assert.equal(get('vnet-hub').addressSpace, '10.0.0.0/16');              // '${hubPrefix}.0.0/16' with hubPrefix = '10.0'
  assert.equal(get('vnet-hub').region, 'westeurope');
  assert.deepEqual(it.filter(i => i.type === 'subnet' && i.parent === get('vnet-hub').id).map(s => [s.name, s.prefix]),
    [['AzureFirewallSubnet', '10.0.1.0/26'], ['AzureBastionSubnet', '10.0.2.0/26'], ['GatewaySubnet', '10.0.3.0/27'], ['snet-shared', '10.0.4.0/24']]);
  assert.equal(get('snet-app').nsg, get('nsg-app').id);                   // loop: withNsg = true
  assert.equal(get('snet-app').routeTable, get('rt-spoke').id);
  assert.equal(get('snet-pe').nsg, '');                                   // withNsg = false gives null
  assert.equal(get('snet-shared').nsg, get('nsg-shared').id);             // NSG with a child securityRules resource
  assert.deepEqual(get('nsg-shared').rules.map(r => [r.name, r.priority, r.source, r.ports]), [['allow-ssh-spoke', 110, '10.1.0.0/16', '22']]);
  assert.deepEqual(get('nsg-app').rules.map(r => [r.name, r.protocol, r.ports]), [['allow-https-vnet', 'TCP', '443'], ['deny-admin-internet', '*', '22, 3389']]);
  assert.deepEqual(get('rt-spoke').routes, [{ name: 'default-to-fw', prefix: '0.0.0.0/0', nextHopType: 'VirtualAppliance', nextHopIp: '10.0.1.4' }]);
  assert.equal(get('rt-spoke').propagateGatewayRoutes, false);            // disableBgpRoutePropagation: true
  assert.equal(get('vm-app').ip, '10.1.1.10');                            // static private IP in the NIC
  assert.equal(get('vm-app').subnet, get('snet-app').id);
  assert.equal(get('vm-shared').subnet, get('snet-shared').id);
  assert.equal(get('fw-hub').sku, 'Premium');
  assert.equal(get('fw-hub').policy, get('fwp-hub').id);
  assert.equal(get('fw-hub').ip, '10.0.1.4');                             // first usable address of 10.0.1.0/26: Azure reserves .0-.3
  assert.equal(get('fwp-hub').threatIntel, 'Deny');
  assert.equal(get('vgw-hub').sku, 'VpnGw2AZ');
  assert.equal(get('vgw-hub').bgp, true);
  assert.equal(get('vgw-hub').asn, 65010);
  assert.equal(get('pe-st').target, get('stpocketdata').id);
  assert.equal(get('stpocketdata').publicNetworkAccess, 'Disabled');
  assert.deepEqual(get('privatelink.blob.core.windows.net').links, [get('vnet-hub').id, get('vnet-spoke').id]);
  assert.equal(it.some(i => i.name === 'aks-never'), false);              // deployAks = false
  const p = it.find(i => i.type === 'peering');                           // two peerings become one item; the hub allows gateway transit
  assert.deepEqual([p.from, p.to, p.allowGatewayTransit, p.useRemoteGateways, p.allowForwardedTraffic], [get('vnet-hub').id, get('vnet-spoke').id, true, true, true]);
});

test('hub-spoke: packets follow Azure routing rules after import', () => {
  const topo = { items: [...hub.bicep.items, E.createItem({ items: hub.bicep.items }, 'internet', { name: 'web-client', ip: '203.0.113.10' })] };
  const id = n => byName(topo.items, n).id;
  const run = (src, dst, port) => E.trace(topo, { src: id(src), dst, protocol: 'TCP', port });
  // The peering route 10.0.0.0/16 is longer than the 0.0.0.0/0 UDR, so spoke-to-hub traffic skips the firewall. nsg-shared allows SSH from the spoke.
  assert.equal(run('vm-app', '10.0.4.4', 22).result, 'delivered');
  // Internet traffic follows the UDR to the firewall. The policy has no allow rule, and Azure Firewall denies by default.
  const out = run('vm-app', '8.8.8.8', 443);
  assert.equal(out.result, 'blocked');
  assert.ok(out.hops.some(h => h.at === id('fw-hub')), 'the packet reaches the firewall');
  // VirtualNetwork includes the peered hub, so allow-https-vnet lets the hub VM in.
  assert.equal(run('vm-shared', '10.1.1.10', 443).result, 'delivered');
  // vm-app has no public IP, so an internet host cannot reach it.
  assert.equal(run('web-client', '10.1.1.10', 443).result, 'blocked');
});

// ---------------------------------------------------------------- builder output (goose catalog) round trip
test('every catalog resource: Terraform, Bicep and ARM give the same items', () => {
  const canvas = { items: [] };
  canvas.items.push(...imp('v.json', I.generate(I.CATALOG[1], {}, ['ARM']).code.ARM).items); // the VM needs vnet-goose-dev/snet-app
  for (const res of I.CATALOG) {
    const { code, errors } = I.generate(res, { public_ip: true }, I.FORMATS);
    assert.deepEqual(errors, [], res.name);
    const [t, b, a] = ['main.tf', 'main.bicep', 'main.json'].map((n, i) => imp(n, code[I.FORMATS[i]], canvas).items);
    assert.deepEqual(t, b, `${res.name}: Terraform vs Bicep`);
    assert.deepEqual(a, b, `${res.name}: ARM vs Bicep`);
  }
});

test('builder VM goes into the canvas subnet that the form names', () => {
  const canvas = { items: imp('v.json', I.generate(I.CATALOG[1], {}, ['ARM']).code.ARM).items };
  const vm = I.CATALOG.find(r => r.name === 'Linux Virtual Machine');
  const items = imp('vm.json', I.generate(vm, { subnet: 'snet-data', public_ip: true }, ['ARM']).code.ARM, canvas).items;
  assert.equal(items.length, 1);
  assert.equal(items[0].subnet, byName(canvas.items, 'snet-data').id);
  assert.equal(items[0].ip, '10.0.2.4');
  assert.ok(items[0].publicIp);
  const r = imp('vm.json', I.generate(vm, { vnet: 'vnet-other' }, ['ARM']).code.ARM, canvas);
  assert.equal(r.items.length, 0);
  assert.match(r.notes.join(' '), /subnet is not in the file or on the canvas/);
});

test('builder NSG rules keep their values', () => {
  const nsg = I.CATALOG.find(r => r.name === 'Network Security Group');
  const [it] = imp('n.json', I.generate(nsg, { rules: 'Web,120,Inbound,Allow,Udp,10.0.0.0/8,8000-8080' }, ['ARM']).code.ARM).items;
  assert.deepEqual(it.rules, [{ name: 'Web', priority: 120, direction: 'Inbound', access: 'Allow', protocol: 'UDP', source: '10.0.0.0/8', destination: '*', ports: '8000-8080' }]);
});

// ---------------------------------------------------------------- format features
test('Bicep: nested resource symbols, existing resources and loops over ranges', () => {
  const canvas = imp('c.bicep', "resource v 'Microsoft.Network/virtualNetworks@2023-11-01' = { name: 'vnet-a'\n properties: { addressSpace: { addressPrefixes: [ '10.5.0.0/16' ] }\n subnets: [ { name: 'snet-x', properties: { addressPrefix: '10.5.1.0/24' } } ] } }");
  const src = `
resource v 'Microsoft.Network/virtualNetworks@2023-11-01' existing = {
  name: 'vnet-a'
  resource x 'subnets' existing = { name: 'snet-x' }
}
resource nics 'Microsoft.Network/networkInterfaces@2023-11-01' = [for i in range(1, 2): {
  name: 'nic-\${i}'
  properties: { ipConfigurations: [ { name: 'c', properties: { subnet: { id: v::x.id } } } ] }
}]
resource vms 'Microsoft.Compute/virtualMachines@2024-03-01' = [for i in range(0, 2): {
  name: 'vm-\${i + 1}'
  properties: { networkProfile: { networkInterfaces: [ { id: nics[i].id } ] } }
}]`;
  const r = imp('vms.bicep', src, { items: canvas.items });
  assert.deepEqual(r.items.map(i => [i.type, i.name, i.subnet]), [['vm', 'vm-1', byName(canvas.items, 'snet-x').id], ['vm', 'vm-2', byName(canvas.items, 'snet-x').id]]);
  assert.deepEqual(r.items.map(i => i.ip), ['10.5.1.4', '10.5.1.5']); // two VMs never get the same address
});

test('Bicep: a loop over a parameter that has no default is reported, not guessed', () => {
  const r = imp('p.bicep', "param names array\nresource n 'Microsoft.Network/networkSecurityGroups@2023-11-01' = [for x in names: { name: x }]");
  assert.equal(r.items.length, 0);
  assert.match(r.notes.join(' '), /loop over an unknown list/);
});

test('ARM: copy loops, nested child resources, variables and the [[ literal', () => {
  const tpl = { $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#', contentVersion: '1.0.0.0',
    parameters: { count: { type: 'int', defaultValue: 3 } }, variables: { base: 'nsg' },
    resources: [
      { type: 'Microsoft.Network/networkSecurityGroups', apiVersion: '2023-11-01', name: "[concat(variables('base'), '-', copyIndex(1))]", copy: { name: 'n', count: "[parameters('count')]" } },
      { type: 'Microsoft.Network/virtualNetworks', apiVersion: '2023-11-01', name: '[[literal', properties: { addressSpace: { addressPrefixes: ['10.7.0.0/16'] } },
        resources: [{ type: 'subnets', apiVersion: '2023-11-01', name: 'snet-1', properties: { addressPrefix: '10.7.1.0/24', networkSecurityGroup: { id: "[resourceId('Microsoft.Network/networkSecurityGroups', 'nsg-2')]" } } }] }] };
  const it = imp('t.json', JSON.stringify(tpl)).items;
  assert.deepEqual(it.filter(i => i.type === 'nsg').map(i => i.name), ['nsg-1', 'nsg-2', 'nsg-3']);
  assert.equal(byName(it, '[literal').type, 'vnet');                       // "[[" is a literal "[" in ARM
  assert.equal(byName(it, 'snet-1').parent, byName(it, '[literal').id);
  assert.equal(byName(it, 'snet-1').nsg, byName(it, 'nsg-2').id);
});

test('Terraform: heredocs, comments, old-style interpolation and dynamic blocks', () => {
  const src = `
/* block comment */
variable "space" { default = "10.9.0.0/16" } # trailing comment
resource "azurerm_virtual_network" "v" {
  name          = "vnet-\${lower("NINE")}"
  address_space = ["\${var.space}"]
  tags = { note = <<-EOT
    keep $\${this} literal
    EOT
  }
  dynamic "subnet" {
    for_each = []
    content { name = "x" }
  }
}`;
  const r = imp('m.tf', src);
  assert.deepEqual(r.items.map(i => [i.type, i.name, i.addressSpace]), [['vnet', 'vnet-nine', '10.9.0.0/16']]);
  assert.match(r.notes.join(' '), /dynamic block/);
});

test('Terraform AWS: VPC, public subnet, security group and instance trace like AWS', () => {
  const src = `
resource "aws_vpc" "main" {
  cidr_block = "10.30.0.0/16"
  tags = { Name = "vpc-main" }
}
resource "aws_internet_gateway" "gw" { vpc_id = aws_vpc.main.id }
resource "aws_subnet" "pub" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.30.1.0/24"
  availability_zone = "us-east-1a"
  tags = { Name = "subnet-public" }
}
resource "aws_route_table" "pub" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.gw.id
  }
  tags = { Name = "rt-public" }
}
resource "aws_route_table_association" "pub" {
  subnet_id      = aws_subnet.pub.id
  route_table_id = aws_route_table.pub.id
}
resource "aws_security_group" "web" {
  name   = "sg-web"
  vpc_id = aws_vpc.main.id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_instance" "web" {
  ami                         = "ami-123"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.pub.id
  vpc_security_group_ids      = [aws_security_group.web.id]
  associate_public_ip_address = true
  tags = { Name = "web-1" }
}`;
  const r = imp('aws.tf', src), it = r.items, get = n => byName(it, n);
  assert.equal(get('vpc-main').igw, true);
  assert.equal(get('subnet-public').az, 'a');
  assert.equal(get('subnet-public').awsRouteTable, get('rt-public').id);
  assert.deepEqual(get('rt-public').routes, [{ destination: '0.0.0.0/0', target: 'igw' }]);
  assert.deepEqual(get('sg-web').rules.map(x => [x.direction, x.protocol, x.ports, x.peer]), [['Inbound', 'TCP', '443', '0.0.0.0/0'], ['Outbound', '*', '*', '0.0.0.0/0']]);
  assert.deepEqual(get('web-1').securityGroups, [get('sg-web').id]);
  const topo = { items: [...it, E.createItem({ items: it }, 'internet', { name: 'client', ip: '203.0.113.20' })] };
  const pub = get('web-1').publicIp;
  // Public subnet + public IP + SG allows 443 from anywhere: reachable. Port 22 is not in the SG: blocked.
  assert.equal(E.trace(topo, { src: byName(topo.items, 'client').id, dst: pub, protocol: 'TCP', port: 443 }).result, 'delivered');
  assert.equal(E.trace(topo, { src: byName(topo.items, 'client').id, dst: pub, protocol: 'TCP', port: 22 }).result, 'blocked');
});

test('unknown types are listed, not silently dropped', () => {
  const r = imp('k.tf', 'resource "azurerm_kubernetes_cluster" "k" { name = "aks" }\nresource "azurerm_log_analytics_workspace" "l" { name = "log" }');
  assert.deepEqual(r.items, []);
  assert.match(r.notes.join(' '), /Not supported yet, skipped: azurerm_kubernetes_cluster/);
  assert.match(r.notes.join(' '), /Not drawn \(no canvas item\): azurerm_log_analytics_workspace/);
});

test('format detection uses the file extension, then the content', () => {
  assert.equal(M.formatOf('a.TF', ''), 'terraform');
  assert.equal(M.formatOf('a.bicep', ''), 'bicep');
  assert.equal(M.formatOf('azuredeploy.json', ''), 'arm');
  assert.equal(M.formatOf('paste', '{ "resources": [] }'), 'arm');
});

// ---------------------------------------------------------------- hostile input
test('bad files give a clear error, not a crash', () => {
  for (const [name, text, re] of [
    ['a.tf', 'resource "x" "y" { name = "open', /unclosed string/],
    ['a.tf', 'resource "x" "y" {', /expected }/],
    ['a.bicep', "resource x 'T@1' = { name: 'a' ", /expected|unexpected/],
    ['a.json', '{ not json', /not valid JSON/],
    ['a.json', '{"a": 1}', /not an ARM template/],
    ['a.tf', 'x = `', /unexpected character/],
    ['a.tf', 'locals { a = ' + '['.repeat(20000) + ']'.repeat(20000) + ' }', /nested too deeply/],
  ]) assert.throws(() => imp(name, text), re, `${name}: ${text.slice(0, 40)}`);
  assert.throws(() => M.importFiles([{ name: 'big.tf', text: '#'.repeat(5e6 + 1) }], { items: [] }, E), /larger than 5 MB/);
});

test('__proto__ keys in a file do not change JavaScript objects', () => {
  imp('p.bicep', "var x = { '__proto__': { polluted: true } }\nresource n 'Microsoft.Network/networkSecurityGroups@2023-11-01' = { name: 'n', properties: x }");
  imp('p.tf', 'locals { x = { "__proto__" = { polluted = true } } }\nresource "azurerm_network_security_group" "n" { name = "n"\n tags = local.x }');
  imp('p.json', '{"resources": [{"type": "Microsoft.Network/networkSecurityGroups", "name": "n", "properties": {"__proto__": {"polluted": true}}}]}');
  assert.equal({}.polluted, undefined);
  assert.equal(Object.prototype.polluted, undefined);
});

test('long hostile inputs finish quickly (linear lexers)', () => {
  const t0 = Date.now();
  for (const text of ['"' + '${'.repeat(50000), "'" + '\\'.repeat(200000), 'a'.repeat(1e6), '/*' + '*'.repeat(1e6)]) {
    for (const n of ['x.tf', 'x.bicep']) { try { imp(n, text); } catch { /* an error is fine; a hang is not */ } }
  }
  assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0} ms`);
});

test('a self-referencing variable stops with an unknown value', () => {
  const r = imp('loop.tf', 'locals {\n a = local.b\n b = local.a\n}\nresource "azurerm_virtual_network" "v" {\n name = local.a\n address_space = ["10.0.0.0/16"]\n}');
  assert.deepEqual(r.items.map(i => i.name), ['v']); // the name falls back to the block label
});

// ---------------------------------------------------------------- security review regressions (denial of service, lookup tables)
test('loops and functions that multiply stop quickly with a clear error or an unknown value', () => {
  const nest = '[for i in range(0,1000): [for j in range(0,1000): [for k in range(0,1000): k]]]';
  const hostile = [
    ['a.bicep', `var a = ${nest}\nresource n 'Microsoft.Network/networkSecurityGroups@2023-11-01' = { name: 'x\${length(a)}' }`],
    ['a.json', JSON.stringify({ resources: [{ type: 'Microsoft.Network/networkSecurityGroups', name: "[concat('n',copyIndex())]", copy: { name: 'c', count: 3000 },
      properties: { copy: [{ name: 'securityRules', count: 3000, input: { copy: [{ name: 'x', count: 3000, input: 'y' }] } }] } }] })],
    ['a.tf', 'locals {\n l0 = [1]\n' + Array.from({ length: 30 }, (_, i) => ` l${i + 1} = concat(local.l${i}, local.l${i})`).join('\n') + '\n}\nresource "azurerm_virtual_network" "v" {\n name = "x"\n tags = { n = length(local.l30) }\n}'],
    ['a.bicep', "var s0 = 'a'\n" + Array.from({ length: 12 }, (_, i) => `var s${i + 1} = replace(s${i}, 'a', 'aaaaaaaaaa')`).join('\n') + "\nresource n 'Microsoft.Network/networkSecurityGroups@2023-11-01' = { name: s12 }"],
    ['a.tf', 'locals { x = ' + '"${'.repeat(2000) + 'a'.repeat(1e5) + '}"'.repeat(2000) + ' }'],
    ['a.json', JSON.stringify({ resources: Array.from({ length: 100 }, (_, i) => ({ type: 'Microsoft.Network/networkSecurityGroups', name: `[concat('n${i}-',copyIndex())]`, copy: { name: 'c' + i, count: 3000 } })) })],
  ];
  for (const [name, text] of hostile) {
    const t0 = Date.now();
    try { imp(name, text); } catch (e) { assert.equal(e.constructor, Error, e.message); }
    assert.ok(Date.now() - t0 < 3000, `${name} took ${Date.now() - t0} ms`);
  }
});

test('type names such as __proto__ and constructor are only "not supported"', () => {
  const r = imp('a.tf', 'resource "__proto__" "x" {}\nresource "constructor" "y" {}');
  assert.match(r.notes.join(' '), /Not supported yet, skipped: __proto__, constructor/);
  const a = imp('a.json', JSON.stringify({ resources: [{ type: 'constructor', name: 'n' }, { type: 'Microsoft.Network/virtualNetworks', name: 'v',
    properties: { subnets: [{ name: 's', properties: { addressPrefix: '10.0.0.0/24', serviceEndpoints: [{ service: 'constructor' }] } }] } }] }));
  assert.deepEqual(byName(a.items, 's').serviceEndpoints, []);
});
