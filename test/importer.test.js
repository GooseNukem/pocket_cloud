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

// ---------------------------------------------------------------- Azure services and AWS networking (step 1 types)
// azure-services.json was compiled from azure-services.bicep by the real Bicep CLI (az bicep build, 0.49.2).
const svc = { tf: imp('azure-services.tf', fx('azure-services.tf')), bicep: imp('azure-services.bicep', fx('azure-services.bicep')), arm: imp('azure-services.json', fx('azure-services.json')) };

test('azure services: Terraform, Bicep and compiled ARM give the same items', () => {
  assert.deepEqual(svc.tf.items, svc.bicep.items);
  assert.deepEqual(svc.arm.items, svc.bicep.items);
  assert.equal(svc.bicep.items.length, 38);
});

test('azure services: item values match the fixture source', () => {
  const it = svc.bicep.items, get = n => byName(it, n);
  // load balancer: frontend, pool members from the NICs, rule and probe
  assert.deepEqual([get('ilb-web').kind, get('ilb-web').ip, get('ilb-web').subnet], ['Internal', '10.10.3.10', get('snet-ilb').id]);
  assert.deepEqual(get('ilb-web').backends, [get('vm-web1').id, get('vm-web2').id]);
  assert.deepEqual(get('ilb-web').rules, [{ name: 'http', protocol: 'TCP', frontendPort: 80, backendPort: 80, probePort: 80 }]);
  // application gateway: listener port from the frontend port, backends from the NICs, WAF policy
  assert.deepEqual(get('agw-web').listeners, [{ name: 'listener-http', port: 80, protocol: 'HTTP', host: '' }]);
  assert.deepEqual(get('agw-web').rules, [{ name: 'rule-web', priority: 100, listener: 'listener-http', path: '', backends: 'vm-web1, vm-web2', backendPort: 80 }]);
  assert.equal(get('agw-web').wafPolicy, get('waf-agw').id);
  assert.deepEqual(get('waf-agw').customRules, [{ name: 'blockBadNet', priority: 10, matchVariable: 'RemoteAddr', value: '198.51.100.0/24', action: 'Block' }]);
  assert.equal(get('waf-agw').mode, 'Prevention');
  // ASGs on the NICs and in the NSG rule
  assert.deepEqual(get('vm-web1').asgs, [get('asg-web').id]);
  assert.equal(get('nsg-web').rules[0].destination, 'asg-web');
  // firewall policy: parent, IDPS and one rule of each kind, ordered by rule collection priority
  assert.equal(get('fwp-app').parent, get('fwp-base').id);
  assert.equal(get('fwp-app').idps, 'Alert');
  assert.deepEqual(get('fwp-app').dnatRules, [{ name: 'dnat-web', priority: 100, protocol: 'TCP', source: '*', port: 8443, translatedAddress: '10.10.1.10', translatedPort: 80 }]);
  assert.deepEqual(get('fwp-app').networkRules, [{ name: 'dns', priority: 200, action: 'Allow', protocol: 'UDP', source: '10.10.0.0/16', destination: '8.8.8.8', ports: '53' }]);
  assert.deepEqual(get('fwp-app').appRules, [{ name: 'microsoft', priority: 300, action: 'Allow', source: '10.10.0.0/16', fqdns: '*.microsoft.com', protocols: 'Https:443' }]);
  // VPN: the local network gateway becomes the site; the key is a placeholder on both ends, never the file's value
  assert.deepEqual([get('lng-branch').type, get('lng-branch').publicIp, get('lng-branch').addressSpace], ['onprem', '198.51.100.10', '192.168.10.0/24']);
  assert.equal(get('cn-branch').ipsecPolicy, 'AES256-SHA256-DH14');
  assert.equal(get('cn-branch').sharedKey, get('lng-branch').vpnSharedKey);
  assert.match(svc.bicep.notes.join(' '), /Shared keys are not imported/);
  // ExpressRoute
  assert.deepEqual([get('erc-hq').sku, get('erc-hq').bandwidth, get('erc-hq').privatePeering], ['Premium', '1 Gbps', true]);
  assert.deepEqual([get('cn-er').gateway, get('cn-er').circuit, get('cn-er').fastPath], [get('ergw-app').id, get('erc-hq').id, true]);
  // Route Server, DNS Private Resolver, Private Link service
  assert.deepEqual([get('rs-app').subnet, get('rs-app').peers, get('rs-app').branchToBranch], [get('RouteServerSubnet').id, [get('vm-web1').id], true]);
  assert.deepEqual([get('dnspr-app').ip, get('dnspr-app').rulesetVnets], ['10.10.7.4', [get('vnet-app').id]]);
  assert.deepEqual(get('dnspr-app').forwardingRules, [{ domain: 'corp.contoso.com', targetIp: '192.168.10.53' }]);
  assert.equal(get('pls-web').lb, get('ilb-web').id);
  // Front Door, Traffic Manager
  assert.deepEqual([get('fd-app').sku, get('fd-app').fqdn, get('fd-app').wafPolicy], ['Premium', 'pocket-app.azurefd.net', get('waffdapp').id]);
  assert.deepEqual(get('fd-app').origins.map(o => [o.target, o.group]), [['stpocketweb', 'web']]); // the origin host name is the storage account
  assert.deepEqual(get('tm-app').endpoints.map(e => [e.target, e.priority]), [['agw-web', 1], ['dr.contoso.com', 2]]); // the public IP belongs to agw-web
  // secured Virtual WAN hub
  assert.deepEqual([get('hub-weu').firewall, get('hub-weu').firewallPolicy, get('hub-weu').routingIntent], [true, get('fwp-base').id, 'Both']);
  assert.deepEqual([get('conn-spoke2').hub, get('conn-spoke2').vnet], [get('hub-weu').id, get('vnet-spoke2').id]);
});

test('azure services: packets follow Azure rules after import', () => {
  const topo = { items: [...svc.bicep.items] };
  for (const [name, ip] of [['client', '203.0.113.10'], ['bad-client', '198.51.100.20']]) topo.items.push(E.createItem(topo, 'internet', { name, ip }));
  const id = n => byName(topo.items, n).id, agw = byName(topo.items, 'agw-web').publicIp;
  const run = (src, dst, port) => E.trace(topo, { src: id(src), dst, protocol: 'TCP', port });
  // Internet to the App Gateway: the WAF passes it, and nsg-web allows port 80 from the gateway subnet to asg-web.
  assert.equal(run('client', agw, 80).result, 'delivered');
  // The WAF custom rule blocks 198.51.100.0/24 in Prevention mode.
  assert.match(run('bad-client', agw, 80).hops.at(-1).msg, /blockBadNet/);
  // The internal LB keeps the client source IP, so nsg-web rule 200 (deny port 80 from VirtualNetwork) applies.
  assert.match(run('vm-web2', '10.10.3.10', 80).hops.at(-1).msg, /deny-http-other/);
  // Traffic Manager answers with its priority 1 endpoint, the App Gateway.
  assert.equal(run('client', 'pocket-app.trafficmanager.net', 80).result, 'delivered');
});

const aws = imp('aws-network.tf', fx('aws-network.tf'));

test('aws network: item values match the fixture source', () => {
  const it = aws.items, get = n => byName(it, n);
  // security group rules from aws_security_group_rule, aws_vpc_security_group_*_rule and inline blocks
  assert.deepEqual(get('sg-app').rules.map(r => [r.direction, r.protocol, r.ports, r.peer]), [['Inbound', 'TCP', '443', '10.0.0.0/8'], ['Outbound', '*', '*', '0.0.0.0/0']]);
  assert.deepEqual(get('sg-b').rules, get('sg-app').rules); // the same rules written three ways
  assert.deepEqual(get('sg-c').rules, get('sg-app').rules);
  // route targets by name: transit gateway, peering
  assert.deepEqual(get('rt-a').routes, [{ destination: '10.41.0.0/16', target: 'tgw-core' }, { destination: '10.42.0.0/16', target: 'pcx-a-c' }]);
  assert.deepEqual(get('rt-b').routes, [{ destination: '10.40.0.0/16', target: 'tgw-core' }]); // from a separate aws_route
  assert.equal(get('rt-b').propagateVgw, true);
  // the transit gateway default route table: attachments associate with it and propagate into it (AWS defaults)
  const def = get('tgw-core-default');
  assert.deepEqual([get('att-a').routeTable, get('att-a').propagateTo, get('att-b').routeTable], [def.id, [def.id], def.id]);
  // Site-to-Site VPN on the VGW of vpc-b, static route 192.168.50.0/24
  assert.deepEqual([get('vpn-dc').vpc, get('vpn-dc').customer, get('vpn-dc').routing, get('vpn-dc').staticRoutes], [get('vpc-b').id, get('cgw-dc').id, 'Static', '192.168.50.0/24']);
  assert.deepEqual([get('cgw-dc').publicIp, get('cgw-dc').addressSpace], ['198.51.100.77', '192.168.50.0/24']);
  assert.equal(get('vpc-b').vgw, true);
  // Route 53: zone_id references, the zone association, a record relative to the zone, resolver endpoints and rule
  assert.deepEqual(get('internal.pocket').vpcs, [get('vpc-a').id, get('vpc-c').id]);
  assert.deepEqual(get('internal.pocket').records, [{ name: 'api', ip: '10.40.1.10' }]);
  assert.deepEqual([get('r53-in').type, get('r53-in').ip, get('r53-out').type], ['r53Inbound', '10.40.1.53', 'r53Outbound']);
  assert.deepEqual([get('fwd-corp').domain, get('fwd-corp').targetIps, get('fwd-corp').outbound, get('fwd-corp').vpcs], ['corp.example', '192.168.50.53', get('r53-out').id, [get('vpc-a').id]]);
  // VPC endpoints: one AWS service item per service
  assert.deepEqual([get('vpce-s3').type, get('vpce-s3').routeTables, get('aws-s3').service], ['vpceGateway', [get('rt-a').id], 'S3']);
  assert.deepEqual([get('vpce-sqs').type, get('vpce-sqs').subnet, get('aws-sqs').fqdn], ['vpceInterface', get('a-app').id, 'sqs.us-east-1.amazonaws.com']);
});

test('aws network: packets follow AWS rules after import', () => {
  const topo = { items: aws.items.map(i => ({ ...i })) };
  const id = n => byName(topo.items, n).id;
  const run = (src, dst, port) => E.trace(topo, { src: id(src), dst, protocol: 'TCP', port });
  assert.equal(run('ec2-a', '10.41.1.10', 443).result, 'delivered');   // through the transit gateway
  assert.equal(run('ec2-a', '10.42.1.10', 443).result, 'delivered');   // through the peering
  assert.match(run('ec2-b', '10.42.1.10', 443).hops.at(-1).msg, /no route/); // peering and TGW are not transitive
  assert.match(run('ec2-a', '10.41.1.10', 22).hops.at(-1).msg, /Security groups/); // sg-b allows only 443
  // A private hosted zone answers only when the VPC has DNS hostnames on. vpc-c leaves it at the Terraform default (false).
  assert.match(run('ec2-c', 'api.internal.pocket', 443).hops.at(-1).msg, /does not resolve/);
  byName(topo.items, 'vpc-c').enableDnsHostnames = true;
  assert.equal(run('ec2-c', 'api.internal.pocket', 443).result, 'delivered');
});

test('Terraform: nested block IDs and one() refer to the right resource', () => {
  const r = imp('n.tf', [
    'resource "azurerm_virtual_network" "v" {', ' name = "v1"', ' address_space = ["10.60.0.0/16"]', ' subnet {', '  name = "s1"', '  address_prefixes = ["10.60.1.0/24"]', ' }', '}',
    'resource "azurerm_lb" "lb" {', ' name = "lb1"', ' frontend_ip_configuration {', '  name = "fe1"', '  subnet_id = "${azurerm_virtual_network.v.id}/subnets/s1"', ' }', '}',
    'resource "azurerm_private_link_service" "p" {', ' name = "pls1"', ' load_balancer_frontend_ip_configuration_ids = [one(azurerm_lb.lb.frontend_ip_configuration).id]',
    ' nat_ip_configuration {', '  name = "n"', '  subnet_id = "${azurerm_virtual_network.v.id}/subnets/s1"', ' }', '}'].join('\n'));
  assert.equal(byName(r.items, 'pls1').lb, byName(r.items, 'lb1').id);
});

test('many load balancers, resolvers or orphan child resources stay fast, and the notes are capped', () => {
  const nic = i => ({ type: 'Microsoft.Network/networkInterfaces', name: 'nic' + i, properties: { ipConfigurations: [{ name: 'c', properties: {
    subnet: { id: "[resourceId('Microsoft.Network/virtualNetworks/subnets','v','s')]" },
    loadBalancerBackendAddressPools: [0, 1, 2].map(k => ({ id: `[resourceId('Microsoft.Network/loadBalancers/backendAddressPools','lb${k}','p')]` })) } }] } });
  const lbs = [{ type: 'Microsoft.Network/virtualNetworks', name: 'v', properties: { addressSpace: { addressPrefixes: ['10.0.0.0/8'] }, subnets: [{ name: 's', properties: { addressPrefix: '10.0.0.0/16' } }] } }];
  for (let i = 0; i < 1000; i++) lbs.push(nic(i), { type: 'Microsoft.Compute/virtualMachines', name: 'vm' + i, properties: { networkProfile: { networkInterfaces: [{ id: `[resourceId('Microsoft.Network/networkInterfaces','nic${i}')]` }] } } });
  for (let i = 0; i < 5000; i++) lbs.push({ type: 'Microsoft.Network/loadBalancers', name: 'x' + i, properties: {} });
  const files = [
    lbs,
    [...Array.from({ length: 7000 }, (_, i) => ({ type: 'Microsoft.Network/dnsResolvers', name: 'r' + i })),
      ...Array.from({ length: 7000 }, (_, i) => ({ type: 'Microsoft.Network/dnsForwardingRulesets', name: 'f' + i, properties: { dnsResolverOutboundEndpoints: [0, 1, 2, 3, 4].map(k => ({ id: `/providers/Microsoft.Network/dnsResolvers/r${k}/outboundEndpoints/o` })) } }))],
    Array.from({ length: 29000 }, (_, i) => ({ type: 'Microsoft.Network/networkSecurityGroups/securityRules', name: 'n/' + i })),
  ];
  for (const resources of files) {
    const t0 = Date.now(), r = imp('a.json', JSON.stringify({ resources }));
    assert.ok(Date.now() - t0 < 3000, `took ${Date.now() - t0} ms`);
    assert.ok(r.notes.length <= 201, `${r.notes.length} notes`);
  }
});
