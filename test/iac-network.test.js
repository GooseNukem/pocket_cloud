// The networking resources that Pocket Cloud adds to the goose catalog: validation, and the canvas items they make.
// Expected values come from the form values and from Azure networking rules. The real-tool check is tools/check-real-tools.js
// (az bicep build with no errors or linter warnings, and az bicep decompile of the ARM JSON).
const test = require('node:test');
const assert = require('node:assert/strict');
const E = require('../engine.js');
const I = require('../iac.js');
const M = require('../importer.js');

const res = name => I.CATALOG.find(r => r.name === name);
const errorsOf = (name, raw) => I.validate(res(name), raw).errors;
const byName = (items, n) => items.find(i => i.name === n);

test('validation follows Azure rules', () => {
  const cases = [
    ['Subnet', { prefix: '10.0.1.0/30' }, /\/29 or larger/],                                  // Azure subnets are /29 or larger
    ['Subnet', { prefix: '10.0.1.1/24' }, /host bits set/],
    ['Route Table (UDRs)', { routes: 'r,0.0.0.0/0,VirtualAppliance' }, /needs a next hop IP/],  // only VirtualAppliance takes an IP, and it needs one
    ['Route Table (UDRs)', { routes: 'r,0.0.0.0/0,Internet,10.0.0.4' }, /only VirtualAppliance/],
    ['Route Table (UDRs)', { routes: 'r,0.0.0.0/0,Nowhere' }, /next hop type must be/],
    ['Route Table (UDRs)', { routes: 'a,10.0.0.0/8,None\na,10.1.0.0/16,None' }, /Route name a is used more than once/],
    ['Route Table (UDRs)', { routes: 'a,10.0.0.0/8,None\nb,10.0.0.0/8,Internet' }, /Prefix 10.0.0.0\/8 is used more than once/],
    ['NAT Gateway', { idle: '121' }, /must be 4-120/],                                           // NAT gateway idle timeout 4-120 minutes
    ['VNet Peering', { remote_vnet: 'vnet-hub' }, /different VNet/],
    ['VNet Peering', { use_remote_gateways: true }, /only when A allows gateway transit/],      // gateway transit needs both flags
    ['VNet Peering', { use_remote_gateways: true, allow_gateway_transit: true, both: false }, /create both directions/],
    ['Azure Firewall', { rules: 'r,SCTP,*,*,80' }, /TCP, UDP, ICMP or Any/],
    ['Azure Firewall', { rules: 'r,TCP,*,*,90-80' }, /low-high range/],
    ['Azure Firewall', { rules: 'r,TCP,10.0.0.1/8,*,80' }, /host bits set/],
    ['VPN Gateway', { bgp: true, asn: '65515' }, /reserved by Azure/],                          // Azure reserves ASNs 65515-65520
    ['VPN Gateway', { site: 'branch' }, /VPN device IP and at least one prefix/],
    ['Load Balancer', { private_ip: '10.0.1.9' }, /only an internal load balancer/],
    ['Load Balancer', { backend_port: '70000' }, /1-65535/],
    ['Application Gateway', { backends: 'not a host' }, /IP address or a host name/],
    ['Application Gateway', { host: '-bad-.com' }, /such as www.contoso.com/],
    ['Private Endpoint', { target_type: 'Cosmos DB' }, /pick one of/],
  ];
  for (const [name, raw, re] of cases) assert.match(errorsOf(name, raw).join(' | '), re, `${name} ${JSON.stringify(raw)}`);
  for (const r of I.CATALOG) assert.deepEqual(errorsOf(r.name, {}), [], `${r.name}: the defaults are valid`);
});

test('generated code keeps secrets out and escapes free text', () => {
  const vpn = I.generate(res('VPN Gateway'), { site: 'branch', site_ip: '198.51.100.10', site_prefixes: '192.168.10.0/24' }, I.FORMATS).code;
  assert.match(vpn.Bicep, /@secure\(\)\n@description\('Shared key \(PSK\) of the site-to-site connection'\)\nparam vpnSharedKey string\n/);
  assert.match(vpn.ARM, /"vpnSharedKey": \{\n\s+"type": "securestring"/);
  assert.match(vpn.Terraform, /sensitive\s+= true/);
  assert.match(vpn.Terraform, /shared_key\s+= var\.vpn_shared_key/);
  const tags = I.generate(res('Subnet'), {}, I.FORMATS).code; // a subnet has no tags or location: they belong to the VNet
  assert.doesNotMatch(tags.ARM, /"location"|"tags"/);
  const fw = I.generate(res('Azure Firewall'), { tags: "note=a'b ${x} [y" }, I.FORMATS).code;
  assert.match(fw.Bicep, /note: 'a\\'b \\\$\{x\} \[y'/);
  assert.match(fw.Terraform, /"note" = "a'b \$\$\{x\} \[y"/);
  assert.match(fw.ARM, /"note": "a'b \$\{x\} \[y"/);
});

test('private DNS zone names come from environment(), so the Bicep linter accepts them', () => {
  const pe = I.generate(res('Private Endpoint'), {}, I.FORMATS).code;
  assert.match(pe.Bicep, /name: 'privatelink\.blob\.\$\{environment\(\)\.suffixes\.storage\}'/);
  assert.match(pe.ARM, /"name": "\[format\('privatelink\.blob\.\{0\}', environment\(\)\.suffixes\.storage\)\]"/);
  assert.match(pe.ARM, /"name": "\[format\('\{0\}\/\{1\}', format\('privatelink\.blob\.\{0\}', environment\(\)\.suffixes\.storage\), 'link-vnet-goose-dev'\)\]"/);
  assert.match(pe.Terraform, /name\s+= "privatelink\.blob\.core\.windows\.net"/);
});

// Build a network step by step, as the IaC tab does: each form makes code, and the ARM template goes to the canvas.
// Each step also checks that the Terraform and Bicep code give the same items as the ARM template.
function builder() {
  const topo = { items: [] };
  const step = (name, raw) => {
    const r = res(name), { code, errors } = I.generate(r, raw, I.FORMATS);
    assert.deepEqual(errors, [], name);
    const [tf, bicep, arm] = [['main.tf', 'Terraform'], ['main.bicep', 'Bicep'], ['main.json', 'ARM']].map(([file, f]) => M.importFiles([{ name: file, text: code[f] }], topo, E));
    assert.deepEqual(tf.items, arm.items, `${name}: Terraform vs ARM`);
    assert.deepEqual(bicep.items, arm.items, `${name}: Bicep vs ARM`);
    topo.items.push(...arm.items);
    return arm;
  };
  return { topo, step, get: n => byName(topo.items, n) };
}

test('the builder makes a working hub network on the canvas', () => {
  const { topo, step, get } = builder();
  step('Virtual Network', { name: 'vnet-hub', address_space: '10.0.0.0/16', subnets: 'snet-web=10.0.2.0/24' });
  step('Route Table (UDRs)', { name: 'rt-app', routes: 'to-fw,0.0.0.0/0,VirtualAppliance,10.0.3.4\nlocal,10.0.0.0/16,VnetLocal' });
  step('NAT Gateway', { name: 'ng-web' });
  step('Subnet', { name: 'snet-app', vnet: 'vnet-hub', prefix: '10.0.1.0/24', route_table: 'rt-app' });
  step('Subnet', { name: 'AzureFirewallSubnet', vnet: 'vnet-hub', prefix: '10.0.3.0/26' });
  step('Subnet', { name: 'GatewaySubnet', vnet: 'vnet-hub', prefix: '10.0.4.0/27' });
  step('Subnet', { name: 'AzureBastionSubnet', vnet: 'vnet-hub', prefix: '10.0.5.0/26' });
  step('Subnet', { name: 'snet-agw', vnet: 'vnet-hub', prefix: '10.0.6.0/24' });
  step('Subnet', { name: 'snet-nat', vnet: 'vnet-hub', prefix: '10.0.7.0/24', nat_gateway: 'ng-web', service_endpoints: ['Microsoft.Storage'] });
  step('Azure Firewall', { name: 'afw-hub', vnet: 'vnet-hub', rules: 'allow-dns,UDP,10.0.0.0/16,8.8.8.8,53' });
  step('Linux Virtual Machine', { name: 'vm-app', vnet: 'vnet-hub', subnet: 'snet-app' });
  step('Azure Bastion', { name: 'bas-hub', vnet: 'vnet-hub' });
  step('VPN Gateway', { name: 'vgw-hub', vnet: 'vnet-hub', bgp: true, asn: 65010, site: 'branch', site_ip: '198.51.100.10', site_prefixes: '192.168.10.0/24' });
  step('Load Balancer', { name: 'lb-app', kind: 'Internal', vnet: 'vnet-hub', subnet: 'snet-web', private_ip: '10.0.2.10', backends: '10.0.1.4' });
  step('Application Gateway', { name: 'agw-app', vnet: 'vnet-hub', subnet: 'snet-agw', backends: '10.0.1.4\napp.contoso.com', waf_mode: 'Detection' });
  step('Storage Account', { name: 'stpocket123' });
  step('Private Endpoint', { name: 'pe-st', vnet: 'vnet-hub', subnet: 'snet-web', target: 'stpocket123' });
  step('Virtual Network', { name: 'vnet-spoke', address_space: '10.1.0.0/16', subnets: 'snet-s1=10.1.1.0/24' });
  step('VNet Peering', { vnet: 'vnet-hub', remote_vnet: 'vnet-spoke', allow_gateway_transit: true, use_remote_gateways: true });

  // items and their links, from the form values
  assert.equal(get('snet-app').routeTable, get('rt-app').id);
  assert.deepEqual(get('rt-app').routes.map(r => [r.prefix, r.nextHopType, r.nextHopIp]), [['0.0.0.0/0', 'VirtualAppliance', '10.0.3.4'], ['10.0.0.0/16', 'VirtualNetwork', '']]);
  assert.deepEqual([get('snet-nat').natGateway, get('snet-nat').serviceEndpoints], [get('ng-web').id, ['Storage']]);
  assert.equal(get('afw-hub').ip, '10.0.3.4');                     // first usable address: Azure reserves .0 to .3
  assert.deepEqual(get('afw-hub-policy').networkRules.map(r => [r.protocol, r.source, r.destination, r.ports]), [['UDP', '10.0.0.0/16', '8.8.8.8', '53']]);
  assert.equal(get('afw-hub').policy, get('afw-hub-policy').id);
  assert.deepEqual([get('vgw-hub').bgp, get('vgw-hub').asn, get('vgw-hub').subnet], [true, 65010, get('GatewaySubnet').id]);
  assert.deepEqual([get('branch').type, get('branch').publicIp, get('branch').addressSpace], ['onprem', '198.51.100.10', '192.168.10.0/24']);
  assert.equal(get('vgw-hub-to-branch').sharedKey, get('branch').vpnSharedKey); // a placeholder on both ends, never a real key
  assert.deepEqual([get('lb-app').kind, get('lb-app').ip, get('lb-app').backends], ['Internal', '10.0.2.10', [get('vm-app').id]]);
  assert.deepEqual([get('agw-app').sku, get('agw-app').rules[0].backends], ['WAF_v2', 'vm-app, app.contoso.com']); // 10.0.1.4 is vm-app
  assert.equal(get('agw-app-waf').mode, 'Detection');
  assert.deepEqual([get('pe-st').target, get('pe-st').dnsZone], [get('stpocket123').id, get('privatelink.blob.core.windows.net').id]);
  assert.deepEqual(get('privatelink.blob.core.windows.net').links, [get('vnet-hub').id]);
  const p = topo.items.find(i => i.type === 'peering');
  assert.deepEqual([p.from, p.to, p.allowGatewayTransit, p.useRemoteGateways], [get('vnet-hub').id, get('vnet-spoke').id, true, true]);

  // traces follow Azure rules
  const run = (dst, protocol, port) => E.trace(topo, { src: get('vm-app').id, dst, protocol, port });
  const dns = run('8.8.8.8', 'UDP', 53), web = run('8.8.8.8', 'TCP', 443);
  assert.ok(dns.hops.some(h => h.at === get('afw-hub').id), 'the UDR sends internet traffic to the firewall');
  assert.equal(dns.result, 'delivered');                           // the network rule allows DNS to 8.8.8.8
  assert.equal(web.result, 'blocked');                              // no rule allows HTTPS: Azure Firewall denies by default
  assert.match(web.hops.at(-1).msg, /afw-hub|firewall|Firewall/);
  const st = run('stpocket123.blob.core.windows.net', 'TCP', 443);  // the private DNS zone answers with the private endpoint IP
  assert.equal(st.result, 'delivered');
  assert.ok(st.hops.some(h => h.at === get('pe-st').id), 'the packet goes to the private endpoint');
});
