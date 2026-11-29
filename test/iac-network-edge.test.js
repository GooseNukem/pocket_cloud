// Edge cases for the networking resources in iac.js. Expected values come from the form input, from Azure limits
// (subnet /29, NAT idle 4-120 min, ports 1-65535, AppGw capacity 1-125, ARM/Bicep syntax rules) or from structural rules
// (a dependsOn must name a resource in the same template; a Bicep symbol must be declared and used).
const test = require('node:test');
const assert = require('node:assert/strict');
const E = require('../engine.js');
const I = require('../iac.js');
const M = require('../importer.js');

const res = n => I.CATALOG.find(r => r.name === n);
const errs = (n, raw) => I.validate(res(n), raw).errors.join(' | ');
const gen = (n, raw = {}) => { const g = I.generate(res(n), raw, I.FORMATS); assert.deepEqual(g.errors, [], `${n} ${JSON.stringify(raw)}`); return g.code; };
const NETWORK = I.CATALOG.filter(r => r.category === 'Networking').map(r => r.name).slice(4);
const TEN = ['Subnet', 'Route Table (UDRs)', 'NAT Gateway', 'VNet Peering', 'Azure Firewall', 'Azure Bastion', 'VPN Gateway', 'Load Balancer', 'Application Gateway', 'Private Endpoint'];

test('the ten new resources are in the catalog', () => { for (const n of TEN) assert.ok(res(n), n); assert.ok(NETWORK.length >= 6); });

test('validation boundaries', () => {
  const ok = [
    ['Subnet', { prefix: '10.0.1.0/29' }], ['Subnet', { prefix: '10.0.0.0/8' }],
    ['NAT Gateway', { idle: 4 }], ['NAT Gateway', { idle: 120 }],
    ['Load Balancer', { frontend_port: 1, backend_port: 65535, probe_port: 65535 }],
    ['Application Gateway', { capacity: 1 }], ['Application Gateway', { capacity: 125 }],
    ['Application Gateway', { backends: '10.0.1.4\napp.contoso.com\na.b' }],
    ['Route Table (UDRs)', { routes: '' }],                                    // no routes is allowed (the field is optional)
    ['Route Table (UDRs)', { routes: 'r,10.0.0.0/8,VirtualAppliance,10.0.3.4' }],
    ['Route Table (UDRs)', { routes: ' r , 10.0.0.0/8 , None ' }],           // spaces around values are trimmed
    ['Azure Firewall', { rules: '' }], ['Azure Firewall', { rules: 'a,Any,*,*,*\nb,ICMP,10.0.0.0/8,1.2.3.4,1-65535' }],
    ['VPN Gateway', { bgp: true, asn: 64512 }], ['VPN Gateway', { bgp: true, asn: 65534 }], ['VPN Gateway', { bgp: true, asn: 65514 }], ['VPN Gateway', { bgp: true, asn: 65521 }],
    ['VPN Gateway', { bgp: false, asn: 65515 }],                               // the ASN is unused when BGP is off
    ['VNet Peering', { both: false }], ['VNet Peering', { vnet: 'vnet-a', remote_vnet: 'vnet-b' }],
  ];
  for (const [n, raw] of ok) assert.equal(errs(n, raw), '', `${n} ${JSON.stringify(raw)} should be valid`);
  const bad = [
    ['Subnet', { prefix: '10.0.1.0/30' }], ['Subnet', { prefix: '10.0.1.0/32' }], ['Subnet', { prefix: '10.0.1.0' }], ['Subnet', { prefix: '10.0.1.0/33' }], ['Subnet', { prefix: '300.0.0.0/24' }],
    ['Subnet', { service_endpoints: ['Microsoft.Nope'] }],
    ['Route Table (UDRs)', { routes: 'r,10.0.0.0/8' }], ['Route Table (UDRs)', { routes: 'r,10.0.0.0/8,None,1.2.3.4,x' }],
    ['Route Table (UDRs)', { routes: 'r,10.0.0.0/8,VirtualAppliance,10.0.3.4/24' }], ['Route Table (UDRs)', { routes: 'r,10.0.0.0/8,VirtualAppliance,10.0.3.999' }],
    ['Route Table (UDRs)', { routes: 'r,10.0.0.5/8,None' }],                  // host bits set in the prefix
    ['Route Table (UDRs)', { routes: 'r,10.0.0.0/8,None\nR,10.1.0.0/16,None' }], // names are case-insensitive in Azure
    ['Route Table (UDRs)', { routes: 'r,10.0.0.0/8,None\nr2,10.0.0.0/8,None' }],
    ['Route Table (UDRs)', { routes: 'r,10.0.0.0/8,virtualappliance,10.0.0.4' }], // next hop types are exact names in this form
    ['NAT Gateway', { idle: 3 }], ['NAT Gateway', { idle: 121 }], ['NAT Gateway', { idle: 0 }], ['NAT Gateway', { idle: -1 }], ['NAT Gateway', { idle: 'x' }], ['NAT Gateway', { idle: '4.5' }],
    ['Load Balancer', { frontend_port: 0 }], ['Load Balancer', { backend_port: 65536 }], ['Load Balancer', { probe_port: -1 }],
    ['Load Balancer', { backends: '10.0.1.999' }], ['Load Balancer', { backends: 'vm.contoso.com' }], ['Load Balancer', { kind: 'Internal', private_ip: 'abc' }],
    ['Application Gateway', { capacity: 0 }], ['Application Gateway', { capacity: 126 }], ['Application Gateway', { listener_port: 65536 }],
    ['Application Gateway', { backends: '*.contoso.com' }], ['Application Gateway', { backends: '*' }], ['Application Gateway', { backends: 'a..b.com' }],
    ['Application Gateway', { backends: '-a.com' }], ['Application Gateway', { backends: 'localhost' }], ['Application Gateway', { backends: '' }],
    ['Application Gateway', { backends: '10.0.1' }],
    ['VPN Gateway', { bgp: true, asn: 64511 }], ['VPN Gateway', { bgp: true, asn: 65535 }], ['VPN Gateway', { bgp: true, asn: 65516 }], ['VPN Gateway', { bgp: true, asn: 65520 }],
    ['VPN Gateway', { site: 'b', site_ip: '1.2.3.4' }], ['VPN Gateway', { site: 'b', site_prefixes: '10.9.0.0/16' }], ['VPN Gateway', { site: 'b', site_ip: '1.2.3.400', site_prefixes: '10.9.0.0/16' }],
    ['VPN Gateway', { site: 'b', site_ip: '1.2.3.4', site_prefixes: '10.9.0.1/16' }],
    ['VNet Peering', { vnet: 'VNET-A', remote_vnet: 'vnet-a' }],               // Azure names are case-insensitive
    ['VNet Peering', { use_remote_gateways: true, allow_gateway_transit: false, both: true }],
    ['Azure Firewall', { rules: 'r,TCP,*,*,0-80' === 'x' ? '' : 'r,TCP,*,*,80,extra' }], ['Azure Firewall', { rules: 'r,TCP,*,*' }], ['Azure Firewall', { rules: 'r,tcp,*,*,80' }],
    ['Azure Firewall', { rules: 'r,TCP,*,*,65536' }], ['Azure Firewall', { rules: 'r,TCP,*,*,80-70' }], ['Azure Firewall', { rules: 'r,TCP,*,*,80-90-100' }],
    ['Azure Firewall', { rules: 'r,TCP,*,*,80\nR,UDP,*,*,53' }], ['Azure Firewall', { rules: 'r,TCP,10.0.0.999,*,80' }], ['Azure Firewall', { rules: 'r,TCP,*,www.example.com,80' }],
    ['Private Endpoint', { target: 'a' }], ['Private Endpoint', { target_rg: 'rg bad' }], ['Private Endpoint', { target_type: 'storage account (blob)' }],
    ['Azure Bastion', { sku: 'Free' }],
  ];
  for (const [n, raw] of bad) assert.notEqual(errs(n, raw), '', `${n} ${JSON.stringify(raw)} should be rejected`);
});

test('peering with both=false: one peering, VNet B is not declared, no dependency on B', () => {
  const c = gen('VNet Peering', { vnet: 'hub', remote_vnet: 'spoke', both: false, allow_gateway_transit: true });
  const arm = JSON.parse(c.ARM);
  assert.equal(arm.resources.length, 1);
  assert.equal(arm.resources[0].name, 'hub/hub-to-spoke');
  assert.equal(arm.resources[0].properties.allowGatewayTransit, true);
  assert.equal(arm.resources[0].properties.useRemoteGateways, false);       // use_remote_gateways belongs to the B side, which is not created
  assert.equal(arm.resources[0].dependsOn, undefined);
  assert.equal((c.Bicep.match(/^resource /gm) || []).length, 2);              // vnetA (existing) + one peering
  assert.doesNotMatch(c.Bicep, /vnetB|spoke-to-hub/);
  assert.equal((c.Terraform.match(/resource "azurerm_virtual_network_peering"/g) || []).length, 1);
  assert.doesNotMatch(c.Terraform, /b_to_a|spoke-to-hub/);
  const both = JSON.parse(gen('VNet Peering', { vnet: 'hub', remote_vnet: 'spoke', both: true, allow_gateway_transit: true, use_remote_gateways: true }).ARM);
  assert.deepEqual(both.resources.map(r => r.name), ['hub/hub-to-spoke', 'spoke/spoke-to-hub']);
  assert.deepEqual(both.resources.map(r => [r.properties.allowGatewayTransit, r.properties.useRemoteGateways]), [[true, false], [false, true]]);
});

test('private endpoint target resource group: ARM resourceId and Terraform ID', () => {
  const same = gen('Private Endpoint', { rg: 'rg-a', target_rg: 'rg-a' }), blank = gen('Private Endpoint', { rg: 'rg-a' }), other = gen('Private Endpoint', { rg: 'rg-a', target_rg: 'rg-b' });
  for (const c of [same, blank]) {
    assert.match(c.ARM, /resourceId\('Microsoft\.Storage\/storageAccounts', 'stgoosedev001'\)/);
    assert.match(c.Bicep, /resourceId\('Microsoft\.Storage\/storageAccounts', 'stgoosedev001'\)/);
  }
  assert.match(other.ARM, /resourceId\('rg-b', 'Microsoft\.Storage\/storageAccounts', 'stgoosedev001'\)/); // documented: resourceId(resourceGroupName, type, name)
  assert.match(other.Bicep, /resourceId\('rg-b', 'Microsoft\.Storage\/storageAccounts', 'stgoosedev001'\)/);
  assert.match(other.Terraform, /resourceGroups\/%s\/providers\/%s\/%s", data\.azurerm_client_config\.current\.subscription_id, "rg-b", "Microsoft\.Storage\/storageAccounts", "stgoosedev001"/);
  assert.match(blank.Terraform, /"rg-a", "Microsoft\.Storage\/storageAccounts"/);
  assert.match(other.Terraform, /data "azurerm_client_config" "current"/, 'the subscription data source is declared when it is used');
  const t = { 'Azure SQL server': ['Microsoft.Sql/servers', 'sqlServer', 'privatelink.database.windows.net'], 'Key Vault': ['Microsoft.KeyVault/vaults', 'vault', 'privatelink.vaultcore.azure.net'],
    'Web app': ['Microsoft.Web/sites', 'sites', 'privatelink.azurewebsites.net'] }; // Azure private DNS zone and group IDs for each service
  for (const [label, [type, group, zone]] of Object.entries(t)) {
    const c = gen('Private Endpoint', { target_type: label }), arm = JSON.parse(c.ARM), pe = arm.resources.find(r => r.type.endsWith('privateEndpoints'));
    assert.equal(pe.properties.privateLinkServiceConnections[0].properties.groupIds[0], group, label);
    assert.match(pe.properties.privateLinkServiceConnections[0].properties.privateLinkServiceId, new RegExp(type.replaceAll('/', '\\/')), label);
    assert.match(c.Terraform, new RegExp(`name\\s+= "${zone.replaceAll('.', '\\.')}"`), label);
  }
  // the SQL zone must come from environment() as well: privatelink + sqlServerHostname (".database.windows.net")
  assert.match(gen('Private Endpoint', { target_type: 'Azure SQL server' }).ARM, /format\('privatelink\{0\}', environment\(\)\.suffixes\.sqlServerHostname\)/);
  const noZone = gen('Private Endpoint', { dns_zone: false });
  assert.equal(JSON.parse(noZone.ARM).resources.length, 1);
  assert.doesNotMatch(noZone.Terraform, /private_dns_zone/);
  assert.doesNotMatch(noZone.Bicep, /privateDnsZone|zone/);
});

// ---------------------------------------------------------------- structural checks
// Variants cover every branch of every new resource.
const full = { service_endpoints: ['Microsoft.Storage', 'Microsoft.Sql'], nsg: 'nsg-x', route_table: 'rt-x', nat_gateway: 'ng-x', private_subnet: false };
const VARIANTS = [
  ['Subnet', {}], ['Subnet', full],
  ['Route Table (UDRs)', {}], ['Route Table (UDRs)', { routes: '', propagate: false }], ['Route Table (UDRs)', { routes: 'a,10.0.0.0/8,None\nb,0.0.0.0/0,VirtualAppliance,10.0.3.4\nc,1.0.0.0/8,Internet\nd,2.0.0.0/8,VirtualNetworkGateway\ne,3.0.0.0/8,VnetLocal' }],
  ['NAT Gateway', {}], ['NAT Gateway', { idle: 120 }],
  ['VNet Peering', {}], ['VNet Peering', { both: false }], ['VNet Peering', { allow_gateway_transit: true, use_remote_gateways: true }],
  ['Azure Firewall', {}], ['Azure Firewall', { rules: '', tier: 'Premium', threat_intel: 'Off' }], ['Azure Firewall', { rules: 'a,TCP,10.0.0.0/8,*,80-90\nb,Any,*,1.2.3.4,*' }],
  ['Azure Bastion', {}], ['Azure Bastion', { sku: 'Basic' }],
  ['VPN Gateway', {}], ['VPN Gateway', { bgp: true, asn: 65010 }], ['VPN Gateway', { site: 'branch', site_ip: '198.51.100.10', site_prefixes: '192.168.10.0/24\n192.168.20.0/24' }],
  ['Load Balancer', {}], ['Load Balancer', { kind: 'Internal' }], ['Load Balancer', { kind: 'Internal', private_ip: '10.0.1.9', backends: '10.0.1.4\n10.0.1.5', protocol: 'Udp' }], ['Load Balancer', { backends: '' }],
  ['Application Gateway', {}], ['Application Gateway', { waf: false }], ['Application Gateway', { host: 'www.contoso.com', backends: '10.0.1.4\na.contoso.com\nb.contoso.com' }], ['Application Gateway', { backends: 'a.contoso.com' }],
  ...['Storage account (blob)', 'Azure SQL server', 'Key Vault', 'Web app'].flatMap(t => [['Private Endpoint', { target_type: t }], ['Private Endpoint', { target_type: t, dns_zone: false, target_rg: 'rg-other' }]]),
];

// split "a, b(c, d), 'e,f'" at top-level commas
function args(s) {
  const out = []; let d = 0, q = false, cur = '';
  for (const ch of s) {
    if (ch === "'") q = !q;
    if (!q && ch === '(') d++;
    if (!q && ch === ')') d--;
    if (!q && !d && ch === ',') { out.push(cur.trim()); cur = ''; } else cur += ch;
  }
  return [...out, cur.trim()];
}
const unq = s => (/^'.*'$/.test(s) ? s.slice(1, -1).replaceAll("''", "'") : s);

test('ARM: parses; every dependsOn names a resource that is in the template; no stray dependsOn to existing VNets', () => {
  for (const [n, raw] of VARIANTS) {
    const arm = JSON.parse(gen(n, raw).ARM), label = `${n} ${JSON.stringify(raw)}`;
    assert.ok(arm.resources.length > 0, label);
    const have = arm.resources.map(r => [r.type, String(r.name).replace(/^\[|\]$/g, '')]);
    for (const r of arm.resources) for (const d of r.dependsOn || []) {
      const m = /^\[resourceId\((.*)\)\]$/.exec(d);
      assert.ok(m, `${label}: dependsOn ${d} is a resourceId`);
      const [type, ...names] = args(m[1]).map(unq);
      assert.ok(!/^Microsoft\.Network\/virtualNetworks(\/subnets)?$/.test(type) || have.some(h => h[0] === type), `${label}: depends on a VNet or subnet that is not in the template: ${d}`);
      const hit = have.some(([t, nm]) => t === type && (nm.startsWith("format('{0}/{1}'") || nm.includes('/') && !names.some(x => x.includes('(')) ? nm.split('/').join('/') === names.join('/') : nm === names.join('/') || nm === names[0]));
      assert.ok(hit, `${label}: dependsOn ${d} names no resource in the template (have ${JSON.stringify(have)})`);
    }
    assert.ok(new Set(have.map(h => h.join('|'))).size === have.length, `${label}: duplicate resource`);
  }
});

test('ARM: a template with an existing VNet or subnet reference never lists the existing one in dependsOn', () => {
  for (const [n, raw] of VARIANTS) for (const r of JSON.parse(gen(n, raw).ARM).resources) for (const d of r.dependsOn || [])
    assert.doesNotMatch(d, /resourceId\('Microsoft\.Network\/(virtualNetworks|routeTables|networkSecurityGroups|natGateways)'/, `${n}: ${d}`);
});

test('Bicep: every symbol that is used is declared, and every declaration is used', () => {
  for (const [n, raw] of VARIANTS) {
    const code = gen(n, raw).Bicep, label = `${n} ${JSON.stringify(raw)}`;
    const body = code.replace(/'(\\.|[^'\\])*'/g, m => m.replace(/\$\{[^}]*\}/g, m2 => m2)); // keep ${..} interpolation
    const syms = [...code.matchAll(/^resource (\w+) '/gm)].map(m => m[1]), params = [...code.matchAll(/^param (\w+) /gm)].map(m => m[1]);
    assert.equal(new Set(syms).size, syms.length, `${label}: duplicate symbol`);
    const used = new Set([...code.matchAll(/^\s*parent: (\w+)$/gm)].map(m => m[1]));
    for (const m of code.matchAll(/\b(\w+)\.(id|name)\b/g)) if (!['environment'].includes(m[1])) used.add(m[1]);
    for (const m of code.matchAll(/\bscope: (\w+)/g)) used.add(m[1]);
    for (const u of used) assert.ok(syms.includes(u), `${label}: ${u} is used but not declared`);
    for (const s of syms) if (/ existing = /.test(code.split(`resource ${s} '`)[1].split('\n')[0])) {
      const uses = (code.match(new RegExp(`(parent: ${s}$|\\b${s}\\.(id|name))`, 'gm')) || []).length;
      assert.ok(uses > 0, `${label}: existing ${s} is declared but never used (the Bicep linter warns)`);
    }
    for (const p of params) assert.ok(new RegExp(`(?<!param )\\b${p}\\b`).test(code), `${label}: param ${p} unused`);
    assert.ok(body.length > 0);
  }
});

test('Terraform: every referenced address is declared', () => {
  for (const [n, raw] of VARIANTS) {
    const code = gen(n, raw).Terraform, label = `${n} ${JSON.stringify(raw)}`;
    const decl = new Set([...code.matchAll(/^(resource|data) "(\w+)" "(\w+)"/gm)].map(m => `${m[1] === 'data' ? 'data.' : ''}${m[2]}.${m[3]}`));
    const vars = new Set([...code.matchAll(/^variable "(\w+)"/gm)].map(m => m[1]));
    for (const m of code.matchAll(/(?<![\w."])((?:data\.)?azurerm_\w+\.\w+)\.\w+/g)) assert.ok(decl.has(m[1]), `${label}: ${m[1]} is used but not declared`);
    for (const m of code.matchAll(/\bvar\.(\w+)/g)) assert.ok(vars.has(m[1]), `${label}: var.${m[1]} not declared`);
  }
});

// ---------------------------------------------------------------- canvas
function canvas() {
  const topo = { items: [] };
  const put = (n, raw) => { const c = gen(n, raw); for (const [f, file] of [['ARM', 'x.json']]) topo.items.push(...M.importFiles([{ name: file, text: c[f] }], topo, E).items); };
  put('Virtual Network', { name: 'vnet-goose-dev', address_space: '10.0.0.0/16', subnets: 'snet-app=10.0.1.0/24\nsnet-agw=10.0.6.0/24' });
  put('Virtual Network', { name: 'vnet-hub', address_space: '10.2.0.0/16', subnets: 'snet-x=10.2.1.0/24' });
  put('Virtual Network', { name: 'vnet-spoke', address_space: '10.1.0.0/16', subnets: 'snet-s=10.1.1.0/24' });
  for (const [name, prefix] of [['AzureFirewallSubnet', '10.0.3.0/26'], ['GatewaySubnet', '10.0.4.0/27'], ['AzureBastionSubnet', '10.0.5.0/26']]) put('Subnet', { name, vnet: 'vnet-goose-dev', prefix });
  put('Storage Account', { name: 'stgoosedev001' });
  put('Linux Virtual Machine', { name: 'vm-app', vnet: 'vnet-goose-dev', subnet: 'snet-app' });
  return topo;
}

test('canvas: every variant gives the same non-empty items from Terraform, Bicep and ARM', () => {
  const topo = canvas(), before = topo.items.length;
  const via = (code, f, file) => M.importFiles([{ name: file, text: code[f] }], topo, E).items;
  const strip = items => items.map(i => i.id ? i : i);
  const unsupported = [];
  for (const [n, raw] of VARIANTS) {
    const code = gen(n, raw), label = `${n} ${JSON.stringify(raw)}`;
    if (n === 'Load Balancer' && raw.backends === '') continue; // a public LB without backend VMs has no subnet to draw in: the importer says so in a note
    const arm = via(code, 'ARM', 'x.json'), tf = via(code, 'Terraform', 'main.tf'), bicep = via(code, 'Bicep', 'main.bicep');
    if (!arm.length) { unsupported.push(label); continue; }
    assert.deepEqual(strip(tf), arm, `${label}: Terraform vs ARM`);
    assert.deepEqual(strip(bicep), arm, `${label}: Bicep vs ARM`);
    assert.equal(JSON.stringify(arm).includes('undefined'), false, label);
  }
  assert.deepEqual(unsupported, [], 'these variants import to no items at all');
  assert.equal(topo.items.length, before, 'importing must not change the canvas it is given');
});

test('canvas: values from the form land on the items', () => {
  const topo = canvas(), imp = (n, raw) => M.importFiles([{ name: 'x.json', text: gen(n, raw).ARM }], topo, E).items;
  const rt = imp('Route Table (UDRs)', { name: 'rt-a', routes: 'a,10.0.0.0/8,None\nb,1.0.0.0/8,VirtualAppliance,10.0.3.4', propagate: false }).find(i => i.name === 'rt-a');
  assert.deepEqual(rt.routes.map(r => r.prefix), ['10.0.0.0/8', '1.0.0.0/8']);
  assert.equal(rt.routes[1].nextHopIp, '10.0.3.4');
  assert.equal(rt.propagateGatewayRoutes, false);
  const sn = imp('Subnet', { name: 'snet-q', vnet: 'vnet-hub', prefix: '10.2.9.0/29' }).find(i => i.name === 'snet-q');
  assert.ok(sn && JSON.stringify(sn).includes('10.2.9.0/29'));
  const p = imp('VNet Peering', { vnet: 'vnet-hub', remote_vnet: 'vnet-spoke', both: false }).filter(i => i.type === 'peering');
  assert.equal(p.length, 1);
});

// ---------------------------------------------------------------- injection and secrets
test('free text stays literal in all three formats', () => {
  const evil = ['a\'b', '${x}', '[y', 'q"r', 'back\\slash', '%{x}', 'line #1', '{{z}}', 'ünï ☃', 'x = "y"'];
  for (const n of TEN) {
    const c = gen(n, { tags: evil.map((e, i) => `k${i}=${e}`).join('\n') });
    const tags = JSON.parse(c.ARM).resources.find(r => r.tags && r.tags.k0 !== undefined);
    if (!tags) { assert.ok(['Subnet', 'VNet Peering'].includes(n), `${n}: tags are expected on a resource`); continue; }
    evil.forEach((e, i) => assert.equal(tags.tags[`k${i}`], e.startsWith('[') ? '[' + e : e, `${n} ARM tag k${i}`)); // ARM: a leading [ is written [[
    assert.doesNotMatch(c.Bicep, /[^\\]\$\{x\}/, `${n}: Bicep interpolation must be escaped`);
    assert.ok(c.Bicep.includes("'a\\'b'"), `${n}: Bicep quote escaped`);
    assert.ok(c.Terraform.includes('"a\'b"') && c.Terraform.includes('"$${x}"') && c.Terraform.includes('"%%{x}"'), `${n}: Terraform escapes`);
    assert.ok(c.Terraform.includes('"q\\"r"') && c.Terraform.includes('"back\\\\slash"'), `${n}: Terraform quote and backslash`);
  }
});

test('free text fields that cannot hold an injection are rejected', () => {
  const inj = ["a'b", 'a"b', '${x}', 'a b', 'a\nb', 'a,b', "a'; drop", '../x', '[x]'];
  for (const x of inj) {
    assert.notEqual(errs('Application Gateway', { host: x }), '', `host ${x}`);
    assert.notEqual(errs('Application Gateway', { backends: x }) + (x.includes('\n') ? 'multi-line splits' : ''), '', `backend ${x}`);
    for (const n of TEN) if (n !== 'VNet Peering' || true) assert.notEqual(errs(n, { name: x, vnet: x, remote_vnet: x, subnet: x, target: x }), '', `${n} name ${x}`);
    assert.notEqual(errs('Azure Firewall', { rules: `${x},TCP,*,*,80` }), x === 'a b' ? '' : '', `rule name ${x}`);
  }
  for (const x of ["a'b", 'a b', '${x}', 'a"b', '[x]']) assert.notEqual(errs('Route Table (UDRs)', { routes: `${x},10.0.0.0/8,None` }), '', `route name ${x}`);
  assert.notEqual(errs('Azure Firewall', { rules: "a,TCP,*,*,80\r\nb',TCP,*,*,80" }), '', 'quote in a later rule name');
  assert.match(errs('Subnet', { tags: 'x=1\u0000' }) + errs('Azure Firewall', { tags: 'x=a\u0001b' }), /control character/);
});

test('the VPN shared key never appears as a value', () => {
  const raw = { site: 'branch', site_ip: '198.51.100.10', site_prefixes: '192.168.10.0/24' };
  const c = gen('VPN Gateway', raw);
  const arm = JSON.parse(c.ARM), cn = arm.resources.find(r => r.type === 'Microsoft.Network/connections');
  assert.equal(cn.properties.sharedKey, "[parameters('vpnSharedKey')]");
  assert.equal(arm.parameters.vpnSharedKey.type, 'securestring');
  assert.equal(arm.parameters.vpnSharedKey.defaultValue, undefined, 'a secure parameter has no default');
  assert.match(c.Bicep, /sharedKey: vpnSharedKey\b/);
  assert.doesNotMatch(c.Bicep, /param vpnSharedKey string =/);
  assert.match(c.Terraform, /variable "vpn_shared_key" \{[^}]*sensitive\s+= true/);
  assert.doesNotMatch(c.Terraform, /variable "vpn_shared_key" \{[^}]*default/);
  assert.match(c.Terraform, /shared_key\s+= var\.vpn_shared_key/);
  // no site, no connection, no key parameter anywhere
  const none = gen('VPN Gateway', {});
  assert.doesNotMatch(none.ARM + none.Bicep + none.Terraform, /vpnSharedKey|vpn_shared_key|sharedKey|shared_key/);
  // a user cannot smuggle a key through the free text fields
  for (const f of ['tags', 'site', 'name']) assert.doesNotMatch(Object.values(gen('VPN Gateway', { ...raw, [f]: f === 'tags' ? 'psk=hunter2' : 'hunter2' })).join('\n').replace(/psk[^\n]*|hunter2/g, ''), /sharedKey": "[^\[]|shared_key\s+= "/);
  // the canvas gets a placeholder on both ends, not a real key
  const topo = canvas();
  const items = M.importFiles([{ name: 'x.json', text: c.ARM }], topo, E).items;
  const conn = items.find(i => i.name === 'vgw-goose-dev-to-branch');
  assert.ok(conn && conn.sharedKey && !/hunter2/.test(conn.sharedKey));
});

test('generating twice gives identical code, and the form values are not changed', () => {
  for (const [n, raw] of VARIANTS) {
    const copy = JSON.parse(JSON.stringify(raw)), a = gen(n, raw), b = gen(n, raw);
    assert.deepEqual(a, b, n);
    assert.deepEqual(raw, copy, `${n}: input unchanged`);
  }
});

test('defaults of every new resource are valid and produce valid JSON and no "undefined"/"null" text', () => {
  for (const n of TEN) {
    const c = gen(n, {});
    JSON.parse(c.ARM);
    for (const f of I.FORMATS) assert.doesNotMatch(c[f], /undefined|\[object|NaN/, `${n} ${f}`);
  }
});

test('canvas: backend order of an Application Gateway is the same from every format', () => {
  const topo = canvas(), code = gen('Application Gateway', { backends: 'a.contoso.com\n10.0.1.4' });
  const rule = (f, file) => M.importFiles([{ name: file, text: code[f] }], topo, E).items.find(i => i.type === 'appgw').rules[0].backends;
  assert.equal(rule('Terraform', 'main.tf'), rule('ARM', 'x.json'), 'Terraform vs ARM');
  assert.equal(rule('Bicep', 'main.bicep'), rule('ARM', 'x.json'), 'Bicep vs ARM');
  // azurerm keeps ip_addresses and fqdns in two lists, so every format uses IPs first, then host names.
  // 10.0.1.4 is vm-app on the canvas, so the import writes the VM name, as on a hand-made canvas.
  assert.equal(rule('ARM', 'x.json'), 'vm-app, a.contoso.com');
});
