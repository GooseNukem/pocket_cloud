// Edge cases for the newer importer types. Expected values come from the input text and from documented Azure, AWS and Terraform behaviour.
const test = require('node:test');
const assert = require('node:assert/strict');
const E = require('../engine.js');
const M = require('../importer.js');

const imp = (name, text, topo = { items: [] }) => M.importFiles([{ name, text }], topo, E);
const byName = (items, name) => items.find(i => i.name === name);
const ofType = (items, t) => items.filter(i => i.type === t);
const noSecret = r => assert.ok(!/s3cret/.test(JSON.stringify(r)), 'the shared key must not appear in items or notes');

// ---------------------------------------------------------------- Bicep helpers
const NET = `
resource vnet 'Microsoft.Network/virtualNetworks@2023-11-01' = {
  name: 'v1'
  location: 'westeurope'
  properties: {
    addressSpace: { addressPrefixes: [ '10.0.0.0/16' ] }
    subnets: [
      { name: 's1', properties: { addressPrefix: '10.0.1.0/24' } }
      { name: 's2', properties: { addressPrefix: '10.0.2.0/24' } }
    ]
  }
}
resource pip 'Microsoft.Network/publicIPAddresses@2023-11-01' = { name: 'pip1', location: 'westeurope', sku: { name: 'Standard' } }
resource nic1 'Microsoft.Network/networkInterfaces@2023-11-01' = {
  name: 'nic1'
  location: 'westeurope'
  properties: { ipConfigurations: [ { name: 'ip', properties: { privateIPAddress: '10.0.1.10', privateIPAllocationMethod: 'Static', subnet: { id: vnet.properties.subnets[0].id }
    loadBalancerBackendAddressPools: [ { id: resourceId('Microsoft.Network/loadBalancers/backendAddressPools', 'lb1', 'pool') } ] } } ] }
}
resource vm1 'Microsoft.Compute/virtualMachines@2024-03-01' = { name: 'vm1', location: 'westeurope', properties: { networkProfile: { networkInterfaces: [ { id: nic1.id } ] } } }
`;
const FE = (lb, fe) => `resourceId('Microsoft.Network/loadBalancers/frontendIPConfigurations', '${lb}', '${fe}')`;
const POOL = (lb, p) => `resourceId('Microsoft.Network/loadBalancers/backendAddressPools', '${lb}', '${p}')`;

test('public LB: kind, NIC pool member, probe port, UDP rule and outbound rule', () => {
  const r = imp('a.bicep', NET + `
resource lb 'Microsoft.Network/loadBalancers@2023-11-01' = {
  name: 'lb1'
  location: 'westeurope'
  sku: { name: 'Standard' }
  properties: {
    frontendIPConfigurations: [ { name: 'fe', properties: { publicIPAddress: { id: pip.id } } } ]
    backendAddressPools: [ { name: 'pool' } ]
    probes: [ { name: 'pr', properties: { protocol: 'Tcp', port: 8080 } } ]
    loadBalancingRules: [ { name: 'dns', properties: { frontendIPConfiguration: { id: ${FE('lb1', 'fe')} }, backendAddressPool: { id: ${POOL('lb1', 'pool')} }, probe: { id: resourceId('Microsoft.Network/loadBalancers/probes', 'lb1', 'pr') }, protocol: 'Udp', frontendPort: 53, backendPort: 5353 } } ]
    outboundRules: [ { name: 'out', properties: { frontendIPConfigurations: [ { id: ${FE('lb1', 'fe')} } ], backendAddressPool: { id: ${POOL('lb1', 'pool')} }, protocol: 'All' } } ]
  }
}`);
  const lb = byName(r.items, 'lb1'), vm = byName(r.items, 'vm1');
  assert.equal(lb.kind, 'Public');
  assert.ok(lb.publicIp, 'public LB has a public IP');
  assert.deepEqual(lb.backends, [vm.id]);
  assert.equal(lb.outboundRule, true);
  assert.deepEqual(lb.rules.map(x => [x.protocol, x.frontendPort, x.backendPort, x.probePort]), [['UDP', 53, 5353, 8080]]);
});

test('internal LB: IP-based pool matches a VM by private IP; unknown IP gives no member', () => {
  const mk = ip => imp('a.bicep', NET + `
resource lb 'Microsoft.Network/loadBalancers@2023-11-01' = {
  name: 'lb2'
  location: 'westeurope'
  sku: { name: 'Standard' }
  properties: {
    frontendIPConfigurations: [ { name: 'fe', properties: { subnet: { id: vnet.properties.subnets[1].id }, privateIPAddress: '10.0.2.10', privateIPAllocationMethod: 'Static' } } ]
    backendAddressPools: [ { name: 'pool', properties: { loadBalancerBackendAddresses: [ { name: 'm', properties: { ipAddress: '${ip}', virtualNetwork: { id: vnet.id } } } ] } } ]
  }
}`);
  const hit = mk('10.0.1.10'), miss = mk('10.0.1.99');
  assert.equal(byName(hit.items, 'lb2').kind, 'Internal');
  assert.equal(byName(hit.items, 'lb2').ip, '10.0.2.10');
  assert.deepEqual(byName(hit.items, 'lb2').backends, [byName(hit.items, 'vm1').id]);
  assert.deepEqual(byName(miss.items, 'lb2').backends, []);
});

test('gateway LB chaining: the frontend gatewayLoadBalancer reference sets chain', () => {
  const r = imp('a.bicep', NET + `
resource gw 'Microsoft.Network/loadBalancers@2023-11-01' = {
  name: 'gwlb'
  location: 'westeurope'
  sku: { name: 'Gateway' }
  properties: { frontendIPConfigurations: [ { name: 'fe', properties: { subnet: { id: vnet.properties.subnets[1].id } } } ] }
}
resource pub 'Microsoft.Network/loadBalancers@2023-11-01' = {
  name: 'lb1'
  location: 'westeurope'
  sku: { name: 'Standard' }
  properties: { frontendIPConfigurations: [ { name: 'fe', properties: { publicIPAddress: { id: pip.id }, gatewayLoadBalancer: { id: ${FE('gwlb', 'fe')} } } } ] }
}`);
  const g = byName(r.items, 'gwlb'), p = byName(r.items, 'lb1');
  assert.equal(g.gatewayLb, true);
  assert.equal(p.chain, g.id);
  assert.equal(g.chain, '');
});

test('LB with a frontend subnet that does not exist: skipped with a note, no throw', () => {
  const r = imp('a.bicep', `resource lb 'Microsoft.Network/loadBalancers@2023-11-01' = {
  name: 'lbx'
  location: 'westeurope'
  properties: { frontendIPConfigurations: [ { name: 'fe', properties: { subnet: { id: '/subscriptions/x/resourceGroups/y/providers/Microsoft.Network/virtualNetworks/none/subnets/s' } } } ] }
}`);
  assert.equal(r.items.length, 0);
  assert.match(r.notes.join(' '), /lbx/);
});

// ---------------------------------------------------------------- Application Gateway
const AG = (n, k) => `resourceId('Microsoft.Network/applicationGateways/${k}', 'agw1', '${n}')`;
const AGW = (extra = '', pools = `{ name: 'pool-a', properties: { backendAddresses: [ { ipAddress: '10.0.1.50' }, { fqdn: 'app.contoso.com' } ] } }
      { name: 'pool-b' }`) => NET + `
resource agw 'Microsoft.Network/applicationGateways@2023-11-01' = {
  name: 'agw1'
  location: 'westeurope'
  properties: {
    sku: { name: 'Standard_v2', tier: 'Standard_v2', capacity: 1 }
    gatewayIPConfigurations: [ { name: 'gwip', properties: { subnet: { id: vnet.properties.subnets[1].id } } } ]
    frontendIPConfigurations: [ { name: 'fe', properties: { publicIPAddress: { id: pip.id } } } ]
    frontendPorts: [ { name: 'p80', properties: { port: 80 } } { name: 'p443', properties: { port: 443 } } ]
    backendAddressPools: [ ${pools} ]
    backendHttpSettingsCollection: [ { name: 'h8080', properties: { port: 8080, protocol: 'Http' } } { name: 'h80', properties: { port: 80, protocol: 'Http' } } ]
    httpListeners: [
      { name: 'l-http', properties: { frontendPort: { id: ${AG('p80', 'frontendPorts')} }, protocol: 'Http', hostName: 'www.contoso.com' } }
      { name: 'l-https', properties: { frontendPort: { id: ${AG('p443', 'frontendPorts')} }, protocol: 'Https' } }
    ]
    ${extra}
  }
}`;
const AGR = (n, body) => `{ name: '${n}', properties: { priority: 10, httpListener: { id: ${AG('l-http', 'httpListeners')} }, ${body} } }`;
const BASIC = (pool, set) => `requestRoutingRules: [ ${AGR('r1', `ruleType: 'Basic', backendAddressPool: { id: ${AG(pool, 'backendAddressPools')} }, backendHttpSettings: { id: ${AG(set, 'backendHttpSettingsCollection')} }`)} ]`;

test('Application Gateway: listeners, pool by IP and FQDN, backend port from the HTTP setting', () => {
  const r = imp('a.bicep', AGW(BASIC('pool-a', 'h8080')));
  const g = byName(r.items, 'agw1');
  assert.deepEqual(g.listeners.map(l => [l.name, l.port, l.protocol, l.host]), [['l-http', 80, 'HTTP', 'www.contoso.com'], ['l-https', 443, 'HTTPS', '']]);
  assert.equal(g.rules.length, 1);
  assert.equal(g.rules[0].listener, 'l-http');
  assert.equal(g.rules[0].backendPort, 8080);
  assert.deepEqual(g.rules[0].backends.split(/,\s*/), ['10.0.1.50', 'app.contoso.com']);
  assert.equal(g.rules[0].path, '');
});

test('Application Gateway: path-based map gives one rule per path plus the default, default last', () => {
  const r = imp('a.bicep', AGW(`urlPathMaps: [ { name: 'map', properties: {
      defaultBackendAddressPool: { id: ${AG('pool-b', 'backendAddressPools')} }
      defaultBackendHttpSettings: { id: ${AG('h80', 'backendHttpSettingsCollection')} }
      pathRules: [ { name: 'img', properties: { paths: [ '/img/*' ], backendAddressPool: { id: ${AG('pool-a', 'backendAddressPools')} }, backendHttpSettings: { id: ${AG('h8080', 'backendHttpSettingsCollection')} } } } ] } } ]
    requestRoutingRules: [ ${AGR('r1', `ruleType: 'PathBasedRouting', urlPathMap: { id: ${AG('map', 'urlPathMaps')} }`)} ]`,
  `{ name: 'pool-a', properties: { backendAddresses: [ { ipAddress: '10.0.1.50' } ] } }
      { name: 'pool-b', properties: { backendAddresses: [ { ipAddress: '10.0.1.60' } ] } }`));
  const rules = byName(r.items, 'agw1').rules;
  assert.equal(rules.length, 2);
  const img = rules.find(x => x.path === '/img/*'), def = rules.find(x => x.path === '');
  assert.equal(img.backends, '10.0.1.50'); assert.equal(img.backendPort, 8080);
  assert.equal(def.backends, '10.0.1.60'); assert.equal(def.backendPort, 80);
  assert.equal(rules.at(-1).path, '', 'the simulator takes the first matching rule, so the catch-all default comes last');
});

test('Application Gateway: pool NIC membership lists the VM', () => {
  const text = AGW(BASIC('pool-b', 'h80')).replace(`loadBalancerBackendAddressPools: [ { id: ${POOL('lb1', 'pool')} } ]`, `applicationGatewayBackendAddressPools: [ { id: ${AG('pool-b', 'backendAddressPools')} } ]`);
  assert.equal(byName(imp('a.bicep', text).items, 'agw1').rules[0].backends, 'vm1');
});

test('Application Gateway in a subnet that does not exist: skipped with a note', () => {
  const r = imp('a.bicep', `resource agw 'Microsoft.Network/applicationGateways@2023-11-01' = {
  name: 'agwx'
  location: 'westeurope'
  properties: { gatewayIPConfigurations: [ { name: 'g', properties: { subnet: { id: '/subscriptions/x/resourceGroups/y/providers/Microsoft.Network/virtualNetworks/none/subnets/s' } } } ] }
}`);
  assert.equal(r.items.length, 0);
  assert.match(r.notes.join(' '), /agwx/);
});

// ---------------------------------------------------------------- WAF, ASG
test('ASG: NSG rule source and destination ASGs refer to the ASG items', () => {
  const r = imp('a.bicep', `
resource asgA 'Microsoft.Network/applicationSecurityGroups@2023-11-01' = { name: 'asg-a', location: 'westeurope' }
resource asgB 'Microsoft.Network/applicationSecurityGroups@2023-11-01' = { name: 'asg-b', location: 'westeurope' }
resource nsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: 'nsg1'
  location: 'westeurope'
  properties: { securityRules: [ { name: 'r', properties: { priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourcePortRange: '*', destinationPortRange: '1433', sourceApplicationSecurityGroups: [ { id: asgA.id } ], destinationApplicationSecurityGroups: [ { id: asgB.id } ] } } ] }
}`);
  const a = byName(r.items, 'asg-a'), b = byName(r.items, 'asg-b'), rule = byName(r.items, 'nsg1').rules[0];
  assert.equal(a.type, 'asg');
  assert.match(String(rule.source), new RegExp(`${a.id}|asg-a`));
  assert.match(String(rule.destination), new RegExp(`${b.id}|asg-b`));
});

test('WAF policy: Detection mode and a Host-selector custom rule', () => {
  const r = imp('a.bicep', `resource w 'Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies@2023-11-01' = {
  name: 'waf1'
  location: 'westeurope'
  properties: { policySettings: { state: 'Enabled', mode: 'Detection' }, customRules: [ { name: 'blk', priority: 5, ruleType: 'MatchRule', action: 'Block', matchConditions: [ { matchVariables: [ { variableName: 'RequestHeaders', selector: 'Host' } ], operator: 'Contains', matchValues: [ 'evil.example' ] } ] } ] }
}`);
  const w = byName(r.items, 'waf1');
  assert.equal(w.mode, 'Detection');
  assert.equal(w.customRules.length, 1);
  const cr = JSON.stringify(w.customRules[0]);
  assert.match(cr, /evil\.example/);
  assert.match(cr, /blk/);
});

// ---------------------------------------------------------------- Traffic Manager
test('Traffic Manager: child azure endpoint on a VM public IP and a disabled external endpoint', () => {
  const text = NET.replace(`privateIPAllocationMethod: 'Static', subnet`, `privateIPAllocationMethod: 'Static', publicIPAddress: { id: pip.id }, subnet`) + `
resource tm 'Microsoft.Network/trafficManagerProfiles@2022-04-01' = {
  name: 'tm1'
  location: 'global'
  properties: { trafficRoutingMethod: 'Weighted', dnsConfig: { relativeName: 'MyApp', ttl: 30 } }
}
resource e1 'Microsoft.Network/trafficManagerProfiles/azureEndpoints@2022-04-01' = { parent: tm, name: 'e-vm', properties: { targetResourceId: pip.id, weight: 7 } }
resource e2 'Microsoft.Network/trafficManagerProfiles/externalEndpoints@2022-04-01' = { parent: tm, name: 'e-ext', properties: { target: 'x.contoso.com', weight: 3, endpointStatus: 'Disabled' } }`;
  const t = byName(imp('a.bicep', text).items, 'tm1');
  assert.equal(t.method, 'Weighted');
  assert.equal(t.fqdn, 'myapp.trafficmanager.net');
  assert.deepEqual(t.endpoints.map(e => [e.target, e.weight, e.enabled]), [['vm1', 7, true], ['x.contoso.com', 3, false]]);
});

// ---------------------------------------------------------------- hybrid and secrets
const GW = `
resource vnet 'Microsoft.Network/virtualNetworks@2023-11-01' = { name: 'v1', location: 'westeurope', properties: { addressSpace: { addressPrefixes: [ '10.0.0.0/16' ] }, subnets: [ { name: 'GatewaySubnet', properties: { addressPrefix: '10.0.0.0/27' } } ] } }
resource pip 'Microsoft.Network/publicIPAddresses@2023-11-01' = { name: 'pipg', location: 'westeurope' }
resource vgw 'Microsoft.Network/virtualNetworkGateways@2023-11-01' = { name: 'vgw1', location: 'westeurope', properties: { gatewayType: 'Vpn', vpnType: 'RouteBased', sku: { name: 'VpnGw1', tier: 'VpnGw1' }, ipConfigurations: [ { name: 'c', properties: { subnet: { id: vnet.properties.subnets[0].id }, publicIPAddress: { id: pip.id } } } ] } }
`;
const LNG = `resource lng 'Microsoft.Network/localNetworkGateways@2023-11-01' = { name: 'lng1', location: 'westeurope', properties: { gatewayIpAddress: '198.51.100.9', localNetworkAddressSpace: { addressPrefixes: [ '192.168.1.0/24' ] } } }
`;
const CONN = `resource c 'Microsoft.Network/connections@2023-11-01' = { name: 'c1', location: 'westeurope', properties: { connectionType: 'IPsec', virtualNetworkGateway1: { id: vgw.id }, localNetworkGateway2: { id: lng.id }, sharedKey: 's3cret' } }`;

test('Bicep VPN: literal sharedKey is never copied; both ends get imported-psk', () => {
  const r = imp('a.bicep', GW + LNG + CONN);
  assert.equal(byName(r.items, 'c1').sharedKey, 'imported-psk');
  assert.equal(byName(r.items, 'lng1').vpnSharedKey, 'imported-psk');
  noSecret(r);
});

test('Bicep Vnet2Vnet connection: no VPN item, a note names the connection, key not copied', () => {
  const r = imp('a.bicep', GW + `resource c 'Microsoft.Network/connections@2023-11-01' = { name: 'c2', location: 'westeurope', properties: { connectionType: 'Vnet2Vnet', virtualNetworkGateway1: { id: vgw.id }, virtualNetworkGateway2: { id: vgw.id }, sharedKey: 's3cret' } }`);
  assert.equal(ofType(r.items, 'vpnConnection').length, 0);
  assert.match(r.notes.join(' '), /c2/);
  noSecret(r);
});

test('ARM JSON VPN: literal sharedKey is never copied', () => {
  const arm = { $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#', contentVersion: '1.0.0.0', resources: [
    { type: 'Microsoft.Network/virtualNetworks', apiVersion: '2023-11-01', name: 'v1', location: 'westeurope', properties: { addressSpace: { addressPrefixes: ['10.0.0.0/16'] }, subnets: [{ name: 'GatewaySubnet', properties: { addressPrefix: '10.0.0.0/27' } }] } },
    { type: 'Microsoft.Network/virtualNetworkGateways', apiVersion: '2023-11-01', name: 'vgw1', location: 'westeurope', properties: { gatewayType: 'Vpn', vpnType: 'RouteBased', sku: { name: 'VpnGw1', tier: 'VpnGw1' }, ipConfigurations: [{ name: 'c', properties: { subnet: { id: "[resourceId('Microsoft.Network/virtualNetworks/subnets', 'v1', 'GatewaySubnet')]" } } }] } },
    { type: 'Microsoft.Network/localNetworkGateways', apiVersion: '2023-11-01', name: 'lng1', location: 'westeurope', properties: { gatewayIpAddress: '198.51.100.9', localNetworkAddressSpace: { addressPrefixes: ['192.168.1.0/24'] } } },
    { type: 'Microsoft.Network/connections', apiVersion: '2023-11-01', name: 'c1', location: 'westeurope', properties: { connectionType: 'IPsec', virtualNetworkGateway1: { id: "[resourceId('Microsoft.Network/virtualNetworkGateways', 'vgw1')]" }, localNetworkGateway2: { id: "[resourceId('Microsoft.Network/localNetworkGateways', 'lng1')]" }, sharedKey: 's3cret' } }] };
  const r = imp('a.json', JSON.stringify(arm));
  assert.equal(byName(r.items, 'c1').sharedKey, 'imported-psk');
  noSecret(r);
});

test('Terraform VPN: shared_key literal never copied', () => {
  const r = imp('a.tf', `
resource "azurerm_virtual_network" "v" {
  name = "v1"
  location = "westeurope"
  resource_group_name = "rg"
  address_space = ["10.0.0.0/16"]
}
resource "azurerm_subnet" "g" {
  name = "GatewaySubnet"
  resource_group_name = "rg"
  virtual_network_name = azurerm_virtual_network.v.name
  address_prefixes = ["10.0.0.0/27"]
}
resource "azurerm_public_ip" "p" {
  name = "pipg"
  location = "westeurope"
  resource_group_name = "rg"
  allocation_method = "Static"
}
resource "azurerm_virtual_network_gateway" "g" {
  name = "vgw1"
  location = "westeurope"
  resource_group_name = "rg"
  type = "Vpn"
  vpn_type = "RouteBased"
  sku = "VpnGw1"
  ip_configuration {
    name = "c"
    public_ip_address_id = azurerm_public_ip.p.id
    subnet_id = azurerm_subnet.g.id
  }
}
resource "azurerm_local_network_gateway" "l" {
  name = "lng1"
  location = "westeurope"
  resource_group_name = "rg"
  gateway_address = "198.51.100.9"
  address_space = ["192.168.1.0/24"]
}
resource "azurerm_virtual_network_gateway_connection" "c" {
  name = "c1"
  location = "westeurope"
  resource_group_name = "rg"
  type = "IPsec"
  virtual_network_gateway_id = azurerm_virtual_network_gateway.g.id
  local_network_gateway_id = azurerm_local_network_gateway.l.id
  shared_key = "s3cret"
}`);
  assert.equal(byName(r.items, 'c1').sharedKey, 'imported-psk');
  assert.equal(byName(r.items, 'lng1').vpnSharedKey, 'imported-psk');
  noSecret(r);
});

test('Bicep ExpressRoute connection: authorizationKey is never copied', () => {
  const r = imp('a.bicep', GW.replace(`'Vpn'`, `'ExpressRoute'`) + `
resource erc 'Microsoft.Network/expressRouteCircuits@2023-11-01' = { name: 'erc1', location: 'westeurope', sku: { name: 'Standard_MeteredData', tier: 'Standard', family: 'MeteredData' }, properties: { serviceProviderProperties: { serviceProviderName: 'Equinix', peeringLocation: 'Amsterdam', bandwidthInMbps: 1000 } } }
resource c 'Microsoft.Network/connections@2023-11-01' = { name: 'cer', location: 'westeurope', properties: { connectionType: 'ExpressRoute', virtualNetworkGateway1: { id: vgw.id }, peer: { id: erc.id }, authorizationKey: 's3cret' } }`);
  assert.equal(ofType(r.items, 'erConnection').length, 1);
  noSecret(r);
});

test('a connection whose local network gateway is already on the canvas: key still the placeholder', () => {
  const first = imp('l.bicep', LNG);
  const second = imp('b.bicep', GW + `resource lng 'Microsoft.Network/localNetworkGateways@2023-11-01' existing = { name: 'lng1' }\n` + CONN, { items: first.items });
  assert.equal(byName(second.items, 'c1')?.sharedKey, 'imported-psk');
  noSecret(second);
});

// ---------------------------------------------------------------- AWS
const VPCS = `
resource "aws_vpc" "a" {
  cidr_block = "10.1.0.0/16"
  tags = { Name = "vpc-a" }
}
resource "aws_vpc" "b" {
  cidr_block = "10.2.0.0/16"
  tags = { Name = "vpc-b" }
}
resource "aws_subnet" "a" {
  vpc_id = aws_vpc.a.id
  cidr_block = "10.1.1.0/24"
  tags = { Name = "sa" }
}
resource "aws_subnet" "b" {
  vpc_id = aws_vpc.b.id
  cidr_block = "10.2.1.0/24"
  tags = { Name = "sb" }
}
`;
const TGW = (attrs = '') => `
resource "aws_ec2_transit_gateway" "t" {
  ${attrs}
  tags = { Name = "tgw" }
}
resource "aws_ec2_transit_gateway_vpc_attachment" "a" {
  transit_gateway_id = aws_ec2_transit_gateway.t.id
  vpc_id = aws_vpc.a.id
  subnet_ids = [aws_subnet.a.id]
  tags = { Name = "att-a" }
}
`;
const CGW = `
resource "aws_customer_gateway" "c" {
  ip_address = "198.51.100.1"
  type = "ipsec.1"
  bgp_asn = 65000
  tags = { Name = "cgw" }
}
`;

test('TGW default_route_table_association = "disable": the attachment is not associated with a table', () => {
  assert.equal(byName(imp('a.tf', VPCS + TGW('default_route_table_association = "disable"')).items, 'att-a').routeTable, '');
});

test('TGW defaults: attachment associates with and propagates to the default table', () => {
  const r = imp('a.tf', VPCS + TGW());
  const att = byName(r.items, 'att-a'), tr = ofType(r.items, 'tgwRouteTable');
  assert.equal(tr.length, 1);
  assert.equal(att.routeTable, tr[0].id);
  assert.deepEqual(att.propagateTo, [tr[0].id]);
});

test('TGW default_route_table_propagation = "disable": no propagation by default', () => {
  assert.deepEqual(byName(imp('a.tf', VPCS + TGW('default_route_table_propagation = "disable"')).items, 'att-a').propagateTo, []);
});

test('TGW custom route table: blackhole and attachment routes, explicit association and propagation', () => {
  const r = imp('a.tf', VPCS + TGW('default_route_table_association = "disable"\n  default_route_table_propagation = "disable"') + `
resource "aws_ec2_transit_gateway_route_table" "r" {
  transit_gateway_id = aws_ec2_transit_gateway.t.id
  tags = { Name = "rt1" }
}
resource "aws_ec2_transit_gateway_route" "bh" {
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.r.id
  destination_cidr_block = "10.9.0.0/16"
  blackhole = true
}
resource "aws_ec2_transit_gateway_route" "x" {
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.r.id
  destination_cidr_block = "10.2.0.0/16"
  transit_gateway_attachment_id = aws_ec2_transit_gateway_vpc_attachment.a.id
}
resource "aws_ec2_transit_gateway_route_table_association" "a" {
  transit_gateway_attachment_id = aws_ec2_transit_gateway_vpc_attachment.a.id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.r.id
}
resource "aws_ec2_transit_gateway_route_table_propagation" "a" {
  transit_gateway_attachment_id = aws_ec2_transit_gateway_vpc_attachment.a.id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.r.id
}`);
  const rt = byName(r.items, 'rt1'), att = byName(r.items, 'att-a');
  assert.equal(att.routeTable, rt.id);
  assert.deepEqual(att.propagateTo, [rt.id]);
  assert.deepEqual(rt.routes.map(x => x.destination).sort(), ['10.2.0.0/16', '10.9.0.0/16']);
  assert.equal(rt.routes.find(x => x.destination === '10.9.0.0/16').attachment, 'blackhole');
  assert.equal(rt.routes.find(x => x.destination === '10.2.0.0/16').attachment, 'att-a');
});

test('TGW VPN connection: static routes, one auto attachment, placeholder key, no secret', () => {
  const r = imp('a.tf', VPCS + TGW() + CGW + `
resource "aws_vpn_connection" "v" {
  customer_gateway_id = aws_customer_gateway.c.id
  transit_gateway_id = aws_ec2_transit_gateway.t.id
  type = "ipsec.1"
  static_routes_only = true
  tunnel1_preshared_key = "s3cret"
  tunnel2_preshared_key = "s3cret2"
  tags = { Name = "vpn" }
}
resource "aws_vpn_connection_route" "r" {
  vpn_connection_id = aws_vpn_connection.v.id
  destination_cidr_block = "172.16.0.0/16"
}`);
  const v = byName(r.items, 'vpn'), tgw = byName(r.items, 'tgw');
  assert.equal(v.gatewayType, 'Transit gateway');
  assert.equal(v.tgw, tgw.id);
  assert.equal(v.routing, 'Static');
  assert.equal(v.staticRoutes, '172.16.0.0/16');
  assert.equal(v.sharedKey, 'imported-psk');
  assert.equal(byName(r.items, 'cgw').vpnSharedKey, 'imported-psk');
  const att = ofType(r.items, 'tgwAttachment').filter(a => a.target === v.id);
  assert.equal(att.length, 1, 'a TGW VPN gets exactly one attachment');
  assert.equal(att[0].tgw, tgw.id);
  noSecret(r);
});

test('VGW VPN: BGP when static_routes_only is not set, no attachment, no secret', () => {
  const r = imp('a.tf', VPCS + CGW + `
resource "aws_vpn_gateway" "g" {
  vpc_id = aws_vpc.a.id
  tags = { Name = "vgw" }
}
resource "aws_vpn_connection" "v" {
  vpn_gateway_id = aws_vpn_gateway.g.id
  customer_gateway_id = aws_customer_gateway.c.id
  type = "ipsec.1"
  tunnel1_preshared_key = "s3cret"
  tags = { Name = "vpn" }
}`);
  const v = byName(r.items, 'vpn');
  assert.equal(v.gatewayType, 'VGW');
  assert.equal(v.routing, 'BGP');
  assert.equal(v.vpc, byName(r.items, 'vpc-a').id);
  assert.equal(ofType(r.items, 'tgwAttachment').length, 0);
  noSecret(r);
});

test('Direct Connect gateway: association to a VGW and to a TGW', () => {
  const r = imp('a.tf', VPCS + TGW() + `
resource "aws_vpn_gateway" "g" {
  vpc_id = aws_vpc.b.id
  tags = { Name = "vgw" }
}
resource "aws_dx_gateway" "d" {
  name = "dxgw"
  amazon_side_asn = "64512"
}
resource "aws_dx_gateway_association" "v" {
  dx_gateway_id = aws_dx_gateway.d.id
  associated_gateway_id = aws_vpn_gateway.g.id
  allowed_prefixes = ["10.2.0.0/16"]
}
resource "aws_dx_gateway_association" "t" {
  dx_gateway_id = aws_dx_gateway.d.id
  associated_gateway_id = aws_ec2_transit_gateway.t.id
  allowed_prefixes = ["10.1.0.0/16", "10.3.0.0/16"]
}`);
  const dx = byName(r.items, 'dxgw');
  const va = ofType(r.items, 'dxAssociation');
  assert.equal(va.length, 1);
  assert.deepEqual([va[0].dxGateway, va[0].vpc, va[0].allowedPrefixes], [dx.id, byName(r.items, 'vpc-b').id, '10.2.0.0/16']);
  const ta = ofType(r.items, 'tgwAttachment').filter(a => a.target === dx.id);
  assert.equal(ta.length, 1);
  assert.equal(ta[0].tgw, byName(r.items, 'tgw').id);
  assert.match(ta[0].allowedPrefixes, /10\.1\.0\.0\/16.*10\.3\.0\.0\/16/);
});

test('Route 53: public zone is not drawn; private zone is; apex "@", relative and full names; CNAME is not an A record', () => {
  const r = imp('a.tf', VPCS + `
resource "aws_route53_zone" "pub" {
  name = "pub.example"
}
resource "aws_route53_zone" "priv" {
  name = "corp.local"
  vpc {
    vpc_id = aws_vpc.a.id
  }
}
resource "aws_route53_record" "apex" {
  zone_id = aws_route53_zone.priv.zone_id
  name = "corp.local"
  type = "A"
  records = ["10.1.1.5"]
}
resource "aws_route53_record" "rel" {
  zone_id = aws_route53_zone.priv.zone_id
  name = "db"
  type = "A"
  records = ["10.1.1.6"]
}
resource "aws_route53_record" "full" {
  zone_id = aws_route53_zone.priv.zone_id
  name = "web.corp.local"
  type = "A"
  records = ["10.1.1.7"]
}
resource "aws_route53_record" "cname" {
  zone_id = aws_route53_zone.priv.zone_id
  name = "alias"
  type = "CNAME"
  records = ["db.corp.local"]
}`);
  const zones = ofType(r.items, 'privateHostedZone');
  assert.deepEqual(zones.map(z => z.name), ['corp.local']);
  assert.deepEqual(zones[0].vpcs, [byName(r.items, 'vpc-a').id]);
  const rec = n => zones[0].records.find(x => x.name === n);
  assert.equal(rec('@')?.ip, '10.1.1.5');
  assert.equal(rec('db')?.ip, '10.1.1.6');
  assert.equal(rec('web')?.ip, '10.1.1.7');
  assert.ok(!zones[0].records.some(x => x.name === 'alias'), 'a CNAME has no IP');
});

test('VPC endpoint: route table association resource is merged; unknown service skipped with a note', () => {
  const r = imp('a.tf', VPCS + `
resource "aws_route_table" "rt" {
  vpc_id = aws_vpc.a.id
  tags = { Name = "rt-a" }
}
resource "aws_vpc_endpoint" "s3" {
  vpc_id = aws_vpc.a.id
  service_name = "com.amazonaws.us-east-1.s3"
  tags = { Name = "vpce-s3" }
}
resource "aws_vpc_endpoint_route_table_association" "x" {
  vpc_endpoint_id = aws_vpc_endpoint.s3.id
  route_table_id = aws_route_table.rt.id
}
resource "aws_vpc_endpoint" "odd" {
  vpc_id = aws_vpc.a.id
  service_name = "com.amazonaws.us-east-1.kinesis-streams"
  tags = { Name = "vpce-odd" }
}`);
  const s3 = byName(r.items, 'vpce-s3');
  assert.equal(s3.type, 'vpceGateway');
  assert.deepEqual(s3.routeTables, [byName(r.items, 'rt-a').id]);
  assert.equal(byName(r.items, 'vpce-odd'), undefined);
  assert.match(r.notes.join(' '), /odd/);
});

test('aws_security_group_rule: ingress from a source SG with a port range and UDP; egress to a CIDR with protocol -1', () => {
  const r = imp('a.tf', VPCS + `
resource "aws_security_group" "a" {
  name = "sg-a"
  vpc_id = aws_vpc.a.id
}
resource "aws_security_group" "b" {
  name = "sg-b"
  vpc_id = aws_vpc.a.id
}
resource "aws_security_group_rule" "r1" {
  type = "ingress"
  security_group_id = aws_security_group.a.id
  source_security_group_id = aws_security_group.b.id
  from_port = 1000
  to_port = 2000
  protocol = "udp"
}
resource "aws_security_group_rule" "r2" {
  type = "egress"
  security_group_id = aws_security_group.a.id
  cidr_blocks = ["192.0.2.0/24"]
  from_port = 0
  to_port = 0
  protocol = "-1"
}`);
  const rules = byName(r.items, 'sg-a').rules;
  assert.equal(rules.length, 2);
  const i = rules.find(x => x.direction === 'Inbound'), o = rules.find(x => x.direction === 'Outbound');
  assert.equal(i.protocol, 'UDP');
  assert.equal(i.ports, '1000-2000');
  assert.match(String(i.peer), new RegExp(`${byName(r.items, 'sg-b').id}|sg-b`));
  assert.equal(o.protocol, '*');
  assert.equal(o.peer, '192.0.2.0/24');
});

test('aws_vpc_peering_connection and aws_route to it: the route target is the peering name', () => {
  const r = imp('a.tf', VPCS + `
resource "aws_vpc_peering_connection" "p" {
  vpc_id = aws_vpc.a.id
  peer_vpc_id = aws_vpc.b.id
  tags = { Name = "pcx" }
}
resource "aws_route_table" "rt" {
  vpc_id = aws_vpc.a.id
  tags = { Name = "rt-a" }
}
resource "aws_route" "r" {
  route_table_id = aws_route_table.rt.id
  destination_cidr_block = "10.2.0.0/16"
  vpc_peering_connection_id = aws_vpc_peering_connection.p.id
}`);
  const p = ofType(r.items, 'vpcPeering')[0];
  assert.deepEqual([p.from, p.to], [byName(r.items, 'vpc-a').id, byName(r.items, 'vpc-b').id]);
  assert.deepEqual(byName(r.items, 'rt-a').routes, [{ destination: '10.2.0.0/16', target: 'pcx' }]);
});

// ---------------------------------------------------------------- misc
test('same file imported twice into one canvas: no throw, ids stay unique', () => {
  const one = imp('a.tf', VPCS);
  const two = imp('a.tf', VPCS, { items: one.items });
  const all = [...one.items, ...two.items];
  assert.equal(new Set(all.map(i => i.id)).size, all.length);
});

test('empty input does not crash', () => {
  assert.doesNotThrow(() => imp('a.tf', ''));
  assert.doesNotThrow(() => imp('a.bicep', '   '));
});

// ---------------------------------------------------------------- Terraform Azure
const TFNET = `
resource "azurerm_virtual_network" "v" {
  name = "v1"
  location = "westeurope"
  resource_group_name = "rg"
  address_space = ["10.0.0.0/16"]
}
resource "azurerm_subnet" "s1" {
  name = "s1"
  resource_group_name = "rg"
  virtual_network_name = azurerm_virtual_network.v.name
  address_prefixes = ["10.0.1.0/24"]
}
resource "azurerm_subnet" "s2" {
  name = "s2"
  resource_group_name = "rg"
  virtual_network_name = azurerm_virtual_network.v.name
  address_prefixes = ["10.0.2.0/24"]
}
resource "azurerm_public_ip" "p" {
  name = "pip1"
  location = "westeurope"
  resource_group_name = "rg"
  allocation_method = "Static"
  sku = "Standard"
}
resource "azurerm_network_interface" "n" {
  name = "nic1"
  location = "westeurope"
  resource_group_name = "rg"
  ip_configuration {
    name = "ip"
    subnet_id = azurerm_subnet.s1.id
    private_ip_address_allocation = "Static"
    private_ip_address = "10.0.1.10"
  }
}
resource "azurerm_linux_virtual_machine" "vm" {
  name = "vm1"
  location = "westeurope"
  resource_group_name = "rg"
  size = "Standard_B1s"
  admin_username = "a"
  network_interface_ids = [azurerm_network_interface.n.id]
}
`;
const TFAGW = (assoc, poolOfRule) => TFNET + `
resource "azurerm_application_gateway" "g" {
  name = "agw1"
  location = "westeurope"
  resource_group_name = "rg"
  sku {
    name = "Standard_v2"
    tier = "Standard_v2"
    capacity = 1
  }
  gateway_ip_configuration {
    name = "gwip"
    subnet_id = azurerm_subnet.s2.id
  }
  frontend_ip_configuration {
    name = "fe"
    public_ip_address_id = azurerm_public_ip.p.id
  }
  frontend_port {
    name = "p80"
    port = 80
  }
  backend_address_pool {
    name = "pool1"
  }
  backend_address_pool {
    name = "pool2"
  }
  backend_http_settings {
    name = "h"
    port = 8080
    protocol = "Http"
    cookie_based_affinity = "Disabled"
  }
  http_listener {
    name = "l"
    frontend_ip_configuration_name = "fe"
    frontend_port_name = "p80"
    protocol = "Http"
  }
  request_routing_rule {
    name = "r"
    rule_type = "Basic"
    priority = 10
    http_listener_name = "l"
    backend_address_pool_name = "${poolOfRule}"
    backend_http_settings_name = "h"
  }
}
resource "azurerm_network_interface_application_gateway_backend_address_pool_association" "a" {
  network_interface_id = azurerm_network_interface.n.id
  ip_configuration_name = "ip"
  backend_address_pool_id = ${assoc}
}
`;

test('Terraform App Gateway NIC association: tolist(...)[i] picks the pool by position, one() fails over two pools', () => {
  const be = (assoc, pool) => byName(imp('a.tf', TFAGW(assoc, pool)).items, 'agw1').rules[0].backends;
  assert.equal(be('tolist(azurerm_application_gateway.g.backend_address_pool)[1].id', 'pool2'), 'vm1');
  assert.equal(be('tolist(azurerm_application_gateway.g.backend_address_pool)[0].id', 'pool2'), '', 'the NIC is in pool1, the rule sends to pool2');
  assert.equal(be('tolist(azurerm_application_gateway.g.backend_address_pool)[0].id', 'pool1'), 'vm1');
});

test('Terraform App Gateway NIC association: one() on a single pool', () => {
  const text = TFAGW('one(azurerm_application_gateway.g.backend_address_pool).id', 'pool1').replace(/  backend_address_pool \{\n    name = "pool2"\n  \}\n/, '');
  assert.equal(byName(imp('a.tf', text).items, 'agw1').rules[0].backends, 'vm1');
});

test('Terraform LB backend pool association puts the VM in the LB backends', () => {
  const r = imp('a.tf', TFNET + `
resource "azurerm_lb" "l" {
  name = "lb1"
  location = "westeurope"
  resource_group_name = "rg"
  sku = "Standard"
  frontend_ip_configuration {
    name = "fe"
    subnet_id = azurerm_subnet.s2.id
    private_ip_address = "10.0.2.10"
    private_ip_address_allocation = "Static"
  }
}
resource "azurerm_lb_backend_address_pool" "bp" {
  loadbalancer_id = azurerm_lb.l.id
  name = "pool"
}
resource "azurerm_network_interface_backend_address_pool_association" "a" {
  network_interface_id = azurerm_network_interface.n.id
  ip_configuration_name = "ip"
  backend_address_pool_id = azurerm_lb_backend_address_pool.bp.id
}`);
  const lb = byName(r.items, 'lb1');
  assert.deepEqual([lb.kind, lb.ip, lb.backends], ['Internal', '10.0.2.10', [byName(r.items, 'vm1').id]]);
});

test('Terraform Front Door: origin host resolves to a canvas item; WAF policy via security policy', () => {
  const r = imp('a.tf', `
resource "azurerm_cdn_frontdoor_profile" "p" {
  name = "fd1"
  resource_group_name = "rg"
  sku_name = "Premium_AzureFrontDoor"
}
resource "azurerm_cdn_frontdoor_endpoint" "e" {
  name = "ep1"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.p.id
}
resource "azurerm_cdn_frontdoor_origin_group" "g" {
  name = "grp"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.p.id
  load_balancing {}
}
resource "azurerm_cdn_frontdoor_origin" "o" {
  name = "org"
  cdn_frontdoor_origin_group_id = azurerm_cdn_frontdoor_origin_group.g.id
  host_name = "origin.contoso.com"
  certificate_name_check_enabled = true
  priority = 2
  weight = 500
}
resource "azurerm_cdn_frontdoor_route" "r" {
  name = "rt"
  cdn_frontdoor_endpoint_id = azurerm_cdn_frontdoor_endpoint.e.id
  cdn_frontdoor_origin_group_id = azurerm_cdn_frontdoor_origin_group.g.id
  cdn_frontdoor_origin_ids = [azurerm_cdn_frontdoor_origin.o.id]
  patterns_to_match = ["/api/*"]
  supported_protocols = ["Http", "Https"]
}`);
  const fd = byName(r.items, 'fd1');
  assert.equal(fd.sku, 'Premium');
  assert.equal(fd.fqdn, 'ep1.azurefd.net');
  assert.deepEqual(fd.origins.map(o => [o.target, o.group, o.priority, o.weight]), [['origin.contoso.com', 'grp', 2, 500]]);
  assert.deepEqual(fd.routes.map(x => [x.path, x.group]), [['/api/*', 'grp']]);
});

test('Firewall policy: rule collection priorities are kept, so the engine orders by them and not by file order', () => {
  const r = imp('a.bicep', `
resource p 'Microsoft.Network/firewallPolicies@2023-11-01' = { name: 'fwp', location: 'westeurope', properties: {} }
resource g 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2023-11-01' = {
  parent: p
  name: 'g1'
  properties: { priority: 100, ruleCollections: [
    { ruleCollectionType: 'FirewallPolicyFilterRuleCollection', name: 'late', priority: 400, action: { type: 'Deny' }, rules: [ { ruleType: 'NetworkRule', name: 'deny-all', ipProtocols: [ 'Any' ], sourceAddresses: [ '*' ], destinationAddresses: [ '*' ], destinationPorts: [ '*' ] } ] }
    { ruleCollectionType: 'FirewallPolicyFilterRuleCollection', name: 'early', priority: 150, action: { type: 'Allow' }, rules: [ { ruleType: 'NetworkRule', name: 'allow-dns', ipProtocols: [ 'UDP' ], sourceAddresses: [ '10.0.0.0/8' ], destinationAddresses: [ '8.8.8.8' ], destinationPorts: [ '53' ] } ] }
  ] }
}`);
  const p = byName(r.items, 'fwp');
  const sorted = [...p.networkRules].sort((a, b) => a.priority - b.priority);
  assert.deepEqual(sorted.map(x => [x.name, x.action]), [['allow-dns', 'Allow'], ['deny-all', 'Deny']]);
});


test('Firewall policy: rule collection group priority is applied before collection priority (Azure processes groups first)', () => {
  const r = imp('a.bicep', `
resource p 'Microsoft.Network/firewallPolicies@2023-11-01' = { name: 'fwp', location: 'westeurope', properties: {} }
resource g1 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2023-11-01' = {
  parent: p
  name: 'g-first'
  properties: { priority: 100, ruleCollections: [
    { ruleCollectionType: 'FirewallPolicyFilterRuleCollection', name: 'c', priority: 500, action: { type: 'Deny' }, rules: [ { ruleType: 'NetworkRule', name: 'deny-ssh', ipProtocols: [ 'TCP' ], sourceAddresses: [ '*' ], destinationAddresses: [ '*' ], destinationPorts: [ '22' ] } ] }
  ] }
}
resource g2 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2023-11-01' = {
  parent: p
  name: 'g-second'
  properties: { priority: 200, ruleCollections: [
    { ruleCollectionType: 'FirewallPolicyFilterRuleCollection', name: 'c', priority: 150, action: { type: 'Allow' }, rules: [ { ruleType: 'NetworkRule', name: 'allow-ssh', ipProtocols: [ 'TCP' ], sourceAddresses: [ '*' ], destinationAddresses: [ '*' ], destinationPorts: [ '22' ] } ] }
  ] }
}`);
  const rules = [...byName(r.items, 'fwp').networkRules].sort((a, b) => a.priority - b.priority);
  assert.deepEqual(rules.map(x => x.name), ['deny-ssh', 'allow-ssh']);
});

test('Route Server in Terraform: subnet and BGP peer', () => {
  const r = imp('a.tf', TFNET.replace('name = "s2"', 'name = "RouteServerSubnet"') + `
resource "azurerm_route_server" "rs" {
  name = "rs1"
  resource_group_name = "rg"
  location = "westeurope"
  sku = "Standard"
  public_ip_address_id = azurerm_public_ip.p.id
  subnet_id = azurerm_subnet.s2.id
  branch_to_branch_traffic_enabled = true
}
resource "azurerm_route_server_bgp_connection" "c" {
  name = "peer"
  route_server_id = azurerm_route_server.rs.id
  peer_asn = 65001
  peer_ip = "10.0.1.10"
}`);
  const rs = byName(r.items, 'rs1');
  assert.equal(rs?.type, 'routeServer');
  assert.equal(rs.subnet, byName(r.items, 'RouteServerSubnet').id);
  assert.equal(rs.branchToBranch, true);
  assert.deepEqual(rs.peers, [byName(r.items, 'vm1').id]);
});

// ---------------------------------------------------------------- engine behaviour on imported topologies
const EC2 = (n, ip, sg) => `
resource "aws_instance" "${n}" {
  ami = "x"
  subnet_id = aws_subnet.a.id
  private_ip = "${ip}"
  vpc_security_group_ids = [aws_security_group.${sg}.id]
  tags = { Name = "ec2-${n}" }
}`;
test('AWS: ingress rule from a referenced SG admits only members of that SG (engine trace)', () => {
  const r = imp('a.tf', VPCS + `
resource "aws_security_group" "web" {
  name = "sg-web"
  vpc_id = aws_vpc.a.id
}
resource "aws_security_group" "cli" {
  name = "sg-cli"
  vpc_id = aws_vpc.a.id
}
resource "aws_vpc_security_group_egress_rule" "e1" {
  security_group_id = aws_security_group.cli.id
  ip_protocol = "-1"
  cidr_ipv4 = "0.0.0.0/0"
}
resource "aws_vpc_security_group_egress_rule" "e2" {
  security_group_id = aws_security_group.web.id
  ip_protocol = "-1"
  cidr_ipv4 = "0.0.0.0/0"
}
resource "aws_vpc_security_group_ingress_rule" "i" {
  security_group_id = aws_security_group.web.id
  referenced_security_group_id = aws_security_group.cli.id
  ip_protocol = "tcp"
  from_port = 443
  to_port = 443
}` + EC2('web', '10.1.1.10', 'web') + EC2('cli', '10.1.1.20', 'cli') + EC2('other', '10.1.1.30', 'web'));
  const topo = { items: r.items }, id = n => byName(topo.items, n).id;
  const run = (src, dst, port) => E.trace(topo, { src: id(src), dst, protocol: 'TCP', port });
  assert.equal(run('ec2-cli', '10.1.1.10', 443).result, 'delivered');
  assert.notEqual(run('ec2-cli', '10.1.1.10', 22).result, 'delivered');
  assert.notEqual(run('ec2-other', '10.1.1.10', 443).result, 'delivered', 'ec2-other is in sg-web, not sg-cli');
});

test('AWS: a TGW blackhole route drops traffic that a more general route would send on (engine trace)', () => {
  const sgs = n => `
resource "aws_security_group" "${n}" {
  name = "sg-${n}"
  vpc_id = aws_vpc.${n}.id
}
resource "aws_vpc_security_group_ingress_rule" "i${n}" {
  security_group_id = aws_security_group.${n}.id
  ip_protocol = "-1"
  cidr_ipv4 = "0.0.0.0/0"
}
resource "aws_vpc_security_group_egress_rule" "e${n}" {
  security_group_id = aws_security_group.${n}.id
  ip_protocol = "-1"
  cidr_ipv4 = "0.0.0.0/0"
}
resource "aws_instance" "${n}" {
  ami = "x"
  subnet_id = aws_subnet.${n}.id
  private_ip = "10.${n === 'a' ? 1 : 2}.1.10"
  vpc_security_group_ids = [aws_security_group.${n}.id]
  tags = { Name = "ec2-${n}" }
}
resource "aws_route_table" "${n}" {
  vpc_id = aws_vpc.${n}.id
  route {
    cidr_block = "10.0.0.0/8"
    transit_gateway_id = aws_ec2_transit_gateway.t.id
  }
}
resource "aws_route_table_association" "${n}" {
  subnet_id = aws_subnet.${n}.id
  route_table_id = aws_route_table.${n}.id
}
resource "aws_ec2_transit_gateway_vpc_attachment" "${n}" {
  transit_gateway_id = aws_ec2_transit_gateway.t.id
  vpc_id = aws_vpc.${n}.id
  subnet_ids = [aws_subnet.${n}.id]
  tags = { Name = "att-${n}" }
}`;
  const base = VPCS + `
resource "aws_ec2_transit_gateway" "t" {
  tags = { Name = "tgw" }
}` + sgs('a') + sgs('b');
  const ok = imp('a.tf', base), items = ok.items;
  const run = (its, dst) => E.trace({ items: its }, { src: byName(its, 'ec2-a').id, dst, protocol: 'TCP', port: 443 }).result;
  assert.equal(run(items, '10.2.1.10'), 'delivered', 'default table propagates both VPCs');
  // Same network plus a static blackhole for vpc-b's CIDR in the default table (association_default_route_table_id is the standard way to name it). A static route beats a propagated one.
  const bh = imp('b.tf', base + `
resource "aws_ec2_transit_gateway_route" "bh" {
  transit_gateway_route_table_id = aws_ec2_transit_gateway.t.association_default_route_table_id
  destination_cidr_block = "10.2.0.0/16"
  blackhole = true
}`);
  assert.deepEqual(ofType(bh.items, 'tgwRouteTable')[0].routes.map(x => [x.destination, x.attachment]), [['10.2.0.0/16', 'blackhole']]);
  assert.notEqual(run(bh.items, '10.2.1.10'), 'delivered');
});
