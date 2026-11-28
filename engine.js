/* AZ-700 Packet Tracer: simulation engine. Pure data in, verdicts out. No DOM.
   Browser: window.AzEngine. Node: require('./engine.js').
   ponytail: IPv4 only, one packet at a time (no return-path/state tracking), no OS firewalls. */
(function (root) {
  'use strict';

  // ---------- constants ----------
  const AZURE_PLATFORM_IP = '168.63.129.16'; // probes, DNS, DHCP
  const FD_BACKEND_IP = '147.243.0.10';      // stands in for the AzureFrontDoor.Backend range
  const GATEWAY_MANAGER_IP = '51.140.0.10';  // stands in for the GatewayManager range
  const DEFAULT_OUTBOUND_IP = '198.51.100.1';
  const MAX_HOPS = 40;
  const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'];
  const CONTAINERS = new Set(['vnet', 'onprem', 'vwanHub', 'vpc']);
  const RESOURCES = ['vm', 'lb', 'appgw', 'firewall', 'vpnGateway', 'erGateway', 'bastion', 'privateEndpoint', 'pls', 'routeServer', 'dnsResolver', 'ec2', 'natGw'];
  const EPHEMERAL = 50000; // reply port: inside Linux 32768-61000, Windows 49152-65535 and 1024-65535 (AWS NACL docs)
  const NO_NSG = new Set(['vpnGateway', 'erGateway', 'firewall', 'routeServer']);
  const AVNM_EXEMPT = new Set(['GatewaySubnet', 'AzureBastionSubnet', 'AzureFirewallSubnet', 'AzureFirewallManagementSubnet', 'RouteServerSubnet']);
  const SE_KINDS = { Storage: 'Microsoft.Storage', SQL: 'Microsoft.Sql', KeyVault: 'Microsoft.KeyVault', AppService: 'Microsoft.Web' };
  const KIND_TAGS = { Storage: 'Storage', Sql: 'SQL', AzureKeyVault: 'KeyVault', AppService: 'AppService' };
  const ATTACKS = { sqli: 'SQL injection', xss: 'cross-site scripting', ddos: 'volumetric DDoS flood', exploit: 'exploit signature' };

  // ---------- IPv4 helpers ----------
  function ipToInt(ip) {
    const m = /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/.exec(String(ip ?? '').trim());
    if (!m) return null;
    const p = m.slice(1).map(Number);
    if (p.some(n => n > 255)) return null;
    return p[0] * 16777216 + p[1] * 65536 + p[2] * 256 + p[3];
  }
  const intToIp = n => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  const maskOf = len => (len === 0 ? 0 : (0xFFFFFFFF << (32 - len)) >>> 0);
  function parseCidr(s) {
    const m = /^([0-9.]+)(?:\/([0-9]{1,2}))?$/.exec(String(s ?? '').trim());
    if (!m) return null;
    const ip = ipToInt(m[1]);
    const len = m[2] === undefined ? 32 : Number(m[2]);
    if (ip === null || len > 32) return null;
    const net = (ip & maskOf(len)) >>> 0;
    return { net, len, mask: maskOf(len), text: `${intToIp(net)}/${len}` };
  }
  function inCidr(ip, c) {
    const n = typeof ip === 'number' ? ip : ipToInt(ip);
    return n !== null && !!c && ((n & c.mask) >>> 0) === c.net;
  }
  const list = s => (Array.isArray(s) ? s : String(s ?? '').split(/[\s,]+/)).map(x => String(x).trim()).filter(Boolean);
  const cidrList = s => list(s).map(parseCidr).filter(Boolean);
  const refs = x => (Array.isArray(x) ? x.filter(Boolean) : list(x));
  const rows = x => (Array.isArray(x) ? x.filter(r => r && typeof r === 'object') : []); // table rows from imported files may be junk
  const lc = x => String(x ?? '').toLowerCase();
  function overlaps(a, b) { const m = maskOf(Math.min(a.len, b.len)); return ((a.net & m) >>> 0) === ((b.net & m) >>> 0); }
  const PRIVATE_C = PRIVATE.map(parseCidr);
  const isPrivate = ip => PRIVATE_C.some(c => inCidr(ip, c));
  const inAny = (ip, cs) => cs.some(c => inCidr(ip, c));

  function portMatch(spec, port) {
    const s = String(spec ?? '*').trim();
    if (s === '*' || s === '' || /^any$/i.test(s)) return true;
    if (port === undefined || port === null || Number.isNaN(port)) return false;
    return s.split(',').some(part => {
      const [a, b] = part.trim().split('-').map(x => Number(x.trim()));
      return Number.isFinite(a) && port >= a && port <= (Number.isFinite(b) ? b : a);
    });
  }
  const protoMatch = (spec, proto) => { const s = String(spec ?? '*').trim(); return s === '*' || s === '' || /^any$/i.test(s) || s.toUpperCase() === String(proto).toUpperCase(); };
  // Glob match with '*' only. Linear-time (backtracks to the last star), so imported patterns cannot freeze the tab.
  function wild(pattern, value) {
    const p = String(pattern).trim().toLowerCase(), s = String(value ?? '').toLowerCase();
    let i = 0, j = 0, star = -1, mark = 0;
    while (j < s.length) {
      if (i < p.length && p[i] !== '*' && p[i] === s[j]) { i++; j++; }
      else if (i < p.length && p[i] === '*') { star = i++; mark = j; }
      else if (star >= 0) { i = star + 1; j = ++mark; }
      else return false;
    }
    while (p[i] === '*') i++;
    return i === p.length;
  }
  const hostMatch = (spec, host) => !String(spec ?? '').trim() || list(spec).some(p => wild(p, host));
  const pathMatch = (spec, path) => !String(spec ?? '').trim() || spec === '/*' || list(spec).some(p => wild(p, path || '/'));
  const byPriority = (a, b) => Number(a.priority) - Number(b.priority);
  const sortP = rows => [...(rows || [])].sort(byPriority);

  // ---------- schema (drives the inspector and defaults) ----------
  const F = (key, kind, extra = {}) => ({ key, kind, label: extra.label || key, ...extra });
  const C = (key, kind = 'text', extra = {}) => ({ key, kind, ...extra });
  const REGIONS = ['eastus', 'westus', 'westeurope', 'northeurope', 'uksouth', 'southeastasia'];
  const IPSEC = ['Default', 'AES256-SHA256-DH14', 'GCMAES256-DH24', 'AES128-SHA1-DH2'];
  const ACCESS = ['Allow', 'Deny'];
  const DIRS = ['Inbound', 'Outbound'];
  const PROTOS = ['*', 'TCP', 'UDP', 'ICMP'];
  const NEXT_HOPS = ['VirtualAppliance', 'VirtualNetworkGateway', 'VirtualNetwork', 'Internet', 'None'];
  const name = F('name', 'text');
  const inSubnet = [F('subnet', 'ref', { types: ['subnet'], label: 'Subnet' }), F('ip', 'text', { label: 'Private IP' })];
  const pip = F('publicIp', 'text', { label: 'Public IP (blank = none)' });

  const SCHEMA = {
    vnet: { label: 'Virtual network', cat: 'container', info: 'Private network in one region. Subnets carve up its address space. Peering is non-transitive.', fields: [name, F('region', 'select', { options: REGIONS }), F('addressSpace', 'text', { label: 'Address space (CIDRs)' }), F('ddosProtection', 'bool', { label: 'DDoS Network Protection plan' })], defaults: { region: 'eastus', addressSpace: '10.0.0.0/16', ddosProtection: false } },
    onprem: { label: 'On-premises site', cat: 'container', info: 'Your datacenter or branch. The VPN device settings must match the Azure connection exactly.', fields: [name, F('addressSpace', 'text', { label: 'Address space (CIDRs)' }), F('publicIp', 'text', { label: 'VPN device / edge public IP' }), F('vpnSharedKey', 'text', { label: 'VPN device shared key' }), F('ipsecPolicy', 'select', { options: IPSEC, label: 'VPN device IPsec/IKE policy' }), F('erCircuit', 'ref', { types: ['erCircuit'], label: 'ExpressRoute circuit' }), F('dnsForwarder', 'ref', { types: ['dnsResolver'], label: 'Conditional forwarder to resolver inbound endpoint' }), F('dnsRecords', 'table', { label: 'On-prem DNS records', columns: [C('name'), C('ip')] })], defaults: { addressSpace: '192.168.0.0/16', publicIp: '', vpnSharedKey: '', ipsecPolicy: 'Default', dnsRecords: [] } },
    vwanHub: { label: 'Virtual WAN hub', cat: 'container', info: 'Microsoft-managed hub. Standard = transitive VNet/branch routing, ER, P2S, firewall. Basic = S2S only. Routing intent sends traffic through the hub firewall.', fields: [name, F('region', 'select', { options: REGIONS }), F('sku', 'select', { options: ['Standard', 'Basic'] }), F('addressSpace', 'text', { label: 'Hub address space (/24 min, /22 with firewall)' }), F('firewall', 'bool', { label: 'Azure Firewall in hub (secured hub)' }), F('firewallSku', 'select', { options: ['Standard', 'Premium'] }), F('firewallPolicy', 'ref', { types: ['firewallPolicy'] }), F('publicIp', 'text', { label: 'Hub firewall public IP' }), F('routingIntent', 'select', { options: ['None', 'Internet', 'Private', 'Both'] })], defaults: { region: 'eastus', sku: 'Standard', addressSpace: '10.100.0.0/23', firewall: false, firewallSku: 'Standard', routingIntent: 'None', publicIp: '' } },

    subnet: { label: 'Subnet', cat: 'subnet', info: 'Azure reserves 5 IPs per subnet. Some services need an exact name: GatewaySubnet, AzureBastionSubnet, AzureFirewallSubnet, RouteServerSubnet.', fields: [name, F('parent', 'ref', { types: ['vnet', 'onprem'], label: 'Network', readonly: true }), F('prefix', 'text', { label: 'Prefix (CIDR)' }), F('nsg', 'ref', { types: ['nsg'], label: 'NSG' }), F('routeTable', 'ref', { types: ['routeTable'], label: 'Route table' }), F('natGateway', 'ref', { types: ['natGateway'], label: 'NAT Gateway' }), F('privateSubnet', 'bool', { label: 'Private subnet (no default outbound access)' }), F('serviceEndpoints', 'multi', { options: Object.keys(SE_KINDS), label: 'Service endpoints' }), F('serviceEndpointPolicy', 'refs', { types: ['paas'], label: 'Service endpoint policy: allowed storage accounts' }), F('peNetworkPolicies', 'bool', { label: 'Private endpoint network policies (NSG/UDR apply)' }), F('delegation', 'select', { options: ['', 'Microsoft.Network/dnsResolvers', 'Microsoft.Web/serverFarms', 'Microsoft.Sql/managedInstances'] })], defaults: { prefix: '10.0.0.0/24', privateSubnet: true, serviceEndpoints: [], serviceEndpointPolicy: [], peNetworkPolicies: false, delegation: '' } },

    vm: { label: 'Virtual machine / NVA', cat: 'resource', info: 'A VM NIC. Turn on IP forwarding to make it an NVA that forwards packets not addressed to it.', fields: [name, ...inSubnet, pip, F('nsg', 'ref', { types: ['nsg'], label: 'NIC NSG' }), F('asgs', 'refs', { types: ['asg'], label: 'Application security groups' }), F('ipForwarding', 'bool', { label: 'IP forwarding (NVA)' }), F('bgpAdvertise', 'text', { label: 'Prefixes this NVA advertises to Route Server' })], defaults: { publicIp: '', asgs: [], ipForwarding: false, bgpAdvertise: '' } },
    lb: { label: 'Load Balancer', cat: 'resource', info: 'Layer 4, regional (or Global tier across regions). Probes come from AzureLoadBalancer (168.63.129.16). Gateway LB chains NVAs in transparently.', fields: [name, ...inSubnet, pip, F('kind', 'select', { options: ['Public', 'Internal'] }), F('tier', 'select', { options: ['Regional', 'Global'] }), F('gatewayLb', 'bool', { label: 'Gateway Load Balancer (NVA chain target)' }), F('chain', 'ref', { types: ['lb'], label: 'Chained Gateway LB' }), F('backends', 'refs', { types: ['vm', 'lb'], label: 'Backend pool' }), F('outboundRule', 'bool', { label: 'Outbound rule (SNAT for backends)' }), F('rules', 'table', { label: 'Load-balancing rules', columns: [C('name'), C('protocol', 'select', { options: ['TCP', 'UDP'] }), C('frontendPort', 'num'), C('backendPort', 'num'), C('probePort', 'num')] })], defaults: { kind: 'Public', tier: 'Regional', gatewayLb: false, backends: [], outboundRule: false, rules: [{ name: 'http', protocol: 'TCP', frontendPort: 80, backendPort: 80, probePort: 80 }] } },
    appgw: { label: 'Application Gateway', cat: 'resource', info: 'Regional layer 7 load balancer (v2). Needs a dedicated subnet; NSG must allow TCP 65200-65535 from GatewayManager. WAF_v2 SKU runs a WAF policy.', fields: [name, ...inSubnet, pip, F('sku', 'select', { options: ['WAF_v2', 'Standard_v2'] }), F('wafPolicy', 'ref', { types: ['wafPolicy'] }), F('listeners', 'table', { columns: [C('name'), C('port', 'num'), C('protocol', 'select', { options: ['HTTP', 'HTTPS'] }), C('host')] }), F('rules', 'table', { label: 'Routing rules (backends = names or IPs)', columns: [C('name'), C('priority', 'num'), C('listener'), C('path'), C('backends'), C('backendPort', 'num')] })], defaults: { sku: 'WAF_v2', listeners: [{ name: 'http', port: 80, protocol: 'HTTP', host: '' }], rules: [] } },
    firewall: { label: 'Azure Firewall', cat: 'resource', info: 'Stateful, deny by default. Order: threat intel, DNAT, network rules, application rules. Premium adds IDPS and TLS inspection.', fields: [name, ...inSubnet, pip, F('sku', 'select', { options: ['Standard', 'Premium', 'Basic'] }), F('policy', 'ref', { types: ['firewallPolicy'], label: 'Firewall policy' })], defaults: { sku: 'Standard' } },
    vpnGateway: { label: 'VPN Gateway', cat: 'resource', info: 'Lives in GatewaySubnet. Route-based for nearly everything. Policy-based = IKEv1, 1 tunnel, Basic SKU, no P2S.', fields: [name, ...inSubnet, pip, F('gatewayType', 'select', { options: ['RouteBased', 'PolicyBased'] }), F('sku', 'select', { options: ['VpnGw1AZ', 'VpnGw2AZ', 'VpnGw3AZ', 'VpnGw4AZ', 'VpnGw5AZ', 'Basic'] }), F('activeActive', 'bool'), F('bgp', 'bool', { label: 'BGP' }), F('p2sEnabled', 'bool', { label: 'Point-to-site enabled' }), F('p2sPool', 'text', { label: 'P2S client address pool' }), F('p2sTunnel', 'select', { options: ['OpenVPN', 'IKEv2', 'SSTP', 'IKEv2+OpenVPN', 'IKEv2+SSTP'] }), F('p2sAuth', 'select', { options: ['Certificate', 'RADIUS', 'EntraID'] })], defaults: { gatewayType: 'RouteBased', sku: 'VpnGw1AZ', activeActive: false, bgp: false, p2sEnabled: false, p2sPool: '172.31.0.0/24', p2sTunnel: 'OpenVPN', p2sAuth: 'Certificate' } },
    erGateway: { label: 'ExpressRoute Gateway', cat: 'resource', info: 'Lives in GatewaySubnet. FastPath needs ErGw3AZ / Ultra / ErGwScale.', fields: [name, ...inSubnet, F('sku', 'select', { options: ['ErGw1AZ', 'ErGw2AZ', 'ErGw3AZ', 'ErGwScale'] })], defaults: { sku: 'ErGw1AZ' } },
    bastion: { label: 'Azure Bastion', cat: 'resource', info: 'Browser RDP/SSH over TLS 443. Subnet AzureBastionSubnet /26+. Targets need 3389/22 from the Bastion subnet.', fields: [name, ...inSubnet, pip, F('sku', 'select', { options: ['Standard', 'Basic', 'Premium'] })], defaults: { sku: 'Standard' } },
    privateEndpoint: { label: 'Private endpoint', cat: 'resource', info: 'Private IP for one PaaS resource (or a Private Link service). Needs the privatelink.* DNS zone linked to the client VNet.', fields: [name, ...inSubnet, F('target', 'ref', { types: ['paas', 'pls'] }), F('dnsZone', 'ref', { types: ['privateDnsZone'], label: 'DNS zone group' }), F('approved', 'bool', { label: 'Connection approved' })], defaults: { approved: true } },
    pls: { label: 'Private Link service', cat: 'resource', info: 'Publishes your own service (behind a Standard internal LB) to consumers through their private endpoints. Its IP is the NAT IP.', fields: [name, ...inSubnet, F('lb', 'ref', { types: ['lb'], label: 'Internal load balancer' })], defaults: {} },
    routeServer: { label: 'Route Server', cat: 'resource', info: 'Managed BGP peer for NVAs in RouteServerSubnet /27. Control plane only: never carries data.', fields: [name, ...inSubnet, F('peers', 'refs', { types: ['vm'], label: 'BGP peers (NVAs)' }), F('branchToBranch', 'bool')], defaults: { peers: [], branchToBranch: false } },
    dnsResolver: { label: 'DNS Private Resolver', cat: 'resource', info: 'Inbound endpoint: on-prem forwards to it. Outbound endpoint + forwarding ruleset: Azure forwards to on-prem. Delegated /28+ subnets.', fields: [name, F('subnet', 'ref', { types: ['subnet'] }), F('ip', 'text', { label: 'Inbound endpoint IP' }), F('rulesetVnets', 'refs', { types: ['vnet'], label: 'Forwarding ruleset linked VNets' }), F('forwardingRules', 'table', { columns: [C('domain'), C('targetIp')] })], defaults: { rulesetVnets: [], forwardingRules: [] } },

    internet: { label: 'Internet host', cat: 'global', info: 'A client or server on the public internet. Mark it malicious to test threat intelligence.', fields: [name, F('ip', 'text', { label: 'Public IP' }), F('region', 'select', { options: REGIONS, label: 'Location (for Traffic Manager)' }), F('malicious', 'bool', { label: 'Known-malicious IP (threat intel)' })], defaults: { ip: '203.0.113.10', region: 'eastus', malicious: false } },
    p2sClient: { label: 'P2S VPN client', cat: 'global', info: 'A laptop with a point-to-site VPN. OpenVPN = all OSes, SSTP = Windows only, IKEv2 = Windows/macOS. Entra ID auth needs OpenVPN.', fields: [name, F('os', 'select', { options: ['Windows', 'macOS', 'Linux', 'iOS', 'Android'] }), F('auth', 'select', { options: ['Certificate', 'RADIUS', 'EntraID'] }), F('gateway', 'ref', { types: ['vpnGateway'] })], defaults: { os: 'Windows', auth: 'Certificate' } },
    frontDoor: { label: 'Front Door', cat: 'global', info: 'Global layer 7 entry at the edge. Premium for managed WAF rules and Private Link origins. Lock origins to AzureFrontDoor.Backend.', fields: [name, F('sku', 'select', { options: ['Premium', 'Standard'] }), F('fqdn', 'text', { label: 'Endpoint host name' }), F('ip', 'text', { label: 'Anycast IP' }), F('wafPolicy', 'ref', { types: ['wafPolicy'] }), F('routes', 'table', { columns: [C('host'), C('path'), C('group'), C('forwardingProtocol', 'select', { options: ['HTTPS', 'HTTP'] })] }), F('origins', 'table', { label: 'Origins (target = item name, IP or FQDN)', columns: [C('target'), C('group'), C('priority', 'num'), C('weight', 'num'), C('enabled', 'bool'), C('healthy', 'bool'), C('privateLink', 'bool')] })], defaults: { sku: 'Premium', fqdn: 'app.azurefd.net', ip: '13.107.246.10', routes: [{ host: '', path: '/*', group: 'default', forwardingProtocol: 'HTTPS' }], origins: [] } },
    trafficManager: { label: 'Traffic Manager', cat: 'global', info: 'DNS-based. Answers the query, then leaves the data path. Priority, Weighted, Performance, Geographic.', fields: [name, F('fqdn', 'text'), F('method', 'select', { options: ['Priority', 'Weighted', 'Performance', 'Geographic'] }), F('endpoints', 'table', { label: 'Endpoints (target = item name, IP or FQDN)', columns: [C('target'), C('priority', 'num'), C('weight', 'num'), C('region', 'select', { options: REGIONS }), C('enabled', 'bool'), C('healthy', 'bool')] })], defaults: { fqdn: 'app.trafficmanager.net', method: 'Priority', endpoints: [] } },
    erCircuit: { label: 'ExpressRoute circuit', cat: 'global', info: 'Private link through a provider. Must be Enabled + Provisioned. Private peering = VNets. Microsoft peering needs a route filter.', fields: [name, F('sku', 'select', { options: ['Standard', 'Premium', 'Local'] }), F('bandwidth', 'select', { options: ['50 Mbps', '200 Mbps', '1 Gbps', '10 Gbps'] }), F('provisioned', 'bool', { label: 'Provider status: Provisioned' }), F('privatePeering', 'bool'), F('microsoftPeering', 'bool'), F('routeFilter', 'bool', { label: 'Route filter on Microsoft peering' })], defaults: { sku: 'Standard', bandwidth: '1 Gbps', provisioned: true, privatePeering: true, microsoftPeering: false, routeFilter: false } },
    paas: { label: 'PaaS service', cat: 'global', info: 'Storage, SQL, Key Vault or App Service with a public endpoint and a service firewall. Reach it privately with a private endpoint or a service endpoint.', fields: [name, F('kind', 'select', { options: Object.keys(SE_KINDS) }), F('fqdn', 'text'), F('publicIp', 'text', { label: 'Public endpoint IP' }), F('publicNetworkAccess', 'select', { options: ['Enabled', 'SelectedNetworks', 'Disabled'] }), F('allowedSubnets', 'refs', { types: ['subnet'], label: 'VNet rules (needs service endpoint)' }), F('allowedIps', 'text', { label: 'Allowed public IP ranges' })], defaults: { kind: 'Storage', fqdn: 'acct.blob.core.windows.net', publicNetworkAccess: 'Enabled', allowedSubnets: [], allowedIps: '' } },

    nsg: { label: 'Network security group', cat: 'policy', info: 'Stateful allow/deny. Lowest priority number first. Inbound: subnet NSG then NIC NSG; outbound the reverse. Both must allow.', fields: [name, F('rules', 'table', { columns: [C('name'), C('priority', 'num'), C('direction', 'select', { options: DIRS }), C('access', 'select', { options: ACCESS }), C('protocol', 'select', { options: PROTOS }), C('source'), C('destination'), C('ports')] })], defaults: { rules: [] } },
    asg: { label: 'Application security group', cat: 'policy', info: 'Groups NICs so NSG rules can say "asg-web" instead of IPs. Use the ASG name in a rule source or destination.', fields: [name], defaults: {} },
    routeTable: { label: 'Route table (UDRs)', cat: 'policy', info: 'Longest prefix wins, then UDR > BGP > system. 0.0.0.0/0 to a virtual appliance forces egress through an NVA/firewall.', fields: [name, F('propagateGatewayRoutes', 'bool', { label: 'Propagate gateway (BGP) routes' }), F('routes', 'table', { columns: [C('name'), C('prefix'), C('nextHopType', 'select', { options: NEXT_HOPS }), C('nextHopIp')] })], defaults: { propagateGatewayRoutes: true, routes: [] } },
    natGateway: { label: 'NAT Gateway', cat: 'policy', info: 'Outbound-only SNAT for subnets in one VNet. Beats instance IPs and LB outbound rules, but a UDR to an NVA beats it.', fields: [name, F('sku', 'select', { options: ['Standard', 'StandardV2'] }), F('publicIp', 'text')], defaults: { sku: 'Standard' } },
    privateDnsZone: { label: 'Private DNS zone', cat: 'policy', info: 'Global. Link to each VNet that resolves it (no peering needed). Never auto-register on a privatelink.* zone.', fields: [name, F('links', 'refs', { types: ['vnet'], label: 'Virtual network links' }), F('autoRegistration', 'bool'), F('records', 'table', { label: 'A records (name = label, @ = apex)', columns: [C('name'), C('ip')] })], defaults: { links: [], autoRegistration: false, records: [] } },
    wafPolicy: { label: 'WAF policy', cat: 'policy', info: 'Default mode is Detection (logs only). Custom rules run before managed rules. Fix false positives with an exclusion.', fields: [name, F('mode', 'select', { options: ['Detection', 'Prevention'] }), F('managedRules', 'bool', { label: 'Managed rule set (DRS)' }), F('exclusions', 'text', { label: 'Exclusions (e.g. RequestArgNames comment)' }), F('customRules', 'table', { columns: [C('name'), C('priority', 'num'), C('matchVariable', 'select', { options: ['RemoteAddr', 'RequestUri', 'Host'] }), C('value'), C('action', 'select', { options: ['Block', 'Allow', 'Log'] })] })], defaults: { mode: 'Detection', managedRules: true, exclusions: '', customRules: [] } },
    firewallPolicy: { label: 'Firewall policy', cat: 'policy', info: 'Rule priority = rule collection priority. Parent policy rules (Firewall Manager) run before child rules.', fields: [name, F('parent', 'ref', { types: ['firewallPolicy'], label: 'Parent policy' }), F('threatIntel', 'select', { options: ['Alert', 'Deny', 'Off'] }), F('idps', 'select', { options: ['Off', 'Alert', 'Deny'], label: 'IDPS (Premium)' }), F('dnatRules', 'table', { columns: [C('name'), C('priority', 'num'), C('protocol', 'select', { options: ['TCP', 'UDP'] }), C('source'), C('port', 'num'), C('translatedAddress'), C('translatedPort', 'num')] }), F('networkRules', 'table', { columns: [C('name'), C('priority', 'num'), C('action', 'select', { options: ACCESS }), C('protocol', 'select', { options: PROTOS }), C('source'), C('destination'), C('ports')] }), F('appRules', 'table', { label: 'Application rules', columns: [C('name'), C('priority', 'num'), C('action', 'select', { options: ACCESS }), C('source'), C('fqdns'), C('protocols')] })], defaults: { threatIntel: 'Alert', idps: 'Off', dnatRules: [], networkRules: [], appRules: [] } },
    avnm: { label: 'Virtual Network Manager', cat: 'policy', info: 'Mesh is transitive. Security admin rules run before NSGs: Deny and AlwaysAllow are final. Nothing applies until deployed.', fields: [name, F('members', 'refs', { types: ['vnet'], label: 'Network group' }), F('connectivity', 'select', { options: ['None', 'Mesh', 'HubAndSpoke'] }), F('hub', 'ref', { types: ['vnet'] }), F('directConnectivity', 'bool', { label: 'Spoke-to-spoke direct connectivity' }), F('deployed', 'bool', { label: 'Deployed to region' }), F('adminRules', 'table', { label: 'Security admin rules', columns: [C('name'), C('priority', 'num'), C('direction', 'select', { options: DIRS }), C('action', 'select', { options: ['Allow', 'Deny', 'AlwaysAllow'] }), C('protocol', 'select', { options: PROTOS }), C('source'), C('destination'), C('ports')] })], defaults: { members: [], connectivity: 'None', directConnectivity: false, deployed: false, adminRules: [] } },

    peering: { label: 'VNet peering', cat: 'link', info: 'Non-transitive. Hub (A) allows gateway transit; spoke (B) uses remote gateways. Forwarded traffic (from an NVA) needs "allow forwarded traffic".', fields: [name, F('from', 'ref', { types: ['vnet'], label: 'VNet A (hub side)' }), F('to', 'ref', { types: ['vnet'], label: 'VNet B (spoke side)' }), F('allowGatewayTransit', 'bool', { label: 'A: allow gateway transit' }), F('useRemoteGateways', 'bool', { label: 'B: use remote gateways' }), F('allowForwardedTraffic', 'bool')], defaults: { allowGatewayTransit: false, useRemoteGateways: false, allowForwardedTraffic: false } },
    vpnConnection: { label: 'S2S VPN connection', cat: 'link', info: 'Gateway + local network gateway (site prefixes) + shared key. The IPsec/IKE policy must match the device.', fields: [name, F('gateway', 'ref', { types: ['vpnGateway', 'vwanHub'] }), F('site', 'ref', { types: ['onprem'] }), F('sharedKey', 'text', { label: 'Shared key (PSK)' }), F('ipsecPolicy', 'select', { options: IPSEC }), F('localPrefixes', 'text', { label: 'Local network gateway prefixes (blank = site space)' }), F('bgp', 'bool', { label: 'BGP' })], defaults: { sharedKey: '', ipsecPolicy: 'Default', localPrefixes: '', bgp: false } },
    erConnection: { label: 'ExpressRoute connection', cat: 'link', info: 'Links an ER gateway (or vWAN hub) to a circuit. FastPath sends data around the gateway.', fields: [name, F('gateway', 'ref', { types: ['erGateway', 'vwanHub'] }), F('circuit', 'ref', { types: ['erCircuit'] }), F('fastPath', 'bool')], defaults: { fastPath: false } },
    hubConnection: { label: 'Hub VNet connection', cat: 'link', info: 'Connects one VNet to one Virtual WAN hub.', fields: [name, F('hub', 'ref', { types: ['vwanHub'] }), F('vnet', 'ref', { types: ['vnet'] })], defaults: {} },
    globalReach: { label: 'ExpressRoute Global Reach', cat: 'link', info: 'Joins two on-prem sites through their ExpressRoute circuits.', fields: [name, F('a', 'ref', { types: ['erCircuit'] }), F('b', 'ref', { types: ['erCircuit'] })], defaults: {} },
  };

  // ---------- AWS schema (Phase 1: VPC core + VPN). Source: vault notes "AWS - Networking - VPC Routing and Filtering". ----------
  const AWS_REGIONS = ['us-east-1', 'us-west-2', 'eu-west-1', 'eu-central-1', 'ap-southeast-1'];
  Object.assign(SCHEMA, {
    vpc: { label: 'AWS VPC', cat: 'container', cloud: 'aws', info: 'AWS virtual network in one Region, /16 to /28. No implicit internet route: a subnet is public only if its route table sends 0.0.0.0/0 to the internet gateway.', fields: [name, F('region', 'select', { options: AWS_REGIONS }), F('addressSpace', 'text', { label: 'CIDR blocks (/16 to /28)' }), F('igw', 'bool', { label: 'Internet gateway attached' }), F('vgw', 'bool', { label: 'Virtual private gateway attached' }), F('vgwAsn', 'num', { label: 'VGW Amazon-side ASN' }), F('mainRouteTable', 'ref', { types: ['awsRouteTable'], label: 'Main route table' })], defaults: { region: 'us-east-1', addressSpace: '10.2.0.0/16', igw: false, vgw: false, vgwAsn: 64512 } },
    ec2: { label: 'EC2 instance (ENI)', cat: 'resource', cloud: 'aws', info: 'An ENI with security groups. A public IPv4 address lets the internet gateway do 1:1 NAT. Turn off the source/dest check to use it as an appliance.', fields: [name, ...inSubnet, F('publicIp', 'text', { label: 'Public IPv4 / Elastic IP (blank = none)' }), F('securityGroups', 'refs', { types: ['securityGroup'], label: 'Security groups (max 5)' }), F('sourceDestCheck', 'bool', { label: 'Source/destination check' })], defaults: { publicIp: '', securityGroups: [], sourceDestCheck: true } },
    natGw: { label: 'AWS NAT gateway', cat: 'resource', cloud: 'aws', info: 'Outbound only. A public NAT gateway sits in a public subnet with an Elastic IP. Not usable through peering or a VGW VPN. No security group.', fields: [name, ...inSubnet, F('connectivity', 'select', { options: ['Public', 'Private'] }), F('publicIp', 'text', { label: 'Elastic IP' })], defaults: { connectivity: 'Public' } },
    securityGroup: { label: 'Security group', cat: 'policy', cloud: 'aws', info: 'Stateful, allow rules only, no order: all rules of all SGs on the ENI are combined. Peer = CIDR(s), * or another security group name.', fields: [name, F('rules', 'table', { columns: [C('direction', 'select', { options: DIRS }), C('protocol', 'select', { options: PROTOS }), C('ports'), C('peer'), C('description')] })], defaults: { rules: [{ direction: 'Outbound', protocol: '*', ports: '*', peer: '0.0.0.0/0', description: 'default: all outbound' }] } },
    nacl: { label: 'Network ACL', cat: 'policy', cloud: 'aws', info: 'Stateless, per subnet. Rules 1-32766, lowest first, first match wins, then the * rule denies. Replies need their own rule (ephemeral ports 1024-65535). A subnet without one uses the default NACL (allow all).', fields: [name, F('rules', 'table', { columns: [C('number', 'num'), C('direction', 'select', { options: DIRS }), C('action', 'select', { options: ACCESS }), C('protocol', 'select', { options: PROTOS }), C('ports'), C('cidr')] })], defaults: { rules: [] } },
    awsRouteTable: { label: 'AWS route table', cat: 'policy', cloud: 'aws', info: 'The local route is automatic. Longest prefix wins; equal prefix: static > propagated (VPN static > VPN BGP). The local route beats overlapping propagated routes. Target = igw, vgw, or the name of a NAT gateway, peering or instance.', fields: [name, F('propagateVgw', 'bool', { label: 'Route propagation from the VGW' }), F('routes', 'table', { columns: [C('destination'), C('target')] })], defaults: { propagateVgw: false, routes: [] } },
    vpcPeering: { label: 'VPC peering', cat: 'link', cloud: 'aws', info: 'Non-transitive, no edge-to-edge routing (no use of the peer IGW, NAT, VPN or DX). Each side must add its own routes. No overlapping CIDRs.', fields: [name, F('from', 'ref', { types: ['vpc'], label: 'Requester VPC' }), F('to', 'ref', { types: ['vpc'], label: 'Accepter VPC' })], defaults: {} },
    awsVpnConnection: { label: 'AWS Site-to-Site VPN', cat: 'link', cloud: 'aws', info: 'VGW + customer gateway + VPN connection (2 tunnels). Static or BGP, not both. To Azure: also add an Azure VPN connection whose site is this VPC; keys and BGP must match.', fields: [name, F('vpc', 'ref', { types: ['vpc'] }), F('customer', 'ref', { types: ['onprem', 'vpnGateway'], label: 'Customer gateway (on-prem site or Azure VPN gateway)' }), F('routing', 'select', { options: ['Static', 'BGP'] }), F('staticRoutes', 'text', { label: 'Static routes (customer prefixes)' }), F('sharedKey', 'text', { label: 'Pre-shared key' })], defaults: { routing: 'Static', staticRoutes: '', sharedKey: '' } },
  });
  // ---------- AWS schema (Phase 2: Transit Gateway, Direct Connect, Route 53 Resolver, VPC endpoints). Source: "AWS - Networking - Service Quick Reference". ----------
  const AWS_SERVICES = ['S3', 'DynamoDB', 'SQS', 'Secrets Manager', 'STS'];
  Object.assign(SCHEMA, {
    tgw: { label: 'Transit gateway', cat: 'global', cloud: 'aws', info: 'Regional layer 3 router. Each attachment is associated with exactly one TGW route table and can propagate into many. Longest prefix, then static > VPC > Direct Connect > VPN. Blackhole routes drop.', fields: [name, F('region', 'select', { options: AWS_REGIONS }), F('asn', 'num', { label: 'Amazon-side ASN' })], defaults: { region: 'us-east-1', asn: 64512 } },
    tgwRouteTable: { label: 'TGW route table', cat: 'policy', cloud: 'aws', info: 'Static routes go to an attachment name, or to "blackhole" to drop. Attachments that propagate into this table add their prefixes (VPC CIDRs, VPN or Direct Connect prefixes). Peering attachments support static routes only.', fields: [name, F('tgw', 'ref', { types: ['tgw'] }), F('routes', 'table', { label: 'Static routes', columns: [C('destination'), C('attachment')] })], defaults: { routes: [] } },
    tgwAttachment: { label: 'TGW attachment', cat: 'link', cloud: 'aws', info: 'Connects a VPC, an AWS VPN (transit gateway type), a Direct Connect gateway, or a peer transit gateway. A VPC attachment needs one subnet per AZ; a subnet reaches the TGW only through an attachment subnet in its own AZ.', fields: [name, F('tgw', 'ref', { types: ['tgw'] }), F('target', 'ref', { types: ['vpc', 'awsVpnConnection', 'dxGateway', 'tgw'], label: 'Attached: VPC, VPN, DX gateway or peer TGW' }), F('subnets', 'refs', { types: ['subnet'], label: 'Attachment subnets (VPC only, one per AZ)' }), F('routeTable', 'ref', { types: ['tgwRouteTable'], label: 'Associated route table' }), F('propagateTo', 'refs', { types: ['tgwRouteTable'], label: 'Propagates into' }), F('peerRouteTable', 'ref', { types: ['tgwRouteTable'], label: 'Peer TGW side: associated route table (peering only)' }), F('allowedPrefixes', 'text', { label: 'Allowed prefixes to on-prem (DX gateway only)' }), F('applianceMode', 'bool')], defaults: { subnets: [], propagateTo: [], allowedPrefixes: '', applianceMode: false } },
    dxGateway: { label: 'Direct Connect gateway', cat: 'global', cloud: 'aws', info: 'Global, not in the data path. Associates with VGWs (private VIF) or transit gateways (transit VIF). VPCs on one DX gateway do not reach each other through it.', fields: [name, F('asn', 'num', { label: 'Amazon-side ASN' })], defaults: { asn: 64512 } },
    dxVif: { label: 'Direct Connect VIF', cat: 'link', cloud: 'aws', info: 'Private VIF: DX gateway to VGWs (VPCs). Transit VIF: DX gateway to transit gateways. Routes come over BGP.', fields: [name, F('site', 'ref', { types: ['onprem'], label: 'On-prem site' }), F('kind', 'select', { options: ['Private', 'Transit'] }), F('dxGateway', 'ref', { types: ['dxGateway'] }), F('bgpUp', 'bool', { label: 'BGP session up' })], defaults: { kind: 'Private', bgpUp: true } },
    dxAssociation: { label: 'DX gateway ↔ VGW association', cat: 'link', cloud: 'aws', info: 'Allowed prefixes filter what is advertised to on-prem: an allowed prefix must equal or contain the VPC CIDR, or the VPC is not advertised.', fields: [name, F('dxGateway', 'ref', { types: ['dxGateway'] }), F('vpc', 'ref', { types: ['vpc'], label: 'VPC (its virtual private gateway)' }), F('allowedPrefixes', 'text', { label: 'Allowed prefixes (blank = VPC CIDRs)' })], defaults: { allowedPrefixes: '' } },
    awsService: { label: 'AWS service endpoint', cat: 'global', cloud: 'aws', info: 'A regional AWS service (S3, DynamoDB, SQS...) on its public endpoint. A policy can allow only requests that come through a VPC endpoint (aws:SourceVpce).', fields: [name, F('service', 'select', { options: AWS_SERVICES }), F('fqdn', 'text'), F('publicIp', 'text', { label: 'Public endpoint IP' }), F('requireVpce', 'bool', { label: 'Policy: only through a VPC endpoint (aws:SourceVpce)' })], defaults: { service: 'S3', fqdn: 'bucket.s3.us-east-1.amazonaws.com', publicIp: '52.216.0.10', requireVpce: false } },
    vpceGateway: { label: 'Gateway VPC endpoint', cat: 'policy', cloud: 'aws', info: 'S3 and DynamoDB only. Adds a prefix-list route to the chosen route tables. Not usable from on-prem, peered VPCs or through a transit gateway.', fields: [name, F('vpc', 'ref', { types: ['vpc'] }), F('service', 'ref', { types: ['awsService'] }), F('routeTables', 'refs', { types: ['awsRouteTable'], label: 'Route tables' })], defaults: { routeTables: [] } },
    vpceInterface: { label: 'Interface VPC endpoint', cat: 'resource', cloud: 'aws', info: 'An ENI with a private IP for an AWS service (PrivateLink). Security groups apply. Private DNS answers the service name with this IP inside the VPC. Reachable from on-prem and peered VPCs. Does not answer ping.', fields: [name, ...inSubnet, F('service', 'ref', { types: ['awsService'] }), F('privateDns', 'bool', { label: 'Private DNS name' }), F('securityGroups', 'refs', { types: ['securityGroup'] })], defaults: { privateDns: true, securityGroups: [] } },
    privateHostedZone: { label: 'Route 53 private hosted zone', cat: 'policy', cloud: 'aws', info: 'Answers only for associated VPCs (or queries through an inbound endpoint). The VPC needs enableDnsSupport and enableDnsHostnames. Not transitive over VPN or peering.', fields: [name, F('vpcs', 'refs', { types: ['vpc'], label: 'Associated VPCs' }), F('records', 'table', { label: 'A records (name = label, @ = apex)', columns: [C('name'), C('ip')] })], defaults: { vpcs: [], records: [] } },
    r53Inbound: { label: 'Route 53 Resolver inbound endpoint', cat: 'resource', cloud: 'aws', info: 'ENI that on-prem (or Azure) DNS forwards to, so they can resolve private hosted zones and endpoint names.', fields: [name, ...inSubnet], defaults: {} },
    r53Outbound: { label: 'Route 53 Resolver outbound endpoint', cat: 'resource', cloud: 'aws', info: 'ENI that sends queries matching a forwarding rule to on-prem (or Azure) DNS servers.', fields: [name, ...inSubnet], defaults: {} },
    r53Rule: { label: 'Route 53 Resolver forwarding rule', cat: 'policy', cloud: 'aws', info: 'Forwards a domain and its subdomains through an outbound endpoint. The most specific domain wins. Applies to associated VPCs.', fields: [name, F('domain', 'text'), F('targetIps', 'text', { label: 'Target DNS servers' }), F('outbound', 'ref', { types: ['r53Outbound'], label: 'Outbound endpoint' }), F('vpcs', 'refs', { types: ['vpc'], label: 'Associated VPCs' })], defaults: { domain: 'corp.local', targetIps: '', vpcs: [] } },
  });
  SCHEMA.vpc.fields.push(F('enableDnsSupport', 'bool'), F('enableDnsHostnames', 'bool'));
  Object.assign(SCHEMA.vpc.defaults, { enableDnsSupport: true, enableDnsHostnames: false });
  SCHEMA.awsVpnConnection.fields.splice(2, 0, F('gatewayType', 'select', { options: ['VGW', 'Transit gateway'], label: 'Amazon side' }), F('tgw', 'ref', { types: ['tgw'], label: 'Transit gateway (if that type)' }));
  SCHEMA.awsVpnConnection.defaults.gatewayType = 'VGW';
  SCHEMA.onprem.fields.find(f => f.key === 'dnsForwarder').types.push('r53Inbound');
  RESOURCES.push('vpceInterface', 'r53Inbound', 'r53Outbound');

  for (const f of SCHEMA.subnet.fields) if (['nsg', 'routeTable', 'natGateway', 'privateSubnet', 'serviceEndpoints', 'serviceEndpointPolicy', 'peNetworkPolicies', 'delegation'].includes(f.key)) f.cloud = 'azure';
  SCHEMA.subnet.fields.find(f => f.key === 'parent').types.push('vpc');
  SCHEMA.subnet.fields.push(F('awsRouteTable', 'ref', { types: ['awsRouteTable'], label: 'Route table (blank = VPC main)', cloud: 'aws' }), F('nacl', 'ref', { types: ['nacl'], label: 'Network ACL (blank = default, allow all)', cloud: 'aws' }), F('az', 'select', { options: ['a', 'b', 'c'], label: 'Availability Zone', cloud: 'aws' }));
  SCHEMA.vpnGateway.fields.push(F('asn', 'num', { label: 'BGP ASN' }));
  SCHEMA.vpnGateway.defaults.asn = 65000;
  SCHEMA.vpnConnection.fields.find(f => f.key === 'site').types.push('vpc');
  for (const t of Object.keys(SCHEMA)) SCHEMA[t].cloud = SCHEMA[t].cloud || (['onprem', 'internet', 'p2sClient'].includes(t) ? 'any' : 'azure');

  const clone = o => JSON.parse(JSON.stringify(o));

  function newId(topo, type) {
    const used = new Set((topo.items || []).map(i => i.id));
    let n = 1;
    while (used.has(`${type}-${n}`)) n++;
    return `${type}-${n}`;
  }

  function nextFreeIp(topo, subnetId) {
    const sub = (topo.items || []).find(i => i.id === subnetId);
    const c = sub && parseCidr(sub.prefix);
    if (!c) return '';
    const used = new Set((topo.items || []).filter(i => i.ip).map(i => i.ip));
    const last = c.net + 2 ** (32 - c.len) - 1;
    for (let n = c.net + 4; n < last; n++) if (!used.has(intToIp(n))) return intToIp(n);
    return '';
  }

  function nextPublicIp(topo) {
    const used = new Set();
    for (const i of topo.items || []) for (const k of ['publicIp', 'ip']) if (i[k]) used.add(i[k]);
    for (let n = 10; n < 250; n++) { const ip = `20.0.0.${n}`; if (!used.has(ip)) return ip; }
    return '';
  }

  function createItem(topo, type, props = {}) {
    const s = SCHEMA[type];
    if (!s) throw new Error(`unknown type ${type}`);
    const id = newId(topo, type);
    return { id, type, name: id, ...clone(s.defaults || {}), ...props };
  }

  // ---------- simulation ----------
  class Blocked extends Error { constructor(at, msg) { super(msg); this.at = at; } }

  function sim(topo) {
    const items = (topo && topo.items) || [];
    const byId = new Map(items.map(i => [i.id, i]));
    const get = id => (id ? byId.get(id) : undefined);
    const of = (...types) => items.filter(i => types.includes(i.type));
    const subnetOf = i => (!i ? undefined : i.type === 'subnet' ? i : get(i.subnet));
    const homeOf = i => { if (!i) return; if (CONTAINERS.has(i.type)) return i; const s = subnetOf(i); return s && get(s.parent); };
    const byName = n => items.find(i => i.name === n && ['resource', 'global'].includes(SCHEMA[i.type]?.cat)) || get(n);
    const memo = new Map();

    // --- topology relations ---
    const peerings = v => of('peering').filter(p => (p.from === v.id || p.to === v.id) && get(p.from) && get(p.to));
    const peerOf = (p, v) => get(p.from === v.id ? p.to : p.from);
    const peeringBetween = (a, b) => of('peering').find(p => (p.from === a.id && p.to === b.id) || (p.from === b.id && p.to === a.id));
    function avnmNeighbors(v) {
      const out = new Set();
      for (const a of of('avnm')) {
        if (!a.deployed || a.connectivity === 'None' || !a.connectivity) continue;
        const mem = refs(a.members);
        if (!mem.includes(v.id) && a.hub !== v.id) continue;
        if (a.connectivity === 'Mesh') mem.forEach(m => out.add(m));
        else if (v.id === a.hub) mem.forEach(m => out.add(m));
        else { if (a.hub) out.add(a.hub); if (a.directConnectivity) mem.forEach(m => out.add(m)); }
      }
      out.delete(v.id);
      return [...out].map(get).filter(Boolean);
    }
    const gatewaysIn = v => (v ? of('erGateway', 'vpnGateway').filter(g => homeOf(g) === v) : []); // ER first: on-prem prefers ER
    function gatewayVnetFor(v) {
      if (gatewaysIn(v).length) return v;
      for (const p of peerings(v)) {
        const hub = get(p.from);
        if (p.to === v.id && p.useRemoteGateways && p.allowGatewayTransit && gatewaysIn(hub).length) return hub;
      }
    }
    const hubOfVnet = v => get(of('hubConnection').find(c => c.vnet === v.id)?.hub);
    const hubVnets = h => of('hubConnection').filter(c => c.hub === h.id).map(c => get(c.vnet)).filter(Boolean);
    const sitesBehindCircuit = cid => of('onprem').filter(o => o.erCircuit === cid);
    const connectionsOf = g => [...of('erConnection'), ...of('vpnConnection')].filter(c => c.gateway === g.id);
    const sitesOf = c => (c.type === 'vpnConnection' ? [get(c.site)].filter(Boolean) : sitesBehindCircuit(c.circuit));
    const hubSites = h => connectionsOf(h).flatMap(sitesOf);

    function connectionDown(c) {
      if (c.type === 'awsVpnConnection') return awsVpnDown(c);
      if (c.type === 'dxVif') return c.bgpUp === false ? ['its BGP session is down'] : get(c.dxGateway) ? [] : ['it has no Direct Connect gateway'];
      const why = [];
      const g = get(c.gateway);
      if (!g) why.push('it has no gateway');
      if (c.type === 'vpnConnection') {
        const s = get(c.site);
        if (!s) return [...why, 'it has no on-prem site'];
        if (s.type === 'vpc') {
          const ac = of('awsVpnConnection').find(a => a.vpc === s.id && a.customer === c.gateway);
          return [...why, ...(ac ? awsVpnDown(ac) : [`the AWS side has no Site-to-Site VPN connection to ${s.name} with ${g?.name || 'this gateway'} as its customer gateway`])];
        }
        if (!s.publicIp) why.push(`site ${s.name} has no VPN device public IP (the local network gateway needs it)`);
        if (!c.sharedKey) why.push('the connection has no shared key (PSK)');
        if ((c.sharedKey || '') !== (s.vpnSharedKey || '')) why.push('the shared key (PSK) does not match the on-prem device');
        if ((c.ipsecPolicy || 'Default') !== (s.ipsecPolicy || 'Default')) why.push('the IPsec/IKE policy does not match the on-prem device, so Phase 2 never comes up');
        if (g?.type === 'vpnGateway' && g.gatewayType === 'PolicyBased' && connectionsOf(g).length > 1) why.push('a policy-based gateway supports only 1 tunnel');
      } else {
        const ck = get(c.circuit);
        if (!ck) return [...why, 'it has no circuit'];
        if (!ck.provisioned) why.push(`circuit ${ck.name} is not Provisioned by the connectivity provider`);
        if (!ck.privatePeering) why.push(`circuit ${ck.name} has no private peering (private peering carries VNet traffic)`);
        if (g?.type === 'vwanHub' && g.sku === 'Basic') why.push('a Basic Virtual WAN hub does not support ExpressRoute');
      }
      return why;
    }
    const siteSpace = s => cidrList(s.addressSpace);
    const learnedFrom = c => (c.type === 'vpnConnection' && String(c.localPrefixes || '').trim() && !c.bgp ? cidrList(c.localPrefixes) : sitesOf(c).flatMap(siteSpace));

    // Prefixes a gateway (or vWAN hub) advertises to on-prem.
    function advertised(g) {
      if (g.type === 'vwanHub') {
        const out = hubVnets(g).flatMap(v => cidrList(v.addressSpace));
        if (g.sku !== 'Basic') out.push(...hubSites(g).flatMap(siteSpace));
        return out;
      }
      const gv = homeOf(g);
      if (!gv) return [];
      const out = cidrList(gv.addressSpace);
      for (const p of peerings(gv)) if (p.from === gv.id && p.allowGatewayTransit && p.useRemoteGateways) out.push(...cidrList(get(p.to).addressSpace));
      return out;
    }

    // --- effective routes ---
    const RANK = { User: 3, BGP: 2, VirtualNetworkGateway: 2, Default: 1 };
    function routesFor(sub) {
      const key = sub.id ? `r:${sub.id}` : `t:${sub.parent}`;
      if (memo.has(key)) return memo.get(key);
      const v = get(sub.parent);
      const R = [];
      memo.set(key, R);
      if (!v || v.type !== 'vnet') return R;
      const add = (p, nextHop, source, extra = {}) => { const c = typeof p === 'string' ? parseCidr(p) : p; if (c) R.push({ prefix: c.text, c, nextHop, source, ...extra }); };
      cidrList(v.addressSpace).forEach(c => add(c, 'VirtualNetwork', 'Default'));
      for (const p of peerings(v)) { const o = peerOf(p, v); cidrList(o.addressSpace).forEach(c => add(c, 'VNetPeering', 'Default', { via: o.id })); }
      for (const o of avnmNeighbors(v)) cidrList(o.addressSpace).forEach(c => add(c, 'ConnectedGroup', 'Default', { via: o.id }));
      const hub = hubOfVnet(v);
      if (hub) {
        if (hub.sku !== 'Basic') hubVnets(hub).filter(o => o !== v).forEach(o => cidrList(o.addressSpace).forEach(c => add(c, 'VirtualWAN', 'BGP', { via: hub.id })));
        hubSites(hub).forEach(s => siteSpace(s).forEach(c => add(c, 'VirtualWAN', 'BGP', { via: hub.id })));
        if (hub.firewall && ['Private', 'Both'].includes(hub.routingIntent)) PRIVATE.slice(0, 3).forEach(p => add(p, 'VirtualWAN', 'BGP', { via: hub.id, name: 'routing intent (private)' }));
        if (hub.firewall && ['Internet', 'Both'].includes(hub.routingIntent)) add('0.0.0.0/0', 'VirtualWAN', 'BGP', { via: hub.id, name: 'routing intent (internet)' });
      }
      const rt = get(sub.routeTable);
      const gv = gatewayVnetFor(v);
      if (gv && (!rt || rt.propagateGatewayRoutes !== false)) {
        for (const g of gatewaysIn(gv)) {
          for (const c of connectionsOf(g)) if (!connectionDown(c).length) learnedFrom(c).forEach(p => add(p, 'VirtualNetworkGateway', 'VirtualNetworkGateway', { via: g.id }));
          if (g.p2sEnabled) add(g.p2sPool, 'VirtualNetworkGateway', 'VirtualNetworkGateway', { via: g.id, name: 'P2S client pool' });
        }
      }
      for (const rs of of('routeServer').filter(r => homeOf(r) === v)) {
        for (const nva of refs(rs.peers).map(get).filter(Boolean)) cidrList(nva.bgpAdvertise).forEach(c => add(c, 'VirtualAppliance', 'BGP', { nextHopIp: nva.ip, via: rs.id, name: `Route Server from ${nva.name}` }));
      }
      for (const kind of refs(sub.serviceEndpoints)) for (const p of of('paas').filter(p => p.kind === kind && p.publicIp)) add(`${p.publicIp}/32`, 'VirtualNetworkServiceEndpoint', 'Default', { via: p.id, name: SE_KINDS[kind] });
      // Private endpoints get a /32 system route in their VNet and peered VNets. It beats a broader UDR
      // unless network policies are on in the endpoint's subnet.
      for (const pe of of('privateEndpoint')) {
        const pv = homeOf(pe);
        if (!pe.ip || subnetOf(pe)?.peNetworkPolicies || !pv || !(pv === v || peerings(v).some(p => peerOf(p, v) === pv))) continue;
        add(`${pe.ip}/32`, pv === v ? 'VirtualNetwork' : 'VNetPeering', 'Default', { via: pv.id, name: `private endpoint ${pe.name}` });
      }
      add('0.0.0.0/0', 'Internet', 'Default');
      // A 0.0.0.0/0 UDR to an appliance or gateway makes the RFC 1918 "None" system routes invalid.
      const forced = (rt?.routes || []).some(r => parseCidr(r.prefix)?.len === 0 && ['VirtualAppliance', 'VirtualNetworkGateway'].includes(r.nextHopType));
      PRIVATE.forEach(p => add(p, 'None', 'Default', { invalid: forced }));
      if (rt) for (const r of rt.routes || []) add(r.prefix, r.nextHopType, 'User', { nextHopIp: r.nextHopIp, name: r.name });
      return R;
    }

    function pick(R, ip) {
      let c = R.filter(r => !r.invalid && inCidr(ip, r.c));
      const se = c.find(r => r.nextHop === 'VirtualNetworkServiceEndpoint');
      if (se) return se; // a service endpoint route cannot be overridden
      if (c.some(r => r.source === 'Default' && ['VirtualNetwork', 'VNetPeering', 'ConnectedGroup'].includes(r.nextHop))) c = c.filter(r => RANK[r.source] !== 2);
      c.sort((a, b) => b.c.len - a.c.len || RANK[b.source] - RANK[a.source]);
      return c[0];
    }

    function effectiveRoutes(subnetId) {
      const sub = get(subnetId);
      if (!sub) return [];
      // One winner per prefix, grouped once, so a table with thousands of rows stays fast.
      const winners = (R, choose) => { const g = new Map(); for (const r of R) { if (!g.has(r.prefix)) g.set(r.prefix, []); g.get(r.prefix).push(r); } return new Set([...g.values()].map(choose)); };
      if (sub.type === 'tgwRouteTable') {
        const R = tgwRoutes(sub), win = winners(R, rs => [...rs].sort((a, b) => TGW_RANK[b.origin] - TGW_RANK[a.origin])[0]);
        return R.map(r => ({ prefix: r.prefix, nextHop: r.target, nextHopIp: '', source: r.origin, name: r.blackhole ? 'blackhole' : '', state: win.has(r) ? (r.blackhole ? 'Blackhole' : 'Active') : 'Invalid' }));
      }
      if (get(sub.parent)?.type === 'vpc') {
        const R = awsRoutes(sub), locals = R.filter(x => x.origin === 'local');
        // A local route beats an overlapping propagated route, so it competes in that prefix's group.
        const win = winners(R, rs => awsPickFrom([...rs, ...(rs.some(r => r.origin.startsWith('propagated')) ? locals.filter(l => overlaps(l.c, rs[0].c) && !rs.includes(l)) : [])], rs[0].c.net));
        return R.map(r => ({ prefix: r.prefix, nextHop: r.target, nextHopIp: '', source: r.origin, name: r.kind === 'blackhole' ? 'blackhole: target missing' : '', state: win.has(r) ? (r.kind === 'blackhole' ? 'Blackhole' : 'Active') : 'Invalid' }));
      }
      const R = routesFor(sub), win = winners(R, rs => pick(rs, rs[0].c.net));
      return R.map(r => ({ prefix: r.prefix, nextHop: r.nextHop, nextHopIp: r.nextHopIp || '', source: r.source, name: r.name || '', state: win.has(r) && !r.invalid ? 'Active' : 'Invalid' }));
    }

    // --- security (NSG, ASG, AVNM) ---
    function vnetTag(v) {
      const key = `tag:${v.id}`;
      if (memo.has(key)) return memo.get(key);
      const tag = routesFor({ parent: v.id }).filter(r => ['VirtualNetwork', 'VNetPeering', 'ConnectedGroup', 'VirtualNetworkGateway', 'VirtualWAN'].includes(r.nextHop) && r.c.len > 0 && !r.name?.startsWith('routing intent')).map(r => r.c);
      // The tag also covers UDR prefixes, so a 0.0.0.0/0 UDR makes VirtualNetwork match every address.
      for (const s of of('subnet').filter(s => s.parent === v.id)) tag.push(...((get(s.routeTable)?.routes) || []).map(r => parseCidr(r.prefix)).filter(Boolean));
      memo.set(key, tag);
      return tag;
    }
    function addrMatch(spec, ip, tag, item, v) {
      return list(String(spec ?? '*').replace(/,/g, ' ')).some(s => {
        if (s === '*' || /^any$/i.test(s)) return true;
        if (/^[0-9]/.test(s)) { const c = parseCidr(s); return !!c && inCidr(ip, c); }
        if (s === 'VirtualNetwork') return ip != null && inAny(ip, vnetTag(v));
        if (s === 'Internet') return ipToInt(ip) !== null && !isPrivate(ip) && ip !== AZURE_PLATFORM_IP;
        if (s === 'AzureLoadBalancer') return ip === AZURE_PLATFORM_IP || tag === s;
        if (tag && s === tag) return true;
        if (KIND_TAGS[s]) return item?.type === 'paas' && item.kind === KIND_TAGS[s];
        const asg = items.find(i => i.type === 'asg' && (i.name === s || i.id === s));
        if (asg) return !!item && refs(item.asgs).includes(asg.id);
        return false;
      });
    }
    const ruleMatch = (r, P, v) => protoMatch(r.protocol, P.proto) && portMatch(r.ports, P.port) && addrMatch(r.source, P.srcIp, P.srcTag, P.srcItem, v) && addrMatch(r.destination, P.dstIp, null, P.dstItem, v);
    const NSG_DEFAULTS = {
      Inbound: [
        { name: 'AllowVnetInBound', priority: 65000, access: 'Allow', protocol: '*', source: 'VirtualNetwork', destination: 'VirtualNetwork', ports: '*' },
        { name: 'AllowAzureLoadBalancerInBound', priority: 65001, access: 'Allow', protocol: '*', source: 'AzureLoadBalancer', destination: '*', ports: '*' },
        { name: 'DenyAllInBound', priority: 65500, access: 'Deny', protocol: '*', source: '*', destination: '*', ports: '*' }],
      Outbound: [
        { name: 'AllowVnetOutBound', priority: 65000, access: 'Allow', protocol: '*', source: 'VirtualNetwork', destination: 'VirtualNetwork', ports: '*' },
        { name: 'AllowInternetOutBound', priority: 65001, access: 'Allow', protocol: '*', source: '*', destination: 'Internet', ports: '*' },
        { name: 'DenyAllOutBound', priority: 65500, access: 'Deny', protocol: '*', source: '*', destination: '*', ports: '*' }],
    };
    const nsgRules = (nsg, dir) => [...(nsg.rules || []).filter(r => (r.direction || 'Inbound') === dir), ...NSG_DEFAULTS[dir].map(r => ({ ...r, direction: dir, isDefault: true }))].sort(byPriority);

    function verdict(item, pkt, dir) {
      const steps = [];
      const res = (ok, msg) => ({ ok, steps, msg: msg ?? (steps.length ? steps[steps.length - 1].msg : 'no rule blocks it') });
      const sub = subnetOf(item), v = homeOf(item);
      if (!sub || v?.type !== 'vnet' || NO_NSG.has(item.type)) return res(true);
      if (item.type === 'privateEndpoint' && !sub.peNetworkPolicies) { steps.push({ msg: `Network policies are off on ${sub.name}, so NSGs do not filter private endpoint ${item.name}` }); return res(true); }
      const P = { ...pkt, srcItem: dir === 'Outbound' ? item : pkt.srcItem, dstItem: dir === 'Inbound' ? item : pkt.dstItem };
      const what = `${P.proto}/${P.port ?? '-'} ${P.srcIp} → ${P.dstIp}`;
      if (!AVNM_EXEMPT.has(sub.name)) {
        for (const a of of('avnm')) {
          if (!a.deployed || !refs(a.members).includes(v.id)) continue;
          const r = sortP(a.adminRules).find(r => (r.direction || 'Inbound') === dir && ruleMatch(r, P, v));
          if (!r) continue;
          if (r.action === 'Deny') return res(false, `AVNM security admin rule "${r.name}" (${a.name}) denies ${dir.toLowerCase()} ${what}. Admin rules run before NSGs, and NSGs cannot override a Deny.`);
          if (r.action === 'AlwaysAllow') { steps.push({ ok: true, msg: `AVNM admin rule "${r.name}" is AlwaysAllow: allowed, NSGs are skipped` }); return res(true); }
          steps.push({ ok: true, msg: `AVNM admin rule "${r.name}" is Allow: the NSGs still decide` });
          break;
        }
      }
      const nic = get(item.nsg), snsg = get(sub.nsg);
      if (!nic && !snsg) steps.push({ msg: `No NSG on ${item.name} or subnet ${sub.name}: nothing filters ${dir.toLowerCase()} traffic` });
      const order = dir === 'Inbound' ? [[snsg, `subnet ${sub.name}`], [nic, `NIC of ${item.name}`]] : [[nic, `NIC of ${item.name}`], [snsg, `subnet ${sub.name}`]];
      for (const [nsg, where] of order) {
        if (!nsg) continue;
        const r = nsgRules(nsg, dir).find(r => ruleMatch(r, P, v));
        if (r.access === 'Deny') return res(false, `NSG ${nsg.name} on ${where}: ${dir.toLowerCase()} rule ${r.priority} "${r.name}" denies ${what}`);
        steps.push({ ok: true, msg: `NSG ${nsg.name} on ${where}: ${dir.toLowerCase()} rule ${r.priority} "${r.name}" allows` });
      }
      return res(true);
    }

    function ipFlowVerify(itemId, dir, proto, port, remoteIp) {
      const item = get(itemId);
      if (!item) return { ok: false, steps: [], msg: 'Pick a resource' };
      const remote = items.find(i => i.ip === remoteIp && RESOURCES.includes(i.type));
      const pkt = dir === 'Inbound' ? { proto, port: Number(port), srcIp: remoteIp, dstIp: item.ip, srcItem: remote } : { proto, port: Number(port), srcIp: item.ip, dstIp: remoteIp, dstItem: remote };
      return homeOf(item)?.type === 'vpc' ? awsVerdict(item, pkt, dir) : verdict(item, pkt, dir);
    }

    function effectiveSecurityRules(itemId) {
      const item = get(itemId), sub = subnetOf(item), v = homeOf(item);
      if (!item || !sub) return [];
      const out = [];
      if (v?.type === 'vpc') {
        const sgs = refs(item.securityGroups).map(get).filter(Boolean);
        out.push({ where: `Security groups (stateful, all rules combined): ${sgs.map(s => s.name).join(', ') || 'none'}`, rules: sgs.flatMap(s => (s.rules || []).map(r => ({ name: s.name, priority: '-', direction: r.direction, access: 'Allow', protocol: r.protocol, source: r.direction === 'Outbound' ? '*' : r.peer, destination: r.direction === 'Outbound' ? r.peer : '*', ports: r.ports }))) });
        const n = get(sub.nacl);
        out.push({ where: n ? `Network ACL ${n.name} on ${sub.name} (stateless, lowest number first)` : `Default network ACL on ${sub.name} (allows all)`, rules: [...(n?.rules || []).map(r => ({ name: n.name, priority: r.number, direction: r.direction, access: r.action, protocol: r.protocol, source: r.direction === 'Outbound' ? '*' : r.cidr, destination: r.direction === 'Outbound' ? r.cidr : '*', ports: r.ports })).sort((a, b) => a.priority - b.priority), ...DIRS.map(d => ({ name: '*', priority: '*', direction: d, access: n ? 'Deny' : 'Allow', protocol: '*', source: '*', destination: '*', ports: '*' }))] });
        return out;
      }
      for (const a of of('avnm')) if (a.deployed && v && refs(a.members).includes(v.id) && !AVNM_EXEMPT.has(sub.name)) out.push({ where: `AVNM ${a.name} (security admin rules, evaluated first)`, rules: sortP(a.adminRules).map(r => ({ ...r, access: r.action })) });
      for (const [nsg, where] of [[get(sub.nsg), 'Subnet'], [get(item.nsg), 'NIC']]) if (nsg) out.push({ where: `${where} NSG ${nsg.name}`, rules: [...nsgRules(nsg, 'Inbound'), ...nsgRules(nsg, 'Outbound')] });
      return out;
    }

    // --- trace ---
    let hops = [], n = 0, ctx = {};
    const step = (at, msg, ok = null) => hops.push({ at, msg, ok });
    const block = (at, msg) => new Blocked(at, msg);
    const secure = (item, pkt, dir) => { const r = verdict(item, pkt, dir); r.steps.forEach(s => step(item.id, s.msg, s.ok ?? null)); if (!r.ok) throw block(item.id, r.msg); };
    function done(item, msg) {
      step(item.id, msg, true);
      ctx.delivered = item;
      if (ctx.attack) ctx.alert = `The ${ATTACKS[ctx.attack]} reached ${item.name}. Nothing in the path stopped it.`;
    }
    const hop = at => { if (++n > MAX_HOPS) throw block(at, `Routing loop: the packet passed more than ${MAX_HOPS} hops. Look for UDRs that point at each other.`); };

    function findIp(ip, vnets, at) {
      const t = items.find(i => i.ip === ip && RESOURCES.includes(i.type) && vnets.includes(homeOf(i)));
      if (!t) throw block(at, `No resource has IP ${ip} in ${vnets.map(v => v.name).join(', ')}. The packet is dropped.`);
      return t;
    }
    function publicOwner(ip) {
      return items.find(i => i.publicIp === ip && ['vm', 'lb', 'appgw', 'firewall', 'bastion', 'vpnGateway', 'natGateway', 'onprem', 'paas', 'vwanHub', 'ec2', 'natGw', 'awsService'].includes(i.type))
        || items.find(i => i.ip === ip && ['internet', 'frontDoor'].includes(i.type));
    }
    const reachableVnets = v => (v ? [v, ...peerings(v).map(p => peerOf(p, v)), ...avnmNeighbors(v)] : []);

    // Address used to reach `item` from `src`.
    function addressOf(item, src, at) {
      if (item.fqdn && ['paas', 'trafficManager', 'frontDoor', 'awsService'].includes(item.type)) return resolveName(item.fqdn, src, at);
      if (!homeOf(src) || ['internet', 'frontDoor'].includes(src.type)) {
        const ip = item.publicIp || (['internet', 'frontDoor'].includes(item.type) ? item.ip : '');
        if (!ip) throw block(at, `${item.name} has no public IP, so it cannot be reached from ${src.name}. Use a private source or add a public IP.`);
        return { ip, item };
      }
      const ip = item.ip || item.publicIp;
      if (!ip) throw block(at, `${item.name} has no IP address`);
      return { ip, item };
    }

    // --- DNS ---
    const privatelinkName = fqdn => { const [first, ...rest] = fqdn.toLowerCase().split('.'); return [first, 'privatelink', ...rest].join('.'); };
    function zoneLookup(zones, n) {
      for (const z of zones) {
        const zn = String(z.name).toLowerCase();
        if (n !== zn && !n.endsWith('.' + zn)) continue;
        const label = n === zn ? '@' : n.slice(0, -(zn.length + 1));
        const rec = rows(z.records).find(r => lc(r.name) === label);
        if (rec) return { ip: rec.ip, zone: z };
        const pe = of('privateEndpoint').find(p => p.dnsZone === z.id && get(p.target)?.fqdn?.toLowerCase().split('.')[0] === label);
        if (pe) return { ip: pe.ip, zone: z, item: pe };
        if (z.autoRegistration) {
          const vm = of('vm').find(x => x.name.toLowerCase() === label && refs(z.links).includes(homeOf(x)?.id));
          if (vm) return { ip: vm.ip, zone: z, item: vm };
        }
      }
    }
    function azureDns(name, v, at) {
      const zones = of('privateDnsZone').filter(z => refs(z.links).includes(v.id));
      const paas = of('paas').find(p => p.fqdn && p.fqdn.toLowerCase() === name);
      if (paas) {
        if (!of('privateEndpoint').some(p => p.target === paas.id)) return null;
        const pl = privatelinkName(paas.fqdn);
        step(at, `DNS: ${name} is a CNAME to ${pl} because it has a private endpoint`);
        const hit = zoneLookup(zones, pl);
        if (hit) { step(at, `Private DNS zone ${hit.zone.name} (linked to ${v.name}) answers ${hit.ip}`, true); return { ip: hit.ip, item: hit.item }; }
        step(at, `No privatelink zone linked to ${v.name} has ${pl}, so the name resolves to the PUBLIC IP. Link the privatelink.* zone to this VNet.`);
        return null;
      }
      const hit = zoneLookup(zones, name);
      if (hit) { step(at, `Private DNS zone ${hit.zone.name} (linked to ${v.name}) answers ${name} → ${hit.ip}`, true); return { ip: hit.ip, item: hit.item }; }
      for (const r of of('dnsResolver').filter(r => refs(r.rulesetVnets).includes(v.id))) {
        for (const rule of r.forwardingRules || []) {
          const d = String(rule.domain || '').toLowerCase().replace(/\.$/, '');
          if (!d || (name !== d && !name.endsWith('.' + d))) continue;
          step(r.id, `DNS forwarding ruleset (${r.name} outbound endpoint) sends ${name} to ${rule.targetIp}`);
          return dnsAt(rule.targetIp, name, r.id);
        }
      }
      return null;
    }
    function tmPick(tm, src) {
      const eps = (tm.endpoints || []).filter(e => e.enabled !== false && e.healthy !== false);
      if (!eps.length) throw block(tm.id, `Traffic Manager ${tm.name}: no enabled, healthy endpoints, so the DNS query fails`);
      const region = homeOf(src)?.region || src.region;
      let e;
      if (tm.method === 'Weighted') {
        const total = eps.reduce((s, x) => s + (Number(x.weight) || 1), 0);
        e = [...eps].sort((a, b) => (Number(b.weight) || 1) - (Number(a.weight) || 1))[0];
        step(tm.id, `Traffic Manager (Weighted): ${eps.map(x => `${x.target} ${Math.round(100 * (Number(x.weight) || 1) / total)}%`).join(', ')}. This trace follows the heaviest.`);
      } else if (tm.method === 'Performance') {
        e = eps.find(x => x.region === region) || eps[0];
        step(tm.id, `Traffic Manager (Performance): client in ${region || 'unknown'}, lowest-latency endpoint is ${e.target}`);
      } else if (tm.method === 'Geographic') {
        e = eps.find(x => x.region === region);
        if (!e) throw block(tm.id, `Traffic Manager (Geographic): no endpoint is mapped to the client region ${region}, so the query gets no answer`);
        step(tm.id, `Traffic Manager (Geographic): client region ${region} maps to ${e.target}`);
      } else {
        e = sortP(eps)[0];
        step(tm.id, `Traffic Manager (Priority): highest-priority healthy endpoint is ${e.target} (priority ${e.priority})`);
      }
      step(tm.id, 'Traffic Manager only answers DNS. The client now connects straight to the endpoint.', true);
      return e;
    }
    function resolveTarget(text, src, at) {
      const it = byName(text);
      if (it) return addressOf(it, src, at);
      if (ipToInt(text) !== null) return { ip: text, item: publicOwner(text) };
      return resolveName(text, src, at);
    }
    function resolveName(raw, src, at = src.id) {
      const name = String(raw).toLowerCase().trim().replace(/\.$/, '');
      const home = homeOf(src);
      if (home?.type === 'onprem') {
        const rec = (home.dnsRecords || []).find(r => String(r.name).toLowerCase() === name);
        if (rec) { step(at, `On-prem DNS answers ${name} → ${rec.ip}`, true); return { ip: rec.ip }; }
        const res = get(home.dnsForwarder);
        if (res) {
          const aws = res.type === 'r53Inbound';
          step(at, `On-prem DNS conditional forwarder sends ${name} to the ${aws ? 'Route 53 Resolver' : 'DNS Private Resolver'} inbound endpoint ${res.ip}`);
          if (!onpremPaths(home).some(p => !connectionDown(p.conn).length && inAny(res.ip, p.prefixes))) step(at, `The inbound endpoint ${res.ip} is not reachable over VPN, ExpressRoute or Direct Connect, so on-prem DNS falls back to public DNS`);
          else { const v = homeOf(res), a = v && (aws ? awsDns(name, v, res.id) : azureDns(name, v, res.id)); if (a) return a; }
        }
      } else if (home?.type === 'vnet') {
        const a = azureDns(name, home, at);
        if (a) return a;
      } else if (home?.type === 'vpc') {
        const a = awsDns(name, home, at);
        if (a) return a;
      }
      const svc = of('awsService').find(s => s.fqdn && lc(s.fqdn) === name);
      if (svc) { if (!svc.publicIp) throw block(at, `${svc.name} has no public endpoint IP`); step(at, `Public DNS: ${name} → ${svc.publicIp} (public endpoint)`); return { ip: svc.publicIp, item: svc }; }
      const paas = of('paas').find(p => p.fqdn && p.fqdn.toLowerCase() === name);
      if (paas) { if (!paas.publicIp) throw block(at, `${paas.name} has no public endpoint IP`); step(at, `Public DNS: ${name} → ${paas.publicIp} (public endpoint)`); return { ip: paas.publicIp, item: paas }; }
      const fd = of('frontDoor').find(f => f.fqdn && f.fqdn.toLowerCase() === name);
      if (fd) { step(at, `Public DNS: ${name} → Front Door anycast ${fd.ip} (nearest edge)`); return { ip: fd.ip, item: fd }; }
      const tm = of('trafficManager').find(t => t.fqdn && t.fqdn.toLowerCase() === name);
      if (tm) { if (++n > MAX_HOPS) throw block(tm.id, 'DNS CNAME loop'); const e = tmPick(tm, src); return resolveTarget(e.target, src, tm.id); }
      throw block(at, `DNS: ${name} does not resolve (NXDOMAIN)`);
    }

    // --- forwarding ---
    function send(from, pkt) {
      hop(from.id);
      const home = homeOf(from);
      if (from.type === 'internet') return internetDeliver(from, pkt);
      if (home?.type === 'onprem') return onpremSend(home, from, pkt);
      if (home?.type === 'vpc') return awsSend(home, from, pkt);
      const sub = subnetOf(from);
      if (!sub || home?.type !== 'vnet') throw block(from.id, `${from.name} is not in a VNet subnet`);
      // Outbound NSG rules can name the destination by ASG or service tag, so find who owns the destination IP.
      pkt = { ...pkt, dstItem: items.find(i => i.ip === pkt.dstIp && RESOURCES.includes(i.type) && reachableVnets(home).includes(homeOf(i))) || publicOwner(pkt.dstIp) };
      secure(from, pkt, 'Outbound');
      const r = pick(routesFor(sub), pkt.dstIp);
      if (!r) throw block(from.id, `No route for ${pkt.dstIp}`);
      step(from.id, `Route lookup in ${sub.name}: ${pkt.dstIp} matches ${r.prefix} (${r.source}${r.name ? ': ' + r.name : ''}) → next hop ${r.nextHop}${r.nextHopIp ? ' ' + r.nextHopIp : ''}`);
      switch (r.nextHop) {
        case 'VirtualNetwork': return arrive(findIp(pkt.dstIp, [home], from.id), pkt, 'vnet');
        case 'VNetPeering':
        case 'ConnectedGroup': {
          const v2 = get(r.via);
          const t = findIp(pkt.dstIp, [v2], from.id);
          const p = peeringBetween(home, v2);
          if (r.nextHop === 'VNetPeering' && p && !['vpnGateway', 'erGateway'].includes(from.type) && !inAny(pkt.srcIp, cidrList(home.addressSpace)) && !p.allowForwardedTraffic)
            throw block(p.id, `Peering ${p.name} drops forwarded traffic: source ${pkt.srcIp} is not in ${home.name}. Turn on "allow forwarded traffic".`);
          step(p?.id || r.via, r.nextHop === 'VNetPeering' ? `Crosses peering into ${v2.name}` : `Crosses AVNM connected group into ${v2.name}`, true);
          return arrive(t, pkt, 'vnet');
        }
        case 'VirtualNetworkGateway': {
          let g = get(r.via);
          if (!g) {
            const gv = gatewayVnetFor(home);
            const gws = gatewaysIn(gv);
            if (!gws.length) throw block(from.id, `UDR next hop "Virtual network gateway", but ${home.name} has no gateway (own or via gateway transit)`);
            if (gws.some(x => x.type === 'erGateway') || of('routeServer').some(x => homeOf(x) === gv)) throw block(from.id, 'UDR next hop "Virtual network gateway" works only when the VNet gateway is a VPN gateway. A Route Server or ExpressRoute gateway takes that role here.');
            g = gws.find(x => x.type === 'vpnGateway');
            return gatewayOut(g, pkt, true);
          }
          return gatewayOut(g, pkt, false);
        }
        case 'VirtualAppliance': {
          if (!r.nextHopIp) throw block(from.id, `Route ${r.prefix} has next hop VirtualAppliance but no next-hop IP`);
          const t = items.find(i => i.ip === r.nextHopIp && RESOURCES.includes(i.type) && reachableVnets(home).includes(homeOf(i)));
          if (!t) throw block(from.id, `Next hop ${r.nextHopIp} is not a resource in ${home.name} or a peered VNet`);
          return arrive(t, pkt, 'forward');
        }
        case 'VirtualWAN': return hubForward(get(r.via), pkt, home);
        case 'Internet': return egress(from, sub, pkt);
        case 'VirtualNetworkServiceEndpoint': {
          const p = get(r.via);
          step(from.id, `Service endpoint ${r.name}: traffic stays on the Azure backbone and carries the identity of subnet ${sub.name}`, true);
          return arrivePaas(p, { ...pkt, viaSubnet: sub }, 'serviceEndpoint');
        }
        default:
          throw block(from.id, `Next hop None: ${pkt.dstIp} is dropped (${r.source === 'User' ? `UDR "${r.name}"` : 'a private range with no VNet, peering or gateway route'})`);
      }
    }

    function egress(from, sub, pkt) {
      const nat = get(sub.natGateway);
      let snat, how;
      if (nat && nat.publicIp) [snat, how] = [nat.publicIp, `NAT Gateway ${nat.name}`];
      else if (from.publicIp) [snat, how] = [from.publicIp, from.type === 'firewall' ? 'the firewall public IP' : 'the instance public IP'];
      else {
        const lb = of('lb').find(l => l.kind === 'Public' && l.outboundRule && l.publicIp && refs(l.backends).includes(from.id));
        if (lb) [snat, how] = [lb.publicIp, `load balancer ${lb.name} outbound rule`];
      }
      if (!snat) {
        if (sub.privateSubnet !== false) throw block(from.id, `Subnet ${sub.name} is private (no default outbound access). Add a NAT Gateway, an instance public IP, a load balancer outbound rule, or a UDR to a firewall.`);
        step(from.id, `WARNING: ${sub.name} is not private, so it uses default outbound access. This is retired for new VNets (31 March 2026); use an explicit egress method.`, false);
        [snat, how] = [DEFAULT_OUTBOUND_IP, 'default outbound access'];
      }
      step(from.id, `Egress to the internet: source NAT to ${snat} by ${how}`, true);
      return internetDeliver(from, { ...pkt, srcIp: snat, srcItem: from });
    }

    function internetDeliver(from, pkt) {
      const owner = publicOwner(pkt.dstIp);
      if (!owner) {
        if (ipToInt(pkt.dstIp) === null || isPrivate(pkt.dstIp)) throw block(from.id, `${pkt.dstIp} is a private address. It is not reachable over the internet.`);
        ctx.outside = true;
        return done(from, `Delivered to ${pkt.dstIp} on the public internet (outside this lab)`);
      }
      if (owner === from) throw block(from.id, 'The packet is addressed to its own public IP');
      step(owner.id, `Internet: arrives at public IP ${pkt.dstIp} (${owner.name})`);
      if (ctx.attack === 'ddos') {
        const v = homeOf(owner);
        if (['frontDoor', 'paas'].includes(owner.type)) throw block(owner.id, `${owner.name} is protected by Azure's platform DDoS protection at the edge: the flood is absorbed`);
        if (v?.type === 'vnet' && v.ddosProtection) throw block(owner.id, `DDoS Network Protection on ${v.name} detects the volumetric flood on ${pkt.dstIp} and mitigates it`);
        step(owner.id, `No DDoS Protection on ${v?.name || owner.name}: the flood hits ${pkt.dstIp} at full volume. Enable DDoS Network or IP Protection.`, false);
        ctx.alert = `DDoS flood hit ${owner.name} with no DDoS Protection.`;
        return;
      }
      return arrive(owner, pkt, 'public');
    }

    function arrive(item, pkt, how) {
      hop(item.id);
      pkt = { ...pkt, dstItem: item };
      switch (item.type) {
        case 'vm': return arriveVm(item, pkt, how);
        case 'lb': return arriveLb(item, pkt, how);
        case 'appgw': return arriveAppgw(item, pkt, how);
        case 'firewall': return arriveFirewall(item, pkt, how);
        case 'vpnGateway':
        case 'erGateway':
          if (how === 'public') throw block(item.id, `${item.name} accepts only IPsec/IKE from configured sites, not ${pkt.proto}/${pkt.port}`);
          return gatewayOut(item, pkt, false);
        case 'bastion': return arriveBastion(item, pkt, how);
        case 'privateEndpoint': return arrivePe(item, pkt);
        case 'pls': throw block(item.id, `${item.name} is a Private Link service. Consumers reach it through a private endpoint, not directly.`);
        case 'paas': return arrivePaas(item, pkt, how);
        case 'internet': return done(item, `Delivered to ${item.name} ${item.ip}:${pkt.port ?? ''}`);
        case 'frontDoor': return arriveFrontDoor(item, pkt);
        case 'natGateway': throw block(item.id, `NAT Gateway ${item.name} is outbound only. It drops unsolicited inbound connections.`);
        case 'natGw': throw block(item.id, `AWS NAT gateway ${item.name} does not accept unsolicited inbound connections`);
        case 'awsService': return arriveAwsService(item, pkt, null);
        case 'ec2': {
          if (how !== 'public') return awsArrive(item, pkt, null);
          const vpc = homeOf(item);
          if (!vpc?.igw) throw block(item.id, `${vpc?.name || item.name} has no internet gateway, so its public IPs are not reachable`);
          step(item.id, `Internet gateway: 1:1 NAT ${pkt.dstIp} → ${item.ip}`);
          ctx.awsViaIgw = true;
          return awsArrive(item, { ...pkt, dstIp: item.ip }, null);
        }
        case 'onprem': throw block(item.id, `Inbound from the internet to ${item.name}'s edge is not modelled (on-prem firewall)`);
        case 'routeServer': throw block(item.id, 'Route Server is control plane only (BGP). It never carries data traffic.');
        case 'dnsResolver':
          if (pkt.port === 53) return done(item, `DNS query reaches resolver ${item.name}`);
          throw block(item.id, `${item.name} only answers DNS (port 53)`);
        case 'vwanHub': throw block(item.id, `${item.name}: inbound internet traffic to a hub firewall needs a DNAT rule (not modelled)`);
        default: throw block(item.id, `${item.name} does not accept traffic`);
      }
    }

    function arriveVm(vm, pkt, how) {
      const home = homeOf(vm);
      if (how === 'public') { step(vm.id, `Public IP ${pkt.dstIp} maps to NIC private IP ${vm.ip}`); pkt = { ...pkt, dstIp: vm.ip }; }
      if (home?.type === 'onprem') {
        if (pkt.dstIp === vm.ip) return done(vm, `Delivered to on-prem server ${vm.name} ${vm.ip}:${pkt.port ?? ''}`);
        throw block(vm.id, `${vm.name} does not route traffic for ${pkt.dstIp}`);
      }
      secure(vm, pkt, 'Inbound');
      if (pkt.dstIp === vm.ip) return done(vm, `Delivered to ${vm.name} ${vm.ip}:${pkt.port ?? ''} (${pkt.proto})`);
      if (!vm.ipForwarding) throw block(vm.id, `${vm.name} got a packet for ${pkt.dstIp}, but IP forwarding is off on its NIC, so Azure drops it. Turn on IP forwarding for NVAs.`);
      step(vm.id, `NVA ${vm.name} forwards the packet (IP forwarding on)`, true);
      return send(vm, pkt);
    }

    function probeOk(vm, port) {
      if (homeOf(vm)?.type !== 'vnet') return false;
      return verdict(vm, { proto: 'TCP', port: Number(port), srcIp: AZURE_PLATFORM_IP, srcTag: 'AzureLoadBalancer', dstIp: vm.ip }, 'Inbound').ok;
    }

    function arriveLb(lb, pkt, how) {
      if (lb.gatewayLb) throw block(lb.id, `${lb.name} is a Gateway Load Balancer. Chain it to a Standard LB frontend; it is not addressed directly.`);
      if (how === 'public' && lb.kind !== 'Public') throw block(lb.id, `${lb.name} is internal and has no public frontend`);
      if (lb.chain) {
        const g = get(lb.chain);
        const nva = g && refs(g.backends).map(get).find(Boolean);
        if (!g || !nva) throw block(lb.id, `Chained Gateway LB ${g?.name || ''} has no NVA in its backend pool`);
        step(g.id, `Gateway Load Balancer ${g.name}: packet goes over VXLAN to NVA ${nva.name} for inspection, then returns unchanged (no UDRs, no IP change)`, true);
        if (ctx.attack && ctx.attack !== 'ddos' && nva.ipForwarding) step(nva.id, `${nva.name} is a generic NVA: it does not inspect payloads in this lab`);
      }
      const rule = (lb.rules || []).find(r => protoMatch(r.protocol, pkt.proto) && Number(r.frontendPort) === pkt.port);
      if (!rule) throw block(lb.id, `${lb.name} has no load-balancing rule for ${pkt.proto}/${pkt.port}`);
      const backs = refs(lb.backends).map(get).filter(Boolean);
      if (lb.tier === 'Global') {
        const regional = backs.find(b => b.type === 'lb' && b.publicIp);
        if (!regional) throw block(lb.id, `Global load balancer ${lb.name} needs regional public load balancers in its backend pool`);
        step(lb.id, `Global (cross-region) LB: anycast IP sends the client to regional LB ${regional.name}`, true);
        return arrive(regional, { ...pkt, dstIp: regional.publicIp }, 'public');
      }
      const probe = rule.probePort || rule.backendPort;
      const healthy = backs.filter(b => b.type === 'vm' && probeOk(b, probe));
      step(lb.id, `LB rule "${rule.name}": health probe TCP ${probe} from AzureLoadBalancer (168.63.129.16): ${healthy.length}/${backs.length} backends healthy`);
      if (!healthy.length) throw block(lb.id, `No healthy backends in ${lb.name}. Check that NSGs do not block the probe port from AzureLoadBalancer.`);
      const b = healthy[0];
      step(lb.id, `Sends the flow (5-tuple hash) to ${b.name} ${b.ip}:${rule.backendPort}. The client source IP is kept.`, true);
      return arrive(b, { ...pkt, dstIp: b.ip, port: Number(rule.backendPort) || pkt.port }, 'vnet');
    }

    function waf(pol, pkt, at, platform) {
      if (!pol) { step(at, 'No WAF policy: requests are not inspected'); return; }
      const prevent = pol.mode === 'Prevention';
      for (const r of sortP(pol.customRules)) {
        const v = String(r.value || '');
        const hit = r.matchVariable === 'RemoteAddr' ? cidrList(v).some(c => inCidr(pkt.srcIp, c))
          : r.matchVariable === 'Host' ? hostMatch(v, pkt.host)
          : String(pkt.path || '/').toLowerCase().includes(v.toLowerCase());
        if (!hit || !v) continue;
        if (r.action === 'Allow') { step(at, `WAF ${pol.name}: custom rule "${r.name}" allows (managed rules skipped)`, true); return; }
        if (r.action === 'Block') {
          if (prevent) throw block(at, `WAF ${pol.name} (Prevention): custom rule "${r.name}" blocks the request`);
          step(at, `WAF ${pol.name} is in DETECTION mode: custom rule "${r.name}" matched but only logs. Switch to Prevention to block.`, false);
        } else step(at, `WAF ${pol.name}: custom rule "${r.name}" logs the request`);
      }
      const bad = { sqli: 'SQL injection (DRS 942xxx)', xss: 'cross-site scripting (DRS 941xxx)', falsePositive: 'a managed rule that wrongly matches legitimate input' }[pkt.payload];
      if (!pol.managedRules) { if (bad) step(at, `WAF ${pol.name}: no managed rule set, so the payload is not inspected`); }
      else if (platform === 'FrontDoorStandard') step(at, `WAF ${pol.name}: managed rule sets need Front Door Premium. Only custom rules ran.`);
      else if (pkt.payload === 'falsePositive' && String(pol.exclusions || '').trim()) step(at, `WAF ${pol.name}: exclusion "${pol.exclusions}" stops the false positive. The rest of the rule set still applies.`, true);
      else if (bad) {
        if (prevent) throw block(at, `WAF ${pol.name} (Prevention) blocks the request: managed rule match for ${bad}${pkt.payload === 'falsePositive' ? '. Fix it with an exclusion, not by disabling the rule.' : ''}`);
        step(at, `WAF ${pol.name} is in DETECTION mode: it logs the ${bad} match but lets the request through. Switch to Prevention to block.`, false);
      }
      step(at, `WAF ${pol.name}: request passes`, true);
    }

    function arriveAppgw(gw, pkt, how) {
      const mgmt = verdict(gw, { proto: 'TCP', port: 65200, srcIp: GATEWAY_MANAGER_IP, srcTag: 'GatewayManager', dstIp: gw.ip }, 'Inbound');
      if (!mgmt.ok) throw block(gw.id, `Application Gateway ${gw.name} is unhealthy: the subnet NSG must allow TCP 65200-65535 from GatewayManager (${mgmt.msg})`);
      if (how === 'public') step(gw.id, `Frontend public IP ${pkt.dstIp}`);
      secure(gw, { ...pkt, dstIp: gw.ip }, 'Inbound');
      const ls = [...(gw.listeners || [])].sort((a, b) => !!b.host - !!a.host);
      const l = ls.find(x => Number(x.port) === pkt.port && hostMatch(x.host, pkt.host));
      if (!l) throw block(gw.id, `No listener on ${gw.name} matches port ${pkt.port}${pkt.host ? ' host ' + pkt.host : ''}`);
      step(gw.id, `Listener "${l.name}" (${l.protocol} ${l.port}${l.host ? ', multi-site ' + l.host : ', basic'}) accepts${l.protocol === 'HTTPS' ? '; TLS terminates here' : ''}`, true);
      if (gw.sku === 'WAF_v2') waf(get(gw.wafPolicy), pkt, gw.id, 'AppGateway');
      else if (gw.wafPolicy) step(gw.id, `A WAF policy is attached, but the SKU is Standard_v2, so it does nothing. Use WAF_v2.`, false);
      const rule = sortP(gw.rules).filter(r => r.listener === l.name).find(r => pathMatch(r.path, pkt.path));
      if (!rule) throw block(gw.id, `No routing rule for listener "${l.name}" and path ${pkt.path}`);
      const targets = list(rule.backends);
      if (!targets.length) throw block(gw.id, `Rule "${rule.name}" has an empty backend pool (502 Bad Gateway)`);
      const t = resolveTarget(targets[0], gw, gw.id);
      step(gw.id, `Rule "${rule.name}" (priority ${rule.priority}, path ${rule.path || '/*'}) → backend ${targets[0]} ${t.ip}:${rule.backendPort || 80}. New connection from the gateway's private IP.`, true);
      return send(gw, { proto: 'TCP', port: Number(rule.backendPort) || 80, srcIp: gw.ip, srcItem: gw, dstIp: t.ip, host: pkt.host, path: pkt.path, payload: pkt.payload });
    }

    function policyChain(pol) {
      const chain = [];
      for (let p = pol; p && chain.length < 5 && !chain.includes(p); p = get(p.parent)) chain.unshift(p);
      return chain;
    }
    const rulesOf = (chain, key) => chain.flatMap((p, d) => (p[key] || []).map(r => ({ ...r, depth: d, from: p.name }))).sort((a, b) => a.depth - b.depth || byPriority(a, b));

    function firewallFilter(at, pol, sku, pkt, how, fwIp) {
      if (!pol) throw block(at, 'The firewall has no firewall policy: everything is denied');
      const chain = policyChain(pol);
      if (chain.length > 1) step(at, `Firewall Manager: parent policy ${chain[0].name} rules run before child ${pol.name} rules`);
      const bad = of('internet').find(i => i.malicious && (i.ip === pkt.srcIp || i.ip === pkt.dstIp));
      const ti = sku === 'Basic' && pol.threatIntel === 'Deny' ? 'Alert' : pol.threatIntel || 'Alert'; // Basic is alert-only
      if (bad && sku === 'Basic' && pol.threatIntel === 'Deny') step(at, 'Azure Firewall Basic supports threat intelligence in Alert mode only', false);
      if (bad && ti === 'Deny') throw block(at, `Threat intelligence (Deny): ${bad.ip} is a known-malicious address`);
      if (bad && ti === 'Alert') step(at, `Threat intelligence (Alert): ${bad.ip} is known-malicious. Logged, not blocked.`, false);
      if (['sqli', 'xss', 'exploit'].includes(pkt.payload)) {
        if (sku !== 'Premium') { if (pol.idps && pol.idps !== 'Off') step(at, 'IDPS is set, but it needs Azure Firewall Premium. Not inspected.', false); }
        else if (pol.idps === 'Deny') throw block(at, `IDPS (Premium, Alert and deny): signature match for ${ATTACKS[pkt.payload]}`);
        else if (pol.idps === 'Alert') step(at, `IDPS (Alert): signature match for ${ATTACKS[pkt.payload]}. Logged, not blocked.`, false);
      }
      const hostOk = (spec, ip, host) => list(String(spec ?? '*').replace(/,/g, ' ')).some(s => s === '*' || (/^[0-9]/.test(s) ? inCidr(ip, parseCidr(s)) : wild(s, host)));
      if (how === 'public') {
        const r = rulesOf(chain, 'dnatRules').find(r => protoMatch(r.protocol, pkt.proto) && Number(r.port) === pkt.port && hostOk(r.source, pkt.srcIp));
        if (!r) throw block(at, `No DNAT rule for ${pkt.proto}/${pkt.port} on the firewall public IP: dropped`);
        step(at, `DNAT rule "${r.name}": ${pkt.dstIp}:${pkt.port} → ${r.translatedAddress}:${r.translatedPort}. The source is SNATed to the firewall private IP.`, true);
        return { ...pkt, dstIp: r.translatedAddress, port: Number(r.translatedPort) || pkt.port, srcIp: fwIp || pkt.srcIp };
      }
      const host = pkt.host || '';
      const net = rulesOf(chain, 'networkRules').find(r => protoMatch(r.protocol, pkt.proto) && portMatch(r.ports, pkt.port) && hostOk(r.source, pkt.srcIp) && hostOk(r.destination, pkt.dstIp, host));
      if (net) {
        if (net.action === 'Deny') throw block(at, `Network rule "${net.name}" (${net.from}, priority ${net.priority}) denies`);
        step(at, `Network rule "${net.name}" (${net.from}, priority ${net.priority}) allows. Application rules are not checked.`, true);
        return pkt;
      }
      const port = pkt.port;
      const app = rulesOf(chain, 'appRules').find(r => hostOk(r.source, pkt.srcIp) && host && list(String(r.fqdns || '').replace(/,/g, ' ')).some(f => wild(f, host)) && list(String(r.protocols || 'Http:80,Https:443').replace(/,/g, ' ')).some(p => Number(p.split(':')[1]) === port));
      if (app) {
        if (app.action === 'Deny') throw block(at, `Application rule "${app.name}" denies ${host}`);
        step(at, `Application rule "${app.name}" (${app.from}) allows ${host}`, true);
        return pkt;
      }
      throw block(at, `No firewall rule matches ${pkt.proto}/${pkt.port} ${pkt.srcIp} → ${host || pkt.dstIp}. Azure Firewall denies by default.${!host && [80, 443].includes(port) ? ' (Application rules need a host name.)' : ''}`);
    }

    function arriveFirewall(fw, pkt, how) {
      const out = firewallFilter(fw.id, get(fw.policy), fw.sku, pkt, how, fw.ip);
      return send(fw, out);
    }

    function gatewayOut(g, pkt, forced) {
      const conns = connectionsOf(g);
      let c = conns.find(x => inAny(pkt.dstIp, learnedFrom(x)));
      if (!c && forced) c = conns.find(x => x.type === 'vpnConnection');
      if (!c) {
        if (g.type === 'vpnGateway' || g.type === 'erGateway') {
          if (inAny(pkt.dstIp, advertised(g))) return send(g, pkt); // arrived from on-prem: into the VNet
        }
        throw block(g.id, `${g.name} has no connection whose prefixes include ${pkt.dstIp}`);
      }
      return crossConnection(c, pkt, g);
    }
    function crossConnection(c, pkt, g) {
      const why = connectionDown(c);
      if (why.length) throw block(c.id, `${c.type === 'vpnConnection' ? 'S2S tunnel' : 'ExpressRoute connection'} ${c.name} is down: ${why.join('; ')}`);
      const site = sitesOf(c).find(s => inAny(pkt.dstIp, siteSpace(s))) || sitesOf(c)[0];
      if (c.type === 'erConnection' && c.fastPath) step(c.id, 'FastPath: data skips the gateway and goes straight to the VMs');
      step(c.id, c.type === 'vpnConnection' ? `${g.name} encrypts into the IPsec tunnel to ${site.name}` : `Over ExpressRoute circuit ${get(c.circuit).name} (private peering) to ${site.name}`, true);
      return arriveOnprem(site, pkt, c);
    }
    function arriveOnprem(site, pkt, via) {
      if (site.type === 'vpc') return awsIngress(site, pkt); // Azure VPN connection that ends at an AWS VPC
      hop(site.id);
      if (!inAny(pkt.dstIp, siteSpace(site))) return done(site, `${site.name} sends ${pkt.dstIp} out through its own internet edge (forced tunneling: egress is inspected on-prem)`);
      const host = items.find(i => i.type === 'vm' && homeOf(i) === site && i.ip === pkt.dstIp);
      if (!host) throw block(site.id, `No on-prem server has IP ${pkt.dstIp}`);
      return arrive(host, pkt, 'vnet');
    }
    function onpremPaths(site) {
      const out = [];
      // Direct Connect first (preferred, like ExpressRoute). Transit VIF → TGW (only allowed prefixes); private VIF → VGW (VPC CIDRs inside allowed prefixes).
      for (const v of of('dxVif').filter(v => v.site === site.id)) {
        if (v.kind === 'Transit') for (const a of of('tgwAttachment').filter(a => a.target === v.dxGateway)) { const tg = get(a.tgw); if (tg) out.push({ conn: v, g: tg, att: a, prefixes: cidrList(a.allowedPrefixes) }); }
        else for (const a of of('dxAssociation').filter(a => a.dxGateway === v.dxGateway)) { const vpc = get(a.vpc); if (vpc) out.push({ conn: v, g: vpc, prefixes: dxAdvertisedVpc(a) }); }
      }
      for (const c of of('awsVpnConnection').filter(c => c.customer === site.id && c.gatewayType === 'Transit gateway')) {
        const a = of('tgwAttachment').find(x => x.target === c.id), tg = get(c.tgw), T = a && get(a.routeTable);
        if (tg && a) out.push({ conn: c, g: tg, att: a, prefixes: T ? tgwRoutes(T).filter(r => !r.blackhole).map(r => r.c) : [] });
      }
      if (site.erCircuit) for (const c of of('erConnection').filter(c => c.circuit === site.erCircuit)) { const g = get(c.gateway); if (g) out.push({ conn: c, g, prefixes: advertised(g) }); }
      for (const c of of('vpnConnection').filter(c => c.site === site.id)) { const g = get(c.gateway); if (g) out.push({ conn: c, g, prefixes: advertised(g) }); }
      for (const c of of('awsVpnConnection').filter(c => c.customer === site.id && (c.gatewayType || 'VGW') === 'VGW')) { const v = get(c.vpc); if (v) out.push({ conn: c, g: v, prefixes: cidrList(v.addressSpace) }); }
      return out;
    }
    function onpremSend(site, from, pkt) {
      if (inAny(pkt.dstIp, siteSpace(site))) {
        const host = items.find(i => i.type === 'vm' && homeOf(i) === site && i.ip === pkt.dstIp);
        if (!host) throw block(from.id, `No on-prem server has IP ${pkt.dstIp}`);
        return done(host, `Delivered on the on-prem LAN to ${host.name}`);
      }
      // Longest matching prefix wins; a path that is down loses to one that is up (failover). Ties keep the order: DX, ER, then VPN.
      const best = x => Math.max(-1, ...x.prefixes.filter(c => inCidr(pkt.dstIp, c)).map(c => c.len));
      const cands = onpremPaths(site).filter(x => best(x) >= 0), up = cands.filter(x => !connectionDown(x.conn).length);
      const p = (up.length ? up : cands).sort((a, b) => best(b) - best(a))[0];
      if (p) {
        const why = connectionDown(p.conn);
        const what = { erConnection: 'ExpressRoute connection', dxVif: 'Direct Connect VIF' }[p.conn.type] || 'S2S tunnel';
        if (why.length) throw block(p.conn.id, `${what} ${p.conn.name} is down: ${why.join('; ')}`);
        step(p.conn.id, p.conn.type === 'dxVif' ? `On-prem router sends ${pkt.dstIp} over Direct Connect ${p.conn.kind.toLowerCase()} VIF ${p.conn.name}` : p.conn.type === 'erConnection' ? `On-prem router sends ${pkt.dstIp} over ExpressRoute (private peering)` : `On-prem device sends ${pkt.dstIp} into IPsec tunnel ${p.conn.name}`, true);
        if (p.g.type === 'tgw') return tgwForward(p.g, pkt, p.att);
        if (p.g.type === 'vpc') return awsIngress(p.g, pkt);
        if (p.g.type === 'vwanHub') return hubForward(p.g, pkt, null);
        step(p.g.id, `Arrives at ${p.g.name}; it forwards using the GatewaySubnet routes`);
        return send(p.g, pkt);
      }
      const ck = get(site.erCircuit);
      if (ck) for (const gr of of('globalReach').filter(g => g.a === ck.id || g.b === ck.id)) {
        const other = get(gr.a === ck.id ? gr.b : gr.a);
        const dest = other && sitesBehindCircuit(other.id).find(s => inAny(pkt.dstIp, siteSpace(s)));
        if (dest) {
          if (!ck.provisioned || !other.provisioned) throw block(gr.id, 'Global Reach needs both circuits provisioned');
          step(gr.id, `ExpressRoute Global Reach: ${ck.name} → ${other.name} joins the two on-prem sites`, true);
          return arriveOnprem(dest, pkt);
        }
      }
      if (isPrivate(pkt.dstIp)) throw block(from.id, `The on-prem router has no route to ${pkt.dstIp}. Azure does not advertise it (check gateway transit, VPN prefixes, connection state).`);
      if (!site.publicIp) throw block(from.id, `${site.name} has no internet edge (public IP)`);
      step(site.id, `On-prem internet edge: SNAT to ${site.publicIp}`, true);
      return internetDeliver(site, { ...pkt, srcIp: site.publicIp });
    }

    function hubForward(hub, pkt, fromVnet) {
      hop(hub?.id);
      if (!hub) throw block(null, 'No Virtual WAN hub');
      const tv = hubVnets(hub).find(v => inAny(pkt.dstIp, cidrList(v.addressSpace)) && v !== fromVnet);
      const ts = hubSites(hub).find(s => inAny(pkt.dstIp, siteSpace(s)));
      const toInternet = !tv && !ts && !isPrivate(pkt.dstIp);
      step(hub.id, `Virtual WAN hub ${hub.name} router${tv ? ` → VNet ${tv.name}` : ts ? ` → branch ${ts.name}` : toInternet ? ' → internet' : ''}`);
      if (hub.sku === 'Basic' && tv && fromVnet) throw block(hub.id, `${hub.name} is a Basic hub: VNet-to-VNet transit needs a Standard hub`);
      const intent = hub.firewall ? hub.routingIntent : 'None';
      const inspect = ((tv || ts) && ['Private', 'Both'].includes(intent)) || (toInternet && ['Internet', 'Both'].includes(intent));
      if (inspect) { step(hub.id, `Routing intent sends this ${toInternet ? 'internet' : 'private'} traffic through the secured hub's Azure Firewall`); pkt = firewallFilter(hub.id, get(hub.firewallPolicy), hub.firewallSku, pkt, 'forward'); }
      if (tv) { step(hub.id, `Hub VNet connection into ${tv.name}`, true); return arrive(findIp(pkt.dstIp, [tv], hub.id), pkt, 'vnet'); }
      if (ts) { const c = connectionsOf(hub).find(c => sitesOf(c).includes(ts)); return crossConnection(c, pkt, hub); }
      if (toInternet && inspect) {
        if (!hub.publicIp) throw block(hub.id, 'The hub firewall has no public IP for SNAT');
        step(hub.id, `Hub firewall SNATs to ${hub.publicIp}`, true);
        return internetDeliver(hub, { ...pkt, srcIp: hub.publicIp });
      }
      throw block(hub.id, `${hub.name} has no route to ${pkt.dstIp}`);
    }

    function arriveBastion(b, pkt, how) {
      if (how !== 'public' || pkt.port !== 443 || pkt.proto !== 'TCP') throw block(b.id, `Bastion ${b.name} accepts only TCP 443 on its public IP (from the portal)`);
      secure(b, { ...pkt, dstIp: b.ip }, 'Inbound');
      const t = ctx.bastionTarget;
      if (!t) return done(b, `Reached Bastion ${b.name} on TLS 443`);
      if (!b.publicIp) throw block(b.id, `${b.name} has no public IP`);
      step(b.id, `Bastion opens ${ctx.bastionPort === 22 ? 'SSH' : 'RDP'} to ${t.name} from its own private IP. The VM needs no public IP.`, true);
      ctx.bastionTarget = null;
      return send(b, { proto: 'TCP', port: ctx.bastionPort, srcIp: b.ip, srcItem: b, dstIp: t.ip, payload: 'normal' });
    }

    function arrivePe(pe, pkt) {
      secure(pe, pkt, 'Inbound');
      if (pe.approved === false) throw block(pe.id, `Private endpoint ${pe.name} is Pending: the resource owner has not approved the connection`);
      const t = get(pe.target);
      if (!t) throw block(pe.id, `Private endpoint ${pe.name} has no target resource`);
      step(pe.id, `Private endpoint ${pe.name} maps ${pe.ip} to ${t.name}`, true);
      if (t.type === 'paas') return arrivePaas(t, pkt, 'privateEndpoint');
      const lb = get(t.lb);
      if (!lb) throw block(t.id, `Private Link service ${t.name} has no internal load balancer`);
      step(t.id, `Private Link service ${t.name}: source NAT to ${t.ip}, then to internal LB ${lb.name}`, true);
      return arrive(lb, { ...pkt, srcIp: t.ip, srcItem: t, dstIp: lb.ip }, 'vnet');
    }

    function arrivePaas(p, pkt, how) {
      const access = p.publicNetworkAccess || 'Enabled';
      if (how === 'privateEndpoint') return done(p, `Reached ${p.name} through Private Link (works even with public access ${access})`);
      if (how === 'serviceEndpoint') {
        const sub = pkt.viaSubnet;
        const pol = refs(sub.serviceEndpointPolicy);
        if (pol.length && p.kind === 'Storage' && !pol.includes(p.id)) throw block(sub.id, `Service endpoint policy on ${sub.name} does not list ${p.name}: blocked (data exfiltration control)`);
        if (access === 'Disabled') throw block(p.id, `${p.name} has public network access Disabled. Service endpoints use the public endpoint, so only private endpoints work.`);
        if (access === 'SelectedNetworks' && !refs(p.allowedSubnets).includes(sub.id)) throw block(p.id, `${p.name} firewall: subnet ${sub.name} is not in its virtual network rules`);
        return done(p, `${p.name} accepts the request from subnet ${sub.name} (service endpoint${access === 'SelectedNetworks' ? ' + VNet rule' : ''})`);
      }
      if (access === 'Disabled') throw block(p.id, `${p.name} has public network access Disabled. Only private endpoints work.`);
      if (access === 'SelectedNetworks' && !inAny(pkt.srcIp, cidrList(p.allowedIps))) throw block(p.id, `${p.name} firewall: source ${pkt.srcIp} is not in its allowed IP ranges${refs(p.allowedSubnets).length ? ' (VNet rules work only through a service endpoint)' : ''}`);
      return done(p, `${p.name} accepts the request on its public endpoint from ${pkt.srcIp}`);
    }

    function arriveFrontDoor(fd, pkt) {
      waf(get(fd.wafPolicy), pkt, fd.id, fd.sku === 'Premium' ? 'FrontDoorPremium' : 'FrontDoorStandard');
      const routes = (fd.routes || []).filter(r => hostMatch(r.host, pkt.host)).sort((a, b) => String(b.path || '').length - String(a.path || '').length);
      const route = routes.find(r => pathMatch(r.path, pkt.path));
      if (!route) throw block(fd.id, `No Front Door route matches host ${pkt.host || '(none)'} path ${pkt.path}`);
      const origins = (fd.origins || []).filter(o => o.group === route.group && o.enabled !== false && o.healthy !== false);
      if (!origins.length) throw block(fd.id, `Origin group "${route.group}" has no enabled, healthy origins`);
      const o = [...origins].sort((a, b) => Number(a.priority || 1) - Number(b.priority || 1) || Number(b.weight || 0) - Number(a.weight || 0))[0];
      step(fd.id, `Route ${route.path || '/*'} → origin group "${route.group}" → origin ${o.target} (priority ${o.priority || 1}, weight ${o.weight || 1000})`, true);
      const port = route.forwardingProtocol === 'HTTP' ? 80 : 443;
      const out = { ...pkt, port, srcIp: FD_BACKEND_IP, srcTag: 'AzureFrontDoor.Backend', srcItem: fd };
      const t = byName(o.target);
      if (o.privateLink) {
        if (fd.sku !== 'Premium') throw block(fd.id, 'Private Link origins need Front Door Premium');
        if (t?.type !== 'paas') throw block(fd.id, 'In this lab, Private Link origins must be a PaaS service');
        step(fd.id, `Front Door Premium reaches ${t.name} over Private Link (approve the connection on the origin)`, true);
        return arrivePaas(t, out, 'privateEndpoint');
      }
      const addr = t ? (t.type === 'paas' ? t.publicIp : t.publicIp) : (ipToInt(o.target) !== null ? o.target : '');
      if (!addr) throw block(fd.id, `Origin ${o.target} has no public address that Front Door can reach`);
      step(fd.id, `Front Door connects to ${addr}:${port} from the AzureFrontDoor.Backend service tag`);
      return internetDeliver(fd, { ...out, dstIp: addr });
    }

    function p2sStart(client, pkt) {
      const g = get(client.gateway);
      if (!g) throw block(client.id, `${client.name} has no VPN gateway`);
      if (!g.p2sEnabled) throw block(client.id, `Point-to-site is not configured on ${g.name}`);
      if (g.gatewayType === 'PolicyBased') throw block(client.id, 'Policy-based gateways do not support point-to-site');
      const tunnels = String(g.p2sTunnel || 'OpenVPN').split('+');
      const support = { OpenVPN: ['Windows', 'macOS', 'Linux', 'iOS', 'Android'], SSTP: ['Windows'], IKEv2: ['Windows', 'macOS'] };
      if (g.sku === 'Basic' && (tunnels.includes('OpenVPN') || g.p2sAuth !== 'Certificate')) throw block(client.id, 'Basic SKU gateways do not support OpenVPN, RADIUS or Entra ID authentication');
      const usable = tunnels.filter(t => support[t]?.includes(client.os));
      const tun = g.p2sAuth === 'EntraID' && usable.includes('OpenVPN') ? 'OpenVPN' : usable[0];
      if (!tun) throw block(client.id, `${client.os} cannot use ${g.p2sTunnel}. OpenVPN works on every OS; SSTP is Windows only; IKEv2 is Windows and macOS.`);
      if ((client.auth || 'Certificate') !== (g.p2sAuth || 'Certificate')) throw block(client.id, `The client uses ${client.auth} authentication but ${g.name} expects ${g.p2sAuth}. Regenerate and redistribute the VPN client package after changes.`);
      if (g.p2sAuth === 'EntraID' && tun !== 'OpenVPN') throw block(client.id, 'Microsoft Entra ID authentication needs OpenVPN and the Azure VPN Client');
      const pool = parseCidr(g.p2sPool);
      if (!pool) throw block(client.id, `${g.name} has no valid P2S address pool`);
      const ip = intToIp(pool.net + 10);
      step(client.id, `P2S tunnel up (${tun}, ${g.p2sAuth}${g.p2sAuth === 'EntraID' ? ': MFA and Conditional Access apply' : ''}). Client gets ${ip} from pool ${pool.text}.`, true);
      if (!inAny(pkt.dstIp, advertised(g))) throw block(client.id, `The P2S client has no route to ${pkt.dstIp}. It learns only the gateway VNet and spokes that use gateway transit.`);
      step(g.id, `Arrives at ${g.name}; it forwards using the GatewaySubnet routes`);
      return send(g, { ...pkt, srcIp: ip });
    }

    // ---------- AWS (Phase 1): VPC routing, security groups, NACLs, IGW, NAT gateway, peering, VPN ----------
    const awsConns = vpc => of('awsVpnConnection').filter(c => c.vpc === vpc.id && (c.gatewayType || 'VGW') === 'VGW');
    const inVpc = (ip, vpc) => !!vpc && inAny(ip, cidrList(vpc.addressSpace));
    const awsEni = (ip, vpc) => items.find(i => i.ip === ip && ['ec2', 'natGw', 'vpceInterface'].includes(i.type) && homeOf(i) === vpc);
    const vpcPeeringBetween = (a, b) => of('vpcPeering').find(p => (p.from === a.id && p.to === b.id) || (p.from === b.id && p.to === a.id));
    const cap = s => s[0].toUpperCase() + s.slice(1);

    // Route targets by name or id, built once per sim() so big files stay fast.
    let targets = null;
    function awsTargetKind(t) {
      const s = String(t ?? '').trim();
      if (['local', 'igw', 'vgw'].includes(s)) return { kind: s };
      if (!targets) {
        targets = new Map();
        for (const i of of('natGw', 'vpcPeering', 'ec2', 'tgw', 'vpceGateway')) for (const k of [i.id, i.name]) if (k && !targets.has(k)) targets.set(k, i);
      }
      const it = targets.get(s);
      return it ? { kind: { natGw: 'nat', vpcPeering: 'pcx', ec2: 'eni', tgw: 'tgw', vpceGateway: 'vpce' }[it.type], item: it } : { kind: 'blackhole' };
    }

    function awsVpnDown(ac) {
      const key = `awsdown:${ac.id}`;
      if (!memo.has(key)) memo.set(key, awsVpnDownUncached(ac));
      return memo.get(key);
    }
    function awsVpnDownUncached(ac) {
      if ((ac.gatewayType || 'VGW') !== 'VGW') { // VPN on a transit gateway
        const tg = get(ac.tgw), cust = get(ac.customer), why = [];
        if (!tg) return ['it has no transit gateway'];
        if (!of('tgwAttachment').some(a => a.target === ac.id && a.tgw === tg.id)) why.push(`${tg.name} has no attachment for this VPN`);
        if (!cust) return [...why, 'it has no customer gateway'];
        if (cust.type !== 'onprem') return [...why, 'a transit gateway VPN to an Azure gateway is not modelled; use a VGW VPN for Azure'];
        if (!ac.sharedKey) why.push('it has no pre-shared key');
        if (!cust.publicIp) why.push(`customer gateway ${cust.name} needs an internet-routable IP`);
        if ((ac.sharedKey || '') !== (cust.vpnSharedKey || '')) why.push('the pre-shared key does not match the on-prem device');
        return why;
      }
      const vpc = get(ac.vpc), cust = get(ac.customer), why = [];
      if (!vpc) return ['it has no VPC'];
      if (!vpc.vgw) why.push(`${vpc.name} has no virtual private gateway attached`);
      if (!cust) return [...why, 'it has no customer gateway'];
      if (!ac.sharedKey) why.push('it has no pre-shared key');
      if (cust.type === 'onprem') {
        if (!cust.publicIp) why.push(`customer gateway ${cust.name} needs an internet-routable IP`);
        if ((ac.sharedKey || '') !== (cust.vpnSharedKey || '')) why.push('the pre-shared key does not match the on-prem device');
        return why;
      }
      const az = of('vpnConnection').find(c => c.gateway === cust.id && c.site === vpc.id);
      if (!az) why.push(`the Azure side has no VPN connection from ${cust.name} to ${vpc.name}`);
      else if ((ac.sharedKey || '') !== (az.sharedKey || '')) why.push('the pre-shared key differs between the AWS and Azure connections');
      if (az && ac.routing !== 'BGP' && az.bgp) why.push('the AWS connection uses static routing, but BGP is on for the Azure connection; both sides must match');
      if (!cust.publicIp) why.push(`${cust.name} has no public IP`);
      if (ac.routing === 'BGP') {
        if (!cust.bgp || (az && !az.bgp)) why.push('AWS uses BGP, but BGP is off on the Azure gateway or connection');
        if (Number(cust.asn) === Number(vpc.vgwAsn)) why.push(`both sides use ASN ${cust.asn}; the ASNs must differ`);
      }
      return why;
    }
    // Prefixes the VGW knows on the customer side of a connection.
    const awsCustPrefixes = ac => {
      const cust = get(ac.customer);
      if (ac.routing !== 'BGP') return cidrList(ac.staticRoutes);
      return !cust ? [] : cust.type === 'onprem' ? siteSpace(cust) : advertised(cust);
    };

    // Equal prefix: static (and local) > prefix list > propagated DX BGP > VPN static > VPN BGP [D][V].
    const AWS_RANK = { local: 6, static: 6, 'prefix list': 5, 'propagated DX': 4, 'propagated static': 3, 'propagated BGP': 2 };
    // On-prem sites that reach this VPC's VGW over a Direct Connect private VIF.
    // Group items by the ids they point at, once per sim() (keeps hostile files linear).
    function byTable(key, list, idsOf) {
      const k = `idx:${key}`;
      if (!memo.has(k)) { const m = new Map(); for (const x of list) for (const id of idsOf(x)) { if (!m.has(id)) m.set(id, []); m.get(id).push(x); } memo.set(k, m); }
      return memo.get(k);
    }
    function dxVgwPaths(vpc) {
      const key = `dxvgw:${vpc.id}`;
      if (!memo.has(key)) memo.set(key, dxVgwPathsUncached(vpc));
      return memo.get(key);
    }
    function dxVgwPathsUncached(vpc) {
      const out = [];
      for (const a of byTable('assocByVpc', of('dxAssociation'), a => [a.vpc]).get(vpc.id) || []) {
        for (const v of (byTable('vifByGw', of('dxVif'), v => [v.dxGateway]).get(a.dxGateway) || []).filter(v => v.kind !== 'Transit' && v.bgpUp !== false)) {
          const s = get(v.site);
          if (s) out.push({ vif: v, site: s, assoc: a, prefixes: siteSpace(s) });
        }
      }
      return out;
    }
    // VPC CIDRs that a DX gateway association advertises: an allowed prefix must equal or contain the CIDR.
    const dxAdvertisedVpc = a => { const v = get(a.vpc), cs = cidrList(v?.addressSpace), al = cidrList(a.allowedPrefixes); return al.length ? cs.filter(c => al.some(p => p.len <= c.len && inCidr(c.net, p))) : cs; };
    function awsRoutes(sub) {
      // A subnet's routes depend only on its VPC and route table, so subnets that share a table share one list.
      const vpc = get(sub.parent), rt = vpc && (get(sub.awsRouteTable) || get(vpc.mainRouteTable));
      const key = `aws:${vpc?.id}|${rt?.id}`;
      if (memo.has(key)) return memo.get(key);
      const R = [], seen = new Set();
      memo.set(key, R);
      if (vpc?.type !== 'vpc') return R;
      const add = (p, target, origin, extra = {}) => {
        const c = typeof p === 'string' ? parseCidr(p) : p;
        if (!c) return;
        if (origin !== 'static' && origin !== 'local') { const k = `${origin}|${c.text}`; if (seen.has(k)) return; seen.add(k); } // AWS shows a propagated prefix once
        R.push({ prefix: c.text, c, target, origin, ...awsTargetKind(target), ...extra });
      };
      cidrList(vpc.addressSpace).forEach(c => add(c, 'local', 'local'));
      for (const r of rt?.routes || []) add(r.destination, r.target, 'static');
      if (rt?.propagateVgw && vpc.vgw) for (const ac of awsConns(vpc)) if (!awsVpnDown(ac).length) awsCustPrefixes(ac).forEach(c => add(c, 'vgw', ac.routing === 'BGP' ? 'propagated BGP' : 'propagated static', { via: ac.id }));
      if (rt?.propagateVgw && vpc.vgw) for (const d of dxVgwPaths(vpc)) d.prefixes.forEach(c => add(c, 'vgw', 'propagated DX', { dx: d.vif.id }));
      const seenSvc = new Set();
      for (const e of rt && byTable('vpce', of('vpceGateway'), e => refs(e.routeTables)).get(rt.id) || []) {
        if (e.vpc !== vpc.id || seenSvc.has(e.service)) continue; // one prefix-list route per service
        seenSvc.add(e.service);
        const s = get(e.service);
        if (s?.publicIp) add(`${s.publicIp}/32`, e.name, 'prefix list', { kind: 'vpce', item: e });
      }
      return R;
    }
    function awsPickFrom(R, ip) {
      let c = R.filter(r => inCidr(ip, r.c));
      if (c.some(r => r.origin === 'local')) c = c.filter(r => !r.origin.startsWith('propagated')); // local beats overlapping propagated routes
      return c.sort((a, b) => b.c.len - a.c.len || AWS_RANK[b.origin] - AWS_RANK[a.origin])[0];
    }
    const awsPick = (sub, ip) => awsPickFrom(awsRoutes(sub), ip);
    const rtName = sub => (get(sub.awsRouteTable) || get(get(sub.parent)?.mainRouteTable))?.name || 'only the local route';

    const sgPeer = (spec, ip, item) => list(String(spec ?? '').replace(/,/g, ' ')).some(s => s === '*' || (/^[0-9]/.test(s) ? inCidr(ip, parseCidr(s)) : !!item && refs(item.securityGroups).some(id => id === s || get(id)?.name === s)));
    function sgCheck(eni, dir, pkt) {
      if (!['ec2', 'vpceInterface'].includes(eni.type)) return; // NAT gateways have no security group
      const sgs = refs(eni.securityGroups).map(get).filter(Boolean);
      const peerIp = dir === 'Inbound' ? pkt.srcIp : pkt.dstIp;
      // A rule that names another SG matches only instances in the same VPC or a peered VPC, at the IP the packet carries.
      // Inbound references also work through a transit gateway (both VPCs attached to the same TGW) [I].
      const vpc = homeOf(eni), sameTgw = v => of('tgwAttachment').some(a => a.target === v.id && of('tgwAttachment').some(b => b.target === vpc.id && b.tgw === a.tgw));
      const near = (v, inbound) => v === vpc || (v && (vpcPeeringBetween(v, vpc) || (inbound && sameTgw(v))));
      const cand = dir === 'Inbound' ? pkt.srcItem : items.find(i => i.ip === pkt.dstIp && i.type === 'ec2' && near(homeOf(i)));
      const peerItem = cand?.type === 'ec2' && cand.ip === peerIp && near(homeOf(cand), dir === 'Inbound') ? cand : null;
      const what = `${pkt.proto}/${pkt.port ?? '-'} ${dir === 'Inbound' ? 'from' : 'to'} ${peerIp}`;
      if (!sgs.length) throw block(eni.id, `${eni.name} has no security group. Every ENI needs at least one.`);
      const hit = sgs.flatMap(sg => (sg.rules || []).filter(r => (r.direction || 'Inbound') === dir).map(r => ({ r, sg })))
        .find(({ r }) => protoMatch(r.protocol, pkt.proto) && portMatch(r.ports, pkt.port) && sgPeer(r.peer, peerIp, peerItem));
      if (!hit) throw block(eni.id, `Security groups on ${eni.name} (${sgs.map(s => s.name).join(', ')}) have no ${dir.toLowerCase()} rule for ${what}. Security groups allow only what a rule names.`);
      step(eni.id, `Security group ${hit.sg.name} allows ${dir.toLowerCase()} ${what} (rule peer ${hit.r.peer}; stateful, so the reply is allowed)`, true);
    }
    function naclVerdict(sub, dir, proto, port, peerIp) {
      const n = get(sub.nacl), way = dir === 'Inbound' ? 'from' : 'to';
      if (!n) return { ok: true, msg: `default network ACL on ${sub.name} allows all ${dir.toLowerCase()} traffic` };
      const r = [...(n.rules || [])].filter(x => (x.direction || 'Inbound') === dir).sort((a, b) => Number(a.number) - Number(b.number))
        .find(x => protoMatch(x.protocol, proto) && portMatch(x.ports, port) && list(String(x.cidr ?? '').replace(/,/g, ' ')).some(c => c === '*' || inCidr(peerIp, parseCidr(c))));
      if (!r) return { ok: false, msg: `network ACL ${n.name} on ${sub.name}: no ${dir.toLowerCase()} rule matches ${proto}/${port ?? '-'} ${way} ${peerIp}, so the * rule denies it` };
      return { ok: r.action === 'Allow', msg: `network ACL ${n.name} on ${sub.name}: ${dir.toLowerCase()} rule ${r.number} ${r.action === 'Allow' ? 'allows' : 'denies'} ${proto}/${port ?? '-'} ${way} ${peerIp}` };
    }
    function nacl(sub, dir, pkt, peerIp, at) {
      const v = naclVerdict(sub, dir, pkt.proto, pkt.port, peerIp);
      if (!v.ok) throw block(at, cap(v.msg));
      step(at, cap(v.msg), true);
    }

    function awsSend(vpc, from, pkt) {
      const sub = subnetOf(from);
      sgCheck(from, 'Outbound', pkt);
      const r = awsPick(sub, pkt.dstIp);
      if (!r) throw block(from.id, `The route table of ${sub.name} (${rtName(sub)}) has no route to ${pkt.dstIp}. AWS adds no default internet route.`);
      step(from.id, `Route lookup in ${sub.name} (${rtName(sub)}): ${pkt.dstIp} matches ${r.prefix} (${r.origin}) → ${r.target}`);
      const local = r.kind === 'local' ? awsEni(pkt.dstIp, vpc) : null;
      const next = local || (['eni', 'nat'].includes(r.kind) ? r.item : null);
      if (!(next && subnetOf(next) === sub)) nacl(sub, 'Outbound', pkt, pkt.dstIp, from.id); // NACLs apply only at the subnet edge
      switch (r.kind) {
        case 'local':
          if (!local) throw block(from.id, `No ENI has IP ${pkt.dstIp} in ${vpc.name}`);
          return awsArrive(local, pkt, sub);
        case 'igw':
          if (!vpc.igw) throw block(from.id, `The route points at the internet gateway, but ${vpc.name} has no internet gateway attached`);
          if (!from.publicIp) throw block(from.id, `${from.name} has no public IPv4 address. The internet gateway does 1:1 NAT only for a public IP or Elastic IP; private instances need a NAT gateway.`);
          step(from.id, `Internet gateway: 1:1 NAT ${from.ip} → ${from.publicIp}`, true);
          return internetDeliver(from, { ...pkt, srcIp: from.publicIp, srcItem: from });
        case 'nat':
          if (r.item === from) throw block(from.id, `${from.name} routes 0.0.0.0/0 to itself. A NAT gateway must be in a public subnet (route to the internet gateway).`);
          return awsNat(r.item, pkt, vpc, sub);
        case 'pcx': {
          const p = r.item, other = get(p.from === vpc.id ? p.to : p.from);
          if (!other || (p.from !== vpc.id && p.to !== vpc.id)) throw block(from.id, `Peering ${p.name} does not connect ${vpc.name}`);
          if (!inVpc(pkt.dstIp, other)) throw block(p.id, `${pkt.dstIp} is not in ${other.name}. VPC peering has no edge-to-edge routing: no use of the peer's internet gateway, NAT gateway, VPN or Direct Connect.`);
          if (!inVpc(pkt.srcIp, vpc)) throw block(p.id, `Source ${pkt.srcIp} is not in ${vpc.name}. VPC peering is not transitive.`);
          const t = awsEni(pkt.dstIp, other);
          if (!t) throw block(p.id, `No ENI has IP ${pkt.dstIp} in ${other.name}`);
          step(p.id, `Crosses VPC peering ${p.name} into ${other.name}`, true);
          return awsArrive(t, pkt, null);
        }
        case 'eni': return awsArrive(r.item, pkt, sub);
        case 'vgw': return awsVgwOut(vpc, pkt, from, r);
        case 'tgw': {
          const tg = r.item, att = of('tgwAttachment').find(a => a.tgw === tg.id && a.target === vpc.id);
          if (!att) throw block(from.id, `${vpc.name} has no attachment to transit gateway ${tg.name}`);
          const az = sub.az || 'a', azs = refs(att.subnets).map(get).filter(Boolean).map(s => s.az || 'a');
          if (!azs.includes(az)) throw block(att.id, `Attachment ${att.name} has no subnet in AZ ${az}. A subnet reaches the transit gateway only through an attachment subnet in its own AZ.`);
          step(att.id, `Into transit gateway ${tg.name} through attachment ${att.name} (AZ ${az})`, true);
          return tgwForward(tg, pkt, att);
        }
        case 'vpce': {
          const e = r.item, s = get(e.service);
          if (e.vpc !== vpc.id || !s) throw block(from.id, `Gateway endpoint ${e.name} is not usable here`);
          if (!inVpc(pkt.srcIp, vpc) || pkt.viaTgw) throw block(e.id, `Gateway endpoint ${e.name} serves only traffic that starts in ${vpc.name}. It is not usable from on-prem, peered VPCs or through a transit gateway (use an interface endpoint).`);
          step(e.id, `Gateway endpoint ${e.name}: traffic to ${s.name} stays on the AWS network (prefix-list route)`, true);
          return arriveAwsService(s, pkt, e);
        }
        default: throw block(from.id, `Route ${r.prefix} → "${r.target}": that target does not exist (blackhole), so the packet is dropped`);
      }
    }

    function awsArrive(t, pkt, fromSub) {
      hop(t.id);
      pkt = { ...pkt, dstItem: t };
      const sub = subnetOf(t);
      if (sub !== fromSub) nacl(sub, 'Inbound', pkt, pkt.srcIp, t.id);
      if (t.type === 'natGw') throw block(t.id, `NAT gateway ${t.name} does not accept connections addressed to it`);
      if (t.type === 'vpceInterface') {
        if (pkt.proto === 'ICMP') throw block(t.id, `Interface endpoint ${t.name} does not answer ping`);
        sgCheck(t, 'Inbound', pkt);
        ctx.awsDst = { item: t, pkt };
        return done(t, `Reached ${get(t.service)?.name || 'the service'} through interface endpoint ${t.name} (PrivateLink)`);
      }
      sgCheck(t, 'Inbound', pkt);
      if (pkt.dstIp === t.ip) { ctx.awsDst = { item: t, pkt }; return done(t, `Delivered to ${t.name} ${t.ip}:${pkt.port ?? ''} (${pkt.proto})`); }
      if (t.sourceDestCheck !== false) throw block(t.id, `${t.name} got a packet for ${pkt.dstIp}, but its source/destination check is on, so AWS drops it. Turn it off for appliances.`);
      step(t.id, `${t.name} forwards the packet (source/destination check off)`, true);
      return awsSend(homeOf(t), t, pkt);
    }

    function awsNat(nat, pkt, vpc, fromSub) {
      hop(nat.id);
      if (homeOf(nat) !== vpc) throw block(nat.id, `You cannot route to NAT gateway ${nat.name} through a VPC peering connection`);
      if (!inVpc(pkt.srcIp, vpc) && !pkt.viaTgw) throw block(nat.id, `${pkt.srcIp} came in over a VPN or peering. A NAT gateway serves only connections that start inside its VPC (not Site-to-Site VPN through a VGW). A transit gateway path is supported.`);
      const sub = subnetOf(nat);
      if (sub !== fromSub) nacl(sub, 'Inbound', pkt, pkt.srcIp, nat.id);
      ctx.awsNat = nat;
      if (nat.connectivity === 'Private') {
        step(nat.id, `Private NAT gateway ${nat.name}: source NAT ${pkt.srcIp} → ${nat.ip}`, true);
        return awsSend(vpc, { ...nat, publicIp: '' }, { ...pkt, srcIp: nat.ip });
      }
      if (!nat.publicIp) throw block(nat.id, `Public NAT gateway ${nat.name} has no Elastic IP`);
      step(nat.id, `NAT gateway ${nat.name}: source NAT ${pkt.srcIp} → ${nat.ip}, then out as Elastic IP ${nat.publicIp}`, true);
      return awsSend(vpc, nat, { ...pkt, srcIp: nat.ip });
    }

    function awsVgwOut(vpc, pkt, from, r) {
      if (!vpc.vgw) throw block(from.id, `${vpc.name} has no virtual private gateway attached`);
      // A static route to vgw: the most specific prefix across DX and VPN wins; DX wins a tie [D][V].
      const lenIn = cs => Math.max(-1, ...cs.filter(p => inCidr(pkt.dstIp, p)).map(p => p.len));
      const dxBest = d => lenIn(d.prefixes), vpnBest = Math.max(-1, ...awsConns(vpc).map(c => lenIn(awsCustPrefixes(c))));
      const dx = r?.dx ? dxVgwPaths(vpc).find(d => d.vif.id === r.dx)
        : !r?.via && dxVgwPaths(vpc).filter(d => dxBest(d) >= 0 && dxBest(d) >= vpnBest).sort((a, b) => dxBest(b) - dxBest(a))[0];
      if (dx) {
        step(dx.vif.id, `Virtual private gateway sends it over Direct Connect private VIF ${dx.vif.name} (DX gateway ${get(dx.vif.dxGateway)?.name}) to ${dx.site.name}`, true);
        return arriveOnprem(dx.site, pkt);
      }
      // Follow the winning propagated route; for a static route to vgw, the VGW prefers the most specific prefix, then VPN static over VPN BGP.
      const best = c => Math.max(-1, ...awsCustPrefixes(c).filter(p => inCidr(pkt.dstIp, p)).map(p => p.len));
      const ac = get(r?.via) || awsConns(vpc).filter(c => best(c) >= 0).sort((a, b) => best(b) - best(a) || (a.routing === 'BGP') - (b.routing === 'BGP'))[0];
      if (!ac) throw block(from.id, `The virtual private gateway has no route to ${pkt.dstIp}. It routes only BGP prefixes, static VPN routes and its own VPC.`);
      const why = awsVpnDown(ac);
      if (why.length) throw block(ac.id, `AWS VPN ${ac.name} is down: ${why.join('; ')}`);
      const cust = get(ac.customer);
      step(ac.id, `Virtual private gateway sends it into VPN ${ac.name} (${ac.routing}, 2 tunnels) to ${cust.name}`, true);
      if (cust.type === 'onprem') return arriveOnprem(cust, pkt);
      step(cust.id, `Arrives at Azure gateway ${cust.name}; it forwards using the GatewaySubnet routes`);
      return send(cust, pkt);
    }

    function awsIngress(vpc, pkt) {
      hop(vpc.id);
      if (!vpc.vgw) throw block(vpc.id, `${vpc.name} has no virtual private gateway attached`);
      step(vpc.id, `Virtual private gateway of ${vpc.name} receives the packet`);
      if (!inVpc(pkt.dstIp, vpc)) throw block(vpc.id, `${pkt.dstIp} is not in ${vpc.name}. A VGW does not route on to peered VPCs or the internet.`);
      const t = awsEni(pkt.dstIp, vpc);
      if (!t) throw block(vpc.id, `No ENI has IP ${pkt.dstIp} in ${vpc.name}`);
      return awsArrive(t, pkt, null);
    }

    // ---------- AWS (Phase 2): Transit Gateway, AWS services and endpoints, Route 53 Resolver ----------
    const attKind = a => ({ vpc: 'VPC', awsVpnConnection: 'VPN', dxGateway: 'DX', tgw: 'Peering' })[get(a?.target)?.type];
    // Prefixes an attachment propagates into TGW route tables (peering: none, static routes only).
    function attPrefixes(a) {
      const t = get(a.target);
      switch (t?.type) {
        case 'vpc': return cidrList(t.addressSpace);
        case 'awsVpnConnection': return awsVpnDown(t).length ? [] : awsCustPrefixes(t);
        case 'dxGateway': return of('dxVif').filter(v => v.dxGateway === t.id && v.kind === 'Transit' && v.bgpUp !== false).flatMap(v => siteSpace(get(v.site) || {}));
        default: return [];
      }
    }
    const TGW_RANK = { static: 6, VPC: 5, DX: 4, VPN: 3 }; // static > VPC > DX gateway > VPN propagated
    function tgwRoutes(T) {
      const key = `tgwrt:${T.id}`;
      if (memo.has(key)) return memo.get(key);
      const R = [];
      memo.set(key, R);
      for (const row of rows(T.routes)) {
        const c = parseCidr(row.destination), tgt = String(row.attachment ?? '').trim();
        const att = tgt === 'blackhole' ? null : (byTable('attByKey', of('tgwAttachment'), a => [a.id, a.name]).get(tgt) || [])[0];
        if (c) R.push({ prefix: c.text, c, origin: 'static', att, blackhole: !att, target: tgt || '(none)' });
      }
      for (const a of of('tgwAttachment').filter(a => refs(a.propagateTo).includes(T.id) && attKind(a) !== 'Peering')) attPrefixes(a).forEach(c => R.push({ prefix: c.text, c, origin: attKind(a), att: a, target: a.name }));
      return R;
    }
    const tgwPick = (T, ip) => tgwRoutes(T).filter(r => inCidr(ip, r.c)).sort((a, b) => b.c.len - a.c.len || TGW_RANK[b.origin] - TGW_RANK[a.origin])[0];
    // A peering attachment is associated on each side: routeTable on its own TGW, peerRouteTable on the peer.
    const assocTable = (a, tgw) => get(a.target === tgw.id && a.tgw !== tgw.id ? a.peerRouteTable : a.routeTable);

    function tgwForward(tgw, pkt, ing) {
      hop(tgw.id);
      const T = assocTable(ing, tgw);
      if (!T) throw block(tgw.id, `Attachment ${ing.name} is not associated with a route table on ${tgw.name}, so the transit gateway drops its traffic`);
      const r = tgwPick(T, pkt.dstIp);
      if (!r) throw block(tgw.id, `Transit gateway route table ${T.name} has no route to ${pkt.dstIp}`);
      if (r.blackhole) throw block(tgw.id, `Transit gateway route table ${T.name}: ${r.prefix} → ${r.target} is a blackhole route, so the packet is dropped`);
      step(tgw.id, `Transit gateway ${tgw.name}, route table ${T.name} (associated with ${ing.name}): ${pkt.dstIp} matches ${r.prefix} (${r.origin}) → attachment ${r.att.name}`);
      const a = r.att, t = get(a.target);
      pkt = { ...pkt, viaTgw: true };
      switch (t?.type) {
        case 'vpc': {
          const e = awsEni(pkt.dstIp, t);
          if (e) { step(a.id, `Out of the transit gateway into ${t.name} through attachment ${a.name}`, true); return awsArrive(e, pkt, null); }
          const sub = refs(a.subnets).map(get).find(Boolean);
          if (!sub) throw block(a.id, `Attachment ${a.name} has no subnet`);
          step(a.id, `Into ${t.name} through attachment ${a.name}; the attachment subnet ${sub.name} routes it on`, true);
          return awsSend(t, { id: a.id, type: 'tgwEni', name: `${a.name} ENI`, subnet: sub.id }, pkt);
        }
        case 'awsVpnConnection': {
          const why = awsVpnDown(t);
          if (why.length) throw block(t.id, `AWS VPN ${t.name} is down: ${why.join('; ')}`);
          step(t.id, `Transit gateway sends it into VPN ${t.name} (${t.routing}) to ${get(t.customer).name}`, true);
          return arriveOnprem(get(t.customer), pkt);
        }
        case 'dxGateway': {
          const v = of('dxVif').find(v => v.dxGateway === t.id && v.kind === 'Transit' && v.bgpUp !== false && inAny(pkt.dstIp, siteSpace(get(v.site) || {})));
          if (!v) throw block(a.id, `No transit VIF on ${t.name} leads to ${pkt.dstIp}`);
          step(v.id, `Over Direct Connect transit VIF ${v.name} (DX gateway ${t.name}) to ${get(v.site).name}`, true);
          return arriveOnprem(get(v.site), pkt);
        }
        case 'tgw': {
          const other = a.tgw === tgw.id ? t : get(a.tgw);
          if (!other) throw block(a.id, `Peering attachment ${a.name} has no peer`);
          step(a.id, `Across transit gateway peering ${a.name} to ${other.name}`, true);
          return tgwForward(other, pkt, a);
        }
        default: throw block(a.id, `Attachment ${a.name} has nothing attached`);
      }
    }

    function arriveAwsService(s, pkt, via) {
      if (s.requireVpce && !via) throw block(s.id, `${s.name} only accepts requests that come through a VPC endpoint (aws:SourceVpce). This request came over the internet from ${pkt.srcIp}.`);
      return done(s, via ? `${s.name} accepts the request from VPC endpoint ${via.name}` : `${s.name} accepts the request on its public endpoint from ${pkt.srcIp}`);
    }

    // Route 53 Resolver for a VPC: forwarding rules (most specific domain), then private hosted zones and endpoint private DNS.
    function awsDns(name, vpc, at) {
      if (++n > MAX_HOPS) throw block(at, 'DNS forwarding loop');
      const rules = of('r53Rule').filter(r => refs(r.vpcs).includes(vpc.id))
        .map(r => ({ r, d: String(r.domain || '').toLowerCase().replace(/\.$/, '') }))
        .filter(x => x.d && (name === x.d || name.endsWith('.' + x.d))).sort((a, b) => b.d.length - a.d.length);
      // The most specific domain wins between a forwarding rule and an associated private hosted zone (the rule wins a tie).
      const dnsOn = vpc.enableDnsSupport !== false && !!vpc.enableDnsHostnames;
      const phzLen = dnsOn ? Math.max(-1, ...of('privateHostedZone').filter(z => refs(z.vpcs).includes(vpc.id)).map(z => lc(z.name).replace(/\.$/, '')).filter(zn => zn && (name === zn || name.endsWith('.' + zn))).map(zn => zn.length)) : -1;
      if (rules.length && rules[0].d.length >= phzLen) {
        const { r, d } = rules[0], out = get(r.outbound), target = list(r.targetIps)[0];
        if (!out || !target) throw block(r.id, `Resolver rule ${r.name} needs an outbound endpoint and a target DNS server`);
        step(r.id, `Route 53 Resolver rule ${r.name} (most specific domain ${d}) forwards ${name} through outbound endpoint ${out.name} to ${target}`);
        const os = subnetOf(out), rr = os && awsPick(os, target);
        if (!rr || !routeReaches(rr, target, homeOf(out), os)) throw block(r.id, `Outbound endpoint ${out.name} has no working route to DNS server ${target}`);
        return dnsAt(target, name, r.id);
      }
      const zones = of('privateHostedZone').filter(z => refs(z.vpcs).includes(vpc.id));
      const svc = of('awsService').find(s => s.fqdn && lc(s.fqdn) === name);
      const ep = svc && of('vpceInterface').find(e => e.service === svc.id && e.privateDns !== false && homeOf(e) === vpc);
      if ((zones.length || ep) && (vpc.enableDnsSupport === false || !vpc.enableDnsHostnames)) {
        step(at, `${vpc.name} needs enableDnsSupport and enableDnsHostnames for private hosted zones and endpoint private DNS, so they are ignored`, false);
        return null;
      }
      for (const z of zones) {
        const zn = String(z.name).toLowerCase();
        if (name !== zn && !name.endsWith('.' + zn)) continue;
        const label = name === zn ? '@' : name.slice(0, -(zn.length + 1));
        const rec = rows(z.records).find(x => lc(x.name) === label);
        if (rec) { step(at, `Route 53 private hosted zone ${z.name} (associated with ${vpc.name}) answers ${name} → ${rec.ip}`, true); return { ip: rec.ip }; }
      }
      if (ep) { step(at, `Private DNS of interface endpoint ${ep.name}: ${name} → ${ep.ip} inside ${vpc.name}`, true); return { ip: ep.ip, item: ep }; }
      return null;
    }
    // Ask the DNS server at a target IP: a Route 53 inbound endpoint, an Azure DNS Private Resolver, or on-prem DNS.
    function dnsAt(target, name, at) {
      if (++n > MAX_HOPS) throw block(at, 'DNS forwarding loop');
      const r53 = of('r53Inbound').find(x => x.ip === target);
      if (r53 && homeOf(r53)?.type === 'vpc') {
        step(at, `${target} is Route 53 Resolver inbound endpoint ${r53.name}`);
        const a = awsDns(name, homeOf(r53), r53.id);
        if (a) return a;
        throw block(at, `Route 53 in ${homeOf(r53).name} has no record for ${name}`);
      }
      const azr = of('dnsResolver').find(x => x.ip === target);
      if (azr && homeOf(azr)?.type === 'vnet') {
        step(at, `${target} is Azure DNS Private Resolver inbound endpoint ${azr.name}`);
        const a = azureDns(name, homeOf(azr), azr.id);
        if (a) return a;
        throw block(at, `Azure DNS in ${homeOf(azr).name} has no record for ${name}`);
      }
      const site = of('onprem').find(o => inAny(target, siteSpace(o)));
      const rec = site && (site.dnsRecords || []).find(x => String(x.name).toLowerCase() === name);
      if (rec) { step(at, `On-prem DNS ${target} answers ${rec.ip}`, true); return { ip: rec.ip }; }
      throw block(at, `DNS server ${target} has no record for ${name}`);
    }

    // NACLs are stateless and the return route is separate, so a delivered trace also checks the reply path.
    function awsReplyChecks(src, firstDst, proto) {
      const d = ctx.awsDst;
      if (d && ctx.delivered === d.item) {
        const t = d.item, sub = subnetOf(t), back = d.pkt.srcIp;
        const port = d.pkt.proto === 'ICMP' ? undefined : EPHEMERAL;
        const sameSub = src.type === 'ec2' && subnetOf(src) === sub;
        if (!sameSub) {
          const v = naclVerdict(sub, 'Outbound', d.pkt.proto, port, back);
          if (!v.ok) throw block(t.id, `The reply is blocked: ${v.msg}. NACLs are stateless; allow ephemeral ports 1024-65535 for replies.`);
          step(t.id, `Reply ${t.ip} → ${back}${port ? ':' + port : ''}: ${v.msg}`, true);
        }
        const vpc = homeOf(t), r = awsPick(sub, back);
        if (!r || !routeReaches(r, back, vpc, sub)) throw block(t.id, `The reply has no working route: in ${sub.name} (${rtName(sub)}) ${back} ${r ? `matches ${r.prefix} → ${r.target}, which cannot reach it` : 'matches no route'}. Add a route back (for a VPN, turn on VGW route propagation; for peering, route to the peering).`);
        if (ctx.awsViaIgw && r.kind !== 'igw') throw block(t.id, `The reply to ${back} would leave through ${r.target}, not the internet gateway it came in on, so the connection breaks. Inbound internet traffic needs a public subnet.`);
        step(t.id, `Return route: ${back} matches ${r.prefix} → ${r.target}`, true);
      }
      const delivSameSub = d && ctx.delivered === d.item && subnetOf(d.item) === subnetOf(src);
      if (src.type === 'ec2' && ctx.delivered && (ctx.delivered !== src || ctx.outside) && !delivSameSub) {
        const sub = subnetOf(src), port = proto === 'ICMP' ? undefined : EPHEMERAL, nat = ctx.awsNat;
        const replyBlocked = (at, v, where) => block(at, `The reply is blocked${where}: ${v.msg}. NACLs are stateless; allow ephemeral ports 1024-65535 for replies.`);
        // The reply keeps the remote host as its source; through a NAT gateway it also crosses the NAT subnet edge twice.
        if (nat && subnetOf(nat) !== sub) for (const [dir, peer] of [['Inbound', firstDst], ['Outbound', src.ip]]) {
          const v = naclVerdict(subnetOf(nat), dir, proto, port, peer);
          if (!v.ok) throw replyBlocked(nat.id, v, ` in the NAT gateway subnet`);
          step(nat.id, `Reply through ${nat.name}: ${v.msg}`, true);
        }
        if (nat && homeOf(nat) !== homeOf(src)) { // central egress: the NAT subnet needs a route back to the spoke
          const ns = subnetOf(nat), rr = awsPick(ns, src.ip);
          if (!rr || !routeReaches(rr, src.ip, homeOf(nat), ns)) throw block(nat.id, `The reply has no route back: ${ns.name} (${rtName(ns)}) has no working route from ${nat.name} to ${src.ip}. Add a route to the transit gateway.`);
          step(nat.id, `Return route from ${nat.name}: ${src.ip} matches ${rr.prefix} → ${rr.target}`, true);
        }
        const v = naclVerdict(sub, 'Inbound', proto, port, firstDst);
        if (!v.ok) throw replyBlocked(src.id, v, '');
        step(src.id, `Reply ${firstDst} → ${src.ip}${port ? ':' + port : ''}: ${v.msg}`, true);
      }
    }
    // Can route r actually carry a packet to ip? (An igw route cannot reach a private address, a peering only reaches the peer VPC.)
    function routeReaches(r, ip, vpc, sub) {
      switch (r.kind) {
        case 'local': return inVpc(ip, vpc);
        case 'igw': case 'nat': return !isPrivate(ip);
        case 'pcx': return inVpc(ip, get(r.item.from === vpc.id ? r.item.to : r.item.from));
        case 'vgw': return awsConns(vpc).some(c => !awsVpnDown(c).length && inAny(ip, awsCustPrefixes(c))) || dxVgwPaths(vpc).some(d => inAny(ip, d.prefixes));
        case 'tgw': {
          const att = of('tgwAttachment').find(a => a.tgw === r.item.id && a.target === vpc.id);
          if (sub && att && !refs(att.subnets).map(get).some(s => s && (s.az || 'a') === (sub.az || 'a'))) return false; // leaves only through an attachment subnet in the same AZ
          const T = att && get(att.routeTable), x = T && tgwPick(T, ip);
          return !!x && !x.blackhole;
        }
        case 'vpce': return get(r.item.service)?.publicIp === ip;
        case 'eni': return true;
        default: return false;
      }
    }

    function awsVerdict(item, pkt, dir) {
      if (!subnetOf(item) || !['ec2', 'natGw', 'vpceInterface'].includes(item.type)) return { ok: false, steps: [], msg: 'IP flow verify works on an EC2 instance' };
      const saved = hops;
      hops = [];
      try {
        const sub = subnetOf(item);
        if (dir === 'Inbound') { nacl(sub, 'Inbound', pkt, pkt.srcIp, item.id); sgCheck(item, 'Inbound', pkt); }
        else { sgCheck(item, 'Outbound', pkt); nacl(sub, 'Outbound', pkt, pkt.dstIp, item.id); }
        return { ok: true, steps: hops, msg: hops.length ? hops[hops.length - 1].msg : 'allowed' };
      } catch (e) {
        if (!(e instanceof Blocked)) throw e;
        return { ok: false, steps: hops, msg: e.message };
      } finally { hops = saved; }
    }

    function trace(flow) {
      flow = flow || {};
      hops = []; n = 0; ctx = { attack: ATTACKS[flow.payload] ? flow.payload : null };
      try {
        const src = get(flow.src);
        if (!src) throw block(null, 'Pick a source');
        if (!['vm', 'internet', 'p2sClient', 'appgw', 'firewall', 'ec2'].includes(src.type)) throw block(src.id, `${src.name} cannot start traffic. Start from a VM, an EC2 instance, an on-prem server, an internet host or a P2S client.`);
        const proto = String(flow.protocol || 'TCP').toUpperCase();
        const port = proto === 'ICMP' ? undefined : String(flow.port ?? '').trim() === '' ? 80 : Number(flow.port);
        if (port !== undefined && !(Number.isInteger(port) && port >= 0 && port <= 65535)) throw block(src?.id, `Port "${flow.port}" is not a number from 0 to 65535`);
        const pkt = { proto, port, host: flow.host || '', path: flow.path || '/', payload: flow.payload || 'normal', srcItem: src, srcIp: src.type === 'p2sClient' ? '' : src.ip };
        let dstText = String(flow.dst || '').trim();
        if (!dstText) throw block(src.id, 'Pick a destination');
        if (flow.bastion) {
          const vm = byName(dstText);
          if (!vm || vm.type !== 'vm') throw block(src.id, 'Bastion mode: the destination must be a VM');
          const b = of('bastion').find(x => reachableVnets(homeOf(vm)).includes(homeOf(x)));
          if (!b) throw block(vm.id, `No Azure Bastion in ${homeOf(vm)?.name} or a peered VNet`);
          ctx.bastionTarget = vm; ctx.bastionPort = Number(flow.port) === 22 ? 22 : 3389;
          step(src.id, `Bastion session: browser → ${b.name} on TLS 443, then ${ctx.bastionPort === 22 ? 'SSH' : 'RDP'} to ${vm.name}`);
          Object.assign(pkt, { proto: 'TCP', port: 443 });
          dstText = b.publicIp || b.id;
          if (!b.publicIp) throw block(b.id, `${b.name} has no public IP`);
        }
        const first = hops.length;
        const d = resolveTarget(dstText, src.type === 'p2sClient' ? (get(src.gateway) || src) : src, src.id);
        pkt.dstIp = d.ip;
        if (!pkt.host && ipToInt(dstText) === null && !byName(dstText)) pkt.host = dstText.toLowerCase();
        if (!pkt.host && d.item?.fqdn) pkt.host = d.item.fqdn;
        hops.splice(first, 0, { at: src.id, ok: null, msg: `${src.name} sends ${proto}${port ? '/' + port : ''} to ${dstText}${dstText !== d.ip ? ` (${d.ip})` : ''}${pkt.payload !== 'normal' ? `, payload: ${pkt.payload}` : ''}` });
        if (src.type === 'p2sClient') p2sStart(src, pkt);
        else send(src, pkt);
        if (ctx.delivered && !ctx.alert) awsReplyChecks(src, pkt.dstIp, proto);
      } catch (e) {
        if (!(e instanceof Blocked)) throw e;
        hops.push({ at: e.at, msg: e.message, ok: false });
        return { result: 'blocked', hops, alert: ctx.alert || null };
      }
      return { result: ctx.delivered ? 'delivered' : 'blocked', hops, alert: ctx.alert || null };
    }

    // --- config advisor ---
    function validate() {
      const out = [];
      const add = (level, item, msg) => out.push({ level, id: item?.id || null, msg: `${item?.name ? item.name + ': ' : ''}${msg}` });
      const containers = of('vnet', 'onprem', 'vwanHub', 'vpc');
      for (const c of containers) {
        const bad = list(c.addressSpace).filter(x => !parseCidr(x));
        if (bad.length) add('error', c, `invalid CIDR ${bad.join(', ')}`);
        if (!cidrList(c.addressSpace).length) add('error', c, 'has no address space');
        if (c.type === 'vnet' && cidrList(c.addressSpace).some(a => !PRIVATE_C.slice(0, 3).some(p => p.len <= a.len && inCidr(a.net, p)))) add('info', c, 'address space is outside RFC 1918 (10/8, 172.16/12, 192.168/16)');
      }
      for (let i = 0; i < containers.length; i++) for (let j = i + 1; j < containers.length; j++) {
        const a = containers[i], b = containers[j];
        if (!cidrList(a.addressSpace).some(x => cidrList(b.addressSpace).some(y => overlaps(x, y)))) continue;
        const peered = peeringBetween(a, b) || vpcPeeringBetween(a, b);
        add(peered ? 'error' : 'warn', a, `address space overlaps ${b.name}. Never overlap anything you might connect${peered ? '; this peering cannot work' : ''}.`);
      }
      const need = { vpnGateway: ['GatewaySubnet', 27], erGateway: ['GatewaySubnet', 27], bastion: ['AzureBastionSubnet', 26], firewall: ['AzureFirewallSubnet', 26], routeServer: ['RouteServerSubnet', 27] };
      // Overlapping subnets: sort by start address and sweep, so big files stay n log n (CIDRs nest or are apart).
      for (const subs of byTable('subByParent', of('subnet'), s => [s.parent]).values()) {
        const iv = subs.map(sn => ({ sn, c: parseCidr(sn.prefix) })).filter(x => x.c).map(x => ({ ...x, end: x.c.net + 2 ** (32 - x.c.len) - 1 })).sort((a, b) => a.c.net - b.c.net || a.c.len - b.c.len);
        let open = null;
        for (const x of iv) {
          if (open && x.c.net <= open.end) add('error', x.sn, `overlaps subnet ${open.sn.name}`);
          if (!open || x.end > open.end) open = x;
        }
      }
      const resBySubnet = byTable('resBySubnet', items.filter(r => RESOURCES.includes(r.type)), r => [r.subnet]);
      for (const sn of of('subnet')) {
        const p = get(sn.parent), c = parseCidr(sn.prefix);
        if (!p) { add('error', sn, 'subnet has no network'); continue; }
        if (!c) { add('error', sn, `invalid prefix "${sn.prefix}"`); continue; }
        if (!cidrList(p.addressSpace).some(a => a.len <= c.len && inCidr(c.net, a))) add('error', sn, `${c.text} is outside ${p.name}'s address space`);
        if (p.type === 'vnet' && (c.len > 29 || c.len < 2)) add('error', sn, `IPv4 subnets must be /29 to /2 (this is /${c.len})`);
        if (p.type === 'vpc' && (c.len > 28 || c.len < 16)) add('error', sn, `AWS subnets must be /16 to /28 (this is /${c.len})`);
        if (p.type !== 'vnet') continue;
        const res = resBySubnet.get(sn.id) || [];
        for (const r of res) {
          const nd = need[r.type];
          if (nd && sn.name !== nd[0]) add('error', r, `must be in a subnet named exactly ${nd[0]} (it is in ${sn.name})`);
          if (nd && sn.name === nd[0] && c.len > nd[1]) add(r.type.endsWith('Gateway') && c.len <= 29 ? 'warn' : 'error', sn, `${nd[0]} should be /${nd[1]} or larger${r.type.endsWith('Gateway') ? ' (/27+ is needed for ExpressRoute and VPN coexistence)' : ''}`);
          if (r.type === 'dnsResolver' && sn.delegation !== 'Microsoft.Network/dnsResolvers') add('error', sn, 'DNS Private Resolver endpoints need a subnet delegated to Microsoft.Network/dnsResolvers');
          if (r.type === 'dnsResolver' && c.len > 28) add('error', sn, 'DNS Private Resolver subnets must be /28 or larger');
        }
        if (res.some(r => r.type === 'appgw')) {
          if (res.some(r => r.type !== 'appgw')) add('error', sn, 'Application Gateway needs a dedicated subnet (only App Gateways in it)');
          if (c.len > 24) add('info', sn, '/24 is the recommended Application Gateway subnet size');
          const rt = get(sn.routeTable);
          if (rt && (rt.routes || []).some(r => r.prefix === '0.0.0.0/0' && r.nextHopType !== 'Internet')) add('error', sn, 'Application Gateway v2 does not support a 0.0.0.0/0 UDR to anything but Internet');
        }
        if (sn.name === 'GatewaySubnet') {
          if (sn.nsg) add('warn', sn, 'do not put an NSG on GatewaySubnet');
          const rt = get(sn.routeTable);
          if (rt && (rt.routes || []).some(r => r.prefix === '0.0.0.0/0')) add('warn', sn, 'no 0.0.0.0/0 UDR on GatewaySubnet');
          if (rt && rt.propagateGatewayRoutes === false) add('warn', sn, 'keep gateway route propagation on for GatewaySubnet');
        }
        if (sn.name === 'AzureFirewallSubnet' && sn.nsg) add('error', sn, 'NSGs are not supported on AzureFirewallSubnet');
        if (sn.name === 'AzureBastionSubnet' && sn.nsg) {
          const b = res.find(r => r.type === 'bastion');
          if (b) {
            const chk = [['Inbound', 443, '203.0.113.50', 'TCP 443 from Internet'], ['Inbound', 443, GATEWAY_MANAGER_IP, 'TCP 443 from GatewayManager', 'GatewayManager']];
            for (const [dir, port, ip, what, tag] of chk) if (!verdict(b, { proto: 'TCP', port, srcIp: ip, srcTag: tag, dstIp: b.ip }, dir).ok) add('error', sn, `Bastion NSG must allow inbound ${what}`);
            for (const port of [3389, 22]) if (!verdict(b, { proto: 'TCP', port, srcIp: b.ip, dstIp: cidrList(p.addressSpace)[0] ? intToIp(cidrList(p.addressSpace)[0].net + 4) : '' }, 'Outbound').ok) add('error', sn, `Bastion NSG must allow outbound ${port} to VirtualNetwork`);
          }
        }
        const sep = refs(sn.serviceEndpointPolicy).map(get).filter(Boolean);
        if (sep.some(x => x.kind !== 'Storage')) add('error', sn, 'service endpoint policies support Azure Storage only');
        if (sep.length && !refs(sn.serviceEndpoints).includes('Storage')) add('warn', sn, 'a service endpoint policy does nothing without the Microsoft.Storage service endpoint');
        if (sn.privateSubnet === false) add('warn', sn, 'uses default outbound access, which is retired for new VNets (31 March 2026). Use NAT Gateway, a public IP, LB outbound rules or a UDR to a firewall.');
        if (sn.privateSubnet !== false && res.some(r => r.type === 'vm' && !r.publicIp) && !sn.natGateway && !get(sn.routeTable)?.routes?.some(r => r.prefix === '0.0.0.0/0')) add('info', sn, 'private subnet with no NAT Gateway or 0.0.0.0/0 UDR: VMs without a public IP cannot reach the internet');
      }
      for (const r of items.filter(r => RESOURCES.includes(r.type))) {
        const sn = get(r.subnet), c = sn && parseCidr(sn.prefix);
        if (!sn) { add('error', r, 'is not in a subnet'); continue; }
        if (!r.ip) { if (r.type !== 'lb' || r.kind === 'Internal') add('error', r, 'has no private IP'); continue; }
        const ipn = ipToInt(r.ip);
        if (ipn === null) { add('error', r, `invalid IP "${r.ip}"`); continue; }
        if (c && !inCidr(ipn, c)) add('error', r, `IP ${r.ip} is outside subnet ${sn.name} ${c.text}`);
        else if (c && ['vnet', 'vpc'].includes(get(sn.parent)?.type) && (ipn - c.net < 4 || ipn === c.net + 2 ** (32 - c.len) - 1)) add('error', r, `${r.ip} is reserved: ${get(sn.parent).type === 'vpc' ? 'AWS' : 'Azure'} keeps the first 4 and the last IP of every subnet`);
        if (get(sn.parent) && SCHEMA[r.type].cloud !== 'any' && SCHEMA[r.type].cloud !== (get(sn.parent).type === 'vpc' ? 'aws' : 'azure') && get(sn.parent).type !== 'onprem') add('error', r, `is a ${SCHEMA[r.type].cloud === 'aws' ? 'AWS' : 'Azure'} resource in a ${get(sn.parent).type === 'vpc' ? 'VPC' : 'VNet'} subnet`);
        const dup = (byTable('resByIp', items.filter(x => RESOURCES.includes(x.type)), x => [x.ip]).get(r.ip) || []).find(o => o !== r && homeOf(o) === homeOf(r));
        if (dup && r.id < dup.id) add('error', r, `IP ${r.ip} is also used by ${dup.name}`);
      }
      for (const nat of of('natGateway')) {
        const vs = new Set(of('subnet').filter(s => s.natGateway === nat.id).map(s => s.parent));
        if (vs.size > 1) add('error', nat, 'a NAT Gateway serves subnets in one VNet only');
        if (!nat.publicIp) add('warn', nat, 'has no public IP, so it does nothing');
      }
      for (const p of of('peering')) {
        const a = get(p.from), b = get(p.to);
        if (!a || !b) { add('error', p, 'needs two VNets'); continue; }
        if (p.useRemoteGateways && (!p.allowGatewayTransit || !gatewaysIn(a).length)) add('error', p, `"use remote gateways" needs ${a.name} to have a gateway and "allow gateway transit"`);
        if (p.useRemoteGateways && gatewaysIn(b).length) add('error', p, `${b.name} has its own gateway; a VNet uses only one gateway`);
      }
      for (const g of of('vpnGateway')) {
        const conns = connectionsOf(g);
        if (g.gatewayType === 'PolicyBased') {
          if (g.sku !== 'Basic') add('error', g, 'policy-based gateways exist only on the Basic SKU');
          if (conns.length > 1) add('error', g, 'policy-based gateways support only 1 S2S tunnel');
          if (g.p2sEnabled || g.bgp || g.activeActive) add('error', g, 'policy-based gateways support no P2S, BGP or active-active');
        }
        if (g.sku === 'Basic' && (g.bgp || (g.p2sEnabled && (String(g.p2sTunnel).includes('OpenVPN') || g.p2sAuth !== 'Certificate')))) add('error', g, 'Basic SKU: no BGP, no OpenVPN, no RADIUS/Entra ID');
        if (g.p2sEnabled) {
          if (g.p2sAuth === 'EntraID' && !String(g.p2sTunnel).includes('OpenVPN')) add('error', g, 'Entra ID authentication needs the OpenVPN tunnel type');
          const pool = parseCidr(g.p2sPool);
          if (!pool) add('error', g, 'P2S address pool is invalid');
          else if (containers.some(c => cidrList(c.addressSpace).some(x => overlaps(x, pool)))) add('error', g, 'P2S address pool overlaps a network');
        }
        if (!g.publicIp) add('warn', g, 'has no public IP');
      }
      for (const c of of('vpnConnection', 'erConnection')) {
        if (get(c.site)?.type === 'vpc' && of('awsVpnConnection').some(a => a.vpc === c.site && a.customer === c.gateway)) continue; // the AWS side reports it once
        const why = connectionDown(c); if (why.length) add('error', c, `down: ${why.join('; ')}`);
      }
      for (const c of of('erConnection')) { const g = get(c.gateway); if (c.fastPath && g?.type === 'erGateway' && !['ErGw3AZ', 'ErGwScale'].includes(g.sku)) add('warn', c, 'FastPath needs ErGw3AZ (Ultra) or ErGwScale; this gateway ignores it'); }
      for (const k of of('erCircuit')) if (k.microsoftPeering && !k.routeFilter) add('warn', k, 'Microsoft peering advertises nothing until you attach a route filter');
      for (const h of of('vwanHub')) {
        const hc = cidrList(h.addressSpace)[0];
        if (hc && hc.len > 24) add('error', h, 'hub address space must be /24 or larger');
        if (hc && h.firewall && hc.len > 22) add('error', h, 'a hub with Azure Firewall needs /22 or larger');
        if (h.sku === 'Basic' && (h.firewall || of('erConnection').some(c => c.gateway === h.id))) add('error', h, 'Basic hubs support S2S VPN only (no ExpressRoute, firewall or VNet transit)');
        if (h.routingIntent !== 'None' && !h.firewall) add('warn', h, 'routing intent needs Azure Firewall (or an NVA) in the hub; it does nothing now');
        if (h.firewall && !h.firewallPolicy) add('warn', h, 'hub firewall has no policy: it denies everything');
      }
      for (const z of of('privateDnsZone')) {
        if (String(z.name).toLowerCase().startsWith('privatelink.') && z.autoRegistration) add('warn', z, 'never use auto-registration on a privatelink.* zone');
        if (!refs(z.links).length) add('warn', z, 'is not linked to any VNet, so nothing resolves it');
      }
      for (const pe of of('privateEndpoint')) {
        if (!pe.dnsZone && get(pe.target)?.type === 'paas') add('warn', pe, 'no DNS zone group: clients will resolve the public IP');
        if (get(pe.target)?.publicNetworkAccess === 'Enabled') add('info', pe, `${get(pe.target).name} still has public access Enabled; consider Disabled`);
      }
      for (const w of of('wafPolicy')) {
        if (w.mode !== 'Prevention') add('warn', w, 'is in Detection mode: it logs attacks but blocks nothing');
        const users = [...of('appgw').filter(g => g.wafPolicy === w.id), ...of('frontDoor').filter(f => f.wafPolicy === w.id)];
        if (!users.length) add('info', w, 'is not attached to an Application Gateway or Front Door');
        for (const u of users) {
          if (u.type === 'appgw' && u.sku !== 'WAF_v2') add('warn', u, 'has a WAF policy but the Standard_v2 SKU ignores it');
          if (u.type === 'frontDoor' && u.sku !== 'Premium' && w.managedRules) add('warn', u, 'managed WAF rule sets need Front Door Premium');
        }
      }
      for (const fw of of('firewall')) {
        const pol = get(fw.policy);
        if (!pol) add('warn', fw, 'has no firewall policy: it denies everything');
        else if (fw.sku !== 'Premium' && pol.idps && pol.idps !== 'Off') add('warn', fw, 'IDPS needs Premium; the setting has no effect');
        if (!fw.publicIp) add('info', fw, 'has no public IP (needed for internet egress and DNAT)');
      }
      for (const rt of of('routeTable')) if ((rt.routes || []).some(r => parseCidr(r.prefix)?.len === 0) && of('subnet').some(s => s.routeTable === rt.id && get(s.nsg))) add('info', rt, 'a 0.0.0.0/0 UDR adds 0.0.0.0/0 to the VirtualNetwork service tag, so AllowVnetInBound/OutBound now match every address');
      for (const rt of of('routeTable')) for (const r of rt.routes || []) {
        if (!parseCidr(r.prefix)) add('error', rt, `route "${r.name}" has an invalid prefix`);
        if (r.nextHopType === 'VirtualAppliance') {
          const t = items.find(i => i.ip === r.nextHopIp && RESOURCES.includes(i.type));
          if (!t) add('error', rt, `route "${r.name}": no resource has next-hop IP ${r.nextHopIp || '(blank)'}`);
          else if (t.type === 'vm' && !t.ipForwarding) add('error', rt, `route "${r.name}": ${t.name} needs IP forwarding on its NIC`);
        }
      }
      for (const lb of of('lb')) {
        if (lb.kind === 'Public' && !lb.publicIp && !lb.gatewayLb) add('error', lb, 'public load balancer has no public IP');
        for (const rule of lb.tier === 'Global' || lb.gatewayLb ? [] : lb.rules || []) {
          const sick = refs(lb.backends).map(get).filter(b => b?.type === 'vm' && !probeOk(b, rule.probePort || rule.backendPort));
          if (sick.length) add('warn', lb, `rule "${rule.name}": probe ${rule.probePort || rule.backendPort} is blocked on ${sick.map(s => s.name).join(', ')} (allow AzureLoadBalancer)`);
        }
      }
      for (const a of of('avnm')) {
        if (!a.deployed) add('warn', a, 'not deployed: none of its configurations take effect');
        if (a.connectivity === 'HubAndSpoke' && !a.hub) add('error', a, 'hub-and-spoke needs a hub VNet');
      }
      for (const fd of of('frontDoor')) if ((fd.origins || []).some(o => o.privateLink) && fd.sku !== 'Premium') add('error', fd, 'Private Link origins need Premium');
      for (const rs of of('routeServer')) for (const p of refs(rs.peers).map(get).filter(Boolean)) if (!p.ipForwarding) add('warn', rs, `peer ${p.name} should be an NVA with IP forwarding`);
      for (const v of of('vnet')) if (!v.ddosProtection && items.some(i => i.publicIp && homeOf(i) === v)) add('info', v, 'has public IPs but no DDoS Network Protection');
      for (const cl of of('p2sClient')) { const g = get(cl.gateway); if (g && g.p2sEnabled && cl.os !== 'Windows' && g.p2sTunnel === 'SSTP') add('warn', cl, 'SSTP is Windows only'); }
      // --- AWS ---
      const FORBIDDEN = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4'].map(parseCidr);
      for (const v of of('vpc')) {
        const cs = cidrList(v.addressSpace);
        if (cs.some(c => c.len < 16 || c.len > 28)) add('error', v, 'VPC CIDR blocks must be /16 to /28');
        if (cs.some(c => FORBIDDEN.some(f => overlaps(c, f)))) add('error', v, 'VPC CIDRs cannot use 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 or 224.0.0.0/4');
        if (cs.length > 5) add('warn', v, 'more than 5 CIDR blocks (default quota)');
        const tables = [get(v.mainRouteTable), ...of('subnet').filter(s => s.parent === v.id).map(s => get(s.awsRouteTable))];
        if (v.vgw && awsConns(v).length && !tables.some(rt => rt?.propagateVgw || (rt?.routes || []).some(r => r.target === 'vgw'))) add('warn', v, 'has VPN connections, but no route table propagates VGW routes or routes to vgw, so no subnet can reach the VPN');
      }
      for (const e of of('ec2')) {
        const n = refs(e.securityGroups).length;
        if (!n) add('error', e, 'has no security group; every ENI needs at least one');
        if (n > 5) add('warn', e, 'has more than 5 security groups (default quota per ENI)');
        if (e.publicIp && homeOf(e)?.type === 'vpc' && !homeOf(e).igw) add('warn', e, 'has a public IP, but its VPC has no internet gateway');
      }
      for (const ng of of('natGw')) {
        const sn = subnetOf(ng);
        if (ng.connectivity === 'Private') continue;
        if (!ng.publicIp) add('error', ng, 'a public NAT gateway needs an Elastic IP');
        if (!sn || awsPick(sn, '8.8.8.8')?.kind !== 'igw') add('error', ng, 'a public NAT gateway must be in a public subnet (route 0.0.0.0/0 to the internet gateway)');
      }
      // Index once: which VPCs use each route table, and which peerings each VPC routes to (keeps validate linear).
      const rtVpcs = new Map(), pcxUse = new Set();
      for (const v of of('vpc')) if (v.mainRouteTable) rtVpcs.set(v.mainRouteTable, new Set([v]));
      for (const s of of('subnet')) {
        const v = get(s.parent);
        if (v?.type !== 'vpc') continue;
        if (s.awsRouteTable) { if (!rtVpcs.has(s.awsRouteTable)) rtVpcs.set(s.awsRouteTable, new Set()); rtVpcs.get(s.awsRouteTable).add(v); }
        for (const r of awsRoutes(s)) if (r.kind === 'pcx') pcxUse.add(`${v.id}|${r.item.id}`);
      }
      for (const rt of of('awsRouteTable')) {
        const vpcs = [...(rtVpcs.get(rt.id) || [])];
        for (const r of rt.routes || []) {
          if (!parseCidr(r.destination)) add('error', rt, `route to "${r.destination}" has an invalid destination`);
          const k = awsTargetKind(r.target);
          for (const v of vpcs) {
            if (k.kind === 'blackhole') add('error', rt, `route ${r.destination}: target "${r.target}" does not exist (blackhole)`);
            if (k.kind === 'igw' && !v.igw) add('error', rt, `route ${r.destination} → igw, but ${v.name} has no internet gateway`);
            if (k.kind === 'vgw' && !v.vgw) add('error', rt, `route ${r.destination} → vgw, but ${v.name} has no virtual private gateway`);
            if (k.kind === 'nat' && homeOf(k.item) !== v) add('error', rt, `NAT gateway ${k.item.name} is not in ${v.name} (no NAT through peering)`);
            if (k.kind === 'pcx' && k.item.from !== v.id && k.item.to !== v.id) add('error', rt, `peering ${k.item.name} does not connect ${v.name}`);
            if (k.kind === 'eni' && k.item.sourceDestCheck !== false) add('error', rt, `${k.item.name} needs its source/destination check off to be a route target`);
          }
        }
      }
      for (const p of of('vpcPeering')) {
        const a = get(p.from), b = get(p.to);
        if (!a || !b) { add('error', p, 'needs two VPCs'); continue; }
        if (a === b) { add('error', p, 'cannot peer a VPC with itself'); continue; }
        for (const [x, y] of [[a, b], [b, a]]) if (!pcxUse.has(`${x.id}|${p.id}`)) add('warn', p, `${x.name} has no route to ${y.name} through this peering; each side must add its own routes`);
      }
      for (const ac of of('awsVpnConnection')) {
        const why = awsVpnDown(ac);
        if (why.length) add('error', ac, `down: ${why.join('; ')}`);
        if (ac.routing === 'Static' && !cidrList(ac.staticRoutes).length) add('warn', ac, 'static routing with no static routes: the VGW learns no customer prefixes');
        const cust = get(ac.customer);
        if (cust?.type === 'vpnGateway' && ac.routing === 'BGP' && !cust.activeActive) add('warn', cust, 'Microsoft requires active-active on the Azure VPN gateway to use BGP with more than one AWS tunnel');
      }
      for (const n of of('nacl')) {
        const rows = n.rules || [];
        const bad = rows.filter(r => !Number.isInteger(Number(r.number)) || Number(r.number) < 1 || Number(r.number) > 32766 || String(r.number).trim() === '');
        if (bad.length) add('error', n, `rule numbers must be 1 to 32766 (found ${bad.map(r => r.number === '' ? 'blank' : r.number).join(', ')})`);
        if (rows.some(r => (r.direction || 'Inbound') === 'Inbound' && r.action === 'Allow') && !rows.some(r => r.direction === 'Outbound' && r.action === 'Allow' && portMatch(r.ports, EPHEMERAL))) add('warn', n, 'allows inbound traffic, but no outbound rule allows ephemeral ports (1024-65535). NACLs are stateless, so replies are dropped.');
      }
      // --- AWS Phase 2 ---
      for (const a of of('tgwAttachment')) {
        const tg = get(a.tgw), t = get(a.target), kind = attKind(a);
        if (!tg || !t) { add('error', a, 'needs a transit gateway and something attached'); continue; }
        if (!get(a.routeTable)) add('warn', a, 'is not associated with a TGW route table: the transit gateway drops traffic from it');
        if (kind === 'VPC') {
          const subs = refs(a.subnets).map(get).filter(Boolean);
          if (!subs.length) add('error', a, 'a VPC attachment needs one subnet per AZ');
          if (subs.some(s => s.parent !== t.id)) add('error', a, `attachment subnets must be in ${t.name}`);
          const azs = subs.map(s => s.az || 'a');
          if (new Set(azs).size !== azs.length) add('error', a, 'only one attachment subnet per AZ');
          const pair = `azcheck:${t.id}|${tg.id}`; // once per VPC and TGW, not once per attachment
          if (!memo.has(pair)) memo.set(pair, 1);
          else continue;
          for (const s of byTable('subByParent', of('subnet'), s => [s.parent]).get(t.id) || []) if (awsRoutes(s).some(r => r.kind === 'tgw' && r.item === tg) && !azs.includes(s.az || 'a')) add('warn', s, `routes to ${tg.name}, but attachment ${a.name} has no subnet in AZ ${s.az || 'a'}`);
        }
        if (kind === 'Peering' && refs(a.propagateTo).length) add('warn', a, 'transit gateway peering supports static routes only; propagation does nothing');
        if (kind === 'DX' && !cidrList(a.allowedPrefixes).length) add('warn', a, 'no allowed prefixes: nothing is advertised to on-prem over the transit VIF');
      }
      for (const T of of('tgwRouteTable')) for (const r of rows(T.routes)) {
        if (!parseCidr(r.destination)) add('error', T, `route "${r.destination}" has an invalid destination`);
        else if (String(r.attachment).trim() !== 'blackhole' && !of('tgwAttachment').some(a => a.name === r.attachment || a.id === r.attachment)) add('error', T, `route ${r.destination}: attachment "${r.attachment}" does not exist (use "blackhole" to drop on purpose)`);
      }
      for (const rt of of('awsRouteTable')) for (const r of rt.routes || []) {
        const k = awsTargetKind(r.target);
        if (k.kind === 'tgw') for (const v of rtVpcs.get(rt.id) || []) if (!of('tgwAttachment').some(a => a.tgw === k.item.id && a.target === v.id)) add('error', rt, `route ${r.destination} → ${k.item.name}, but ${v.name} has no attachment to it`);
      }
      for (const c of of('awsVpnConnection').filter(c => c.gatewayType === 'Transit gateway')) if (!of('tgwAttachment').some(a => a.target === c.id)) add('error', c, 'a transit gateway VPN needs a TGW attachment');
      for (const v of of('dxVif')) {
        const g = get(v.dxGateway);
        if (!g || !get(v.site)) { add('error', v, 'needs an on-prem site and a Direct Connect gateway'); continue; }
        const toTgw = of('tgwAttachment').some(a => a.target === g.id), toVgw = of('dxAssociation').some(a => a.dxGateway === g.id);
        if (v.kind === 'Transit' && !toTgw) add('warn', v, `a transit VIF reaches transit gateways, but ${g.name} has no TGW attachment`);
        if (v.kind !== 'Transit' && !toVgw) add('warn', v, `a private VIF reaches VGWs, but ${g.name} has no VGW association`);
      }
      for (const a of of('dxAssociation')) {
        const v = get(a.vpc);
        if (!v || !get(a.dxGateway)) { add('error', a, 'needs a DX gateway and a VPC'); continue; }
        if (!v.vgw) add('error', a, `${v.name} has no virtual private gateway to associate`);
        if (cidrList(a.allowedPrefixes).length && !dxAdvertisedVpc(a).length) add('warn', a, `no allowed prefix equals or contains a CIDR of ${v.name}, so on-prem does not learn the VPC`);
      }
      for (const g of of('dxGateway')) if (of('dxAssociation').filter(a => a.dxGateway === g.id).length > 1) add('info', g, 'VPCs on the same DX gateway do not reach each other through it');
      for (const e of of('vpceGateway')) {
        const s = get(e.service), v = get(e.vpc);
        if (!s || !v) { add('error', e, 'needs a VPC and a service'); continue; }
        if (!['S3', 'DynamoDB'].includes(s.service)) add('error', e, 'gateway endpoints exist only for S3 and DynamoDB; use an interface endpoint');
        for (const id of refs(e.routeTables)) if (!(rtVpcs.get(id) || new Set()).has(v)) add('error', e, `route table ${get(id)?.name || id} is not used by ${v.name}`);
      }
      for (const e of of('vpceInterface')) {
        if (!get(e.service)) add('error', e, 'has no service');
        const v = homeOf(e);
        if (e.privateDns !== false && v?.type === 'vpc' && (v.enableDnsSupport === false || !v.enableDnsHostnames)) add('warn', e, `private DNS needs enableDnsSupport and enableDnsHostnames on ${v.name}`);
      }
      for (const z of of('privateHostedZone')) {
        if (!refs(z.vpcs).length) add('warn', z, 'is not associated with any VPC, so nothing resolves it');
        for (const v of refs(z.vpcs).map(get).filter(Boolean)) if (v.enableDnsSupport === false || !v.enableDnsHostnames) add('warn', z, `${v.name} needs enableDnsSupport and enableDnsHostnames to use this zone`);
      }
      for (const r of of('r53Rule')) {
        if (!list(r.targetIps).length) add('error', r, 'has no target DNS servers');
        if (!get(r.outbound)) add('error', r, 'has no outbound endpoint');
        if (!refs(r.vpcs).length) add('warn', r, 'is not associated with any VPC');
      }
      const rank = { error: 0, warn: 1, info: 2 };
      return out.sort((a, b) => rank[a.level] - rank[b.level]);
    }

    return { trace, validate, effectiveRoutes, effectiveSecurityRules, ipFlowVerify, nextHop: (subnetId, ip) => { const s = get(subnetId); return s ? pick(routesFor(s), ip) : null; } };
  }

  const api = {
    SCHEMA, sim, createItem, newId, nextFreeIp, nextPublicIp,
    trace: (topo, flow) => sim(topo).trace(flow),
    validate: topo => sim(topo).validate(),
    util: { ipToInt, intToIp, parseCidr, inCidr, overlaps, portMatch, wild, isPrivate },
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.AzEngine = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
