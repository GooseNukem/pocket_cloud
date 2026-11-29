/* Pocket Cloud: export the canvas as one Terraform, Bicep or ARM template.
   Each Azure canvas item becomes resources in the iac.js model (Ref, Param, Expr for ARM and Bicep; Raw and Block for
   Terraform), and the iac.js writers render them, with the same escaping as the builder.
   test/exporter.test.js exports every lab, imports the result again with importer.js and compares the topologies.
   Browser: window.PocketExport. Node: require('./exporter.js'). */
(function (root) {
  'use strict';
  const I = root.PocketIac || require('./iac.js');
  const { Ref, Param, Expr, Raw, Block } = I.model, { armStr, tfLabel, SSH_KEY, SQL_PW, IMAGES } = I.util;
  const NET = '2023-11-01';
  const T = { vnet: 'Microsoft.Network/virtualNetworks', nsg: 'Microsoft.Network/networkSecurityGroups', asg: 'Microsoft.Network/applicationSecurityGroups',
    rt: 'Microsoft.Network/routeTables', nat: 'Microsoft.Network/natGateways', pip: 'Microsoft.Network/publicIPAddresses', nic: 'Microsoft.Network/networkInterfaces',
    vm: 'Microsoft.Compute/virtualMachines', lb: 'Microsoft.Network/loadBalancers', agw: 'Microsoft.Network/applicationGateways', fw: 'Microsoft.Network/azureFirewalls',
    fwp: 'Microsoft.Network/firewallPolicies', wafAgw: 'Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies',
    wafFd: 'Microsoft.Network/FrontDoorWebApplicationFirewallPolicies', bas: 'Microsoft.Network/bastionHosts', vng: 'Microsoft.Network/virtualNetworkGateways',
    lng: 'Microsoft.Network/localNetworkGateways', conn: 'Microsoft.Network/connections', erc: 'Microsoft.Network/expressRouteCircuits', pe: 'Microsoft.Network/privateEndpoints',
    pls: 'Microsoft.Network/privateLinkServices', pdz: 'Microsoft.Network/privateDnsZones', sa: 'Microsoft.Storage/storageAccounts', sql: 'Microsoft.Sql/servers',
    kv: 'Microsoft.KeyVault/vaults', plan: 'Microsoft.Web/serverfarms', site: 'Microsoft.Web/sites', afd: 'Microsoft.Cdn/profiles', tm: 'Microsoft.Network/trafficManagerProfiles',
    vwan: 'Microsoft.Network/virtualWans', hub: 'Microsoft.Network/virtualHubs', dnspr: 'Microsoft.Network/dnsResolvers' };
  const API = { [T.pdz]: '2020-06-01', [T.vm]: '2024-03-01', [T.sa]: '2023-01-01', [T.sql]: '2021-11-01', [T.kv]: '2023-07-01', [T.plan]: '2022-09-01', [T.site]: '2022-09-01',
    [T.afd]: '2023-05-01', [T.tm]: '2022-04-01', [T.dnspr]: '2022-07-01', [T.wafFd]: '2022-05-01' };
  const SE = { Storage: 'Microsoft.Storage', SQL: 'Microsoft.Sql', KeyVault: 'Microsoft.KeyVault', AppService: 'Microsoft.Web' };
  const PE_GROUP = { Storage: 'blob', SQL: 'sqlServer', KeyVault: 'vault', AppService: 'sites' };
  const PROTO = { TCP: 'Tcp', UDP: 'Udp', ICMP: 'Icmp' };
  const IPSEC = { // canvas IPsec policy -> Azure ipsecPolicies entry
    'AES256-SHA256-DH14': ['AES256', 'SHA256', 'AES256', 'SHA256', 'DHGroup14', 'PFS14'],
    'GCMAES256-DH24': ['GCMAES256', 'GCMAES256', 'GCMAES256', 'SHA384', 'DHGroup24', 'PFS24'],
    'AES128-SHA1-DH2': ['AES128', 'SHA1', 'AES128', 'SHA1', 'DHGroup2', 'PFS2'] };
  const BW = { '50 Mbps': 50, '200 Mbps': 200, '1 Gbps': 1000, '10 Gbps': 10000 };
  const own = (o, k) => (typeof k === 'string' && Object.hasOwn(o, k) ? o[k] : undefined); // "constructor" finds nothing
  const list = v => (Array.isArray(v) ? v : String(v ?? '').split(/[\s,]+/)).map(x => String(x).trim()).filter(Boolean);
  const ipRe = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const isIp = s => ipRe.test(s) && s.split('.').every(o => +o <= 255);
  const cidr = s => { const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(String(s ?? '').trim()); return m && isIp(m[1]) && +m[2] <= 32 ? m[0] : null; };
  const ipInt = s => s.split('.').reduce((a, o) => a * 256 + +o, 0);
  const inCidr = (ip, c) => { const [n, l] = c.split('/'); const m = +l === 0 ? 0 : 2 ** 32 - 2 ** (32 - l); return isIp(ip) && Math.floor(ipInt(ip) / 2 ** (32 - l)) === Math.floor(ipInt(n) / 2 ** (32 - l)) && m >= 0; };
  const isHost = s => /^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/.test(s);

  function exportTopology(topo, opts = {}) {
    const items = topo.items || [], byId = new Map(items.map(i => [i.id, i])), of = (...t) => items.filter(i => t.includes(i.type));
    // One template, one location: the one given, else the region of the first VNet. A VNet in another region gets a note.
    const firstRegion = of('vnet', 'vwanHub').map(i => i.region).find(r => typeof r === 'string' && /^[a-z0-9]+$/.test(r));
    const v = { rg: opts.rg || 'rg-pocket-cloud', location: opts.location || firstRegion || 'eastus' }, L = v.location;
    if (!/^[A-Za-z0-9_.()-]{0,89}[A-Za-z0-9_()-]$/.test(v.rg)) throw new Error('the resource group name has 1-90 letters, numbers, _ . ( ) - and does not end with .');
    if (!/^[a-z0-9]{2,40}$/.test(v.location)) throw new Error('the location is an Azure region short name, such as westeurope');
    const arm = [], tf = [], notes = [], seen = new Set(), note = m => { if (!seen.has(m)) { seen.add(m); notes.push(m); } };
    let exported = 0;
    for (const n of of('vnet', 'vwanHub')) if (n.region && n.region !== L) note(`${n.name}: the template uses one location (${L}), so this ${n.type === 'vnet' ? 'VNet' : 'hub'} moves from ${n.region}. Export each region on its own canvas to keep them apart.`);
    // ---------- names, symbols and labels
    const names = new Map(), infos = new Map(), symCount = new Map(), labels = new Map();
    const clean = (s, re, max) => (String(s ?? '').replace(re, '-').replace(/-{2,}/g, '-').replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9_]+$/g, '').slice(0, max) || 'item');
    const rn = s => clean(s, /[^A-Za-z0-9_.-]/g, 80); // rule, route and listener names: letters, numbers, _ . -
    function info(it, type, tfType, suffix = '', rule = { re: /[^A-Za-z0-9_.-]/g, max: 64 }) {
      const k = `${it.id}|${type}|${suffix}`;
      if (infos.has(k)) return infos.get(k);
      const used = names.get(type) || new Set(); names.set(type, used);
      let base = rule.strip ? (String(it.name + suffix).replace(rule.re, '').replace(/^[^A-Za-z]+/, '').slice(0, rule.max) || 'policy')
        : clean(rule.lower ? String(it.name + suffix).toLowerCase() : it.name + suffix, rule.re, rule.max), name = base;
      if (rule.lower) name = base = base.replace(/[^a-z0-9]/g, '').slice(0, rule.max) || 'store';
      for (let n = 2; used.has(name.toLowerCase()); n++) name = `${base}${n}`.slice(-rule.max);
      used.add(name.toLowerCase());
      const prefix = type.split('/').at(-1).replace(/[^A-Za-z]/g, '').slice(0, 12);
      const c = (symCount.get(prefix) || 0) + 1; symCount.set(prefix, c);
      const ls = labels.get(tfType) || new Map(); labels.set(tfType, ls); // label -> next counter
      const base0 = tfLabel(name);
      let label = base0;
      for (let k = (ls.get(base0) || 1); ls.has(label); k++) { label = `${base0}_${k}`; ls.set(base0, k + 1); }
      ls.set(label, ls.get(label) || 1);
      const i = { sym: `${prefix}${c}`, name, label, type, tfType };
      infos.set(k, i);
      return i;
    }
    const ref = i => new Ref(i.sym, i.type, i.expr || i.name);
    const tref = (i, attr = 'id') => new Raw(`${i.tfType}.${i.label}.${attr}`);
    const res = (i, extra) => ({ sym: i.sym, type: i.type, apiVersion: API[i.type] || NET, name: i.expr || i.name, location: L, ...extra });
    const ENV = [['.core.windows.net', 'storage'], ['.database.windows.net', 'sqlServerHostname']]; // suffix -> environment().suffixes key
    const envHost = n => (typeof n === 'string' && zoneName(n)) || n; // host names such as st.blob.core.windows.net: no hard-coded cloud host in Bicep
    const zoneName = n => { // privatelink.blob.core.windows.net -> format('privatelink.blob.{0}', environment().suffixes.storage)
      const e = ENV.find(([sfx]) => n.toLowerCase().endsWith(sfx));
      if (!e) return null;
      const head = n.slice(0, -e[0].length), dot = e[1] === 'storage' ? '.' : '';
      return new Expr(`format('${head.replace(/'/g, "''")}${dot}{0}', environment().suffixes.${e[1]})`, `'${head.replace(/[\'$]/g, '')}${dot}\${environment().suffixes.${e[1]}}'`);
    };
    const add = (armRes, tfBlock) => { if (armRes) arm.push(armRes); if (tfBlock) tf.push(tfBlock); };
    const tfr = (tfType, label, attrs) => ['resource', tfType, label, attrs];
    const tfc = (i, extra) => ({ name: i.name, resource_group_name: v.rg, location: L, ...extra });
    const params = new Map(), tfVars = new Map();
    const param = (name, desc, secure, def = null, tfName = name) => {
      if (!params.has(name)) { params.set(name, new Param(name, desc, secure, def)); tfVars.set(tfName, ['variable', tfName, null, { type: new Raw('string'), sensitive: secure || null, description: desc, default: def }]); }
      return params.get(name);
    };
    const pip = (owner, suffix = '-pip') => {
      const i = info(owner, T.pip, 'azurerm_public_ip', suffix);
      add(res(i, { sku: { name: 'Standard' }, properties: { publicIPAllocationMethod: 'Static' } }), tfr('azurerm_public_ip', i.label, tfc(i, { allocation_method: 'Static', sku: 'Standard' })));
      return i;
    };
    // ---------- VNets and subnets (inline in ARM and Bicep, separate azurerm_subnet resources in Terraform)
    const vnetOf = sn => byId.get(sn?.parent);
    const subnetsOf = vn => of('subnet').filter(s => s.parent === vn.id && cidr(s.prefix));
    const snInfo = sn => info(sn, `${T.vnet}/subnets`, 'azurerm_subnet', '', { re: /[^A-Za-z0-9_.-]/g, max: 80 });
    const exportedVnets = new Set(); // a subnet or peering only counts when its VNet is in the template
    const okSubnet = sn => sn && vnetOf(sn)?.type === 'vnet' && exportedVnets.has(sn.parent) && cidr(sn.prefix);
    function subnetId(sn, r) { // ARM: resourceId + a dependency on the VNet. Bicep: vnet.properties.subnets[i].id
      const vn = vnetOf(sn), vi = info(vn, T.vnet, 'azurerm_virtual_network'), si = snInfo(sn);
      (r.$armDependsOn ||= []).push(ref(vi));
      return new Expr(`resourceId('${T.vnet}/subnets', ${armStr(vi.name)}, ${armStr(si.name)})`, `${vi.sym}.properties.subnets[${subnetsOf(vn).indexOf(sn)}].id`);
    }
    const tfSubnet = sn => tref(snInfo(sn));
    const itemRef = (id, type, tfType, suffix) => { const it = byId.get(id); return it ? info(it, type, tfType, suffix) : null; };
    const nsgI = id => (byId.get(id)?.type === 'nsg' ? itemRef(id, T.nsg, 'azurerm_network_security_group') : null);
    const asgIdx = new Map(); for (const a of of('asg')) for (const k of [a.id, a.name]) if (!asgIdx.has(k)) asgIdx.set(k, a);
    const asgByName = n => asgIdx.get(n);
    const itemIdx = new Map(); for (const it of items) for (const k of [it.id, it.name]) if (typeof k === 'string' && !itemIdx.has(k)) itemIdx.set(k, it);

    for (const vn of of('vnet')) {
      const vi = info(vn, T.vnet, 'azurerm_virtual_network'), space = list(vn.addressSpace).filter(cidr);
      if (!space.length) { note(`${vn.name}: no valid address space, not exported.`); continue; }
      const sns = subnetsOf(vn);
      for (const s of of('subnet').filter(s => s.parent === vn.id && !cidr(s.prefix))) note(`${vn.name}/${s.name}: no valid prefix, not exported.`);
      const props = sn => {
        const p = { addressPrefix: sn.prefix };
        const n = nsgI(sn.nsg), r = byId.get(sn.routeTable)?.type === 'routeTable' && itemRef(sn.routeTable, T.rt, 'azurerm_route_table'), g = byId.get(sn.natGateway)?.type === 'natGateway' && itemRef(sn.natGateway, T.nat, 'azurerm_nat_gateway');
        if (n) p.networkSecurityGroup = { id: ref(n) };
        if (r) p.routeTable = { id: ref(r) };
        if (g) p.natGateway = { id: ref(g) };
        const se = list(sn.serviceEndpoints).map(x => own(SE, x)).filter(Boolean);
        if (se.length) p.serviceEndpoints = se.map(service => ({ service }));
        if (sn.delegation) p.delegations = [{ name: 'delegation', properties: { serviceName: sn.delegation } }];
        p.privateEndpointNetworkPolicies = sn.peNetworkPolicies ? 'Enabled' : 'Disabled';
        p.defaultOutboundAccess = sn.privateSubnet === false;
        return p;
      };
      exportedVnets.add(vn.id);
      add(res(vi, { properties: { addressSpace: { addressPrefixes: space }, subnets: sns.map(sn => ({ name: snInfo(sn).name, properties: props(sn) })) } }),
        tfr('azurerm_virtual_network', vi.label, tfc(vi, { address_space: space })));
      for (const sn of sns) if (list(sn.serviceEndpointPolicy).length) note(`${vn.name}/${sn.name}: the service endpoint policy is not exported.`);
      if (vn.ddosProtection) note(`${vn.name}: the DDoS Network Protection plan is not exported (it is a separate paid plan).`);
      for (const sn of sns) {
        const si = snInfo(sn), p = props(sn);
        tf.push(tfr('azurerm_subnet', si.label, { name: si.name, resource_group_name: v.rg, virtual_network_name: tref(vi, 'name'), address_prefixes: [sn.prefix],
          service_endpoints: p.serviceEndpoints ? p.serviceEndpoints.map(x => x.service) : null, private_endpoint_network_policies: p.privateEndpointNetworkPolicies,
          default_outbound_access_enabled: p.defaultOutboundAccess,
          delegation: sn.delegation ? new Block({ name: 'delegation', service_delegation: new Block({ name: sn.delegation }) }) : null }));
        for (const [key, t, tt, assoc, attr] of [['networkSecurityGroup', T.nsg, 'azurerm_network_security_group', 'azurerm_subnet_network_security_group_association', 'network_security_group_id'],
          ['routeTable', T.rt, 'azurerm_route_table', 'azurerm_subnet_route_table_association', 'route_table_id'], ['natGateway', T.nat, 'azurerm_nat_gateway', 'azurerm_subnet_nat_gateway_association', 'nat_gateway_id']]) {
          if (!p[key]) continue;
          const target = infos.get(`${byId.get(sn[{ networkSecurityGroup: 'nsg', routeTable: 'routeTable', natGateway: 'natGateway' }[key]]).id}|${t}|`);
          tf.push(tfr(assoc, si.label, { subnet_id: tref(si), [attr]: tref(target) }));
        }
      }
      exported++;
    }
    for (const c of of('vpc', 'onprem')) if (c.type === 'vpc') note(`${c.name}: AWS items are not exported (the export writes Azure templates).`);
    // ---------- policies
    for (const a of of('asg')) { const i = info(a, T.asg, 'azurerm_application_security_group'); add(res(i, {}), tfr('azurerm_application_security_group', i.label, tfc(i))); exported++; }
    for (const n of of('nsg')) {
      const i = info(n, T.nsg, 'azurerm_network_security_group');
      const taken = { Inbound: new Set(), Outbound: new Set() };
      const prio = r => { // Azure: 100-4096, unique for each direction
        const dir = r.direction === 'Outbound' ? 'Outbound' : 'Inbound';
        let p = Math.min(4096, Math.max(100, Math.round(+r.priority) || 100));
        while (taken[dir].has(p) && p < 4096) p++;
        if (p !== +r.priority) note(`${n.name}: rule ${r.name} gets priority ${p}, because Azure needs 100-4096 and a different priority for each ${dir.toLowerCase()} rule.`);
        taken[dir].add(p);
        return p;
      };
      const rules = (Array.isArray(n.rules) ? n.rules : []).filter(r => r && r.name).map(r => ({ ...r, priority: prio(r) })).map(r => {
        const addr = s => { const l = list(s || '*'), asgs = l.map(asgByName).filter(Boolean); return asgs.length ? { asgs: asgs.map(a => info(a, T.asg, 'azurerm_application_security_group')) } : l.length > 1 ? { many: l } : { one: l[0] }; };
        const src = addr(r.source), dst = addr(r.destination), ports = list(r.ports || '*');
        return { r, src, dst, ports, proto: own(PROTO, String(r.protocol).toUpperCase()) || '*' };
      });
      const armRule = ({ r, src, dst, ports, proto }) => ({ name: rn(r.name), properties: { priority: r.priority, direction: r.direction || 'Inbound', access: r.access || 'Allow', protocol: proto,
        sourcePortRange: '*', ...(ports.length > 1 ? { destinationPortRanges: ports } : { destinationPortRange: ports[0] || '*' }),
        ...(src.asgs ? { sourceApplicationSecurityGroups: src.asgs.map(a => ({ id: ref(a) })) } : src.many ? { sourceAddressPrefixes: src.many } : { sourceAddressPrefix: src.one }),
        ...(dst.asgs ? { destinationApplicationSecurityGroups: dst.asgs.map(a => ({ id: ref(a) })) } : dst.many ? { destinationAddressPrefixes: dst.many } : { destinationAddressPrefix: dst.one }) } });
      const tfRule = ({ r, src, dst, ports, proto }) => new Block({ name: rn(r.name), priority: r.priority, direction: r.direction || 'Inbound', access: r.access || 'Allow', protocol: proto,
        source_port_range: '*', ...(ports.length > 1 ? { destination_port_ranges: ports } : { destination_port_range: ports[0] || '*' }),
        ...(src.asgs ? { source_application_security_group_ids: src.asgs.map(a => tref(a)) } : src.many ? { source_address_prefixes: src.many } : { source_address_prefix: src.one }),
        ...(dst.asgs ? { destination_application_security_group_ids: dst.asgs.map(a => tref(a)) } : dst.many ? { destination_address_prefixes: dst.many } : { destination_address_prefix: dst.one }) });
      add(res(i, { properties: { securityRules: rules.map(armRule) } }), tfr('azurerm_network_security_group', i.label, tfc(i, { security_rule: rules.length ? rules.map(tfRule) : null })));
      exported++;
    }
    for (const t of of('routeTable')) {
      const i = info(t, T.rt, 'azurerm_route_table'), routes = (Array.isArray(t.routes) ? t.routes : []).filter(r => r && r.name && cidr(r.prefix)).filter(r => {
        if (r.nextHopType !== 'VirtualAppliance' || isIp(r.nextHopIp)) return true;
        note(`${t.name}: route ${r.name} is not exported: a VirtualAppliance route needs a valid next hop IP.`);
        return false;
      });
      const hop = r => (r.nextHopType === 'VirtualNetwork' ? 'VnetLocal' : r.nextHopType || 'None'), ip = r => (hop(r) === 'VirtualAppliance' && isIp(r.nextHopIp) ? r.nextHopIp : null);
      add(res(i, { properties: { disableBgpRoutePropagation: t.propagateGatewayRoutes === false, routes: routes.map(r => ({ name: rn(r.name), properties: { addressPrefix: r.prefix, nextHopType: hop(r), nextHopIpAddress: ip(r) } })) } }),
        tfr('azurerm_route_table', i.label, tfc(i, { bgp_route_propagation_enabled: t.propagateGatewayRoutes !== false,
          route: routes.length ? routes.map(r => new Block({ name: rn(r.name), address_prefix: r.prefix, next_hop_type: hop(r), next_hop_in_ip_address: ip(r) })) : null })));
      exported++;
    }
    for (const n of of('natGateway')) {
      const i = info(n, T.nat, 'azurerm_nat_gateway'), p = pip(n);
      add(res(i, { sku: { name: 'Standard' }, properties: { publicIpAddresses: [{ id: ref(p) }] } }), tfr('azurerm_nat_gateway', i.label, tfc(i, { sku_name: 'Standard' })));
      tf.push(tfr('azurerm_nat_gateway_public_ip_association', i.label, { nat_gateway_id: tref(i), public_ip_address_id: tref(p) }));
      exported++;
    }
    for (const z of of('privateDnsZone')) {
      const i = info(z, T.pdz, 'azurerm_private_dns_zone', '', { re: /[^A-Za-z0-9.-]/g, max: 253 });
      i.expr = zoneName(i.name);
      add({ ...res(i, {}), location: 'global' }, tfr('azurerm_private_dns_zone', i.label, { name: i.name, resource_group_name: v.rg }));
      for (const vnId of list(z.links)) {
        const vn = byId.get(vnId);
        if (!exportedVnets.has(vn?.id)) continue;
        const vi = info(vn, T.vnet, 'azurerm_virtual_network'), li = info({ id: `${z.id}>${vn.id}`, name: `link-${vi.name}` }, `${T.pdz}/virtualNetworkLinks`, 'azurerm_private_dns_zone_virtual_network_link');
        add({ sym: li.sym, type: li.type, apiVersion: API[T.pdz], name: li.name, parent: ref(i), location: 'global', properties: { virtualNetwork: { id: ref(vi) }, registrationEnabled: !!z.autoRegistration } },
          tfr('azurerm_private_dns_zone_virtual_network_link', li.label, { name: li.name, resource_group_name: v.rg, private_dns_zone_name: tref(i, 'name'), virtual_network_id: tref(vi), registration_enabled: !!z.autoRegistration }));
      }
      for (const r of (Array.isArray(z.records) ? z.records : []).filter(r => r && r.name && isIp(r.ip))) {
        const ri = info({ id: `${z.id}>${r.name}`, name: r.name }, `${T.pdz}/A`, 'azurerm_private_dns_a_record', '', { re: /[^A-Za-z0-9@_*.-]/g, max: 63 });
        const rec = r.name === '@' ? '@' : ri.name; // @ is the zone apex
        add({ sym: ri.sym, type: ri.type, apiVersion: API[T.pdz], name: rec, parent: ref(i), properties: { ttl: 3600, aRecords: [{ ipv4Address: r.ip }] } },
          tfr('azurerm_private_dns_a_record', ri.label, { name: rec, zone_name: tref(i, 'name'), resource_group_name: v.rg, ttl: 3600, records: [r.ip] }));
      }
      exported++;
    }
    // ---------- WAF and firewall policies
    const fdWafs = new Set(of('frontDoor').map(f => f.wafPolicy).filter(Boolean));
    for (const w of of('wafPolicy')) {
      const fd = fdWafs.has(w.id), fdSku = of('frontDoor').find(f => f.wafPolicy === w.id)?.sku === 'Standard' ? 'Standard' : 'Premium';
      const i = info(w, fd ? T.wafFd : T.wafAgw, fd ? 'azurerm_cdn_frontdoor_firewall_policy' : 'azurerm_web_application_firewall_policy', '', fd ? { re: /[^A-Za-z0-9]/g, max: 128, strip: true } : undefined);
      const mode = w.mode === 'Prevention' ? 'Prevention' : 'Detection', rows = (Array.isArray(w.customRules) ? w.customRules : []).filter(r => r && r.name && r.value);
      const match = r => (r.matchVariable === 'RemoteAddr' ? { variable: 'RemoteAddr', op: 'IPMatch' } : r.matchVariable === 'Host' ? { variable: 'RequestHeaders', selector: 'Host', op: 'Contains' } : { variable: 'RequestUri', op: 'Contains' });
      const name = r => String(r.name).replace(/[^A-Za-z0-9]/g, '') || 'rule';
      const mvals = r => (r.matchVariable === 'RemoteAddr' ? list(r.value) : String(r.value).split(',').map(x => x.trim()).filter(Boolean)); // URI and host values can have spaces
      if (fd) {
        add({ ...res(i, {}), location: 'Global', sku: { name: `${fdSku}_AzureFrontDoor` }, properties: { policySettings: { enabledState: 'Enabled', mode },
          managedRules: { managedRuleSets: w.managedRules && fdSku === 'Premium' ? [{ ruleSetType: 'Microsoft_DefaultRuleSet', ruleSetVersion: '2.1', ruleSetAction: 'Block' }] : [] },
          customRules: { rules: rows.map(r => { const m = match(r); return { name: name(r), priority: +r.priority || 100, enabledState: 'Enabled', ruleType: 'MatchRule', action: r.action || 'Block',
            matchConditions: [{ matchVariable: m.variable, selector: m.selector || null, operator: m.op, matchValue: mvals(r) }] }; }) } } },
        tfr('azurerm_cdn_frontdoor_firewall_policy', i.label, { name: i.name, resource_group_name: v.rg, sku_name: `${fdSku}_AzureFrontDoor`, mode,
          managed_rule: w.managedRules && fdSku === 'Premium' ? new Block({ type: 'Microsoft_DefaultRuleSet', version: '2.1', action: 'Block' }) : null,
          custom_rule: rows.length ? rows.map(r => { const m = match(r); return new Block({ name: name(r), priority: +r.priority || 100, type: 'MatchRule', action: r.action || 'Block',
            match_condition: new Block({ match_variable: m.variable, selector: m.selector || null, operator: m.op, match_values: mvals(r) }) }); }) : null }));
        if (w.managedRules && fdSku === 'Standard') note(`${w.name}: managed WAF rules need Front Door Premium, so they are not exported.`);
      } else {
        if (!w.managedRules) note(`${w.name}: an Application Gateway WAF policy needs a managed rule set, so OWASP 3.2 is exported.`);
        add(res(i, { properties: { policySettings: { state: 'Enabled', mode }, managedRules: { managedRuleSets: [{ ruleSetType: 'OWASP', ruleSetVersion: '3.2' }] },
          customRules: rows.map(r => { const m = match(r); return { name: name(r), priority: +r.priority || 100, ruleType: 'MatchRule', action: r.action || 'Block',
            matchConditions: [{ matchVariables: [{ variableName: m.variable, selector: m.selector || null }], operator: m.op, matchValues: mvals(r) }] }; }) } }),
        tfr('azurerm_web_application_firewall_policy', i.label, tfc(i, { policy_settings: new Block({ enabled: true, mode }),
          managed_rules: new Block({ managed_rule_set: new Block({ type: 'OWASP', version: '3.2' }) }),
          custom_rules: rows.length ? rows.map(r => { const m = match(r); return new Block({ name: name(r), priority: +r.priority || 100, rule_type: 'MatchRule', action: r.action || 'Block',
            match_conditions: new Block({ match_variables: new Block({ variable_name: m.variable, selector: m.selector || null }), operator: m.op, match_values: mvals(r) }) }); }) : null })));
      }
      exported++;
    }
    const fwOfPolicy = p => of('firewall').find(f => f.policy === p.id);
    const premium = p => p.idps !== 'Off' || of('firewall').some(f => f.policy === p.id && f.sku === 'Premium') || of('vwanHub').some(h => h.firewallPolicy === p.id && h.firewallSku === 'Premium');
    for (const p of of('firewallPolicy')) {
      const i = info(p, T.fwp, 'azurerm_firewall_policy'), tier = premium(p) ? 'Premium' : 'Standard', par = byId.get(p.parent)?.type === 'firewallPolicy' ? info(byId.get(p.parent), T.fwp, 'azurerm_firewall_policy') : null;
      add(res(i, { properties: { sku: { tier }, basePolicy: par ? { id: ref(par) } : null, threatIntelMode: p.threatIntel || 'Alert', intrusionDetection: tier === 'Premium' && p.idps && p.idps !== 'Off' ? { mode: p.idps } : null } }),
        tfr('azurerm_firewall_policy', i.label, tfc(i, { sku: tier, base_policy_id: par ? tref(par) : null, threat_intelligence_mode: p.threatIntel || 'Alert',
          intrusion_detection: tier === 'Premium' && p.idps && p.idps !== 'Off' ? new Block({ mode: p.idps }) : null })));
      // One rule collection group. Rules with the same kind, priority and action share a collection; Azure needs unique collection priorities.
      const cols = [], used = new Set();
      const col = (kind, pri, action) => {
        let c = cols.find(x => x.kind === kind && x.wanted === pri && x.action === action);
        if (c) return c;
        let n = Math.min(65000, Math.max(100, +pri || 100));
        while (used.has(n)) n++;
        if (n !== +pri) note(`${p.name}: a ${kind} rule collection moved to priority ${n}, because Azure needs a different priority for each collection.`);
        used.add(n);
        c = { kind, wanted: pri, action, priority: n, rules: [] }; cols.push(c);
        return c;
      };
      const fw = fwOfPolicy(p), fwPip = fw && fw.publicIp ? info(fw, T.pip, 'azurerm_public_ip', '-pip') : null;
      for (const r of (Array.isArray(p.dnatRules) ? p.dnatRules : []).filter(r => r && r.name)) {
        if (!fwPip) { note(`${p.name}: DNAT rule ${r.name} is not exported: no firewall with a public IP uses this policy.`); continue; }
        col('nat', r.priority, 'DNAT').rules.push({ arm: { ruleType: 'NatRule', name: rn(r.name), ipProtocols: [r.protocol === 'UDP' ? 'UDP' : 'TCP'], sourceAddresses: list(r.source || '*'),
          destinationAddresses: [new Expr(`reference(resourceId('${T.pip}', ${armStr(fwPip.name)}), '${NET}').ipAddress`, `${fwPip.sym}.properties.ipAddress`)],
          destinationPorts: [String(r.port)], translatedAddress: r.translatedAddress, translatedPort: String(r.translatedPort) },
        tf: { name: rn(r.name), protocols: [r.protocol === 'UDP' ? 'UDP' : 'TCP'], source_addresses: list(r.source || '*'), destination_address: tref(fwPip, 'ip_address'), destination_ports: [String(r.port)],
          translated_address: r.translatedAddress, translated_port: +r.translatedPort } });
      }
      for (const r of (Array.isArray(p.networkRules) ? p.networkRules : []).filter(r => r && r.name)) {
        const dst = list(r.destination || '*'), fq = dst.filter(isHost), ad = dst.filter(d => !isHost(d)), proto = r.protocol === '*' || !r.protocol ? 'Any' : r.protocol;
        col('network', r.priority, r.action === 'Deny' ? 'Deny' : 'Allow').rules.push({ arm: { ruleType: 'NetworkRule', name: rn(r.name), ipProtocols: [proto], sourceAddresses: list(r.source || '*'),
          destinationAddresses: ad.length ? ad : null, destinationFqdns: fq.length ? fq : null, destinationPorts: list(r.ports || '*') },
        tf: { name: rn(r.name), protocols: [proto], source_addresses: list(r.source || '*'), destination_addresses: ad.length ? ad : null, destination_fqdns: fq.length ? fq : null, destination_ports: list(r.ports || '*') } });
      }
      for (const r of (Array.isArray(p.appRules) ? p.appRules : []).filter(r => r && r.name)) {
        const protos = list(r.protocols || 'Http:80,Https:443').map(x => x.split(':')).filter(([t, port]) => /^(Http|Https|Mssql)$/i.test(t) && +port > 0)
          .map(([t, port]) => ({ protocolType: t[0].toUpperCase() + t.slice(1).toLowerCase(), port: +port }));
        col('application', r.priority, r.action === 'Deny' ? 'Deny' : 'Allow').rules.push({ arm: { ruleType: 'ApplicationRule', name: rn(r.name), sourceAddresses: list(r.source || '*'), targetFqdns: list(r.fqdns), protocols: protos },
          tf: { name: rn(r.name), source_addresses: list(r.source || '*'), destination_fqdns: list(r.fqdns), protocols: protos.map(x => new Block({ type: x.protocolType, port: x.port })) } });
      }
      if (cols.length) {
        const gi = info({ id: `${p.id}>rcg`, name: 'canvas-rules' }, `${T.fwp}/ruleCollectionGroups`, 'azurerm_firewall_policy_rule_collection_group');
        add({ sym: gi.sym, type: gi.type, apiVersion: NET, name: gi.name, parent: ref(i), $armDependsOn: fwPip ? [ref(fwPip)] : undefined, properties: { priority: 100, ruleCollections: cols.map(c => ({
          ruleCollectionType: c.kind === 'nat' ? 'FirewallPolicyNatRuleCollection' : 'FirewallPolicyFilterRuleCollection', name: `${c.kind}-${c.priority}`, priority: c.priority,
          action: { type: c.action }, rules: c.rules.map(x => x.arm) })) } },
        tfr('azurerm_firewall_policy_rule_collection_group', gi.label, { name: gi.name, firewall_policy_id: tref(i), priority: 100,
          ...Object.fromEntries([['nat', 'nat_rule_collection'], ['network', 'network_rule_collection'], ['application', 'application_rule_collection']].map(([k, key]) => {
            const cs = cols.filter(c => c.kind === k);
            return [key, cs.length ? cs.map(c => new Block({ name: `${c.kind}-${c.priority}`, priority: c.priority, action: c.action === 'DNAT' ? 'Dnat' : c.action, rule: c.rules.map(x => new Block(x.tf)) })) : null];
          })) }));
      }
      exported++;
    }
    // ---------- PaaS services (needed before private endpoints and Front Door)
    for (const p of of('paas')) {
      const kind = p.kind, access = p.publicNetworkAccess || 'Enabled', open = access !== 'Disabled';
      if (kind === 'Storage') {
        const i = info(p, T.sa, 'azurerm_storage_account', '', { re: /[^a-z0-9]/g, max: 24, lower: true });
        const sn = list(p.allowedSubnets).map(id => byId.get(id)).filter(okSubnet), ips = list(p.allowedIps).filter(x => isIp(x) || cidr(x));
        const acl = access === 'SelectedNetworks' ? { defaultAction: 'Deny', bypass: 'AzureServices', virtualNetworkRules: [], ipRules: ips.map(value => ({ value, action: 'Allow' })) } : null;
        const r = res(i, { sku: { name: 'Standard_LRS' }, kind: 'StorageV2', properties: { minimumTlsVersion: 'TLS1_2', supportsHttpsTrafficOnly: true, allowBlobPublicAccess: false, publicNetworkAccess: open ? 'Enabled' : 'Disabled', networkAcls: acl } });
        if (acl) acl.virtualNetworkRules = sn.map(s => ({ id: subnetId(s, r), action: 'Allow' }));
        add(r, tfr('azurerm_storage_account', i.label, tfc(i, { account_tier: 'Standard', account_replication_type: 'LRS', min_tls_version: 'TLS1_2', https_traffic_only_enabled: true,
          allow_nested_items_to_be_public: false, public_network_access_enabled: open,
          network_rules: acl ? new Block({ default_action: 'Deny', bypass: ['AzureServices'], ip_rules: ips.length ? ips : null, virtual_network_subnet_ids: sn.length ? sn.map(tfSubnet) : null }) : null })));
        if (i.name !== p.name) note(`${p.name}: a storage account name has 3-24 lowercase letters and numbers, so it is exported as ${i.name}.`);
      } else if (kind === 'SQL') {
        const i = info(p, T.sql, 'azurerm_mssql_server', '', { re: /[^a-z0-9-]/g, max: 63, lower: false });
        const pw = param('sqlAdminPassword', SQL_PW.description, true, null, 'sql_admin_password');
        add(res(i, { properties: { administratorLogin: 'sqladmin', administratorLoginPassword: pw, version: '12.0', minimalTlsVersion: '1.2', publicNetworkAccess: open ? 'Enabled' : 'Disabled' } }),
          tfr('azurerm_mssql_server', i.label, tfc(i, { version: '12.0', administrator_login: 'sqladmin', administrator_login_password: new Raw('var.sql_admin_password'), minimum_tls_version: '1.2', public_network_access_enabled: open })));
        if (access === 'SelectedNetworks') note(`${p.name}: SQL virtual network rules are not exported. The server allows public access; add the rules after deployment.`);
      } else if (kind === 'KeyVault') {
        const i = info(p, T.kv, 'azurerm_key_vault', '', { re: /[^A-Za-z0-9-]/g, max: 24 });
        add(res(i, { properties: { tenantId: new Expr('subscription().tenantId', 'subscription().tenantId'), sku: { family: 'A', name: 'standard' }, enableRbacAuthorization: true, enableSoftDelete: true,
          softDeleteRetentionInDays: 90, publicNetworkAccess: open ? 'Enabled' : 'Disabled', networkAcls: access === 'SelectedNetworks' ? { defaultAction: 'Deny', bypass: 'AzureServices' } : null } }),
        tfr('azurerm_key_vault', i.label, tfc(i, { tenant_id: new Raw('data.azurerm_client_config.current.tenant_id'), sku_name: 'standard', rbac_authorization_enabled: true, soft_delete_retention_days: 90,
          public_network_access_enabled: open })));
        if (!tf.some(b => b[0] === 'data' && b[1] === 'azurerm_client_config')) tf.unshift(['data', 'azurerm_client_config', 'current', {}]);
      } else if (kind === 'AppService') {
        const pi = info(p, T.plan, 'azurerm_service_plan', '-plan'), i = info(p, T.site, 'azurerm_linux_web_app', '', { re: /[^A-Za-z0-9-]/g, max: 60 });
        add(res(pi, { sku: { name: 'B1' }, kind: 'linux', properties: { reserved: true } }), tfr('azurerm_service_plan', pi.label, tfc(pi, { os_type: 'Linux', sku_name: 'B1' })));
        add(res(i, { kind: 'app,linux', properties: { serverFarmId: ref(pi), httpsOnly: true, publicNetworkAccess: open ? 'Enabled' : 'Disabled', siteConfig: { minTlsVersion: '1.2', ftpsState: 'Disabled' } } }),
          tfr('azurerm_linux_web_app', i.label, tfc(i, { service_plan_id: tref(pi), https_only: true, public_network_access_enabled: open, site_config: new Block({ minimum_tls_version: '1.2', ftps_state: 'Disabled' }) })));
      } else { note(`${p.name}: PaaS kind ${kind} is not exported.`); continue; }
      exported++;
    }
    const paasInfo = p => (p?.type !== 'paas' ? null : p.kind === 'Storage' ? info(p, T.sa, 'azurerm_storage_account', '', { re: /[^a-z0-9]/g, max: 24, lower: true })
      : p.kind === 'SQL' ? info(p, T.sql, 'azurerm_mssql_server', '', { re: /[^a-z0-9-]/g, max: 63 }) : p.kind === 'KeyVault' ? info(p, T.kv, 'azurerm_key_vault', '', { re: /[^A-Za-z0-9-]/g, max: 24 })
        : p.kind === 'AppService' ? info(p, T.site, 'azurerm_linux_web_app', '', { re: /[^A-Za-z0-9-]/g, max: 60 }) : null);
    // ---------- resources in subnets
    const outside = {}; // on-premises and AWS resources: counted in the summary note
    const inSubnet = (it, what) => {
      const sn = byId.get(it.subnet);
      if (okSubnet(sn)) return sn;
      if (sn && vnetOf(sn) && vnetOf(sn).type !== 'vnet') { outside[it.type] = (outside[it.type] || 0) + 1; return null; }
      note(`${it.name} (${what}): its subnet is not an exported Azure subnet, so it is not exported.`);
      return null;
    };
    const staticIp = (it, sn) => {
      if (!isIp(it.ip) || !inCidr(it.ip, sn.prefix)) return null;
      const [net, len] = sn.prefix.split('/'), off = ipInt(it.ip) - ipInt(net), size = 2 ** (32 - +len);
      return off >= 4 && off < size - 1 ? it.ip : null; // Azure reserves the first 4 addresses and the last one
    };
    const vmNic = new Map();
    for (const m of of('vm')) {
      const sn = inSubnet(m, 'VM');
      if (!sn) continue;
      const ni = info(m, T.nic, 'azurerm_network_interface', '-nic'), mi = info(m, T.vm, 'azurerm_linux_virtual_machine', '', { re: /[^A-Za-z0-9.-]/g, max: 64 });
      const p = m.publicIp ? pip(m) : null, nsg = nsgI(m.nsg), ip = staticIp(m, sn), asgs = list(m.asgs).map(id => byId.get(id)).filter(a => a?.type === 'asg').map(a => info(a, T.asg, 'azurerm_application_security_group'));
      const user = param('adminUsername', 'Admin username of the VMs', false, 'azureuser', 'admin_username'), key = param(SSH_KEY.name, SSH_KEY.description, false, null, 'admin_ssh_public_key');
      const nic = res(ni, { properties: { enableIPForwarding: !!m.ipForwarding, networkSecurityGroup: nsg ? { id: ref(nsg) } : null, ipConfigurations: [{ name: 'ipconfig1', properties: {
        privateIPAllocationMethod: ip ? 'Static' : 'Dynamic', privateIPAddress: ip, publicIPAddress: p ? { id: ref(p) } : null,
        applicationSecurityGroups: asgs.length ? asgs.map(a => ({ id: ref(a) })) : null } }] } });
      nic.properties.ipConfigurations[0].properties.subnet = { id: subnetId(sn, nic) };
      const [pub, offer, sku] = IMAGES['Ubuntu 24.04 LTS'];
      add(nic, tfr('azurerm_network_interface', ni.label, tfc(ni, { ip_forwarding_enabled: !!m.ipForwarding, ip_configuration: new Block({ name: 'ipconfig1', subnet_id: tfSubnet(sn),
        private_ip_address_allocation: ip ? 'Static' : 'Dynamic', private_ip_address: ip, public_ip_address_id: p ? tref(p) : null }) })));
      if (nsg) tf.push(tfr('azurerm_network_interface_security_group_association', ni.label, { network_interface_id: tref(ni), network_security_group_id: tref(nsg) }));
      asgs.forEach((a, k) => tf.push(tfr('azurerm_network_interface_application_security_group_association', `${ni.label}_${k + 1}`, { network_interface_id: tref(ni), application_security_group_id: tref(a) })));
      add(res(mi, { properties: { hardwareProfile: { vmSize: 'Standard_B2s' }, osProfile: { computerName: mi.name.slice(0, 15).replace(/[^A-Za-z0-9-]/g, '') || 'vm', adminUsername: user,
        linuxConfiguration: { disablePasswordAuthentication: true, ssh: { publicKeys: [{ keyData: key, path: new Expr("format('/home/{0}/.ssh/authorized_keys', parameters('adminUsername'))", "'/home/${adminUsername}/.ssh/authorized_keys'") }] } } },
        storageProfile: { imageReference: { publisher: pub, offer, sku, version: 'latest' }, osDisk: { createOption: 'FromImage', managedDisk: { storageAccountType: 'StandardSSD_LRS' } } },
        networkProfile: { networkInterfaces: [{ id: ref(ni) }] } } }),
      tfr('azurerm_linux_virtual_machine', mi.label, tfc(mi, { size: 'Standard_B2s', admin_username: new Raw('var.admin_username'), network_interface_ids: [tref(ni)], disable_password_authentication: true,
        admin_ssh_key: new Block({ username: new Raw('var.admin_username'), public_key: new Raw('var.admin_ssh_public_key') }), os_disk: new Block({ caching: 'ReadWrite', storage_account_type: 'StandardSSD_LRS' }),
        source_image_reference: new Block({ publisher: pub, offer, sku, version: 'latest' }) })));
      vmNic.set(m.id, ni);
      exported++;
    }
    const lbChild = (i, kind, name) => new Ref(kind, `${T.lb}/${kind}`, `${i.name}/${name}`, true);
    for (const b of of('lb')) {
      if (b.gatewayLb || b.chain || b.tier === 'Global') { note(`${b.name}: Gateway and Global load balancers are not exported.`); continue; }
      const internal = b.kind === 'Internal', sn = internal ? inSubnet(b, 'load balancer') : byId.get(b.subnet);
      if (internal && !sn) continue;
      const i = info(b, T.lb, 'azurerm_lb'), p = internal ? null : pip(b), backs = list(b.backends).map(id => byId.get(id)).filter(x => x?.type === 'vm' && isIp(x.ip) && okSubnet(byId.get(x.subnet)));
      const rules = (Array.isArray(b.rules) ? b.rules : []).filter(r => r && r.name && +r.frontendPort > 0 && +r.backendPort > 0), probes = [...new Set(rules.map(r => +r.probePort || +r.backendPort))];
      const r = res(i, { sku: { name: 'Standard' }, properties: {} });
      const ip = internal ? staticIp(b, sn) : null;
      r.properties = {
        frontendIPConfigurations: [{ name: 'frontend', properties: internal ? { subnet: { id: subnetId(sn, r) }, privateIPAllocationMethod: ip ? 'Static' : 'Dynamic', privateIPAddress: ip } : { publicIPAddress: { id: ref(p) } } }],
        backendAddressPools: [{ name: 'backend', properties: backs.length ? { loadBalancerBackendAddresses: backs.map((m, k) => ({ name: `addr${k + 1}`,
          properties: { ipAddress: m.ip, virtualNetwork: { id: ref(info(vnetOf(byId.get(m.subnet)), T.vnet, 'azurerm_virtual_network')) } } })) } : null }],
        probes: probes.map(port => ({ name: `probe-${port}`, properties: { protocol: 'Tcp', port, intervalInSeconds: 5, numberOfProbes: 2 } })),
        loadBalancingRules: rules.map(x => ({ name: rn(x.name), properties: { frontendIPConfiguration: { id: lbChild(i, 'frontendIPConfigurations', 'frontend') }, backendAddressPool: { id: lbChild(i, 'backendAddressPools', 'backend') },
          probe: { id: lbChild(i, 'probes', `probe-${+x.probePort || +x.backendPort}`) }, protocol: x.protocol === 'UDP' ? 'Udp' : 'Tcp', frontendPort: +x.frontendPort, backendPort: +x.backendPort,
          enableFloatingIP: false, idleTimeoutInMinutes: 4, disableOutboundSnat: !internal && !!b.outboundRule } })),
        outboundRules: !internal && b.outboundRule ? [{ name: 'outbound', properties: { frontendIPConfigurations: [{ id: lbChild(i, 'frontendIPConfigurations', 'frontend') }],
          backendAddressPool: { id: lbChild(i, 'backendAddressPools', 'backend') }, protocol: 'All' } }] : null,
      };
      for (const m of backs) (r.$armDependsOn ||= []).push(ref(info(vnetOf(byId.get(m.subnet)), T.vnet, 'azurerm_virtual_network')));
      add(r, tfr('azurerm_lb', i.label, tfc(i, { sku: 'Standard', frontend_ip_configuration: new Block(internal
        ? { name: 'frontend', subnet_id: tfSubnet(sn), private_ip_address_allocation: ip ? 'Static' : 'Dynamic', private_ip_address: ip } : { name: 'frontend', public_ip_address_id: tref(p) }) })));
      const pool = info({ id: `${b.id}>pool`, name: 'backend' }, `${T.lb}/backendAddressPools`, 'azurerm_lb_backend_address_pool');
      tf.push(tfr('azurerm_lb_backend_address_pool', pool.label, { name: 'backend', loadbalancer_id: tref(i) }));
      backs.forEach((m, k) => tf.push(tfr('azurerm_lb_backend_address_pool_address', `${pool.label}_${k + 1}`, { name: `addr${k + 1}`, backend_address_pool_id: tref(pool),
        virtual_network_id: tref(info(vnetOf(byId.get(m.subnet)), T.vnet, 'azurerm_virtual_network')), ip_address: m.ip })));
      const probeI = port => info({ id: `${b.id}>probe${port}`, name: `probe-${port}` }, `${T.lb}/probes`, 'azurerm_lb_probe');
      for (const port of probes) tf.push(tfr('azurerm_lb_probe', probeI(port).label, { name: `probe-${port}`, loadbalancer_id: tref(i), protocol: 'Tcp', port }));
      rules.forEach(x => { const ri = info({ id: `${b.id}>rule>${x.name}`, name: x.name }, `${T.lb}/loadBalancingRules`, 'azurerm_lb_rule');
        tf.push(tfr('azurerm_lb_rule', ri.label, { name: rn(x.name), loadbalancer_id: tref(i), protocol: x.protocol === 'UDP' ? 'Udp' : 'Tcp', frontend_port: +x.frontendPort, backend_port: +x.backendPort,
          frontend_ip_configuration_name: 'frontend', backend_address_pool_ids: [tref(pool)], probe_id: tref(probeI(+x.probePort || +x.backendPort)), disable_outbound_snat: !internal && !!b.outboundRule })); });
      if (!internal && b.outboundRule) tf.push(tfr('azurerm_lb_outbound_rule', i.label, { name: 'outbound', loadbalancer_id: tref(i), protocol: 'All', backend_address_pool_id: tref(pool),
        frontend_ip_configuration: new Block({ name: 'frontend' }) }));
      if (!internal && !backs.length) note(`${b.name}: a public load balancer with no backend VMs is exported, but the canvas cannot place it after an import.`);
      exported++;
    }
    for (const r0 of of('firewall')) {
      const sn = inSubnet(r0, 'Azure Firewall');
      if (!sn) continue;
      const i = info(r0, T.fw, 'azurerm_firewall'), p = pip(r0), pol = byId.get(r0.policy)?.type === 'firewallPolicy' ? info(byId.get(r0.policy), T.fwp, 'azurerm_firewall_policy') : null;
      const tier = r0.sku === 'Premium' ? 'Premium' : 'Standard';
      if (r0.sku === 'Basic') note(`${r0.name}: Basic firewalls need a management subnet, so it is exported as Standard.`);
      const r = res(i, { properties: { sku: { name: 'AZFW_VNet', tier }, firewallPolicy: pol ? { id: ref(pol) } : null, ipConfigurations: [{ name: 'ipconfig', properties: { publicIPAddress: { id: ref(p) } } }] } });
      r.properties.ipConfigurations[0].properties.subnet = { id: subnetId(sn, r) };
      add(r, tfr('azurerm_firewall', i.label, tfc(i, { sku_name: 'AZFW_VNet', sku_tier: tier, firewall_policy_id: pol ? tref(pol) : null,
        ip_configuration: new Block({ name: 'ipconfig', subnet_id: tfSubnet(sn), public_ip_address_id: tref(p) }) })));
      exported++;
    }
    for (const b of of('bastion')) {
      const sn = inSubnet(b, 'Bastion');
      if (!sn) continue;
      const i = info(b, T.bas, 'azurerm_bastion_host'), p = pip(b);
      const r = res(i, { sku: { name: b.sku || 'Standard' }, properties: { ipConfigurations: [{ name: 'ipconfig', properties: { publicIPAddress: { id: ref(p) } } }] } });
      r.properties.ipConfigurations[0].properties.subnet = { id: subnetId(sn, r) };
      add(r, tfr('azurerm_bastion_host', i.label, tfc(i, { sku: b.sku || 'Standard', ip_configuration: new Block({ name: 'ipconfig', subnet_id: tfSubnet(sn), public_ip_address_id: tref(p) }) })));
      exported++;
    }
    for (const g of of('vpnGateway', 'erGateway')) {
      const sn = inSubnet(g, g.type === 'vpnGateway' ? 'VPN gateway' : 'ExpressRoute gateway');
      if (!sn) continue;
      const vpn = g.type === 'vpnGateway', i = info(g, T.vng, 'azurerm_virtual_network_gateway'), aa = vpn && !!g.activeActive;
      const pips = [pip(g), ...(aa ? [pip(g, '-pip2')] : [])], bgp = vpn && !!g.bgp, asn = Number.isInteger(+g.asn) && +g.asn > 0 ? +g.asn : 65515;
      const r = res(i, { properties: { gatewayType: vpn ? 'Vpn' : 'ExpressRoute', vpnType: vpn ? (g.gatewayType === 'PolicyBased' ? 'PolicyBased' : 'RouteBased') : null, sku: { name: g.sku, tier: g.sku },
        activeActive: aa, enableBgp: bgp, bgpSettings: bgp ? { asn } : null, ipConfigurations: pips.map((p, k) => ({ name: `ipconfig${k + 1}`, properties: { privateIPAllocationMethod: 'Dynamic', publicIPAddress: { id: ref(p) } } })) } });
      r.properties.ipConfigurations.forEach(c => { c.properties.subnet = { id: subnetId(sn, r) }; });
      add(r, tfr('azurerm_virtual_network_gateway', i.label, tfc(i, { type: vpn ? 'Vpn' : 'ExpressRoute', vpn_type: vpn ? (g.gatewayType === 'PolicyBased' ? 'PolicyBased' : 'RouteBased') : null, sku: g.sku,
        active_active: aa, bgp_enabled: bgp, bgp_settings: bgp ? new Block({ asn }) : null,
        ip_configuration: pips.map((p, k) => new Block({ name: `ipconfig${k + 1}`, subnet_id: tfSubnet(sn), public_ip_address_id: tref(p), private_ip_address_allocation: 'Dynamic' })) })));
      if (vpn && g.p2sEnabled) note(`${g.name}: point-to-site settings are not exported (they need a certificate or a tenant).`);
      exported++;
    }
    for (const p of of('privateEndpoint')) {
      const sn = inSubnet(p, 'private endpoint'), t = byId.get(p.target);
      if (!sn) continue;
      const ti = t?.type === 'pls' ? info(t, T.pls, 'azurerm_private_link_service') : paasInfo(t);
      if (!ti) { note(`${p.name}: its target is not exported, so the private endpoint is not exported.`); continue; }
      const i = info(p, T.pe, 'azurerm_private_endpoint'), group = t.type === 'paas' ? own(PE_GROUP, t.kind) : null;
      const r = res(i, { properties: { privateLinkServiceConnections: [{ name: i.name, properties: { privateLinkServiceId: ref(ti), groupIds: group ? [group] : null } }] } });
      r.properties.subnet = { id: subnetId(sn, r) };
      const z = byId.get(p.dnsZone)?.type === 'privateDnsZone' ? info(byId.get(p.dnsZone), T.pdz, 'azurerm_private_dns_zone', '', { re: /[^A-Za-z0-9.-]/g, max: 253 }) : null;
      add(r, tfr('azurerm_private_endpoint', i.label, tfc(i, { subnet_id: tfSubnet(sn), private_service_connection: new Block({ name: i.name, private_connection_resource_id: tref(ti), subresource_names: group ? [group] : null, is_manual_connection: false }),
        private_dns_zone_group: z ? new Block({ name: 'default', private_dns_zone_ids: [tref(z)] }) : null })));
      if (z) { const zi = info({ id: `${p.id}>zg`, name: 'default' }, `${T.pe}/privateDnsZoneGroups`, 'x');
        arm.push({ sym: zi.sym, type: zi.type, apiVersion: NET, name: 'default', parent: ref(i), properties: { privateDnsZoneConfigs: [{ name: 'config', properties: { privateDnsZoneId: ref(z) } }] } }); }
      if (p.approved === false) note(`${p.name}: the canvas marks the connection as not approved. The export requests it automatically.`);
      exported++;
    }
    for (const p of of('pls')) {
      const sn = inSubnet(p, 'Private Link service'), lb = byId.get(p.lb);
      if (!sn) continue;
      if (lb?.type !== 'lb' || lb.kind !== 'Internal' || !infos.has(`${lb.id}|${T.lb}|`)) { note(`${p.name}: a Private Link service needs an exported internal load balancer.`); continue; }
      const i = info(p, T.pls, 'azurerm_private_link_service'), li = info(lb, T.lb, 'azurerm_lb'), ip = staticIp(p, sn);
      const r = res(i, { properties: { loadBalancerFrontendIpConfigurations: [{ id: lbChild(li, 'frontendIPConfigurations', 'frontend') }],
        ipConfigurations: [{ name: 'nat', properties: { privateIPAllocationMethod: ip ? 'Static' : 'Dynamic', privateIPAddress: ip, primary: true } }] } });
      r.properties.ipConfigurations[0].properties.subnet = { id: subnetId(sn, r) };
      r.$dependsOn = [ref(li)];
      add(r, tfr('azurerm_private_link_service', i.label, tfc(i, { load_balancer_frontend_ip_configuration_ids: [new Raw(`azurerm_lb.${li.label}.frontend_ip_configuration[0].id`)],
        nat_ip_configuration: new Block({ name: 'nat', subnet_id: tfSubnet(sn), primary: true, private_ip_address: ip }) })));
      exported++;
    }
    for (const rs of of('routeServer')) {
      const sn = inSubnet(rs, 'Route Server');
      if (!sn) continue;
      const i = info(rs, T.hub, 'azurerm_route_server'), p = pip(rs);
      add(res(i, { properties: { sku: 'Standard', allowBranchToBranchTraffic: !!rs.branchToBranch } }), null);
      const ci = info({ id: `${rs.id}>ip`, name: 'ipconfig1' }, `${T.hub}/ipConfigurations`, 'x'), c = { sym: ci.sym, type: ci.type, apiVersion: NET, name: 'ipconfig1', parent: ref(i), properties: { publicIPAddress: { id: ref(p) } } };
      c.properties.subnet = { id: subnetId(sn, c) };
      arm.push(c);
      tf.push(tfr('azurerm_route_server', i.label, tfc(i, { sku: 'Standard', subnet_id: tfSubnet(sn), public_ip_address_id: tref(p), branch_to_branch_traffic_enabled: !!rs.branchToBranch })));
      const peers = list(rs.peers).map(id => byId.get(id)).filter(m => m?.type === 'vm' && isIp(m.ip));
      if (peers.length) note(`${rs.name}: the canvas has no peer ASN, so each BGP peer uses ASN 65001. Change it to the ASN of the NVA.`);
      for (const m of peers) {
        const bi = info({ id: `${rs.id}>${m.id}`, name: `peer-${m.name}` }, `${T.hub}/bgpConnections`, 'azurerm_route_server_bgp_connection');
        add({ sym: bi.sym, type: bi.type, apiVersion: NET, name: bi.name, parent: ref(i), $dependsOn: [new Ref(ci.sym, ci.type, `${i.name}/ipconfig1`)], properties: { peerIp: m.ip, peerAsn: 65001 } },
          tfr('azurerm_route_server_bgp_connection', bi.label, { name: bi.name, route_server_id: tref(i), peer_asn: 65001, peer_ip: m.ip }));
      }
      exported++;
    }
    for (const d of of('dnsResolver')) {
      const sn = inSubnet(d, 'DNS Private Resolver');
      if (!sn) continue;
      const vn = vnetOf(sn), vi = info(vn, T.vnet, 'azurerm_virtual_network'), i = info(d, T.dnspr, 'azurerm_private_dns_resolver'), ip = staticIp(d, sn);
      add(res(i, { properties: { virtualNetwork: { id: ref(vi) } } }), tfr('azurerm_private_dns_resolver', i.label, tfc(i, { virtual_network_id: tref(vi) })));
      const ei = info({ id: `${d.id}>in`, name: 'inbound' }, `${T.dnspr}/inboundEndpoints`, 'azurerm_private_dns_resolver_inbound_endpoint');
      const e = { sym: ei.sym, type: ei.type, apiVersion: API[T.dnspr], name: 'inbound', parent: ref(i), location: L, properties: { ipConfigurations: [{ privateIpAllocationMethod: ip ? 'Static' : 'Dynamic', privateIpAddress: ip }] } };
      e.properties.ipConfigurations[0].subnet = { id: subnetId(sn, e) };
      add(e, tfr('azurerm_private_dns_resolver_inbound_endpoint', ei.label, { name: 'inbound', private_dns_resolver_id: tref(i), location: L,
        ip_configurations: new Block({ subnet_id: tfSubnet(sn), private_ip_allocation_method: ip ? 'Static' : 'Dynamic', private_ip_address: ip }) }));
      if ((d.forwardingRules || []).length || (d.rulesetVnets || []).length) note(`${d.name}: forwarding rules need an outbound endpoint in a second subnet, which the canvas does not have, so they are not exported.`);
      exported++;
    }
    for (const g of of('appgw')) {
      const sn = inSubnet(g, 'Application Gateway');
      if (!sn) continue;
      const i = info(g, T.agw, 'azurerm_application_gateway'), p = g.publicIp ? pip(g) : null, sku = g.sku === 'Standard_v2' ? 'Standard_v2' : 'WAF_v2';
      const w = sku === 'WAF_v2' && byId.get(g.wafPolicy)?.type === 'wafPolicy' && !fdWafs.has(g.wafPolicy) ? info(byId.get(g.wafPolicy), T.wafAgw, 'azurerm_web_application_firewall_policy') : null;
      if (sku === 'WAF_v2' && !w) note(`${g.name}: WAF_v2 needs a WAF policy; the export uses Standard_v2.`);
      const realSku = w ? 'WAF_v2' : 'Standard_v2', listeners = (Array.isArray(g.listeners) ? g.listeners : []).filter(l => l && l.name && +l.port > 0).map(l => ({ ...l, name: rn(l.name), orig: l.name }));
      const rules = (Array.isArray(g.rules) ? g.rules : []).filter(r => r && r.name && listeners.some(l => l.orig === r.listener)).map(r => ({ ...r, name: rn(r.name), listener: rn(r.listener) }));
      const target = t => {
        const it = itemIdx.get(t), known = it && ['vm', 'paas', 'lb', 'appgw'].includes(it.type) ? it : null;
        return known ? (known.type === 'paas' ? (isHost(known.fqdn) ? { fqdn: known.fqdn } : null) : isIp(known.ip) ? { ipAddress: known.ip } : null) : isIp(t) ? { ipAddress: t } : isHost(t) ? { fqdn: t } : null;
      };
      const child = (kind, name) => new Ref(kind, `${T.agw}/${kind}`, `${i.name}/${name}`, true);
      const ports = [...new Set(listeners.map(l => +l.port))], bports = [...new Set(rules.map(r => +r.backendPort || 80))];
      const routing = listeners.flatMap(l => { // one routing rule per listener: basic when it has one rule with no path, else a URL path map
        const rs = rules.filter(r => r.listener === l.name).sort((a, b) => (+a.priority || 0) - (+b.priority || 0));
        if (!rs.length) return [];
        const pathRules = rs.filter(r => r.path && r.path !== '/*'), dflt = rs.find(r => !r.path || r.path === '/*') || rs.at(-1);
        return [{ l, rs, pathRules, dflt, priority: Math.min(20000, Math.max(1, +rs[0].priority || 100)) }];
      });
      const prios = new Set();
      for (const x of routing) { // Application Gateway v2 needs a different priority for each routing rule
        const want = x.priority;
        while (prios.has(x.priority) && x.priority < 20000) x.priority++;
        if (x.priority !== want) note(`${g.name}: the routing rule of listener ${x.l.name} gets priority ${x.priority}, because each routing rule needs a different priority.`);
        prios.add(x.priority);
      }
      const pools = rules.map(r => ({ r, name: `pool-${r.name}`.replace(/[^A-Za-z0-9_.-]/g, '-'), addrs: list(r.backends).map(target).filter(Boolean) }));
      const poolOf = r => pools.find(x => x.r === r).name;
      const r = res(i, { properties: {
        sku: { name: realSku, tier: realSku, capacity: 1 }, firewallPolicy: w ? { id: ref(w) } : null,
        gatewayIPConfigurations: [{ name: 'gateway', properties: {} }],
        frontendIPConfigurations: [{ name: 'frontend', properties: p ? { publicIPAddress: { id: ref(p) } } : { privateIPAllocationMethod: 'Static', privateIPAddress: staticIp(g, sn) } }],
        frontendPorts: ports.map(port => ({ name: `port-${port}`, properties: { port } })),
        backendAddressPools: pools.map(x => ({ name: x.name, properties: { backendAddresses: x.addrs.map(a => (a.fqdn ? { fqdn: envHost(a.fqdn) } : a)) } })),
        backendHttpSettingsCollection: bports.map(port => ({ name: `http-${port}`, properties: { port, protocol: 'Http', cookieBasedAffinity: 'Disabled', requestTimeout: 30 } })),
        httpListeners: listeners.map(l => ({ name: l.name, properties: { frontendIPConfiguration: { id: child('frontendIPConfigurations', 'frontend') }, frontendPort: { id: child('frontendPorts', `port-${+l.port}`) },
          protocol: 'Http', hostName: l.host || null } })),
        urlPathMaps: routing.filter(x => x.pathRules.length).map(x => ({ name: `map-${x.l.name}`, properties: { defaultBackendAddressPool: { id: child('backendAddressPools', poolOf(x.dflt)) },
          defaultBackendHttpSettings: { id: child('backendHttpSettingsCollection', `http-${+x.dflt.backendPort || 80}`) },
          pathRules: x.pathRules.map(pr => ({ name: pr.name, properties: { paths: list(pr.path), backendAddressPool: { id: child('backendAddressPools', poolOf(pr)) },
            backendHttpSettings: { id: child('backendHttpSettingsCollection', `http-${+pr.backendPort || 80}`) } } })) } })),
        requestRoutingRules: routing.map(x => ({ name: x.pathRules.length ? `route-${x.l.name}` : x.dflt.name, properties: x.pathRules.length
          ? { ruleType: 'PathBasedRouting', priority: x.priority, httpListener: { id: child('httpListeners', x.l.name) }, urlPathMap: { id: child('urlPathMaps', `map-${x.l.name}`) } }
          : { ruleType: 'Basic', priority: x.priority, httpListener: { id: child('httpListeners', x.l.name) }, backendAddressPool: { id: child('backendAddressPools', poolOf(x.dflt)) },
            backendHttpSettings: { id: child('backendHttpSettingsCollection', `http-${+x.dflt.backendPort || 80}`) } } })),
      } });
      if (!p) r.properties.frontendIPConfigurations[0].properties.subnet = { id: subnetId(sn, r) };
      r.properties.gatewayIPConfigurations[0].properties.subnet = { id: subnetId(sn, r) };
      if (!listeners.length || !routing.length) { note(`${g.name}: an Application Gateway needs a listener with a routing rule, so it is not exported.`); continue; }
      add(r, tfr('azurerm_application_gateway', i.label, tfc(i, { firewall_policy_id: w ? tref(w) : null, sku: new Block({ name: realSku, tier: realSku, capacity: 1 }),
        gateway_ip_configuration: new Block({ name: 'gateway', subnet_id: tfSubnet(sn) }),
        frontend_ip_configuration: new Block(p ? { name: 'frontend', public_ip_address_id: tref(p) } : { name: 'frontend', subnet_id: tfSubnet(sn), private_ip_address_allocation: 'Static', private_ip_address: staticIp(g, sn) }),
        frontend_port: ports.map(port => new Block({ name: `port-${port}`, port })),
        backend_address_pool: pools.map(x => new Block({ name: x.name, ip_addresses: x.addrs.filter(a => a.ipAddress).length ? x.addrs.filter(a => a.ipAddress).map(a => a.ipAddress) : null,
          fqdns: x.addrs.filter(a => a.fqdn).length ? x.addrs.filter(a => a.fqdn).map(a => a.fqdn) : null })),
        backend_http_settings: bports.map(port => new Block({ name: `http-${port}`, port, protocol: 'Http', cookie_based_affinity: 'Disabled', request_timeout: 30 })),
        http_listener: listeners.map(l => new Block({ name: l.name, frontend_ip_configuration_name: 'frontend', frontend_port_name: `port-${+l.port}`, protocol: 'Http', host_name: l.host || null })),
        url_path_map: routing.some(x => x.pathRules.length) ? routing.filter(x => x.pathRules.length).map(x => new Block({ name: `map-${x.l.name}`, default_backend_address_pool_name: poolOf(x.dflt),
          default_backend_http_settings_name: `http-${+x.dflt.backendPort || 80}`, path_rule: x.pathRules.map(pr => new Block({ name: pr.name, paths: list(pr.path), backend_address_pool_name: poolOf(pr),
            backend_http_settings_name: `http-${+pr.backendPort || 80}` })) })) : null,
        request_routing_rule: routing.map(x => new Block(x.pathRules.length
          ? { name: `route-${x.l.name}`, rule_type: 'PathBasedRouting', priority: x.priority, http_listener_name: x.l.name, url_path_map_name: `map-${x.l.name}` }
          : { name: x.dflt.name, rule_type: 'Basic', priority: x.priority, http_listener_name: x.l.name, backend_address_pool_name: poolOf(x.dflt), backend_http_settings_name: `http-${+x.dflt.backendPort || 80}` })) })));
      if (listeners.some(l => l.protocol === 'HTTPS')) note(`${g.name}: HTTPS listeners are exported as HTTP, because a certificate is not on the canvas.`);
      exported++;
    }
    // ---------- hybrid connectivity
    const sites = new Map();
    const site = s => {
      if (sites.has(s.id)) return sites.get(s.id);
      const space = list(s.addressSpace).filter(cidr);
      if (!isIp(s.publicIp) || !space.length) { note(`${s.name}: an on-premises site needs a public IP and an address space to become a local network gateway.`); sites.set(s.id, null); return null; }
      const i = info(s, T.lng, 'azurerm_local_network_gateway');
      add(res(i, { properties: { gatewayIpAddress: s.publicIp, localNetworkAddressSpace: { addressPrefixes: space } } }), tfr('azurerm_local_network_gateway', i.label, tfc(i, { gateway_address: s.publicIp, address_space: space })));
      sites.set(s.id, i); exported++;
      return i;
    };
    let keyN = 0;
    for (const c of of('vpnConnection')) {
      const g = byId.get(c.gateway), s = byId.get(c.site);
      if (g?.type !== 'vpnGateway' || !infos.has(`${g.id}|${T.vng}|`)) { note(`${c.name}: only connections from an exported VPN gateway are exported (not Virtual WAN hubs).`); continue; }
      if (s?.type !== 'onprem') { note(`${c.name}: a connection to an AWS VPC is not exported. Build it from the AWS side.`); continue; }
      const li = site(s);
      if (!li) continue;
      const i = info(c, T.conn, 'azurerm_virtual_network_gateway_connection'), n = ++keyN, key = param(`vpnSharedKey${n}`, `Shared key (PSK) of ${i.name}`, true, null, `vpn_shared_key_${n}`);
      const pol = own(IPSEC, c.ipsecPolicy);
      add(res(i, { properties: { connectionType: 'IPsec', virtualNetworkGateway1: { id: ref(info(g, T.vng, 'azurerm_virtual_network_gateway')), properties: {} }, localNetworkGateway2: { id: ref(li), properties: {} },
        sharedKey: key, enableBgp: false, ipsecPolicies: pol ? [{ saLifeTimeSeconds: 27000, saDataSizeKilobytes: 102400000, ipsecEncryption: pol[0], ipsecIntegrity: pol[1], ikeEncryption: pol[2], ikeIntegrity: pol[3], dhGroup: pol[4], pfsGroup: pol[5] }] : null } }),
      tfr('azurerm_virtual_network_gateway_connection', i.label, tfc(i, { type: 'IPsec', virtual_network_gateway_id: tref(info(g, T.vng, 'azurerm_virtual_network_gateway')), local_network_gateway_id: tref(li),
        shared_key: new Raw(`var.vpn_shared_key_${n}`), ipsec_policy: pol ? new Block({ ipsec_encryption: pol[0], ipsec_integrity: pol[1], ike_encryption: pol[2], ike_integrity: pol[3], dh_group: pol[4], pfs_group: pol[5], sa_lifetime: 27000 }) : null })));
      if (c.bgp) note(`${c.name}: BGP is off in the export, because the canvas has no BGP settings for the on-premises device.`);
      exported++;
    }
    for (const e of of('erCircuit')) {
      const i = info(e, T.erc, 'azurerm_express_route_circuit'), tier = ['Standard', 'Premium', 'Local'].includes(e.sku) ? e.sku : 'Standard';
      const prov = param('erServiceProviderName', 'ExpressRoute service provider, such as Equinix', false, null, 'er_service_provider_name'), loc = param('erPeeringLocation', 'ExpressRoute peering location, such as Amsterdam', false, null, 'er_peering_location');
      add(res(i, { sku: { name: `${tier}_MeteredData`, tier, family: 'MeteredData' }, properties: { serviceProviderProperties: { serviceProviderName: prov, peeringLocation: loc, bandwidthInMbps: own(BW, e.bandwidth) || 1000 } } }),
        tfr('azurerm_express_route_circuit', i.label, tfc(i, { service_provider_name: new Raw('var.er_service_provider_name'), peering_location: new Raw('var.er_peering_location'), bandwidth_in_mbps: own(BW, e.bandwidth) || 1000,
          sku: new Block({ tier, family: 'MeteredData' }) })));
      if (e.privatePeering || e.microsoftPeering) note(`${e.name}: circuit peerings need the provider's VLAN and peer addresses, so they are not exported.`);
      exported++;
    }
    for (const c of of('erConnection')) {
      const g = byId.get(c.gateway), e = byId.get(c.circuit);
      if (g?.type !== 'erGateway' || !infos.has(`${g.id}|${T.vng}|`) || e?.type !== 'erCircuit') { note(`${c.name}: only connections from an exported ExpressRoute gateway to a circuit are exported.`); continue; }
      const i = info(c, T.conn, 'azurerm_virtual_network_gateway_connection'), gi = info(g, T.vng, 'azurerm_virtual_network_gateway'), ei = info(e, T.erc, 'azurerm_express_route_circuit');
      add(res(i, { properties: { connectionType: 'ExpressRoute', virtualNetworkGateway1: { id: ref(gi), properties: {} }, peer: { id: ref(ei) }, expressRouteGatewayBypass: !!c.fastPath } }),
        tfr('azurerm_virtual_network_gateway_connection', i.label, tfc(i, { type: 'ExpressRoute', virtual_network_gateway_id: tref(gi), express_route_circuit_id: tref(ei), express_route_gateway_bypass: !!c.fastPath })));
      exported++;
    }
    for (const p of of('peering')) {
      const a = byId.get(p.from), b = byId.get(p.to);
      if (!exportedVnets.has(a?.id) || !exportedVnets.has(b?.id)) { note(`${p.name}: both VNets must be exported, so the peering is not exported.`); continue; }
      const ai = info(a, T.vnet, 'azurerm_virtual_network'), bi = info(b, T.vnet, 'azurerm_virtual_network');
      for (const [from, to, transit, remote, tag] of [[ai, bi, !!p.allowGatewayTransit, false, 'ab'], [bi, ai, false, !!p.useRemoteGateways, 'ba']]) {
        const pi = info({ id: `${p.id}>${tag}`, name: tag === 'ab' ? p.name : `${p.name}-return` }, `${T.vnet}/virtualNetworkPeerings`, 'azurerm_virtual_network_peering');
        // A spoke that uses the hub gateway must wait for the gateway; the gateway is in the hub VNet.
        const gws = remote ? of('vpnGateway', 'erGateway').filter(g => vnetOf(byId.get(g.subnet)) === (tag === 'ba' ? a : b) && infos.has(`${g.id}|${T.vng}|`)).map(g => ref(info(g, T.vng, 'azurerm_virtual_network_gateway'))) : [];
        add({ sym: pi.sym, type: pi.type, apiVersion: NET, name: pi.name, parent: ref(from), $dependsOn: gws.length ? gws : undefined, properties: { remoteVirtualNetwork: { id: ref(to) }, allowVirtualNetworkAccess: true,
          allowForwardedTraffic: !!p.allowForwardedTraffic, allowGatewayTransit: transit, useRemoteGateways: remote } },
        tfr('azurerm_virtual_network_peering', pi.label, { name: pi.name, resource_group_name: v.rg, virtual_network_name: tref(from, 'name'), remote_virtual_network_id: tref(to),
          allow_virtual_network_access: true, allow_forwarded_traffic: !!p.allowForwardedTraffic, allow_gateway_transit: transit, use_remote_gateways: remote }));
      }
      exported++;
    }
    // ---------- Virtual WAN
    const hubs = of('vwanHub');
    if (hubs.length) {
      const wi = info({ id: '>vwan', name: `vwan-${v.rg}` }, T.vwan, 'azurerm_virtual_wan');
      add(res(wi, { properties: { type: 'Standard' } }), tfr('azurerm_virtual_wan', wi.label, tfc(wi)));
      for (const h of hubs) {
        if (!cidr(h.addressSpace)) { note(`${h.name}: no valid hub address space, not exported.`); continue; }
        const i = info(h, T.hub, 'azurerm_virtual_hub');
        add(res(i, { properties: { addressPrefix: h.addressSpace, sku: h.sku === 'Basic' ? 'Basic' : 'Standard', virtualWan: { id: ref(wi) } } }),
          tfr('azurerm_virtual_hub', i.label, tfc(i, { address_prefix: h.addressSpace, sku: h.sku === 'Basic' ? 'Basic' : 'Standard', virtual_wan_id: tref(wi) })));
        let fwI = null;
        if (h.firewall) {
          fwI = info(h, T.fw, 'azurerm_firewall', '-fw');
          const pol = byId.get(h.firewallPolicy)?.type === 'firewallPolicy' ? info(byId.get(h.firewallPolicy), T.fwp, 'azurerm_firewall_policy') : null, tier = h.firewallSku === 'Premium' ? 'Premium' : 'Standard';
          add(res(fwI, { properties: { sku: { name: 'AZFW_Hub', tier }, virtualHub: { id: ref(i) }, hubIPAddresses: { publicIPs: { count: 1 } }, firewallPolicy: pol ? { id: ref(pol) } : null } }),
            tfr('azurerm_firewall', fwI.label, tfc(fwI, { sku_name: 'AZFW_Hub', sku_tier: tier, firewall_policy_id: pol ? tref(pol) : null, virtual_hub: new Block({ virtual_hub_id: tref(i), public_ip_count: 1 }) })));
        }
        const dest = own({ Internet: ['Internet'], Private: ['PrivateTraffic'], Both: ['Internet', 'PrivateTraffic'] }, h.routingIntent);
        if (dest && fwI) {
          const ri = info({ id: `${h.id}>intent`, name: 'intent' }, `${T.hub}/routingIntent`, 'azurerm_virtual_hub_routing_intent');
          add({ sym: ri.sym, type: ri.type, apiVersion: NET, name: 'intent', parent: ref(i), properties: { routingPolicies: dest.map(d => ({ name: d === 'Internet' ? 'internet' : 'private', destinations: [d], nextHop: ref(fwI) })) } },
            tfr('azurerm_virtual_hub_routing_intent', ri.label, { name: 'intent', virtual_hub_id: tref(i), routing_policy: dest.map(d => new Block({ name: d === 'Internet' ? 'internet' : 'private', destinations: [d], next_hop: tref(fwI) })) }));
        } else if (dest) note(`${h.name}: routing intent needs a firewall in the hub, so it is not exported.`);
        exported++;
      }
      for (const c of of('hubConnection')) {
        const h = byId.get(c.hub), vn = byId.get(c.vnet);
        if (!infos.has(`${h?.id}|${T.hub}|`) || !exportedVnets.has(vn?.id)) { note(`${c.name}: its hub or VNet is not exported.`); continue; }
        const hi = info(h, T.hub, 'azurerm_virtual_hub'), ci = info(c, `${T.hub}/hubVirtualNetworkConnections`, 'azurerm_virtual_hub_connection');
        add({ sym: ci.sym, type: ci.type, apiVersion: NET, name: ci.name, parent: ref(hi), properties: { remoteVirtualNetwork: { id: ref(info(vn, T.vnet, 'azurerm_virtual_network')) } } },
          tfr('azurerm_virtual_hub_connection', ci.label, { name: ci.name, virtual_hub_id: tref(hi), remote_virtual_network_id: tref(info(vn, T.vnet, 'azurerm_virtual_network')) }));
        exported++;
      }
    }
    // ---------- global services
    const hostOf = t => { const it = itemIdx.get(t); if (!it) return isIp(t) || isHost(t) ? t : null; return (isHost(it.fqdn) ? it.fqdn : null) || (isIp(it.publicIp) ? it.publicIp : null) || (isIp(it.ip) ? it.ip : null); };
    for (const f of of('frontDoor')) {
      const sku = f.sku === 'Standard' ? 'Standard' : 'Premium', i = info(f, T.afd, 'azurerm_cdn_frontdoor_profile');
      add({ ...res(i, { sku: { name: `${sku}_AzureFrontDoor` } }), location: 'global' }, tfr('azurerm_cdn_frontdoor_profile', i.label, { name: i.name, resource_group_name: v.rg, sku_name: `${sku}_AzureFrontDoor` }));
      const ei = info({ id: `${f.id}>ep`, name: String(f.fqdn || f.name).split('.')[0] }, `${T.afd}/afdEndpoints`, 'azurerm_cdn_frontdoor_endpoint', '', { re: /[^A-Za-z0-9-]/g, max: 46 });
      add({ sym: ei.sym, type: ei.type, apiVersion: API[T.afd], name: ei.name, parent: ref(i), location: 'global', properties: { enabledState: 'Enabled' } },
        tfr('azurerm_cdn_frontdoor_endpoint', ei.label, { name: ei.name, cdn_frontdoor_profile_id: tref(i) }));
      const origins = (Array.isArray(f.origins) ? f.origins : []).filter(o => o && hostOf(o.target));
      const groups = [...new Set([...origins.map(o => o.group || 'default'), ...(f.routes || []).map(r => r?.group || 'default')])];
      const gInfo = new Map(), oRefs = new Map();
      const full = (x, path) => new Ref(x.sym, x.type, `${i.name}/${path}`); // child and grandchild resources: ARM needs the full name
      const eRef = full(ei, ei.name), gRef = gi => full(gi, gi.name);
      for (const gname of groups) {
        const gi = info({ id: `${f.id}>g>${gname}`, name: gname }, `${T.afd}/originGroups`, 'azurerm_cdn_frontdoor_origin_group', '', { re: /[^A-Za-z0-9-]/g, max: 90 });
        gInfo.set(gname, gi); oRefs.set(gname, []);
        add({ sym: gi.sym, type: gi.type, apiVersion: API[T.afd], name: gi.name, parent: ref(i), properties: { loadBalancingSettings: { sampleSize: 4, successfulSamplesRequired: 3 },
          healthProbeSettings: { probePath: '/', probeRequestType: 'HEAD', probeProtocol: 'Https', probeIntervalInSeconds: 100 } } },
        tfr('azurerm_cdn_frontdoor_origin_group', gi.label, { name: gi.name, cdn_frontdoor_profile_id: tref(i), load_balancing: new Block({ sample_size: 4, successful_samples_required: 3 }),
          health_probe: new Block({ path: '/', request_type: 'HEAD', protocol: 'Https', interval_in_seconds: 100 }) }));
      }
      origins.forEach((o, k) => {
        const gi = gInfo.get(o.group || 'default'), host = hostOf(o.target), oi = info({ id: `${f.id}>o${k}`, name: `origin${k + 1}` }, `${T.afd}/originGroups/origins`, 'azurerm_cdn_frontdoor_origin');
        oRefs.get(o.group || 'default').push({ oi, r: full(oi, `${gi.name}/${oi.name}`) });
        add({ sym: oi.sym, type: oi.type, apiVersion: API[T.afd], name: oi.name, parent: gRef(gi), properties: { hostName: envHost(host), originHostHeader: envHost(host), priority: Math.min(5, Math.max(1, +o.priority || 1)),
          weight: Math.min(1000, Math.max(1, +o.weight || 1000)), enabledState: o.enabled === false ? 'Disabled' : 'Enabled' } },
        tfr('azurerm_cdn_frontdoor_origin', oi.label, { name: oi.name, cdn_frontdoor_origin_group_id: tref(gi), host_name: host, origin_host_header: host, priority: Math.min(5, Math.max(1, +o.priority || 1)),
          weight: Math.min(1000, Math.max(1, +o.weight || 1000)), enabled: o.enabled !== false, certificate_name_check_enabled: true }));
        if (o.privateLink) note(`${f.name}: Private Link to origin ${o.target} is not exported; it needs the ID of the private link resource.`);
      });
      (Array.isArray(f.routes) ? f.routes : []).filter(Boolean).forEach((rt, k) => {
        const gi = gInfo.get(rt.group || 'default'), ri = info({ id: `${f.id}>r${k}`, name: `route${k + 1}` }, `${T.afd}/afdEndpoints/routes`, 'azurerm_cdn_frontdoor_route');
        const proto = rt.forwardingProtocol === 'HTTP' ? 'HttpOnly' : 'HttpsOnly', deps = oRefs.get(rt.group || 'default').map(o => o.r);
        add({ sym: ri.sym, type: ri.type, apiVersion: API[T.afd], name: ri.name, parent: eRef, $dependsOn: deps.length ? deps : undefined, properties: { originGroup: { id: gRef(gi) },
          patternsToMatch: list(rt.path || '/*'), forwardingProtocol: proto, supportedProtocols: ['Http', 'Https'], linkToDefaultDomain: 'Enabled', httpsRedirect: 'Enabled' } },
        tfr('azurerm_cdn_frontdoor_route', ri.label, { name: ri.name, cdn_frontdoor_endpoint_id: tref(ei), cdn_frontdoor_origin_group_id: tref(gi), cdn_frontdoor_origin_ids: oRefs.get(rt.group || 'default').map(o => tref(o.oi)),
          patterns_to_match: list(rt.path || '/*'), supported_protocols: ['Http', 'Https'], forwarding_protocol: proto, https_redirect_enabled: true, link_to_default_domain: true }));
      });
      const w = byId.get(f.wafPolicy)?.type === 'wafPolicy' ? info(byId.get(f.wafPolicy), T.wafFd, 'azurerm_cdn_frontdoor_firewall_policy', '', { re: /[^A-Za-z0-9]/g, max: 128, strip: true }) : null;
      if (w) {
        const si = info({ id: `${f.id}>sp`, name: 'waf' }, `${T.afd}/securityPolicies`, 'azurerm_cdn_frontdoor_security_policy');
        add({ sym: si.sym, type: si.type, apiVersion: API[T.afd], name: 'waf', parent: ref(i), properties: { parameters: { type: 'WebApplicationFirewall', wafPolicy: { id: ref(w) },
          associations: [{ domains: [{ id: eRef }], patternsToMatch: ['/*'] }] } } },
        tfr('azurerm_cdn_frontdoor_security_policy', si.label, { name: 'waf', cdn_frontdoor_profile_id: tref(i), security_policies: new Block({ firewall: new Block({ cdn_frontdoor_firewall_policy_id: tref(w),
          association: new Block({ domain: new Block({ cdn_frontdoor_domain_id: tref(ei) }), patterns_to_match: ['/*'] }) }) }) }));
      }
      exported++;
    }
    for (const t of of('trafficManager')) {
      const i = info(t, T.tm, 'azurerm_traffic_manager_profile'), method = ['Priority', 'Weighted', 'Performance', 'Geographic'].includes(t.method) ? t.method : 'Priority';
      if (method === 'Geographic') note(`${t.name}: Geographic routing needs a region list per endpoint, so it is exported as Priority.`);
      const m = method === 'Geographic' ? 'Priority' : method, rel = clean(String(t.fqdn || t.name).split('.')[0], /[^A-Za-z0-9-]/g, 63).toLowerCase();
      const eps = (Array.isArray(t.endpoints) ? t.endpoints : []).filter(e => e && hostOf(e.target));
      add({ ...res(i, {}), location: 'global', properties: { trafficRoutingMethod: m, dnsConfig: { relativeName: rel, ttl: 30 }, monitorConfig: { protocol: 'HTTP', port: 80, path: '/' },
        endpoints: eps.map((e, k) => ({ name: `endpoint${k + 1}`, type: `${T.tm}/externalEndpoints`, properties: { target: envHost(hostOf(e.target)), endpointStatus: e.enabled === false ? 'Disabled' : 'Enabled',
          priority: Math.min(1000, Math.max(1, +e.priority || k + 1)), weight: Math.min(1000, Math.max(1, +e.weight || 1)), endpointLocation: e.region || (m === 'Performance' ? L : null) } })) } },
      tfr('azurerm_traffic_manager_profile', i.label, { name: i.name, resource_group_name: v.rg, traffic_routing_method: m, dns_config: new Block({ relative_name: rel, ttl: 30 }),
        monitor_config: new Block({ protocol: 'HTTP', port: 80, path: '/' }) }));
      eps.forEach((e, k) => tf.push(tfr('azurerm_traffic_manager_external_endpoint', `${i.label}_${k + 1}`, { name: `endpoint${k + 1}`, profile_id: tref(i), target: hostOf(e.target), enabled: e.enabled !== false,
        priority: Math.min(1000, Math.max(1, +e.priority || k + 1)), weight: Math.min(1000, Math.max(1, +e.weight || 1)), endpoint_location: e.region || (m === 'Performance' ? L : null) })));
      exported++;
    }
    // ---------- not exported
    const DONE = new Set(['vnet', 'subnet', 'asg', 'nsg', 'routeTable', 'natGateway', 'privateDnsZone', 'wafPolicy', 'firewallPolicy', 'paas', 'vm', 'lb', 'firewall', 'bastion', 'vpnGateway', 'erGateway',
      'privateEndpoint', 'pls', 'routeServer', 'dnsResolver', 'appgw', 'onprem', 'vpnConnection', 'erCircuit', 'erConnection', 'peering', 'vwanHub', 'hubConnection', 'frontDoor', 'trafficManager', 'vpc']);
    const skipped = {};
    for (const it of items) if (!DONE.has(it.type)) skipped[it.type] = (skipped[it.type] || 0) + 1;
    for (const [t, n] of Object.entries(outside)) skipped[`${t} on-premises`] = n;
    if (Object.keys(skipped).length) note(`Not exported (no Azure template resource, or AWS): ${Object.entries(skipped).map(([t, n]) => `${t}${n > 1 ? ' ×' + n : ''}`).join(', ')}.`);
    const tfVarBlocks = [...tfVars.values()];
    const resDef = { scope: 'resourceGroup', arm: () => arm, tf: () => [...tfVarBlocks, ...tf] };
    return { code: I.render(resDef, v, I.FORMATS), notes, exported };
  }

  const api = { exportTopology };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.PocketExport = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
