// Azure services test network: load balancing, WAF, Front Door, Traffic Manager, ASGs, VPN, ExpressRoute,
// Route Server, DNS Private Resolver, Private Link service, firewall rules and a secured Virtual WAN hub.
// azure-services.tf describes the same network in Terraform.
// azure-services.json is this file compiled with: az bicep build -f azure-services.bicep --outfile azure-services.json
param location string = 'westeurope'
@secure()
param vpnSharedKey string

resource asgWeb 'Microsoft.Network/applicationSecurityGroups@2023-11-01' = {
  name: 'asg-web'
  location: location
}

resource nsgWeb 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: 'nsg-web'
  location: location
  properties: {
    securityRules: [
      {
        name: 'allow-http-agw'
        properties: { priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourcePortRange: '*', destinationPortRange: '80', sourceAddressPrefix: '10.10.2.0/24', destinationApplicationSecurityGroups: [ { id: asgWeb.id } ] }
      }
      {
        name: 'deny-http-other'
        properties: { priority: 200, direction: 'Inbound', access: 'Deny', protocol: 'Tcp', sourcePortRange: '*', destinationPortRange: '80', sourceAddressPrefix: 'VirtualNetwork', destinationAddressPrefix: '*' }
      }
    ]
  }
}

resource nsgAgw 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: 'nsg-agw'
  location: location
  properties: {
    securityRules: [
      {
        name: 'allow-gateway-manager'
        properties: { priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourcePortRange: '*', destinationPortRange: '65200-65535', sourceAddressPrefix: 'GatewayManager', destinationAddressPrefix: '*' }
      }
      {
        name: 'allow-http-internet'
        properties: { priority: 110, direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourcePortRange: '*', destinationPortRange: '80', sourceAddressPrefix: 'Internet', destinationAddressPrefix: '*' }
      }
    ]
  }
}

resource fwpBase 'Microsoft.Network/firewallPolicies@2023-11-01' = {
  name: 'fwp-base'
  location: location
  properties: { threatIntelMode: 'Deny' }
}

resource fwpApp 'Microsoft.Network/firewallPolicies@2023-11-01' = {
  name: 'fwp-app'
  location: location
  properties: {
    sku: { tier: 'Premium' }
    basePolicy: { id: fwpBase.id }
    threatIntelMode: 'Alert'
    intrusionDetection: { mode: 'Alert' }
  }
}

resource rcg 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2023-11-01' = {
  parent: fwpApp
  name: 'rcg-app'
  properties: {
    priority: 200
    ruleCollections: [
      {
        ruleCollectionType: 'FirewallPolicyNatRuleCollection'
        name: 'dnat'
        priority: 100
        action: { type: 'DNAT' }
        rules: [ { ruleType: 'NatRule', name: 'dnat-web', ipProtocols: [ 'TCP' ], sourceAddresses: [ '*' ], destinationAddresses: [ '203.0.113.50' ], destinationPorts: [ '8443' ], translatedAddress: '10.10.1.10', translatedPort: '80' } ]
      }
      {
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        name: 'net'
        priority: 200
        action: { type: 'Allow' }
        rules: [ { ruleType: 'NetworkRule', name: 'dns', ipProtocols: [ 'UDP' ], sourceAddresses: [ '10.10.0.0/16' ], destinationAddresses: [ '8.8.8.8' ], destinationPorts: [ '53' ] } ]
      }
      {
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        name: 'app'
        priority: 300
        action: { type: 'Allow' }
        rules: [ { ruleType: 'ApplicationRule', name: 'microsoft', sourceAddresses: [ '10.10.0.0/16' ], targetFqdns: [ '*.microsoft.com' ], protocols: [ { protocolType: 'Https', port: 443 } ] } ]
      }
    ]
  }
}

resource wafAgw 'Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies@2023-11-01' = {
  name: 'waf-agw'
  location: location
  properties: {
    policySettings: { state: 'Enabled', mode: 'Prevention' }
    managedRules: { managedRuleSets: [ { ruleSetType: 'OWASP', ruleSetVersion: '3.2' } ] }
    customRules: [
      {
        name: 'blockBadNet'
        priority: 10
        ruleType: 'MatchRule'
        action: 'Block'
        matchConditions: [ { matchVariables: [ { variableName: 'RemoteAddr' } ], operator: 'IPMatch', matchValues: [ '198.51.100.0/24' ] } ]
      }
    ]
  }
}

resource wafFd 'Microsoft.Network/FrontDoorWebApplicationFirewallPolicies@2022-05-01' = {
  name: 'waffdapp'
  location: 'global'
  sku: { name: 'Premium_AzureFrontDoor' }
  properties: {
    policySettings: { enabledState: 'Enabled', mode: 'Prevention' }
    managedRules: { managedRuleSets: [ { ruleSetType: 'Microsoft_DefaultRuleSet', ruleSetVersion: '2.1', ruleSetAction: 'Block' } ] }
  }
}

var dnsDelegation = [ { name: 'resolver', properties: { serviceName: 'Microsoft.Network/dnsResolvers' } } ]

resource vnet 'Microsoft.Network/virtualNetworks@2023-11-01' = {
  name: 'vnet-app'
  location: location
  properties: {
    addressSpace: { addressPrefixes: [ '10.10.0.0/16' ] }
    subnets: [
      { name: 'snet-web', properties: { addressPrefix: '10.10.1.0/24', networkSecurityGroup: { id: nsgWeb.id } } }
      { name: 'snet-agw', properties: { addressPrefix: '10.10.2.0/24', networkSecurityGroup: { id: nsgAgw.id } } }
      { name: 'snet-ilb', properties: { addressPrefix: '10.10.3.0/24' } }
      { name: 'snet-pls', properties: { addressPrefix: '10.10.4.0/24', privateLinkServiceNetworkPolicies: 'Disabled' } }
      { name: 'GatewaySubnet', properties: { addressPrefix: '10.10.5.0/27' } }
      { name: 'RouteServerSubnet', properties: { addressPrefix: '10.10.6.0/27' } }
      { name: 'snet-dns-in', properties: { addressPrefix: '10.10.7.0/28', delegations: dnsDelegation } }
      { name: 'snet-dns-out', properties: { addressPrefix: '10.10.7.16/28', delegations: dnsDelegation } }
      { name: 'AzureFirewallSubnet', properties: { addressPrefix: '10.10.8.0/26' } }
    ]
  }
}

resource spoke2 'Microsoft.Network/virtualNetworks@2023-11-01' = {
  name: 'vnet-spoke2'
  location: location
  properties: {
    addressSpace: { addressPrefixes: [ '10.20.0.0/16' ] }
    subnets: [ { name: 'snet-spoke2', properties: { addressPrefix: '10.20.1.0/24' } } ]
  }
}

resource pipAgw 'Microsoft.Network/publicIPAddresses@2023-11-01' = {
  name: 'pip-agw'
  location: location
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}

resource pipGw 'Microsoft.Network/publicIPAddresses@2023-11-01' = {
  name: 'pip-gw'
  location: location
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}

resource nics 'Microsoft.Network/networkInterfaces@2023-11-01' = [for (ip, i) in [ '10.10.1.10', '10.10.1.11' ]: {
  name: 'nic-web${i + 1}'
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAllocationMethod: 'Static'
          privateIPAddress: ip
          subnet: { id: vnet.properties.subnets[0].id }
          applicationSecurityGroups: [ { id: asgWeb.id } ]
          loadBalancerBackendAddressPools: [ { id: resourceId('Microsoft.Network/loadBalancers/backendAddressPools', 'ilb-web', 'pool') } ]
          applicationGatewayBackendAddressPools: [ { id: resourceId('Microsoft.Network/applicationGateways/backendAddressPools', 'agw-web', 'pool-web') } ]
        }
      }
    ]
  }
}]

resource vms 'Microsoft.Compute/virtualMachines@2024-03-01' = [for i in range(0, 2): {
  name: 'vm-web${i + 1}'
  location: location
  properties: { networkProfile: { networkInterfaces: [ { id: nics[i].id } ] } }
}]

resource ilb 'Microsoft.Network/loadBalancers@2023-11-01' = {
  name: 'ilb-web'
  location: location
  sku: { name: 'Standard' }
  properties: {
    frontendIPConfigurations: [ { name: 'fe', properties: { subnet: { id: vnet.properties.subnets[2].id }, privateIPAllocationMethod: 'Static', privateIPAddress: '10.10.3.10' } } ]
    backendAddressPools: [ { name: 'pool' } ]
    probes: [ { name: 'probe-http', properties: { protocol: 'Tcp', port: 80 } } ]
    loadBalancingRules: [
      {
        name: 'http'
        properties: {
          frontendIPConfiguration: { id: resourceId('Microsoft.Network/loadBalancers/frontendIPConfigurations', 'ilb-web', 'fe') }
          backendAddressPool: { id: resourceId('Microsoft.Network/loadBalancers/backendAddressPools', 'ilb-web', 'pool') }
          probe: { id: resourceId('Microsoft.Network/loadBalancers/probes', 'ilb-web', 'probe-http') }
          protocol: 'Tcp'
          frontendPort: 80
          backendPort: 80
        }
      }
    ]
  }
}

resource agw 'Microsoft.Network/applicationGateways@2023-11-01' = {
  name: 'agw-web'
  location: location
  properties: {
    sku: { name: 'WAF_v2', tier: 'WAF_v2', capacity: 1 }
    firewallPolicy: { id: wafAgw.id }
    gatewayIPConfigurations: [ { name: 'gwip', properties: { subnet: { id: vnet.properties.subnets[1].id } } } ]
    frontendIPConfigurations: [ { name: 'fe-public', properties: { publicIPAddress: { id: pipAgw.id } } } ]
    frontendPorts: [ { name: 'port-80', properties: { port: 80 } } ]
    backendAddressPools: [ { name: 'pool-web' } ]
    backendHttpSettingsCollection: [ { name: 'http-80', properties: { port: 80, protocol: 'Http' } } ]
    httpListeners: [
      {
        name: 'listener-http'
        properties: {
          frontendIPConfiguration: { id: resourceId('Microsoft.Network/applicationGateways/frontendIPConfigurations', 'agw-web', 'fe-public') }
          frontendPort: { id: resourceId('Microsoft.Network/applicationGateways/frontendPorts', 'agw-web', 'port-80') }
          protocol: 'Http'
        }
      }
    ]
    requestRoutingRules: [
      {
        name: 'rule-web'
        properties: {
          ruleType: 'Basic'
          priority: 100
          httpListener: { id: resourceId('Microsoft.Network/applicationGateways/httpListeners', 'agw-web', 'listener-http') }
          backendAddressPool: { id: resourceId('Microsoft.Network/applicationGateways/backendAddressPools', 'agw-web', 'pool-web') }
          backendHttpSettings: { id: resourceId('Microsoft.Network/applicationGateways/backendHttpSettingsCollection', 'agw-web', 'http-80') }
        }
      }
    ]
  }
}

resource pls 'Microsoft.Network/privateLinkServices@2023-11-01' = {
  name: 'pls-web'
  location: location
  properties: {
    loadBalancerFrontendIpConfigurations: [ { id: ilb.properties.frontendIPConfigurations[0].id } ]
    ipConfigurations: [ { name: 'nat', properties: { privateIPAllocationMethod: 'Dynamic', subnet: { id: vnet.properties.subnets[3].id } } } ]
  }
}

resource firewall 'Microsoft.Network/azureFirewalls@2023-11-01' = {
  name: 'fw-app'
  location: location
  properties: {
    sku: { name: 'AZFW_VNet', tier: 'Premium' }
    firewallPolicy: { id: fwpApp.id }
    ipConfigurations: [ { name: 'cfg', properties: { subnet: { id: vnet.properties.subnets[8].id }, publicIPAddress: { id: pipGw.id } } } ]
  }
}

resource vgw 'Microsoft.Network/virtualNetworkGateways@2023-11-01' = {
  name: 'vgw-app'
  location: location
  properties: {
    gatewayType: 'Vpn'
    vpnType: 'RouteBased'
    sku: { name: 'VpnGw1AZ', tier: 'VpnGw1AZ' }
    ipConfigurations: [ { name: 'cfg', properties: { subnet: { id: vnet.properties.subnets[4].id }, publicIPAddress: { id: pipGw.id } } } ]
  }
}

resource ergw 'Microsoft.Network/virtualNetworkGateways@2023-11-01' = {
  name: 'ergw-app'
  location: location
  properties: {
    gatewayType: 'ExpressRoute'
    sku: { name: 'ErGw1AZ', tier: 'ErGw1AZ' }
    ipConfigurations: [ { name: 'cfg', properties: { subnet: { id: vnet.properties.subnets[4].id }, publicIPAddress: { id: pipGw.id } } } ]
  }
}

resource lng 'Microsoft.Network/localNetworkGateways@2023-11-01' = {
  name: 'lng-branch'
  location: location
  properties: {
    gatewayIpAddress: '198.51.100.10'
    localNetworkAddressSpace: { addressPrefixes: [ '192.168.10.0/24' ] }
  }
}

resource vpnConn 'Microsoft.Network/connections@2023-11-01' = {
  name: 'cn-branch'
  location: location
  properties: {
    connectionType: 'IPsec'
    virtualNetworkGateway1: { id: vgw.id, properties: {} }
    localNetworkGateway2: { id: lng.id, properties: {} }
    sharedKey: vpnSharedKey
    ipsecPolicies: [ { saLifeTimeSeconds: 27000, saDataSizeKilobytes: 102400000, ipsecEncryption: 'AES256', ipsecIntegrity: 'SHA256', ikeEncryption: 'AES256', ikeIntegrity: 'SHA256', dhGroup: 'DHGroup14', pfsGroup: 'PFS14' } ]
  }
}

resource erc 'Microsoft.Network/expressRouteCircuits@2023-11-01' = {
  name: 'erc-hq'
  location: location
  sku: { name: 'Premium_MeteredData', tier: 'Premium', family: 'MeteredData' }
  properties: { serviceProviderProperties: { serviceProviderName: 'Equinix', peeringLocation: 'Amsterdam', bandwidthInMbps: 1000 } }
}

resource ercPeering 'Microsoft.Network/expressRouteCircuits/peerings@2023-11-01' = {
  parent: erc
  name: 'AzurePrivatePeering'
  properties: { peeringType: 'AzurePrivatePeering', peerASN: 65020, primaryPeerAddressPrefix: '172.16.0.0/30', secondaryPeerAddressPrefix: '172.16.0.4/30', vlanId: 100 }
}

resource erConn 'Microsoft.Network/connections@2023-11-01' = {
  name: 'cn-er'
  location: location
  properties: {
    connectionType: 'ExpressRoute'
    virtualNetworkGateway1: { id: ergw.id, properties: {} }
    peer: { id: erc.id }
    expressRouteGatewayBypass: true
  }
}

resource rs 'Microsoft.Network/virtualHubs@2023-11-01' = {
  name: 'rs-app'
  location: location
  properties: { sku: 'Standard', allowBranchToBranchTraffic: true }
}

resource rsIp 'Microsoft.Network/virtualHubs/ipConfigurations@2023-11-01' = {
  parent: rs
  name: 'ipconfig1'
  properties: { subnet: { id: vnet.properties.subnets[5].id }, publicIPAddress: { id: pipGw.id } }
}

resource rsPeer 'Microsoft.Network/virtualHubs/bgpConnections@2023-11-01' = {
  parent: rs
  name: 'peer-web1'
  properties: { peerIp: '10.10.1.10', peerAsn: 65030 }
  dependsOn: [ rsIp ]
}

resource dnspr 'Microsoft.Network/dnsResolvers@2022-07-01' = {
  name: 'dnspr-app'
  location: location
  properties: { virtualNetwork: { id: vnet.id } }
}

resource inEp 'Microsoft.Network/dnsResolvers/inboundEndpoints@2022-07-01' = {
  parent: dnspr
  name: 'in'
  location: location
  properties: { ipConfigurations: [ { subnet: { id: vnet.properties.subnets[6].id }, privateIpAllocationMethod: 'Static', privateIpAddress: '10.10.7.4' } ] }
}

resource outEp 'Microsoft.Network/dnsResolvers/outboundEndpoints@2022-07-01' = {
  parent: dnspr
  name: 'out'
  location: location
  properties: { subnet: { id: vnet.properties.subnets[7].id } }
}

resource ruleset 'Microsoft.Network/dnsForwardingRulesets@2022-07-01' = {
  name: 'rs-corp'
  location: location
  properties: { dnsResolverOutboundEndpoints: [ { id: outEp.id } ] }
}

resource fwdRule 'Microsoft.Network/dnsForwardingRulesets/forwardingRules@2022-07-01' = {
  parent: ruleset
  name: 'corp'
  properties: { domainName: 'corp.contoso.com.', targetDnsServers: [ { ipAddress: '192.168.10.53', port: 53 } ] }
}

resource rulesetLink 'Microsoft.Network/dnsForwardingRulesets/virtualNetworkLinks@2022-07-01' = {
  parent: ruleset
  name: 'link-app'
  properties: { virtualNetwork: { id: vnet.id } }
}

resource storage 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'stpocketweb'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
}

resource tm 'Microsoft.Network/trafficmanagerprofiles@2022-04-01' = {
  name: 'tm-app'
  location: 'global'
  properties: {
    trafficRoutingMethod: 'Priority'
    dnsConfig: { relativeName: 'pocket-app', ttl: 30 }
    monitorConfig: { protocol: 'HTTP', port: 80, path: '/' }
    endpoints: [
      { name: 'agw', type: 'Microsoft.Network/trafficManagerProfiles/azureEndpoints', properties: { targetResourceId: pipAgw.id, endpointStatus: 'Enabled', priority: 1 } }
      { name: 'dr', type: 'Microsoft.Network/trafficManagerProfiles/externalEndpoints', properties: { target: 'dr.contoso.com', endpointStatus: 'Enabled', priority: 2 } }
    ]
  }
}

resource fd 'Microsoft.Cdn/profiles@2023-05-01' = {
  name: 'fd-app'
  location: 'global'
  sku: { name: 'Premium_AzureFrontDoor' }
}

resource fdEp 'Microsoft.Cdn/profiles/afdEndpoints@2023-05-01' = {
  parent: fd
  name: 'pocket-app'
  location: 'global'
  properties: { enabledState: 'Enabled' }
}

resource fdOg 'Microsoft.Cdn/profiles/originGroups@2023-05-01' = {
  parent: fd
  name: 'web'
  properties: {
    loadBalancingSettings: { sampleSize: 4, successfulSamplesRequired: 3 }
    healthProbeSettings: { probePath: '/', probeRequestType: 'HEAD', probeProtocol: 'Https', probeIntervalInSeconds: 100 }
  }
}

resource fdOrigin 'Microsoft.Cdn/profiles/originGroups/origins@2023-05-01' = {
  parent: fdOg
  name: 'storage'
  properties: { hostName: 'stpocketweb.blob.core.windows.net', originHostHeader: 'stpocketweb.blob.core.windows.net', priority: 1, weight: 1000, enabledState: 'Enabled' }
}

resource fdRoute 'Microsoft.Cdn/profiles/afdEndpoints/routes@2023-05-01' = {
  parent: fdEp
  name: 'default'
  properties: { originGroup: { id: fdOg.id }, patternsToMatch: [ '/*' ], forwardingProtocol: 'HttpsOnly', supportedProtocols: [ 'Https' ], linkToDefaultDomain: 'Enabled', httpsRedirect: 'Enabled' }
  dependsOn: [ fdOrigin ]
}

resource fdSec 'Microsoft.Cdn/profiles/securityPolicies@2023-05-01' = {
  parent: fd
  name: 'waf'
  properties: { parameters: { type: 'WebApplicationFirewall', wafPolicy: { id: wafFd.id }, associations: [ { domains: [ { id: fdEp.id } ], patternsToMatch: [ '/*' ] } ] } }
}

resource vwan 'Microsoft.Network/virtualWans@2023-11-01' = {
  name: 'vwan-pocket'
  location: location
  properties: { type: 'Standard' }
}

resource hub 'Microsoft.Network/virtualHubs@2023-11-01' = {
  name: 'hub-weu'
  location: location
  properties: { addressPrefix: '10.200.0.0/23', sku: 'Standard', virtualWan: { id: vwan.id } }
}

resource hubConn 'Microsoft.Network/virtualHubs/hubVirtualNetworkConnections@2023-11-01' = {
  parent: hub
  name: 'conn-spoke2'
  properties: { remoteVirtualNetwork: { id: spoke2.id } }
}

resource hubFw 'Microsoft.Network/azureFirewalls@2023-11-01' = {
  name: 'fw-hub'
  location: location
  properties: {
    sku: { name: 'AZFW_Hub', tier: 'Standard' }
    virtualHub: { id: hub.id }
    hubIPAddresses: { publicIPs: { count: 1 } }
    firewallPolicy: { id: fwpBase.id }
  }
}

resource intent 'Microsoft.Network/virtualHubs/routingIntent@2023-11-01' = {
  parent: hub
  name: 'intent'
  properties: {
    routingPolicies: [
      { name: 'internet', destinations: [ 'Internet' ], nextHop: hubFw.id }
      { name: 'private', destinations: [ 'PrivateTraffic' ], nextHop: hubFw.id }
    ]
  }
}
