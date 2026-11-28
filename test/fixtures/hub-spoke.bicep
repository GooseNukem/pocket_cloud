// Hub-spoke test network. hub-spoke.tf describes the same network in Terraform.
// hub-spoke.json is this file compiled with: az bicep build -f hub-spoke.bicep --outfile hub-spoke.json
param location string = 'westeurope'
param hubPrefix string = '10.0'
@description('Spoke subnets')
param spokeSubnets array = [
  { name: 'snet-app', prefix: '10.1.1.0/24', withNsg: true }
  { name: 'snet-pe', prefix: '10.1.2.0/24', withNsg: false }
]
param deployBastion bool = true
param deployAks bool = false

var hubName = 'vnet-hub'
var firewallIp = '${hubPrefix}.1.4'

resource nsgApp 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: 'nsg-app'
  location: location
  properties: {
    securityRules: [
      {
        name: 'allow-https-vnet'
        properties: { priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourcePortRange: '*', destinationPortRange: '443', sourceAddressPrefix: 'VirtualNetwork', destinationAddressPrefix: '*' }
      }
      {
        name: 'deny-admin-internet'
        properties: { priority: 200, direction: 'Inbound', access: 'Deny', protocol: '*', sourcePortRange: '*', destinationPortRanges: [ '22', '3389' ], sourceAddressPrefix: 'Internet', destinationAddressPrefix: '*' }
      }
    ]
  }
}

resource nsgShared 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: 'nsg-shared'
  location: location
}

resource sharedRule 'Microsoft.Network/networkSecurityGroups/securityRules@2023-11-01' = {
  parent: nsgShared
  name: 'allow-ssh-spoke'
  properties: { priority: 110, direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourcePortRange: '*', destinationPortRange: '22', sourceAddressPrefixes: [ '10.1.0.0/16' ], destinationAddressPrefix: '*' }
}

resource rtSpoke 'Microsoft.Network/routeTables@2023-11-01' = {
  name: 'rt-spoke'
  location: location
  properties: {
    disableBgpRoutePropagation: true
    routes: [
      { name: 'default-to-fw', properties: { addressPrefix: '0.0.0.0/0', nextHopType: 'VirtualAppliance', nextHopIpAddress: firewallIp } }
    ]
  }
}

resource hub 'Microsoft.Network/virtualNetworks@2023-11-01' = {
  name: hubName
  location: location
  properties: {
    addressSpace: { addressPrefixes: [ '${hubPrefix}.0.0/16' ] }
    subnets: [
      { name: 'AzureFirewallSubnet', properties: { addressPrefix: '${hubPrefix}.1.0/26' } }
      { name: 'AzureBastionSubnet', properties: { addressPrefix: '${hubPrefix}.2.0/26' } }
      { name: 'GatewaySubnet', properties: { addressPrefix: '${hubPrefix}.3.0/27' } }
      { name: 'snet-shared', properties: { addressPrefix: '${hubPrefix}.4.0/24', networkSecurityGroup: { id: nsgShared.id } } }
    ]
  }
}

resource spoke 'Microsoft.Network/virtualNetworks@2023-11-01' = {
  name: 'vnet-spoke'
  location: location
  properties: {
    addressSpace: { addressPrefixes: [ '10.1.0.0/16' ] }
    subnets: [for s in spokeSubnets: {
      name: s.name
      properties: {
        addressPrefix: s.prefix
        networkSecurityGroup: s.withNsg ? { id: nsgApp.id } : null
        routeTable: s.withNsg ? { id: rtSpoke.id } : null
      }
    }]
  }

  resource hubPeering 'virtualNetworkPeerings' = {
    name: 'spoke-to-hub'
    properties: { remoteVirtualNetwork: { id: hub.id }, useRemoteGateways: true, allowForwardedTraffic: true }
  }
}

resource hubToSpoke 'Microsoft.Network/virtualNetworks/virtualNetworkPeerings@2023-11-01' = {
  parent: hub
  name: 'hub-to-spoke'
  properties: { remoteVirtualNetwork: { id: spoke.id }, allowGatewayTransit: true, allowForwardedTraffic: true }
}

resource fwPolicy 'Microsoft.Network/firewallPolicies@2023-11-01' = {
  name: 'fwp-hub'
  location: location
  properties: { threatIntelMode: 'Deny' }
}

resource fwPip 'Microsoft.Network/publicIPAddresses@2023-11-01' = {
  name: 'pip-fw'
  location: location
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}

resource firewall 'Microsoft.Network/azureFirewalls@2023-11-01' = {
  name: 'fw-hub'
  location: location
  properties: {
    sku: { name: 'AZFW_VNet', tier: 'Premium' }
    firewallPolicy: { id: fwPolicy.id }
    ipConfigurations: [ { name: 'cfg', properties: { subnet: { id: hub.properties.subnets[0].id }, publicIPAddress: { id: fwPip.id } } } ]
  }
}

resource bastion 'Microsoft.Network/bastionHosts@2023-11-01' = if (deployBastion) {
  name: 'bas-hub'
  location: location
  sku: { name: 'Standard' }
  properties: {
    ipConfigurations: [ { name: 'cfg', properties: { subnet: { id: resourceId('Microsoft.Network/virtualNetworks/subnets', hubName, 'AzureBastionSubnet') }, publicIPAddress: { id: fwPip.id } } } ]
  }
  dependsOn: [ hub ]
}

resource aks 'Microsoft.ContainerService/managedClusters@2024-02-01' = if (deployAks) {
  name: 'aks-never'
  location: location
}

resource gateway 'Microsoft.Network/virtualNetworkGateways@2023-11-01' = {
  name: 'vgw-hub'
  location: location
  properties: {
    gatewayType: 'Vpn'
    vpnType: 'RouteBased'
    sku: { name: 'VpnGw2AZ', tier: 'VpnGw2AZ' }
    enableBgp: true
    bgpSettings: { asn: 65010 }
    ipConfigurations: [ { name: 'cfg', properties: { subnet: { id: '${hub.id}/subnets/GatewaySubnet' }, publicIPAddress: { id: fwPip.id } } } ]
  }
  dependsOn: [ hub ]
}

resource nicApp 'Microsoft.Network/networkInterfaces@2023-11-01' = {
  name: 'nic-app'
  location: location
  properties: {
    ipConfigurations: [ { name: 'ipconfig1', properties: { privateIPAllocationMethod: 'Static', privateIPAddress: '10.1.1.10', subnet: { id: spoke.properties.subnets[0].id } } } ]
  }
}

resource nicShared 'Microsoft.Network/networkInterfaces@2023-11-01' = {
  name: 'nic-shared'
  location: location
  properties: {
    ipConfigurations: [ { name: 'ipconfig1', properties: { privateIPAllocationMethod: 'Dynamic', subnet: { id: hub.properties.subnets[3].id } } } ]
  }
}

resource vms 'Microsoft.Compute/virtualMachines@2024-03-01' = [for v in [ { name: 'vm-app', nic: nicApp.id }, { name: 'vm-shared', nic: nicShared.id } ]: {
  name: v.name
  location: location
  properties: { networkProfile: { networkInterfaces: [ { id: v.nic } ] } }
}]

resource storage 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'stpocketdata'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: { publicNetworkAccess: 'Disabled' }
}

resource zone 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.blob.core.windows.net'
  location: 'global'
}

resource zoneLinks 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = [for v in [ { name: hub.name, id: hub.id }, { name: spoke.name, id: spoke.id } ]: {
  parent: zone
  name: 'link-${v.name}'
  location: 'global'
  properties: { virtualNetwork: { id: v.id }, registrationEnabled: false }
}]

resource pe 'Microsoft.Network/privateEndpoints@2023-11-01' = {
  name: 'pe-st'
  location: location
  properties: {
    subnet: { id: spoke.properties.subnets[1].id }
    privateLinkServiceConnections: [ { name: 'blob', properties: { privateLinkServiceId: storage.id, groupIds: [ 'blob' ] } } ]
  }
}

output firewallIp string = firewallIp
