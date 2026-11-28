# Hub-spoke test network: the same network as hub-spoke.bicep, in Terraform (azurerm 4.x).
variable "location" {
  type    = string
  default = "westeurope"
}

variable "hub_space" {
  default = "10.0.0.0/16"
}

variable "deploy_bastion" {
  default = true
}

locals {
  firewall_ip = cidrhost(cidrsubnet(var.hub_space, 10, 4), 4) # 10.0.1.4
  rg          = "rg-net"
  spoke_subnets = {
    "snet-app" = "10.1.1.0/24"
    "snet-pe"  = "10.1.2.0/24"
  }
}

resource "azurerm_network_security_group" "app" {
  name                = "nsg-app"
  location            = var.location
  resource_group_name = local.rg

  security_rule {
    name                       = "allow-https-vnet"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = "*"
  }
  security_rule {
    name                       = "deny-admin-internet"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_ranges    = ["22", "3389"]
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }
}

resource "azurerm_network_security_group" "shared" {
  name                = "nsg-shared"
  location            = var.location
  resource_group_name = local.rg
}

resource "azurerm_network_security_rule" "shared_ssh" {
  name                        = "allow-ssh-spoke"
  priority                    = 110
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefixes     = ["10.1.0.0/16"]
  destination_address_prefix  = "*"
  resource_group_name         = local.rg
  network_security_group_name = azurerm_network_security_group.shared.name
}

resource "azurerm_route_table" "spoke" {
  name                          = "rt-spoke"
  location                      = var.location
  resource_group_name           = local.rg
  bgp_route_propagation_enabled = false

  route {
    name                   = "default-to-fw"
    address_prefix         = "0.0.0.0/0"
    next_hop_type          = "VirtualAppliance"
    next_hop_in_ip_address = local.firewall_ip
  }
}

resource "azurerm_virtual_network" "hub" {
  name                = "vnet-hub"
  location            = var.location
  resource_group_name = local.rg
  address_space       = [var.hub_space]
}

resource "azurerm_subnet" "fw" {
  name                 = "AzureFirewallSubnet"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = [cidrsubnet(var.hub_space, 10, 4)]
}

resource "azurerm_subnet" "bastion" {
  name                 = "AzureBastionSubnet"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.2.0/26"]
}

resource "azurerm_subnet" "gateway" {
  name                 = "GatewaySubnet"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.3.0/27"]
}

resource "azurerm_subnet" "shared" {
  name                 = "snet-shared"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.4.0/24"]
}

resource "azurerm_subnet_network_security_group_association" "shared" {
  subnet_id                 = azurerm_subnet.shared.id
  network_security_group_id = azurerm_network_security_group.shared.id
}

resource "azurerm_virtual_network" "spoke" {
  name                = "vnet-spoke"
  location            = var.location
  resource_group_name = local.rg
  address_space       = ["10.1.0.0/16"]

  subnet {
    name             = "snet-app"
    address_prefixes = [local.spoke_subnets["snet-app"]]
    security_group   = azurerm_network_security_group.app.id
  }
  subnet {
    name             = "snet-pe"
    address_prefixes = [lookup(local.spoke_subnets, "snet-pe")]
  }
}

resource "azurerm_subnet_route_table_association" "app" {
  subnet_id      = "${azurerm_virtual_network.spoke.id}/subnets/snet-app"
  route_table_id = azurerm_route_table.spoke.id
}

resource "azurerm_virtual_network_peering" "spoke_to_hub" {
  name                      = "spoke-to-hub"
  resource_group_name       = local.rg
  virtual_network_name      = azurerm_virtual_network.spoke.name
  remote_virtual_network_id = azurerm_virtual_network.hub.id
  use_remote_gateways       = true
  allow_forwarded_traffic   = true
}

resource "azurerm_virtual_network_peering" "hub_to_spoke" {
  name                      = "hub-to-spoke"
  resource_group_name       = local.rg
  virtual_network_name      = azurerm_virtual_network.hub.name
  remote_virtual_network_id = azurerm_virtual_network.spoke.id
  allow_gateway_transit     = true
  allow_forwarded_traffic   = true
}

resource "azurerm_firewall_policy" "hub" {
  name                     = "fwp-hub"
  location                 = var.location
  resource_group_name      = local.rg
  threat_intelligence_mode = "Deny"
}

resource "azurerm_public_ip" "fw" {
  name                = "pip-fw"
  location            = var.location
  resource_group_name = local.rg
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_firewall" "hub" {
  name                = "fw-hub"
  location            = var.location
  resource_group_name = local.rg
  sku_name            = "AZFW_VNet"
  sku_tier            = "Premium"
  firewall_policy_id  = azurerm_firewall_policy.hub.id

  ip_configuration {
    name                 = "cfg"
    subnet_id            = azurerm_subnet.fw.id
    public_ip_address_id = azurerm_public_ip.fw.id
  }
}

resource "azurerm_bastion_host" "hub" {
  count               = var.deploy_bastion ? 1 : 0
  name                = "bas-hub"
  location            = var.location
  resource_group_name = local.rg
  sku                 = "Standard"

  ip_configuration {
    name                 = "cfg"
    subnet_id            = azurerm_subnet.bastion.id
    public_ip_address_id = azurerm_public_ip.fw.id
  }
}

resource "azurerm_virtual_network_gateway" "hub" {
  name                = "vgw-hub"
  location            = var.location
  resource_group_name = local.rg
  type                = "Vpn"
  vpn_type            = "RouteBased"
  sku                 = "VpnGw2AZ"
  bgp_enabled         = true

  bgp_settings {
    asn = 65010
  }
  ip_configuration {
    name                 = "cfg"
    subnet_id            = azurerm_subnet.gateway.id
    public_ip_address_id = azurerm_public_ip.fw.id
  }
}

resource "azurerm_network_interface" "app" {
  name                = "nic-app"
  location            = var.location
  resource_group_name = local.rg

  ip_configuration {
    name                          = "ipconfig1"
    subnet_id                     = "${azurerm_virtual_network.spoke.id}/subnets/snet-app"
    private_ip_address_allocation = "Static"
    private_ip_address            = "10.1.1.10"
  }
}

resource "azurerm_network_interface" "shared" {
  name                = "nic-shared"
  location            = var.location
  resource_group_name = local.rg

  ip_configuration {
    name                          = "ipconfig1"
    subnet_id                     = azurerm_subnet.shared.id
    private_ip_address_allocation = "Dynamic"
  }
}

resource "azurerm_linux_virtual_machine" "app" {
  name                  = "vm-app"
  location              = var.location
  resource_group_name   = local.rg
  size                  = "Standard_B2s"
  admin_username        = "azureuser"
  network_interface_ids = [azurerm_network_interface.app.id]
}

resource "azurerm_linux_virtual_machine" "shared" {
  name                  = "vm-shared"
  location              = var.location
  resource_group_name   = local.rg
  size                  = "Standard_B2s"
  admin_username        = "azureuser"
  network_interface_ids = [azurerm_network_interface.shared.id]
}

resource "azurerm_storage_account" "data" {
  name                          = "stpocketdata"
  location                      = var.location
  resource_group_name           = local.rg
  account_tier                  = "Standard"
  account_replication_type      = "LRS"
  public_network_access_enabled = false
}

resource "azurerm_private_dns_zone" "blob" {
  name                = "privatelink.blob.core.windows.net"
  resource_group_name = local.rg
}

resource "azurerm_private_dns_zone_virtual_network_link" "hub" {
  name                  = "link-vnet-hub"
  resource_group_name   = local.rg
  private_dns_zone_name = azurerm_private_dns_zone.blob.name
  virtual_network_id    = azurerm_virtual_network.hub.id
}

resource "azurerm_private_dns_zone_virtual_network_link" "spoke" {
  name                  = "link-vnet-spoke"
  resource_group_name   = local.rg
  private_dns_zone_name = azurerm_private_dns_zone.blob.name
  virtual_network_id    = azurerm_virtual_network.spoke.id
}

resource "azurerm_private_endpoint" "st" {
  name                = "pe-st"
  location            = var.location
  resource_group_name = local.rg
  subnet_id           = "${azurerm_virtual_network.spoke.id}/subnets/snet-pe"

  private_service_connection {
    name                           = "blob"
    private_connection_resource_id = azurerm_storage_account.data.id
    subresource_names              = ["blob"]
    is_manual_connection           = false
  }
}

output "firewall_ip" {
  value = local.firewall_ip
}
