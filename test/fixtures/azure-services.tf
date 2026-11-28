# Azure services test network: the same network as azure-services.bicep, in Terraform (azurerm 4.x).
variable "location" {
  default = "westeurope"
}

variable "vpn_shared_key" {
  type      = string
  sensitive = true
}

locals {
  rg = "rg-services"
}

resource "azurerm_application_security_group" "web" {
  name                = "asg-web"
  location            = var.location
  resource_group_name = local.rg
}

resource "azurerm_network_security_group" "web" {
  name                = "nsg-web"
  location            = var.location
  resource_group_name = local.rg

  security_rule {
    name                                       = "allow-http-agw"
    priority                                   = 100
    direction                                  = "Inbound"
    access                                     = "Allow"
    protocol                                   = "Tcp"
    source_port_range                          = "*"
    destination_port_range                     = "80"
    source_address_prefix                      = "10.10.2.0/24"
    destination_application_security_group_ids = [azurerm_application_security_group.web.id]
  }
  security_rule {
    name                       = "deny-http-other"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "80"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = "*"
  }
}

resource "azurerm_network_security_group" "agw" {
  name                = "nsg-agw"
  location            = var.location
  resource_group_name = local.rg

  security_rule {
    name                       = "allow-gateway-manager"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "65200-65535"
    source_address_prefix      = "GatewayManager"
    destination_address_prefix = "*"
  }
  security_rule {
    name                       = "allow-http-internet"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "80"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }
}

resource "azurerm_firewall_policy" "base" {
  name                     = "fwp-base"
  location                 = var.location
  resource_group_name      = local.rg
  threat_intelligence_mode = "Deny"
}

resource "azurerm_firewall_policy" "app" {
  name                     = "fwp-app"
  location                 = var.location
  resource_group_name      = local.rg
  sku                      = "Premium"
  base_policy_id           = azurerm_firewall_policy.base.id
  threat_intelligence_mode = "Alert"

  intrusion_detection {
    mode = "Alert"
  }
}

resource "azurerm_firewall_policy_rule_collection_group" "app" {
  name               = "rcg-app"
  firewall_policy_id = azurerm_firewall_policy.app.id
  priority           = 200

  nat_rule_collection {
    name     = "dnat"
    priority = 100
    action   = "Dnat"
    rule {
      name                = "dnat-web"
      protocols           = ["TCP"]
      source_addresses    = ["*"]
      destination_address = "203.0.113.50"
      destination_ports   = ["8443"]
      translated_address  = "10.10.1.10"
      translated_port     = 80
    }
  }
  network_rule_collection {
    name     = "net"
    priority = 200
    action   = "Allow"
    rule {
      name                  = "dns"
      protocols             = ["UDP"]
      source_addresses      = ["10.10.0.0/16"]
      destination_addresses = ["8.8.8.8"]
      destination_ports     = ["53"]
    }
  }
  application_rule_collection {
    name     = "app"
    priority = 300
    action   = "Allow"
    rule {
      name              = "microsoft"
      source_addresses  = ["10.10.0.0/16"]
      destination_fqdns = ["*.microsoft.com"]
      protocols {
        type = "Https"
        port = 443
      }
    }
  }
}

resource "azurerm_web_application_firewall_policy" "agw" {
  name                = "waf-agw"
  location            = var.location
  resource_group_name = local.rg

  custom_rules {
    name      = "blockBadNet"
    priority  = 10
    rule_type = "MatchRule"
    action    = "Block"
    match_conditions {
      match_variables {
        variable_name = "RemoteAddr"
      }
      operator           = "IPMatch"
      match_values       = ["198.51.100.0/24"]
    }
  }
  policy_settings {
    enabled = true
    mode    = "Prevention"
  }
  managed_rules {
    managed_rule_set {
      type    = "OWASP"
      version = "3.2"
    }
  }
}

resource "azurerm_cdn_frontdoor_firewall_policy" "fd" {
  name                = "waffdapp"
  resource_group_name = local.rg
  sku_name            = "Premium_AzureFrontDoor"
  mode                = "Prevention"

  managed_rule {
    type    = "Microsoft_DefaultRuleSet"
    version = "2.1"
    action  = "Block"
  }
}

resource "azurerm_virtual_network" "app" {
  name                = "vnet-app"
  location            = var.location
  resource_group_name = local.rg
  address_space       = ["10.10.0.0/16"]
}

resource "azurerm_subnet" "web" {
  name                 = "snet-web"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.app.name
  address_prefixes     = ["10.10.1.0/24"]
}

resource "azurerm_subnet" "agw" {
  name                 = "snet-agw"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.app.name
  address_prefixes     = ["10.10.2.0/24"]
}

resource "azurerm_subnet" "ilb" {
  name                 = "snet-ilb"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.app.name
  address_prefixes     = ["10.10.3.0/24"]
}

resource "azurerm_subnet" "pls" {
  name                                          = "snet-pls"
  resource_group_name                           = local.rg
  virtual_network_name                          = azurerm_virtual_network.app.name
  address_prefixes                              = ["10.10.4.0/24"]
  private_link_service_network_policies_enabled = false
}

resource "azurerm_subnet" "gateway" {
  name                 = "GatewaySubnet"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.app.name
  address_prefixes     = ["10.10.5.0/27"]
}

resource "azurerm_subnet" "route_server" {
  name                 = "RouteServerSubnet"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.app.name
  address_prefixes     = ["10.10.6.0/27"]
}

resource "azurerm_subnet" "dns_in" {
  name                 = "snet-dns-in"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.app.name
  address_prefixes     = ["10.10.7.0/28"]

  delegation {
    name = "resolver"
    service_delegation {
      name = "Microsoft.Network/dnsResolvers"
    }
  }
}

resource "azurerm_subnet" "dns_out" {
  name                 = "snet-dns-out"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.app.name
  address_prefixes     = ["10.10.7.16/28"]

  delegation {
    name = "resolver"
    service_delegation {
      name = "Microsoft.Network/dnsResolvers"
    }
  }
}

resource "azurerm_subnet" "firewall" {
  name                 = "AzureFirewallSubnet"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.app.name
  address_prefixes     = ["10.10.8.0/26"]
}

resource "azurerm_subnet_network_security_group_association" "web" {
  subnet_id                 = azurerm_subnet.web.id
  network_security_group_id = azurerm_network_security_group.web.id
}

resource "azurerm_subnet_network_security_group_association" "agw" {
  subnet_id                 = azurerm_subnet.agw.id
  network_security_group_id = azurerm_network_security_group.agw.id
}

resource "azurerm_virtual_network" "spoke2" {
  name                = "vnet-spoke2"
  location            = var.location
  resource_group_name = local.rg
  address_space       = ["10.20.0.0/16"]

  subnet {
    name             = "snet-spoke2"
    address_prefixes = ["10.20.1.0/24"]
  }
}

resource "azurerm_public_ip" "agw" {
  name                = "pip-agw"
  location            = var.location
  resource_group_name = local.rg
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_public_ip" "gw" {
  name                = "pip-gw"
  location            = var.location
  resource_group_name = local.rg
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_network_interface" "web1" {
  name                = "nic-web1"
  location            = var.location
  resource_group_name = local.rg

  ip_configuration {
    name                          = "ipconfig1"
    subnet_id                     = azurerm_subnet.web.id
    private_ip_address_allocation = "Static"
    private_ip_address            = "10.10.1.10"
  }
}

resource "azurerm_network_interface" "web2" {
  name                = "nic-web2"
  location            = var.location
  resource_group_name = local.rg

  ip_configuration {
    name                          = "ipconfig1"
    subnet_id                     = azurerm_subnet.web.id
    private_ip_address_allocation = "Static"
    private_ip_address            = "10.10.1.11"
  }
}

resource "azurerm_network_interface_application_security_group_association" "web1" {
  network_interface_id          = azurerm_network_interface.web1.id
  application_security_group_id = azurerm_application_security_group.web.id
}

resource "azurerm_network_interface_application_security_group_association" "web2" {
  network_interface_id          = azurerm_network_interface.web2.id
  application_security_group_id = azurerm_application_security_group.web.id
}

resource "azurerm_network_interface_backend_address_pool_association" "web1" {
  network_interface_id    = azurerm_network_interface.web1.id
  ip_configuration_name   = "ipconfig1"
  backend_address_pool_id = azurerm_lb_backend_address_pool.pool.id
}

resource "azurerm_network_interface_backend_address_pool_association" "web2" {
  network_interface_id    = azurerm_network_interface.web2.id
  ip_configuration_name   = "ipconfig1"
  backend_address_pool_id = azurerm_lb_backend_address_pool.pool.id
}

resource "azurerm_network_interface_application_gateway_backend_address_pool_association" "web1" {
  network_interface_id    = azurerm_network_interface.web1.id
  ip_configuration_name   = "ipconfig1"
  backend_address_pool_id = one(azurerm_application_gateway.agw.backend_address_pool).id
}

resource "azurerm_network_interface_application_gateway_backend_address_pool_association" "web2" {
  network_interface_id    = azurerm_network_interface.web2.id
  ip_configuration_name   = "ipconfig1"
  backend_address_pool_id = one(azurerm_application_gateway.agw.backend_address_pool).id
}

resource "azurerm_linux_virtual_machine" "web1" {
  name                  = "vm-web1"
  location              = var.location
  resource_group_name   = local.rg
  size                  = "Standard_B2s"
  admin_username        = "azureuser"
  network_interface_ids = [azurerm_network_interface.web1.id]
}

resource "azurerm_linux_virtual_machine" "web2" {
  name                  = "vm-web2"
  location              = var.location
  resource_group_name   = local.rg
  size                  = "Standard_B2s"
  admin_username        = "azureuser"
  network_interface_ids = [azurerm_network_interface.web2.id]
}

resource "azurerm_lb" "ilb" {
  name                = "ilb-web"
  location            = var.location
  resource_group_name = local.rg
  sku                 = "Standard"

  frontend_ip_configuration {
    name                          = "fe"
    subnet_id                     = azurerm_subnet.ilb.id
    private_ip_address_allocation = "Static"
    private_ip_address            = "10.10.3.10"
  }
}

resource "azurerm_lb_backend_address_pool" "pool" {
  name            = "pool"
  loadbalancer_id = azurerm_lb.ilb.id
}

resource "azurerm_lb_probe" "http" {
  name            = "probe-http"
  loadbalancer_id = azurerm_lb.ilb.id
  port            = 80
}

resource "azurerm_lb_rule" "http" {
  name                           = "http"
  loadbalancer_id                = azurerm_lb.ilb.id
  protocol                       = "Tcp"
  frontend_port                  = 80
  backend_port                   = 80
  frontend_ip_configuration_name = "fe"
  backend_address_pool_ids       = [azurerm_lb_backend_address_pool.pool.id]
  probe_id                       = azurerm_lb_probe.http.id
}

resource "azurerm_application_gateway" "agw" {
  name                = "agw-web"
  location            = var.location
  resource_group_name = local.rg
  firewall_policy_id  = azurerm_web_application_firewall_policy.agw.id

  sku {
    name     = "WAF_v2"
    tier     = "WAF_v2"
    capacity = 1
  }
  gateway_ip_configuration {
    name      = "gwip"
    subnet_id = azurerm_subnet.agw.id
  }
  frontend_ip_configuration {
    name                 = "fe-public"
    public_ip_address_id = azurerm_public_ip.agw.id
  }
  frontend_port {
    name = "port-80"
    port = 80
  }
  backend_address_pool {
    name = "pool-web"
  }
  backend_http_settings {
    name                  = "http-80"
    port                  = 80
    protocol              = "Http"
    cookie_based_affinity = "Disabled"
    request_timeout       = 30
  }
  http_listener {
    name                           = "listener-http"
    frontend_ip_configuration_name = "fe-public"
    frontend_port_name             = "port-80"
    protocol                       = "Http"
  }
  request_routing_rule {
    name                       = "rule-web"
    rule_type                  = "Basic"
    priority                   = 100
    http_listener_name         = "listener-http"
    backend_address_pool_name  = "pool-web"
    backend_http_settings_name = "http-80"
  }
}

resource "azurerm_private_link_service" "web" {
  name                                        = "pls-web"
  location                                    = var.location
  resource_group_name                         = local.rg
  load_balancer_frontend_ip_configuration_ids = [azurerm_lb.ilb.frontend_ip_configuration[0].id]

  nat_ip_configuration {
    name      = "nat"
    subnet_id = azurerm_subnet.pls.id
    primary   = true
  }
}

resource "azurerm_firewall" "app" {
  name                = "fw-app"
  location            = var.location
  resource_group_name = local.rg
  sku_name            = "AZFW_VNet"
  sku_tier            = "Premium"
  firewall_policy_id  = azurerm_firewall_policy.app.id

  ip_configuration {
    name                 = "cfg"
    subnet_id            = azurerm_subnet.firewall.id
    public_ip_address_id = azurerm_public_ip.gw.id
  }
}

resource "azurerm_virtual_network_gateway" "vpn" {
  name                = "vgw-app"
  location            = var.location
  resource_group_name = local.rg
  type                = "Vpn"
  vpn_type            = "RouteBased"
  sku                 = "VpnGw1AZ"

  ip_configuration {
    name                 = "cfg"
    subnet_id            = azurerm_subnet.gateway.id
    public_ip_address_id = azurerm_public_ip.gw.id
  }
}

resource "azurerm_virtual_network_gateway" "er" {
  name                = "ergw-app"
  location            = var.location
  resource_group_name = local.rg
  type                = "ExpressRoute"
  sku                 = "ErGw1AZ"

  ip_configuration {
    name                 = "cfg"
    subnet_id            = azurerm_subnet.gateway.id
    public_ip_address_id = azurerm_public_ip.gw.id
  }
}

resource "azurerm_local_network_gateway" "branch" {
  name                = "lng-branch"
  location            = var.location
  resource_group_name = local.rg
  gateway_address     = "198.51.100.10"
  address_space       = ["192.168.10.0/24"]
}

resource "azurerm_virtual_network_gateway_connection" "branch" {
  name                       = "cn-branch"
  location                   = var.location
  resource_group_name        = local.rg
  type                       = "IPsec"
  virtual_network_gateway_id = azurerm_virtual_network_gateway.vpn.id
  local_network_gateway_id   = azurerm_local_network_gateway.branch.id
  shared_key                 = var.vpn_shared_key

  ipsec_policy {
    dh_group         = "DHGroup14"
    ike_encryption   = "AES256"
    ike_integrity    = "SHA256"
    ipsec_encryption = "AES256"
    ipsec_integrity  = "SHA256"
    pfs_group        = "PFS14"
    sa_lifetime      = 27000
  }
}

resource "azurerm_express_route_circuit" "hq" {
  name                  = "erc-hq"
  location              = var.location
  resource_group_name   = local.rg
  service_provider_name = "Equinix"
  peering_location      = "Amsterdam"
  bandwidth_in_mbps     = 1000

  sku {
    tier   = "Premium"
    family = "MeteredData"
  }
}

resource "azurerm_express_route_circuit_peering" "private" {
  peering_type                  = "AzurePrivatePeering"
  express_route_circuit_name    = azurerm_express_route_circuit.hq.name
  resource_group_name           = local.rg
  peer_asn                      = 65020
  primary_peer_address_prefix   = "172.16.0.0/30"
  secondary_peer_address_prefix = "172.16.0.4/30"
  vlan_id                       = 100
}

resource "azurerm_virtual_network_gateway_connection" "er" {
  name                         = "cn-er"
  location                     = var.location
  resource_group_name          = local.rg
  type                         = "ExpressRoute"
  virtual_network_gateway_id   = azurerm_virtual_network_gateway.er.id
  express_route_circuit_id     = azurerm_express_route_circuit.hq.id
  express_route_gateway_bypass = true
}

resource "azurerm_route_server" "app" {
  name                             = "rs-app"
  location                         = var.location
  resource_group_name              = local.rg
  sku                              = "Standard"
  subnet_id                        = azurerm_subnet.route_server.id
  public_ip_address_id             = azurerm_public_ip.gw.id
  branch_to_branch_traffic_enabled = true
}

resource "azurerm_route_server_bgp_connection" "web1" {
  name            = "peer-web1"
  route_server_id = azurerm_route_server.app.id
  peer_asn        = 65030
  peer_ip         = "10.10.1.10"
}

resource "azurerm_private_dns_resolver" "app" {
  name                = "dnspr-app"
  location            = var.location
  resource_group_name = local.rg
  virtual_network_id  = azurerm_virtual_network.app.id
}

resource "azurerm_private_dns_resolver_inbound_endpoint" "in" {
  name                    = "in"
  location                = var.location
  private_dns_resolver_id = azurerm_private_dns_resolver.app.id

  ip_configurations {
    subnet_id                    = azurerm_subnet.dns_in.id
    private_ip_allocation_method = "Static"
    private_ip_address           = "10.10.7.4"
  }
}

resource "azurerm_private_dns_resolver_outbound_endpoint" "out" {
  name                    = "out"
  location                = var.location
  private_dns_resolver_id = azurerm_private_dns_resolver.app.id
  subnet_id               = azurerm_subnet.dns_out.id
}

resource "azurerm_private_dns_resolver_dns_forwarding_ruleset" "corp" {
  name                                       = "rs-corp"
  location                                   = var.location
  resource_group_name                        = local.rg
  private_dns_resolver_outbound_endpoint_ids = [azurerm_private_dns_resolver_outbound_endpoint.out.id]
}

resource "azurerm_private_dns_resolver_forwarding_rule" "corp" {
  name                      = "corp"
  dns_forwarding_ruleset_id = azurerm_private_dns_resolver_dns_forwarding_ruleset.corp.id
  domain_name               = "corp.contoso.com."

  target_dns_servers {
    ip_address = "192.168.10.53"
    port       = 53
  }
}

resource "azurerm_private_dns_resolver_virtual_network_link" "app" {
  name                      = "link-app"
  dns_forwarding_ruleset_id = azurerm_private_dns_resolver_dns_forwarding_ruleset.corp.id
  virtual_network_id        = azurerm_virtual_network.app.id
}

resource "azurerm_storage_account" "web" {
  name                     = "stpocketweb"
  location                 = var.location
  resource_group_name      = local.rg
  account_tier             = "Standard"
  account_replication_type = "LRS"
}

resource "azurerm_traffic_manager_profile" "app" {
  name                   = "tm-app"
  resource_group_name    = local.rg
  traffic_routing_method = "Priority"

  dns_config {
    relative_name = "pocket-app"
    ttl           = 30
  }
  monitor_config {
    protocol = "HTTP"
    port     = 80
    path     = "/"
  }
}

resource "azurerm_traffic_manager_azure_endpoint" "agw" {
  name               = "agw"
  profile_id         = azurerm_traffic_manager_profile.app.id
  target_resource_id = azurerm_public_ip.agw.id
  priority           = 1
}

resource "azurerm_traffic_manager_external_endpoint" "dr" {
  name       = "dr"
  profile_id = azurerm_traffic_manager_profile.app.id
  target     = "dr.contoso.com"
  priority   = 2
}

resource "azurerm_cdn_frontdoor_profile" "app" {
  name                = "fd-app"
  resource_group_name = local.rg
  sku_name            = "Premium_AzureFrontDoor"
}

resource "azurerm_cdn_frontdoor_endpoint" "app" {
  name                     = "pocket-app"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.app.id
}

resource "azurerm_cdn_frontdoor_origin_group" "web" {
  name                     = "web"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.app.id

  load_balancing {
    sample_size                 = 4
    successful_samples_required = 3
  }
}

resource "azurerm_cdn_frontdoor_origin" "storage" {
  name                           = "storage"
  cdn_frontdoor_origin_group_id  = azurerm_cdn_frontdoor_origin_group.web.id
  host_name                      = "stpocketweb.blob.core.windows.net"
  origin_host_header             = "stpocketweb.blob.core.windows.net"
  priority                       = 1
  weight                         = 1000
  enabled                        = true
  certificate_name_check_enabled = true
}

resource "azurerm_cdn_frontdoor_route" "default" {
  name                          = "default"
  cdn_frontdoor_endpoint_id     = azurerm_cdn_frontdoor_endpoint.app.id
  cdn_frontdoor_origin_group_id = azurerm_cdn_frontdoor_origin_group.web.id
  cdn_frontdoor_origin_ids      = [azurerm_cdn_frontdoor_origin.storage.id]
  patterns_to_match             = ["/*"]
  supported_protocols           = ["Https"]
  forwarding_protocol           = "HttpsOnly"
}

resource "azurerm_cdn_frontdoor_security_policy" "waf" {
  name                     = "waf"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.app.id

  security_policies {
    firewall {
      cdn_frontdoor_firewall_policy_id = azurerm_cdn_frontdoor_firewall_policy.fd.id
      association {
        domain {
          cdn_frontdoor_domain_id = azurerm_cdn_frontdoor_endpoint.app.id
        }
        patterns_to_match = ["/*"]
      }
    }
  }
}

resource "azurerm_virtual_wan" "pocket" {
  name                = "vwan-pocket"
  location            = var.location
  resource_group_name = local.rg
}

resource "azurerm_virtual_hub" "weu" {
  name                = "hub-weu"
  location            = var.location
  resource_group_name = local.rg
  address_prefix      = "10.200.0.0/23"
  sku                 = "Standard"
  virtual_wan_id      = azurerm_virtual_wan.pocket.id
}

resource "azurerm_virtual_hub_connection" "spoke2" {
  name                      = "conn-spoke2"
  virtual_hub_id            = azurerm_virtual_hub.weu.id
  remote_virtual_network_id = azurerm_virtual_network.spoke2.id
}

resource "azurerm_firewall" "hub" {
  name                = "fw-hub"
  location            = var.location
  resource_group_name = local.rg
  sku_name            = "AZFW_Hub"
  sku_tier            = "Standard"
  firewall_policy_id  = azurerm_firewall_policy.base.id

  virtual_hub {
    virtual_hub_id  = azurerm_virtual_hub.weu.id
    public_ip_count = 1
  }
}

resource "azurerm_virtual_hub_routing_intent" "weu" {
  name           = "intent"
  virtual_hub_id = azurerm_virtual_hub.weu.id

  routing_policy {
    name         = "internet"
    destinations = ["Internet"]
    next_hop     = azurerm_firewall.hub.id
  }
  routing_policy {
    name         = "private"
    destinations = ["PrivateTraffic"]
    next_hop     = azurerm_firewall.hub.id
  }
}
