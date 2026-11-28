# AWS test network: VPC peering, transit gateway with its default route table, Site-to-Site VPN,
# Route 53 private zone and Resolver, VPC endpoints, and security group rules as separate resources.
locals {
  region = "us-east-1"
}

resource "aws_vpc" "a" {
  cidr_block           = "10.40.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "vpc-a" }
}

resource "aws_vpc" "b" {
  cidr_block = "10.41.0.0/16"
  tags       = { Name = "vpc-b" }
}

resource "aws_vpc" "c" {
  cidr_block = "10.42.0.0/16"
  tags       = { Name = "vpc-c" }
}

resource "aws_vpn_gateway" "b" {
  vpc_id = aws_vpc.b.id
  tags   = { Name = "vgw-b" }
}

resource "aws_customer_gateway" "dc" {
  bgp_asn    = 65050
  ip_address = "198.51.100.77"
  type       = "ipsec.1"
  tags       = { Name = "cgw-dc" }
}

resource "aws_vpn_connection" "dc" {
  vpn_gateway_id      = aws_vpn_gateway.b.id
  customer_gateway_id = aws_customer_gateway.dc.id
  type                = "ipsec.1"
  static_routes_only  = true
  tags                = { Name = "vpn-dc" }
}

resource "aws_vpn_connection_route" "dc" {
  vpn_connection_id      = aws_vpn_connection.dc.id
  destination_cidr_block = "192.168.50.0/24"
}

resource "aws_ec2_transit_gateway" "core" {
  amazon_side_asn = 64600
  tags            = { Name = "tgw-core" }
}

resource "aws_vpc_peering_connection" "a_c" {
  vpc_id      = aws_vpc.a.id
  peer_vpc_id = aws_vpc.c.id
  auto_accept = true
  tags        = { Name = "pcx-a-c" }
}

resource "aws_route_table" "a" {
  vpc_id = aws_vpc.a.id
  route {
    cidr_block         = "10.41.0.0/16"
    transit_gateway_id = aws_ec2_transit_gateway.core.id
  }
  route {
    cidr_block                = "10.42.0.0/16"
    vpc_peering_connection_id = aws_vpc_peering_connection.a_c.id
  }
  tags = { Name = "rt-a" }
}

resource "aws_route_table" "b" {
  vpc_id           = aws_vpc.b.id
  propagating_vgws = [aws_vpn_gateway.b.id]
  tags             = { Name = "rt-b" }
}

resource "aws_route" "b_to_a" {
  route_table_id         = aws_route_table.b.id
  destination_cidr_block = "10.40.0.0/16"
  transit_gateway_id     = aws_ec2_transit_gateway.core.id
}

resource "aws_route_table" "c" {
  vpc_id = aws_vpc.c.id
  route {
    cidr_block                = "10.40.0.0/16"
    vpc_peering_connection_id = aws_vpc_peering_connection.a_c.id
  }
  tags = { Name = "rt-c" }
}

resource "aws_subnet" "a_app" {
  vpc_id            = aws_vpc.a.id
  cidr_block        = "10.40.1.0/24"
  availability_zone = "${local.region}a"
  tags              = { Name = "a-app" }
}

resource "aws_subnet" "b_app" {
  vpc_id            = aws_vpc.b.id
  cidr_block        = "10.41.1.0/24"
  availability_zone = "${local.region}a"
  tags              = { Name = "b-app" }
}

resource "aws_subnet" "c_app" {
  vpc_id            = aws_vpc.c.id
  cidr_block        = "10.42.1.0/24"
  availability_zone = "${local.region}a"
  tags              = { Name = "c-app" }
}

resource "aws_route_table_association" "a" {
  subnet_id      = aws_subnet.a_app.id
  route_table_id = aws_route_table.a.id
}

resource "aws_route_table_association" "b" {
  subnet_id      = aws_subnet.b_app.id
  route_table_id = aws_route_table.b.id
}

resource "aws_route_table_association" "c" {
  subnet_id      = aws_subnet.c_app.id
  route_table_id = aws_route_table.c.id
}

resource "aws_ec2_transit_gateway_vpc_attachment" "a" {
  transit_gateway_id = aws_ec2_transit_gateway.core.id
  vpc_id             = aws_vpc.a.id
  subnet_ids         = [aws_subnet.a_app.id]
  tags               = { Name = "att-a" }
}

resource "aws_ec2_transit_gateway_vpc_attachment" "b" {
  transit_gateway_id = aws_ec2_transit_gateway.core.id
  vpc_id             = aws_vpc.b.id
  subnet_ids         = [aws_subnet.b_app.id]
  tags               = { Name = "att-b" }
}

resource "aws_security_group" "app" {
  name   = "sg-app"
  vpc_id = aws_vpc.a.id
}

resource "aws_security_group_rule" "app_https" {
  type              = "ingress"
  security_group_id = aws_security_group.app.id
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
}

resource "aws_vpc_security_group_egress_rule" "app_all" {
  security_group_id = aws_security_group.app.id
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_security_group" "b" {
  name   = "sg-b"
  vpc_id = aws_vpc.b.id
}

resource "aws_vpc_security_group_ingress_rule" "b_https" {
  security_group_id = aws_security_group.b.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "10.0.0.0/8"
}

resource "aws_vpc_security_group_egress_rule" "b_all" {
  security_group_id = aws_security_group.b.id
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_security_group" "c" {
  name   = "sg-c"
  vpc_id = aws_vpc.c.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "a" {
  ami                    = "ami-123"
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.a_app.id
  private_ip             = "10.40.1.10"
  vpc_security_group_ids = [aws_security_group.app.id]
  tags                   = { Name = "ec2-a" }
}

resource "aws_instance" "b" {
  ami                    = "ami-123"
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.b_app.id
  private_ip             = "10.41.1.10"
  vpc_security_group_ids = [aws_security_group.b.id]
  tags                   = { Name = "ec2-b" }
}

resource "aws_instance" "c" {
  ami                    = "ami-123"
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.c_app.id
  private_ip             = "10.42.1.10"
  vpc_security_group_ids = [aws_security_group.c.id]
  tags                   = { Name = "ec2-c" }
}

resource "aws_route53_zone" "internal" {
  name = "internal.pocket"
  vpc {
    vpc_id = aws_vpc.a.id
  }
}

resource "aws_route53_zone_association" "c" {
  zone_id = aws_route53_zone.internal.zone_id
  vpc_id  = aws_vpc.c.id
}

resource "aws_route53_record" "api" {
  zone_id = aws_route53_zone.internal.zone_id
  name    = "api.internal.pocket"
  type    = "A"
  ttl     = 60
  records = ["10.40.1.10"]
}

resource "aws_route53_resolver_endpoint" "inbound" {
  name               = "r53-in"
  direction          = "INBOUND"
  security_group_ids = [aws_security_group.app.id]
  ip_address {
    subnet_id = aws_subnet.a_app.id
    ip        = "10.40.1.53"
  }
}

resource "aws_route53_resolver_endpoint" "outbound" {
  name               = "r53-out"
  direction          = "OUTBOUND"
  security_group_ids = [aws_security_group.app.id]
  ip_address {
    subnet_id = aws_subnet.a_app.id
  }
}

resource "aws_route53_resolver_rule" "corp" {
  name                 = "fwd-corp"
  domain_name          = "corp.example"
  rule_type            = "FORWARD"
  resolver_endpoint_id = aws_route53_resolver_endpoint.outbound.id
  target_ip {
    ip = "192.168.50.53"
  }
}

resource "aws_route53_resolver_rule_association" "corp_a" {
  resolver_rule_id = aws_route53_resolver_rule.corp.id
  vpc_id           = aws_vpc.a.id
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id          = aws_vpc.a.id
  service_name    = "com.amazonaws.${local.region}.s3"
  route_table_ids = [aws_route_table.a.id]
  tags            = { Name = "vpce-s3" }
}

resource "aws_vpc_endpoint" "sqs" {
  vpc_id              = aws_vpc.a.id
  service_name        = "com.amazonaws.${local.region}.sqs"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [aws_subnet.a_app.id]
  security_group_ids  = [aws_security_group.app.id]
  private_dns_enabled = true
  tags                = { Name = "vpce-sqs" }
}
