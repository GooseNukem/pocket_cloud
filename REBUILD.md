# Rebuild brief: cloud network simulator and IaC tool

> NOTE: This document uses ASD-STE100 Simplified Technical English. It is a brief for an AI agent that builds the project from zero. It has no source code and no names from the original code. See also [README.md](README.md), [DESIGN.md](DESIGN.md) and [SECURITY-FAQ.md](SECURITY-FAQ.md).

## 1. Goal and users

Build a browser tool that lets a cloud network engineer draw Azure and AWS networks, send a test packet through them and see each hop. The same tool makes Terraform, Bicep and ARM code for Azure resources, reads such files back onto the canvas and writes the canvas as code. The users are people who study for Azure networking exams and engineers who want to check a network design before they deploy it.

The tool is a simulation. It does not connect to a cloud and it does not deploy anything.

## 2. Requirements: platform

1. The tool must be one static HTML page with plain script files. It must open from disk and from a local static web server.
2. The tool must have no server, no account, no build step and no package dependency at run time. It must make no network request.
3. The tool must work in Edge, Chrome and Firefox from 2022 or later.
4. The simulation engine must be pure logic with no page code. Node.js 18 or later must be able to run it in tests.
5. The tests must use the Node.js built-in test runner (`node --test`) and no test framework.

## 3. Requirements: canvas and simulation

1. The tool must show a canvas, a palette and an inspector for the selected item. It must also show a **Policies** tab, an **Advisor** tab, an **IaC** tab and a **Traffic** panel.
2. The canvas must support these Azure item types: virtual network, subnet, on-premises site, Virtual WAN hub, virtual machine or network appliance, load balancer (public, internal and gateway chaining), Application Gateway with WAF, Azure Firewall, VPN gateway, ExpressRoute gateway, Bastion, private endpoint, Private Link service, Route Server, DNS Private Resolver, Front Door, Traffic Manager, ExpressRoute circuit, PaaS service (storage, SQL, Key Vault, web app), internet host, point-to-site client, NSG, application security group, route table, NAT gateway, private DNS zone, WAF policy, firewall policy, Virtual Network Manager, VNet peering, site-to-site VPN connection, ExpressRoute connection, hub connection and Global Reach.
3. The canvas must support these AWS item types: VPC, EC2 instance, NAT gateway, security group, network ACL, route table, VPC peering, Site-to-Site VPN, transit gateway with route tables and attachments, Direct Connect gateway, virtual interface and association, service endpoint, Gateway and Interface VPC endpoints, Route 53 private hosted zone, and Route 53 Resolver inbound and outbound endpoints and forwarding rules.
4. The user must be able to add, move, edit and delete items, and to link items.
5. A trace can start from a VM, EC2 instance, internet host, P2S client, Application Gateway or firewall. The trace form has these fields: source, destination (address or name), protocol (TCP, UDP or ICMP) and port. It also has host header, path, payload and a "through Bastion" option. The payload is one of: normal, SQL injection, cross-site scripting, false positive, DDoS and exploit.
6. A trace must show each hop in order, with the reason for each pass or block. It must end with a final result: delivered or blocked. A trace must stop after 40 hops, to end loops.
7. The engine must apply the rules that the real platforms apply. At least:
   - Longest-prefix route choice, with user-defined routes before gateway routes before system routes; next hop types include virtual appliance, internet and none.
   - NSG and security group rules by priority, with the default rules, service tags and application security groups. AWS security groups are stateful and network ACLs are stateless; an ACL needs a rule for the reply on the ephemeral port range.
   - Azure Firewall policy: network rules, application rules with FQDNs, and rule collection group and collection priority order.
   - VNet peering is not transitive. Gateway transit and "use remote gateway" change what is reachable.
   - VPN and ExpressRoute connections need matching settings (shared key, IPsec policy). A mismatch must block the trace.
   - Private endpoints and private DNS: the name resolves to the private address only when a linked private zone exists. Otherwise it resolves to the public address. DNS Private Resolver and conditional forwarders work between on-premises and cloud.
   - Front Door and Application Gateway: listener, path rule, backend health, WAF policy in Prevention or Detection mode, and origin lock. A WAF in Prevention mode blocks the attack payloads; Detection mode only logs them.
   - Load balancer: health probe, rule ports, and backends that are not healthy are skipped.
   - NAT gateway for outbound traffic, and the default outbound address of a subnet that lets it.
   - Virtual Network Manager admin rules run before NSG rules. Some subnets (gateway, Bastion, firewall, Route Server) are exempt.
   - DDoS Network Protection on a VNet changes the result of a flood payload.
   - Transit gateway route tables, associations and propagation; Direct Connect association with a virtual private gateway.
   - Gateway and Interface VPC endpoints.
8. The tool must have an Advisor tab. It must list configuration errors and warnings that it finds without a trace. Examples: a Bastion subnet whose NSG blocks the Bastion ports, a gateway subnet with the wrong name, overlapping address spaces, and a firewall with no route to it.
9. The engine must support IPv4 only. It must trace one packet at a time and need not track return paths for Azure items.
10. The tool must have seven preset labs. Each lab has a description, a set of items and a list of test flows. Each test flow has a label, a flow and an expected result (delivered or blocked). The user must be able to run all test flows of a lab and see which ones pass. The labs are:
    1. Hub-spoke with Azure Firewall and a site-to-site VPN to an on-premises site.
    2. Web delivery with Front Door, Application Gateway with WAF and a load balancer. An SQL-injection flow must be blocked. An origin-lock flow must be blocked.
    3. Private access, hybrid DNS and point-to-site. It has a private endpoint with a private zone, a DNS Private Resolver and a service endpoint with a policy. It also has a Private Link service and a macOS P2S client on Entra ID.
    4. Virtual WAN secured hub with routing intent, ExpressRoute and Global Reach.
    5. Virtual Network Manager admin rules, a Route Server with a network appliance, a NAT gateway and DDoS protection.
    6. Multicloud: Azure, AWS and on-premises.
    7. An AWS hub with a transit gateway, Direct Connect, Route 53 and VPC endpoints.
11. The tool must have buttons for **Load** (a lab), **New**, **Save**, **Open**, **Import IaC** and **Export IaC**. It must save the canvas in the browser automatically and restore it at the next start.

## 4. Requirements: resource builder (IaC tab)

1. The IaC tab must have a **Create a resource** form with 25 resources. There are 15 general Azure resources, for example resource group, virtual network, storage account, Key Vault, Linux VM and Azure SQL. Others are public IP, Log Analytics, Sentinel and alert rules. There are 10 network resources: subnet, peering, firewall, Bastion, VPN gateway, load balancer, Application Gateway, private endpoint, NSG and similar.
2. The form for each resource must come from a list of fields. A field has a name, a type (text, choice, number, true/false, list or table) and a default. It also has a rule (pattern, allowed values, number range, or a check).
3. The tool must check the form before it writes code. It must also check fields together. Examples: overlapping subnets, a reserved BGP ASN, a reserved SQL or VM admin name. If a value is wrong, the tool must show the error next to the field and write no code.
4. The user must be able to pick one or more output formats: Terraform, Bicep and ARM JSON. Each format has a tab with **Copy** and **Save** buttons.
5. The ARM and Bicep outputs must describe the same resources. The Terraform output is a separate translation, because the Terraform names and structure differ.
6. The Terraform output must use the azurerm provider 4.81 or later (`~> 4.81`). It must pass `terraform validate` and `terraform fmt -check`. The Bicep output must pass `az bicep build` with no error and no linter warning.
7. With **Add to canvas** selected, the tool must draw the new resource on the canvas. The canvas item must come from the same conversion as an imported file (see section 5). Resource group, public IP, Log Analytics, Sentinel and alert resources give code only.
8. Defaults must be secure (see section 8).
9. The user can turn off some security controls. Examples: no WAF, WAF in Detection mode, a public load balancer, or a firewall rule from any source to any destination. Then the Bicep and Terraform code must start with a WARNING comment. ARM JSON has no comments, so it cannot show the warning.
10. Some names must be exact, for example a firewall needs a subnet named `AzureFirewallSubnet`. The form must suggest such names from the items on the canvas.

## 5. Requirements: import

1. The user must be able to import one or more `.tf`, `.bicep` and `.json` (ARM) files together. All `.tf` files of one module are given together. The tool must choose the reader from the file extension and, if that is not clear, from the content.
2. The importer must read Terraform (HCL), Bicep and ARM template syntax with its own parsers. It must read the part of each language that describes network resources:
   - Parameters, variables, locals, outputs that are not needed can be ignored, but defaults must be used.
   - Loops (`for`, `copy`), conditions, string interpolation and the common functions (resource ID, format, concat, CIDR subnet and similar).
3. A value that the importer cannot work out must become "unknown". The importer must not guess. The import report must say which item it skipped and why.
4. The importer must read the Azure and AWS resource types of section 3, items 2 and 3, as far as Terraform and ARM describe them. This includes associations, for example a Terraform resource that links an NSG to a subnet.
5. Terraform and Bicep must be translated to one common internal shape that is like an ARM resource. One mapper must make the canvas items from it, so the three formats give the same items.
6. The mapper must make items in this order: networks, policies, subnets, PaaS services, resources in subnets, peerings. A reference must find an item from the same files first. Then it must look for an item on the canvas with the same name.
7. The importer must read one instance of a Terraform resource that has `count` or `for_each`. It need not read `dynamic` blocks or modules. The report must say so.
8. Terraform does not name the on-premises site of a Direct Connect virtual interface. A VPN gateway can be inside a Virtual WAN hub. For these items the importer may skip the item. The report must say so.
9. A transit gateway can have default route table association or propagation. Then the importer must make a route table named after the gateway plus `-default`.
10. A firewall policy can have more than one rule collection group. Then the importer must keep the Azure order: group priority, then collection priority. One way: rule priority = group priority x 100000 + collection priority.
11. The IaC tab must show the import report. It must list the items that were added and the items that were skipped.

## 6. Requirements: export

1. The user must be able to export the Azure items on the canvas as one Terraform, Bicep or ARM template. The user can set the resource group and the location. A blank location means the region of the first VNet.
2. The export must use the same resource model and writers as the builder. Then the escape rules and the format are the same.
3. The export must change each canvas name to a valid Azure name. It must keep only the characters that Azure permits for that resource type. The name must be unique for the type. A storage account name has lowercase letters and numbers only.
4. One item can give more than one resource. For example, a VM gives a NIC, a VM and a public IP.
5. In ARM and Bicep the subnets must be inside the VNet. In Terraform they must be separate subnet resources. A resource in a subnet needs an explicit dependency on the VNet in ARM.
6. In ARM and Bicep, Azure service host names and private DNS zone names must use the cloud environment function. Then the Bicep linter reports no hard-coded host name.
7. The template has one location. When the VNets are in different regions, the report must say which VNets move.
8. AWS items, internet hosts, P2S clients, on-premises servers, Virtual Network Manager and Global Reach are not in the template. The export report must list each item that it skipped and why.
9. VPN shared keys, the SQL password, the SSH key and the ExpressRoute provider must be deploy-time parameters.

## 7. Inputs and outputs

| Input or output | Format | Limits |
|---|---|---|
| Saved canvas | A JSON object with an `items` array and an optional lab number. Each item has a string `id`, a known `type`, a `name` and the fields of its type. | At most 5 million characters and 3000 items. Items with an unknown type or a repeated ID are dropped. |
| Imported IaC | `.tf`, `.bicep`, `.json` files | At most 5 MB in total. At most 3000 items from one import. At most 30000 resources in one file. |
| Builder form values | Fields in the form | The rules of each field |
| Generated code | `main.tf`, `main.bicep`, `main.json` | Text files, saved by the user |
| Trace result | Hops, each with a device, a message and a pass or block mark, then delivered or blocked | At most 40 hops |

Small example of a saved canvas (two items):

```json
{
  "lab": -1,
  "items": [
    { "id": "v1", "type": "vnet", "name": "vnet-a", "region": "eastus", "addressSpace": "10.0.0.0/16", "x": 100, "y": 80 },
    { "id": "s1", "type": "subnet", "name": "web", "parent": "v1", "prefix": "10.0.0.0/24" }
  ]
}
```

Small example of a trace request and result:

```text
Request: source vm-1, destination 10.1.0.4, TCP, port 443, payload normal
Result:  hop 1 vm-1 (NSG outbound: allowed) -> hop 2 firewall (rule allow-web: allowed) -> hop 3 vm-2 (NSG inbound: allowed) -> delivered
```

Small example of a form and its output: the resource "Virtual network" with name `vnet-a` and address space `10.0.0.0/16`. It gives a Terraform `azurerm_virtual_network` block and a Bicep `Microsoft.Network/virtualNetworks` resource. It also gives the same resource in an ARM `resources` array.

## 8. Design decisions that are constraints

| Decision | Reason |
|---|---|
| Static page, no server | No install, no account and no network. No server for an attacker to reach. |
| Plain JavaScript, no framework, no build, no packages | The page opens from disk. No supply chain. |
| Store the canvas as one JSON object in browser storage, with save and open as files | One user and one small object. A database adds a dependency and no benefit. |
| One common model for ARM and Bicep, and a separate translation for Terraform | ARM and Bicep always describe the same resources. Terraform differs too much for a conversion. |
| Own parsers for the three languages | The real tools do not run in a browser without a server or a large download. Only the network subset is needed. |
| One import shape (ARM-like records) and one mapper to canvas items | A fix applies to all three formats, and tests can demand identical items. |
| The builder adds canvas items through the importer | One conversion from code to canvas. A form resource and an uploaded file give the same items. |
| The export reuses the builder writers | Same escape rules and same checked output. |
| Subnets inside the VNet in ARM and Bicep, separate in Terraform | A new deployment of a VNet without subnets tries to delete them in ARM and Bicep. Separate subnet resources in Terraform let each subnet have its own associations. The provider says not to mix both ways. |
| Azure only in the export, one location for each template | The writers are Azure only, and a resource group deployment has one location. |
| Secrets are deploy-time parameters | Generated code goes into repositories. |
| Cloud host names from the environment function | The Bicep linter reports literal cloud host names. |
| azurerm 4.x | It is the current provider. Attribute names follow it. It needs a subscription ID. |
| Check the output with the real tools | String checks cannot see a wrong attribute name. |
| If an earlier generator exists in another language, port it line by line and compare its output with golden output | Same code and same error text, and the comparison finds port mistakes. This applies only if you have such a generator; otherwise write the writers to the rules in sections 4 and 6. |

## 9. Security requirements

1. The tool must have no login, no credentials and no network request.
2. The tool must put all text from files and from the canvas into the page as text. It must never use HTML insertion. Names and notes from a file must not add script to the page.
3. The tool must reject IaC files over 5 MB in total before it reads them. It must reject a saved canvas over 5 million characters. It must cap imports and the canvas at 3000 items, and a file at 30000 resources.
4. A loop count over 3000 must become "unknown" and make no items.
5. The importer must have a shared work budget (2 million steps) for loops and functions that multiply. When the budget ends, the import must stop with an error. The tab must not freeze.
6. A function result with more than 100000 list entries or 1 million characters must become "unknown".
7. More than 32 levels of nested interpolation must give an error. A file that is nested too deeply must give an error and not a crash.
8. The lexers must work in linear time. Lookups must use indexes, not repeated scans.
9. The importer must not run code from files. It must have no `eval`, no `Function` and no regular expression from file text.
10. Objects and lookup tables that use keys from files must have no prototype. A key such as `__proto__` or `constructor` must not change JavaScript objects or match a table entry.
11. The importer must never copy a VPN shared key from a file. Both ends of each tunnel get a fixed placeholder, so the tunnel still works in the simulation.
12. Generated code must never hold a password or a key. The SQL password, the VPN shared keys and the SSH key are secure parameters (ARM `securestring`, Bicep `@secure()`, Terraform `sensitive`). The VPN key that a user types on the canvas must not be copied into the code.
13. Each writer must escape text for its language, so that free text stays text. Terraform: `"`, `\`, `${`, `%{`. Bicep: `'`, `\`, `${`. ARM: a string that starts with `[` gets `[[`.
14. Form fields must have strict patterns for names, CIDRs, ports and priorities. One-line fields must reject control characters and line breaks. Multi-line fields must reject control characters but keep line breaks and tabs.
15. The export must reject a resource group or location that has a quote or a line break. Then nothing can break out of a Bicep comment.
16. The builder defaults must be secure:
    - Storage: HTTPS only, TLS 1.2, no anonymous blob access, no public network access.
    - Key Vault: RBAC, purge protection, no public access.
    - SQL: TLS 1.2, no public access.
    - Linux VM: SSH key only, no public IP.
    - Subnet: private, with no default outbound access.
    - Application Gateway: WAF in Prevention mode.
17. The README must say plainly what the tool does not protect against:
    - Other code on the same browser origin can read the unencrypted browser storage.
    - There is no Content Security Policy, because file pages treat `'self'` differently in each browser.
    - The user's own deployment and Terraform state.
    - Non-public Azure clouds.
    - A simulation is not a real network.

## 10. Edge cases that the tests found

Your rebuild must handle these cases. Write a test for each one.

- Hostile text stays literal text in every free-text field, in all three formats. It does not change the structure of the code. Test quotes, line breaks, `${`, `%{`, a leading `[`, `__proto__` and `constructor`.
- A canvas with 4000 similar names exports in well under one second (no quadratic loops).
- Random damage to the test files gives an error or a partial result with notes. It never gives a crash or a freeze. Damage includes cut text, wrong brackets, empty files, deep nesting and huge numbers.
- A topology can have an item with a wrong type, a repeated ID, a missing name or a non-list value in a list field. The tool cleans or rejects it, and never crashes.
- A VPN shared key in an imported file does not reach the canvas.
- The same network written as Terraform, as Bicep and as ARM gives the same canvas items. Make the ARM file by compiling the Bicep file. Traces on the items give the same results.
- A round trip works: export each lab, import the code again and run the lab flows on the result. The results must match the original lab. Flows that use items that are not exported (for example AWS or P2S) are allowed to differ, and the test must list them.
- Names that Azure does not permit (spaces, upper case in storage names, long names) become valid unique names.
- A Terraform resource with `count` or `for_each` gives one item and a note.
- A public load balancer goes into the subnet of its first backend VM.
- A subnet or a peering in a VNet that is already in Azure (not in the template) has no dependency on that VNet.

## 11. Acceptance checks

The rebuild works when all of these are true:

1. `node --test` shows `fail 0`.
2. The seven labs load, and each test flow of each lab gives its expected result.
3. For at least 2400 form inputs, the generated code and the error text match your reference output exactly. If you have no reference, write a golden file and check that it does not change by accident.
4. Each of the 25 form resources, with its variants, gives Bicep that builds with `az bicep build`. There must be no error and no linter warning. Its Terraform must pass `terraform init`, `validate` and `fmt -check` with azurerm 4.81 or later. Run these tools in a manual script, not in the test suite, because they need installed tools.
5. The three-format test (section 10) passes for a hub-and-spoke network and an Azure services network. An AWS network in Terraform gives the expected VPC items.
6. The round-trip test passes for all seven labs.
7. Hostile input in each security requirement of section 9 gives a controlled error and does not freeze the tab.
8. The page has no `innerHTML` use, no `eval` and no network request, and the generated code has no secret value.
9. You can open the page from disk and create a hub network with the form. You can import a file, trace a packet and export the canvas.

## 12. Out of scope

- Deploying anything to Azure or AWS, or any call to a cloud API.
- Accounts, login, sharing or a server-side store.
- IPv6.
- Return-path and state tracking for Azure items, and operating system firewalls.
- Terraform modules and `dynamic` blocks in the importer.
- AWS items in the export. Non-public Azure clouds.
- Azure resources outside networking and the 15 general resources (beyond the PaaS kinds on the canvas).
- A Content Security Policy.
