# Pocket Cloud: Overview

> NOTE: This document uses ASD-STE100 Simplified Technical English. See also [DESIGN.md](DESIGN.md) (why each part was chosen) and [SECURITY-FAQ.md](SECURITY-FAQ.md) (short answers on security). [REBUILD.md](REBUILD.md) is a brief to build the project again.

## 1. Purpose

Pocket Cloud is a browser tool to build, test and describe cloud networks. It joins two earlier projects into one page:

- The AZ-700 Packet Tracer: draw Azure and AWS networks, send a test packet and see each hop.
- The Goose IaC Portal: fill in a form and get Terraform, Bicep or ARM code for an Azure resource.

The tool does these jobs:

- Draw VNets, AWS VPCs, subnets, policies and services on a canvas. Trace packets and read the Advisor.
- Create a resource from a goose-style form. The tool adds it to the canvas and shows its Terraform, Bicep and ARM code. The form has 25 resources: the 15 goose resources, and 10 network resources such as subnets, firewalls, gateways and load balancers.
- Import Terraform (`.tf`), Bicep (`.bicep`) or ARM (`.json`) files. The tool adds their networks and resources to the canvas.
- Export the Azure items on the canvas as one Terraform, Bicep or ARM template.
- Load seven preset labs with expected test results.

The tool is a simulation. It does not connect to Azure or AWS, and it does not deploy anything.

## 2. Contents

| File | Function | External access |
|---|---|---|
| `index.html` | Page layout, the **Traffic** form and the **Import IaC** button | None |
| `style.css` | Page style | None |
| `ui.js` | Canvas, palette, inspector, traffic panel, **IaC** tab, save and open | Reads files that you open or import. Writes `localStorage`, downloaded files and the clipboard. |
| `engine.js` | Simulation engine: routing, security rules, services, Advisor | None |
| `scenarios.js` | Seven preset labs | None |
| `iac.js` | Resource catalog, form validation, Terraform, Bicep and ARM writers. A port of `goose_iac_portal/iac.py`. | None |
| `importer.js` | Reads Terraform, Bicep and ARM files and makes canvas items | None |
| `exporter.js` | Writes the Azure items on the canvas as one Terraform, Bicep and ARM template, through the `iac.js` writers | None |
| `test/*.test.js` | Unit tests for the engine, labs, code writers and importer | Reads files in `test/` |
| `tools/check-real-tools.js` | Builds each builder resource and variant with the real tools: `az bicep build`, `az bicep decompile` and, when it is installed, `terraform validate` | Writes to a temporary folder. Starts `az` and `terraform`. |
| `test/golden_iac.json.gz` | Output of the Python original for 2449 inputs. `test/iac.test.js` compares the port with it. | None |
| `test/fixtures/` | Two Azure networks (hub-spoke and services) as Terraform, Bicep and ARM, and one AWS network as Terraform. Each ARM file is its Bicep file compiled by `az bicep build`. | None |

## 3. System diagram

```mermaid
flowchart LR
  user["You<br/>browser"]
  files["Your .tf, .bicep<br/>or .json files"]
  subgraph app["Pocket Cloud"]
    ui["ui.js<br/>canvas, panels, IaC tab"]
    iac["iac.js<br/>catalog and code writers"]
    imp["importer.js<br/>parse and map"]
    engine["engine.js<br/>trace and Advisor"]
    labs["scenarios.js<br/>preset labs"]
  end
  store["localStorage<br/>azpt.topo"]
  out["Downloads<br/>main.tf, main.bicep, main.json"]
  user -->|"draw, form values, trace"| ui
  files -->|"Import IaC"| ui
  ui -->|"form values"| iac
  iac -->|"code and ARM template"| ui
  ui -->|"file text or builder ARM"| imp
  imp -->|"new items and notes"| ui
  labs --> ui
  ui -->|"topology and flow"| engine
  engine -->|"hops and findings"| ui
  ui <-->|"autosave"| store
  ui -->|"Save"| out
```

## 4. Requirements

- A browser from 2022 or later (Edge, Chrome or Firefox).
- Node.js 18 or later, only to run the tests.
- No packages, no internet connection and no credentials.
- To deploy the generated code: Terraform 1.x with azurerm 4.81 or later, or the Azure CLI with Bicep.

## 5. Procedure: set the credentials

The tool does not use credentials. The generated code needs these values at deploy time:

| Resource | Terraform variable | Bicep or ARM parameter |
|---|---|---|
| Linux Virtual Machine | `admin_ssh_public_key`, `admin_username` | `adminSshPublicKey`, `adminUsername` |
| Azure SQL Database | `sql_admin_password` (sensitive) | `sqlAdminPassword` (secure) |

WARNING: Do not write the SQL password into a `.tfvars` file or a parameter file that you commit. Use a pipeline secret variable or Key Vault.

1. For Terraform, set the password as an environment variable, for example `TF_VAR_sql_admin_password`.
2. For Terraform, set `ARM_SUBSCRIPTION_ID`. The azurerm 4.x provider must have a subscription.
3. For Bicep or ARM, give the parameter on the deploy command, or use a Key Vault reference.

## 6. Procedure: run

### 6.1 Open the page

1. Open `index.html` in your browser.

If your browser blocks scripts on `file://` pages, use a local server:

1. Do this command in the repository folder: `python -m http.server 8766 --bind 127.0.0.1`
2. Go to `http://127.0.0.1:8766`.

### 6.2 Create a resource with the form

1. Click the **IaC** tab on the right.
2. Under **Create a resource**, select a resource in **Resource**.
3. Change the values in the form.
4. Select the formats next to **Output as**.
5. Keep **Add to canvas** selected to draw the resource.
6. Click **Honk! Create**.
7. If the tool shows errors, correct the fields and click **Honk! Create** again.
8. Select a code tab. Click **Copy** or **Save…**.

NOTE: A Linux VM goes into a subnet that is on the canvas already. Create the VNet first, or type the names of a VNet and subnet that are on the canvas.

NOTE: The subnet, peering, firewall, Bastion, VPN gateway, load balancer, Application Gateway and private endpoint forms use a VNet that exists already. The form suggests the names of the VNets, subnets, NSGs, route tables, NAT gateways and PaaS services on the canvas. The firewall, Bastion and VPN gateway need subnets with the exact names `AzureFirewallSubnet`, `AzureBastionSubnet` and `GatewaySubnet`. Make them with the **Subnet** form first.

NOTE: The Resource Group, Public IP Address, Log Analytics, Sentinel and alert resources give code only. They have no canvas item.

### 6.3 Import Terraform, Bicep or ARM files

1. Click **Import IaC** in the top bar. You can also click **Choose files…** in the **IaC** tab.
2. Select one or more `.tf`, `.bicep` or `.json` files. Select all `.tf` files of one module together.
3. Read the import report in the **IaC** tab. It lists the items it added and the items it skipped.
4. Read the **Advisor** tab, then trace packets.

### 6.4 Export the canvas

1. Click **Export IaC** in the top bar. You can also click **Export canvas** in the **IaC** tab.
2. If necessary, change the **Resource group** and the **Location**. A blank location means the region of the first VNet.
3. Read the export report. It lists the items that the template does not contain, and why.
4. Select a code tab. Click **Copy** or **Save…**.

NOTE: The template contains the Azure items only. AWS items, internet hosts, P2S clients, on-premises servers, AVNM and Global Reach are not in it. The report says which items it skipped.

NOTE: One template has one location. If the VNets on the canvas are in different regions, the report says which VNets move.

NOTE: Passwords, VPN shared keys, the SSH key and the ExpressRoute provider are deploy-time parameters. The canvas values of the VPN keys are not copied.

### 6.5 Typical workflow

```mermaid
flowchart TD
  a["1. Import your IaC files<br/>or load a lab"]
  b["2. Add resources<br/>IaC tab or palette"]
  c["3. Read the Advisor tab"]
  d["4. Trace a packet<br/>Traffic panel"]
  e["5. Change one setting<br/>and trace again"]
  f["6. Export the canvas<br/>main.tf, main.bicep, main.json"]
  a --> b --> c --> d --> e --> d
  e --> f
```

The packet tracer works as in the AZ-700 Packet Tracer. Its README has the full procedure for the palette, the **Traffic** panel and the Network Watcher views.

## 7. How it works

### 7.1 Create a resource

1. `drawIac()` in `ui.js` builds the **IaC** tab. `pickRes()` builds the form from the `fields` list of the resource in `iac.js`.
2. `honk()` reads the form values and calls `generate()` in `iac.js`.
3. `validate()` checks each field: pattern, choice list, number range and the cross-field check.
4. If there are errors, the tool shows them and clears the code box.
5. If there are no errors, the Terraform, Bicep and ARM writers make the code.
6. For the canvas, `honk()` makes the ARM template and gives it to `importFiles()` in `importer.js`. Thus the form and an uploaded file go to the canvas through the same code.

### 7.2 Import a file

```mermaid
sequenceDiagram
  autonumber
  participant ui as ui.js
  participant imp as importer.js
  participant eng as engine.js
  ui->>imp: importFiles(files, topology, engine)
  imp->>imp: lex() and Parser make a syntax tree
  imp->>imp: ev() works out parameters, variables, loops and references
  imp->>imp: Terraform blocks become ARM-shaped records
  imp->>imp: toItems() maps records to canvas items
  imp->>eng: createItem(), nextFreeIp(), nextPublicIp()
  imp-->>ui: new items and notes
  ui->>ui: addItems() places them and refreshes the canvas
```

1. `formatOf()` selects the reader from the file extension, then from the content.
2. The lexer and the `Parser` class read HCL, Bicep and ARM expressions. They are written by hand and work in linear time.
3. `ev()` works out values: parameter and variable defaults, `locals`, loops (`for`, ARM `copy`), conditions, `resourceId()`, `format()`, `concat()`, `cidrsubnet()` and others.
4. A value that the importer cannot work out becomes "unknown". The importer does not guess it. The report says which item it skipped.
5. `fromTerraform()` changes each Terraform block to an ARM-shaped record through the `TF` table. Associations, for example `azurerm_subnet_network_security_group_association`, change the target record.
6. `toItems()` makes items in this order: networks, policies, subnets, PaaS services, resources in subnets, peerings. A reference finds an item from the same file first, then an item on the canvas with the same name.

The importer supports these types:

| Area | Azure (ARM type or Terraform `azurerm_` type) | AWS (Terraform) |
|---|---|---|
| Networks | virtual network, subnet, peering, Virtual WAN hub, hub connection, routing intent, local network gateway (on-premises site) | `aws_vpc`, `aws_subnet`, `aws_internet_gateway`, `aws_vpn_gateway`, `aws_customer_gateway` (on-premises site) |
| Policies | NSG and rules, ASG, route table and routes, NAT gateway, firewall policy with rule collection groups, WAF policy (Application Gateway and Front Door), private DNS zone, links and A records | `aws_security_group` and rule resources, `aws_route_table`, `aws_route`, transit gateway route tables and routes, Route 53 private hosted zone and records, Resolver rules |
| Resources | VM with its NIC, load balancer, Application Gateway, Azure Firewall (also in a hub), Bastion, VPN and ExpressRoute gateway, Route Server, DNS Private Resolver, Private Link service, private endpoint | `aws_instance`, `aws_nat_gateway`, Route 53 Resolver endpoints, VPC endpoints (Gateway and Interface) |
| Global and links | Front Door (Standard and Premium), Traffic Manager, ExpressRoute circuit, VPN and ExpressRoute connections | `aws_ec2_transit_gateway` and VPC attachments, `aws_vpc_peering_connection`, `aws_vpn_connection`, Direct Connect gateway and associations |
| PaaS | storage account, SQL server, Key Vault, web app | none |

NOTE: The importer reads one instance of a Terraform resource that has `count` or `for_each`. It does not read `dynamic` blocks or modules. The report says so.

NOTE: The importer does not read Direct Connect virtual interfaces, because Terraform does not name the on-premises site. It does not read VPN gateways inside a Virtual WAN hub. A public load balancer goes into the subnet of its first backend VM.

NOTE: A transit gateway with default route table association or propagation gets a route table named `<transit gateway>-default`, as AWS makes one.

NOTE: Azure runs firewall rule collection groups by group priority, then collections by their priority. When a policy has more than one group, the importer sets each rule priority to group priority × 100000 + collection priority, so the order stays the same.

### 7.3 Canvas export

`exportTopology()` in `exporter.js` makes the same resource model that the builder makes. Thus the `iac.js` writers render it with the same escape rules:

1. It gives each item an Azure name. It replaces characters that Azure does not permit and makes each name unique for its resource type. A storage account name gets lowercase letters and numbers only.
2. It writes one or more resources for each item. For example, a VM becomes a NIC, a VM and a public IP. A firewall policy gets one rule collection group.
3. Subnets are inside their VNet in ARM and Bicep, and separate `azurerm_subnet` resources in Terraform.
4. Private DNS zone names and Azure service host names use `environment()`. Thus the Bicep linter does not report hard-coded cloud host names.

```mermaid
flowchart LR
  canvas["Canvas items"] --> exp["exporter.js<br/>exportTopology()"]
  exp -- "Ref, Param, Expr, Block" --> writers["iac.js<br/>Terraform, Bicep, ARM writers"]
  writers --> code["main.tf, main.bicep, main.json"]
  code -- "test only" --> imp["importer.js"]
  imp --> canvas2["Canvas items again"]
```

The test does a round trip: it exports each lab, imports the code again and runs the lab flows on the result. The flows must give the same result as on the original canvas. Seven flows are different by design, because they use items that are not exported.

### 7.4 Code writers

`iac.js` is a line-by-line port of `iac.py` from the Goose IaC Portal. Each resource has one `arm()` function, and the ARM and Bicep writers both use it. Thus ARM and Bicep always describe the same resources. Each resource also has a `tf()` function for Terraform. Small helpers copy Python behaviour, for example `repr()`, `json.dumps()`, `ipaddress` error text and `uuid5()`. Thus the error messages and the Sentinel rule IDs are the same as in the original.

The 10 networking resources are Pocket Cloud additions. They use the same writers and the same field rules. Two small changes in the writers support them:

- A subnet or a peering in a VNet that is already in Azure has no `dependsOn` for the VNet. The VNet is not in the template.
- A private DNS zone name can be an expression, for example `privatelink.blob.${environment().suffixes.storage}`. Then the Bicep linter does not report a hard-coded cloud host name. The importer reads `environment()` as the public Azure cloud.

## 8. Test

1. Do this command in the repository folder: `node --test`
2. Make sure that the output shows `fail 0`.

The suite has these parts:

| Test file | What it checks |
|---|---|
| `engine`, `aws`, `aws2`, `review`, `scenarios` | The packet tracer rules and the labs, as in the AZ-700 Packet Tracer |
| `iac.test.js` | The port gives the same code and errors as the Python original for 2449 inputs |
| `iac-network-edge.test.js` | Field limits, the structure of the generated code (each `dependsOn` and symbol exists), free text that stays literal, and the VPN key that stays a parameter |
| `iac-network.test.js` | Field rules of the networking resources. A hub network built form by form: at each step Terraform, Bicep and ARM give the same items, and traces follow Azure rules. |
| `exporter.test.js` | Export of each lab, the test networks and a canvas with every PaaS kind. All three formats import to the same items, the fields stay the same, and the lab flows give the same result. |
| `importer-types.test.js` | Edge cases for each imported Azure and AWS resource type, and a check that no VPN shared key reaches the items |
| `importer-edge.test.js` | Edge cases for each format, the item map and random damage to the fixtures |
| `importer.test.js` | One network as Terraform, Bicep and compiled ARM gives the same items. Traces on the result follow Azure and AWS rules. Bad and hostile files give an error, not a crash. |

The Python original was checked with `terraform validate`, `terraform fmt -check` (azurerm 4.81) and `az bicep build` (Bicep 0.49.2). The port gives the same bytes, so these results apply to it too.

To check the builder output with the real tools, do this command: `node tools/check-real-tools.js`. The script runs `terraform` only when it is on the PATH.

On 2026-11-28 and 2026-11-29 the script checked 47 variants of all 25 resources. It also checked the canvas export of the 7 labs, the 2 Azure test networks and a canvas with every PaaS kind. The results:

| Tool | Result |
|---|---|
| `az bicep build` (Bicep 0.49.2) | No errors and no linter warnings |
| `az bicep decompile` on the ARM JSON | No errors. The Sentinel rule is not decompiled, because the decompiler cannot read its extension scope. |
| `terraform init`, `validate` (Terraform 1.17.2, azurerm 4.81.0) | Valid |
| `terraform fmt -check` | No changes |

NOTE: The Terraform binary came from releases.hashicorp.com. Its SHA-256 matched `terraform_1.17.2_SHA256SUMS`, and the signature on that file was good (HashiCorp key C874 011F 0AB4 0511 0D02 1055 3436 5D94 72D7 468F).

## 9. Security notes

The tool has no server, no credentials and no network calls. The risks are untrusted files: a topology file, or a Terraform, Bicep or ARM file from another person.

### Untrusted files

| Control | Where | Result |
|---|---|---|
| Text goes into the page as text only | `ui.js`, function `el()` uses `createElement` and text nodes. `report()` and the other panels build nodes with `el()`. The code has no `innerHTML`. | Names and notes from a file cannot add script to the page. |
| Size limit before the read | `ui.js`, the `#iacfile` change handler, and `importer.js` `importFiles()` | Files over 5 MB in total are rejected. |
| Item limit | `importer.js` `toItems()` `add()`, and `ui.js` `addItems()` | One import cannot make more than 3000 items, and the canvas cannot go over 3000 items. |
| Loop limits | `importer.js` `azCall()` `range()`, `armValue()` copy loops | A loop count over 3000 becomes "unknown" and makes no items. |
| Work budget | `importer.js` `spend()`, called by `ev()` and `armValue()` | Loops and functions that multiply stop after 2 million steps with an error. A file cannot freeze the tab. |
| Value size limit | `importer.js` `ev()`, the `call` case | A function result over 100000 list entries or 1 million characters becomes "unknown". |
| Interpolation depth limit | `importer.js` `closeBrace()`, `subExpr()` | More than 32 levels of `${...}` gives an error. |
| Record limit | `importer.js` `fromArm()` `walk()` | A file with more than 30000 resources gives an error. |
| VPN shared keys stay out of the canvas | `importer.js` `toItems()`, `psk()` | The importer never copies a shared key from a file. Both ends of each tunnel get the placeholder `imported-psk`, so the tunnel still works in the simulation. |
| No prototype in parsed objects and lookup tables | `importer.js` `obj()` and `nproto()` use `Object.create(null)` | A `__proto__` or `constructor` key in a file cannot change JavaScript objects or match a table entry. |
| No code from files | `importer.js` | The importer has no `eval`, no `Function` and no `RegExp` made from file text. |
| Linear lexers | `importer.js` `lex()`, `readString()`, `closeBrace()` | Long or crafted input cannot freeze the tab. |
| Deep levels | `importer.js` `importFiles()` | A file that is nested too deeply gives an error message. |
| Open checks the topology file | `ui.js` `parseTopo()` | As in the AZ-700 Packet Tracer: size, item count and item type checks. |

### Generated code

| Control | Where | Result |
|---|---|---|
| Canvas names become Azure names | `exporter.js` `info()`, `clean()`, `rn()` | A name in the export has only the characters that Azure permits, so canvas text cannot add code or change a reference. |
| Canvas secrets are not exported | `exporter.js` `param()` | VPN keys, the SQL password and the SSH key are secure deploy-time parameters. The canvas VPN keys are not copied. |
| Options checked in the exporter | `exporter.js` `exportTopology()`, and `ui.js` `exportCanvas()` | A resource group or location with a quote or a line break is rejected. It cannot break out of the Bicep header comment. |
| Lookup tables use own keys only | `exporter.js` `own()` | Canvas text such as `constructor` finds no table entry. |
| Linear time on a large canvas | `exporter.js` `info()` label counter, `asgIdx`, `itemIdx` | 4000 similar names export in about 0.1 s. |
| The SQL password and SSH key are deploy-time parameters | `iac.js` `SQL_PW`, `SSH_KEY` | Secrets are never in the code. |
| HCL escapes | `iac.js` `q()`, `tpl()` | `"`, `\`, `${` and `%{` become plain text. |
| Bicep escapes | `iac.js` `bicepStr()` | `'`, `\` and `${` become plain text. |
| ARM `[` escape | `iac.js` `toArm()` | A string that starts with `[` becomes `[[`. |
| Strict field patterns | `iac.js` field `pattern` and `check` | Names, CIDRs, ports and priorities have only the permitted characters. |

NOTE: The importer does not read secrets from the files.

WARNING: A VPN shared key that you type in the inspector goes into a saved topology file. Do not type a real key into the tool.

NOTE: The page has no Content Security Policy, because `file://` pages handle `'self'` in different ways in each browser.

NOTE: `.gitignore` excludes `.claude/`, so the local dev-server configuration is not committed.
