# Pocket Cloud: Design decisions

> NOTE: This document uses ASD-STE100 Simplified Technical English. See also [README.md](README.md), [SECURITY-FAQ.md](SECURITY-FAQ.md) and [REBUILD.md](REBUILD.md).

This file tells why each main part of Pocket Cloud is as it is. Each decision has the choice, the other options, the reason, and the cost. When a later change adds or changes a part, add a new decision. Do not rewrite the reasons of old decisions.

```mermaid
flowchart LR
  page["One static page<br/>index.html"] --> js["Plain JavaScript<br/>no framework, no build"]
  js --> engine["engine.js<br/>simulation"]
  js --> iac["iac.js<br/>port of goose iac.py"]
  js --> imp["importer.js<br/>own parsers"]
  js --> exp["exporter.js<br/>uses iac.js writers"]
  js --> store["localStorage and<br/>JSON files"]
```

## 1. One static page, with no server

- **Choice:** The tool is one HTML page with script files. It runs in the browser, from disk or from a local static server.
- **Other options:** A web server with an API (Node.js or Python). A desktop app, as the Goose IaC Portal was (Python tkinter).
- **Reason:** The AZ-700 Packet Tracer was already a static page. A static page needs no install, no account and no network. It has no server that an attacker can reach.
- **Cost:** The tool cannot share a canvas between people or keep it on a server. It cannot run Azure or Terraform tools.

## 2. Port the goose generator from Python to JavaScript

- **Choice:** `iac.js` is a line-by-line JavaScript port of `iac.py` from the Goose IaC Portal.
- **Other options:** Keep `iac.py` and call it through a local Python server. Run Python in the browser with WebAssembly (Pyodide).
- **Reason:** You chose "canvas and IaC code" for the builder. A port keeps one runtime and no server (decision 1). Pyodide downloads more than 10 MB and needs a network.
- **Cost:** The generator logic now has two copies. `test/iac.test.js` guards them: the JavaScript output must be byte-identical to the Python output for 2449 inputs. Helpers copy Python behaviour, for example `repr()`, `json.dumps()` and `uuid5()`.

## 3. Plain JavaScript, with no framework and no build step

- **Choice:** Browser JavaScript in plain script files. No npm packages, no TypeScript, no bundler.
- **Other options:** React or Vue, TypeScript, a bundler such as Vite.
- **Reason:** You can open `index.html` directly. There is no dependency supply chain. The packet tracer already used this style.
- **Cost:** The UI code builds the DOM by hand (`el()` in `ui.js`). There is no compile-time type check, so the tests must find type mistakes.

## 4. Browser storage and JSON files, with no database

- **Choice:** The canvas is one JSON object. `ui.js` keeps it in `localStorage` (key `azpt.topo`). **Save** and **Open** use JSON files.
- **Other options:** SQLite (in the browser through WebAssembly), IndexedDB, or a server database such as PostgreSQL.
- **Reason:** One user edits one small object at a time. A database adds a dependency and gives nothing that the tool uses: no queries, no concurrent users, no relations across many records.
- **Cost:** `localStorage` keeps about 5 MB for each browser. Another browser or computer does not see the canvas until you save and open a file.

## 5. One resource model for ARM and Bicep, and a separate one for Terraform

- **Choice:** Each builder resource has one `arm()` function. The ARM and Bicep writers both use it. Terraform has its own `tf()` function.
- **Other options:** Three separate templates for each resource. Generate Terraform from the ARM model.
- **Reason:** This is the goose design. ARM and Bicep then always describe the same resources. Terraform names and structure are too different for an automatic conversion.
- **Cost:** Each new resource needs two functions. The test that imports all three formats and compares the items finds differences between them.

## 6. Own parsers for Terraform, Bicep and ARM expressions

- **Choice:** `importer.js` has its own lexers, a parser and an evaluator for HCL, Bicep and ARM template expressions.
- **Other options:** The Bicep CLI or a Terraform HCL library (Go, or WebAssembly) to read the files.
- **Reason:** These tools are not available in a browser without a server or a large download (decision 1). The importer needs only the subset that describes network resources.
- **Cost:** The importer reads a subset of each language. A value that it cannot work out becomes "unknown", and the import report says what it skipped. It does not guess. Modules, `dynamic` blocks and more than one `count` instance are not read.

## 7. One shape for the import: ARM-shaped records

- **Choice:** Bicep and ARM become ARM-shaped records. Terraform blocks are translated to the same shape. One mapper (`toItems()`) makes canvas items from them.
- **Other options:** A separate mapper for each format.
- **Reason:** One mapper means that a fix applies to all three formats. The tests can then demand identical items from the three formats.
- **Cost:** Each Terraform type needs a translator in the `TF` table.

## 8. The builder adds items through the importer

- **Choice:** **Honk! Create** makes the ARM template of the resource and gives it to `importFiles()`.
- **Other options:** A second conversion from form values to canvas items.
- **Reason:** One conversion from IaC to the canvas. A builder resource and an uploaded file give the same items.
- **Cost:** The builder canvas path needs an ARM template, also when you select only Terraform.

## 9. The export uses the builder writers

- **Choice:** `exporter.js` makes the same resource model as the builder (`Ref`, `Param`, `Expr`, `Block`). The `iac.js` writers render it.
- **Other options:** Separate writers for the export.
- **Reason:** The export gets the same escape rules and the same Bicep and Terraform format, which the real tools checked.
- **Cost:** The writers got three small additions: `render()`, names that are expressions, and `$dependsOn` and `$armDependsOn`.

## 10. Subnets inside the VNet in ARM and Bicep, separate in Terraform

- **Choice:** The export writes subnets in the `subnets` property of the VNet for ARM and Bicep, and as `azurerm_subnet` resources for Terraform.
- **Other options:** Separate subnet resources in all three formats.
- **Reason:** In ARM and Bicep, a new deployment of a VNet without its subnets tries to delete them. In Terraform, separate `azurerm_subnet` resources let each subnet have its own associations. The azurerm documentation says not to mix them with inline subnet blocks.
- **Cost:** A resource that uses a subnet in ARM needs an explicit dependency on the VNet (`$armDependsOn`). Bicep finds it from the reference.

## 11. Azure only in the export, and one location for each template

- **Choice:** The export writes Azure items into one resource-group template with one location.
- **Other options:** Also AWS Terraform. One template for each region.
- **Reason:** The builder and the writers are Azure only. A resource-group deployment has one location by default.
- **Cost:** AWS items are not exported. When the VNets are in different regions, the report says which VNets move.

## 12. Secrets are deploy-time parameters

- **Choice:** VPN shared keys, the SQL password and the SSH key are secure parameters (ARM `securestring`, Bicep `@secure()`, Terraform `sensitive`). The importer does not copy shared keys into the canvas.
- **Other options:** Put the values from the form or the canvas in the code.
- **Reason:** Generated code goes into repositories. A secret in a repository is a leak.
- **Cost:** A deployment needs the values from a pipeline secret or Key Vault.

## 13. Cloud host names from `environment()`

- **Choice:** Private DNS zone names and Azure service host names in ARM and Bicep use `environment()`, for example `privatelink.blob.${environment().suffixes.storage}`.
- **Other options:** Literal names such as `privatelink.blob.core.windows.net`.
- **Reason:** The Bicep linter reports literal cloud host names. The goose standard is no linter warnings.
- **Cost:** The importer must read `environment()`. It uses the values of the public Azure cloud.

## 14. Tests: Node.js built-in test runner, golden files and real tools

- **Choice:** `node --test` with no test framework. Golden output from the Python original. Round trips through the importer. A manual script (`tools/check-real-tools.js`) that runs `az bicep build` and `terraform validate`.
- **Other options:** Jest or Mocha. String checks only.
- **Reason:** No dependencies (decision 3). String checks cannot see a wrong attribute name, so the real tools check the output. The round trip uses the canvas itself as the expected result: the lab flows must give the same result after export and import.
- **Cost:** The real-tool script needs the Azure CLI and Terraform, so it is not part of `node --test`.

## 15. Terraform azurerm provider 4.x

- **Choice:** The Terraform code needs azurerm `~> 4.81`.
- **Other options:** azurerm 3.x.
- **Reason:** This is the goose choice. Version 4 is the current provider, and its attribute names (for example `bgp_route_propagation_enabled`) are the ones that the code uses.
- **Cost:** azurerm 4.x needs a subscription ID in the provider configuration or in `ARM_SUBSCRIPTION_ID`.
