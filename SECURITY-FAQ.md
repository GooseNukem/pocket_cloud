# Pocket Cloud: Security FAQ

> NOTE: This document uses ASD-STE100 Simplified Technical English. It gives short answers. The [README.md](README.md) security section has the full tables of controls, with the file and function of each control. [DESIGN.md](DESIGN.md) tells why the project is built as it is. [REBUILD.md](REBUILD.md) is a brief to build it again from zero.

## Accounts, passwords and network

### Does Pocket Cloud need an account or a password?

No. The tool has no login and no user accounts. It does not store or check passwords.

### Does it connect to Azure, AWS or the internet?

No. `index.html` loads only local files, and the scripts make no network requests. The tool does not deploy anything. It only shows a simulation and writes code that you can deploy with your own tools.

### Where does it keep my data?

In your browser only. The canvas is in `localStorage` (key `azpt.topo`), and in the JSON files that you save with **Save**. Generated code goes only to the code box, the clipboard and the files that you save.

## Secrets in the generated code

### How does the generated code handle passwords and keys?

The code never contains a password or a key. These values are deploy-time parameters:

| Value | ARM | Bicep | Terraform |
|---|---|---|---|
| SQL admin password | `securestring` | `@secure()` | `sensitive = true` |
| VPN shared key (PSK) | `securestring` | `@secure()` | `sensitive = true` |
| SSH public key | parameter | parameter | variable |

Give the values at deploy time from a pipeline secret or Key Vault. Where: `iac.js` (`SQL_PW`, `SSH_KEY`, `VPN_KEY`) and `exporter.js` (`param()`).

WARNING: Terraform keeps the SQL password and the VPN key as plain text in its state file. Keep the state in a private backend with access control.

### What happens to a VPN shared key that is in an imported file?

The importer does not copy it. Both ends of each tunnel on the canvas get the placeholder `imported-psk`, so the tunnel still works in the simulation. Where: `importer.js`, `toItems()`, `psk()`.

### What happens to a VPN key that I type into the inspector?

It stays in the canvas, in `localStorage` and in the JSON files that you save. The export does not copy it into the code.

WARNING: Do not type a real key into the tool. Use a test value.

## Input checks

### How does the tool check the form values?

Each field of the **Create a resource** form has a rule. The rule is a pattern, a list of choices, a number range, or a check for each line. Then the resource checks the fields together, for example subnet overlap or a reserved BGP ASN. If a value is wrong, the tool shows the error and writes no code. Where: `iac.js`, `validate()` and the `check` functions of the resources.

### Can text that I type become code in the template?

No. Each writer escapes text for its language:

- Terraform: `"`, `\`, `${` and `%{` become literal text (`q()`).
- Bicep: `'`, `\` and `${` become literal text (`bicepStr()`).
- ARM: a value that starts with `[` becomes `[[`, so ARM does not read it as an expression.

One-line fields reject control characters and line breaks. Multi-line fields reject control characters, but keep line breaks and tabs. The tests try hostile text in all three formats.

### Can a name on the canvas become code in the exported template?

No. The export changes each canvas name to an Azure name: it keeps only the characters that Azure permits for that resource. Rule, route and listener names get the same treatment. Free text that Azure permits, such as a WAF match value, goes through the escapes above. The resource group and location are checked before the export starts. Where: `exporter.js`, `info()`, `clean()`, `rn()`, `exportTopology()`.

## Untrusted files

### Is it safe to open a topology file or import an IaC file from another person?

The tool treats these files as untrusted. It has these controls:

- **Size:** IaC files over 5 MB in total are rejected before they are read. A topology file over 5 million characters is rejected when it is opened.
- **Item count:** one import makes at most 3000 items, and a canvas has at most 3000 items.
- **No code from files:** the importer has no `eval`, no `Function`, and no regular expression made from file text.
- **No prototype changes:** objects made from file keys have no prototype, so a key such as `__proto__` cannot change JavaScript objects.
- **Text only in the page:** names and notes go into the page as text (`textContent`), never as HTML.

Where: `ui.js` (`parseTopo()`, the file handlers, `el()`) and `importer.js` (`importFiles()`, `obj()`, `nproto()`).

### Can a crafted file freeze or crash the tab?

The importer has limits for that:

- A shared work budget stops loops and functions that multiply (2 million steps).
- A function result over 100000 list entries or 1 million characters becomes "unknown".
- More than 32 levels of `${...}` gives an error.
- The lexers work in linear time, and the lookups use indexes, so large files do not slow down by the square of their size.

A file that hits a limit gives an error message. It does not freeze the tab.

## Secure defaults

### Are the resources that the tool writes secure by default?

Mostly. The builder uses these defaults:

| Resource | Default |
|---|---|
| Storage account | HTTPS only, TLS 1.2, no anonymous blob access, no public network access |
| Key Vault | RBAC, purge protection, no public network access |
| Azure SQL | TLS 1.2, no public network access |
| Linux VM | SSH key only, no public IP |
| Subnet | private (no default outbound access) |
| Application Gateway | WAF in Prevention mode |

When you turn a control off, the Bicep and Terraform code starts with a WARNING comment. ARM JSON has no comments, so the ARM code shows no warning. Examples are an Application Gateway with no WAF and a WAF in Detection mode. A public load balancer and a firewall rule from any source to any destination also get a warning.

## Limits

### What does Pocket Cloud not protect against?

- **Other code in the same browser origin.** `localStorage` has no encryption. Code that runs on the same origin can read the canvas.
- **No Content Security Policy.** `file://` pages handle `'self'` in different ways in each browser.
- **Your deployment.** The tool does not check what you deploy, who can deploy it, or the Terraform state.
- **The public cloud only.** The importer reads `environment()` as the public Azure cloud.
- **A simulation, not a test of Azure.** A packet trace shows the rules of the simulator, not a check of a real network.

### How was the security checked?

- A security review ran after each main change: the merge, the new import types, the builder resources and the export. The reviews found no injection and no secret leak. They found ways to slow down or stop the tab, and some checks that the code did not have. All were fixed, most with a test.
- The test suite (`node --test`) has tests for hostile input, prototype keys, slow inputs and secrets.
- The generated code was built with the real tools (`az bicep build`, `terraform validate`). The Terraform binary came from releases.hashicorp.com, with its hash and signature checked.
