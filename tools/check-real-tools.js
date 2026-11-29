// Checks the builder output with the real tools. Not part of `node --test`, because it needs the tools installed.
// Run: node tools/check-real-tools.js
// - Bicep: az bicep build (errors and linter warnings), for each catalog resource and variant, and for the canvas export of each lab.
// Run with "catalog" or "labs" to check one part only.
// - ARM: az bicep decompile of the ARM JSON must not fail.
// - Terraform: if terraform is on PATH, terraform init + validate + fmt -check (needs the azurerm provider download).
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const I = require('../iac.js');
const X = require('../exporter.js');

const VARIANTS = { // extra form values per resource; {} = the defaults
  'Subnet': [{}, { nsg: 'nsg-app', route_table: 'rt-app', nat_gateway: 'ng-app', service_endpoints: ['Microsoft.Storage', 'Microsoft.Sql'], private_subnet: false }],
  'Route Table (UDRs)': [{}, { propagate: false, routes: 'to-fw,0.0.0.0/0,VirtualAppliance,10.0.1.4\nlocal,10.0.0.0/16,VnetLocal\nblackhole,10.9.0.0/16,None\nonprem,192.168.0.0/16,VirtualNetworkGateway' }, { routes: '' }],
  'NAT Gateway': [{}, { idle: 120 }],
  'VNet Peering': [{}, { both: false }, { allow_gateway_transit: true, use_remote_gateways: true }],
  'Azure Firewall': [{}, { tier: 'Premium', threat_intel: 'Deny', rules: 'web,TCP,*,10.0.1.4,443\nrange,UDP,10.0.0.0/8,*,1000-2000' }, { rules: '' }],
  'Azure Bastion': [{}, { sku: 'Basic' }, { sku: 'Premium' }],
  'VPN Gateway': [{}, { bgp: true, asn: 65100, site: 'branch', site_ip: '198.51.100.10', site_prefixes: '192.168.10.0/24\n192.168.20.0/24' }],
  'Load Balancer': [{}, { kind: 'Internal', private_ip: '10.0.1.10', backends: '10.0.2.4\n10.0.2.5', protocol: 'Udp' }, { backends: '' }],
  'Application Gateway': [{}, { waf: false, host: 'www.contoso.com', backends: 'app.contoso.com\n10.0.1.5' }, { waf_mode: 'Detection' }],
  'Private Endpoint': Object.keys({ 'Storage account (blob)': 1, 'Azure SQL server': 1, 'Key Vault': 1, 'Web app': 1 }).flatMap(t => [{ target_type: t }, { target_type: t, dns_zone: false, target_rg: 'rg-other' }]),
};
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-iac-'));
const win = process.platform === 'win32'; // az and terraform are .cmd/.exe files: start them through cmd on Windows
const run = (cmd, args, cwd = dir) => { // stdout and stderr both: Bicep writes linter warnings to stderr and still exits 0
  const r = spawnSync(win ? 'cmd' : cmd, win ? ['/d', '/c', cmd, ...args] : args, { cwd, encoding: 'utf8' });
  return { ok: r.status === 0, out: `${r.stdout || ''}${r.stderr || ''}` };
};
const hasTerraform = run('terraform', ['version']).ok;
let bad = 0, n = 0;
function check(label, code, decompile) {
  n++;
  fs.writeFileSync(path.join(dir, 'main.bicep'), code.Bicep);
  fs.writeFileSync(path.join(dir, 'main.json'), code.ARM);
  const b = run('az', ['bicep', 'build', '-f', 'main.bicep', '--stdout']);
  const warn = b.out.split('\n').filter(l => /: (Warning|Error) /.test(l));
  if (!b.ok || warn.length) { bad++; console.log('BICEP', label, warn.join('\n') || b.out.slice(0, 500)); }
  const d = decompile ? run('az', ['bicep', 'decompile', '-f', 'main.json', '--force']) : { ok: true };
  if (!d.ok) { bad++; console.log('ARM', label, d.out.slice(0, 500)); }
  if (hasTerraform) {
    const tfDir = path.join(dir, `tf${n}`);
    fs.mkdirSync(tfDir);
    fs.writeFileSync(path.join(tfDir, 'main.tf'), code.Terraform);
    for (const args of [['init', '-backend=false', '-input=false'], ['validate'], ['fmt', '-check']]) {
      const t = run('terraform', args, tfDir);
      if (!t.ok) { bad++; console.log('TERRAFORM', args[0], label, t.out.slice(0, 1500)); break; }
    }
  }
}
const only = process.argv[2]; // "catalog" or "labs" checks one part only
if (only !== 'labs') for (const res of I.CATALOG) {
  for (const extra of VARIANTS[res.name] || [{}]) {
    const { code, errors } = I.generate(res, extra, I.FORMATS);
    const label = `${res.name} ${JSON.stringify(extra)}`;
    if (errors.length) { bad++; console.log('INVALID', label, errors); continue; }
    // The decompiler cannot turn an ARM extension-resource scope string (the Sentinel rule) into a Bicep symbol. The Bicep file covers it.
    check(label, code, !res.arm(I.validate(res, extra).values).some(r => r.scope));
  }
}
// The canvas export of each lab (Azure items only).
if (only !== 'catalog') for (const [k, lab] of require('../scenarios.js').entries()) check(`lab ${k + 1} export`, X.exportTopology({ items: JSON.parse(JSON.stringify(lab.items)) }).code, true);
// The canvas export of the Azure test networks, imported from their Bicep files, and of a canvas with every PaaS kind.
if (only !== 'catalog') {
  const M = require('../importer.js'), E = require('../engine.js');
  for (const f of ['hub-spoke.bicep', 'azure-services.bicep']) {
    const items = M.importFiles([{ name: f, text: fs.readFileSync(path.join(__dirname, '..', 'test', 'fixtures', f), 'utf8') }], { items: [] }, E).items;
    check(`${f} export`, X.exportTopology({ items }).code, true);
  }
  check('PaaS canvas export', X.exportTopology({ items: JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'test', 'fixtures', 'paas-canvas.json'), 'utf8')).items }).code, true);
}
console.log(`${n} variants checked: ${bad ? bad + ' problems' : 'Bicep build, ARM decompile' + (hasTerraform ? ', terraform validate and fmt' : '') + ' all clean'}${hasTerraform ? '' : ' (terraform not found: skipped)'}.`);
try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } // the generated code does not stay in the temporary folder
catch (e) { console.log(`Could not remove ${dir} (${e.code}). Delete it by hand.`); } // Windows can hold a file open for a moment
process.exitCode = bad ? 1 : 0;
