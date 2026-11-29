// Export of the whole canvas. The oracle is the canvas itself: export each lab, import the code again, and the
// lab flows must give the same result on the imported topology as on the original.
// tools/check-real-tools.js also builds the lab exports with az bicep build and terraform validate.
const test = require('node:test');
const assert = require('node:assert/strict');
const E = require('../engine.js');
const M = require('../importer.js');
const X = require('../exporter.js');
const LABS = require('../scenarios.js');

const copy = items => JSON.parse(JSON.stringify(items));
const imp = (name, text) => M.importFiles([{ name, text }], { items: [] }, E);

// Flows that cannot match, each with the export note that explains why.
const EXPECTED_DIFF = {
  'Client → public LB API (1 of 2 backends healthy)': /Gateway and Global load balancers are not exported/,
  'VM → stother (service endpoint policy blocks)': /service endpoint policy is not exported/,
  'VM → app.corp.local (forwarding ruleset)': /forwarding rules need an outbound endpoint/,
  'Internet RDP to vm-x (AVNM Deny beats NSG)': /Not exported.*avnm/,
  'vm-x → vm-y over AVNM mesh': /Not exported.*avnm/,
  'Azure VM → AWS app (BGP VPN)': /AWS items are not exported/,
  'Internet → web (public subnet)': /AWS items are not exported/,
};

for (const [k, lab] of LABS.entries()) {
  test(`lab ${k + 1}: Terraform, Bicep and ARM exports import to the same items`, () => {
    const r = X.exportTopology({ items: copy(lab.items) });
    const [arm, bicep, tf] = [['m.json', 'ARM'], ['m.bicep', 'Bicep'], ['m.tf', 'Terraform']].map(([n, f]) => imp(n, r.code[f]).items);
    assert.deepEqual(bicep, arm);
    assert.deepEqual(tf, arm);
  });
  test(`lab ${k + 1}: the lab flows give the same result after export and import`, () => {
    const topo = { items: copy(lab.items) }, r = X.exportTopology(topo);
    const back = { items: imp('m.json', r.code.ARM).items };
    back.items.push(...topo.items.filter(i => i.type === 'internet').map(i => ({ ...i, id: `outside-${i.id}` }))); // the internet is not an Azure resource
    let compared = 0;
    for (const f of lab.flows) {
      const src = topo.items.find(i => i.id === f.flow.src), src2 = back.items.find(i => src && i.type === src.type && i.name === src.name);
      if (!src2) continue; // on-premises and AWS sources are not exported
      const dst = topo.items.find(i => i.id === f.flow.dst);
      const before = E.trace(topo, f.flow).result, after = E.trace(back, { ...f.flow, src: src2.id, dst: dst ? dst.name : f.flow.dst }).result;
      compared++;
      if (EXPECTED_DIFF[f.label]) { assert.match(r.notes.join(' '), EXPECTED_DIFF[f.label], `${f.label}: the export must say why`); continue; }
      assert.equal(after, before, f.label);
    }
    if (lab.items.some(i => i.type === 'vnet')) assert.ok(compared > 0, 'at least one flow was compared');
  });
}

test('names that are not valid in Azure, and hostile text, stay safe in every format', () => {
  const items = [
    { id: 'v', type: 'vnet', name: "vnet 'one' ${x}", addressSpace: '10.0.0.0/16', x: 0, y: 0 },
    { id: 's', type: 'subnet', name: 'snet[a]', parent: 'v', prefix: '10.0.1.0/24' },
    { id: 'n', type: 'nsg', name: 'nsg"q', rules: [{ name: "r'1 ${y} %{z}", priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'TCP', source: '*', destination: '*', ports: '443' }] },
    { id: 'p', type: 'paas', name: 'Stor_Age-1!', kind: 'Storage', fqdn: 'x.blob.core.windows.net', publicNetworkAccess: 'Disabled' },
    { id: 'w', type: 'wafPolicy', name: 'waf', mode: 'Prevention', managedRules: true, customRules: [{ name: 'uri', priority: 10, matchVariable: 'RequestUri', value: "a'b ${x} %{y} [z", action: 'Block' }] },
  ];
  items[1].nsg = 'n';
  const r = X.exportTopology({ items });
  assert.match(r.code.ARM, /"name": "r-1-y-z"/);                   // rule names: letters, numbers, _ . - only
  // free text that Azure allows (a WAF match value) stays literal
  assert.match(r.code.Terraform, /"a'b \$\$\{x\} %%\{y\} \[z"/);
  assert.match(r.code.Bicep, /'a\\'b \\\$\{x\} %\{y\} \[z'/);
  assert.match(r.code.ARM, /"a'b \$\{x\} %\{y\} \[z"/);
  assert.doesNotMatch(r.code.ARM, /"name": "\[/);                   // no name becomes an ARM expression
  assert.match(r.code.ARM, /"name": "vnet-one-x"/);                // Azure name characters only
  assert.match(r.code.ARM, /"name": "storage1"/);                  // storage: 3-24 lowercase letters and numbers
  const back = imp('m.json', r.code.ARM).items;
  assert.equal(back.find(i => i.type === 'subnet').nsg, back.find(i => i.type === 'nsg').id);
});

test('secrets are deploy-time parameters, never values from the canvas', () => {
  const lab = LABS[0], r = X.exportTopology({ items: copy(lab.items) });
  for (const key of new Set(lab.items.map(i => i.vpnSharedKey || i.sharedKey).filter(Boolean))) for (const f of Object.values(r.code)) assert.ok(!f.includes(key), `${key} must not be in the code`);
  assert.match(r.code.ARM, /"vpnSharedKey1": \{\n\s+"type": "securestring"/);
  assert.match(r.code.Terraform, /variable "vpn_shared_key_1" \{\n(.*\n)*?\s+sensitive\s+= true/);
});

// The imported test networks and a canvas with every PaaS kind: export, import again, and compare item by item.
const fs = require('node:fs');
const path = require('node:path');
const fixture = f => path.join(__dirname, 'fixtures', f);
const canvases = {
  'hub-spoke.bicep': () => imp('f.bicep', fs.readFileSync(fixture('hub-spoke.bicep'), 'utf8')).items,
  'azure-services.bicep': () => imp('f.bicep', fs.readFileSync(fixture('azure-services.bicep'), 'utf8')).items,
  'paas-canvas.json': () => JSON.parse(fs.readFileSync(fixture('paas-canvas.json'), 'utf8')).items,
};
// Fields that change by design on a round trip: new public IPs, the VPN key placeholder, empty references written as "".
const IGNORE = new Set(['id', 'x', 'y', 'publicIp', 'vpnSharedKey', 'sharedKey']);
const view = items => { const byId = new Map(items.map(i => [i.id, i])), nm = v => (byId.has(v) ? byId.get(v).name : v || '');
  return new Map(items.map(it => [`${it.type}:${it.name}`, Object.fromEntries(Object.entries(it).filter(([k]) => !IGNORE.has(k)).map(([k, v]) => {
    const f = E.SCHEMA[it.type].fields.find(x => x.key === k);
    return [k, f?.kind === 'ref' ? nm(v) : f?.kind === 'refs' ? [...(v || [])].map(nm).sort() : typeof v === 'string' ? v.replace(/,\s*/g, ', ') : v];
  }))])); };
for (const [name, load] of Object.entries(canvases)) {
  test(`${name}: export and import give the same items, in every format`, () => {
    const items = load(), r = X.exportTopology({ items });
    const [arm, bicep, tf] = [['m.json', 'ARM'], ['m.bicep', 'Bicep'], ['m.tf', 'Terraform']].map(([n, f]) => imp(n, r.code[f]).items);
    assert.deepEqual(bicep, arm);
    assert.deepEqual(tf, arm);
    const before = view(items), after = view(arm);
    for (const [key, a] of before) {
      const b = after.get(key);
      if (!b) { assert.match(r.notes.join(' '), /not exported/, `${key} is missing, and a note must say why`); continue; }
      for (const k of Object.keys(a)) if (JSON.stringify(a[k] ?? '') !== JSON.stringify(b[k] ?? '')) {
        assert.ok(r.notes.some(n => n.startsWith(key.split(':')[1])), `${key}.${k}: ${JSON.stringify(a[k])} became ${JSON.stringify(b[k])} with no note`);
      }
    }
  });
}

// Security review regressions: speed with many similar names, lookup keys such as "constructor", options checked here too.
test('many names that differ only in separators, and many ASG rules, export quickly', () => {
  const seps = ['.', '-', '_'], items = [];
  for (let i = 0; i < 4000; i++) items.push({ id: `x${i}`, type: 'asg', name: 'a' + Array.from({ length: 6 }, (_, k) => seps[Math.floor(i / 3 ** k) % 3] + 'b').join('') });
  let t0 = Date.now();
  const r = X.exportTopology({ items });
  assert.ok(Date.now() - t0 < 3000, `took ${Date.now() - t0} ms`);
  const labels = [...r.code.Terraform.matchAll(/^resource "azurerm_application_security_group" "(\w+)"/gm)].map(m => m[1]);
  assert.equal(new Set(labels).size, 4000); // every Terraform label is unique
  const big = [...Array.from({ length: 2000 }, (_, i) => ({ id: `a${i}`, type: 'asg', name: `asg${i}` })), { id: 'n', type: 'nsg', name: 'n',
    rules: Array.from({ length: 4000 }, (_, i) => ({ name: `r${i}`, priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'TCP', source: `asg${i % 2000}`, destination: '*', ports: '443' })) }];
  t0 = Date.now();
  X.exportTopology({ items: big });
  assert.ok(Date.now() - t0 < 3000, `took ${Date.now() - t0} ms`);
});

test('canvas text such as "constructor" finds no table entry, and the options are checked', () => {
  const r = X.exportTopology({ items: [
    { id: 'v', type: 'vnet', name: 'v', addressSpace: '10.0.0.0/16' }, { id: 's', type: 'subnet', name: 's', parent: 'v', prefix: '10.0.1.0/24', serviceEndpoints: ['constructor'] },
    { id: 'h', type: 'vwanHub', name: 'h', addressSpace: '10.9.0.0/23', firewall: true, routingIntent: 'constructor' }] });
  assert.equal(r.exported, 2);
  assert.doesNotMatch(r.code.ARM, /serviceEndpoints|routingIntent/);
  assert.throws(() => X.exportTopology({ items: [] }, { rg: 'x\nresource evil' }), /resource group/);
  assert.throws(() => X.exportTopology({ items: [] }, { location: "east'us" }), /location/);
  const z = X.exportTopology({ items: [{ id: 'z', type: 'privateDnsZone', name: 'corp.local', links: [], records: [{ name: '@', ip: '10.0.0.5' }, { name: 'a/b', ip: '10.0.0.6' }] }] });
  assert.deepEqual(imp('m.json', z.code.ARM).items[0].records, [{ name: '@', ip: '10.0.0.5' }, { name: 'a-b', ip: '10.0.0.6' }]); // the apex stays @
});
