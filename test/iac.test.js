// The JS generator must give the same code and errors as the Python original (goose_iac_portal/iac.py, commit 4330b54).
// golden_iac.json.gz is that Python output for every catalog resource and many edge-case inputs.
// The Python output was checked with terraform validate/fmt (azurerm 4.81) and az bicep build (0.49.2).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const I = require('../iac.js');

const golden = JSON.parse(zlib.gunzipSync(fs.readFileSync(path.join(__dirname, 'golden_iac.json.gz'))).toString('utf8'));
const byName = Object.fromEntries(I.CATALOG.map(r => [r.name, r]));

test('golden file covers every catalog resource', () => {
  const names = [...new Set(golden.map(c => c.res))]; // the 15 goose resources; the networking resources after them are Pocket Cloud additions
  assert.equal(names.length, 15);
  assert.deepEqual(names, I.CATALOG.filter(r => names.includes(r.name)).map(r => r.name));
  assert.ok(golden.filter(c => !c.errors.length).length > 100, 'enough cases produce code');
});

for (const res of I.CATALOG.filter(r => golden.some(g => g.res === r.name))) {
  test(`same output as Python: ${res.name}`, () => {
    for (const c of golden.filter(g => g.res === res.name)) {
      const out = I.generate(byName[c.res], c.raw, I.FORMATS);
      const where = `${c.res} ${JSON.stringify(c.raw).slice(0, 120)}`;
      assert.deepEqual(out.errors, c.errors, where);
      for (const f of Object.keys(c.code)) assert.equal(out.code[f], c.code[f], `${where} ${f}`);
    }
  });
}

test('uuid5 matches Python uuid.uuid5(NAMESPACE_URL, ...)', () => {
  assert.equal(I.util.uuid5url('python.org'), '7af94e2b-4dd9-50f0-9c9a-8a48519bdef0');
});
