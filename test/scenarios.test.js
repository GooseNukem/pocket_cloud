// Every preset lab flow must give its expected verdict, and no lab may have advisor errors.
const test = require('node:test');
const assert = require('node:assert');
const E = require('../engine.js');
const S = require('../scenarios.js');

for (const sc of S) {
  test(`${sc.name}: advisor has no errors`, () => {
    const errs = E.validate(sc).filter(f => f.level === 'error');
    assert.deepStrictEqual(errs, []);
  });
  for (const f of sc.flows) test(`${sc.name}: ${f.label}`, () => {
    const r = E.trace(sc, f.flow);
    assert.strictEqual(r.result, f.expect, r.hops.map(h => `${h.ok === false ? 'X' : h.ok ? '+' : '-'} ${h.msg}`).join('\n'));
  });
}
