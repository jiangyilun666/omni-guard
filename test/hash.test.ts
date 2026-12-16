import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { canonicalJson, fingerprint, sha256Hex, shortHash } from '../src/index.ts';

test('canonicalJson: deterministic key order, preserved array order, omitted undefined', () => {
  assert.equal(canonicalJson({ b: 1, a: 2 }), '{"a":2,"b":1}');
  assert.equal(
    canonicalJson({ nested: { z: 1, a: [{ y: 2, x: 1 }] }, a: true }),
    '{"a":true,"nested":{"a":[{"x":1,"y":2}],"z":1}}',
  );
  assert.equal(canonicalJson([3, 1, 2]), '[3,1,2]');
  assert.equal(canonicalJson({ a: undefined, b: 1 }), '{"b":1}');
  assert.equal(canonicalJson([undefined, 1]), '[null,1]');
  assert.equal(canonicalJson(null), 'null');
  assert.equal(canonicalJson(undefined), 'null');
  assert.equal(canonicalJson('x'), '"x"');
});

test('sha256Hex matches node:crypto; fingerprint is key-order stable and change sensitive', () => {
  for (const text of ['', 'abc', 'a'.repeat(55), 'a'.repeat(56), 'a'.repeat(64), 'a'.repeat(1000), 'héllo 世界 🚀']) {
    assert.equal(sha256Hex(text), createHash('sha256').update(text, 'utf8').digest('hex'), `length ${text.length}`);
  }
  assert.equal(fingerprint({ b: 2, a: { y: 2, x: 1 } }), fingerprint({ a: { x: 1, y: 2 }, b: 2 }));
  assert.notEqual(fingerprint({ amount: 10 }), fingerprint({ amount: 11 }));
  assert.notEqual(fingerprint({ amount: 10 }), fingerprint({ amount: '10' }));
  assert.notEqual(fingerprint({ list: [1, 2] }), fingerprint({ list: [2, 1] }));
  assert.match(fingerprint({ a: 1 }), /^[0-9a-f]{64}$/);
  assert.equal(shortHash(fingerprint({ a: 1 }), 8).length, 8);
});
