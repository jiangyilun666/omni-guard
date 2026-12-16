import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EXAMPLE_CATALOG,
  GuardConfigError,
  UNKNOWN_ACTION,
  defineAction,
  defineCatalog,
  resolveAction,
  serviceOf,
} from '../src/index.ts';

test('defineCatalog: declared actions, service derivation, and the deny-by-default fallback', () => {
  const wipe = defineAction({
    id: 'acme.wipe',
    type: 'write',
    riskLevel: 'high',
    reversibility: 'irreversible',
    egress: false,
    destructive: true,
  });
  assert.equal(wipe.service, 'acme');
  assert.equal(wipe.labelKey, 'action.acme.wipe');
  assert.equal(wipe.destructive, true);

  const catalog = defineCatalog([
    wipe,
    { id: 'notes.create', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false },
  ]);
  assert.equal(catalog.size, 2);
  assert.deepEqual([...catalog.ids], ['acme.wipe', 'notes.create']);
  assert.equal(catalog.has('acme.wipe'), true);
  assert.equal(catalog.has('other.thing'), false);
  assert.equal(catalog.find('other.thing'), undefined);
  assert.deepEqual(catalog.find('notes.create'), {
    id: 'notes.create',
    type: 'write',
    riskLevel: 'low',
    reversibility: 'reversible',
    egress: false,
    destructive: false,
    labelKey: 'action.notes.create',
    service: 'notes',
  });

  const unknown = catalog.get('other.thing');
  assert.equal(unknown.id, 'other.thing');
  assert.equal(unknown.service, 'other');
  assert.equal(unknown.type, 'execute');
  assert.equal(unknown.riskLevel, 'high');
  assert.equal(unknown.reversibility, 'irreversible');
  assert.equal(unknown.egress, true);
  assert.equal(unknown.destructive, true);
  assert.equal(unknown.labelKey, 'action.unknown');
  assert.equal(UNKNOWN_ACTION.riskLevel, 'high');

  assert.deepEqual(resolveAction(catalog, 'acme.wipe'), { def: wipe, known: true });
  assert.equal(resolveAction(catalog, 'other.thing').known, false);
  // A record keyed by id is accepted as well.
  const fromRecord = defineCatalog({ 'notes.create': { id: 'notes.create', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: false } });
  assert.equal(fromRecord.has('notes.create'), true);
});

test('defineAction normalizes send actions to egress and rejects malformed definitions', () => {
  const send = defineAction({ id: 'sms.send', type: 'send', riskLevel: 'low', reversibility: 'reversible', egress: false });
  assert.equal(send.egress, true); // a send always leaves the machine

  assert.throws(
    () => defineAction({ id: 'bad id', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: false }),
    GuardConfigError,
  );
  assert.throws(
    () => defineAction({ id: 'x.y', type: 'read', riskLevel: 'extreme' as never, reversibility: 'reversible', egress: false }),
    /unknown riskLevel/,
  );
  assert.throws(
    () => defineAction({ id: 'x.y', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: 'no' as never }),
    /egress must be a boolean/,
  );
  const dup = defineAction({ id: 'x.y', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: false });
  assert.throws(() => defineCatalog([dup, dup]), /duplicate action id/);
});

test('the example catalog classifies common agent tools (and is only an example)', () => {
  assert.equal(EXAMPLE_CATALOG.size, EXAMPLE_CATALOG.ids.length);
  assert.equal(EXAMPLE_CATALOG.get('email.send').type, 'send');
  assert.equal(EXAMPLE_CATALOG.get('email.send').egress, true);
  assert.equal(EXAMPLE_CATALOG.get('shell.exec').destructive, true);
  assert.equal(EXAMPLE_CATALOG.get('shell.exec').type, 'execute');
  assert.equal(EXAMPLE_CATALOG.get('file.delete').reversibility, 'irreversible');
  assert.equal(EXAMPLE_CATALOG.get('payment.refund').reversibility, 'irreversible');
  assert.equal(EXAMPLE_CATALOG.get('file.read').egress, false);
  assert.equal(EXAMPLE_CATALOG.get('http.get').egress, true);
  assert.equal(serviceOf('file.read'), 'file');
  assert.equal(serviceOf('standalone'), 'standalone');
});
