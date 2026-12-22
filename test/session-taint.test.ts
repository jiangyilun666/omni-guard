import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createGuard,
  createTaintTracker,
  defineAction,
  defineCatalog,
  sequenceApplies,
  type SequenceRule,
} from '../src/index.ts';

const TAG_RULES: SequenceRule[] = [
  { id: 'seq.tg-pii-egress', labelKey: 'sequence.trustgate', labels: ['pii_read'], appliesTo: { tags: ['egress'] } },
  { id: 'seq.tg-secret-egress', labelKey: 'sequence.trustgate', labels: ['secret_read'], appliesTo: { tags: ['egress'] } },
];

function taggedCatalog() {
  return defineCatalog([
    defineAction({ id: 'contacts.read', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: false, tags: ['pii_read', 'read'] }),
    defineAction({ id: 'email.send', type: 'send', riskLevel: 'high', reversibility: 'irreversible', egress: true, tags: ['egress', 'send'] }),
    defineAction({ id: 'calendar.create', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false, tags: ['write'] }),
    defineAction({ id: 'http.get', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: true, tags: ['read', 'egress'] }),
  ]);
}

test('catalog tags: normalized, frozen, optional; appliesTo.tags is any-of', () => {
  const email = defineAction({ id: 'x.email', type: 'send', riskLevel: 'high', reversibility: 'irreversible', egress: true, tags: [' egress ', 'egress', 'send'] });
  assert.deepEqual(email.tags, ['egress', 'send']);
  assert.equal(Object.isFrozen(email.tags), true);
  const plain = defineAction({ id: 'x.plain', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: false });
  assert.equal('tags' in plain, false);
  assert.equal(sequenceApplies({ id: 'r', labelKey: 'l', labels: ['pii'], appliesTo: { tags: ['egress'] } }, email), true);
  assert.equal(sequenceApplies({ id: 'r', labelKey: 'l', labels: ['pii'], appliesTo: { tags: ['pii_read'] } }, email), false);
  assert.equal(sequenceApplies({ id: 'r', labelKey: 'l', labels: ['pii'], appliesTo: { tags: ['write'] } }, plain), false);
  assert.throws(() => defineAction({ id: 'x.bad', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: false, tags: [1 as never] }), /tags/);
});

test('tracker session labels: call-independent labels match even with no values; bounded, sorted, clearable', () => {
  const tracker = createTaintTracker({ sources: {}, rules: TAG_RULES });
  assert.deepEqual(tracker.sessionLabels(), []);
  assert.deepEqual(tracker.match({ any: 'value' }), []);
  tracker.setSessionLabels([' pii_read ', 'pii_read', 'secret_read']);
  assert.deepEqual(tracker.sessionLabels(), ['pii_read', 'secret_read']);
  assert.deepEqual(tracker.match({}), ['pii_read', 'secret_read']);
  assert.deepEqual(tracker.match({ body: 'x'.repeat(200) }), ['pii_read', 'secret_read']);
  tracker.setSessionLabels([]);
  assert.deepEqual(tracker.match({ any: 'value' }), []);
  assert.equal(tracker.size(), 0);
  // Bound: > MAX_SEQUENCE_LABELS (64) labels are truncated.
  tracker.setSessionLabels(Array.from({ length: 100 }, (_, i) => `t${i}`));
  assert.equal(tracker.sessionLabels().length, 64);
});

test('guard with session label + tag rule: blocks egress after pii_read, clears when host clears; non-egress unaffected', () => {
  const guard = createGuard({
    catalog: taggedCatalog(),
    sequence: { sources: {}, rules: TAG_RULES },
  });
  assert.ok(guard.taint);
  assert.equal(guard.evaluate('email.send', { to: 'a@b.c' }).verdict, 'approve');
  guard.taint.setSessionLabels(['pii_read']);
  const blocked = guard.evaluate('email.send', { to: 'a@b.c' });
  assert.equal(blocked.verdict, 'block');
  assert.equal(blocked.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.equal(blocked.sequence?.ruleId, 'seq.tg-pii-egress');
  assert.equal(guard.evaluate('http.get', { url: 'https://example.com' }).errorCode, 'SEC_SEQUENCE_BLOCKED');
  // Non-egress action is not covered by the egress tag rule.
  assert.equal(guard.evaluate('calendar.create', { title: 'x' }).verdict, 'allow');
  // Clearing the session taint restores the base risk verdict.
  guard.taint.setSessionLabels([]);
  assert.equal(guard.evaluate('email.send', { to: 'a@b.c' }).verdict, 'approve');
});

test('guard session labels combine with value labels and default rules; host-supplied session labels are distinct from recorded result values', () => {
  const guard = createGuard({ sequence: { sources: { 'contacts.read': ['pii_read'] } } });
  assert.ok(guard.taint);
  // Default rules use labels pii/secret/credential/untrusted; a raw policy tag pii_read is not one of them.
  guard.taint.setSessionLabels(['pii_read']);
  assert.equal(guard.evaluate('email.send', { to: 'a@b.c' }).verdict, 'approve');
  // If the host passes a default label as a session label, the default exfiltration rule matches.
  guard.taint.setSessionLabels(['pii']);
  const blocked = guard.evaluate('email.send', { to: 'a@b.c' });
  assert.equal(blocked.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.equal(blocked.sequence?.ruleId, 'seq.exfiltration');
});
