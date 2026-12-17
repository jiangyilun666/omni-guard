import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_SEQUENCE_RULES,
  EXAMPLE_ACTIONS,
  GuardConfigError,
  createGuard,
  createTaintTracker,
  defineAction,
  defineCatalog,
  evaluateSequenceHit,
  type ActionDef,
  type SequenceRule,
} from '../src/index.ts';

const NOW = 1_000_000;
const SECRET = 'SECRET-TOKEN-1234567890';
const UNTRUSTED = 'UNTRUSTED-INPUT-12345';

const ACTIONS: readonly ActionDef[] = [
  ...EXAMPLE_ACTIONS,
  defineAction({ id: 'notify.ping', type: 'send', riskLevel: 'low', reversibility: 'reversible', egress: true }),
  defineAction({ id: 'sanitizer.clean', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false }),
];
const CATALOG = defineCatalog(ACTIONS);

/* -------------------------------------------------------------------------- */
/* Taint tracker unit tests                                                   */
/* -------------------------------------------------------------------------- */

test('tracker: markValue + match is exact for short values and substring for tracked values >= 8 chars', () => {
  const tracker = createTaintTracker({ sources: {} });
  tracker.markValue('abcd', ['secret']); // 4 chars: exact only
  assert.deepEqual(tracker.match({ body: 'abcd' }), ['secret']);
  assert.deepEqual(tracker.match('abcd'), ['secret']); // scalar string value
  assert.deepEqual(tracker.match({ body: 'xabcdx' }), []); // substring only applies to tracked strings >= 8
  assert.deepEqual(tracker.match({ body: 'abcde' }), []);

  tracker.markValue(SECRET, ['pii']);
  assert.deepEqual(tracker.match({ body: SECRET }), ['pii']);
  assert.deepEqual(tracker.match({ body: `prefix ${SECRET} suffix` }), ['pii']);
  assert.deepEqual(tracker.match({ nested: { deep: [SECRET] } }), ['pii']);
  assert.deepEqual(tracker.match({ body: 'SECRET-TOKEN-123' }), []); // a prefix is not a full tracked value

  tracker.markValue('abc', ['secret']); // shorter than 4: never tracked
  tracker.markValue({ a: 'xy', b: 'nested-value' }, ['pii']);
  assert.deepEqual(tracker.match({ body: 'nested-value' }), ['pii']);
  assert.equal(tracker.size(), 3); // abcd, SECRET, nested-value
});

test('tracker: deduplicates values, unions labels, and ignores non-string leaves', () => {
  const tracker = createTaintTracker({ sources: {} });
  tracker.markValue(SECRET, ['secret']);
  tracker.markValue(SECRET, ['secret']);
  tracker.markValue(SECRET, ['pii']);
  assert.equal(tracker.size(), 2); // one value under each of two labels
  assert.deepEqual(tracker.match({ body: SECRET }), ['pii', 'secret']); // sorted, deduplicated
  tracker.markValue({ n: 12345, b: true, z: null }, ['pii']);
  assert.equal(tracker.size(), 2); // numbers/booleans/null are not tracked
  tracker.markValue([''], ['pii']);
  tracker.markValue(['abc'], ['pii']);
  assert.equal(tracker.size(), 2);
  assert.deepEqual(tracker.match({ n: '12345' }), []);
});

test('tracker: memory is bounded by maxValuesPerLabel, maxValueLength and the label cap', () => {
  const tracker = createTaintTracker({ sources: {}, maxValuesPerLabel: 2, maxValueLength: 8 });
  tracker.markValue('value-one-1', ['secret']); // stored truncated as 'value-on'
  tracker.markValue('value-two-2', ['secret']); // 'value-tw'
  assert.deepEqual(tracker.snapshot(), { secret: ['value-on', 'value-tw'] });
  tracker.markValue('value-three-3', ['secret']); // 'value-th', oldest evicted
  assert.equal(tracker.size(), 2);
  assert.deepEqual(tracker.snapshot(), { secret: ['value-tw', 'value-th'] });
  assert.deepEqual(tracker.match({ body: 'value-on' }), []);
  assert.deepEqual(tracker.match({ body: 'value-tw' }), ['secret']);
  // A tracked 8-char value matches as a substring.
  assert.deepEqual(tracker.match({ body: 'prefix value-th suffix' }), ['secret']);
  // Re-marking an existing value does not grow memory.
  tracker.markValue('value-tw', ['secret']);
  assert.equal(tracker.size(), 2);

  // Bounded label count: at most 64 distinct labels are remembered.
  const many = createTaintTracker({ sources: {}, maxValuesPerLabel: 1 });
  for (let index = 0; index < 80; index += 1) many.markValue(`value-${index}-long-enough`, [`label-${index}`]);
  assert.equal(Object.keys(many.snapshot()).length, 64);
  assert.equal(many.size(), 64);
});

test('tracker: sources map action ids (exact, service.*, *) to labels on handler results', () => {
  const tracker = createTaintTracker({
    sources: { 'email.list': ['pii'], 'web.*': ['untrusted'], '*': ['generic'] },
  });
  assert.deepEqual(tracker.sourceLabels('email.list'), ['pii']); // exact wins
  assert.deepEqual(tracker.sourceLabels('web.fetch'), ['untrusted']);
  assert.deepEqual(tracker.sourceLabels('web.fetch.deep'), ['untrusted']);
  assert.deepEqual(tracker.sourceLabels('calendar.create'), ['generic']);

  // Only scalar string leaves (length >= 4) of the result are recorded.
  const labels = tracker.recordResult('email.list', { subject: 'Customer refund details', count: 3, id: 'x' }, []);
  assert.deepEqual(labels, ['pii']);
  assert.deepEqual(tracker.match({ body: 'Customer refund details' }), ['pii']);
  assert.deepEqual(tracker.match({ body: 'x' }), []);
  assert.equal(tracker.size(), 1);

  // An action with no source labels and no consumed taint records nothing.
  const plain = createTaintTracker({ sources: {} });
  assert.deepEqual(plain.recordResult('email.list', { subject: 'Customer refund details' }, []), []);
  assert.equal(plain.size(), 0);
});

test('tracker: consumed taint propagates to results unless propagateResults is false or the action declassifies', () => {
  const tracker = createTaintTracker({ sources: { 'email.list': ['pii'] } });
  // Transform: consumes a secret-labelled parameter and returns a derived string.
  assert.deepEqual(tracker.recordResult('calendar.create', { note: 'transformed customer value' }, ['secret']), ['secret']);
  assert.deepEqual(tracker.match({ body: 'transformed customer value' }), ['secret']);
  // Sources union with consumed labels.
  assert.deepEqual(tracker.recordResult('email.list', { body: 'Raw customer value' }, ['secret']), ['pii', 'secret']);
  assert.deepEqual(tracker.match({ body: 'Raw customer value' }), ['pii', 'secret']);

  const declassifying = createTaintTracker({
    sources: { 'email.list': ['pii'] },
    declassifyActions: ['sanitizer.clean'],
  });
  assert.deepEqual(declassifying.recordResult('sanitizer.clean', { output: 'sanitized customer value' }, ['secret']), []);
  assert.deepEqual(declassifying.match({ body: 'sanitized customer value' }), []);
  assert.equal(declassifying.size(), 0);

  const noPropagation = createTaintTracker({ sources: { 'email.list': ['pii'] }, propagateResults: false });
  assert.deepEqual(noPropagation.recordResult('calendar.create', { note: 'transformed customer value' }, ['secret']), []);
  assert.deepEqual(noPropagation.match({ body: 'transformed customer value' }), []);
  assert.deepEqual(noPropagation.recordResult('email.list', { body: 'Raw customer value' }, ['secret']), ['pii']);
  assert.deepEqual(noPropagation.match({ body: 'Raw customer value' }), ['pii']);
});

test('tracker: configuration is validated (fail closed with GuardConfigError)', () => {
  const invalid = (options: unknown): boolean => {
    try {
      createTaintTracker(options as Parameters<typeof createTaintTracker>[0]);
    } catch (error) {
      return error instanceof GuardConfigError && error.code === 'GUARD_CONFIG_INVALID';
    }
    return false;
  };
  assert.equal(invalid(undefined), true);
  assert.equal(invalid({}), true);
  assert.equal(invalid({ sources: [] }), true);
  assert.equal(invalid({ sources: { 'email.list': 'pii' } }), true);
  assert.equal(invalid({ sources: {}, rules: 'nope' }), true);
  assert.equal(invalid({ sources: {}, rules: [{ id: '', labels: ['x'], labelKey: 'k' }] }), true);
  assert.equal(invalid({ sources: {}, rules: [{ id: 'r', labels: [], labelKey: 'k' }] }), true);
  assert.equal(invalid({ sources: {}, rules: [{ id: 'r', labels: ['x'], labelKey: '' }] }), true);
  assert.equal(invalid({ sources: {}, rules: [{ id: 'r', labels: ['x'], labelKey: 'k', appliesTo: { types: ['bogus'] } }] }), true);
  assert.equal(invalid({ sources: {}, maxValuesPerLabel: 0 }), true);
  assert.equal(invalid({ sources: {}, maxValuesPerLabel: 1.5 }), true);
  assert.equal(invalid({ sources: {}, maxValueLength: 3 }), true);
  assert.equal(invalid({ sources: {}, declassifyActions: 'x' }), true);
  assert.equal(invalid({ sources: {}, propagateResults: 'yes' }), true);
  assert.equal(invalid({ sources: {} }), false);
  // createGuard surfaces the same configuration error.
  assert.throws(
    () => createGuard({ sequence: { sources: null as unknown as Record<string, readonly string[]> } }),
    (error: unknown) => error instanceof GuardConfigError && error.code === 'GUARD_CONFIG_INVALID',
  );
});

test('evaluateSequenceHit: rules are AND over appliesTo conditions and use the first hit', () => {
  const def = CATALOG.get('notify.ping'); // send, low, reversible, egress true, not destructive
  const custom: SequenceRule[] = [
    { id: 'custom.send', labels: ['pii'], labelKey: 'sequence.customSend', appliesTo: { types: ['send'], riskLevels: ['low'] } },
    { id: 'custom.egress', labels: ['other'], labelKey: 'sequence.customEgress', appliesTo: { egress: true } },
  ];
  assert.deepEqual(evaluateSequenceHit(def, ['pii'], custom), {
    ruleId: 'custom.send',
    labelKey: 'sequence.customSend',
    labels: ['pii'],
  });
  // Unknown labels never hit.
  assert.equal(evaluateSequenceHit(def, ['unrelated'], custom), null);
  // AND semantics: type matches but riskLevel does not → no hit for that rule; the other label still hits.
  assert.equal(evaluateSequenceHit(def, ['pii'], [{ ...custom[0]!, appliesTo: { types: ['send'], riskLevels: ['high'] } }]), null);
  assert.deepEqual(evaluateSequenceHit(def, ['other'], custom), {
    ruleId: 'custom.egress',
    labelKey: 'sequence.customEgress',
    labels: ['other'],
  });
  // No appliesTo → every action.
  assert.deepEqual(
    evaluateSequenceHit(CATALOG.get('calendar.create'), ['x'], [{ id: 'any', labels: ['x'], labelKey: 'sequence.any' }]),
    { ruleId: 'any', labelKey: 'sequence.any', labels: ['x'] },
  );
  // Default rules: exfiltration is egress-only, untrusted-execution is execute-type-only.
  assert.equal(evaluateSequenceHit(CATALOG.get('calendar.create'), ['secret'], DEFAULT_SEQUENCE_RULES), null);
  assert.equal(evaluateSequenceHit(CATALOG.get('notify.ping'), ['secret'], DEFAULT_SEQUENCE_RULES)?.ruleId, 'seq.exfiltration');
  assert.equal(evaluateSequenceHit(CATALOG.get('shell.exec'), ['untrusted'], DEFAULT_SEQUENCE_RULES)?.ruleId, 'seq.untrusted-execution');
  assert.equal(evaluateSequenceHit(CATALOG.get('shell.exec'), ['secret'], DEFAULT_SEQUENCE_RULES), null);
});

/* -------------------------------------------------------------------------- */
/* Guard integration                                                          */
/* -------------------------------------------------------------------------- */

test('guard: a handler result from a source action taints a later egress call (default seq.exfiltration)', async () => {
  const guard = createGuard({ catalog: CATALOG, now: () => NOW, sequence: { sources: { 'email.list': ['pii'] } } });
  assert.notEqual(guard.taint, undefined);
  let sendCalls = 0;
  const listed = await guard.call('email.list', { folder: 'inbox' }, async () => ({
    subject: 'Customer refund details',
    count: 2,
  }));
  assert.equal(listed.status, 'success');

  const email = { body: 'Customer refund details' };
  const decision = guard.evaluate('email.send', email);
  assert.equal(decision.verdict, 'block');
  assert.equal(decision.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.equal(decision.approvalRequired, false);
  assert.deepEqual(decision.reasonKeys, ['reason.sequence', 'sequence.exfiltration']);
  assert.deepEqual(decision.sequence, {
    ruleId: 'seq.exfiltration',
    labelKey: 'sequence.exfiltration',
    labels: ['pii'],
  });
  assert.equal(decision.redline, undefined);

  const blocked = await guard.call('email.send', email, async () => {
    sendCalls += 1;
    return 'sent';
  });
  assert.equal(blocked.status, 'blocked');
  if (blocked.status !== 'blocked') throw new Error('unreachable');
  assert.equal(blocked.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.equal(sendCalls, 0);
  assert.deepEqual(blocked.decision?.sequence, {
    ruleId: 'seq.exfiltration',
    labelKey: 'sequence.exfiltration',
    labels: ['pii'],
  });
  const event = guard.audit().at(-1)!;
  assert.equal(event.type, 'blocked');
  assert.equal(event.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.ok(event.reasonKeys.includes('reason.sequence'));
  assert.ok(event.reasonKeys.includes('sequence.exfiltration'));
  assert.equal(guard.verifyAudit().ok, true);

  // Changing the value drops the value-based taint (documented heuristic limit).
  assert.equal(guard.evaluate('email.send', { body: 'Customer refund detail' }).errorCode, undefined);
});

test('guard: labels propagate through a transforming call (tainted parameters → returned strings)', async () => {
  const guard = createGuard({ catalog: CATALOG, now: () => NOW, sequence: { sources: { 'email.list': ['secret'] } } });
  await guard.call('email.list', {}, async () => ({ body: 'TOKEN-ABC-12345' }));
  // calendar.create consumes the tainted value and returns an unrelated derived string.
  // The consumed secret label propagates to every returned string (coarse value-based taint).
  const transformed = await guard.call('calendar.create', { note: 'TOKEN-ABC-12345' }, async () => ({
    title: 'derived-output-xyz',
  }));
  assert.equal(transformed.status, 'success');
  assert.equal(guard.taint!.match({ body: 'derived-output-xyz' }).join(','), 'secret');
  const decision = guard.evaluate('email.send', { body: 'derived-output-xyz' });
  assert.equal(decision.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.deepEqual(decision.sequence?.labels, ['secret']);
});

test('guard: declassifyActions and propagateResults:false stop result recording', async () => {
  const declassify = createGuard({
    catalog: CATALOG,
    now: () => NOW,
    sequence: { sources: { 'email.list': ['secret'] }, declassifyActions: ['calendar.create'] },
  });
  await declassify.call('email.list', {}, async () => ({ body: 'TOKEN-ABC-12345' }));
  const cleaned = await declassify.call('calendar.create', { note: 'TOKEN-ABC-12345' }, async () => ({
    title: 'derived-output-xyz',
  }));
  assert.equal(cleaned.status, 'success');
  // calendar.create is a declassify action: its result is not tainted, so the derived output does not block.
  const notBlocked = declassify.evaluate('email.send', { body: 'derived-output-xyz' });
  assert.equal(notBlocked.errorCode, undefined);
  assert.equal(notBlocked.verdict, 'approve');
  // The original secret is still tracked and still blocks.
  assert.equal(declassify.evaluate('email.send', { body: 'TOKEN-ABC-12345' }).errorCode, 'SEC_SEQUENCE_BLOCKED');

  const noPropagation = createGuard({
    catalog: CATALOG,
    now: () => NOW,
    sequence: { sources: { 'email.list': ['secret'] }, propagateResults: false },
  });
  await noPropagation.call('email.list', {}, async () => ({ body: 'TOKEN-ABC-12345' }));
  await noPropagation.call('calendar.create', { note: 'TOKEN-ABC-12345' }, async () => ({
    title: 'derived-output-xyz',
  }));
  // The transformed result did not inherit the consumed secret label.
  assert.equal(noPropagation.evaluate('email.send', { body: 'derived-output-xyz' }).errorCode, undefined);
});

test('guard: default seq.untrusted-execution blocks an execute-type action and unknown actions; custom rules replace defaults', () => {
  const guard = createGuard({ catalog: CATALOG, now: () => NOW, sequence: { sources: {} } });
  guard.taint!.markValue(UNTRUSTED, ['untrusted']);
  const shell = guard.evaluate('shell.exec', { input: UNTRUSTED });
  assert.equal(shell.verdict, 'block');
  assert.equal(shell.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.deepEqual(shell.reasonKeys, ['reason.sequence', 'sequence.untrustedExecution']);
  assert.equal(shell.sequence?.ruleId, 'seq.untrusted-execution');

  // An undeclared action is treated as execute-type by the deny-by-default fallback.
  const unknown = guard.evaluate('custom.run', { input: UNTRUSTED });
  assert.equal(unknown.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.equal(unknown.sequence?.ruleId, 'seq.untrusted-execution');

  // Custom rule set replaces the defaults: same taint, no rule applies to shell.exec.
  const customGuard = createGuard({
    catalog: CATALOG,
    now: () => NOW,
    sequence: {
      sources: {},
      rules: [{ id: 'custom.write-only', labels: ['untrusted'], labelKey: 'sequence.customWrite', appliesTo: { types: ['write'] } }],
    },
  });
  customGuard.taint!.markValue(UNTRUSTED, ['untrusted']);
  const shell2 = customGuard.evaluate('shell.exec', { input: UNTRUSTED });
  assert.equal(shell2.errorCode, undefined);
  assert.equal(shell2.verdict, 'approve');
  const calendar = customGuard.evaluate('calendar.create', { note: UNTRUSTED });
  assert.equal(calendar.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.deepEqual(calendar.reasonKeys, ['reason.sequence', 'sequence.customWrite']);
  assert.deepEqual(calendar.sequence, {
    ruleId: 'custom.write-only',
    labelKey: 'sequence.customWrite',
    labels: ['untrusted'],
  });
});

test('guard: evaluate reflects current taint state without mutating it; preview is unchanged', () => {
  const guard = createGuard({ catalog: CATALOG, now: () => NOW, sequence: { sources: {} } });
  const email = { body: SECRET };
  const before = guard.evaluate('email.send', email);
  assert.equal(before.errorCode, undefined);
  assert.equal(guard.taint!.size(), 0);
  const previewBefore = guard.preview('email.send', email);
  assert.equal(guard.audit().length, 0); // evaluate/preview never audit

  guard.taint!.markValue(SECRET, ['secret']);
  const sizeAfterMark = guard.taint!.size();
  assert.equal(sizeAfterMark, 1);

  const after = guard.evaluate('email.send', email);
  assert.equal(after.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.deepEqual(after.sequence?.labels, ['secret']);
  const again = guard.evaluate('email.send', email);
  assert.deepEqual(again, after); // deterministic, no state change
  assert.equal(guard.taint!.size(), sizeAfterMark); // evaluate does not mutate the tracker
  assert.equal(guard.audit().length, 0);
  assert.deepEqual(guard.preview('email.send', email), previewBefore); // preview ignores taint
});

test('guard: sequence blocks before connection/egress/permission/rule and cannot be lifted by them', () => {
  const rule = { id: 'rule-calendar', action: 'calendar.create', paramsPattern: [], enabled: true, expiresAt: NOW + 60_000 };
  const guard = createGuard({
    catalog: CATALOG,
    now: () => NOW,
    connectedServices: [], // connection layer would block
    egressEnabled: false, // egress switch would block
    permissions: [], // permission layer would block
    rules: [rule], // rule would allow calendar.create
    sequence: {
      sources: {},
      rules: [{ id: 'custom.write', labels: ['secret'], labelKey: 'sequence.customWrite', appliesTo: { types: ['write'] } }],
    },
  });
  guard.taint!.markValue(SECRET, ['secret']);
  const decision = guard.evaluate('calendar.create', { note: SECRET });
  assert.equal(decision.verdict, 'block');
  assert.equal(decision.errorCode, 'SEC_SEQUENCE_BLOCKED'); // not CONN_NOT_CONNECTED / PERM_DENIED / allow
  assert.equal(decision.autoApprovedBy, undefined);
  assert.deepEqual(decision.reasonKeys, ['reason.sequence', 'sequence.customWrite']);
  assert.equal(decision.sequence?.ruleId, 'custom.write');

  // e-stop still wins.
  guard.setEStop(true);
  const stopped = guard.evaluate('calendar.create', { note: SECRET });
  assert.equal(stopped.errorCode, 'ESTOP_ACTIVE');
  assert.equal(stopped.sequence, undefined);
});

test('guard: red-line hits and e-stop still win over the sequence layer', () => {
  const guard = createGuard({ catalog: CATALOG, now: () => NOW, sequence: { sources: {} } });
  guard.taint!.markValue(SECRET, ['secret']);
  // Credential-egress red line also matches this payload; the red line is reported, not the sequence hit.
  const both = guard.evaluate('email.send', { body: SECRET, apiKey: `sk-${'a'.repeat(30)}` });
  assert.equal(both.verdict, 'block');
  assert.equal(both.errorCode, 'SEC_REDLINE_BLOCKED');
  assert.equal(both.redline?.id, 'redline.credential-egress');
  assert.equal(both.sequence, undefined);
  assert.deepEqual(both.reasonKeys, ['reason.redline', 'redline.credentialEgress']);

  // Red-line hit without a sequence hit is unchanged.
  const redlineOnly = guard.evaluate('email.send', { apiKey: `sk-${'a'.repeat(30)}` });
  assert.equal(redlineOnly.errorCode, 'SEC_REDLINE_BLOCKED');
});

test('guard: approval cannot lift a sequence block re-evaluated at execute; the approval is not consumed', async () => {
  const guard = createGuard({
    catalog: CATALOG,
    now: () => NOW,
    sequence: { sources: {}, maxValuesPerLabel: 1 },
  });
  let handlerCalls = 0;
  const handler = async () => {
    handlerCalls += 1;
    return 'sent';
  };
  const email = { to: 'customer@example.com', subject: 'hello', body: 'plain body text' };
  const pending = await guard.call('email.send', email, handler, { evidenceId: 'ev-pending' });
  if (pending.status !== 'approval_required') throw new Error(`expected approval_required, got ${pending.status}`);
  assert.equal(handlerCalls, 0);
  assert.equal(guard.approve(pending.approvalId, 'alice').ok, true);

  // Taint the body between approval and execution.
  guard.taint!.markValue('plain body text', ['secret']);
  assert.equal(guard.evaluate('email.send', email).errorCode, 'SEC_SEQUENCE_BLOCKED');

  const refused = await guard.execute(pending.approvalId, handler, undefined, { evidenceId: 'ev-execute-blocked' });
  assert.equal(refused.status, 'blocked');
  if (refused.status !== 'blocked') throw new Error('unreachable');
  assert.equal(refused.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.deepEqual(refused.reasonKeys, ['reason.sequence', 'sequence.exfiltration']);
  assert.equal(refused.decision?.sequence?.ruleId, 'seq.exfiltration');
  assert.equal(handlerCalls, 0); // no bypass through the approval path
  const approval = guard.getApproval(pending.approvalId);
  assert.equal(approval?.status, 'approved'); // refusal did not consume the approval
  const blockedEvent = guard.audit().at(-1)!;
  assert.equal(blockedEvent.type, 'blocked');
  assert.equal(blockedEvent.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.equal(blockedEvent.evidenceId, 'ev-execute-blocked');

  // Evict the tainted value (bounded memory, maxValuesPerLabel: 1): execution is re-evaluated and now succeeds.
  guard.taint!.markValue('another tracked value', ['secret']);
  const executed = await guard.execute(pending.approvalId, handler, undefined, { evidenceId: 'ev-execute-ok' });
  assert.equal(executed.status, 'success');
  assert.equal(handlerCalls, 1);
  assert.equal(guard.getApproval(pending.approvalId)?.status, 'consumed');
  const executedEvent = guard.audit().at(-1)!;
  assert.equal(executedEvent.type, 'executed');
  assert.equal(executedEvent.evidenceId, 'ev-execute-ok');
  assert.equal(guard.verifyAudit().ok, true);
});

test('guard: execute (handler returns) records result taint for later calls', async () => {
  const guard = createGuard({ catalog: CATALOG, now: () => NOW, sequence: { sources: { 'db.query': ['pii'] } } });
  const pending = await guard.call('db.query', { sql: 'select customer' }, async () => ({ rows: ['Customer A'] }));
  if (pending.status !== 'confirmation_required') throw new Error(`expected confirmation_required, got ${pending.status}`);
  assert.equal(guard.approve(pending.approvalId, 'alice').ok, true);
  const executed = await guard.execute(pending.approvalId, async () => ({ rows: ['Customer A'] }));
  assert.equal(executed.status, 'success');
  const decision = guard.evaluate('email.send', { body: 'Customer A' });
  assert.equal(decision.errorCode, 'SEC_SEQUENCE_BLOCKED');
  assert.deepEqual(decision.sequence?.labels, ['pii']);
});

test('guard: without sequence options the layer is skipped and taint is undefined', async () => {
  const guard = createGuard({ catalog: CATALOG, now: () => NOW });
  assert.equal(guard.taint, undefined);
  await guard.call('email.list', {}, async () => ({ body: 'Customer refund details' }));
  const decision = guard.evaluate('email.send', { body: 'Customer refund details' });
  assert.equal(decision.errorCode, undefined);
  assert.equal(decision.verdict, 'approve');
  assert.equal(guard.audit()[0]!.errorCode, undefined);
});
