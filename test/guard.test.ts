import test from 'node:test';
import assert from 'node:assert/strict';
import {
  GuardConfigError,
  appendGuardEvent,
  createGuard,
  fingerprint,
  type BlockedOutcome,
  type CallOutcome,
  type GuardAuditEvent,
} from '../src/index.ts';

function blocked(outcome: CallOutcome): BlockedOutcome {
  if (outcome.status !== 'blocked') throw new Error(`expected a blocked outcome, got ${outcome.status}`);
  return outcome;
}

test('call: an allowed action runs the handler once and audits success', async () => {
  const guard = createGuard({ actor: 'tester' });
  const seen: Array<Record<string, unknown>> = [];
  const result = await guard.call('calendar.create', { title: 'Daily standup', when: '09:00' }, async (params) => {
    seen.push(params);
    return { id: 'evt-1' };
  });
  if (result.status !== 'success') throw new Error(`expected success, got ${result.status}`);
  assert.deepEqual(result.result, { id: 'evt-1' });
  assert.equal(result.verdict, 'allow');
  assert.equal(seen.length, 1);
  assert.deepEqual(seen[0], { title: 'Daily standup', when: '09:00' });

  const events = guard.audit();
  assert.equal(events.length, 1);
  const [event] = events;
  assert.equal(event!.type, 'executed');
  assert.equal(event!.result, 'success');
  assert.equal(event!.actor, 'tester');
  assert.equal(event!.agent, 'unknown');
  assert.equal(event!.action, 'calendar.create');
  assert.equal(event!.service, 'calendar');
  assert.equal(event!.resource, 'Daily standup');
  assert.equal(event!.verdict, 'allow');
  assert.equal(event!.errorCode, undefined);
  assert.equal(guard.verifyAudit().ok, true);
});

test('call: a blocked action never invokes the handler and is audited as blocked', async () => {
  const guard = createGuard({ allowedRoots: ['/work'] });
  let calls = 0;
  const handler = async () => {
    calls += 1;
    return 'should not run';
  };

  const outcome = blocked(await guard.call('file.read', { path: '/etc/passwd' }, handler, { actor: 'tester', requestId: 'req-7' }));
  assert.equal(outcome.errorCode, 'SEC_REDLINE_BLOCKED');
  assert.equal(outcome.redline?.id, 'redline.outside-sandbox');
  assert.equal(outcome.decision?.verdict, 'block');
  assert.ok(outcome.reasonKeys.includes('reason.redline'));
  assert.equal(calls, 0);

  const [event] = guard.audit();
  assert.equal(event!.type, 'blocked');
  assert.equal(event!.result, 'blocked');
  assert.equal(event!.errorCode, 'SEC_REDLINE_BLOCKED');
  assert.equal(event!.actor, 'tester');
  assert.equal(event!.requestId, 'req-7');
  assert.equal(event!.paramsMasked.path, '/etc/passwd');
  assert.ok(event!.reasonKeys.includes('redline.outsideSandbox'));

  // Payment actions are blocked even though the example catalog defines one.
  const pay = blocked(await guard.call('payment.refund', { amount: 10, to: 'acct-1' }, handler));
  assert.equal(pay.errorCode, 'SEC_REDLINE_BLOCKED');
  assert.equal(pay.redline?.id, 'redline.payment');
  assert.equal(calls, 0);

  // Invalid parameters fail closed and are audited without invoking the handler.
  const bad = blocked(await guard.call('file.read', 'not-an-object', handler));
  assert.equal(bad.errorCode, 'GUARD_INVALID_PARAMS');
  assert.equal(bad.action, 'file.read');
  assert.equal(calls, 0);
  assert.equal(guard.audit().at(-1)!.errorCode, 'GUARD_INVALID_PARAMS');
  assert.equal(guard.audit().at(-1)!.type, 'blocked');

  // A permission-blocked call never reaches the handler either.
  const restricted = createGuard({ permissions: ['calendar.*'] });
  const denied = blocked(await restricted.call('email.send', { to: 'a@b.c' }, handler));
  assert.equal(denied.errorCode, 'PERM_DENIED');
  assert.equal(calls, 0);
  assert.equal(restricted.audit().at(-1)!.errorCode, 'PERM_DENIED');

  assert.equal(guard.verifyAudit().ok, true);
});

test('call: a thrown handler becomes a failure outcome with a bounded, redacted message and a failure audit event', async () => {
  const guard = createGuard({ allowedRoots: ['/work'] });
  const result = await guard.call('calendar.create', { title: 'x' }, async () => {
    throw new Error(`upstream rejected the call with ${'ghp_' + 'k'.repeat(36)} ${'z'.repeat(400)}`);
  });
  if (result.status !== 'failure') throw new Error(`expected failure, got ${result.status}`);
  assert.equal(result.errorCode, 'HANDLER_ERROR');
  assert.ok(result.message);
  assert.equal(result.message!.includes('ghp_'), false);
  assert.ok(result.message!.includes('[redacted-secret]'));
  assert.ok(result.message!.length <= 200);

  const event = guard.audit().at(-1)!;
  assert.equal(event.type, 'executed');
  assert.equal(event.result, 'failure');
  assert.equal(event.errorCode, 'HANDLER_ERROR');
  assert.equal(JSON.stringify(event).includes('ghp_'), false);
  // The handler's message is not written to the audit at all.
  assert.equal(JSON.stringify(event).includes('upstream rejected'), false);
  assert.equal(guard.verifyAudit().ok, true);

  // Non-Error thrown values are handled the same way.
  const thrown = await guard.call('calendar.create', { title: 'y' }, () => {
    throw 'plain failure';
  });
  if (thrown.status !== 'failure') throw new Error('expected failure');
  assert.equal(thrown.message, 'plain failure');

  // A rejected promise behaves like a thrown error.
  const rejected = await guard.call('calendar.create', { title: 'z' }, async () => {
    throw new Error('async boom');
  });
  if (rejected.status !== 'failure') throw new Error('expected failure');
  assert.equal(rejected.message, 'async boom');
});

test('e-stop: setEStop(true) blocks everything, setEStop(false) restores policy', async () => {
  const guard = createGuard();
  const params = { title: 'x' };
  assert.equal(guard.eStop, false);
  assert.equal(guard.evaluate('calendar.create', params).verdict, 'allow');
  let calls = 0;
  const handler = async () => {
    calls += 1;
    return 'ok';
  };

  guard.setEStop(true);
  assert.equal(guard.eStop, true);
  const decision = guard.evaluate('calendar.create', params);
  assert.equal(decision.verdict, 'block');
  assert.equal(decision.errorCode, 'ESTOP_ACTIVE');

  const stopped = blocked(await guard.call('calendar.create', params, handler));
  assert.equal(stopped.errorCode, 'ESTOP_ACTIVE');
  assert.equal(calls, 0);
  assert.equal(guard.audit().at(-1)!.errorCode, 'ESTOP_ACTIVE');

  guard.setEStop(false);
  assert.equal(guard.eStop, false);
  const ok = await guard.call('calendar.create', params, handler);
  assert.equal(ok.status, 'success');
  assert.equal(calls, 1);
  assert.throws(() => guard.setEStop('yes' as never), TypeError);
  assert.equal(guard.verifyAudit().ok, true);
});

test('preview: masks secrets, bounds size, and is pure (no handler, no audit)', () => {
  const guard = createGuard();
  const secretToken = `ghp_${'p'.repeat(36)}`;
  const raw = {
    to: 'customer@example.com',
    apiKey: 'sk-live-super-secret',
    nested: { authorization: 'Bearer abcdefghijklmnopqrstuvwxyz' },
    body: `token ${secretToken} ${'lorem ipsum '.repeat(100)}`,
    tags: Array.from({ length: 40 }, (_, i) => `tag-${i}`),
  };
  const preview = guard.preview('email.send', raw);
  const json = JSON.stringify(preview);
  for (const secret of ['sk-live-super-secret', secretToken, 'Bearer abcdefghijklmnopqrstuvwxyz', 'ghp_']) {
    assert.equal(json.includes(secret), false, secret);
  }
  assert.equal(preview.action, 'email.send');
  assert.equal(preview.service, 'email');
  assert.equal(preview.known, true);
  assert.equal(preview.riskLevel, 'high');
  assert.equal(preview.reversibility, 'irreversible');
  assert.equal(preview.egress, true);
  assert.equal(preview.destructive, false);
  assert.equal(preview.resource, 'customer@example.com');
  assert.equal(preview.truncated, true);
  assert.equal(preview.fingerprint, fingerprint(raw));
  assert.ok(JSON.stringify(preview.params).length <= 2000);
  assert.match(String(preview.params.apiKey), /^redacted:[0-9a-f]{8}$/);
  assert.ok(Array.isArray(preview.params.tags));
  assert.ok((preview.params.tags as unknown[]).length <= 10);
  assert.equal(preview.notes.length, 2);
  assert.ok(preview.notes[0]!.includes('not written to the audit chain'));
  // Nothing ran and nothing was recorded.
  assert.equal(guard.audit().length, 0);

  // A small preview budget is still honoured, and hostile shapes never throw.
  const small = createGuard({ previewMaxChars: 300 });
  const hostile: Record<string, unknown> = { ['k'.repeat(500)]: 'v' };
  hostile.deep = { a: { b: { c: { d: { e: 'too deep' } } } } };
  hostile.big = 'w'.repeat(10_000);
  hostile.many = Array.from({ length: 500 }, (_, i) => ({ i }));
  for (let i = 0; i < 100; i += 1) hostile[`extra${i}`] = i;
  const bounded = small.preview('file.write', hostile);
  assert.equal(bounded.truncated, true);
  assert.ok(JSON.stringify(bounded.params).length <= 300, `serialized preview params: ${JSON.stringify(bounded.params).length}`);

  // Circular / non-JSON parameters: the preview still returns without throwing.
  const circular: Record<string, unknown> = {};
  circular.self = circular;
  const bad = guard.preview('file.read', circular);
  assert.equal(bad.fingerprint, '');
  assert.equal(bad.truncated, true);
  assert.deepEqual(bad.params, {});
  assert.equal(bad.resource, '(invalid parameters)');

  // Fingerprints ignore key order but not values.
  assert.equal(guard.preview('calendar.create', { a: 1, b: 2 }).fingerprint, guard.preview('calendar.create', { b: 2, a: 1 }).fingerprint);
  assert.notEqual(guard.preview('calendar.create', { a: 1 }).fingerprint, guard.preview('calendar.create', { a: 2 }).fingerprint);
});

test('createGuard validates configuration and rejects a tampered audit seed', () => {
  assert.throws(() => createGuard({ approvalTtlMs: 0 }), GuardConfigError);
  assert.throws(() => createGuard({ approvalTtlMs: -5 }), GuardConfigError);
  assert.throws(() => createGuard({ approvalTtlMs: Number.NaN }), GuardConfigError);
  assert.throws(() => createGuard({ previewMaxChars: Infinity }), GuardConfigError);

  const brokenClock = createGuard({ now: () => Number.NaN });
  assert.throws(
    () => brokenClock.evaluate('calendar.create', {}),
    (error: unknown) => error instanceof Error && (error as { code?: string }).code === 'GUARD_CLOCK_INVALID',
  );

  const seed = appendGuardEvent([], {
    type: 'executed',
    actor: 'tester',
    agent: 'agent-1',
    action: 'calendar.create',
    verdict: 'allow',
    result: 'success',
    params: { title: 'x' },
    ts: 5,
  });
  const tampered: GuardAuditEvent = { ...seed, actor: 'mallory' };
  assert.throws(
    () => createGuard({ audit: [tampered] }),
    (error: unknown) => error instanceof GuardConfigError && error.code === 'AUDIT_CHAIN_INVALID',
  );
  // A valid seed is accepted and continued.
  const seeded = createGuard({ audit: [seed] });
  assert.equal(seeded.audit().length, 1);
  assert.equal(seeded.verifyAudit().ok, true);
});

test('audit seed: a valid chain is continued and audit() returns a copy of the list', async () => {
  const first = createGuard({ actor: 'tester', allowedRoots: ['/work'] });
  await first.call('calendar.create', { title: 'one' }, async () => 1);
  blocked(await first.call('file.read', { path: '/etc/passwd' }, async () => 2));

  const seeded = createGuard({ audit: first.audit(), actor: 'tester' });
  const result = await seeded.call('calendar.create', { title: 'two' }, async () => 3);
  assert.equal(result.status, 'success');

  const chain = seeded.audit();
  assert.deepEqual(chain.map((e) => e.seq), [1, 2, 3]);
  assert.equal(chain[2]!.prevHash, chain[1]!.hash);
  assert.equal(seeded.verifyAudit().ok, true);

  // Mutating the returned list does not change the guard's chain.
  const list = [...seeded.audit()];
  list.pop();
  assert.equal(seeded.audit().length, 3);

  // Events are shared objects (the list is a shallow copy): mutating one in place
  // is not prevented, but verifyAudit() detects it as a broken hash at that seq.
  const events = seeded.audit();
  (events[0] as unknown as { result: string }).result = 'failure';
  const verdict = seeded.verifyAudit();
  assert.equal(verdict.ok, false);
  assert.equal(verdict.brokenAtSeq, 1);
  assert.equal(verdict.reason, 'hash-mismatch');
});
