import test from 'node:test';
import assert from 'node:assert/strict';
import { createGuard, fingerprint, type ApprovalRequiredOutcome } from '../src/index.ts';

function pending(outcome: Awaited<ReturnType<ReturnType<typeof createGuard>['call']>>): ApprovalRequiredOutcome {
  if (outcome.status !== 'approval_required' && outcome.status !== 'confirmation_required') {
    throw new Error(`expected an approval request, got ${outcome.status}`);
  }
  return outcome;
}

const EMAIL = { to: 'customer@example.com', subject: 'Refund update', body: 'Your refund is on its way.' };
const STATE_A = 'sha256:state-a';
const STATE_B = 'sha256:state-b';

function setup() {
  let now = 5_000_000;
  const guard = createGuard({ approvalTtlMs: 60_000, now: () => now });
  const calls: Array<{ params: unknown }> = [];
  const handler = async (params: Record<string, unknown>) => {
    calls.push({ params });
    return { sent: true };
  };
  return { guard, calls, handler, tick: (ms: number) => { now += ms; } };
}

test('state binding: call records the commitment on the outcome and approval view; same state at execute succeeds', async () => {
  const { guard, calls, handler } = setup();
  const first = pending(await guard.call('email.send', EMAIL, handler, { stateDigest: STATE_A, requestId: 'r-1' }));
  assert.equal(first.stateDigest, STATE_A);
  assert.equal(first.fingerprint, fingerprint(EMAIL));
  assert.equal(guard.getApproval(first.approvalId)?.stateDigest, STATE_A);
  assert.equal(calls.length, 0);

  assert.equal(guard.approve(first.approvalId, 'alice').ok, true);
  const result = await guard.execute(first.approvalId, handler, undefined, { stateDigest: STATE_A, requestId: 'r-2' });
  assert.equal(result.status, 'success');
  assert.equal(result.approvalId, first.approvalId);
  assert.equal(calls.length, 1);
  assert.equal(guard.getApproval(first.approvalId)?.status, 'consumed');
  assert.equal(guard.verifyAudit().ok, true);
});

test('state binding: changed state at execute is refused APPR_STATE_CHANGED, handler never runs, approval stays approved; retry with the bound state works', async () => {
  const { guard, calls, handler } = setup();
  const first = pending(await guard.call('email.send', EMAIL, handler, { stateDigest: STATE_A }));
  assert.equal(guard.approve(first.approvalId, 'alice').ok, true);

  const stale = await guard.execute(first.approvalId, handler, undefined, { stateDigest: STATE_B });
  assert.equal(stale.status, 'blocked');
  assert.equal(stale.errorCode, 'APPR_STATE_CHANGED');
  assert.deepEqual(stale.reasonKeys, ['reason.approvalStateChanged']);
  assert.equal(calls.length, 0);
  assert.equal(guard.getApproval(first.approvalId)?.status, 'approved');
  assert.equal(guard.verifyAudit().ok, true);
  assert.equal(guard.audit().at(-1)?.errorCode, 'APPR_STATE_CHANGED');

  // The approval is not consumed by the refusal; a retry with the bound state still works.
  const retry = await guard.execute(first.approvalId, handler, undefined, { stateDigest: STATE_A });
  assert.equal(retry.status, 'success');
  assert.equal(calls.length, 1);
  assert.equal(guard.getApproval(first.approvalId)?.status, 'consumed');

  // A replayed execute after consumption is refused first (APPR_ALREADY_USED), not by state.
  const replay = await guard.execute(first.approvalId, handler, undefined, { stateDigest: STATE_A });
  assert.equal(replay.status, 'blocked');
  assert.equal(replay.errorCode, 'APPR_ALREADY_USED');
});

test('state binding: omitting the state at execute is refused when the approval was bound', async () => {
  const { guard, calls, handler } = setup();
  const first = pending(await guard.call('email.send', EMAIL, handler, { stateDigest: STATE_A }));
  assert.equal(guard.approve(first.approvalId, 'alice').ok, true);
  const missing = await guard.execute(first.approvalId, handler);
  assert.equal(missing.status, 'blocked');
  assert.equal(missing.errorCode, 'APPR_STATE_CHANGED');
  assert.equal(calls.length, 0);
  assert.equal(guard.getApproval(first.approvalId)?.status, 'approved');
});

test('state binding: an unbound approval is not affected by a state presented at execute', async () => {
  const { guard, calls, handler } = setup();
  const first = pending(await guard.call('email.send', EMAIL, handler));
  assert.equal(first.stateDigest, undefined);
  assert.equal(guard.getApproval(first.approvalId)?.stateDigest, undefined);
  assert.equal(guard.approve(first.approvalId, 'alice').ok, true);
  const result = await guard.execute(first.approvalId, handler, undefined, { stateDigest: STATE_A });
  assert.equal(result.status, 'success');
  assert.equal(calls.length, 1);
});

test('state binding: invalid commitments are refused fail-closed at call and execute; malformed values never invoke the handler', async () => {
  const { guard, calls, handler } = setup();
  for (const bad of [123, {}, 'x'.repeat(257)] as unknown[]) {
    const outcome = await guard.call('email.send', EMAIL, handler, { stateDigest: bad as never });
    assert.equal(outcome.status, 'blocked');
    assert.equal(outcome.errorCode, 'GUARD_INVALID_STATE_DIGEST');
    assert.deepEqual(outcome.reasonKeys, ['reason.invalidStateDigest']);
  }
  assert.equal(calls.length, 0);

  const first = pending(await guard.call('email.send', EMAIL, handler, { stateDigest: STATE_A }));
  assert.equal(guard.approve(first.approvalId, 'alice').ok, true);
  const badExecute = await guard.execute(first.approvalId, handler, undefined, { stateDigest: 42 as never });
  assert.equal(badExecute.status, 'blocked');
  assert.equal(badExecute.errorCode, 'GUARD_INVALID_STATE_DIGEST');
  assert.equal(calls.length, 0);
  assert.equal(guard.getApproval(first.approvalId)?.status, 'approved');
  assert.equal(guard.verifyAudit().ok, true);
});

test('state binding: callWithApproval forwards the same commitment into execute', async () => {
  const { guard, calls, handler } = setup();
  const result = await guard.callWithApproval('email.send', EMAIL, handler, 'alice', { stateDigest: STATE_A });
  assert.equal(result.status, 'success');
  assert.equal(calls.length, 1);
  assert.equal(guard.getApproval(result.approvalId ?? '')?.stateDigest, STATE_A);
});

test('parameter snapshot: mutating the caller object after call does not change the approved/executed payload', async () => {
  const { guard, calls, handler } = setup();
  const live = { ...EMAIL };
  const first = pending(await guard.call('email.send', live, handler, { stateDigest: STATE_A }));
  const boundFingerprint = first.fingerprint;
  live.to = 'attacker@example.com';
  live.body = 'exfiltrate';
  assert.equal(guard.getApproval(first.approvalId)?.fingerprint, boundFingerprint);
  assert.equal(guard.approve(first.approvalId, 'alice').ok, true);
  const result = await guard.execute(first.approvalId, handler, undefined, { stateDigest: STATE_A });
  assert.equal(result.status, 'success');
  assert.equal(calls.length, 1);
  assert.equal((calls[0]!.params as Record<string, unknown>).to, 'customer@example.com');
  assert.equal((calls[0]!.params as Record<string, unknown>).body, 'Your refund is on its way.');
});
