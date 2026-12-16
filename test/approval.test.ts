import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createGuard,
  fingerprint,
  type ApprovalRequiredOutcome,
  type ApprovalUpdate,
  type ApprovalView,
  type BlockedOutcome,
  type CallOutcome,
} from '../src/index.ts';

function approvalRequired(outcome: CallOutcome): ApprovalRequiredOutcome {
  if (outcome.status !== 'approval_required' && outcome.status !== 'confirmation_required') {
    throw new Error(`expected an approval request, got ${outcome.status}`);
  }
  return outcome;
}

function blocked(outcome: CallOutcome): BlockedOutcome {
  if (outcome.status !== 'blocked') throw new Error(`expected a blocked outcome, got ${outcome.status}`);
  return outcome;
}

function okView(update: ApprovalUpdate): ApprovalView {
  if (!update.ok) throw new Error(`expected an ok update, got ${update.errorCode}`);
  return update.approval;
}

test('call: confirm/approve create an approval bound to the exact parameter fingerprint; handler does not run yet', async () => {
  const now = 5_000_000;
  const guard = createGuard({ approvalTtlMs: 60_000, now: () => now });
  let calls = 0;
  const handler = async () => {
    calls += 1;
    return 'sent';
  };
  const email = { to: 'customer@example.com', subject: 'Hi', body: 'Hello' };

  const first = approvalRequired(await guard.call('email.send', email, handler, { requestId: 'req-1' }));
  assert.equal(first.status, 'approval_required');
  assert.equal(first.decision.verdict, 'approve');
  assert.equal(first.fingerprint, fingerprint(email));
  assert.match(first.fingerprint, /^[0-9a-f]{64}$/);
  assert.equal(first.preview.action, 'email.send');
  assert.equal(first.preview.fingerprint, first.fingerprint);
  assert.equal(first.preview.resource, 'customer@example.com');
  assert.equal(first.approvalId.startsWith('apr-'), true);
  assert.equal(first.expiresAt, now + 60_000);
  assert.equal(calls, 0);

  const events = guard.audit();
  assert.equal(events.length, 1);
  const requested = events[0]!;
  assert.equal(requested.type, 'approval_requested');
  assert.equal(requested.result, 'pending');
  assert.equal(requested.verdict, 'approve');
  assert.equal(requested.approvalId, first.approvalId);
  assert.equal(requested.fingerprint, first.fingerprint);
  assert.equal(requested.requestId, 'req-1');
  assert.equal(calls, 0);

  // Medium-risk, non-egress: confirmation_required instead of approval_required.
  const confirm = approvalRequired(await guard.call('db.query', { query: 'select 1' }, handler));
  assert.equal(confirm.status, 'confirmation_required');
  assert.equal(confirm.decision.verdict, 'confirm');
  assert.equal(confirm.decision.requiresDryRun, false);
  assert.equal(confirm.fingerprint, fingerprint({ query: 'select 1' }));
  assert.equal(calls, 0);

  // Key order does not change the fingerprint.
  const reordered = approvalRequired(await guard.call('email.send', { body: 'Hello', to: 'customer@example.com', subject: 'Hi' }, handler));
  assert.equal(reordered.fingerprint, first.fingerprint);

  // An unknown action is never auto-allowed: it needs explicit approval and says why.
  const unknown = approvalRequired(await guard.call('mystery.tool', { x: 1 }, handler));
  assert.equal(unknown.decision.verdict, 'approve');
  assert.equal(unknown.decision.known, false);
  assert.ok(unknown.reasonKeys.includes('reason.unknownAction'));
  assert.equal(calls, 0);

  assert.equal(guard.getApproval(first.approvalId)?.status, 'pending');
  assert.equal(guard.getApproval('apr-missing'), undefined);
  assert.equal(guard.verifyAudit().ok, true);
});

test('mutation isolation: tampering with a returned preview or decision does not change the approval or audit', async () => {
  const guard = createGuard();
  const handler = async () => 'sent';
  const request = approvalRequired(await guard.call('email.send', { to: 'customer@example.com', body: 'Hello' }, handler));

  // The caller tampers with the objects it was handed.
  request.preview.resource = 'tampered@example.com';
  request.preview.params.to = 'tampered@example.com';
  request.decision.verdict = 'allow';
  request.decision.reasonKeys.length = 0;

  const stored = guard.getApproval(request.approvalId);
  assert.equal(stored?.preview.resource, 'customer@example.com');
  assert.equal(stored?.preview.params.to, 'customer@example.com');

  const view = okView(guard.approve(request.approvalId, 'alice'));
  assert.equal(view.preview.resource, 'customer@example.com');
  const approvedEvent = guard.audit().at(-1)!;
  assert.equal(approvedEvent.type, 'approval_approved');
  assert.equal(approvedEvent.resource, 'customer@example.com');
  assert.equal(approvedEvent.verdict, 'approve');
  assert.ok(approvedEvent.reasonKeys.length > 0);

  // The frozen snapshot still runs with the original recipient.
  const seen: Array<Record<string, unknown>> = [];
  const done = await guard.execute(request.approvalId, async (params) => {
    seen.push(params);
    return 'sent';
  });
  if (done.status !== 'success') throw new Error(`expected success, got ${done.status}`);
  assert.equal(done.decision.verdict, 'approve');
  assert.deepEqual(seen, [{ to: 'customer@example.com', body: 'Hello' }]);
  const executedEvent = guard.audit().at(-1)!;
  assert.equal(executedEvent.resource, 'customer@example.com');
  assert.equal(executedEvent.verdict, 'approve');
  assert.equal(guard.verifyAudit().ok, true);
});

test('approve then execute: the handler runs once, replay is refused and audited', async () => {
  const guard = createGuard();
  let calls = 0;
  const handler = async (params: Record<string, unknown>) => {
    calls += 1;
    return { sentTo: params.to };
  };
  const request = approvalRequired(
    await guard.call('email.send', { to: 'customer@example.com', subject: 'Hi', body: 'Hello' }, handler),
  );

  const view = okView(guard.approve(request.approvalId, 'alice'));
  assert.equal(view.status, 'approved');
  assert.equal(view.approver, 'alice');
  assert.notEqual(view.decidedAt, undefined);
  assert.equal(calls, 0);
  assert.equal(guard.getApproval(request.approvalId)?.status, 'approved');

  // Approving again is refused.
  const again = guard.approve(request.approvalId, 'bob');
  assert.equal(again.ok, false);
  if (!again.ok) assert.equal(again.errorCode, 'APPR_ALREADY_DECIDED');

  // Execute with the same parameters in a different key order: the fingerprint matches.
  const executed = await guard.execute(request.approvalId, handler, { body: 'Hello', subject: 'Hi', to: 'customer@example.com' });
  if (executed.status !== 'success') throw new Error(`expected success, got ${executed.status}`);
  assert.deepEqual(executed.result, { sentTo: 'customer@example.com' });
  assert.equal(executed.verdict, 'approve');
  assert.equal(executed.approvalId, request.approvalId);
  assert.equal(executed.approver, 'alice');
  assert.equal(calls, 1);
  assert.equal(guard.getApproval(request.approvalId)?.status, 'consumed');

  // Replay: refused, handler not called again.
  const replay = blocked(await guard.execute(request.approvalId, handler));
  assert.equal(replay.errorCode, 'APPR_ALREADY_USED');
  assert.equal(calls, 1);
  // A consumed request cannot be approved again either.
  const lateApprove = guard.approve(request.approvalId, 'alice');
  assert.equal(lateApprove.ok, false);
  if (!lateApprove.ok) assert.equal(lateApprove.errorCode, 'APPR_ALREADY_DECIDED');

  const events = guard.audit();
  assert.deepEqual(
    events.map((e) => `${e.type}:${e.result}`),
    ['approval_requested:pending', 'approval_approved:approved', 'executed:success', 'blocked:blocked'],
  );
  assert.equal(events[1]!.actor, 'alice');
  assert.equal(events[1]!.approver, 'alice');
  assert.equal(events[2]!.approver, 'alice');
  assert.equal(events[2]!.approvalId, request.approvalId);
  assert.equal(events[3]!.errorCode, 'APPR_ALREADY_USED');
  assert.equal(guard.verifyAudit().ok, true);
});

test('execute: the frozen snapshot is used, and changed parameters are refused (TOCTOU)', async () => {
  const guard = createGuard();
  const seen: Array<Record<string, unknown>> = [];
  const handler = async (params: Record<string, unknown>) => {
    seen.push(params);
    return 'sent';
  };
  const params = { to: 'customer@example.com', subject: 'Hi', body: 'Hello' };
  const request = approvalRequired(await guard.call('email.send', params, handler));
  okView(guard.approve(request.approvalId, 'alice'));

  // The caller mutates its own object after the request was raised.
  params.to = 'attacker@example.com';

  // Supplying changed parameters is refused; nothing runs and the approval stays usable.
  const changed = blocked(await guard.execute(request.approvalId, handler, { ...params, to: 'attacker@example.com' }));
  assert.equal(changed.errorCode, 'APPR_PARAMS_CHANGED');
  assert.equal(seen.length, 0);
  assert.equal(guard.getApproval(request.approvalId)?.status, 'approved');
  assert.equal(guard.audit().at(-1)!.type, 'blocked');
  assert.equal(guard.audit().at(-1)!.errorCode, 'APPR_PARAMS_CHANGED');
  assert.equal(JSON.stringify(guard.audit().at(-1)!.paramsMasked).includes('attacker@example.com'), true); // the attempt is recorded, masked

  // Omitting params executes the approved snapshot, not the mutated caller object.
  const done = await guard.execute(request.approvalId, handler);
  if (done.status !== 'success') throw new Error(`expected success, got ${done.status}`);
  assert.equal(seen.length, 1);
  assert.deepEqual(seen[0], { to: 'customer@example.com', subject: 'Hi', body: 'Hello' });

  // Any other change — adding a field, changing a value — is also detected.
  for (const changedParams of [
    { to: 'customer@example.com', subject: 'Hi', body: 'Hello', cc: 'attacker@example.com' },
    { to: 'customer@example.com', subject: 'Hi', body: 'Hello!' },
  ]) {
    const second = approvalRequired(await guard.call('email.send', { to: 'customer@example.com', subject: 'Hi', body: 'Hello' }, handler));
    okView(guard.approve(second.approvalId, 'alice'));
    const refused = blocked(await guard.execute(second.approvalId, handler, changedParams));
    assert.equal(refused.errorCode, 'APPR_PARAMS_CHANGED');
    assert.equal(seen.length, 1);
  }
  assert.equal(guard.verifyAudit().ok, true);
});

test('deny: audited denial, the handler never runs, and the request cannot be approved or executed afterwards', async () => {
  const guard = createGuard();
  let calls = 0;
  const handler = async () => {
    calls += 1;
    return 'sent';
  };
  const request = approvalRequired(await guard.call('email.send', { to: 'customer@example.com', body: 'Hello' }, handler));

  const declined = guard.deny(request.approvalId, 'bob', `recipient looks wrong; token=${'ghp_' + 'd'.repeat(36)}`);
  const view = okView(declined);
  assert.equal(view.status, 'denied');
  assert.equal(view.approver, 'bob');
  assert.ok(view.denyReason?.includes('recipient looks wrong'));
  assert.equal(view.denyReason?.includes('ghp_'), false);

  const events = guard.audit();
  assert.equal(events.length, 2);
  const deniedEvent = events[1]!;
  assert.equal(deniedEvent.type, 'approval_denied');
  assert.equal(deniedEvent.result, 'denied');
  assert.equal(deniedEvent.actor, 'bob');
  assert.equal(deniedEvent.approver, 'bob');
  assert.equal(deniedEvent.errorCode, undefined);
  assert.ok(deniedEvent.note?.includes('recipient looks wrong'));
  assert.equal(JSON.stringify(guard.audit()).includes('ghp_'), false);

  const refused = blocked(await guard.execute(request.approvalId, handler));
  assert.equal(refused.errorCode, 'APPR_DENIED');
  assert.equal(calls, 0);
  const lateApprove = guard.approve(request.approvalId, 'alice');
  assert.equal(lateApprove.ok, false);
  if (!lateApprove.ok) assert.equal(lateApprove.errorCode, 'APPR_ALREADY_DECIDED');
  const lateDeny = guard.deny(request.approvalId, 'alice');
  assert.equal(lateDeny.ok, false);
  if (!lateDeny.ok) assert.equal(lateDeny.errorCode, 'APPR_ALREADY_DECIDED');
  assert.equal(calls, 0);
  assert.equal(guard.verifyAudit().ok, true);
});

test('approval expiry and state errors: TTL enforced with the injectable clock', async () => {
  let clock = 1_000_000;
  const guard = createGuard({ now: () => clock, approvalTtlMs: 10_000 });
  let calls = 0;
  const handler = async () => {
    calls += 1;
    return 'sent';
  };
  const request = approvalRequired(await guard.call('email.send', { to: 'a@b.c', body: 'hi' }, handler));
  assert.equal(request.expiresAt, 1_010_000);

  // A pending request cannot execute.
  const pending = blocked(await guard.execute(request.approvalId, handler));
  assert.equal(pending.errorCode, 'APPR_NOT_APPROVED');

  // Unknown request ids and blank approver names.
  const missing = blocked(await guard.execute('apr-does-not-exist', handler));
  assert.equal(missing.errorCode, 'APPR_NOT_FOUND');
  const missingApprove = guard.approve('apr-does-not-exist', 'alice');
  assert.equal(missingApprove.ok, false);
  if (!missingApprove.ok) assert.equal(missingApprove.errorCode, 'APPR_NOT_FOUND');
  const noName = guard.approve(request.approvalId, '   ');
  assert.equal(noName.ok, false);
  if (!noName.ok) assert.equal(noName.errorCode, 'GUARD_APPROVER_INVALID');
  const noNameDeny = guard.deny(request.approvalId, '');
  assert.equal(noNameDeny.ok, false);
  if (!noNameDeny.ok) assert.equal(noNameDeny.errorCode, 'GUARD_APPROVER_INVALID');
  assert.equal(calls, 0);

  // At expiresAt the request has expired (the boundary is exclusive).
  clock = 1_010_000;
  const expiredApprove = guard.approve(request.approvalId, 'alice');
  assert.equal(expiredApprove.ok, false);
  if (!expiredApprove.ok) assert.equal(expiredApprove.errorCode, 'APPR_EXPIRED');
  const expiredDeny = guard.deny(request.approvalId, 'alice');
  assert.equal(expiredDeny.ok, false);
  if (!expiredDeny.ok) assert.equal(expiredDeny.errorCode, 'APPR_EXPIRED');

  // Approve in time, then let the request expire before execution.
  clock = 1_000_000;
  const second = approvalRequired(await guard.call('email.send', { to: 'a@b.c', body: 'hi2' }, handler));
  assert.equal(okView(guard.approve(second.approvalId, 'alice')).status, 'approved');
  clock = second.expiresAt;
  const expiredExecute = blocked(await guard.execute(second.approvalId, handler));
  assert.equal(expiredExecute.errorCode, 'APPR_EXPIRED');
  assert.equal(calls, 0);
  assert.equal(guard.audit().at(-1)!.errorCode, 'APPR_EXPIRED');
  assert.equal(guard.verifyAudit().ok, true);
});

test('e-stop after approval blocks execute without consuming the approval; policy is re-evaluated at execute time', async () => {
  const guard = createGuard();
  let calls = 0;
  const handler = async () => {
    calls += 1;
    return 'sent';
  };
  const request = approvalRequired(await guard.call('email.send', { to: 'a@b.c', body: 'hi' }, handler));
  okView(guard.approve(request.approvalId, 'alice'));

  guard.setEStop(true);
  const stopped = blocked(await guard.execute(request.approvalId, handler));
  assert.equal(stopped.errorCode, 'ESTOP_ACTIVE');
  assert.equal(stopped.decision?.verdict, 'block');
  assert.equal(calls, 0);
  assert.equal(guard.getApproval(request.approvalId)?.status, 'approved'); // not consumed

  guard.setEStop(false);
  const done = await guard.execute(request.approvalId, handler);
  assert.equal(done.status, 'success');
  assert.equal(calls, 1);

  // The second execute is now a replay.
  assert.equal(blocked(await guard.execute(request.approvalId, handler)).errorCode, 'APPR_ALREADY_USED');
  assert.equal(calls, 1);
  assert.equal(guard.verifyAudit().ok, true);
});

test('callWithApproval: a one-call flow for allow, approve, decline and a broken approver', async () => {
  const guard = createGuard({ allowedRoots: ['/work'] });
  let calls = 0;
  const handler = async (params: Record<string, unknown>) => {
    calls += 1;
    return { done: params.to ?? params.path ?? 'ok' };
  };

  // Allowed directly: no approval is involved.
  const direct = await guard.callWithApproval('file.read', { path: '/work/a.txt' }, handler, 'alice');
  assert.equal(direct.status, 'success');
  if (direct.status === 'success') assert.equal(direct.verdict, 'allow');
  assert.equal(calls, 1);

  // The approver callback sees the preview and fingerprint and says yes.
  let seenView: ApprovalView | undefined;
  const approved = await guard.callWithApproval('email.send', { to: 'a@b.c', body: 'hi' }, handler, {
    approver: 'alice',
    decide: (view) => {
      seenView = view;
      return true;
    },
  });
  if (approved.status !== 'success') throw new Error(`expected success, got ${approved.status}`);
  assert.equal(approved.approver, 'alice');
  assert.deepEqual(approved.result, { done: 'a@b.c' });
  assert.equal(calls, 2);
  assert.equal(seenView?.action, 'email.send');
  assert.equal(seenView?.fingerprint, fingerprint({ to: 'a@b.c', body: 'hi' }));
  assert.equal(seenView?.preview.resource, 'a@b.c');

  // The approver declines: no handler call, audited denial.
  const before = guard.audit().length;
  const declined = blocked(
    await guard.callWithApproval('email.send', { to: 'a@b.c', body: 'nope' }, handler, { approver: 'bob', decide: () => false }),
  );
  assert.equal(declined.errorCode, 'APPR_DENIED');
  assert.equal(calls, 2);
  assert.equal(guard.audit()[before]!.type, 'approval_requested');
  assert.equal(guard.audit()[before + 1]!.type, 'approval_denied');
  assert.equal(guard.audit()[before + 1]!.actor, 'bob');

  // A throwing approver callback fails closed (denied).
  const thrown = blocked(
    await guard.callWithApproval('email.send', { to: 'a@b.c', body: 'boom' }, handler, {
      approver: 'bob',
      decide: () => {
        throw new Error('UI offline');
      },
    }),
  );
  assert.equal(thrown.errorCode, 'APPR_DENIED');
  assert.equal(calls, 2);

  // A string approver approves immediately.
  const stringApprover = await guard.callWithApproval('email.send', { to: 'a@b.c', body: 'yes' }, handler, 'carol');
  if (stringApprover.status !== 'success') throw new Error('expected success');
  assert.equal(stringApprover.approver, 'carol');
  assert.equal(calls, 3);

  // Blocked actions never reach the approver.
  let asked = 0;
  const refused = blocked(
    await guard.callWithApproval('file.read', { path: '/etc/passwd' }, hammer(), {
      approver: 'alice',
      decide: () => {
        asked += 1;
        return true;
      },
    }),
  );
  assert.equal(refused.errorCode, 'SEC_REDLINE_BLOCKED');
  assert.equal(asked, 0);
  assert.equal(calls, 3);

  // An invalid approver is refused (and does not run the handler).
  const invalid = blocked(
    await guard.callWithApproval('email.send', { to: 'a@b.c', body: 'x' }, handler, { approver: '' }),
  );
  assert.equal(invalid.errorCode, 'GUARD_APPROVER_INVALID');
  assert.equal(calls, 3);
  assert.equal(guard.verifyAudit().ok, true);
});

function hammer() {
  return async () => {
    throw new Error('handler must not run');
  };
}
