import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EVIDENCE_ID_PATTERN,
  GENESIS_HASH,
  appendGuardEvent,
  canonicalJson,
  computeEvidenceId,
  createGuard,
  fingerprint,
  guardEventHash,
  isEvidenceId,
  redactSecretShapes,
  sha256Hex,
  verifyGuardAudit,
  type GuardAuditInput,
  type GuardAuditEvent,
} from '../src/index.ts';

// Shared test vector A (cross-repo; see SPEC §16).
const VECTOR_PARAMS = { to: 'alice@example.com', subject: 'hello' };
const VECTOR_SUPPLY_BODY = {
  attestationVersion: 1,
  kind: 'agent-supply.skill-audit',
  issuedAt: '2026-12-17T00:00:00.000Z',
  skill: { files: [], name: 'demo-skill', version: '0.1.0' },
  verdict: 'pass',
  summary: { errors: 0, info: 0, warnings: 0 },
  findings: [],
};
const VECTOR_PARAMS_FINGERPRINT = '245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83';
const VECTOR_SUPPLY_DIGEST = 'e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95';
const VECTOR_EVIDENCE_ID = '60cf4258bd00e11c0cc790117b6f89eb9cd0410703ac509f0dca2428aa4177b9';

test('computeEvidenceId: cross-repo test vector A matches the expected values', () => {
  const paramsFingerprint = fingerprint(VECTOR_PARAMS);
  assert.equal(paramsFingerprint, VECTOR_PARAMS_FINGERPRINT);
  const supplyDigest = sha256Hex(canonicalJson(VECTOR_SUPPLY_BODY));
  assert.equal(supplyDigest, VECTOR_SUPPLY_DIGEST);
  const evidenceId = computeEvidenceId({ action: 'email.send', paramsFingerprint, supplyDigest });
  assert.equal(evidenceId, VECTOR_EVIDENCE_ID);
  assert.equal(EVIDENCE_ID_PATTERN.test(evidenceId), true);
  assert.equal(isEvidenceId(evidenceId), true);
  assert.equal(isEvidenceId('not-hex'), false);
  assert.equal(isEvidenceId(evidenceId.toUpperCase()), false);
  // Independent recomputation with node:crypto of the canonical JSON string.
  assert.equal(
    evidenceId,
    // canonicalJson sorts keys: action, paramsFingerprint, supplyDigest
    sha256Hex(`{"action":"email.send","paramsFingerprint":"${VECTOR_PARAMS_FINGERPRINT}","supplyDigest":"${VECTOR_SUPPLY_DIGEST}"}`),
  );
});

test('computeEvidenceId: key order is irrelevant, every input changes the id, non-strings throw', () => {
  const base = {
    action: 'email.send',
    paramsFingerprint: VECTOR_PARAMS_FINGERPRINT,
    supplyDigest: VECTOR_SUPPLY_DIGEST,
  };
  const reordered = {
    supplyDigest: VECTOR_SUPPLY_DIGEST,
    action: 'email.send',
    paramsFingerprint: VECTOR_PARAMS_FINGERPRINT,
  };
  assert.equal(computeEvidenceId(reordered), computeEvidenceId(base));
  assert.notEqual(computeEvidenceId({ ...base, action: 'email.draft' }), computeEvidenceId(base));
  assert.notEqual(computeEvidenceId({ ...base, paramsFingerprint: '0'.repeat(64) }), computeEvidenceId(base));
  assert.notEqual(computeEvidenceId({ ...base, supplyDigest: '1'.repeat(64) }), computeEvidenceId(base));

  assert.throws(() => computeEvidenceId({ ...base, action: 1 as unknown as string }), TypeError);
  assert.throws(() => computeEvidenceId({ ...base, paramsFingerprint: null as unknown as string }), TypeError);
  assert.throws(() => computeEvidenceId({ action: 'email.send' } as unknown as Parameters<typeof computeEvidenceId>[0]), TypeError);
  assert.throws(() => computeEvidenceId(null as unknown as Parameters<typeof computeEvidenceId>[0]), TypeError);
});

const baseInput: GuardAuditInput = {
  type: 'executed',
  actor: 'support-agent',
  agent: 'support-agent',
  action: 'email.send',
  resource: 'customer@example.com',
  params: { to: 'customer@example.com' },
  verdict: 'approve',
  result: 'success',
  ts: 1_700_000_000_000,
};

function legacyPayload(event: GuardAuditEvent): Record<string, unknown> {
  // The exact 0.1.0 hashed object (SPEC §11.1): no evidenceId key.
  return {
    seq: event.seq,
    prevHash: event.prevHash,
    ts: event.ts,
    type: event.type,
    actor: event.actor,
    agent: event.agent,
    action: event.action,
    service: event.service,
    resource: event.resource,
    riskLevel: event.riskLevel,
    verdict: event.verdict,
    result: event.result,
    paramsMasked: event.paramsMasked,
    reasonKeys: event.reasonKeys,
    requestId: event.requestId ?? '',
    errorCode: event.errorCode ?? '',
    approvalId: event.approvalId ?? '',
    approver: event.approver ?? '',
    fingerprint: event.fingerprint ?? '',
    note: event.note ?? '',
  };
}

test('audit hash: events without evidenceId keep the exact 0.1.0 hash; evidenceId changes it', () => {
  const oldEvent = appendGuardEvent([], baseInput);
  assert.equal(oldEvent.evidenceId, undefined);
  assert.equal('evidenceId' in oldEvent, false);
  assert.equal(oldEvent.hash, guardEventHash(oldEvent));
  assert.equal(oldEvent.hash, sha256Hex(canonicalJson(legacyPayload(oldEvent))));
  // The 0.1.0 JSON round-trip stays verifiable.
  const roundTripped = JSON.parse(JSON.stringify(oldEvent)) as GuardAuditEvent;
  assert.deepEqual(verifyGuardAudit([roundTripped]), { ok: true, checked: 1 });

  // Same chain position (seq 2, same previous hash), with and without evidenceId.
  const baseline2 = appendGuardEvent([oldEvent], baseInput);
  const newEvent = appendGuardEvent([oldEvent], { ...baseInput, evidenceId: 'ev-abc-123' });
  assert.equal(baseline2.evidenceId, undefined);
  assert.equal(baseline2.hash, sha256Hex(canonicalJson(legacyPayload(baseline2))));
  assert.equal(newEvent.evidenceId, 'ev-abc-123');
  assert.notEqual(newEvent.hash, baseline2.hash);
  assert.equal(newEvent.hash, guardEventHash(newEvent));
  // Hash is over the legacy payload plus the single evidenceId key.
  assert.equal(
    newEvent.hash,
    sha256Hex(canonicalJson({ ...legacyPayload(newEvent), evidenceId: 'ev-abc-123' })),
  );
  // Hashing it as if evidenceId were absent would NOT match (the key is not `?? ''`).
  assert.notEqual(newEvent.hash, sha256Hex(canonicalJson(legacyPayload(newEvent))));
  assert.notEqual(newEvent.hash, sha256Hex(canonicalJson({ ...legacyPayload(newEvent), evidenceId: '' })));
  const chain = verifyGuardAudit([oldEvent, newEvent]);
  assert.deepEqual(chain, { ok: true, checked: 2 });
  // Tampering with evidenceId alone breaks verification.
  const tampered = { ...newEvent, evidenceId: 'ev-abc-124' };
  assert.equal(verifyGuardAudit([oldEvent, tampered]).ok, false);
});

test('appendGuardEvent: evidenceId is trimmed, shape-redacted, length-bounded and optional', () => {
  const long = 'a'.repeat(200);
  const longEvent = appendGuardEvent([], { ...baseInput, evidenceId: `  ${long}  ` });
  assert.equal(longEvent.evidenceId, 'a'.repeat(128));
  assert.equal(longEvent.evidenceId?.length, 128);

  const secret = 'ghp_' + 'a'.repeat(24);
  const secretEvent = appendGuardEvent([], { ...baseInput, evidenceId: secret });
  assert.equal(secretEvent.evidenceId, redactSecretShapes(secret));
  assert.notEqual(secretEvent.evidenceId, secret);

  const undefinedEvent = appendGuardEvent([], { ...baseInput, evidenceId: undefined });
  assert.equal('evidenceId' in undefinedEvent, false);
  // Same chain position and fields hash identically with evidenceId undefined or omitted.
  assert.equal(undefinedEvent.hash, appendGuardEvent([], baseInput).hash);
});

test('guard: allow-path executed events carry fingerprint and evidenceId (success and failure)', async () => {
  const guard = createGuard({ allowedRoots: ['/work'] });
  const params = { title: 'Daily standup', when: '09:00' };
  const success = await guard.call(
    'calendar.create',
    params,
    async () => ({ created: true }),
    { evidenceId: '  evidence-allow-1  ' },
  );
  assert.equal(success.status, 'success');
  const events = guard.audit();
  assert.equal(events.length, 1);
  const event = events[0]!;
  assert.equal(event.type, 'executed');
  assert.equal(event.result, 'success');
  assert.equal(event.fingerprint, fingerprint(params));
  assert.equal(event.evidenceId, 'evidence-allow-1');
  assert.equal(guard.verifyAudit().ok, true);

  const failing = createGuard({ allowedRoots: ['/work'] });
  const failure = await failing.call(
    'calendar.create',
    params,
    async () => {
      throw new Error('boom');
    },
    { evidenceId: 'evidence-allow-2', requestId: 'req-2' },
  );
  assert.equal(failure.status, 'failure');
  const failureEvent = failing.audit()[0]!;
  assert.equal(failureEvent.type, 'executed');
  assert.equal(failureEvent.result, 'failure');
  assert.equal(failureEvent.errorCode, 'HANDLER_ERROR');
  assert.equal(failureEvent.fingerprint, fingerprint(params));
  assert.equal(failureEvent.evidenceId, 'evidence-allow-2');
  assert.equal(failureEvent.requestId, 'req-2');
  assert.equal(failing.verifyAudit().ok, true);
});

test('guard: evidenceId is stored on blocked, approval_requested, executed and refused execute events', async () => {
  const now = 1_000_000;
  const guard = createGuard({ now: () => now, allowedRoots: ['/work'] });
  // Blocked call (red line): evidenceId is stored.
  const blockedCall = await guard.call('file.read', { path: '/etc/passwd' }, async () => 'nope', {
    evidenceId: 'ev-blocked',
  });
  assert.equal(blockedCall.status, 'blocked');
  assert.equal(guard.audit().at(-1)!.evidenceId, 'ev-blocked');
  assert.equal(guard.audit().at(-1)!.errorCode, 'SEC_REDLINE_BLOCKED');

  // Approval request: evidenceId is stored on approval_requested.
  const email = { to: 'customer@example.com', subject: 'Refund update', body: 'Your refund is on its way.' };
  const pending = await guard.call('email.send', email, async () => 'sent', { evidenceId: 'ev-approval' });
  if (pending.status !== 'approval_required') throw new Error(`expected approval_required, got ${pending.status}`);
  const requested = guard.audit().at(-1)!;
  assert.equal(requested.type, 'approval_requested');
  assert.equal(requested.evidenceId, 'ev-approval');

  // Approve/deny take no context: their events do not invent an evidenceId.
  const view = guard.getApproval(pending.approvalId);
  assert.equal(view?.status, 'pending');
  const approved = guard.approve(pending.approvalId, 'alice');
  assert.equal(approved.ok, true);
  assert.equal(guard.audit().at(-1)!.type, 'approval_approved');
  assert.equal(guard.audit().at(-1)!.evidenceId, undefined);

  // Executed after approval: evidenceId comes from the execute context.
  const executed = await guard.execute(pending.approvalId, async () => ({ messageId: 'msg_1' }), undefined, {
    evidenceId: 'ev-execute',
  });
  assert.equal(executed.status, 'success');
  const executedEvent = guard.audit().at(-1)!;
  assert.equal(executedEvent.type, 'executed');
  assert.equal(executedEvent.evidenceId, 'ev-execute');
  assert.equal(executedEvent.fingerprint, fingerprint(email));
  assert.equal(executedEvent.approvalId, pending.approvalId);

  // A refused execute (TOCTOU mismatch) stores the execute context evidenceId.
  const pending2 = await guard.call('email.send', email, async () => 'sent');
  if (pending2.status !== 'approval_required') throw new Error(`expected approval_required, got ${pending2.status}`);
  assert.equal(guard.approve(pending2.approvalId, 'alice').ok, true);
  const refused = await guard.execute(
    pending2.approvalId,
    async () => 'should not run',
    { ...email, subject: 'Changed' },
    { evidenceId: 'ev-refused' },
  );
  assert.equal(refused.status, 'blocked');
  if (refused.status !== 'blocked') throw new Error('unreachable');
  assert.equal(refused.errorCode, 'APPR_PARAMS_CHANGED');
  const refusedEvent = guard.audit().at(-1)!;
  assert.equal(refusedEvent.type, 'blocked');
  assert.equal(refusedEvent.errorCode, 'APPR_PARAMS_CHANGED');
  assert.equal(refusedEvent.evidenceId, 'ev-refused');

  assert.equal(guard.verifyAudit().ok, true);
});

test('guard: context evidenceId is cleaned, blank/non-string is absent, and callWithApproval forwards it', async () => {
  const now = 1_000_000;
  const guard = createGuard({ now: () => now, allowedRoots: ['/work'] });

  await guard.call('calendar.create', { title: 'Daily standup' }, async () => 1, { evidenceId: '   ' });
  assert.equal(guard.audit().at(-1)!.evidenceId, undefined);
  await guard.call('calendar.create', { title: 'Daily standup' }, async () => 1, {
    evidenceId: 42 as unknown as string,
  });
  assert.equal(guard.audit().at(-1)!.evidenceId, undefined);
  await guard.call('calendar.create', { title: 'Daily standup' }, async () => 1, {
    evidenceId: `  ${'b'.repeat(300)}  `,
  });
  assert.equal(guard.audit().at(-1)!.evidenceId, 'b'.repeat(128));
  const secret = 'sk-' + 'c'.repeat(24);
  await guard.call('calendar.create', { title: 'Daily standup' }, async () => 1, { evidenceId: secret });
  const redacted = guard.audit().at(-1)!.evidenceId;
  assert.equal(redacted, redactSecretShapes(secret));
  assert.notEqual(redacted, secret);

  const email = { to: 'customer@example.com', subject: 'Refund update', body: 'Your refund is on its way.' };
  const result = await guard.callWithApproval('email.send', email, async () => ({ messageId: 'm' }), 'alice', {
    evidenceId: 'ev-call-with-approval',
  });
  assert.equal(result.status, 'success');
  const relevant = guard
    .audit()
    .filter((event) => event.action === 'email.send')
    .map((event) => ({ type: event.type, evidenceId: event.evidenceId }));
  // Both the approval_requested (from call) and executed (from execute) carry the context evidenceId.
  assert.deepEqual(relevant, [
    { type: 'approval_requested', evidenceId: 'ev-call-with-approval' },
    { type: 'approval_approved', evidenceId: undefined },
    { type: 'executed', evidenceId: 'ev-call-with-approval' },
  ]);
  assert.equal(guard.verifyAudit().ok, true);
});

test('guard: legacy audit events without evidenceId still verify and continue a chain', async () => {
  const legacy = appendGuardEvent([], { ...baseInput, ts: 1_000_000 });
  assert.equal(legacy.prevHash, GENESIS_HASH);
  const guard = createGuard({ now: () => 2_000_000, audit: [legacy] });
  await guard.call('calendar.create', { title: 'Daily standup' }, async () => 'ok', { evidenceId: 'ev-next' });
  const events = guard.audit();
  assert.equal(events.length, 2);
  assert.equal(events[0]!.hash, legacy.hash);
  assert.equal(events[1]!.prevHash, legacy.hash);
  assert.equal(events[1]!.evidenceId, 'ev-next');
  assert.equal(guard.verifyAudit().ok, true);
});
