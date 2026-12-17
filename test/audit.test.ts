import test from 'node:test';
import assert from 'node:assert/strict';
import {
  GENESIS_HASH,
  appendGuardEvent,
  auditRoot,
  guardEventHash,
  maskParams,
  verifyGuardAudit,
  type GuardAuditEvent,
} from '../src/index.ts';

const FAKE_TOKEN = `ghp_${'q'.repeat(36)}`;

const base = {
  type: 'executed' as const,
  actor: 'tester',
  agent: 'agent-1',
  action: 'email.send',
  service: 'email',
  resource: 'x@y.z',
  verdict: 'approve' as const,
  result: 'success' as const,
};

test('maskParams: masks secret-named keys, nested structures, credential shapes and long strings', () => {
  const masked = maskParams({
    to: 'x@y.z',
    apiKey: 'sk-live-super-secret-value',
    nested: { password: 'hunter2-unique', Authorization: 'Bearer abcdefghijklmnopqrstuvwxyz', keep: 1 },
    list: [{ token: 'tok-UNIQUE-VALUE-123' }, 'ok'],
    inputTokens: 120,
    refresh: false,
    note: `long ${'x'.repeat(400)}`,
    body: `leaked ${FAKE_TOKEN}`,
    url: 'https://api.example.com?token=abc123&x=1',
  });
  const json = JSON.stringify(masked);
  for (const secret of [
    'sk-live-super-secret-value',
    'hunter2-unique',
    'tok-UNIQUE-VALUE-123',
    'Bearer abcdefghijklmnopqrstuvwxyz',
    FAKE_TOKEN,
    'ghp_',
    'abc123',
    'x'.repeat(300),
  ]) {
    assert.equal(json.includes(secret), false, secret);
  }
  assert.equal(masked.inputTokens, 120); // numbers under secret-looking keys are data
  assert.equal(masked.refresh, false);
  assert.equal(masked.to, 'x@y.z');
  assert.match(String(masked.apiKey), /^redacted:[0-9a-f]{8}$/);
  const nested = masked.nested as Record<string, unknown>;
  assert.match(String(nested.password), /^redacted:[0-9a-f]{8}$/);
  assert.match(String(nested.Authorization), /^redacted:[0-9a-f]{8}$/);
  assert.equal(nested.keep, 1);
  assert.ok(String(masked.note).endsWith('…'));
  assert.ok(String(masked.note).length <= 221);
  assert.match(String(masked.body), /\[redacted-secret\]/);
  assert.match(String(masked.url), /\[redacted-secret\]/);
  // Non-object input yields an empty record.
  assert.deepEqual(maskParams(null), {});
  assert.deepEqual(maskParams([1, 2]), {});
  assert.deepEqual(maskParams(undefined), {});

  // The public helper also tolerates non-JSON input: the masked result stays JSON-safe.
  const circular: Record<string, unknown> = { a: 1 };
  circular.self = circular;
  const odd = maskParams({ count: 10n, fn: () => 1, circular, token: circular });
  assert.equal(odd.count, '10');
  assert.equal('fn' in odd, false);
  assert.match(String(odd.token), /^redacted:[0-9a-f]{8}$/);
  assert.doesNotThrow(() => JSON.stringify(odd));
});

test('appendGuardEvent: chains seq/prevHash, masks before write, and verifies', () => {
  let chain: GuardAuditEvent[] = [];
  const first = appendGuardEvent(chain, { ...base, params: { to: 'x@y.z', apiKey: 'super-secret-key', body: FAKE_TOKEN }, ts: 1000 });
  chain = [...chain, first];
  const second = appendGuardEvent(chain, {
    type: 'blocked',
    actor: 'tester',
    agent: 'agent-1',
    action: 'file.read',
    verdict: 'block',
    result: 'blocked',
    errorCode: 'SEC_REDLINE_BLOCKED',
    reasonKeys: ['reason.redline', 'redline.outsideSandbox'],
    params: { path: '/etc/passwd' },
    ts: 1001,
  });
  chain = [...chain, second];

  assert.equal(first.seq, 1);
  assert.equal(first.prevHash, GENESIS_HASH);
  assert.equal(first.id, 'evt-000001');
  assert.equal(second.seq, 2);
  assert.equal(second.prevHash, first.hash);
  assert.match(first.hash, /^[0-9a-f]{64}$/);
  assert.match(String(first.paramsMasked.apiKey), /^redacted:/);
  assert.equal(JSON.stringify(chain).includes('super-secret-key'), false);
  assert.equal(JSON.stringify(chain).includes('ghp_'), false);
  assert.equal(second.service, 'file'); // derived from the action id when not supplied
  assert.equal(first.resource, 'x@y.z');
  assert.deepEqual(verifyGuardAudit(chain), { ok: true, checked: 2 });
  assert.deepEqual(verifyGuardAudit([]), { ok: true, checked: 0 });
  assert.equal(auditRoot(chain), second.hash);
  assert.equal(auditRoot([]), GENESIS_HASH);

  // A chain survives the JSON round-trip a persistence layer would perform.
  assert.equal(verifyGuardAudit(JSON.parse(JSON.stringify(chain)) as GuardAuditEvent[]).ok, true);
});

test('verifyGuardAudit detects edits, deletions, reorders, duplicates and malformed events', () => {
  let chain: GuardAuditEvent[] = [];
  for (let i = 0; i < 3; i += 1) {
    chain = [
      ...chain,
      appendGuardEvent(chain, { ...base, action: 'calendar.create', service: 'calendar', resource: `event-${i}`, params: { i }, ts: 1000 + i }),
    ];
  }
  assert.equal(verifyGuardAudit(chain).ok, true);
  const clone = (): GuardAuditEvent[] => JSON.parse(JSON.stringify(chain)) as GuardAuditEvent[];

  const edited = clone();
  edited[1] = { ...edited[1]!, result: 'failure' };
  assert.deepEqual(verifyGuardAudit(edited), { ok: false, checked: 1, brokenAtSeq: 2, reason: 'hash-mismatch' });

  const editedParams = clone();
  editedParams[0] = { ...editedParams[0]!, paramsMasked: { i: 99 } };
  assert.deepEqual(verifyGuardAudit(editedParams), { ok: false, checked: 0, brokenAtSeq: 1, reason: 'hash-mismatch' });

  const deletedMiddle = [clone()[0]!, clone()[2]!];
  assert.deepEqual(verifyGuardAudit(deletedMiddle), { ok: false, checked: 1, brokenAtSeq: 2, reason: 'sequence-gap' });

  const deletedFirst = clone().slice(1);
  assert.deepEqual(verifyGuardAudit(deletedFirst), { ok: false, checked: 0, brokenAtSeq: 1, reason: 'sequence-gap' });

  const reordered = [clone()[1]!, clone()[0]!, clone()[2]!];
  assert.equal(verifyGuardAudit(reordered).ok, false);

  const swappedPrev = clone();
  swappedPrev[1] = { ...swappedPrev[1]!, prevHash: 'f'.repeat(64) };
  assert.deepEqual(verifyGuardAudit(swappedPrev), { ok: false, checked: 1, brokenAtSeq: 2, reason: 'prev-mismatch' });

  const duplicated = [clone()[0]!, clone()[1]!, clone()[1]!, clone()[2]!];
  assert.equal(verifyGuardAudit(duplicated).reason, 'sequence-gap');

  // A re-hashed event hashes fine on its own but breaks the next event's prevHash.
  const truncated = [clone()[0]!];
  assert.equal(verifyGuardAudit(truncated).ok, true); // dropping the tail is not detectable without external anchoring
});

test('verifyGuardAudit: event ids must be evt-<seq padded to 6 digits>, else id-mismatch (0.3.0)', () => {
  let chain: GuardAuditEvent[] = [];
  for (let i = 0; i < 3; i += 1) {
    chain = [
      ...chain,
      appendGuardEvent(chain, { ...base, action: 'calendar.create', service: 'calendar', resource: `event-${i}`, params: { i }, ts: 1000 + i }),
    ];
  }
  assert.deepEqual(
    chain.map((event) => event.id),
    ['evt-000001', 'evt-000002', 'evt-000003'],
  );
  assert.equal(verifyGuardAudit(chain).ok, true);
  const clone = (): GuardAuditEvent[] => JSON.parse(JSON.stringify(chain)) as GuardAuditEvent[];

  // Editing an id in the middle: the hash does not cover `id`, so this is caught only by the id check.
  const editedId = clone();
  editedId[1] = { ...editedId[1]!, id: 'evt-000009' };
  assert.deepEqual(verifyGuardAudit(editedId), { ok: false, checked: 1, brokenAtSeq: 2, reason: 'id-mismatch' });

  // Recomputing the hash does not rescue a wrong id (id is not part of the hashed payload).
  const rehashedId = clone();
  const wrongId = { ...rehashedId[1]!, id: 'evt-000009' };
  wrongId.hash = guardEventHash(wrongId);
  rehashedId[1] = wrongId;
  assert.equal(verifyGuardAudit(rehashedId).reason, 'id-mismatch');

  const firstId = clone();
  firstId[0] = { ...firstId[0]!, id: 'evt-000000' };
  assert.deepEqual(verifyGuardAudit(firstId), { ok: false, checked: 0, brokenAtSeq: 1, reason: 'id-mismatch' });

  const missingId = clone();
  const noId = { ...missingId[1]! } as Partial<GuardAuditEvent>;
  delete noId.id;
  missingId[1] = noId as GuardAuditEvent;
  assert.deepEqual(verifyGuardAudit(missingId), { ok: false, checked: 1, brokenAtSeq: 2, reason: 'id-mismatch' });

  const unpadded = clone();
  unpadded[0] = { ...unpadded[0]!, id: 'evt-1' };
  assert.equal(verifyGuardAudit(unpadded).reason, 'id-mismatch');

  // Seq and id are checked in that order: a deleted first event is a sequence gap, not an id mismatch.
  const deletedFirst = clone().slice(1);
  assert.equal(verifyGuardAudit(deletedFirst).reason, 'sequence-gap');

  // A valid JSON round-trip and a valid chain continued from a seed still verify with the id rule.
  assert.equal(verifyGuardAudit(JSON.parse(JSON.stringify(chain)) as GuardAuditEvent[]).ok, true);
});
