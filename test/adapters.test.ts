import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createGuard,
  createToolDispatcher,
  guardTool,
  parseToolArguments,
  type BlockedOutcome,
  type CallOutcome,
} from '../src/index.ts';

function blocked(outcome: CallOutcome): BlockedOutcome {
  if (outcome.status !== 'blocked') throw new Error(`expected a blocked outcome, got ${outcome.status}`);
  return outcome;
}

test('parseToolArguments: JSON strings, objects and undefined; everything else fails closed', () => {
  assert.deepEqual(parseToolArguments('{"a":1,"b":[true]}'), { ok: true, value: { a: 1, b: [true] } });
  assert.deepEqual(parseToolArguments({ a: 1 }), { ok: true, value: { a: 1 } });
  assert.deepEqual(parseToolArguments(undefined), { ok: true, value: {} });

  for (const bad of ['{not json', '', '   ', '[1,2]', 'null', '"text"', '42', 'true', null, [1, 2], 42]) {
    const result = parseToolArguments(bad);
    assert.equal(result.ok, false, `expected invalid for ${JSON.stringify(bad)}`);
    if (!result.ok) assert.equal(result.errorCode, 'GUARD_INVALID_ARGUMENTS');
  }
});

test('createToolDispatcher: maps OpenAI / Anthropic / MCP style calls through the guard', async () => {
  const guard = createGuard({ allowedRoots: ['/work'], actor: 'tester' });
  let emails = 0;
  const calls: string[] = [];
  const sendEmail = async (params: Record<string, unknown>) => {
    emails += 1;
    calls.push('email.send');
    return { sent: params.to };
  };
  const dispatch = createToolDispatcher(guard, {
    'file.read': async (params) => {
      calls.push('file.read');
      return { content: `read ${String(params.path)}` };
    },
    'email.send': sendEmail,
  });

  // OpenAI style: arguments as a JSON string.
  const read = await dispatch({ name: 'file.read', arguments: '{"path":"/work/notes.md"}' });
  if (read.status !== 'success') throw new Error(`expected success, got ${read.status}`);
  assert.equal(read.verdict, 'allow');
  assert.deepEqual(read.result, { content: 'read /work/notes.md' });

  // Anthropic / MCP style: input as an object.
  const blockedRead = blocked(await dispatch({ name: 'file.read', input: { path: '/etc/passwd' } }));
  assert.equal(blockedRead.errorCode, 'SEC_REDLINE_BLOCKED');
  assert.equal(blockedRead.action, 'file.read');
  assert.deepEqual(calls, ['file.read']);

  // High-risk egress: approval_required, the handler is not called yet.
  const email = await dispatch({ name: 'email.send', arguments: '{"to":"a@b.c","body":"hi"}' });
  assert.equal(email.status, 'approval_required');
  if (email.status !== 'approval_required') throw new Error('unreachable');
  assert.equal(email.preview.resource, 'a@b.c');
  assert.equal(emails, 0);
  assert.equal(guard.approve(email.approvalId, 'alice').ok, true);
  const sent = await guard.execute(email.approvalId, sendEmail);
  if (sent.status !== 'success') throw new Error(`expected success, got ${sent.status}`);
  assert.deepEqual(sent.result, { sent: 'a@b.c' });
  assert.equal(emails, 1);

  // `arguments` takes precedence over `input` when both are present.
  const precedence = await dispatch({ name: 'file.read', arguments: '{"path":"/work/a.txt"}', input: { path: '/etc/passwd' } });
  assert.equal(precedence.status, 'success');
  assert.deepEqual(calls, ['file.read', 'email.send', 'file.read']);
  assert.equal(guard.verifyAudit().ok, true);
});

test('createToolDispatcher: missing handlers and malformed calls fail closed without throwing', async () => {
  const guard = createGuard({ allowedRoots: ['/work'] });
  let calls = 0;
  const dispatch = createToolDispatcher(guard, {
    'file.read': async () => {
      calls += 1;
      return 'content';
    },
  });

  // A known action without a handler: structured failure, nothing reaches the guard.
  const noHandler = await dispatch({ name: 'email.send', arguments: '{"to":"a@b.c"}' });
  assert.equal(noHandler.status, 'failure');
  if (noHandler.status === 'failure') assert.equal(noHandler.errorCode, 'GUARD_NO_HANDLER');
  assert.equal(calls, 0);
  assert.equal(guard.audit().length, 0);

  // Prototype properties are not handlers.
  for (const name of ['toString', 'constructor', '__proto__']) {
    const proto = await dispatch({ name, arguments: '{}' });
    assert.equal(proto.status, 'failure', name);
    if (proto.status === 'failure') assert.equal(proto.errorCode, 'GUARD_NO_HANDLER', name);
  }

  // Malformed JSON arguments: refused and audited as invalid parameters; the handler is not called.
  const malformed = blocked(await dispatch({ name: 'file.read', arguments: '{"path": ' }));
  assert.equal(malformed.errorCode, 'GUARD_INVALID_PARAMS');
  assert.equal(calls, 0);
  const last = guard.audit().at(-1)!;
  assert.equal(last.type, 'blocked');
  assert.equal(last.errorCode, 'GUARD_INVALID_PARAMS');
  assert.equal(last.action, 'file.read');

  // Non-object arguments.
  const arrayArgs = blocked(await dispatch({ name: 'file.read', arguments: [1, 2] }));
  assert.equal(arrayArgs.errorCode, 'GUARD_INVALID_PARAMS');
  const nullArgs = blocked(await dispatch({ name: 'file.read', arguments: 'null' }));
  assert.equal(nullArgs.errorCode, 'GUARD_INVALID_PARAMS');
  assert.equal(calls, 0);

  // A missing/blank tool name is a structured failure and is not audited.
  const countBefore = guard.audit().length;
  for (const bad of [{ name: '' }, { name: '   ' }, null, {}] as unknown[]) {
    const nameless = await dispatch(bad as never);
    assert.equal(nameless.status, 'failure');
    if (nameless.status === 'failure') assert.equal(nameless.errorCode, 'GUARD_INVALID_TOOL_CALL');
  }
  assert.equal(guard.audit().length, countBefore);
  assert.equal(guard.verifyAudit().ok, true);
});

test('guardTool: wraps a handler with the guard policy and returns structured outcomes', async () => {
  const guard = createGuard({ allowedRoots: ['/work'] });
  let calls = 0;
  const read = guardTool(guard, 'file.read', async (params) => {
    calls += 1;
    return String(params.path);
  });
  const ok = await read({ path: '/work/a.txt' });
  if (ok.status !== 'success') throw new Error(`expected success, got ${ok.status}`);
  assert.equal(ok.result, '/work/a.txt');

  const denied = blocked(await read({ path: '/etc/passwd' }));
  assert.equal(denied.errorCode, 'SEC_REDLINE_BLOCKED');

  let emailCalls = 0;
  const email = guardTool(guard, 'email.send', async () => {
    emailCalls += 1;
    return 'sent';
  });
  const pending = await email({ to: 'a@b.c', body: 'hi' });
  assert.equal(pending.status, 'approval_required');
  assert.equal(emailCalls, 0);
  assert.equal(calls, 1);

  assert.throws(() => guardTool(guard, 'file.read', undefined as never), TypeError);
  assert.equal(guard.verifyAudit().ok, true);
});
