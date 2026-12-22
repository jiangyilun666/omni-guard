import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { handleMcpMessage, createMcpGuard, type VerificationAttestation } from '../src/mcp.ts';

const REPO = fileURLToPath(new URL('../', import.meta.url));

const CONFIG = {
  actions: [
    { id: 'calendar.create', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false },
    { id: 'email.send', type: 'send', riskLevel: 'high', reversibility: 'irreversible', egress: true },
    { id: 'file.read', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: false },
  ],
  allowedRoots: ['/srv/workspace'],
  egressEnabled: true,
};

test('MCP handleMcpMessage: initialize, tools/list, guard_evaluate (allow/approve/block) and guard_verify', () => {
  const guard = createMcpGuard(CONFIG);
  const report = JSON.parse(readFileSync(join(REPO, 'verification-report.json'), 'utf8')) as { contentDigest: string };
  const attestation = {
    format: 'omni-guard.attestation/v1',
    version: '0.4.0',
    contentDigest: report.contentDigest,
    bounded: true,
    overallOk: true,
    checkedStates: 92160,
    policyProperties: { total: 11, holding: 11 },
    sequenceProperties: { total: 3, holding: 3 },
    mutants: { total: 6, caught: 6 },
    approvalStateMachine: { invariantsTotal: 9, invariantsHolding: 9, sequencesChecked: 12592 },
    negativeControls: { total: 3, caught: 3 },
    scope: 'bounded',
  } satisfies VerificationAttestation;

  const init = handleMcpMessage(guard, attestation, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal((init?.result as { serverInfo: { name: string } }).serverInfo.name, 'omni-guard-mcp');
  assert.equal(handleMcpMessage(guard, attestation, { jsonrpc: '2.0', method: 'notifications/initialized' }), undefined);

  const list = handleMcpMessage(guard, attestation, { jsonrpc: '2.0', id: 2, method: 'tools/list' });
  const names = ((list?.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name);
  assert.deepEqual(names, ['guard_evaluate', 'guard_verify']);

  function evaluate(args: Record<string, unknown>) {
    const out = handleMcpMessage(guard, attestation, {
      jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'guard_evaluate', arguments: args },
    });
    const result = out?.result as { structuredContent: { decision: { verdict: string; errorCode?: string } }; isError?: boolean };
    assert.equal(result.isError, undefined);
    return result.structuredContent;
  }
  assert.equal(evaluate({ action: 'calendar.create', params: { title: 'Daily standup' } }).decision.verdict, 'allow');
  assert.equal(evaluate({ action: 'email.send', params: { to: 'customer@example.com', body: 'hi' } }).decision.verdict, 'approve');
  const blocked = evaluate({ action: 'file.read', params: { path: '/etc/passwd' } }).decision;
  assert.equal(blocked.verdict, 'block');
  assert.equal(blocked.errorCode, 'SEC_REDLINE_BLOCKED');

  const verify = handleMcpMessage(guard, attestation, {
    jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'guard_verify', arguments: {} },
  });
  const att = (verify?.result as { structuredContent: { attestation: VerificationAttestation } }).structuredContent.attestation;
  assert.equal(att.contentDigest, report.contentDigest);
  assert.equal(att.overallOk, true);
  assert.equal(att.bounded, true);

  const bad = handleMcpMessage(guard, attestation, {
    jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'guard_evaluate', arguments: { action: '' } },
  });
  assert.equal((bad?.result as { isError?: boolean }).isError, true);
  const unknown = handleMcpMessage(guard, attestation, { jsonrpc: '2.0', id: 6, method: 'no/such' });
  assert.equal((unknown?.error as { code: number }).code, -32601);
});

test('MCP server (stdio process): initialize, tools/list, evaluate, verify; newline JSON-RPC', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'omni-guard-mcp-'));
  const configPath = join(dir, 'config.json');
  writeFileSync(configPath, JSON.stringify(CONFIG), 'utf8');
  try {
    const child = spawn(process.execPath, [join(REPO, 'bin', 'omni-guard-mcp.mjs'), '--config', configPath], {
      cwd: REPO, stdio: ['pipe', 'pipe', 'pipe'],
    });
    const responses = new Map<number, Record<string, unknown>>();
    const rl = createInterface({ input: child.stdout });
    rl.on('line', (line) => {
      const msg = JSON.parse(line) as { id?: number };
      if (typeof msg.id === 'number') responses.set(msg.id, msg);
    });
    const send = (obj: Record<string, unknown>) => child.stdin.write(JSON.stringify(obj) + '\n');
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
    send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'guard_evaluate', arguments: { action: 'email.send', params: { to: 'customer@example.com', body: 'hi' } } } });
    send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'guard_verify', arguments: {} } });
    const wait = async (id: number) => {
      for (let i = 0; i < 200 && !responses.has(id); i += 1) await new Promise((r) => setTimeout(r, 25));
      assert.ok(responses.has(id), `no response for ${id}`);
      return responses.get(id)!;
    };
    const init = await wait(1);
    assert.equal((init.result as { serverInfo: { name: string } }).serverInfo.name, 'omni-guard-mcp');
    const list = await wait(2);
    assert.deepEqual(((list.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name), ['guard_evaluate', 'guard_verify']);
    const ev = await wait(3);
    assert.equal((ev.result as { structuredContent: { decision: { verdict: string } } }).structuredContent.decision.verdict, 'approve');
    const ver = await wait(4);
    const att = (ver.result as { structuredContent: { attestation: VerificationAttestation } }).structuredContent.attestation;
    const report = JSON.parse(readFileSync(join(REPO, 'verification-report.json'), 'utf8')) as { contentDigest: string };
    assert.equal(att.contentDigest, report.contentDigest);
    assert.equal(att.overallOk, true);
    child.stdin.end();
    await new Promise<void>((resolve) => child.once('exit', () => resolve()));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
