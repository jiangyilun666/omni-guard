import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyApprovalStateMachine } from '../src/index.ts';

test('approval state machine: bounded real-createGuard exploration holds all invariants and catches broken guards', async () => {
  const result = await verifyApprovalStateMachine();

  assert.equal(result.ok, true);
  assert.equal(result.bounded, true);
  assert.equal(result.sequenceLength, 4);

  // Declared bound: 10^4 + 6^4 + 6^4 = 12,592 sequences of length 4; every prefix is checked.
  assert.equal(result.sequencesChecked, 12_592);
  assert.equal(result.transitionsChecked, 50_368);
  assert.equal(result.scenarios.length, 3);
  assert.deepEqual(
    result.scenarios.map((scenario) => ({
      id: scenario.id,
      operationCount: scenario.operationCount,
      sequences: scenario.sequences,
      transitions: scenario.transitions,
    })),
    [
      { id: 'email-approval', operationCount: 10, sequences: 10_000, transitions: 40_000 },
      { id: 'catalog-redline', operationCount: 6, sequences: 1_296, transitions: 5_184 },
      { id: 'state-binding', operationCount: 6, sequences: 1_296, transitions: 5_184 },
    ],
  );

  // Nine invariants, each checked after every one of the 50,368 transitions.
  assert.equal(result.invariants.length, 9);
  for (const invariant of result.invariants) {
    assert.equal(invariant.holds, true, invariant.id);
    assert.equal(invariant.violations, 0, invariant.id);
    assert.equal(invariant.checks, 50_368, invariant.id);
    assert.ok(invariant.statement.length > 0, invariant.id);
  }
  assert.deepEqual(result.violations, []);
  assert.match(result.scope, /Bounded exhaustive enumeration/);
  assert.match(result.scope, /Not a proof over arbitrary/);

  // Every protected path was actually exercised (non-vacuity of the exploration).
  assert.deepEqual(result.coverage, {
    allowPathExecuted: 3476,
    approvalExecuted: 59,
    handlerFailureConsumed: 26,
    pendingExecuteRefused: 1757,
    deniedExecuteRefused: 169,
    expiredExecuteRefused: 5,
    changedParamsRefused: 46,
    replayedExecuteRefused: 10,
    missingApprovalExecuteRefused: 11789,
    estopRecheckBlocked: 6,
    sequenceRecheckBlocked: 4,
    redlineRecheckBlocked: 2,
    taintedCallBlocked: 490,
    redlineCallBlocked: 193,
    estopCallBlocked: 1048,
    stateChangedRefused: 17,
  });
  for (const key of result.requiredCoverage) {
    assert.ok((result.coverage as unknown as Record<string, number>)[key] > 0, `coverage ${key}`);
  }
  // Handler invocations only come from allow calls, successful executes and failed executes.
  assert.equal(
    result.handlerInvocations,
    result.coverage.allowPathExecuted + result.coverage.approvalExecuted + result.coverage.handlerFailureConsumed,
  );

  // Broken-guard negative controls: the invariant checker must catch each wrapper bug.
  assert.equal(result.negativeControls.length, 3);
  const byId = new Map(result.negativeControls.map((control) => [control.id, control]));
  const bypass = byId.get('broken-refused-execute-runs-handler');
  const double = byId.get('broken-double-invocation');
  const state = byId.get('broken-state-changed-runs-handler');
  assert.ok(bypass, 'missing bypass control');
  assert.ok(double, 'missing double-invocation control');
  assert.ok(state, 'missing state control');
  assert.equal(bypass.caught, true);
  assert.equal(double.caught, true);
  assert.equal(state.caught, true);
  assert.ok(bypass.witness, 'bypass witness');
  assert.ok(double.witness, 'double-invocation witness');
  assert.ok(state.witness, 'state witness');
  assert.equal(bypass.witness.sequence.length, 4);
  assert.equal(double.witness.sequence.length, 4);
  assert.equal(state.witness.sequence.length, 4);
  assert.equal(state.witness.invariant, 'handler-requires-authorization');
  assert.ok(
    ['handler-requires-authorization', 'refused-or-unapproved-never-invokes-handler', 'execute-consumes-and-recheck-preserves-approval'].includes(
      bypass.witness.invariant,
    ),
    `unexpected bypass invariant ${bypass.witness.invariant}`,
  );
  assert.ok(
    ['at-most-one-invocation-per-approval', 'handler-requires-authorization'].includes(double.witness.invariant),
    `unexpected double-invocation invariant ${double.witness.invariant}`,
  );
  // Both broken guards were caught early, before exhausting a full scenario.
  assert.equal(bypass.witness.invariant, 'handler-requires-authorization');
  assert.equal(double.witness.invariant, 'handler-requires-authorization');
});
