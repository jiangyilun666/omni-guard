import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  OMNI_GUARD_VERSION,
  REPORT_SCHEMA_VERSION,
  computeVerificationReportDigest,
  formatVerificationReport,
  generateVerificationReport,
  type VerificationReport,
} from '../src/index.ts';

const REPO_ROOT = fileURLToPath(new URL('../', import.meta.url));
const COMMITTED_JSON_TEXT = readFileSync(`${REPO_ROOT}verification-report.json`, 'utf8');
const COMMITTED_MARKDOWN_TEXT = readFileSync(`${REPO_ROOT}VERIFICATION.md`, 'utf8');
const COMMITTED = JSON.parse(COMMITTED_JSON_TEXT) as VerificationReport;
const PACKAGE = JSON.parse(readFileSync(`${REPO_ROOT}package.json`, 'utf8')) as { version: string };

test('committed verification report: schema, version, summary, properties and contentDigest', () => {
  // Version consistency: package.json, the version constant and the report agree.
  assert.equal(PACKAGE.version, '0.4.0');
  assert.equal(OMNI_GUARD_VERSION, '0.4.0');
  assert.equal(REPORT_SCHEMA_VERSION, 1);
  assert.equal(COMMITTED.reportSchemaVersion, 1);
  assert.equal(COMMITTED.kind, 'bounded-verification-report');
  assert.equal(COMMITTED.title, 'omni-guard bounded verification report');
  assert.equal(COMMITTED.tool.name, 'omni-guard');
  assert.equal(COMMITTED.tool.version, '0.4.0');
  assert.equal(COMMITTED.tool.license, 'Apache-2.0');
  assert.match(COMMITTED.contentDigest, /^[0-9a-f]{64}$/);

  // The report must be honest about being bounded.
  assert.match(COMMITTED.scope.statement, /bounded verification report, not a universal proof/i);
  assert.ok(COMMITTED.scope.assumptions.length > 0);
  assert.ok(COMMITTED.scope.outOfScope.length > 0);
  assert.ok(COMMITTED.scope.limits.length > 0);

  // Exact summary numbers of the shipped verification run.
  assert.deepEqual(COMMITTED.summary, {
    ok: true,
    bounded: true,
    policyPropertiesTotal: 11,
    policyPropertiesHolding: 11,
    policyStatesChecked: 92_160,
    mutantsTotal: 6,
    mutantsCaught: 6,
    sequencePropertiesTotal: 3,
    sequencePropertiesHolding: 3,
    approvalSequencesChecked: 12_592,
    approvalTransitionsChecked: 50_368,
    approvalInvariantsTotal: 9,
    approvalInvariantsHolding: 9,
    approvalViolations: 0,
    approvalNegativeControlsTotal: 3,
    approvalNegativeControlsCaught: 3,
    realStatesOutsidePolicyModel: 0,
    realStatesOutsideRuleModel: 0,
    referencePolicyMismatches: 0,
  });

  // Declared domain and models.
  assert.equal(COMMITTED.domain.policy.actions, 20);
  assert.equal(COMMITTED.domain.policy.params, 16);
  assert.equal(COMMITTED.domain.policy.configs, 288);
  assert.equal(COMMITTED.domain.policy.states, 92_160);
  assert.deepEqual(COMMITTED.domain.sequenceRuleModel, { variables: 5, terms: 7, statesOutsideModel: 0 });
  assert.equal(COMMITTED.domain.approvalStateMachine.sequenceLength, 4);
  assert.equal(COMMITTED.domain.approvalStateMachine.scenarios.length, 3);
  assert.deepEqual(
    COMMITTED.domain.approvalStateMachine.scenarios.map((scenario) => ({
      id: scenario.id,
      operations: scenario.operationCount,
      sequences: scenario.sequences,
      transitions: scenario.transitions,
    })),
    [
      { id: 'email-approval', operations: 10, sequences: 10_000, transitions: 40_000 },
      { id: 'catalog-redline', operations: 6, sequences: 1_296, transitions: 5_184 },
      { id: 'state-binding', operations: 6, sequences: 1_296, transitions: 5_184 },
    ],
  );
  assert.equal(COMMITTED.policy.checkedStates, 92_160);
  assert.equal(COMMITTED.policy.solver.symbolicPropertiesProven, 11);
  assert.equal(COMMITTED.policy.solver.compositeTerms, 91);
  assert.equal(COMMITTED.policy.model.referencePolicyMismatches, 0);
  assert.equal(COMMITTED.policy.model.termsCovered, 12);

  // Properties: 8 policy + 3 composite sequence-rule properties, all holding, each with a predicate.
  assert.equal(COMMITTED.properties.length, 11);
  assert.deepEqual(
    COMMITTED.properties.map((property) => property.id),
    [
      'redline-blocks',
      'redline-blocks-regardless-of-config',
      'redline-precedes-sequence',
      'estop-dominance',
      'forbidden-rule-classes-never-allowed',
      'rule-matched-eligible-auto-approves',
      'connection-layer-not-skipped',
      'sequence-block-not-lifted',
      'seq-exfiltration-default-rule',
      'seq-untrusted-execution-default-rule',
      'seq-exfiltration-precedes-untrusted',
    ],
  );
  for (const property of COMMITTED.properties) {
    assert.equal(property.holds, true, property.id);
    assert.equal(property.symbolicHolds, true, property.id);
    assert.equal(property.exhaustiveHolds, true, property.id);
    assert.equal(property.violations, 0, property.id);
    assert.ok(property.checkedStates > 0, property.id);
    assert.ok(property.statement.length > 0, property.id);
    assert.ok(property.predicate.length > 0, property.id);
  }
  assert.equal(COMMITTED.properties.filter((property) => property.model === 'composite').length, 3);

  // Mutants: all six caught, each with a concrete witness.
  assert.equal(COMMITTED.mutants.length, 6);
  for (const mutant of COMMITTED.mutants) {
    assert.equal(mutant.caught, true, mutant.id);
    assert.ok(mutant.witness !== undefined, mutant.id);
    assert.equal(typeof mutant.witness.action, 'string');
    assert.equal(typeof mutant.witness.params, 'string');
    assert.equal(typeof mutant.witness.config, 'string');
  }

  // Approval state machine: 9 invariants each checked after every transition; broken guards caught.
  const machine = COMMITTED.approvalStateMachine;
  assert.equal(machine.ok, true);
  assert.equal(machine.sequencesChecked, 12_592);
  assert.equal(machine.transitionsChecked, 50_368);
  assert.equal(machine.invariants.length, 9);
  for (const invariant of machine.invariants) {
    assert.equal(invariant.holds, true, invariant.id);
    assert.equal(invariant.violations, 0, invariant.id);
    assert.equal(invariant.checks, 50_368, invariant.id);
  }
  assert.deepEqual(machine.violations, []);
  assert.equal(machine.negativeControls.length, 3);
  for (const control of machine.negativeControls) {
    assert.equal(control.caught, true, control.id);
    assert.ok(control.witness !== undefined, control.id);
    assert.equal(control.witness.sequence.length, 4, control.id);
  }
  for (const key of machine.requiredCoverage) {
    assert.ok((machine.coverage as unknown as Record<string, number>)[key] > 0, `coverage ${key}`);
  }

  // contentDigest covers exactly the non-volatile content.
  assert.equal(COMMITTED.contentDigest, computeVerificationReportDigest(COMMITTED));
  const volatileChanged = {
    ...COMMITTED,
    generatedAt: '2099-01-01T00:00:00.000Z',
    nodeVersion: 'v0.0.0',
    gitCommit: 'deadbeef',
  };
  assert.equal(computeVerificationReportDigest(volatileChanged), COMMITTED.contentDigest);
  // contentDigest itself is excluded from its own input.
  assert.equal(computeVerificationReportDigest({ ...COMMITTED, contentDigest: '0'.repeat(64) }), COMMITTED.contentDigest);
  // Changing any non-volatile content changes the digest.
  const summaryChanged = {
    ...COMMITTED,
    summary: { ...COMMITTED.summary, policyStatesChecked: COMMITTED.summary.policyStatesChecked + 1 },
  };
  assert.notEqual(computeVerificationReportDigest(summaryChanged), COMMITTED.contentDigest);
  const propertyChanged = {
    ...COMMITTED,
    properties: [{ ...COMMITTED.properties[0]!, violations: 1 }, ...COMMITTED.properties.slice(1)],
  };
  assert.notEqual(computeVerificationReportDigest(propertyChanged), COMMITTED.contentDigest);
  const scopeChanged = {
    ...COMMITTED,
    scope: { ...COMMITTED.scope, statement: `${COMMITTED.scope.statement} (edited)` },
  };
  assert.notEqual(computeVerificationReportDigest(scopeChanged), COMMITTED.contentDigest);

  // Markdown is the human-readable form of the same report.
  assert.match(COMMITTED_MARKDOWN_TEXT, /^# omni-guard bounded verification report/);
  assert.match(COMMITTED_MARKDOWN_TEXT, /not a universal proof/);
  assert.ok(COMMITTED_MARKDOWN_TEXT.includes(COMMITTED.contentDigest));
  assert.ok(COMMITTED_MARKDOWN_TEXT.includes('## Approval state machine'));
  assert.ok(COMMITTED_MARKDOWN_TEXT.includes('| policy properties holding | 11 / 11 |'));
  assert.ok(COMMITTED_MARKDOWN_TEXT.includes('| approval state-machine sequences checked | 12592 |'));
  assert.ok(COMMITTED_MARKDOWN_TEXT.includes('| mutants caught | 6 / 6 |'));
  assert.ok(COMMITTED_MARKDOWN_TEXT.includes(`- Generated at (volatile): ${COMMITTED.generatedAt}`));
});

test('verification report freshness: regenerating the non-volatile content reproduces both committed files', async () => {
  // Regenerate with the committed volatile values so the only possible
  // differences are real drift in the non-volatile content.
  const generated = await generateVerificationReport({
    format: 'json',
    generatedAt: COMMITTED.generatedAt,
    nodeVersion: COMMITTED.nodeVersion,
    gitCommit: COMMITTED.gitCommit,
  });
  assert.equal(generated.format, 'json');
  assert.equal(generated.contentDigest, COMMITTED.contentDigest);
  assert.equal(generated.report.contentDigest, COMMITTED.contentDigest);
  assert.equal(generated.report.summary.ok, true);
  // Exact JSON match (formatting included).
  assert.equal(generated.content, COMMITTED_JSON_TEXT);
  // Exact Markdown match from the same report object.
  assert.equal(formatVerificationReport(generated.report, 'markdown'), COMMITTED_MARKDOWN_TEXT);

  // The volatile fields are the only values that may differ between runs; the
  // digest is unchanged when they do.
  const withOtherEnvironment = {
    ...generated.report,
    generatedAt: '2000-01-01T00:00:00.000Z',
    nodeVersion: 'v20.0.0',
    gitCommit: '0000000',
  };
  assert.equal(computeVerificationReportDigest(withOtherEnvironment), COMMITTED.contentDigest);
  const regeneratedJson = JSON.parse(generated.content) as VerificationReport;
  assert.equal(computeVerificationReportDigest(regeneratedJson), COMMITTED.contentDigest);
});
