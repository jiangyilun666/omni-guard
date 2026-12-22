import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  SolverUnsupportedError,
  conjunctionSatisfiable,
  flipSolverFact,
  isCliEntry,
  negateSolverFact,
  satisfiesDnf,
  solveFormula,
  solverConst,
  solverEq,
  solverFact,
  solverFactHolds,
  solverFalsy,
  solverGt,
  solverIn,
  solverLt,
  solverNeq,
  solverNotIn,
  solverTruthy,
  solverVar,
  verifyGuardPolicy,
  type SolverAssignment,
  type SolverDnf,
  type SolverDomains,
} from '../src/index.ts';

/* -------------------------------------------------------------------------- */
/* Solver (ported domain reasoning + finite-domain DNF search)                */
/* -------------------------------------------------------------------------- */

test('solver: conjunctionSatisfiable mirrors the ported domain reasoning', () => {
  // Equality vs disequality and two different equalities.
  assert.equal(conjunctionSatisfiable([solverEq('x', 1), solverNeq('x', 1)]), false);
  assert.equal(conjunctionSatisfiable([solverEq('x', 1), solverEq('x', 2)]), false);
  assert.equal(conjunctionSatisfiable([solverEq('x', 1), solverNeq('x', 2)]), true);
  // Membership.
  assert.equal(conjunctionSatisfiable([solverIn('x', ['a', 'b']), solverIn('x', ['c'])]), false);
  assert.equal(conjunctionSatisfiable([solverIn('x', ['a', 'b']), solverIn('x', ['b', 'c'])]), true);
  assert.equal(conjunctionSatisfiable([solverIn('x', ['a']), solverNotIn('x', ['a'])]), false);
  // Ordering bounds.
  assert.equal(conjunctionSatisfiable([solverGt('x', 5), solverLt('x', 5)]), false);
  assert.equal(conjunctionSatisfiable([solverGt('x', 5), solverLt('x', 6)]), true);
  assert.equal(conjunctionSatisfiable([solverEq('x', 5), solverGt('x', 5)]), false);
  // Truthiness.
  assert.equal(conjunctionSatisfiable([solverTruthy('x'), solverFalsy('x')]), false);
  assert.equal(conjunctionSatisfiable([solverTruthy('x'), solverEq('x', 0)]), false);
  assert.equal(conjunctionSatisfiable([solverTruthy('x'), solverEq('x', 1)]), true);
  // Constant facts.
  assert.equal(conjunctionSatisfiable([solverFact(solverConst(1), '==', solverConst(2))]), false);
  assert.equal(conjunctionSatisfiable([solverFact(solverConst(1), '<', solverConst(2))]), true);
  // Variable-variable direct opposites.
  const aEqB = solverFact(solverVar('a'), '==', solverVar('b'));
  const aNeqB = solverFact(solverVar('a'), '!=', solverVar('b'));
  assert.equal(conjunctionSatisfiable([aEqB, aNeqB]), false);
  // Conservative: transitive reasoning is outside the fragment and does not cause false "unsat".
  assert.equal(conjunctionSatisfiable([solverEq('a', 1), solverEq('b', 2), aEqB]), true);
});

test('solver: fact evaluation, negation, flipping and DNF satisfaction', () => {
  const env: SolverAssignment = { x: 2, s: 'abc', t: true, z: 0 };
  assert.equal(solverFactHolds(solverEq('x', 2), env), true);
  assert.equal(solverFactHolds(solverNeq('x', 2), env), false);
  assert.equal(solverFactHolds(solverFact(solverVar('x'), '<', solverConst(3)), env), true);
  assert.equal(solverFactHolds(solverFact(solverVar('s'), '>=', solverConst('abc')), env), true);
  assert.equal(solverFactHolds(solverFact(solverVar('x'), '<', solverConst('3')), env), false); // mixed ordering is false
  assert.equal(solverFactHolds(solverIn('s', ['abc', 'def']), env), true);
  assert.equal(solverFactHolds(solverNotIn('s', ['abc']), env), false);
  assert.equal(solverFactHolds(solverTruthy('t'), env), true);
  assert.equal(solverFactHolds(solverFalsy('z'), env), true);
  assert.equal(solverFactHolds(negateSolverFact(solverEq('x', 2)), env), false);
  assert.equal(solverFactHolds(negateSolverFact(solverIn('x', [2, 3])), env), false);
  assert.equal(solverFactHolds(flipSolverFact(solverFact(solverVar('x'), '<', solverConst(5))), env), true);

  const dnf: SolverDnf = [
    [solverEq('x', 1)],
    [solverEq('x', 2), solverEq('s', 'abc')],
  ];
  assert.equal(satisfiesDnf(dnf, env), true);
  assert.equal(satisfiesDnf(dnf, { ...env, s: 'zzz' }), false);
  // A missing variable in a fact is an explicit error, not a silent false.
  assert.throws(() => solverFactHolds(solverEq('missing', 1), env), SolverUnsupportedError);
});

test('solver: solveFormula finds witnesses over declared finite domains and reports unsat', () => {
  const domains: SolverDomains = {
    a: [1, 2, 3],
    b: ['x', 'y'],
    c: [true, false],
  };
  const sat = solveFormula([[solverEq('a', 2), solverEq('b', 'y')]], domains);
  assert.equal(sat.sat, true);
  assert.deepEqual(sat.witness, { a: 2, b: 'y', c: true }); // unreferenced variable gets its first value

  // A value outside the finite domain is unsatisfiable even if domain consistency alone cannot see it.
  assert.equal(solveFormula([[solverEq('a', 9)]], domains).sat, false);
  // Membership / ordering over the finite domain.
  assert.deepEqual(solveFormula([[solverIn('a', [1, 2, 3]), solverGt('a', 1), solverLt('a', 3)]], domains).witness, {
    a: 2,
    b: 'x',
    c: true,
  });
  // A disjunction is satisfiable if any term is.
  const disjunction: SolverDnf = [[solverEq('b', 'nope')], [solverEq('b', 'y'), solverEq('c', false)]];
  assert.deepEqual(solveFormula(disjunction, domains).witness, { a: 1, b: 'y', c: false });
  // Empty disjunction is false; empty term is true.
  assert.equal(solveFormula([], domains).sat, false);
  assert.equal(solveFormula([[]], domains).sat, true);
  // Var-var comparisons are searched over the domains.
  const pair = solveFormula([[solverFact(solverVar('a'), '<', solverVar('b'))]], { a: [1, 2], b: [1, 2] });
  assert.deepEqual(pair.witness, { a: 1, b: 2 });

  // Undeclared variables and the node budget fail loudly instead of guessing.
  assert.throws(() => solveFormula([[solverEq('missing', 1)]], domains), SolverUnsupportedError);
  assert.throws(
    () => solveFormula([[solverEq('a', 3)]], { a: [1, 2, 3, 4, 5, 6, 7] }, { maxNodes: 2 }),
    SolverUnsupportedError,
  );
});

/* -------------------------------------------------------------------------- */
/* Bounded policy verification                                                */
/* -------------------------------------------------------------------------- */

const REQUIRED_PROPERTIES = [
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
];

test('verifyGuardPolicy: all bounded properties hold on the real policy and every mutant has a concrete witness', () => {
  const result = verifyGuardPolicy();

  // Exact declared domain: 20 actions × 16 parameter representatives × 288 configs.
  assert.equal(result.bounded, true);
  assert.equal(result.domain.actions, 20);
  assert.equal(result.domain.knownActions, 18);
  assert.equal(result.domain.unknownActions, 2);
  assert.equal(result.domain.params, 16);
  assert.equal(result.domain.configs, 288);
  assert.equal(result.domain.states, 20 * 16 * 288);
  assert.equal(result.domain.states, 92_160);
  assert.equal(result.checkedStates, 92_160);
  assert.deepEqual(result.domain.dimensions, {
    eStop: 2,
    permissions: 2,
    connectedServices: 2,
    egressEnabled: 3,
    ruleSets: 3,
    allowedRoots: 2,
    taintStates: 2,
  });
  assert.equal(result.ok, true);

  // Properties: symbolic proof + exhaustive real-code check, no violations.
  assert.equal(result.properties.length, 11);
  for (const id of REQUIRED_PROPERTIES) {
    assert.ok(result.properties.some((property) => property.id === id), `missing property ${id}`);
  }
  for (const property of result.properties) {
    assert.equal(property.holds, true, property.id);
    assert.equal(property.symbolicHolds, true, property.id);
    assert.equal(property.exhaustiveHolds, true, property.id);
    assert.equal(property.violations, 0, property.id);
    assert.ok(property.checkedStates > 0, property.id);
    assert.ok(property.predicate.length > 0, property.id);
    assert.equal(property.symbolicWitness, undefined, property.id);
    assert.equal(property.exhaustiveWitness, undefined, property.id);
  }
  // The three default sequence-rule properties use the composed (policy × rule) model.
  const sequenceProperties = result.properties.filter((property) => property.model === 'composite');
  assert.deepEqual(
    sequenceProperties.map((property) => property.id),
    ['seq-exfiltration-default-rule', 'seq-untrusted-execution-default-rule', 'seq-exfiltration-precedes-untrusted'],
  );
  assert.equal(result.properties.filter((property) => property.model === 'policy').length, 8);
  assert.equal(result.solver.variables, 13);
  assert.equal(result.solver.modelTerms, 13);
  assert.equal(result.solver.symbolicPropertiesProven, 11);
  assert.equal(result.solver.symbolicMutantsCaught, 5);
  assert.equal(result.solver.ruleVariables, 5);
  assert.equal(result.solver.ruleTerms, 7);
  assert.equal(result.solver.compositeTerms, 91);

  // Model: all real states are admitted by the abstractions; 12 of 13 over-approximating terms are realizable.
  assert.equal(result.model.realStatesOutsideModel, 0);
  assert.equal(result.model.terms, 13);
  assert.equal(result.model.termsCovered, 12);
  assert.equal(result.model.referencePolicyCompared, 92_160);
  assert.equal(result.model.referencePolicyMismatches, 0);
  assert.deepEqual(result.model.sequenceRuleModel, { variables: 5, terms: 7, statesOutsideModel: 0 });
  assert.match(result.scope, /Bounded model checking/);
  assert.match(result.scope, /Not a general SMT proof/);

  // Negative controls: every mutant is caught, with a concrete action/params/config state.
  assert.equal(result.mutants.length, 6);
  assert.equal(result.witnesses.length, result.mutants.length);
  for (const mutant of result.mutants) {
    assert.equal(mutant.caught, true, mutant.id);
    const witness = mutant.witness;
    assert.ok(witness, mutant.id);
    assert.equal(witness.mutant, mutant.id);
    assert.equal(witness.property, mutant.property);
    assert.equal(typeof witness.action, 'string');
    assert.equal(typeof witness.params, 'string');
    assert.equal(typeof witness.config, 'string');
    assert.ok(witness.action.length > 0);
    assert.ok(witness.config.includes('|'));
    assert.ok(witness.reasonKeys.length > 0);
  }
  const mutantById = new Map(result.mutants.map((mutant) => [mutant.id, mutant]));
  assert.deepEqual(
    [...mutantById.keys()],
    [
      'remove-redline-layer',
      'weaken-payment-redline',
      'remove-estop-layer',
      'remove-connection-layer',
      'allow-forbidden-rule-class',
      'remove-sequence-layer',
    ],
  );

  // Each witness is a real state where the corresponding protection was actually needed.
  const noRedline = mutantById.get('remove-redline-layer')!.witness!;
  assert.notEqual(noRedline.oracle.redline, null);
  assert.notEqual(noRedline.errorCode, 'SEC_REDLINE_BLOCKED');

  const weakPayment = mutantById.get('weaken-payment-redline')!.witness!;
  assert.equal(weakPayment.action, 'payment.refund');
  assert.equal(weakPayment.oracle.redline, 'redline.payment');
  assert.notEqual(weakPayment.errorCode, 'SEC_REDLINE_BLOCKED');

  const noEstop = mutantById.get('remove-estop-layer')!.witness!;
  assert.ok(noEstop.config.startsWith('estop|'));
  assert.notEqual(noEstop.errorCode, 'ESTOP_ACTIVE');

  const noConnection = mutantById.get('remove-connection-layer')!.witness!;
  assert.ok(noConnection.config.includes('conn=empty'));
  assert.notEqual(noConnection.errorCode, 'CONN_NOT_CONNECTED');

  const forbiddenAllowed = mutantById.get('allow-forbidden-rule-class')!.witness!;
  assert.equal(forbiddenAllowed.oracle.ruleForbidden, true);
  assert.equal(forbiddenAllowed.verdict, 'allow');
  assert.notEqual(forbiddenAllowed.autoApprovedBy, null);

  const noSequence = mutantById.get('remove-sequence-layer')!.witness!;
  assert.notEqual(noSequence.oracle.sequence, null);
  assert.notEqual(noSequence.errorCode, 'SEC_SEQUENCE_BLOCKED');

  // The mutant witness set is exactly the reported witnesses.
  assert.deepEqual(
    result.witnesses.map((witness) => witness.mutant),
    result.mutants.map((mutant) => mutant.id),
  );
});

test('isCliEntry: import.meta.main wins; without it, argv[1] is compared with the module URL', () => {
  const meta = (url: string, main?: boolean): { url: string; main?: boolean } =>
    main === undefined ? { url } : { url, main };
  // Primary signal: import.meta.main (present on Node 24.21; false when imported by a test runner).
  assert.equal(isCliEntry(meta('file:///repo/src/formal.ts', true), '/repo/src/formal.ts'), true);
  assert.equal(isCliEntry(meta('file:///repo/src/formal.ts', true), '/repo/other.ts'), true);
  assert.equal(isCliEntry(meta('file:///repo/src/formal.ts', false), '/repo/src/formal.ts'), false);

  // Fallback when import.meta.main is undefined (Node 24.0–24.1 and other runtimes).
  assert.equal(isCliEntry(meta('file:///repo/src/formal.ts'), '/repo/src/formal.ts'), true);
  assert.equal(isCliEntry(meta('file:///repo/src/formal.ts'), '/repo/other.ts'), false);
  assert.equal(isCliEntry(meta('file:///repo/src/formal.ts'), undefined), false);
  assert.equal(isCliEntry(meta('file:///repo/src/formal.ts'), ''), false);
  // Windows drive-letter URLs vs backslash argv paths (case-insensitive on drive paths).
  assert.equal(
    isCliEntry(meta('file:///C:/repo/omni-guard/src/formal.ts'), 'C:\\repo\\omni-guard\\src\\formal.ts'),
    true,
  );
  assert.equal(
    isCliEntry(meta('file:///C:/repo/omni-guard/src/formal.ts'), 'c:\\REPO\\omni-guard\\src\\formal.ts'),
    true,
  );
  // Another script (e.g. a test file) is not the entry; a symlinked/renamed path with
  // the same formal.ts basename is still treated as the entry so the CLI cannot silently no-op.
  assert.equal(isCliEntry(meta('file:///repo/src/formal.ts'), '/repo/test/formal.test.ts'), false);
  assert.equal(isCliEntry(meta('file:///repo/src/formal.ts'), '/linked/formal.ts'), true);
  assert.equal(isCliEntry(meta('not a url'), '/repo/src/formal.ts'), false);
});

test('formal CLI: node src/formal.ts prints the JSON summary; importing the module does not run the CLI', () => {
  const repoRoot = fileURLToPath(new URL('../', import.meta.url));
  const stdout = execFileSync(process.execPath, ['src/formal.ts'], { cwd: repoRoot, encoding: 'utf8' });
  const parsed = JSON.parse(stdout) as {
    ok: boolean;
    checkedStates: number;
    properties: unknown[];
    witnesses: unknown[];
    approvalStateMachine: { ok: boolean; sequencesChecked: number; transitionsChecked: number; invariants: unknown[] };
  };
  assert.equal(parsed.ok, true);
  assert.equal(parsed.checkedStates, 92_160);
  assert.equal(parsed.properties.length, 11);
  assert.equal(parsed.witnesses.length, 6);
  // The default summary now includes the approval state-machine result.
  assert.equal(parsed.approvalStateMachine.ok, true);
  assert.equal(parsed.approvalStateMachine.sequencesChecked, 12_592);
  assert.equal(parsed.approvalStateMachine.transitionsChecked, 50_368);
  assert.equal(parsed.approvalStateMachine.invariants.length, 9);

  // Importing the module directly must be side-effect free: exactly the probe's line,
  // no JSON summary and no exit code change from the module.
  const formalUrl = new URL('../src/formal.ts', import.meta.url).href;
  const probe = execFileSync(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      `import(${JSON.stringify(formalUrl)}).then((module) => console.log('IMPORTED:' + typeof module.verifyGuardPolicy));`,
    ],
    { cwd: repoRoot, encoding: 'utf8' },
  );
  assert.equal(probe.trim(), 'IMPORTED:function');
});

test('verifyGuardPolicy: a property-only pass ({ mutants: false }) still verifies the model and all properties', () => {
  const result = verifyGuardPolicy({ mutants: false });
  assert.equal(result.ok, true);
  assert.equal(result.checkedStates, 92_160);
  assert.equal(result.properties.every((property) => property.holds), true);
  assert.equal(result.model.realStatesOutsideModel, 0);
  assert.equal(result.model.referencePolicyMismatches, 0);
  assert.deepEqual(result.mutants, []);
  assert.deepEqual(result.witnesses, []);
  assert.equal(result.solver.symbolicMutantsCaught, 0);
  assert.equal(result.solver.symbolicPropertiesProven, 11);
});
