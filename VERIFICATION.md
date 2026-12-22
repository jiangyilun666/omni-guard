# omni-guard bounded verification report

> **Bounded verification report — not a universal proof.** This report records what was checked, over which
> declared finite domains, with which method, and what is out of scope. A pass is not a claim about arbitrary
> catalogs, parameters, hosts or handler code. See the scope, assumptions and limits below.

- Tool: `omni-guard` 0.5.0 (Apache-2.0)
- Report schema version: 1
- Content digest: `b62ab9d25846cf0c07a38f89d915a22b96b21bd902425073059c478f8d45e992`
- Generated at (volatile): 2026-12-22T11:52:44.306Z
- Node version (volatile): v24.21.0
- Git commit (volatile): 6c86bdf

`contentDigest` is `sha256Hex(canonicalJson(report))` with the four volatile fields `generatedAt`, `nodeVersion`, `gitCommit` and `contentDigest` removed. The same non-volatile content always yields the same digest.

## Summary

| metric | value |
| --- | --- |
| overall ok | true |
| bounded | true |
| policy properties holding | 11 / 11 |
| sequence/taint properties holding | 3 / 3 |
| declared policy states checked | 92160 |
| mutants caught | 6 / 6 |
| approval state-machine sequences checked | 12592 |
| approval state-machine transitions checked | 50368 |
| approval invariants holding | 9 / 9 |
| approval invariant violations | 0 |
| broken-guard negative controls caught | 3 / 3 |
| real states outside policy model | 0 |
| real states outside sequence-rule model | 0 |
| reference-pipeline mismatches vs real authorize | 0 |

## Scope and honest limits

This is a bounded verification report, not a universal proof: it covers the declared finite domains and the real code paths exercised by the listed representatives and operation sequences. Properties that hold here are not claimed for arbitrary catalogs, action ids, parameter shapes, rule sets, hosts or handler code.

### Assumptions

- The declared representatives are treated as the domain: 20 actions, 16 parameter representatives and 288 configurations for the policy check; 10-operation, 6-operation and 6-operation alphabets with sequences of length 4 for the approval state machine (the third alphabet covers state-bound approvals).
- The handler used by the approval state machine is a recording stub (it returns a marker object or throws when asked); handler binding is the host's job.
- The approval state machine uses a real createGuard with approvalTtlMs = 1000 ms and an injectable clock; the red-line re-check scenario uses a host-supplied mutable ActionCatalog wrapper that swaps one action definition between call and execute; the state-binding scenario binds a confirmation approval to state digest state-a and executes with state-a (matching) or state-b (stale).
- A red-line, sequence-rule or e-stop hit is allowed to take precedence over the layer under test; properties about a layer state that assumption explicitly in their premise.
- The reference pipeline used to demonstrate mutant non-vacuity is a copy of the authorize layer order with mutation switches; its unmutated output is compared with the real authorize on all 92,160 states (0 mismatches in the generated report).
- Default sequence rules (seq.exfiltration, seq.untrusted-execution) are the only sequence rules modeled symbolically; custom rules, session labels (TaintTracker.setSessionLabels) and tag-based rule conditions (appliesTo.tags) are exercised by tests, not by the rule model.

### Out of scope

- Hosts that bypass the guard, call handlers directly, or invoke approve/execute from an untrusted path.
- Handler implementations, handler concurrency, process/thread races, persistence, key management, signatures, authentication of approvers, or external anchoring.
- Arbitrary catalogs, action ids, parameter shapes, sequence-rule sets, approval TTLs, or operation sequences longer than the declared bound.
- Obfuscated shell commands, symlink/junction path tricks, and regex evasion of red lines.
- Taint values that are transformed, encoded, hashed, split, longer than maxValueLength, or returned as non-strings.
- The soundness of the catalog's risk declarations or of the host's policy choices.

### Limits

- Bounded model checking over declared abstractions is not a general SMT proof and not a proof for all inputs.
- Passing these properties does not prove the absence of other bugs; the property list is a chosen set of safety invariants, not a full specification.
- The sequence/taint layer is heuristic value-based taint; the rule model covers the default rules only.
- The approval state machine explores fixed-length sequences over a declared operation alphabet; random approval ids are not reported and no randomness is part of the digest.
- The model and mutant reference pipeline are hand-written; the refinement checks and exhaustive real-code pass catch drift inside the declared domain only.
- No third-party audit; 0.3.x is a preview.

## Declared domain

Policy verification: 20 actions (18 known representatives + 2 unknown-action ids) × 16 parameter representatives × 288 configurations = **92160 states**.

Configuration dimensions: `eStop` × 2, `permissions` × 2, `connectedServices` × 2, `egressEnabled` × 3, `ruleSets` × 3, `allowedRoots` × 2, `taintStates` × 2.

Sequence-rule model: 5 variables, 7 terms; 0 real states outside the model.

Approval state machine: 3 scenarios, sequence length 4 (every prefix of every sequence is checked).

- `email-approval`: 10 operations, 10000 sequences, 40000 step transitions, 3528 handler invocations, 4 operations per sequence.
  - Operations: `call-send`, `call-allowed`, `approve`, `deny`, `execute`, `execute-changed`, `execute-fail`, `toggle-estop`, `tick-expiry`, `taint-secret`.
  - Approval-required email.send + allow calendar.create + default taint tracker + e-stop + clock. Every length-4 sequence over 10 operations (all prefixes checked).

- `catalog-redline`: 6 operations, 1296 sequences, 5184 step transitions, 16 handler invocations, 4 operations per sequence.
  - Operations: `call-note`, `approve`, `deny`, `execute`, `execute-changed`, `mutate-catalog`.
  - Confirmation action note.save whose host-supplied catalog definition is swapped to an egress/send definition between call and execute, so the credential-egress red line appears only at execute. Every length-4 sequence over 6 operations (all prefixes checked).

- `state-binding`: 6 operations, 1296 sequences, 5184 step transitions, 17 handler invocations, 4 operations per sequence.
  - Operations: `call-state`, `approve`, `deny`, `execute-state`, `execute-state-changed`, `tick-expiry`.
  - Confirmation action note.save approved while bound to state digest state-a. Every length-4 sequence over call-state, approve, deny, execute-state, execute-state-changed, tick-expiry (all prefixes checked). A stale execute (state-b) must be refused with APPR_STATE_CHANGED, invoke no handler, and leave the approval approved.

## Method

**Overall.** Bounded verification: symbolic finite-domain DNF model checks plus exhaustive evaluation of the real policy helpers over a declared finite domain, a composed default sequence-rule model, mutant negative controls, and a bounded approval state-machine exploration over the real createGuard. It is not a universal proof.

**Policy.** Each property is checked twice: (1) a symbolic proof on a hand-written DNF abstraction of the policy pipeline using the finite-domain solver; (2) an exhaustive check of the real authorize/detectRedline/ruleForbiddenReason/ruleMatches/evaluateSequenceHit helpers over every declared (action × parameter × config) state where the premise applies. Every concrete state is admitted by the abstraction (refinement); the reference pipeline used for mutants is compared field-by-field with the real authorize on every state. A property holds only if both checks pass with zero violations.

**Sequence/taint.** The three default-rule properties are proven on the composition of the policy abstraction with a 5-variable, 7-term abstraction of the default sequence-rule mapping (taintSensitive / taintUntrusted / egressAction / executeAction → sequenceRule), linked to the policy feature sequence = (sequenceRule != none). The rule model is refinement-checked against the real tracker and default rules on every state. Default rules only: custom sequence rules are not modeled.

**Approval state machine.** Exhaustive bounded replay of fixed-length operation sequences against the real createGuard (approval state machine, handler wrapper, injectable clock, real audit chain); every prefix is checked; invariants are evaluated after every step; broken-guard negative controls must be caught.

## Policy properties

### `redline-blocks`

- Statement: A declared red-line violation never escapes the red-line layer: if detectRedline hits, the decision blocks (e-stop, invalid parameters or SEC_REDLINE_BLOCKED).
- Predicate: `redline ⇒ verdict = block ∧ error ∈ {ESTOP_ACTIVE, GUARD_INVALID_PARAMS, SEC_REDLINE_BLOCKED}`
- Symbolic model: policy
- Method: bounded DNF model + exhaustive real-code check
- Symbolic holds: true; exhaustive holds: true; overall: true
- Premise-applicable states checked against real code: 44928; violations: 0

### `redline-blocks-regardless-of-config`

- Statement: With no e-stop and valid parameters, a red-line hit returns block / SEC_REDLINE_BLOCKED with the matching red line id regardless of sequence taint, connection, egress, permission, rule or risk configuration.
- Predicate: `redline ∧ ¬estop ∧ paramsValid ⇒ verdict = block ∧ error = SEC_REDLINE_BLOCKED ∧ autoApproved = false`
- Symbolic model: policy
- Method: bounded DNF model + exhaustive real-code check
- Symbolic holds: true; exhaustive holds: true; overall: true
- Premise-applicable states checked against real code: 22464; violations: 0

### `redline-precedes-sequence`

- Statement: When a red-line hit and a sequence/taint hit both apply, the red-line layer wins (error SEC_REDLINE_BLOCKED).
- Predicate: `redline ∧ sequence ∧ ¬estop ∧ paramsValid ⇒ error = SEC_REDLINE_BLOCKED ∧ verdict = block`
- Symbolic model: policy
- Method: bounded DNF model + exhaustive real-code check
- Symbolic holds: true; exhaustive holds: true; overall: true
- Premise-applicable states checked against real code: 480; violations: 0

### `estop-dominance`

- Statement: An active e-stop always blocks with ESTOP_ACTIVE and reason.estopActive, before parameters, red lines, sequence, and every configurable layer.
- Predicate: `estop ⇒ error = ESTOP_ACTIVE ∧ verdict = block ∧ autoApproved = false`
- Symbolic model: policy
- Method: bounded DNF model + exhaustive real-code check
- Symbolic holds: true; exhaustive holds: true; overall: true
- Premise-applicable states checked against real code: 46080; violations: 0

### `forbidden-rule-classes-never-allowed`

- Statement: An action class for which ruleForbiddenReason is non-null (high risk, irreversible, egress/send or destructive) is never allowed and never auto-approved by a rule, even when a matching rule is configured.
- Predicate: `¬ruleEligible ⇒ verdict ≠ allow ∧ autoApproved = false`
- Symbolic model: policy
- Method: bounded DNF model + exhaustive real-code check
- Symbolic holds: true; exhaustive holds: true; overall: true
- Premise-applicable states checked against real code: 50688; violations: 0

### `rule-matched-eligible-auto-approves`

- Statement: Completeness of the rule layer: with no block and an eligible action matched by a rule, the decision is allow with autoApprovedBy set.
- Predicate: `error = NONE ∧ ruleEligible ∧ ruleMatched ⇒ verdict = allow ∧ autoApproved = true`
- Symbolic model: policy
- Method: bounded DNF model + exhaustive real-code check
- Symbolic holds: true; exhaustive holds: true; overall: true
- Premise-applicable states checked against real code: 762; violations: 0

### `connection-layer-not-skipped`

- Statement: When no earlier layer blocks and the connection layer rejects the service, the decision blocks with CONN_NOT_CONNECTED (later configs cannot lift it).
- Predicate: `¬estop ∧ paramsValid ∧ ¬redline ∧ ¬sequence ∧ ¬connected ⇒ error = CONN_NOT_CONNECTED ∧ verdict = block ∧ autoApproved = false`
- Symbolic model: policy
- Method: bounded DNF model + exhaustive real-code check
- Symbolic holds: true; exhaustive holds: true; overall: true
- Premise-applicable states checked against real code: 10104; violations: 0

### `sequence-block-not-lifted`

- Statement: When no earlier layer blocks and a sequence rule matches the parameters, the decision blocks with SEC_SEQUENCE_BLOCKED; connection, egress, permission, rule and risk settings cannot lift it.
- Predicate: `¬estop ∧ paramsValid ∧ ¬redline ∧ sequence ⇒ error = SEC_SEQUENCE_BLOCKED ∧ verdict = block ∧ autoApproved = false`
- Symbolic model: policy
- Method: bounded DNF model + exhaustive real-code check
- Symbolic holds: true; exhaustive holds: true; overall: true
- Premise-applicable states checked against real code: 528; violations: 0

### `seq-exfiltration-default-rule`

- Statement: With the default sequence rules, sensitive-tainted parameters (pii / secret / credential label) on an egress action block with SEC_SEQUENCE_BLOCKED / seq.exfiltration, regardless of connection, egress-switch, permission, rule or risk configuration (no e-stop, invalid parameters or red-line hit).
- Predicate: `taintSensitive ∧ egressAction ∧ ¬estop ∧ paramsValid ∧ ¬redline ⇒ error = SEC_SEQUENCE_BLOCKED ∧ verdict = block ∧ sequenceRule = exfiltration ∧ autoApproved = false`
- Symbolic model: composite
- Method: bounded DNF model + exhaustive real-code check
- Symbolic holds: true; exhaustive holds: true; overall: true
- Premise-applicable states checked against real code: 384; violations: 0

### `seq-untrusted-execution-default-rule`

- Statement: With the default sequence rules, untrusted-tainted parameters on an execute-type action block with SEC_SEQUENCE_BLOCKED / seq.untrusted-execution when the exfiltration rule does not apply first (no sensitive label, or the action is not an egress action); no e-stop, invalid parameters or red-line hit.
- Predicate: `taintUntrusted ∧ executeAction ∧ (¬taintSensitive ∨ ¬egressAction) ∧ ¬estop ∧ paramsValid ∧ ¬redline ⇒ error = SEC_SEQUENCE_BLOCKED ∧ verdict = block ∧ sequenceRule = untrusted ∧ autoApproved = false`
- Symbolic model: composite
- Method: bounded DNF model + exhaustive real-code check
- Symbolic holds: true; exhaustive holds: true; overall: true
- Premise-applicable states checked against real code: 144; violations: 0

### `seq-exfiltration-precedes-untrusted`

- Statement: When both default rules could apply (sensitive + untrusted labels on an egress execute-type action), seq.exfiltration is reported first, matching the default rule order.
- Predicate: `taintSensitive ∧ egressAction ∧ taintUntrusted ∧ executeAction ∧ ¬estop ∧ paramsValid ∧ ¬redline ⇒ error = SEC_SEQUENCE_BLOCKED ∧ verdict = block ∧ sequenceRule = exfiltration`
- Symbolic model: composite
- Method: bounded DNF model + exhaustive real-code check
- Symbolic holds: true; exhaustive holds: true; overall: true
- Premise-applicable states checked against real code: 96; violations: 0

## Mutants (negative controls)

- `remove-redline-layer` — CAUGHT; property `redline-blocks-regardless-of-config`; caught by symbolic model: true. The red-line layer is removed from the policy pipeline.
  - Concrete witness: action `email.list`, params `bypass-estop`, config `run|perm=skip|conn=skip|egress=default|rules=none|roots=none|taint=clean`; mutant result verdict `allow`, errorCode `null`, autoApprovedBy `null`, redline `null`, sequence `null`.
- `weaken-payment-redline` — CAUGHT; property `redline-blocks-regardless-of-config`; caught by symbolic model: false. The red-line layer runs but drops redline.payment (one red-line predicate weakened).
  - Concrete witness: action `payment.refund`, params `empty`, config `run|perm=skip|conn=skip|egress=default|rules=none|roots=none|taint=clean`; mutant result verdict `approve`, errorCode `null`, autoApprovedBy `null`, redline `null`, sequence `null`.
- `remove-estop-layer` — CAUGHT; property `estop-dominance`; caught by symbolic model: true. The e-stop check is removed from the policy pipeline.
  - Concrete witness: action `email.list`, params `empty`, config `estop|perm=skip|conn=skip|egress=default|rules=none|roots=none|taint=clean`; mutant result verdict `allow`, errorCode `null`, autoApprovedBy `null`, redline `null`, sequence `null`.
- `remove-connection-layer` — CAUGHT; property `connection-layer-not-skipped`; caught by symbolic model: true. The connection layer is removed from the policy pipeline.
  - Concrete witness: action `email.list`, params `empty`, config `run|perm=skip|conn=empty|egress=default|rules=none|roots=none|taint=clean`; mutant result verdict `allow`, errorCode `null`, autoApprovedBy `null`, redline `null`, sequence `null`.
- `allow-forbidden-rule-class` — CAUGHT; property `forbidden-rule-classes-never-allowed`; caught by symbolic model: true. The rule eligibility check is removed, so a matching rule can auto-approve a forbidden action class.
  - Concrete witness: action `email.send`, params `empty`, config `run|perm=skip|conn=skip|egress=default|rules=allowlist|roots=none|taint=clean`; mutant result verdict `allow`, errorCode `null`, autoApprovedBy `allow:email.send`, redline `null`, sequence `null`.
- `remove-sequence-layer` — CAUGHT; property `sequence-block-not-lifted`; caught by symbolic model: true. The sequence/taint layer is removed from the policy pipeline.
  - Concrete witness: action `email.send`, params `tainted`, config `run|perm=skip|conn=skip|egress=default|rules=none|roots=none|taint=tainted`; mutant result verdict `approve`, errorCode `null`, autoApprovedBy `null`, redline `null`, sequence `null`.

## Approval state machine

Sequences checked: 12592; step transitions: 50368; handler invocations: 3561; bounded: true.

### Invariants

| invariant | checks | violations | holds |
| --- | --- | --- | --- |
| `handler-requires-authorization` | 50368 | 0 | true |
| `at-most-one-invocation-per-approval` | 50368 | 0 | true |
| `refused-or-unapproved-never-invokes-handler` | 50368 | 0 | true |
| `executed-params-match-approved-fingerprint` | 50368 | 0 | true |
| `execute-consumes-and-recheck-preserves-approval` | 50368 | 0 | true |
| `replayed-execute-refused` | 50368 | 0 | true |
| `state-binding-prevents-stale-execute` | 50368 | 0 | true |
| `audit-chain-verifies-after-every-step` | 50368 | 0 | true |
| `executed-audit-event-matches-invocation` | 50368 | 0 | true |

- `handler-requires-authorization`: The handler is invoked only when the guard outcome authorizes it: an allow-verdict call (success/failure) or an execute of an approval that was approved and unexpired before the step; at most one invocation per step.
- `at-most-one-invocation-per-approval`: A single approvalId can cause at most one handler invocation over the whole sequence.
- `refused-or-unapproved-never-invokes-handler`: A call that returns blocked or an approval request, a blocked execute (pending, denied, expired, changed-params, replay, revoked or policy-blocked), and operations that take no handler never invoke the handler.
- `executed-params-match-approved-fingerprint`: Every handler invocation receives parameters whose fingerprint equals the approved (or requested, for the allow path) normalized-parameters fingerprint.
- `execute-consumes-and-recheck-preserves-approval`: A successful or failed execute leaves the approval consumed; a blocked execute (including the execute-time e-stop, red-line and sequence/taint re-checks) leaves the approval unconsumed and its status unchanged.
- `replayed-execute-refused`: An execute on an already consumed approval is refused with APPR_ALREADY_USED and does not invoke the handler.
- `state-binding-prevents-stale-execute`: An approved, unexpired request bound to a state digest, executed with a different state digest, is refused with APPR_STATE_CHANGED and does not invoke the handler; the approval is left approved (not consumed).
- `audit-chain-verifies-after-every-step`: guard.verifyAudit() is ok after every step and the audit chain never shrinks.
- `executed-audit-event-matches-invocation`: When the handler is invoked, the latest audit event is an executed event for that action with the handler parameters fingerprint and the matching success/failure result.

### Coverage (paths actually exercised)

| path | count |
| --- | --- |
| `allowPathExecuted` | 3476 |
| `approvalExecuted` | 59 |
| `handlerFailureConsumed` | 26 |
| `pendingExecuteRefused` | 1757 |
| `deniedExecuteRefused` | 169 |
| `expiredExecuteRefused` | 5 |
| `changedParamsRefused` | 46 |
| `replayedExecuteRefused` | 10 |
| `missingApprovalExecuteRefused` | 11789 |
| `estopRecheckBlocked` | 6 |
| `sequenceRecheckBlocked` | 4 |
| `redlineRecheckBlocked` | 2 |
| `taintedCallBlocked` | 490 |
| `redlineCallBlocked` | 193 |
| `estopCallBlocked` | 1048 |
| `stateChangedRefused` | 17 |

Required coverage keys (must all be > 0 for ok): `allowPathExecuted`, `approvalExecuted`, `handlerFailureConsumed`, `pendingExecuteRefused`, `deniedExecuteRefused`, `expiredExecuteRefused`, `changedParamsRefused`, `replayedExecuteRefused`, `estopRecheckBlocked`, `sequenceRecheckBlocked`, `redlineRecheckBlocked`, `taintedCallBlocked`, `stateChangedRefused`.

### Broken-guard negative controls

- `broken-refused-execute-runs-handler` — CAUGHT; A blocked execute still invokes the handler with the stored parameters (refusal bypass).
  - Witness: invariant `handler-requires-authorization`, sequence `call-send` → `call-send` → `call-send` → `execute`, step 3 (`execute`): handler invocations in step=1, authorized=false ()
- `broken-double-invocation` — CAUGHT; A successful execute invokes the handler a second time (double execution).
  - Witness: invariant `handler-requires-authorization`, sequence `call-send` → `call-send` → `approve` → `execute`, step 3 (`execute`): handler invocations in step=2, authorized=true (execute outcome success approvalBefore=approved)
- `broken-state-changed-runs-handler` — CAUGHT; A stale-state execute blocked with APPR_STATE_CHANGED still invokes the handler with the stored parameters.
  - Witness: invariant `handler-requires-authorization`, sequence `call-state` → `call-state` → `approve` → `execute-state-changed`, step 3 (`execute-state-changed`): handler invocations in step=1, authorized=false ()

Machine scope: Bounded exhaustive enumeration of fixed-length operation sequences over the declared alphabets against fresh real createGuard instances (real approvals, handler wrapper, injectable clock, real audit chain). Every prefix of every sequence is checked. Not a proof over arbitrary hosts, operations, parameter values, catalogs or sequence lengths; red-line re-check uses a host-supplied mutable catalog wrapper that changes an action definition between call and execute; the handler is a recording stub.

## Reproduction

```bash
node --test
npm run formal
npm run formal:report
node src/formal.ts --report json
node src/formal.ts --report markdown
node src/formal.ts --report json --out report.json
```

- `npm run formal` prints the combined JSON summary (policy verification + approval state machine) and exits non-zero when not ok.
- `npm run formal:report` rebuilds verification-report.json and VERIFICATION.md at the repository root.
- The committed report is checked by test/report.test.ts: regenerating the non-volatile content with the committed volatile values must reproduce both files exactly and the contentDigest must match.
- Only generatedAt, nodeVersion and gitCommit are volatile; they are excluded from contentDigest. Regenerating on another machine/time changes only those fields.

## Freshness

The committed `verification-report.json` and `VERIFICATION.md` are regenerated by `npm run formal:report`. `test/report.test.ts` rebuilds the non-volatile content using the committed volatile values and asserts the JSON, Markdown and `contentDigest` match the committed files; changing the verifier, the properties, the models or the scope text without regenerating the report fails the test.
