## 0.5.0 — 2026-12-22 (preview)

- **Tag / session taint**: optional `ActionDef.tags`, `SequenceAppliesTo.tags` (any-of), `TaintTracker.setSessionLabels()`/`sessionLabels()`; `match()` returns session labels ∪ value labels (bounded to 64, cleaned; clear with `[]`). Enables hosts (TrustGate 0.4.0) to have label-based tag taint re-evaluated by the same ordered guard sequence engine without handler values.
- **Tests**: 84 → **88** (`test/session-taint.test.ts`). `npm run formal:report` regenerated; report contentDigest **b62ab9d25846cf0c07a38f89d915a22b96b21bd902425073059c478f8d45e992**. Policy/approval formal results unchanged (92,160 / 11/11 / 6/6; 12,592 / 50,368 / 9/9 / 3/3).
- Scope note: session labels and custom tag rules are test-covered, **not** modeled symbolically; default-rule formal scope unchanged. Preview, unaudited.

## 0.4.0 — 2026-12-22 (preview)

- **State-bound approvals (TOCTOU v2)**: optional `GuardContext.stateDigest` binds an approval to a host-supplied resource-state commitment; `execute` refuses a stale/missing commitment with `APPR_STATE_CHANGED` without running the handler and without consuming the approval. Malformed commitments fail closed with `GUARD_INVALID_STATE_DIGEST`. New `test/state-binding.test.ts` (7 tests).
- **MCP stdio server**: `bin/omni-guard-mcp.mjs --config <guard-config.json>` exposes `guard_evaluate` (pure decision) and `guard_verify` (bounded verification attestation). Zero dependencies; JSON-RPC 2.0 over newline-delimited stdio. New `test/mcp.test.ts` (2 tests, including a real server process). Package `bin`/`exports`/`files` updated.
- **Formal expansion**: approval state machine now has a third scenario `state-binding` (6 operations, 1,296 sequences), a new invariant `state-binding-prevents-stale-execute`, coverage `stateChangedRefused`, and a third negative control. Totals: **12,592 sequences / 50,368 transitions / 9 invariants / 3 negative controls** (policy verification unchanged: 92,160 states, 11/11 properties, 6/6 mutants). `VERIFICATION.md` / `verification-report.json` regenerated; new content digest `36bbdbb5f0cc85d16cf350def366d850b956ae711818369a132c06f8798c569f`.
- Tests: 75 → **84**; version `0.4.0`; README / README.zh-CN / SPEC updated. `verification-report.json` and `VERIFICATION.md` are bounded verification artifacts, not a universal proof; preview, unaudited.
- Verification at a glance: `node --test` → 84 pass; `npm run formal` → policy 11/11 + sequence 3/3 + approval 9/9, ok true.

# Changelog

All notable changes to omni-guard. Versions are **preview** releases; the API
and formats may change before 1.0. This project is not third-party audited.

## 0.3.0 — 2026-12-17 (preview)

### Added

- **Publishable bounded verification report** (`src/report.ts`,
  `test/report.test.ts`, `VERIFICATION.md`, `verification-report.json`,
  `npm run formal:report`):
  - `buildVerificationReport(options?)`, `generateVerificationReport({ format })`
    (async, replays the real async guard), `formatVerificationReport(report,
    'json' | 'markdown')`, `computeVerificationReportDigest(report)`,
    `REPORT_SCHEMA_VERSION`, `REPORT_VOLATILE_FIELDS`.
  - JSON report: tool version, report schema version, declared domain and
    dimensions, method, property statements + formal-ish predicates + results,
    mutant/falsification table with concrete witnesses, approval state-machine
    results, assumptions, out-of-scope items, limits, reproduction commands,
    environment.
  - `contentDigest = sha256Hex(canonicalJson(report without { generatedAt,
    nodeVersion, gitCommit, contentDigest }))`. Only those three environment
    fields are volatile. `test/report.test.ts` regenerates the non-volatile
    content with the committed volatile values and asserts the committed JSON,
    Markdown and digest match exactly (drift fails CI).
  - CLI: `node src/formal.ts --report json|markdown [--out FILE]` and
    `--report both` (writes `verification-report.json` and `VERIFICATION.md` at
    the repo root). `npm run formal` keeps printing the JSON summary and now
    includes `approvalStateMachine` plus the combined `ok`.
  - `VERIFICATION.md` + `verification-report.json` committed at the repository
    root; both are explicitly a **bounded verification report, not a universal
    proof**.
- **Extended bounded policy verification** (`src/formal.ts`,
  `test/formal.test.ts`): 11 properties (8 policy + 3 default sequence-rule
  properties), a 5-variable / 7-term default sequence-rule abstraction
  (`seq.exfiltration` / `seq.untrusted-execution` / none) composed with the
  policy abstraction (91 composite terms), and refinement of the real tracker +
  default rules into that model (0 states outside). New properties:
  `seq-exfiltration-default-rule`, `seq-untrusted-execution-default-rule`,
  `seq-exfiltration-precedes-untrusted`. Each property now carries a
  formal-ish `predicate` and its symbolic `model` (`policy` | `composite`).
  Custom sequence rules are not modeled symbolically.
- **Bounded approval state-machine verification over the REAL `createGuard`**
  (`src/approval-machine.ts`, `test/approval-machine.test.ts`): exhaustive
  replay of 11,296 operation sequences of length 4 (10^4 over an
  `email-approval` alphabet + 6^4 over a `catalog-redline` alphabet) =
  45,184 transitions, against fresh real guards with a recording handler, an
  injectable clock and a real audit chain. Eight invariants are checked after
  every transition (45,184 checks each, 0 violations): handler authorization,
  at most one invocation per approvalId, refused/pending/denied/expired/
  changed-params/replayed operations never invoke the handler,
  handler-parameters fingerprint equals the approved/requested fingerprint,
  execute consumes the approval on success and failure while a blocked execute
  leaves it unconsumed, replayed execute is refused with `APPR_ALREADY_USED`,
  the audit chain verifies after every step, and the executed audit event
  matches the invocation. Exercise coverage is reported for every protected
  path (allow, approved execution, handler failure, pending/denied/expired/
  changed-params/replayed/missing-approval refusals, execute-time e-stop /
  sequence / red-line re-check blocks, tainted/red-line/e-stop blocked calls).
  The red-line re-check uses a host-supplied mutable `ActionCatalog` wrapper
  that swaps one action definition between call and execute. Two broken-guard
  negative controls (refused execute still runs the handler; successful
  execute runs the handler twice) must be caught with witness details.
- **`verifyGuardAudit` event-id check** (`src/audit.ts`, §5 of the round-2
  contract): every event's `id` must equal `evt-` + `seq` zero-padded to six
  digits; otherwise verification returns `reason: 'id-mismatch'` (added to
  `AuditVerdict.reason`). The hash does not cover `id`, so this check is
  explicit. Unknown event members are not rejected by `verifyGuardAudit` in
  0.3.0 (the port in omni-receipt adds strict rejection for v2 only).
- `OMNI_GUARD_VERSION` constant (`src/version.ts`), asserted equal to
  `package.json` by the report test.
- README link to the sibling demo repo `omni-evidence-demo`.

### Changed

- Package version `0.3.0`; `npm run formal:report` script added.
- `src/index.ts` exports `approval-machine.ts`, `report.ts` and `version.ts`.
- `verifyGuardPolicy` keeps its synchronous signature and the existing
  `{ mutants: false }` option; the approval state machine is a separate async
  `verifyApprovalStateMachine()` and is included in the CLI summary and the
  report.
- The CLI starts its async work without top-level await so the report
  generator can import `verifyGuardPolicy` from `formal.ts` without a module
  cycle deadlock; `isCliEntry` behavior is unchanged.
- CI adds a step running `node src/formal.ts > /dev/null` in addition to
  `node --test`.
- README, SPEC (new §18–§19; §11.4/§17 updated) and SECURITY updated.
- Test suite: 71 → 75 test cases (new `approval-machine` and `report` test
  files, plus the audit id-mismatch test).

### Fixed

- `verifyGuardAudit` now catches an edited, missing or unpadded event `id`
  (`id-mismatch`) that the hash alone cannot detect. Existing chains and
  fixtures created with `appendGuardEvent`/`createGuard` keep valid ids
  (`evt-000001`, ...) and remain valid; the hash format is unchanged from
  0.2.0.

### Notes

- The verification report and all verifiers are bounded: 92,160 policy states,
  11,296 state-machine sequences, declared representatives/alphabets only. They
  are not a universal proof and not a third-party audit. `0.3.0` remains a
  preview.

## 0.2.0 — 2026-12-17 (preview)

### Added

- **Cross-call taint / sequence layer** (`src/sequence.ts`, `test/sequence.test.ts`):
  `createTaintTracker({ sources, rules?, maxValuesPerLabel?, maxValueLength?,
  declassifyActions?, propagateResults? })`, `markValue`, `match`,
  `recordResult`, `sourceLabels`, `size`, `snapshot`, plus
  `createGuard({ sequence })`. Handler result strings (length ≥ 4, bounded) are
  remembered for the actions listed in `sources` and for labels of tainted
  parameters consumed by the call; later calls whose parameters contain a
  tracked value (exact, or substring for tracked strings ≥ 8 characters) are
  blocked when a rule matches. Default rules: `seq.exfiltration` (`pii` /
  `secret` / `credential` + egress action) and `seq.untrusted-execution`
  (`untrusted` + execute-type action). Custom rules use
  `{ id, labels, labelKey, appliesTo: { types?, egress?, destructive?, riskLevels? } }`
  (AND of the specified conditions), evaluated in order; the first hit wins.
  Block decisions: `verdict: 'block'`, `errorCode: 'SEC_SEQUENCE_BLOCKED'`,
  `reasonKeys: ['reason.sequence', <labelKey>]`, `decision.sequence:
  { ruleId, labelKey, labels }`. The layer is **heuristic value-based taint**,
  not a dataflow proof; see README/SPEC.
- **Policy order** is now e-stop → parameters → red lines → **sequence/taint**
  → connection → egress switch → permission → auto-approval rule → risk. A
  sequence block cannot be lifted by an approval, permission, rule or later
  layer, is re-evaluated at `execute`, and e-stop/red lines still win.
  `evaluate` reflects the current taint state without mutating it; `preview`
  is unchanged.
- **Evidence identity** (`src/evidence.ts`, `test/evidence.test.ts`):
  `computeEvidenceId({ action, paramsFingerprint, supplyDigest })` =
  `sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))`,
  plus `EVIDENCE_ID_PATTERN` and `isEvidenceId`. Cross-repo test vector A is
  asserted in the tests.
- **`GuardContext.evidenceId`** and `appendGuardEvent` input `evidenceId`:
  optional, non-empty, trimmed, shape-redacted, at most 128 characters; stored
  on the audit events written for a `call` / `execute` (blocked,
  approval_requested, executed, refusals). `approve` / `deny` take no context,
  so `approval_approved` / `approval_denied` never carry it. An event without
  `evidenceId` hashes **bit-identically to 0.1.0**; when present, `evidenceId`
  is appended to the hashed object (never hashed as `?? ''`).
- **Allow-path executed events now carry `fingerprint`** (the fingerprint of
  the normalized parameters) on both success and failure, so a direct
  `guard.call` allow execution is bound to its parameters just like the
  approval path. The hash format is unchanged (`fingerprint` already
  participated as `fingerprint ?? ''`).
- **Bounded formal verification** (`src/solver.ts`, `src/formal.ts`,
  `test/formal.test.ts`, `npm run formal`): a small finite-domain DNF/domain
  solver (ported/adapted from `agent-contract`'s `formal.py`, Apache-2.0) and
  a bounded model check of the policy chain. `verifyGuardPolicy(options?)`
  reports `{ ok, properties, mutants, witnesses, checkedStates, domain,
  solver, model, scope }`. Eight properties are checked both symbolically
  (DNF abstraction) and exhaustively against the real `authorize` /
  `detectRedline` / `ruleForbiddenReason` / `ruleMatches` over 20 actions ×
  16 parameter representatives × 288 configurations = 92,160 states. Six
  mutants (removed red-line layer, dropped `redline.payment`, removed e-stop,
  removed connection layer, forbidden rule class allowed, removed sequence
  layer) must each yield a concrete witness. **This is bounded model checking
  over a declared finite abstraction, not a general SMT proof.**

### Changed

- `Decision` gains optional `sequence`; `GuardAuditEvent` gains optional
  `evidenceId`; `GuardOptions` gains optional `sequence`; `Guard` exposes the
  configured tracker as `taint`; `PolicyContext` gains optional `sequence`;
  `GuardContext` gains optional `evidenceId`. All existing function
  signatures and the `authorize(actionId, params, ctx)` / `detectRedline(req,
  ctx)` contracts remain compatible.
- `src/index.ts` additionally exports `sequence.ts`, `evidence.ts`,
  `solver.ts` and `formal.ts`.
- Package version `0.2.0`; `npm run formal` script added.
- README, SPEC (new §11.5, §15–§17) and SECURITY updated; CHANGELOG added.
- Test suite: 39 → 71 test cases (new `evidence`, `sequence` and `formal`
  test files, including the CLI-entry and subprocess checks).

### Fixed

- `npm run formal` / `node src/formal.ts` no longer silently prints nothing and
  exits 0 on runtimes without `import.meta.main` (Node 24.0–24.1; `engines`
  allows ≥ 22.18). `isCliEntry(meta, argv1)` now falls back to comparing
  `process.argv[1]` with `import.meta.url` when `import.meta.main` is absent,
  with a `formal.ts` basename match as a last resort for symlinked entry
  paths. Importing `formal.ts` from another entry (test runner, `import()`,
  another script) remains side-effect free; no `node:url` import is added.
  Covered by `isCliEntry` unit tests and a subprocess test that runs the CLI
  and imports the module.
- `src/redlines.ts` header comment now points at SPEC §7 (red lines) instead of
  §6 (auto-approval rules).

### Notes

- Zero runtime dependencies, no network, no filesystem access in library code.
- The formal verifier is offline and deterministic; it reads no files and
  makes no network calls. `import.meta.main` gates its CLI output.
- `0.2.0` remains a preview and is **not** third-party audited.

## 0.1.0 — initial public preview

- Drop-in trust guard for AI tool calls: deny-by-default action catalog,
  fixed-order policy (e-stop → parameters → red lines → connection → egress →
  permission → rule → risk), nine red lines, structured auto-approval rules,
  approval bound to the exact parameter fingerprint, bounded masked preview,
  masked hash-chained audit, and tool-loop adapters.
- 39 test cases, zero dependencies, Node ≥ 22.18 / 24 native TypeScript.
- Extracted/adapted from Omni and its `omni-trust` kernel (Apache-2.0).
