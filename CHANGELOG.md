# Changelog

All notable changes to omni-guard. Versions are **preview** releases; the API
and formats may change before 1.0. This project is not third-party audited.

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
