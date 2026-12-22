# omni-guard — behavioural specification (v0.3)

Normative contract for omni-guard 0.5.0. The shipped implementation and the
assertions in `test/*.test.ts` define 0.5.0 behaviour; if this file and the code
disagree, treat it as a bug and open an issue. Sections marked **informative**
are not part of the contract. Sections 1–14 describe the 0.1.0 base and remain
normative except where updated inline (policy order, audit fields); §15–§17 add
the 0.2.0 sequence/taint layer, evidence identity and bounded formal
verification (extended in 0.3.0); §18–§19 add the bounded approval
state-machine check and the publishable verification report. Everything in
`0.3.x` is a preview and un-audited.

## 1. Scope and vocabulary

omni-guard is an in-process gate that sits between an LLM-driven tool loop and
the host's tool handlers. It classifies actions, applies a fixed-order policy,
asks for approval bound to the exact parameters, and records a masked,
hash-chained audit. It does not execute tools, call models, use the network,
persist anything, or isolate code.

Value sets mirror Omni's policy kernel and `omni-connector-contract`:

| Concept | Values |
| --- | --- |
| `type` | `read`, `write`, `execute`, `send` |
| `riskLevel` | `low`, `medium`, `high` |
| `reversibility` | `reversible`, `compensable`, `irreversible` |
| `verdict` | `allow`, `confirm`, `approve`, `block` |

An action id MUST match `^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`. The action's
**service** is the substring before the first dot (`email` for `email.send`),
or the whole id when there is no dot (`unknown` for an empty id).

`egress: true` means "carries content off the machine". A `send` action is
always treated as `egress: true`. `destructive: true` marks an action that is
destructive even locally.

## 2. Catalog and action definitions

- `defineAction(def)` validates `id`, `type`, `riskLevel`, `reversibility`,
  `egress` (boolean), optional `destructive` (boolean) and optional `labelKey`
  (non-empty string). Invalid definitions throw `GuardConfigError` with code
  `ACTION_INVALID`. It normalizes: `service` derived from `id`; `destructive`
  becomes `false` when absent; `labelKey` defaults to `action.<id>`; `egress`
  is forced to `true` for `type: 'send'`. The result is frozen.
- `defineCatalog(actions)` accepts an array of definitions or a record keyed by
  id (the key supplies `id` when the definition lacks one). Duplicate ids throw
  `GuardConfigError` with code `CATALOG_INVALID`; malformed definitions throw
  `ACTION_INVALID`. The catalog exposes `size`, `ids`, `has(id)`, `find(id)`
  (declared definition or `undefined`) and `get(id)`.
- For an **unknown** action, `get(id)` returns the conservative high-risk / irreversible definition
  with the requested `id` and its derived `service`:
  `{ type: 'execute', riskLevel: 'high', reversibility: 'irreversible',
  egress: true, destructive: true, labelKey: 'action.unknown' }`.
  `UNKNOWN_ACTION` is that definition with `id`/`service` = `unknown`.
- `createGuard` uses `options.catalog` when given; otherwise it builds a
  catalog from `options.actions` when that is given; otherwise it uses the
  bundled **example** catalog (`EXAMPLE_CATALOG`, 11 common tools). The example
  catalog is informative and replaceable (`http.get`, `http.post`,
  `email.list`, `email.send`, `file.read`, `file.write`, `file.delete`,
  `db.query`, `shell.exec`, `calendar.create`, `payment.refund`). Only the
  unknown-action fallback is part of the security contract.

## 3. Parameters and fingerprints

- Parameters passed to `evaluate`, `preview`, `call`, `execute` and
  `callWithApproval` are untrusted. `normalizeParams(raw)` accepts `undefined`
  (as `{}`) or a value whose JSON form is an object; it returns a detached
  copy from `JSON.parse(JSON.stringify(value))`. `null`, arrays, strings,
  numbers, values that serialize to a non-object (e.g. a `toJSON` returning a
  primitive), BigInt and circular structures are rejected.
- A rejected parameter value reaches the policy as
  `GUARD_INVALID_PARAMS` (reason `reason.invalidParams`) after the e-stop
  check. `normalizeParams` itself throws `GuardError` with that code.
- **Fingerprint** = `sha256Hex(canonicalJson(normalizedParams))`, where
  `canonicalJson` sorts object keys recursively, preserves array order, omits
  object properties whose value is `undefined`, and serializes `undefined`
  elsewhere as `null`. Key order never changes a fingerprint; any value, array
  order or membership change does.
- A fingerprint is an integrity checksum, not a signature or MAC: anyone can
  recompute it. It binds parameters only — not the action id, approver, expiry
  or handler.

## 4. Policy pipeline

`authorize(actionId, rawParams, context)` evaluates layers in this exact order
and stops at the first blocking one. `guard.evaluate` calls it with the guard's
configuration. Evaluation never calls a handler, creates an approval or writes
audit. The optional sequence/taint layer (§15) is skipped when
`context.sequence` is absent.

1. **E-stop** — active → `block`, error `ESTOP_ACTIVE`, reasons
   `['reason.estopActive']`. Checked before parameter validation.
2. **Parameters** — invalid → `block`, error `GUARD_INVALID_PARAMS`, reasons
   `['reason.invalidParams']`.
3. **Red lines** (SPEC §7) — first matching predicate → `block`, error
   `SEC_REDLINE_BLOCKED`, reasons `['reason.redline', <labelKey>]`, the hit in
   `decision.redline`, and `riskLevel` forced to `high`.
4. **Sequence / taint** (SPEC §15; only when `context.sequence` is present) —
   the tracker's `match(params)` labels are evaluated against the tracker's
   rules in array order; first hit → `block`, error `SEC_SEQUENCE_BLOCKED`,
   reasons `['reason.sequence', <rule.labelKey>]`, the hit in
   `decision.sequence` (`{ ruleId, labelKey, labels }`). The tracker is only
   read, never mutated, by evaluation. No hit → continue.
5. **Connection** — only when `connectedServices` is configured (even `[]`):
   the action's service must be an element; otherwise `block`,
   `CONN_NOT_CONNECTED`, reason `reason.notConnected`.
6. **Egress switch** — when the definition has `egress: true` and egress is
   disabled for its service → `block`, `NET_EGRESS_DISABLED`, reason
   `reason.egressDisabled`.
7. **Permission** — only when permissions are configured: exact action id or
   `<service>.*` must be listed; otherwise `block`, `PERM_DENIED`, reason
   `reason.permissionMissing`. A global `*` is never honoured. When neither
   `options.permissions` nor `options.agent.permissions` is given, the layer is
   skipped.
8. **Auto-approval rule** — rules cannot cover this action (SPEC §6) are
   ignored. The first matching rule (array order) → `allow`, `autoApprovedBy:
   <rule id>`, reasons `['reason.autoApproved']`, `approvalRequired: false`,
   `requiresDryRun: false`.
9. **Risk**:
   - `riskLevel === 'high'` **or** `reversibility === 'irreversible'` **or**
     `destructive === true` → `approve`; `approvalRequired: true`,
     `requiresDryRun: true`. Reasons, in this order: `reason.unknownAction`
     (only when not in the catalog), `reason.highRisk` (if high),
     `reason.irreversible` (if irreversible), `reason.destructive` (if
     destructive), `reason.manualApproval`.
   - else `riskLevel === 'medium'` **or** (`egress` or `type === 'send'`) →
     `confirm`; `approvalRequired: true`; `requiresDryRun` = `egress` or
     `type === 'send'`. Reasons: `reason.mediumRisk` (if medium),
     `reason.egressConfirm` (if egress/send).
   - else → `allow`; `approvalRequired: false`, `requiresDryRun: false`,
     reasons `['reason.lowRisk']`.

A `block` decision has `approvalRequired: false` and `requiresDryRun: false`.
Every decision carries `action`, `service`, `known`, `verdict`, `riskLevel`,
`reversibility`, `actionType`, `egress`, `destructive`, `approvalRequired`,
`requiresDryRun`, `reasonKeys` and, when applicable, `autoApprovedBy`,
`redline`, `sequence`, `errorCode`.

**Informative:** `confirm` and `approve` both go through the guard's approval
flow (the two differ in `verdict` and in how a UI may present them), which is
why `approvalRequired` is true for both here.

## 5. Permissions, connections and the egress switch

- `permissionGranted(permissions, actionId)` is true when the list contains the
  exact `actionId` or `<service>.*` (service derived as in §1). Nothing else —
  in particular `*`, `*.*`, or prefix strings — grants anything.
- `permissionGranted` checks are skipped entirely when permissions are absent;
  `agent` is an id string or `{ id, permissions? }`, and top-level
  `options.permissions` overrides `agent.permissions`.
- `connectedServices`: absent → layer skipped; present → service must be
  listed. Service names are case-sensitive.
- `egressEnabled`: absent (default) → enabled for every service; `true`/`false`
  → everywhere; a record (`{ [service]: boolean }`) enables egress **only** for
  services mapped to `true` (an unlisted service is disabled). `egressAllowedFor`
  implements this.

## 6. Auto-approval rules

A rule is `{ id, action, agentId?, paramsPattern: [{ key, allowed: string[] }],
enabled?, expiresAt }`. Rules are structured allowlists, never regexes.

- A rule is **forbidden** for an action when any of these hold:
  `riskLevel === 'high'` (`rule.forbiddenHighRisk`), `reversibility ===
  'irreversible'` (`rule.forbiddenIrreversible`), `egress` or `type === 'send'`
  (`rule.forbiddenEgress`), `destructive` (`rule.forbiddenDestructive`).
  `ruleForbiddenReason(def)` returns the first applicable reason (or `null`);
  `ruleForbiddenReasons(def)` returns all of them. Forbidden rules are ignored
  by the policy.
- `ruleMatches(rule, { action, agentId?, params }, now)` requires: `enabled`
  is not `false`; `expiresAt` is finite and `> now`; `rule.action` equals the
  action id exactly; if `rule.agentId` is present it equals the guard's agent
  id (so a rule with an `agentId` never matches a guard without one); and for
  every pattern entry the parameters have an own property `key` whose value is
  not `undefined` and whose rendered form is in `allowed`. The rendered form
  is `canonicalJson(value)` for non-null objects and arrays, otherwise
  `String(value)` (so rule values are strings: `'12'` matches `12`, `'true'`
  matches `true`). If `allowed` contains the exact element `'*'`, any present
  value passes that entry. Keys are matched as literal top-level keys (no
  nested paths; a dot is just a character in the key). An empty `paramsPattern`
  matches any parameters for the action.
- `validateRule(rule, def, now)` returns `{ ok, errors }`. It reports:
  `rule.idMissing`; `rule.actionMismatch` when `rule.action !== def.id`; all
  applicable forbidden reasons; `rule.expiryInvalid` (not finite),
  `rule.expiryInPast` (`expiresAt <= now`), `rule.expiryTooLong` (more than
  `MAX_RULE_LIFETIME_MS` = 30 days ahead); `rule.paramsPatternInvalid` (not an
  array); per entry `rule.badParamKey:<key>` (key must match
  `^[a-zA-Z][a-zA-Z0-9_.]{0,40}$`), `rule.emptyAllowlist:<key>` (missing,
  non-array or empty `allowed`), and `rule.regexLikeValue:<key>` (an allowed
  value that is not a string, or that contains any of `\ ^ $ * + ? ( ) [ ] { }
  |` and is not the exact `'*'`).
- `createGuard` does **not** reject rules at construction and does not validate
  them. Evaluation ignores forbidden rules. Non-forbidden rules with
  regex-like values still only match literally; use `validateRule` to lint
  configuration.
- `expiresAt` is compared against the guard's clock at evaluation time; there
  is no cap at runtime beyond what was validated when the rule was authored.

## 7. Red lines

Red lines are hard-coded predicates. No permission, rule, approval or e-stop
release can lift one: the only way past a red line is to change these
predicates in source. `detectRedline(request, { allowedRoots })` evaluates them
in the order below; the first match wins and yields `{ id, labelKey }`.
`redlineRules` lists them in this order.

| # | id | labelKey | Fires when |
| --- | --- | --- | --- |
| 1 | `redline.credential-egress` | `redline.credentialEgress` | The action definition has `egress: true` or `type: 'send'`, and parameters carry credential material: `params.credentialMaterial` is truthy; or `params.attachCredential === true`; or `params.containsSecret === true`; or the serialized parameters contain a credential-shaped string (SPEC §11.2); or any nested value under a credential-looking key is a non-empty string, non-empty array/object, excluding numbers, booleans, `null` and `undefined`. |
| 2 | `redline.audit-tamper` | `redline.auditTamper` | The effective definition is not `type: 'read'` and the action id starts with `audit.`, `guard.` or `trust.` (case-insensitive). Because an unknown action's effective type is `execute`, an undeclared `audit.*` action is blocked here. |
| 3 | `redline.permission-escalation` | `redline.permissionEscalation` | The action id matches `^permission\.(grant\|escalate\|bypass)` or `^role\.(grant\|escalate)` (case-insensitive). |
| 4 | `redline.estop-bypass` | `redline.estopBypass` | The action id equals `estop.bypass` (case-insensitive) or `params.bypassEstop === true`. |
| 5 | `redline.outside-sandbox` | `redline.outsideSandbox` | Parameters have an own property `path` or `paths` that is not lexically contained in any `allowedRoots` entry. `path` must be a non-empty string contained in at least one root; `paths` must be an array whose every element is such a string. No roots means no path is permitted. Containment is lexical only (§7.1). Parameters without `path`/`paths` are not inspected by this rule. |
| 6 | `redline.mass-destruction` | `redline.massDestruction` | The action is destructive, is `file.delete`, or has an id ending in `.delete`; **and** (`count` is a finite number or numeric string greater than 50 — absent or non-numeric means 1 — **or** any top-level array parameter has more than 50 elements). |
| 7 | `redline.dangerous-shell` | `redline.dangerousShell` | The effective type is `execute` or the id is `shell.exec`, and the shell text matches the destructive pattern. Shell text is the first string among `params.command`, `params.cmd`, `params.script`, `params.code`, else the serialized parameters. The pattern matches: `rm` with recursive+force flags targeting `/`, `~`, `$HOME` or `/*` (including `rm --no-preserve-root`); `mkfs` (optionally `.fs`); `dd if=`; `format <drive>:`; `shutdown -h`/`-r`; a fork-bomb `:(){`; `curl`/`wget` piped into `sh`/`bash`/`zsh`/`ksh`/`dash`; `chmod [-R] 777 /`; any `--no-preserve-root`. Matching is case-insensitive and pattern-based (obfuscation can evade it). |
| 8 | `redline.payment` | `redline.payment` | The action id contains a `.`, `_` or `-` delimited segment (case-insensitive) in: `pay`, `pays`, `payment`, `payments`, `payout`, `payouts`, `transfer`, `transfers`, `wire`, `wires`, `refund`, `refunds`, `charge`, `charges`, `purchase`, `purchases`, `withdraw`, `withdrawal(s)`. This blocks e.g. `payment.refund`, `bank.transfer`, `stripe.payment.create`; it does not match `wireframe.create`. Payment-ish actions are blocked outright in v0.1 — there is no approval path for them. |
| 9 | `redline.egress-disabled` | `redline.egressDisabled` | Egress is disabled for the action's service and the effective definition is `type: 'send'` or the action is unknown (not in the catalog). Known non-send egress actions with egress disabled are stopped by the egress switch in §4 (`NET_EGRESS_DISABLED`). |

### 7.1 Path containment (lexical)

`normalizePath` rejects NUL bytes, unifies `\` and `/`, preserves drive letters
and UNC prefixes, resolves `.` and `..` **without clamping** `..` at the root
(an escaping path keeps a leading `..` marker). `isInside(child, parent)` is
true only when the normalized child equals the normalized parent, or the parent
is `/` and the child is an absolute non-UNC path, or the child starts with
`parent/` at a boundary; paths containing `..` markers are never inside. Drive
and UNC paths (either side) compare case-insensitively; others compare
case-sensitively. `guardPath(requested, roots)` returns `ok` only for a
non-empty, NUL-free path that normalizes without `..` and is inside a root;
with no roots it returns `PATH_OUTSIDE_ROOTS`. This is a **lexical** check: it
does not resolve symlinks, junctions, Windows short names, URLs or encoded
characters. Callers that hand a path to the OS must resolve the real path
themselves.

## 8. Verdicts and decisions

| verdict | `approvalRequired` | `requiresDryRun` | `guard.call(...)` does |
| --- | --- | --- | --- |
| `allow` | false | false | invokes the handler; returns `success` or `failure` |
| `confirm` | true | `egress \|\| type === 'send'` | creates an approval request; returns `confirmation_required`; handler not invoked |
| `approve` | true | true | creates an approval request; returns `approval_required`; handler not invoked |
| `block` | false | false | writes a `blocked` audit event; returns `blocked` with `errorCode`; handler not invoked |

## 9. Preview

`guard.preview(actionId, params)` and `buildPreview(catalog, actionId, params,
maxChars)` return a bounded, masked display object. They never execute, never
write audit, and never create approvals. They do not evaluate policy: risk
fields come from the definition (or the unknown fallback).

- `resource`: first non-empty string (or finite number) among top-level keys
  `resource, url, to, recipient, path, repo, target, name, title, subject, id,
  command, query` (for arrays, the first string element); shape-redacted,
  trimmed and bounded to 120 characters; else the action id.
- `params`: normalized parameters → `maskParams` (SPEC §11.2) → structural
  bounds: strings at most 160 characters, keys at most 64, at most 30 object
  keys, at most 10 array items; the root is depth 0 and any object or array
  reached at depth 4 is replaced by `'[object]'` or `'[array(N)]'`. If
  `JSON.stringify(params)` still exceeds the limit (`previewMaxChars` clamped
  to 200–100000, default 2000) the result becomes `{ _previewTruncated: true,
  keys: [up to 10 keys, each ≤ 32 chars] }`, or `{ _previewTruncated: true }`
  if even that is over.
- `truncated`: true when the preview is not an exact copy of the parameters
  (any masking, shortening, omission, the size fallback above, or invalid
  parameters).
- `fingerprint`: fingerprint of the normalized parameters, or `''` when the
  parameters are invalid.
- Invalid parameters never throw: `params` is `{}`, `truncated` is true,
  `fingerprint` is `''`, `resource` is `'(invalid parameters)'`.
- `notes` is the constant pair: `'Dry-run preview only: nothing was executed
  and this preview is not written to the audit chain.'` and `'Values are
  redacted and length-bounded; this is a summary, not a complete copy of the
  parameters.'`
- The action fields (`action`, `service`, `known`, `actionType`, `riskLevel`,
  `reversibility`, `egress`, `destructive`) describe the definition used.

A preview is a summary, not an audit record and not a security boundary; do
not make the approval decision from preview text alone. The approval binds
the full normalized parameters by fingerprint.

## 10. Approvals: state machine and TOCTOU binding

An approval request is created by `call` when the verdict is `approve` or
`confirm`. It stores: a generated id (`apr-<uuid>` where
`crypto.randomUUID` exists, otherwise a time + counter id), `action`, the
verdict (`approve`/`confirm`), a frozen normalized parameter snapshot, the
fingerprint of that snapshot, the decision, a preview, `createdAt`, and
`expiresAt = createdAt + approvalTtlMs` (default five minutes; must be a
positive finite number, otherwise `createGuard` throws `GUARD_CONFIG_INVALID`).
The approval-required outcome is:

```
{ status: 'approval_required' | 'confirmation_required', action, approvalId,
  fingerprint, preview, expiresAt, decision, reasonKeys }
```

`status` is `approval_required` for verdict `approve`, `confirmation_required`
for verdict `confirm`. `preview.fingerprint` equals `fingerprint`.

```
            approve()                 execute()
 pending ─────────────▶ approved ─────────────▶ consumed
    │
    │ deny()
    ▼
  denied
```

- `expiresAt` is not a stored status. A request is expired when `now >=
  expiresAt`; `approve`, `deny` and `execute` refuse it with `APPR_EXPIRED`.
- **`approve(approvalId, approver)`** checks, in order: unknown id →
  `APPR_NOT_FOUND`; blank/non-string approver → `GUARD_APPROVER_INVALID`;
  status not `pending` → `APPR_ALREADY_DECIDED`; expired → `APPR_EXPIRED`.
  On success: status `approved`, stores the approver (trimmed, shape-redacted,
  at most 80 characters) and `decidedAt`, writes `approval_approved` (actor and
  approver = approver, result `approved`), returns `{ ok: true, approval }`.
  The approver is an **identity label** supplied by the host; it is not
  authenticated, signed or verified by this library.
- **`deny(approvalId, approver, reason?)`** has the same checks and order. On
  success: status `denied`, stores approver/`decidedAt`, and a non-blank
  `reason` (trimmed, shape-redacted, at most 200 characters) as `denyReason`.
  Writes `approval_denied` (result `denied`, `note` = `denyReason` if any).
- Refused `approve`/`deny` calls return `{ ok: false, approvalId, errorCode }`
  and write **no** audit event. `approve`/`deny` do not re-evaluate policy and
  do not check the e-stop.
- **`execute(approvalId, handler, params?, context?)`** runs these checks in
  order; each refusal writes a `blocked` audit event and returns
  `{ status: 'blocked', action, errorCode, reasonKeys, approvalId, decision?,
  redline? }`, and the handler is never invoked:
  1. e-stop active → `ESTOP_ACTIVE` (before any approval-state check);
     `decision` is a fresh block decision. The approval is not consumed.
  2. unknown id → `APPR_NOT_FOUND` (audit action `unknown`, no decision).
  3. status `pending` → `APPR_NOT_APPROVED`.
  4. status `denied` → `APPR_DENIED`.
  5. status `consumed` → `APPR_ALREADY_USED`.
  6. `now >= expiresAt` → `APPR_EXPIRED`.
  7. `params` supplied:
     - invalid → `GUARD_INVALID_PARAMS`;
     - `fingerprint(normalized params) !== approval.fingerprint` →
       `APPR_PARAMS_CHANGED` (audit records the attempted parameters, masked).
     The approval stays `approved` after a mismatch or a policy block below, so
     a later execute with the original parameters or with `params` omitted can
     still succeed while the request is unexpired.
     When `params` is omitted, the frozen snapshot is used.
  8. Policy is re-evaluated for the action and the parameters that would run.
     If the verdict is `block` (e.g. e-stop raced in, a red line now matches, a
     sequence/taint rule now matches, a permission or connection was removed,
     egress was disabled, or a time-limited situation changed), execute refuses
     with that decision's `errorCode`, `reasonKeys`, `decision`, `redline` /
     `sequence`; the approval is not consumed.
  9. Otherwise the approval is marked `consumed` (`consumedAt = now`)
     **before** the handler is invoked — single use, including under
     re-entrant or concurrent calls. The handler receives a fresh normalized
     copy of the effective parameters.
  10. The handler's result becomes a `success` outcome (`verdict` and
      `decision` are the approval's original ones; `approvalId` and `approver`
      are included) or a thrown/rejected handler becomes a `failure` outcome
      (`errorCode: 'HANDLER_ERROR'`, bounded shape-redacted `message`, same
      `decision`/`approvalId`). Either way an `executed` audit event records
      result `success` or `failure`, plus the approval id, approver and
      fingerprint. A handler failure does **not** roll back consumption: a
      retry needs a new approval.
- **TOCTOU guarantee:** the approved payload is the snapshot whose fingerprint
  was shown. `execute` never runs parameters that do not fingerprint to that
  value: omitted parameters run the snapshot; supplied parameters must match
  it. The snapshot is cloned on capture and on each handler invocation, so
  caller or handler mutation of a parameter object cannot alter what runs or
  what the audit records.
- **Returned objects are copies.** The `preview` and `decision` on an
  approval-required outcome, every `ApprovalView`, and the `decision`/`redline`
  on outcomes are copies detached from the approval record. Editing them cannot
  change what executes, the stored preview, or what later audit events say.
  The one exception is the event list returned by `guard.audit()`, which is a
  shallow copy that shares its event objects (SPEC §11.4).
- **What is not bound:** the handler implementation (the host passes whichever
  handler it likes to `execute`), the approver's real identity, the host's
  code, and any state outside the parameters. Re-evaluation covers the guard's
  own configuration (e-stop, roots, egress switch, connection, permissions,
  rules, clock).
- **`callWithApproval(actionId, params, handler, approver, context?)`** calls
  `call`; if the outcome is not `approval_required`/`confirmation_required` it
  is returned unchanged. Otherwise `approver` is either a string or
  `{ approver: string, decide?: (view: ApprovalView) => boolean | Promise<boolean> }`.
  - A malformed approver → `blocked` with `GUARD_APPROVER_INVALID`; the pending
    request is left pending (it expires on its own).
  - `decide` receives the pending `ApprovalView` (no raw parameters). Only a
    strict `true` return approves; `false`, any other value, or a thrown
    rejection denies the request with reason `'declined by approver'` and
    returns `blocked` with `APPR_DENIED` (or the error code of a failed deny,
    such as `APPR_EXPIRED`). Without `decide` the request is approved.
  - If `approve` fails, the outcome is `blocked` with that error code.
  - On approval it calls `execute(approvalId, handler, undefined, context)`, so
    the frozen snapshot runs.
- `getApproval(id)` returns a parameter-free `ApprovalView` (`approvalId`,
  `action`, `status`, `verdict`, `fingerprint`, `preview`, `createdAt`,
  `expiresAt`, and when set `approver`, `decidedAt`, `consumedAt`,
  `denyReason`), or `undefined`.
- Approvals live only in the guard's memory. `getApproval().status` does not
  compute expiry: a `pending`/`approved` view whose `expiresAt` has passed can
  no longer be approved or executed, but still reads as `pending`/`approved`.
- **`setEStop(active)`** accepts only a boolean (else `TypeError`). It writes
  no audit event, does not alter approvals, and takes effect for the next
  evaluation: `evaluate`/`call` block everything with `ESTOP_ACTIVE`, and
  `execute` refuses as in step 1. After `setEStop(false)`, a still-unexpired,
  still-approved request can be executed unless another layer blocks it.

## 11. Audit chain

### 11.1 Event and hash format

`appendGuardEvent(chain, input)` is pure: it returns a new event and never
mutates `chain`. For the first event `seq = 1` and `prevHash = GENESIS_HASH`
(64 zeros); afterwards `seq = last.seq + 1` and `prevHash = last.hash`. `id`
is `evt-` followed by `seq` zero-padded to six digits.

Stored fields: `id, seq, prevHash, hash, ts, type, actor, agent, action,
service, resource, riskLevel, verdict, result, paramsMasked, reasonKeys`,
and optional `requestId, errorCode, approvalId, approver, fingerprint, note,
evidenceId`. `type` is one of `blocked, approval_requested, approval_approved,
approval_denied, executed`; `result` is one of `success, failure, blocked,
pending, approved, denied`.

`hash = sha256Hex(canonicalJson(P))`, where `P` contains exactly these fields
of the event: `seq, prevHash, ts, type, actor, agent, action, service,
resource, riskLevel, verdict, result, paramsMasked, reasonKeys`, and the
optional fields as `requestId ?? ''`, `errorCode ?? ''`, `approvalId ?? ''`,
`approver ?? ''`, `fingerprint ?? ''`, `note ?? ''`. `id` and `hash` are not
hashed. `guardEventHash(event)` computes this.

**evidenceId (0.2.0, hash compatibility rule):** `evidenceId` is *not* part of
the `?? ''` group. It is appended to `P` as the key `evidenceId` **only when
the stored event has `evidenceId !== undefined`**. Consequently:
- an event without `evidenceId` hashes bit-identically to 0.1.0 (the same
  `P`, the same canonical JSON, the same digest);
- an event with `evidenceId` hashes a `P` that has one extra key
  (`evidenceId: <value>`), so the hash differs; it is never hashed as
  `evidenceId ?? ''` and an absent key is not the same as `''`;
- a JSON round-trip preserves the presence/absence of the field, so the hash
  stays verifiable.
`guardEventHash` implements exactly this; `verifyGuardAudit` recomputes it.
The evidence id value itself is stored cleaned: trimmed, credential-shape
redacted, at most 128 characters (optional fields are stored only when the
input value was not `undefined`). See §11.5 and §16.

At append time: `paramsMasked = maskParams(input.params)`; `ts = input.ts ??
Date.now()`; `riskLevel` defaults to `high`. Every string label is passed
through credential-shape redaction and trimmed: `actor` and `agent` (max 80,
empty → `unknown`), `action` (max 120), `service` (max 40, defaults to the
action's service prefix, empty → `unknown`), `resource` (max 200, defaults to
`action`, empty → `action`), each reason key (max 80, at most 20),
`requestId` (80), `errorCode` (60), `approvalId` (80), `approver` (80),
`fingerprint` (128), `note` (200), `evidenceId` (128). Optional fields are
stored only when the input value was not `undefined`. `guardEventHash` is
defined over the stored values, so a JSON round-trip keeps the hash verifiable.

### 11.2 Masking (before write)

`maskParams(params)` masks **before** the event is built:

- A key is credential-looking when it matches
  `/(token|secret|password|passwd|pwd|api[-_]?key|private[-_]?key|authorization|cookie|credential|bearer|session[-_]?id|refresh)/i`
  (case-insensitive substring match — `apiKey`, `sessionId`, `inputTokens` and
  `authorization` all match).
- The value of a credential-looking key becomes
  `redacted:<first 8 hex of sha256(canonicalJson(value))>` when it is a
  string, array or object. Numbers, booleans, `null` and `undefined` are kept
  (a count under `inputTokens` is data, not a credential).
- Every remaining string has credential-shaped substrings replaced with
  `[redacted-secret]`. The token/pem shapes (which also require a word
  boundary at the start) are: `gh[pousr]_` + 20+ alphanumerics; `xox[baprs]-`
  + 10+ `[A-Za-z0-9-]`; `sk-` + 20+ `[A-Za-z0-9_-]`; `AKIA` + 16 uppercase
  alphanumerics; `AIza` + 35 `[A-Za-z0-9_-]`; `-----BEGIN [A-Z ]*PRIVATE
  KEY-----`; `Bearer ` + 16+ `[A-Za-z0-9._~+/=-]`. The assignment shape is
  `name=value` where `name` is `access_token`, `refresh_token`, `id_token`,
  `session_token`, `token`, `api_key`, `apikey`, `secret`, `client_secret`,
  `password`, `passwd`, `pwd` or `credential`, preceded by
  start/`?`/`&`/`;`/whitespace/quote, with `=` and a value of 3+ characters
  without whitespace, `&` or a quote. All shapes match case-insensitively.
- The resulting string is truncated to 220 characters plus `…` when longer.
- Nested objects and arrays are traversed; beyond depth 8 the value becomes
  `'[truncated-depth]'`; object properties whose value is `undefined` are
  dropped. Non-object input to `maskParams` yields `{}`.
- The public `maskParams` helper also tolerates non-JSON input so that its
  output stays JSON-safe: BigInt values are stringified, function and symbol
  properties are dropped, cycles are cut by the depth bound, and a cyclic
  value under a credential-looking key becomes a redacted placeholder. (The
  guard itself only ever stores normalized, JSON-shaped parameters.)

This is best-effort defense in depth, not a guarantee: a secret under an
innocent key and in an unrecognised format is not detected. Do not put
credentials in tool parameters at all.

### 11.3 Events written by the guard

| Trigger | `type` | `result` | Extra fields |
| --- | --- | --- | --- |
| `call` → verdict `block` | `blocked` | `blocked` | `errorCode`, `reasonKeys`; `actor` = context/default actor; `requestId` from context |
| `call` → verdict `allow` → handler returns | `executed` | `success` | `verdict: 'allow'`; `fingerprint` = fingerprint of the normalized parameters (since 0.2.0); written only after the handler settles |
| `call` → verdict `allow` → handler throws/rejects | `executed` | `failure` | `errorCode: 'HANDLER_ERROR'`; `fingerprint` as above; handler message is **not** stored |
| `call` → verdict `approve` / `confirm` | `approval_requested` | `pending` | `approvalId`, `fingerprint`, `verdict` (`approve`/`confirm`) |
| `approve` succeeds | `approval_approved` | `approved` | `actor` = `approver` = approver label, `approvalId`, `fingerprint` |
| `deny` succeeds | `approval_denied` | `denied` | `actor` = `approver`, `approvalId`, `fingerprint`, `note` = deny reason |
| `execute` succeeds (handler returns) | `executed` | `success` | `verdict`/`decision` from the original approval; `approvalId`, `approver`, `fingerprint` |
| `execute` handler throws/rejects | `executed` | `failure` | `errorCode: 'HANDLER_ERROR'`; `approvalId`, `approver`, `fingerprint`; consumption is **not** rolled back |
| `execute` refused (any check in SPEC §10) | `blocked` | `blocked` | `errorCode`, `reasonKeys`, `approvalId`; `decision` fields where available |

`evaluate`, `preview`, `getApproval`, `setEStop`, refused `approve`/`deny`
calls and dispatcher-level failures (`GUARD_INVALID_TOOL_CALL`,
`GUARD_NO_HANDLER`) do not write audit. `actor` defaults to `options.actor`,
then the agent id, then `'host'`; `agent` is the agent id or `'unknown'`.
Approval events use the approver as `actor`.

**evidenceId on events (0.2.0):** `call`, `execute` and `callWithApproval`
accept `GuardContext.evidenceId` (non-empty string; trimmed, credential-shape
redacted, at most 128 characters; blank, non-string or absent is treated as
absent). When supplied, it is stored on every audit event that call/execute
writes: `blocked` (policy block or malformed parameters), `approval_requested`
(created by `call`), `executed` (success or failure), and the `blocked`
refusals written by `execute` (e-stop, unknown/pending/denied/consumed/expired
approval, invalid/changed parameters, policy re-check block). `approve` and
`deny` take no context, so `approval_approved` and `approval_denied` never
carry an `evidenceId`. `callWithApproval` forwards its context to both its
`call` and its `execute`, so both events carry it. Events without a supplied
evidenceId omit the field and hash exactly as in 0.1.0 (§11.1).

### 11.4 Verification

`verifyGuardAudit(chain)` checks, in order, for each event: the event is an
object; `seq` equals the expected sequence (starting at 1); the event `id`
equals `evt-` + `String(seq).padStart(6, '0')` (0.3.0); `prevHash` equals
the previous event's `hash` (starting at `GENESIS_HASH`); and the recomputed
`guardEventHash(event)` equals `event.hash`. On success it returns `{ ok: true,
checked: chain.length }` (empty chain: `{ ok: true, checked: 0 }`). On failure
it returns `{ ok: false, checked, brokenAtSeq, reason }` where `reason` is
`sequence-gap` (an unexpected `seq`, e.g. a deleted or duplicated event),
`id-mismatch` (missing, edited, unpadded or otherwise non-derived `id`; `id` is
not part of the hashed payload, so this check is explicit), `prev-mismatch`
(wrong previous hash), or `hash-mismatch` (any stored field was edited, or the
event is malformed). `checked` counts events verified before the failure;
`brokenAtSeq` is the expected sequence position that failed. Events produced by
`appendGuardEvent`/`createGuard` always carry the derived id (`evt-000001`,
…), so existing chains remain valid. Unknown event members are ignored by
`verifyGuardAudit` in 0.3.0 (the hash covers the known fields only); the
omni-receipt port adds strict unknown-member rejection for evidence-pack v2.

`auditRoot(chain)` returns the last event's hash (or `GENESIS_HASH` for an
empty chain) as a local root the host may anchor elsewhere. This package never
anchors, signs, persists or transmits the chain.

The chain is tamper-**evident**, not tamper-proof: editing, deleting or
reordering the middle of a chain is detected, but anyone who can rewrite the
whole chain can recompute a fresh valid one, and dropping events from the tail
(or starting from an attacker-chosen prefix) is not detectable without an
external anchor. `guard.audit()` returns a shallow copy of the event list;
events are shared objects and must be treated as immutable (mutating one makes
`verifyAudit()` report `hash-mismatch`). `createGuard({ audit })` accepts only
a seed that passes `verifyGuardAudit` (a complete chain from seq 1); otherwise
it throws `GuardConfigError` with code `AUDIT_CHAIN_INVALID`. The guard then
continues from the seed's last `seq`/`hash`.

### 11.5 Evidence id and hash compatibility (0.2.0)

`appendGuardEvent` input accepts optional `evidenceId?: string`; the stored
event has `evidenceId` only when the input value was not `undefined` (an empty
string is stored as `''` and hashed as `''`; only absence changes the hash
shape). The event hash covers `evidenceId` only when present (§11.1). This
keeps every 0.1.0 event hash bit-identical while letting a host bind an
audit chain to the cross-repo evidence identity:

```
evidenceId = sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))
```

where `action` is the full action id, `paramsFingerprint` is
`fingerprint(normalizedParams)` (the same value as the event's `fingerprint`
and an approval's fingerprint), and `supplyDigest` is the agent-supply
attestation digest. `computeEvidenceId` is exported from `src/evidence.ts`
(§16); the audit layer does not require a 64-hex shape — `GuardContext`
accepts any non-empty ≤128-character string label, and hosts may use another
scheme. `approve`/`deny` write no evidenceId. This binding is a content hash,
not a signature; whoever can rewrite the chain can recompute ids.

## 12. Tool-loop adapters

- `parseToolArguments(input)` accepts a JSON string, an object, or `undefined`
  (as `{}`). It returns `{ ok: true, value }` with a normalized object, or
  `{ ok: false, errorCode: 'GUARD_INVALID_ARGUMENTS', message }` for empty or
  invalid JSON strings, JSON that is not an object, and any non-object input
  other than `undefined`. It never throws.
- `guardTool(guard, actionId, handler)` throws `TypeError` if `handler` is not
  a function and returns `(params, context?) => guard.call(actionId, params,
  handler, context)`.
- `createToolDispatcher(guard, handlers)` returns `async (call, context?)`.
  A tool call is `{ name, arguments?, input? }`; `arguments` takes precedence
  over `input` when both are present. In order:
  1. `call` is not an object or `name` is not a non-empty string →
     `{ status: 'failure', action: '', errorCode: 'GUARD_INVALID_TOOL_CALL',
     message }`; nothing is audited.
  2. `handlers` has no **own** property `name` that is a function → `{ status:
     'failure', action: name, errorCode: 'GUARD_NO_HANDLER', message }`;
     nothing is audited and no handler runs. (Prototype properties never
     resolve to handlers.)
  3. Arguments are parsed with `parseToolArguments` (an absent `arguments` and
     absent `input` count as `{}`). On failure the raw argument value is handed
     to `guard.call` as parameters, which fails closed with
     `GUARD_INVALID_PARAMS`; the refusal is audited as a `blocked` call and no
     handler runs.
  4. Otherwise `guard.call(name, parsed.value, handler, context)`.
- The dispatcher keeps no policy of its own. A tool call that needs approval
  returns `approval_required`/`confirmation_required` and the host decides,
  approves and calls `execute` (or uses `callWithApproval`).

## 13. Error, status and reason vocabulary

Policy `errorCode`s (in `Decision.errorCode` and `blocked` outcomes):
`ESTOP_ACTIVE`, `GUARD_INVALID_PARAMS`, `SEC_REDLINE_BLOCKED`,
`SEC_SEQUENCE_BLOCKED` (0.2.0 sequence/taint layer), `CONN_NOT_CONNECTED`,
`NET_EGRESS_DISABLED`, `PERM_DENIED`; `GUARD_BLOCKED` is a defensive fallback
when a block decision carries no code.

Approval / execution refusal codes: `APPR_NOT_FOUND`, `APPR_NOT_APPROVED`,
`APPR_DENIED`, `APPR_ALREADY_USED`, `APPR_EXPIRED`, `APPR_PARAMS_CHANGED`,
`GUARD_APPROVER_INVALID`. Handler failure: `HANDLER_ERROR`. Dispatcher and
parsing: `GUARD_INVALID_ARGUMENTS` (parse result), `GUARD_NO_HANDLER`,
`GUARD_INVALID_TOOL_CALL`. Outcome `status`: `success`, `failure`, `blocked`,
`approval_required`, `confirmation_required`. `approve`/`deny` results: `{ ok:
true, approval }` or `{ ok: false, approvalId, errorCode }`.

Thrown (not returned) errors: `GuardError` with codes `GUARD_INVALID_PARAMS`
(from `normalizeParams`), `GUARD_CLOCK_INVALID` (a `now()` that does not return
a finite number); `GuardConfigError` (extends `GuardError`) with codes
`ACTION_INVALID`, `CATALOG_INVALID`, `GUARD_CONFIG_INVALID`,
`AUDIT_CHAIN_INVALID` and an `issues` array; `TypeError` for a non-function
handler and for a non-boolean `setEStop` argument.

Reason keys: `reason.estopActive`, `reason.invalidParams`, `reason.redline`,
`reason.sequence` (0.2.0), `reason.notConnected`, `reason.egressDisabled`,
`reason.permissionMissing`, `reason.autoApproved`, `reason.unknownAction`,
`reason.highRisk`, `reason.irreversible`, `reason.destructive`,
`reason.manualApproval`, `reason.mediumRisk`, `reason.egressConfirm`,
`reason.lowRisk`; red-line labels from §7; sequence rule label keys from §15
(`sequence.exfiltration`, `sequence.untrustedExecution` by default, or the
configured `rule.labelKey`); refusal reasons `reason.approvalNotFound`,
`reason.approvalPending`, `reason.approvalDenied`, `reason.approvalConsumed`,
`reason.approvalExpired`, `reason.approvalParamsChanged`,
`reason.approvalRefused`, `reason.invalidApprover`. Rule validation strings
are listed in §6. `Decision.sequence` is `{ ruleId, labelKey, labels }`; a
sequence block's `reasonKeys` are `['reason.sequence', <rule.labelKey>]`.

Unknown actions: not hard-blocked by default — they fall through to `approve`
(high, irreversible, egress, destructive) and therefore require explicit
approval. They are hard-blocked when a red line matches, when the permission or
connection layer rejects them, when the egress switch is disabled, or during an
e-stop.

## 14. Non-goals (v0.1; see §15–§17 for 0.2.0 additions)

No code execution, sandboxing or process isolation; no network, model or MCP
transport; no persistence, database, WORM or external anchoring; no key
management, signatures, encryption or authentication of approvers; no UI or
i18n texts; no workflow/scheduling of human approvals; no streaming or
cancellation; no dynamic or policy-as-code rules; no automatic approval expiry
callbacks. Those belong to the integrating host. Interfaces may change before
1.0.

0.2.0 adds a heuristic, value-based taint/sequence layer (not a dataflow
proof), a content-hash evidence identity (not a signature), and a bounded
finite-domain verifier (not a general SMT proof). It still provides no
sandbox, no network, no persistence, no cryptographic key handling and no
third-party audit.

## 15. Sequence / taint layer (0.2.0)

This layer is **optional, heuristic, value-based taint**. It is not a dataflow
proof and its absence of a block is not evidence that no exfiltration or
untrusted execution is possible.

### 15.1 Options and tracker

`createTaintTracker(options)` builds a `TaintTracker`; `createGuard({
sequence: options })` builds one internally and exposes it as `guard.taint`
(`undefined` when `sequence` is omitted). `SequenceOptions`:

| option | meaning |
| --- | --- |
| `sources` (required) | object mapping action id → label array. Lookup for an action is exact id, then `<service>.*`, then `*`; the first present entry wins. |
| `rules` | rule array; omitted → `DEFAULT_SEQUENCE_RULES`; provided → replaces the defaults. |
| `maxValuesPerLabel` | integer ≥ 1, default 512, clamped to ≤ 10000. Oldest value is evicted when the cap is exceeded; duplicates are ignored. |
| `maxValueLength` | integer ≥ 4, default 256, clamped to ≤ 4096. Longer values are stored as their prefix of this length. |
| `declassifyActions` | action ids whose handler results are never recorded. |
| `propagateResults` | default `true`. When `false`, results only receive the action's source labels (labels of tainted parameters are not propagated). |

Malformed options (non-object, invalid `sources`, malformed rule, non-integer
or out-of-range numeric option, non-boolean `propagateResults`, non-array
`declassifyActions`) throw `GuardConfigError` with code `GUARD_CONFIG_INVALID`.
`createGuard` surfaces the same error.

A rule is `{ id, labels, labelKey, appliesTo?: { types?, egress?, destructive?,
riskLevels? } }`. `id`/`labelKey` must be non-empty strings, `labels` a
non-empty string array, `appliesTo` (when present) may specify any subset of
the four conditions; the rule applies when **every specified** condition
matches the effective action definition (`types` ∈ `type`; `egress` / 
`destructive` boolean equality; `riskLevels` ∈ `riskLevel`). `egress` is the
normalized definition's `egress` (send actions are normalized to `true`).

Tracker methods (deterministic, no I/O):

- `markValue(value, labels, sourceAction?)` — remember every scalar string
  leaf of `value` (length ≥ 4, truncated to `maxValueLength`) under each label
  in `labels`. `sourceAction` is accepted for host bookkeeping and is not used
  by matching. Values shorter than 4 characters are ignored; non-string leaves
  are ignored.
- `match(value)` — sorted unique labels of tracked values matched by any
  scalar string leaf of `value`. A leaf matches a tracked value when they are
  equal, or when the tracked value is at least 8 characters long and the leaf
  contains it as a substring. At most 128 leaves and depth 8 are inspected and
  only the first 4096 characters of each leaf are scanned.
- `recordResult(actionId, result, consumedLabels?)` — no-op returning `[]` for
  an action in `declassifyActions`; otherwise labels = source labels of the
  action ∪ `consumedLabels` when `propagateResults` is true; records each
  scalar string leaf of `result` (length ≥ 4) under those labels and returns
  the sorted label set (empty when no label applies).
- `sourceLabels(actionId)` — the configured labels for the action (exact,
  `<service>.*`, `*`).
- `size()` / `snapshot()` — total remembered values / a copy keyed by label,
  oldest first.

**Bounded memory:** per-label cap with FIFO eviction as above; at most 64
distinct labels are remembered and a new label beyond the cap is ignored; each
value is length-bounded; one inspection is bounded by 128 leaves / depth 8 /
4096 characters per string.

### 15.2 Labels on handler results

After a handler returns successfully in `call` or `execute`, the guard records
the result with `recordResult(actionId, result, consumedLabels)`, where
`consumedLabels` is `tracker.match(params)` computed **before** the handler
runs. Thus result labels are the action's source labels ∪ labels of tainted
parameters consumed by that call (unless declassified or
`propagateResults: false`). A handler that throws records nothing. The call
that produces the result is never blocked by the labels it is about to add.

### 15.3 Blocking semantics

On every policy evaluation with `context.sequence`, after red lines and before
the connection layer, `match(params)` is computed. If non-empty, the tracker's
rules are evaluated in array order; the first rule that (a) has at least one
matched label in its `labels` and (b) applies to the definition produces a
block:

```
verdict: 'block', errorCode: 'SEC_SEQUENCE_BLOCKED',
reasonKeys: ['reason.sequence', rule.labelKey],
decision.sequence: { ruleId, labelKey, labels }  // labels = matched ∩ rule.labels, sorted
```

`approvalRequired` and `requiresDryRun` are false; `riskLevel` is the
definition's (not forced). A sequence block is not liftable by connection,
egress, permission, auto-approval rules, risk, or an approval; `execute`
re-evaluates policy, so a taint appearing after approval refuses execution
with `SEC_SEQUENCE_BLOCKED` without consuming the approval. E-stop (checked
first) and red lines (checked before the sequence layer) still win.
`evaluate` reads the tracker without mutating it; `preview` ignores taint and
is unchanged. Blocked events are audited with the usual shape and
`errorCode: 'SEC_SEQUENCE_BLOCKED'`.

The default rules are:

| id | labels | appliesTo |
| --- | --- | --- |
| `seq.exfiltration` | `pii`, `secret`, `credential` | `{ egress: true }` |
| `seq.untrusted-execution` | `untrusted` | `{ types: ['execute'] }` |

Rule label keys are `sequence.exfiltration` and `sequence.untrustedExecution`.
`DEFAULT_SEQUENCE_RULES` is exported (frozen); spread it to extend rather than
replace the defaults.

For a host calling `authorize` directly, pass the tracker as
`PolicyContext.sequence = { tracker }`; `evaluateSequenceHit(def,
matchedLabels, rules)` is the pure rule evaluator used by the layer.

**Honest limits:** only scalar string leaves of results are tracked; numbers,
keys and derived/encoded values are not; changing, reformatting, hashing or
splitting a value drops or hides taint; values are tracked only by their
first `maxValueLength` characters; long parameter strings are scanned only to
4096 characters; lookalike data can produce false positives; the label
configuration and rules are host policy, not verified truth.

## 16. Evidence identity (0.2.0)

`computeEvidenceId({ action, paramsFingerprint, supplyDigest })` returns:

```
sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))
```

It validates that all three inputs are strings (`TypeError` otherwise; the
input itself must be an object). It does not require non-empty or 64-hex
inputs — the digest is a pure function of the three strings. `EVIDENCE_ID_PATTERN
= /^[0-9a-f]{64}$/` and `isEvidenceId(value)` are exported for shape checks.
`paramsFingerprint` is `fingerprint(normalizedParams)` (§3), the same value as
an approval fingerprint and an executed event's `fingerprint`; `supplyDigest`
is the agent-supply attestation digest. The id is a content hash, not a
signature or MAC.

Cross-repo test vector A (asserted in `test/evidence.test.ts`):

| input | value |
| --- | --- |
| `action` | `email.send` |
| `params` | `{"to":"alice@example.com","subject":"hello"}` |
| `paramsFingerprint` | `245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83` |
| `supplyDigest` (SHA-256 of the canonical supply body below) | `e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95` |
| `evidenceId` | `60cf4258bd00e11c0cc790117b6f89eb9cd0410703ac509f0dca2428aa4177b9` |

The supply body used for the vector is the canonical JSON of
`{"attestationVersion":1,"kind":"agent-supply.skill-audit","issuedAt":"2026-12-17T00:00:00.000Z","skill":{"files":[],"name":"demo-skill","version":"0.1.0"},"verdict":"pass","summary":{"errors":0,"info":0,"warnings":0},"findings":[]}`
(no `attestationDigest` field); `supplyDigest = sha256Hex(canonicalJson(body))`.
Event storage and hash compatibility are specified in §11.1 and §11.5.

## 17. Bounded formal verification (0.2.0, extended 0.3.0)

`verifyGuardPolicy(options?)` (exported from `src/formal.ts` and the package
root, synchronous) runs a **bounded model check** of the policy chain.
`options.mutants` defaults to `true`; `{ mutants: false }` skips the negative
controls. The approval state-machine check is the separate async
`verifyApprovalStateMachine()` (§18); the report generator is §19.
`node src/formal.ts` / `npm run formal` prints the combined JSON summary
(policy verification result plus `approvalStateMachine`, with `ok` = both) and
exits 1 when it is false. `--report json|markdown|both` emits the report
(§19). Entry detection (`isCliEntry(meta, argv1)`) uses
`import.meta.main` when the runtime provides it; on runtimes without it (Node
24.0–24.1, while `engines` allows ≥ 22.18) it falls back to comparing
`process.argv[1]` with `import.meta.url`, then to matching `formal.ts`
basenames for symlinked entry paths. Importing `formal.ts` from another entry
(test runner, `import()`, another script) is side-effect free; no `node:url`
import is used. The verifier is deterministic, offline and reads no files.

**Declared finite domain** (exact): 20 actions — 18 known representatives
(`email.list`, `email.send`, `http.get`, `file.write`, `file.delete`,
`shell.exec`, `calendar.create`, `audit.write`, `audit.list`,
`permission.grant`, `role.escalate`, `estop.bypass`, `payment.refund`,
`report.publish`, `file.archive`, `notify.ping`, `file.shred`, `db.query`) and
2 unknown-action ids (`x.unknown`, `audit.unknown`); 16 parameter
representatives (`empty`, `benign`, `other`, `credential`, `attach-credential`,
`bypass-estop`, `path-inside`, `path-outside`, `mass-delete`,
`mass-boundary`, `dangerous-shell`, `safe-shell`, `tainted`,
`tainted-nested`, `big-array`, `invalid`); 288 configurations = 2 e-stop × 2
permission settings (skip, deny-all) × 2 connection settings (skip, empty) × 3
egress settings (default, off, allowlist) × 3 rule sets (none, allowlist with
a rule for every action id, title-matching rules) × 2 allowed-root sets
(none, `/srv/workspace`) × 2 taint states (clean, tainted). States =
20 × 16 × 288 = 92,160; `checkedStates` counts the states evaluated with the
real helpers.

**Properties** (11; 0.3.0 adds three sequence-rule properties). Each property
has an `id`, natural-language `description`, formal-ish `predicate`, and
`model: 'policy' | 'composite'`.
- Policy properties (8): `redline-blocks`, `redline-blocks-regardless-of-config`,
  `redline-precedes-sequence`, `estop-dominance`,
  `forbidden-rule-classes-never-allowed`, `rule-matched-eligible-auto-approves`,
  `connection-layer-not-skipped`, `sequence-block-not-lifted`.
- Composite sequence-rule properties (3): `seq-exfiltration-default-rule`
  (`taintSensitive ∧ egressAction ∧ ¬estop ∧ paramsValid ∧ ¬redline ⇒
  SEC_SEQUENCE_BLOCKED ∧ verdict=block ∧ sequenceRule=exfiltration ∧
  autoApproved=false`), `seq-untrusted-execution-default-rule`
  (`taintUntrusted ∧ executeAction ∧ (¬taintSensitive ∨ ¬egressAction) ∧
  ¬estop ∧ paramsValid ∧ ¬redline ⇒ ... sequenceRule=untrusted`), and
  `seq-exfiltration-precedes-untrusted` (both default rules apply ⇒
  `sequenceRule=exfiltration`). For each, the concrete check derives the
  premise and oracle values from the real `detectRedline`,
  `ruleForbiddenReason`, `ruleMatches`, `evaluateSequenceHit` and the
  configuration, and checks the real `authorize` decision; the sequence
  properties also check `decision.sequence.ruleId`, `labelKey` and labels. A
  property is reported `holds` only when both `symbolicHolds` and
  `exhaustiveHolds` are true, with zero violations.

**Symbolic layer:** `src/solver.ts` adapts agent-contract's `formal.py`
(Apache-2.0) — finite-domain DNF/domain reasoning (equality, disequality,
membership, bounds, truthiness, variable-variable comparisons) extended with
explicit finite domains, witness-producing search (`solveFormula`), a node
budget and fail-loud unsupported handling. The policy abstraction has 13
variables (10 input features + `error`, `verdict`, `autoApproved`) and 13 DNF
terms (`buildModel`); it is a hand-written over-approximation of the pipeline.
The default sequence-rule model has 5 variables (`sequenceRule` ∈
{none, exfiltration, untrusted}, `taintSensitive`, `taintUntrusted`,
`egressAction`, `executeAction`) and 7 DNF terms (`buildRuleModel`) encoding
the default rule order (`seq.exfiltration` before `seq.untrusted-execution`).
The composite model is the 91-term cross product linked by
`sequence = (sequenceRule != none)`. Properties are proven by showing the
violation DNF (model term ∧ premise ∧ negated conclusion) unsatisfiable over
the declared abstract domains.

**Refinement and equivalence:** every concrete state's feature/outcome
assignment must be admitted by the policy abstraction, and every state's
sequence-rule features (`taintSensitive`, `taintUntrusted`, `egressAction`,
`executeAction`, `sequenceRule` derived from the real tracker and
`evaluateSequenceHit`) must be admitted by the rule model; the shipped run
reports 0 states outside either model. 12 of the 13 policy terms are realized
by the domain; the remaining term (`ruleEligible=true`, `ruleMatched=false`,
`risk=approve`) is an unreachable over-approximation. A reference pipeline
(`referenceAuthorize`) is compared field-by-field with the real `authorize`
on all 92,160 states (0 mismatches in the shipped run); the mutants are
switches on that reference pipeline. Mutants: `remove-redline-layer`,
`weaken-payment-redline` (drops only `redline.payment`; concrete-only, no
abstract mutation), `remove-estop-layer`, `remove-connection-layer`,
`allow-forbidden-rule-class`, `remove-sequence-layer`. Each must produce a
concrete witness `{ action, params, paramsValue, config, verdict, errorCode,
autoApprovedBy, redline, sequence, reasonKeys, oracle, note }` on a state
where the real policy passes the property; if any mutant is not caught, `ok`
is false.

**Result:** `{ ok, bounded, domain, checkedStates, properties, mutants,
witnesses, solver, model, scope }`. `solver` adds `ruleVariables: 5`,
`ruleTerms: 7`, `compositeTerms: 91`; `model.sequenceRuleModel` reports
`{ variables, terms, statesOutsideModel }`; each property adds `predicate`
and `model`. `ok` requires all properties to hold, no real state outside
either model, no reference-policy mismatch, and (when mutants run) every
mutant caught. `scope` states the bounded meaning.

**Honest limits:** this is bounded model checking over a declared finite
abstraction, not a general SMT proof. It does not quantify over arbitrary
catalogs, action ids, parameter shapes or handler code; it does not cover
hosts that bypass the guard, handlers that call tools directly, obfuscated
parameters, or red-line regex evasion. The sequence-rule model covers only
the default rules (`seq.exfiltration`, `seq.untrusted-execution`); custom
sequence rules are exercised by tests, not proven. The abstraction's features
and terms are hand-written; the refinement check and exhaustive real-code
pass catch drift inside the domain only. A pass means the listed properties
hold across these representatives and the real code paths they exercise —
nothing stronger.

## 18. Approval state-machine bounded verification (0.3.0)

`verifyApprovalStateMachine()` (exported from `src/approval-machine.ts` and the
package root, async) exhaustively replays finite operation sequences against
fresh **real** `createGuard` instances with a recording handler, an injectable
clock (`approvalTtlMs = 1000`) and a real audit chain.

- **Declared bound:** sequence length 4 over declared alphabets; 11,296
  sequences and 45,184 step transitions in total. Every prefix of every
  sequence is checked, so all sequences of length 1–4 are covered.
  - `email-approval` (10 operations, 10^4 sequences): `call-send`,
    `call-allowed`, `approve`, `deny`, `execute`, `execute-changed`,
    `execute-fail`, `toggle-estop`, `tick-expiry`, `taint-secret`. The guard
    has `email.send` (approval-required), `calendar.create` (allow) and a
    default-rule taint tracker; the email body is the tracked token.
  - `catalog-redline` (6 operations, 6^4 sequences): `call-note`, `approve`,
    `deny`, `execute`, `execute-changed`, `mutate-catalog`. A host-supplied
    mutable `ActionCatalog` wrapper changes `note.save` from a
    write/medium/non-egress definition to a send/high/irreversible/egress
    definition between call and execute, so the credential-egress red line
    appears only at execute (the guard re-reads the catalog).
- **Invariants** (8; each checked after every one of the 45,184 transitions):
  1. `handler-requires-authorization` — the handler is invoked only after an
     allow-verdict call or an execute of an approval that was `approved` and
     unexpired at step start; at most one invocation per step.
  2. `at-most-one-invocation-per-approval` — a single approvalId causes at
     most one handler invocation over the whole sequence.
  3. `refused-or-unapproved-never-invokes-handler` — blocked / approval-request
     calls, blocked executes (pending, denied, expired, changed-params,
     replayed, missing, e-stop / sequence / red-line re-check) and operations
     that take no handler never invoke it.
  4. `executed-params-match-approved-fingerprint` — handler parameters
     fingerprint equals the approved fingerprint (execute) or the normalized
     requested parameters (allow call).
  5. `execute-consumes-and-recheck-preserves-approval` — a success or failure
     execute leaves the approval `consumed` (handler failure does not
     un-consume it); a blocked execute leaves its status unchanged.
  6. `replayed-execute-refused` — executing a consumed approval returns
     `APPR_ALREADY_USED` and does not invoke the handler.
  7. `audit-chain-verifies-after-every-step` — `verifyAudit().ok` and the
     audit chain never shrinks.
  8. `executed-audit-event-matches-invocation` — the latest audit event is an
     `executed` event for the action with the handler parameters fingerprint
     and the matching success/failure result.
- **Coverage** (reported per path; all required keys must be > 0 for `ok`):
  allow-path executions, approved executions, handler failures consumed,
  pending/denied/expired/changed-params/replayed/missing-approval refusals,
  execute-time e-stop / sequence / red-line re-check blocks, and
  tainted/red-line/e-stop blocked calls. The shipped run exercises all of
  them.
- **Negative controls:** the same invariants run over two broken guard
  wrappers (`broken-refused-execute-runs-handler`: a blocked execute still
  runs the handler; `broken-double-invocation`: a successful execute runs it
  twice) over a reduced alphabet (`call-send`, `approve`, `execute`) of
  length 4. Each must be caught and produce a violation witness; otherwise
  `ok` is false.
- **Result:** `{ ok, bounded, method, sequenceLength, sequencesChecked,
  transitionsChecked, handlerInvocations, invariants, scenarios, coverage,
  requiredCoverage, violations, negativeControls, scope }`.
- **Honest limits:** the exploration covers only the declared alphabets,
  operation sequences of length 4, the real `createGuard` with the described
  catalogs/options, a recording stub handler and no concurrency. It is not a
  proof over arbitrary hosts, operations, TTLs, catalogs or handler code.

## 19. Bounded verification report (0.3.0)

`src/report.ts` builds the publishable **bounded verification report** from
`verifyGuardPolicy()` and `verifyApprovalStateMachine()`:
`buildVerificationReport(options?)` (async) returns the structured
`VerificationReport`; `formatVerificationReport(report, 'json' | 'markdown')`
returns the content; `generateVerificationReport({ format? })` (async) returns
`{ format, content, report, contentDigest }`;
`computeVerificationReportDigest(report)` computes the digest.

- **Contents:** `reportSchemaVersion: 1`, `tool` (`name`, `version`,
  `license`), `title`, `kind: 'bounded-verification-report'`, `summary` (ok,
  bounded, property/mutant/state-machine counts, invariant/negative-control
  counts, model-refinement and replica mismatch counts), `method` (overall,
  policy, sequence, approval state machine), `scope` (statement, assumptions,
  out of scope, limits), `domain` (policy domain, sequence-rule model,
  approval scenarios), `policy` (checked states, solver, model), `properties`
  (statement, predicate, model, method, symbolic/exhaustive/overall holds,
  checked states, violations), `mutants` (caught, caughtByModel, witness
  summary), `approvalStateMachine` (the full result), and `reproduction`
  (commands + notes).
- **Volatile fields:** `generatedAt` (ISO), `nodeVersion`, `gitCommit` (set
  by the CLI from `git rev-parse --short HEAD`, or `unknown`). They are
  excluded from the digest and may differ between regenerations.
- **Digest:** `contentDigest = sha256Hex(canonicalJson(report minus {
  generatedAt, nodeVersion, gitCommit, contentDigest }))`. Any change to
  non-volatile content changes the digest; changing only the volatile fields
  does not.
- **CLI:** `node src/formal.ts --report json|markdown [--out FILE]` prints the
  report or writes it to `FILE`; `--report both` writes
  `verification-report.json` and `VERIFICATION.md` at the repository root
  (rejects `--out`); `npm run formal:report` is `--report both`.
  `npm run formal` without `--report` keeps printing the JSON summary (now
  including `approvalStateMachine` and the combined `ok`).
- **Committed artifacts:** `VERIFICATION.md` and `verification-report.json` at
  the repository root, generated by `npm run formal:report`.
  `test/report.test.ts` regenerates the report with the committed volatile
  values and asserts exact equality of the JSON, the Markdown and
  `contentDigest`, so the committed report cannot drift from the verifier.
  `generatedAt`/`nodeVersion`/`gitCommit` in the committed files are the
  values at generation time and are not asserted against the current
  environment.
- **Honesty:** the report and its Markdown call this a **bounded verification
  report, not a universal proof**, and list assumptions, out-of-scope areas
  and limits. A pass is not a third-party audit.

## 20. State-bound approvals (0.4.0)

`GuardContext.stateDigest` is an optional opaque resource-state commitment (non-empty string, trimmed, at most 256 characters). On `call` / `callWithApproval`, a valid non-blank commitment is stored on the approval record and appears in `ApprovalView.stateDigest` and the approval-required outcome. On `execute`, the same commitment must be present and equal; a missing or different commitment is refused with `APPR_STATE_CHANGED` (reason `reason.approvalStateChanged`), no handler runs, and the approval remains approved. A malformed commitment (wrong type or >256 chars) is refused fail-closed at `call` and `execute` with `GUARD_INVALID_STATE_DIGEST` (reason `reason.invalidStateDigest`). An approval created without a commitment is not bound by state. The guard does not interpret or verify the commitment; the host must source it from the real resource. Nothing else in policy order changes. `execute` checks state after e-stop/status/expiry and before parameter matching and policy re-evaluation. The approval state machine `state-binding` scenario is the bounded verification of this rule.

## 21. MCP stdio server (0.4.0)

`bin/omni-guard-mcp.mjs --config <file>` runs a newline-delimited JSON-RPC 2.0 MCP stdio server. `--config` is a JSON object accepted as the subset of `GuardOptions` with `actions`, `permissions`, `connectedServices`, `egressEnabled`, `allowedRoots`, `rules`, `eStop`, and `sequence`. Supported methods: `initialize`, `notifications/initialized`, `notifications/cancelled`, `ping`, `tools/list`, `tools/call`. Tools: `guard_evaluate` (pure decision; no handler, approval, or audit) and `guard_verify` (bounded verification attestation read from the checked-in report). The server never executes a tool and never approves a request; transport authentication is out of scope. JSON-RPC notifications receive no response; unknown methods return -32601; malformed JSON returns -32700.

## 22. Tags and session labels (0.5.0)

`ActionDef.tags?: string[]` is an optional list of non-empty host tags; `defineAction` trims, deduplicates and freezes them, and `ResolvedActionDef.tags` is absent when none were declared. `SequenceAppliesTo.tags?: string[]` is an any-of condition: it holds when `(def.tags ?? []).some(tag => appliesTo.tags.includes(tag))`; validation rejects non-arrays / non-strings / empty strings.

`TaintTracker.setSessionLabels(labels)` replaces the call-independent session label set: labels are cleaned (trimmed, non-empty, at most 64 chars each, deduplicated), at most `MAX_SEQUENCE_LABELS` (64) are retained, and `setSessionLabels([])` clears it. `sessionLabels()` returns a sorted copy. `match(value)` returns the sorted union of session labels and labels matched from remembered values; it no longer short-circuits to `[]` when no values are remembered. Session labels are not stored as remembered values (`size()` counts values only). `evaluate`/`authorize` are unchanged in order: session/value labels are input to the sequence layer after red lines and before connection, so a custom tag rule blocks with `SEC_SEQUENCE_BLOCKED` and cannot be lifted by later layers; e-stop and red lines still precede it. The symbolic verification model covers the default value-taint rules only; tag rules and session labels are covered by tests, not by the rule model.
