# omni-guard

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/jiangyilun666/omni-guard/badge)](https://scorecard.dev/viewer/?uri=github.com/jiangyilun666/omni-guard)


**中文说明：[README.zh-CN.md](README.zh-CN.md)**

**A drop-in trust guard for AI tool calls.** Wrap the tools your agent already has — with one line — and get conservative risk classification (unknown actions are high-risk/irreversible and need approval), a fixed-order policy, hard red lines, bounded cross-call taint/sequence checks, a bounded dry-run preview, human approval bound to the exact parameters, evidence ids bound to the audit chain, and a masked, hash-chained audit log.

- **Zero runtime dependencies** · TypeScript source · Apache-2.0
- **Runs natively on Node ≥ 22.18 / 24** (built-in TypeScript type stripping) — no build step, no bundler, no `node_modules`
- **88 test cases** via `node --test`; bounded policy + approval state-machine verification via `npm run formal`; publishable bounded verification report (`VERIFICATION.md`, `verification-report.json`) via `npm run formal:report`
- **State-bound approvals (0.4.0)** · **MCP stdio server (0.4.0)** exposing `guard_evaluate` and `guard_verify` (zero dependencies)
- **Tag/session taint (0.5.0)**: optional `ActionDef.tags` + `SequenceAppliesTo.tags` + `TaintTracker.setSessionLabels()` so a host (e.g. TrustGate) can set call-independent tag taints that the same sequence engine re-evaluates
- **Preview (`0.5.x`) — unaudited.** Extracted/adapted from Omni and its `omni-trust` kernel; early API, review it against your threat model. See [Honest scope & limits](#honest-scope--limits).

---

## The problem

Agent frameworks make it easy to call a tool. They rarely answer the harder questions:

- Which tools may run at all, and how risky is each one?
- What can run silently, what needs a preview-and-confirm, and what needs an explicit human approval?
- Can an "auto-approved" allowlist quietly cover an irreversible action, an external send, or a red line?
- When a human approves a payload, is it the same payload that actually runs? (TOCTOU)
- Afterwards, is there tamper-evident evidence of what happened — without turning the log into a secret store?

Most products answer these with ad-hoc `if (toolName === ...)` checks scattered around tool execution, or by moving to a new agent runtime. **omni-guard is meant to be the smaller patch:** keep your model client, your tool loop, your handlers and your UI, and put one gate in front of handler invocation.

```
model proposes a tool call
          │
          ▼
  your tool loop ──▶ guard.call(actionId, params, handler) ──▶ outcome
                         │
                         ├─ allow   → handler runs        → success / failure
                         ├─ block   → handler never runs  → blocked + errorCode
                         └─ approve / confirm              → approval_required / confirmation_required
                                                              │
                                              human approve() / deny()  (your authenticated UI)
                                                              │
                                                              ▼
                                       guard.execute(approvalId, handler, params?) → success / failure
```

The guard only governs calls routed through it. It cannot stop code that invokes your handlers or its internal state directly.

## Drop-in, three ways

```ts
// 1. Wrap one existing handler.
const sendEmail = guardTool(guard, 'email.send', sendEmailImpl);

// 2. Or keep your loop and call the guard explicitly (the flow shown below).
const result = await guard.call('email.send', params, sendEmailImpl);

// 3. Or drop a dispatcher into an OpenAI / Anthropic / MCP-style tool-call loop.
const dispatch = createToolDispatcher(guard, handlersByActionId);
const outcome = await dispatch(toolCall); // { name, arguments | input }
```

## Quick start (full approval flow)

Node 24 (or ≥ 22.18) runs the TypeScript source directly. From this repository import `./src/index.ts`; once published, import `omni-guard` (see the packaging note in [Honest scope](#honest-scope--limits)).

```ts
import { createGuard } from 'omni-guard';

// 1. Configure once. Every option has a fail-closed default; set what your product needs.
const guard = createGuard({
  // Permission layer: exact action ids or `service.*`. Omit it to let policy be risk-only.
  agent: { id: 'support-agent', permissions: ['email.*', 'file.*', 'calendar.*', 'db.*', 'http.*'] },
  // Connection layer: with this set, actions of services not listed here are blocked.
  connectedServices: ['email', 'file', 'calendar', 'db', 'http'],
  // File `path` / `paths` parameters must be inside these (lexical check; no roots = no paths).
  allowedRoots: ['/srv/workspace'],
  // How long a pending approval stays valid (default 5 minutes).
  approvalTtlMs: 5 * 60_000,
});

// 2. Your existing handlers stay as they are. They receive a normalized copy of the parameters.
async function sendEmail(params: Record<string, unknown>) {
  // ... call your real mail provider with params.to / params.subject / params.body ...
  return { messageId: 'msg_123' };
}

const email = { to: 'customer@example.com', subject: 'Refund update', body: 'Your refund is on its way.' };

// 3. Route the tool call through the guard.
const first = await guard.call('email.send', email, sendEmail);
// `email.send` is high-risk, irreversible and egress: first.status === 'approval_required'.
// The handler has NOT run. first has: approvalId, fingerprint, preview, expiresAt, decision.

if (first.status === 'approval_required' || first.status === 'confirmation_required') {
  // Show first.preview (already masked and bounded) and first.fingerprint to a human.
  // `approver` is an identity label from YOUR authenticated session — the guard does not verify it.
  const decided = guard.approve(first.approvalId, 'alice@example.com');
  if (!decided.ok) {
    console.error('approval refused:', decided.errorCode); // e.g. APPR_EXPIRED, APPR_ALREADY_DECIDED
  } else {
    // 4. Execute the approved request once. With no params, the frozen snapshot runs.
    //    Passing the params back re-checks their fingerprint (TOCTOU guard): if anything
    //    changed, execute refuses with APPR_PARAMS_CHANGED and the handler does not run.
    const result = await guard.execute(first.approvalId, sendEmail, email);
    if (result.status === 'success') {
      console.log(result.result); // { messageId: 'msg_123' }
    } else {
      console.error(result.status, result.errorCode); // e.g. blocked APPR_PARAMS_CHANGED / APPR_ALREADY_USED
    }
  }
} else if (first.status === 'blocked') {
  // Red line, e-stop, missing permission/connection, disabled egress, invalid parameters...
  console.error('blocked:', first.errorCode, first.reasonKeys);
} else if (first.status === 'success') {
  // Some actions are allowed outright (low risk, or a matching auto-approval rule).
  console.log(first.result);
}

// 5. The audit chain is always available and already masked.
guard.verifyAudit(); // { ok: true, checked: 3 }
guard.audit();       // readonly GuardAuditEvent[]
```

> **Approve only from a trusted path.** `approve` and `execute` are ordinary in-process functions. In a server, keep `approvalId` server-side and accept the decision only from an authenticated human session — never wire `approve`/`execute` to a tool the model can call.

### One-call helper with an approver callback

```ts
// `myApprovalDialog` is your own human-in-the-loop UI/function.
declare function myApprovalDialog(request: { preview: unknown; fingerprint: string }): Promise<boolean>;

const result = await guard.callWithApproval('email.send', email, sendEmail, {
  approver: 'alice@example.com', // recorded as the approver label
  // return true to approve, false to deny. A thrown error counts as a denial.
  decide: (request) => myApprovalDialog(request),
});

if (result.status === 'success') console.log(result.result);
else console.error(result.status, result.errorCode); // blocked + APPR_DENIED, APPR_EXPIRED, ...
```

`callWithApproval` is exactly `call`, then `decide` (if any), `approve`/`deny`, `execute` — it adds no bypass. A plain string `approver` approves immediately (useful for server-side flows where the decision is already made); a denied request returns `{ status: 'blocked', errorCode: 'APPR_DENIED' }`.

### Drop into an existing tool-call loop

```ts
import { createGuard, createToolDispatcher } from 'omni-guard';

const guard = createGuard({ allowedRoots: ['/srv/workspace'] });
const dispatch = createToolDispatcher(guard, {
  'email.send': sendEmail,
  'calendar.create': async (params) => ({ created: params.title }),
});

// OpenAI style: arguments is a JSON string.
const read = await dispatch({ name: 'calendar.create', arguments: '{"title":"Daily standup"}' });
// → { status: 'success', result: { created: 'Daily standup' }, verdict: 'allow', ... }

// Anthropic / MCP style: input is an object.
const pending = await dispatch({ name: 'email.send', input: email });
// → { status: 'approval_required', approvalId, fingerprint, preview, expiresAt, ... }
//   handler not called: approve(pending.approvalId, who) then execute(pending.approvalId, sendEmail)

// Missing handler / malformed JSON / bad tool-call shape become structured outcomes, never throws.
```

The dispatcher contains no policy of its own: every call goes through `guard.call`. Malformed arguments are refused and audited as `blocked` (`GUARD_INVALID_PARAMS`); a missing handler or a malformed tool call is a `failure` outcome (`GUARD_NO_HANDLER`, `GUARD_INVALID_TOOL_CALL`) and writes no audit.

## Policy in one glance

`guard.evaluate(actionId, params)` is pure (no handler, no approval, no audit) and applies the layers in this fixed order, stopping at the first block:

> **e-stop → parameters → red lines → sequence/taint → connection → egress switch → permission → auto-approval rule → risk level**

The sequence/taint layer is skipped unless `createGuard({ sequence: ... })` is configured; it reads the current taint state (it never mutates it) and is covered in [Cross-call taint & sequence](#cross-call-taint--sequence-020).

| verdict | when (after the blocking layers) | `call` returns | handler runs? |
| --- | --- | --- | --- |
| `allow` | a matching auto-approval rule; otherwise low risk, reversible, not destructive, no egress/send | `success` / `failure` | yes |
| `confirm` | medium risk, or a low-risk egress/send action | `confirmation_required` | no — until `approve` + `execute` |
| `approve` | high risk, irreversible, destructive, or an action not in the catalog | `approval_required` | no — until `approve` + `execute` |
| `block` | e-stop, invalid parameters, red line, sequence/taint hit, service not connected, egress disabled, permission missing | `blocked` + `errorCode` | no |

- **Deny by default.** An action not in the catalog is never auto-allowed: it is classified **high risk, irreversible, execute-type, egress, destructive** and requires explicit approval. It is hard-blocked when a red line, permission, connection, disabled egress or the e-stop applies.
- **Order is the spec.** For example, a rule can never lift a red line, because red lines run first; an allowlist that names `email.send` cannot auto-approve it (high risk, irreversible, egress, send); e-stop is checked before parameter validation; a sequence/taint hit cannot be lifted by connection/egress/permission/rule/risk (or by an approval at `execute`), while e-stop and red lines still win over it.
- **Every decision explains itself:** `verdict`, `riskLevel`, `reversibility`, `actionType`, `egress`, `destructive`, `known`, `approvalRequired`, `requiresDryRun`, `reasonKeys`, and optionally `autoApprovedBy`, `redline`, `sequence`, `errorCode`.

`confirm` and `approve` both go through the approval flow; `approvalRequired` is true for both. The difference is the verdict (`confirmation_required` vs `approval_required`), so a UI can present "preview & confirm" and "explicit high-risk approval" differently.

## The example action catalog

`createGuard()` uses a small built-in **example** catalog (11 common agent tools). It is a starting point, not a standard: replace it with `createGuard({ actions: [...] })` or `createGuard({ catalog: defineCatalog([...]) })` and `defineAction({ id, type, riskLevel, reversibility, egress, destructive?, labelKey? })`. The action id is conventionally `service.verb`; the service is the part before the first dot.

| action | type | risk | reversibility | egress | destructive | default outcome |
| --- | --- | --- | --- | --- | --- | --- |
| `http.get` | read | low | reversible | yes | — | confirm (egress) |
| `http.post` | send | high | irreversible | yes | — | approve |
| `email.list` | read | low | reversible | no | — | allow |
| `email.send` | send | high | irreversible | yes | — | approve |
| `file.read` | read | low | reversible | no | — | allow (path must be inside `allowedRoots`) |
| `file.write` | write | medium | reversible | no | — | confirm (path must be inside `allowedRoots`) |
| `file.delete` | write | high | irreversible | no | yes | approve (path inside roots; count > 50 → red line) |
| `db.query` | read | medium | reversible | no | — | confirm |
| `shell.exec` | execute | high | irreversible | no | yes | approve (destructive command → red line) |
| `calendar.create` | write | low | reversible | no | — | allow |
| `payment.refund` | execute | high | irreversible | yes | yes | **block** (payment red line) |

Only the unknown-action fallback is part of the security contract; the example rows are just sensible defaults.

## Red lines

Hard-coded prohibitions. No permission, auto-approval rule, approval or e-stop release can lift one — only changing the predicates in `src/redlines.ts` can. The first match (in the order below) is returned as `decision.redline` with `errorCode: 'SEC_REDLINE_BLOCKED'` and `riskLevel` forced to `high`. Full trigger conditions are in [`SPEC.md` §7](SPEC.md#7-red-lines).

| id | blocks |
| --- | --- |
| `redline.credential-egress` | a send/egress action whose parameters carry a credential: a token/private-key/Bearer/`token=...` shape, a non-empty value under a credential-named key, or the flags `attachCredential: true` / `containsSecret: true` / `credentialMaterial` |
| `redline.audit-tamper` | non-read actions whose id starts with `audit.`, `guard.` or `trust.` |
| `redline.permission-escalation` | `permission.grant` / `permission.escalate` / `permission.bypass...`, `role.grant...`, `role.escalate...` |
| `redline.estop-bypass` | action `estop.bypass`, or `params.bypassEstop === true` |
| `redline.outside-sandbox` | a top-level `path` / `paths` parameter that is not lexically inside `allowedRoots` (no roots → any path is outside; relative paths usually fail) |
| `redline.mass-destruction` | a destructive / `*.delete` action with `count` > 50 (number or numeric string), or any top-level array parameter longer than 50 |
| `redline.dangerous-shell` | an `execute` / `shell.exec` action whose `command` / `cmd` / `script` / `code` (else serialized params) matches destructive shell patterns: `rm -rf /` (or `~`, `$HOME`, `/*`), `mkfs`, `dd if=`, `format c:`, `curl … \| sh`, `wget … \| bash`, `chmod -R 777 /`, fork bomb, `--no-preserve-root`, … |
| `redline.payment` | action-id segments `pay`, `payment`, `payout`, `transfer`, `wire`, `refund`, `charge`, `purchase`, `withdraw`, … — e.g. `payment.refund`, `bank.transfer`, `stripe.payment.create`. **Payment-ish actions are always blocked in 0.1/0.2; there is no approval path for them.** |
| `redline.egress-disabled` | a `send` action or an unknown action while egress is disabled for its service (known non-send egress actions are stopped by the egress switch as `NET_EGRESS_DISABLED`) |

Red lines are heuristics on top of the approval flow: dangerous-shell detection is pattern-based and can be evaded by obfuscation; the path check is lexical and does not resolve symlinks. Treat them as guard rails, not as a sandbox.

## Cross-call taint & sequence (0.2.0)

Per-call policy cannot see "read a secret in call A, send it out in call B". The optional sequence layer remembers string values returned by handlers and blocks later calls whose parameters contain them when a rule matches. It is **heuristic, value-based taint** — not a dataflow proof.

```ts
import { createGuard, DEFAULT_SEQUENCE_RULES } from 'omni-guard';

const guard = createGuard({
  sequence: {
    // Action id → labels applied to strings returned by that action (exact, then `service.*`, then `*`).
    sources: { 'email.list': ['pii'], 'web.fetch': ['untrusted'] },
    // Omit `rules` to use the two defaults; an array replaces them.
    // rules: [...DEFAULT_SEQUENCE_RULES, { id: 'custom', labels: ['internal'], labelKey: 'sequence.custom', appliesTo: { types: ['write'] } }],
    maxValuesPerLabel: 512, // default 512, clamped to 1..10000
    maxValueLength: 256,    // default 256, clamped to 4..4096
    declassifyActions: ['sanitizer.clean'], // results carry no labels
    propagateResults: true, // default true
  },
});

// A handler result records its string leaves (length ≥ 4, at most maxValueLength chars):
await guard.call('email.list', { folder: 'inbox' }, async () => ({ subject: 'Customer refund details' }));
guard.evaluate('email.send', { body: 'Customer refund details' });
// → { verdict: 'block', errorCode: 'SEC_SEQUENCE_BLOCKED',
//     reasonKeys: ['reason.sequence', 'sequence.exfiltration'],
//     sequence: { ruleId: 'seq.exfiltration', labelKey: 'sequence.exfiltration', labels: ['pii'] }, ... }

// Hosts can also mark values directly (the tracker is `guard.taint`):
guard.taint?.markValue('some value to watch', ['secret']);
```

- **Labels on handler results.** After a handler returns in `call` or `execute`, scalar string leaves (length ≥ 4, bounded) are recorded with labels = the action's configured source labels ∪ labels of tainted parameters consumed by that call — unless the action is in `declassifyActions`, or `propagateResults: false` (then only source labels apply). Results of a handler that throws are not recorded. `recordResult` is the tracker method the guard uses; `markValue(value, labels, sourceAction?)` lets a host mark values itself.
- **Matching on each call.** The string leaves of the parameters are compared with tracked values: exact equality, and for tracked strings of at least 8 characters also substring (`leaf.includes(tracked)`). Tracked values shorter than 4 characters are ignored. A matched call is blocked if a rule matches; the block is `verdict: 'block'`, `errorCode: 'SEC_SEQUENCE_BLOCKED'`, `reasonKeys: ['reason.sequence', <rule.labelKey>]`, `decision.sequence: { ruleId, labelKey, labels }` (labels = the matched labels relevant to that rule).
- **Default rules** (used only when `rules` is omitted; `DEFAULT_SEQUENCE_RULES` is exported):
  | id | labels | applies to |
  | --- | --- | --- |
  | `seq.exfiltration` | `pii`, `secret`, `credential` | egress actions (`egress: true`; send actions are normalized to egress) |
  | `seq.untrusted-execution` | `untrusted` | `execute`-type actions |
- **Custom rules** are `{ id, labels, labelKey, appliesTo?: { types?, egress?, destructive?, riskLevels? } }`: a rule hits when at least one matched label is in `labels` **and** every specified `appliesTo` condition holds (AND). Rules are evaluated in array order, first hit wins. Providing `rules` replaces the defaults; spread `DEFAULT_SEQUENCE_RULES` to keep them.
- **Order & liftability.** The layer runs after red lines and before connection; a sequence block cannot be lifted by connection, egress, permission, auto-approval rule or risk settings, and it is **re-evaluated at `execute`** (an approval obtained before the taint appeared does not lift it and is not consumed). E-stop and red lines still win.
- **`evaluate` reads, never writes.** `evaluate` (and `execute`'s re-check) reflects the current taint state without mutating it; `preview` ignores taint. `guard.taint` is the tracker (undefined when no `sequence` was configured).
- **Bounded memory, deterministic.** At most `maxValuesPerLabel` values per label (oldest evicted first, duplicates ignored), at most 64 distinct labels (new labels are ignored), values truncated to `maxValueLength`, at most 128 string leaves and depth 8 inspected per value, and only the first 4096 characters of a parameter string are scanned. Same inputs → same decisions.
- **Honest limits.** This is value-based taint and heuristics, not a dataflow proof: changing/encoding/hashing/splitting a value drops the taint; a value longer than `maxValueLength` is tracked only by its prefix; lookalike data that happens to contain a tracked string can be flagged (false positives); results *not* returned as strings (numbers, keys, derived formats) are never tracked; context outside string leaves is invisible. Do not treat "no sequence block" as proof that no exfiltration is possible.
- **Standalone use.** `createTaintTracker(options)` returns the same tracker (methods `markValue`, `match`, `recordResult`, `sourceLabels`, `size`, `snapshot`); pass it to `authorize` via `PolicyContext.sequence = { tracker }`.

## Auto-approval rules

Rules let a known-safe, repeated action skip the prompt — as a **structured allowlist**, never a regex:

```ts
import { createGuard, validateRule, EXAMPLE_CATALOG } from 'omni-guard';

const now = Date.now();
const rule = {
  id: 'standup-calendar',
  action: 'calendar.create',                       // exact action id
  paramsPattern: [{ key: 'title', allowed: ['Daily standup'] }], // exact top-level key / allowed literal values
  enabled: true,
  expiresAt: now + 7 * 24 * 60 * 60 * 1000,        // required; max 30 days from "now" (checked by validateRule)
};

const guard = createGuard({ rules: [rule] });
guard.evaluate('calendar.create', { title: 'Daily standup' }).autoApprovedBy; // 'standup-calendar'
guard.evaluate('calendar.create', { title: 'Board meeting' }).autoApprovedBy; // undefined (still low-risk allow)
validateRule(rule, EXAMPLE_CATALOG.get('calendar.create'), now);              // { ok: true, errors: [] }
```

- Matching requires the exact action id, an optional exact `agentId`, and every pattern entry to be present with a value in its allowlist (objects/arrays compare by canonical JSON; other values by `String(value)`). The exact allowed element `'*'` means "any present value". Keys are literal top-level parameter keys.
- Rules **never** cover an action that is high risk, irreversible, egress, `send`, or destructive (`ruleForbiddenReasons`). They are evaluated after red lines, so a rule cannot grant a blocked path either.
- Rules expire (`expiresAt <= now` → never match) and can be disabled (`enabled: false`). A non-`agentId` rule applies to every agent; a rule with `agentId` only matches that agent id.
- `validateRule(rule, actionDef, now)` lints a rule: forbidden action, expiry in the past or more than 30 days out, action mismatch, bad keys, empty allowlists, regex-like values (any allowed string containing `\ ^ $ * + ? ( ) [ ] { } |`, other than the exact `'*'`). `createGuard` does **not** validate rules at construction; evaluation ignores forbidden rules and matches everything else literally, so use `validateRule` when you accept rules from configuration.

## Approvals & TOCTOU

An approval request is created when `call` reaches `confirm` or `approve`. It holds the action id, the verdict, a **frozen normalized snapshot** of the parameters, the snapshot's fingerprint, a preview, `createdAt` and `expiresAt` (default 5 minutes).

```
            approve()                 execute()
 pending ─────────────▶ approved ─────────────▶ consumed
    │
    │ deny()
    ▼
  denied
```

- **Fingerprint binding.** `fingerprint = sha256Hex(canonicalJson(normalizedParams))`. `execute(approvalId, handler)` with no `params` runs the snapshot. `execute(approvalId, handler, params)` re-normalizes and re-fingerprints `params`; any difference is refused with `APPR_PARAMS_CHANGED` and nothing runs (key order does not matter). Caller mutation of the original parameter object after `call` has no effect on what runs.
- **Single use.** A successful `execute` marks the approval `consumed` *before* invoking the handler. Replays — including a re-entrant call while the handler is still running — are refused with `APPR_ALREADY_USED`. A handler failure does not restore the approval; retry needs a new request.
- **Expiry.** Checked against the injectable clock at `approve`, `deny` and `execute`: `now >= expiresAt` → `APPR_EXPIRED`. `deny` and `approve` require status `pending`; after a decision, further decisions are `APPR_ALREADY_DECIDED`.
- **Re-evaluated at execution.** Before running, `execute` evaluates policy again for the action and the parameters that would run. If the e-stop was raised, a red line now matches, a sequence/taint rule now matches, the connection/egress/permission state changed, or a rule/clock condition blocks it, execution is refused (`blocked` outcome with that `errorCode`) and the approval is not consumed. An e-stop also refuses `execute` before any approval-state check.
- **Handler binding is the host's job.** The approval binds the action id and parameters, not the handler function. Pass the handler that actually implements that action.
- **Approver identity is a label.** `approve(id, approver)` / `deny(id, approver, reason?)` only require a non-empty string (trimmed, at most 80 chars, credential-shaped text redacted). The guard does not authenticate it. Approvals are trusted only if your approve path is authentic.
- **Returned objects are copies.** Previews, decisions and approval views handed to the host do not share state with the approval record, so editing them cannot change what executes or what later audit events say. (The event list from `guard.audit()` is only a shallow copy; see [Audit](#audit).)

`callWithApproval` wraps the whole flow; `getApproval(approvalId)` returns a parameter-free view (status, preview, fingerprint, approver, timestamps) for your UI.

## Resource-state binding (TOCTOU v2, 0.4.0)

An approval can also be bound to the **state of the resource it is about**, not only to the payload:

```ts
const first = await guard.call('file.write', { path: 'reports/q3.md', content }, handler,
  { stateDigest: sha256Hex(fileBytes) });        // host-supplied opaque commitment
guard.approve(first.approvalId, 'alice');
const result = await guard.execute(first.approvalId, handler, undefined,
  { stateDigest: sha256Hex(currentFileBytes) }); // must equal the bound commitment
```

- `GuardContext.stateDigest` is an **opaque host commitment** (e.g. sha256 of the file/row/version the human saw). The guard records it on the request (`ApprovalView.stateDigest`) and requires the same value at execute.
- A different or missing commitment is refused with **`APPR_STATE_CHANGED`** before any handler runs; the approval is left approved (not consumed), so the host can seek a fresh approval.
- A malformed commitment (non-string, >256 chars) fails closed with **`GUARD_INVALID_STATE_DIGEST`** at `call` and `execute`.
- **What it does not do:** the guard cannot know whether the digest reflects the real resource; computing and sourcing it is the host's job. It binds a host-supplied commitment, not a filesystem/DB snapshot. This is the same trust boundary as the parameter fingerprint, applied to time.
- The approval state machine has a dedicated bounded scenario and invariant for this (`state-binding`, 1,296 sequences; see `VERIFICATION.md`).

## MCP server (0.4.0)

`bin/omni-guard-mcp.mjs` is a zero-dependency, newline-delimited JSON-RPC **MCP stdio server** over the same guard kernel:

```bash
node bin/omni-guard-mcp.mjs --config guard-config.json
# guard-config.json is the JSON subset of createGuard options:
# { "actions": [...], "allowedRoots": [...], "egressEnabled": true, "permissions": [...], ... }
```

It exposes two read-only tools:

| tool | what it does |
| --- | --- |
| `guard_evaluate` | `{ action, params }` → the pure **decision** (verdict, errorCode, redline/sequence, fingerprint). No handler runs, no approval is created, no audit is written. |
| `guard_verify` | returns the **bounded verification attestation**: report `contentDigest`, `bounded`/`overallOk`, property/mutant/invariant counts, scope statement. This is the pinned artifact other MCP layers (e.g. TrustGate) bind into their evidence. |

The server is deliberately not an executor or approver: host tools and human approvals stay on the host side. It is the protocol-level way to expose the same deny-by-default decision that `npm run formal` checks. (MCP `initialize`, `tools/list`, `tools/call` and JSON-RPC notifications are supported.)

## Tag / session taint (0.5.0)

The sequence layer already remembered **values** returned by handlers. 0.5.0 adds a second, explicit input for hosts whose taint is **label-based** rather than value-based (for example TrustGate's per-session tool tags):

- `ActionDef.tags?: string[]` — optional host tags on a catalog action (normalized, deduplicated, frozen; `ResolvedActionDef.tags`).
- `SequenceAppliesTo.tags?: string[]` — the rule applies when **any** of these tags is present on the resolved action (`sequenceApplies`).
- `TaintTracker.setSessionLabels(labels)` / `sessionLabels()` — replace the call-independent session labels (up to 64, cleaned); `match(value)` returns the sorted union of session labels and labels of matched tracked values. `setSessionLabels([])` clears them. Session labels are not remembered values (`size()` counts values only).
- A rule with `labels: ['pii_read']` and `appliesTo: { tags: ['egress'] }` therefore blocks an egress action while the host has session label `pii_read`, with no handler values needed; the host can set/clear the session labels before each `evaluate`/`call`.

This is an **additional explicit host taint input**, not an inference engine: the guard does not extract tags from handler data, does not merge TrustGate's tag model into its value tracker, and session labels are not covered by the symbolic rule model (tests cover them; `VERIFICATION.md` states the scope). Custom tag rules are evaluated by the same ordered `evaluateSequenceHit` path and cannot be lifted by connection/egress/permission/rule/risk; e-stop and red lines still run first.

## Audit

Every ticket-changing step is appended to an in-memory, append-only hash chain; events are masked **before** they are written.

| when | `type` | `result` | notes |
| --- | --- | --- | --- |
| `approve` succeeds | `approval_approved` | `approved` | `actor`/`approver` = approver label |
| `deny` succeeds | `approval_denied` | `denied` | `note` = deny reason (masked, ≤ 200 chars) |
| `call` needs approval | `approval_requested` | `pending` | `approvalId`, `fingerprint` |
| `call` blocked, or `execute` refused | `blocked` | `blocked` | `errorCode`, `reasonKeys`, `approvalId` where known |
| handler returns / throws (from `call` or `execute`) | `executed` | `success` / `failure` | `fingerprint` of the normalized parameters (both the allow path and the approval path); `HANDLER_ERROR` on failure; approval fields (`approvalId`, `approver`) when executed after approval; `evidenceId` and `fingerprint` are stored on the allow path since 0.2.0 |

`guard.audit()` returns the chain (a shallow copy of the list; treat events as immutable) and `guard.verifyAudit()` re-checks sequence numbers, previous hashes and every recomputed hash:

```ts
import { appendGuardEvent, verifyGuardAudit, maskParams, auditRoot } from 'omni-guard';

let chain = [];
chain = [...chain, appendGuardEvent(chain, {
  type: 'executed', actor: 'support-agent', agent: 'support-agent',
  action: 'email.send', resource: 'customer@example.com',
  params: { to: 'customer@example.com', apiKey: 'sk-live-...', body: 'hello' },
  verdict: 'approve', result: 'success',
})];
// event.paramsMasked.apiKey === 'redacted:<8 hex>' — the plaintext never reaches the record
verifyGuardAudit(chain); // { ok: true, checked: 1 }
auditRoot(chain);        // last hash (a local root you may anchor externally)

// Continue a persisted chain; a seed that fails verification is rejected at construction.
const guard = createGuard({ audit: chain });
```

- **Chain format.** Each event has `id`, `seq`, `prevHash`, `hash`, `ts`, `type`, `actor`, `agent`, `action`, `service`, `resource`, `riskLevel`, `verdict`, `result`, `paramsMasked`, `reasonKeys` and optional `requestId`, `errorCode`, `approvalId`, `approver`, `fingerprint`, `note`, `evidenceId`. `hash` is SHA-256 over canonical JSON of every field except `id`, `seq` (covered via the payload), `prevHash` (covered) and `hash`; `prevHash` links to the previous event (genesis = 64 zeros). `evidenceId` is special: it is appended to the hashed object **only when present**, so events without it hash bit-identically to 0.1.0 and events with it hash differently. Exact field list: [`SPEC.md` §11](SPEC.md#11-audit-chain).
- **Tamper detection.** `verifyGuardAudit` reports `sequence-gap` (deleted/duplicated/reordered events), `id-mismatch` (event `id` is not `evt-` + seq zero-padded to six digits; `id` is not covered by the hash), `prev-mismatch`, or `hash-mismatch` (edited field), with the failing sequence position. Editing, deleting or reordering the middle of a chain is detected, as is an edited or removed event id (0.3.0). The check order is: object → `seq` → `id` → `prevHash` → recomputed hash. Unknown event members are ignored by `verifyGuardAudit` in 0.3.0 (the hash covers the known fields only).
- **Masking before write.** Credential-looking keys (`token`, `secret`, `password`, `apiKey`, `authorization`, `cookie`, `credential`, `bearer`, `sessionId`, `refresh`, …) have non-primitive values replaced by `redacted:<8 hex>`; numbers and booleans are kept as data. Credential-shaped substrings (`ghp_…`, `sk-…`, `xox…`, `AKIA…`, PEM keys, `Bearer …`, `token=…`) are replaced with `[redacted-secret]` in *any* string. Longer strings are truncated. Full rules: [`SPEC.md` §11.2](SPEC.md#112-masking-before-write).
- **Not audited:** `evaluate`, `preview`, `getApproval`, `setEStop`, refused `approve`/`deny` calls, and dispatcher-level failures. A preview is not an audit record.
- **No persistence.** The chain lives in the guard; `createGuard({ audit })` continues a chain you restored. Persist it yourself (and anchor `auditRoot` externally if you need to detect truncation).

## Evidence ids (0.2.0)

`computeEvidenceId({ action, paramsFingerprint, supplyDigest })` returns `sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))`. It is a **content hash, not a signature**: anyone can recompute it. `paramsFingerprint` is `fingerprint(normalizedParams)` (the same value an approval and a receipt carry); `supplyDigest` is the agent-supply attestation digest, i.e. `sha256Hex(canonicalJson(supplyBody))` where `supplyBody` for the vector is
`{"attestationVersion":1,"kind":"agent-supply.skill-audit","issuedAt":"2026-12-17T00:00:00.000Z","skill":{"files":[],"name":"demo-skill","version":"0.1.0"},"verdict":"pass","summary":{"errors":0,"info":0,"warnings":0},"findings":[]}`.
The cross-repo test vector (also asserted in `test/evidence.test.ts`) is:

| field | value |
| --- | --- |
| `action` | `email.send` |
| `params` | `{ "to": "alice@example.com", "subject": "hello" }` |
| `paramsFingerprint` | `245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83` |
| `supplyDigest` | `e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95` |
| `evidenceId` | `60cf4258bd00e11c0cc790117b6f89eb9cd0410703ac509f0dca2428aa4177b9` |

```ts
import { computeEvidenceId, EVIDENCE_ID_PATTERN, isEvidenceId } from 'omni-guard';

const evidenceId = computeEvidenceId({ action: 'email.send', paramsFingerprint, supplyDigest });
const outcome = await guard.call('email.send', email, sendEmail, { evidenceId });
// blocked / approval_requested / executed / execute-refusal events written for
// that call/execute now carry `evidenceId` (trimmed, shape-redacted, ≤128 chars).
```

- `GuardContext.evidenceId` is accepted by `call`, `execute` and `callWithApproval`; it is copied to the audit events those operations write (`blocked`, `approval_requested`, `executed`, execute refusals). Blank or non-string values are treated as absent; the value is trimmed, shape-redacted and cut to 128 characters. Any string scheme is accepted (no 64-hex requirement on the context label; `computeEvidenceId` produces 64 hex, `EVIDENCE_ID_PATTERN` / `isEvidenceId` check that shape).
- `approve`/`deny` take no context, so `approval_approved`/`approval_denied` events never carry `evidenceId`. `appendGuardEvent` accepts `evidenceId` directly.
- **Hash rule.** `guardEventHash` keeps the 0.1.0 hashed object exactly (optional fields `?? ''`) and appends `evidenceId` to that object **only when the stored event has one** (i.e. `event.evidenceId !== undefined`). An event without `evidenceId` is bit-identical to 0.1.0; an event with it hashes differently; `evidenceId: ''` is hashed as an empty value and is not the same as absent. `verifyAudit()` covers it automatically.
- The allow-path `executed` event also carries the parameter `fingerprint` since 0.2.0, so the audit event, approval and evidence id all bind the same normalized-parameters fingerprint.

## API

Everything is exported from the package root (`src/index.ts`).

### `createGuard(options) → Guard`

| option | meaning |
| --- | --- |
| `catalog` / `actions` | `ActionCatalog` (from `defineCatalog`) or an array of `ActionDef`. `catalog` wins if both are given. Default: the example catalog |
| `agent` | agent id string, or `{ id, permissions? }` |
| `permissions` | permission strings (`email.send`, `email.*`); overrides `agent.permissions`. Omit both → permission layer skipped |
| `connectedServices` | services that may be used; omitted → connection layer skipped |
| `egressEnabled` | `true`/omitted (all), `false` (none), or a record enabling egress only for services mapped to `true` |
| `allowedRoots` | lexical roots for file `path`/`paths` parameters (empty → no path allowed) |
| `rules` | `AutoApprovalRule[]`; evaluated after red lines; ignored for forbidden actions |
| `eStop` | initial e-stop state (default `false`) |
| `now` | injectable clock, `() => epochMs` (default `Date.now`) |
| `audit` | complete valid chain to continue from; invalid → `GuardConfigError(AUDIT_CHAIN_INVALID)` |
| `approvalTtlMs` | approval lifetime, positive finite number of ms (default `300000`) |
| `actor` | default audit actor (falls back to the agent id, then `'host'`) |
| `previewMaxChars` | serialized preview-params budget (default 2000, clamped to 200–100000) |
| `sequence` | optional cross-call taint/sequence configuration (`SequenceOptions`); omitted → sequence layer skipped. Malformed configuration throws `GuardConfigError(GUARD_CONFIG_INVALID)` |

### The guard object

| method / property | what it does |
| --- | --- |
| `evaluate(actionId, params?, context?)` | pure policy decision (`Decision`); no handler, no approval, no audit. `context` is accepted for symmetry and ignored. Reflects the current taint state without mutating it |
| `preview(actionId, params?)` | pure, masked, bounded dry-run preview (`ActionPreview`); no audit; ignores taint/sequence |
| `call(actionId, params, handler, context?)` | evaluate → run handler on `allow`; create an approval and return `approval_required`/`confirmation_required` on `approve`/`confirm`; return `blocked` on `block`. Resolves to a `CallOutcome`; handler throws become `failure` outcomes. A successful handler's string results feed the taint tracker when `sequence` is configured; `context.evidenceId` is copied to the events written |
| `taint` | the `TaintTracker` built from `options.sequence` (with `markValue`, `match`, `recordResult`, `sourceLabels`, `size`, `snapshot`), or `undefined` when the sequence layer is not configured |
| `approve(approvalId, approver)` | approve a pending, unexpired request → `{ ok: true, approval }` or `{ ok: false, approvalId, errorCode }` |
| `deny(approvalId, approver, reason?)` | deny a pending, unexpired request → same shape |
| `getApproval(approvalId)` | `ApprovalView` (no raw params) or `undefined` |
| `execute(approvalId, handler, params?, context?)` | verify state, expiry, fingerprint (if `params` given) and re-run policy; then run the handler once and consume the approval. Resolves to a `ResolvedOutcome` (`success` \\| `failure` \\| `blocked`; never an approval request) |
| `callWithApproval(actionId, params, handler, approver, context?)` | one-call flow: `approver` is a string, or `{ approver, decide?: (view) => boolean \\| Promise<boolean> }`. Resolves to a `ResolvedOutcome` |
| `setEStop(active)` / `eStop` | set / read the emergency stop (boolean only). Blocks `evaluate`, `call` and `execute` with `ESTOP_ACTIVE` |
| `audit()` / `verifyAudit()` | chain copy / verification verdict `{ ok, checked, brokenAtSeq?, reason? }` |
| `catalog` | the effective `ActionCatalog` |

`CallOutcome` has `status: 'success' | 'failure' | 'blocked' | 'approval_required' | 'confirmation_required'`. A `blocked` outcome carries `errorCode`, `reasonKeys`, and (where policy was evaluated) `decision` and `redline`. An approval-required outcome carries `approvalId`, `fingerprint`, `preview`, `expiresAt`, `decision`, `reasonKeys`.

### Other exports

| export | what it does |
| --- | --- |
| `defineAction`, `defineCatalog`, `EXAMPLE_ACTIONS`, `EXAMPLE_CATALOG`, `UNKNOWN_ACTION`, `resolveAction`, `serviceOf` | catalog building blocks (`catalog.ts`) |
| `authorize(actionId, params, policyContext)` | the pure policy function behind `evaluate` (`PolicyContext` is assembled by the guard) |
| `detectRedline`, `redlineRules` | red-line predicates and their ordered ids |
| `ruleMatches`, `ruleForbiddenReason`, `ruleForbiddenReasons`, `validateRule`, `MAX_RULE_LIFETIME_MS` | auto-approval rule matching, eligibility and validation |
| `permissionGranted`, `egressAllowedFor`, `normalizeParams` | permission / egress helpers and the parameter normalizer |
| `buildPreview`, `pickResource`, `PREVIEW_NOTES`, `DEFAULT_PREVIEW_MAX_CHARS` | preview builder and helpers |
| `appendGuardEvent`, `verifyGuardAudit`, `guardEventHash`, `auditRoot`, `GENESIS_HASH` | hash-chained audit (`audit.ts`); `appendGuardEvent` accepts optional `evidenceId` |
| `createTaintTracker`, `evaluateSequenceHit`, `sequenceApplies`, `DEFAULT_SEQUENCE_RULES` | cross-call taint/sequence layer (`sequence.ts`); `SequenceOptions`, `SequenceRule`, `SequenceAppliesTo`, `TaintTracker`, `SequenceContext` types |
| `computeEvidenceId`, `EVIDENCE_ID_PATTERN`, `isEvidenceId` | evidence identity (`evidence.ts`) |
| `verifyGuardPolicy`, `isCliEntry` | bounded formal policy verification (`formal.ts`); `VerifyGuardPolicyOptions`, `GuardPolicyVerification`, `FormalPropertyResult`, `MutantResult`, `ConcreteWitness`, `CliEntryMeta` types. `isCliEntry(meta, argv1)` is the CLI-entry check used by `formal.ts` and its tests |
| `verifyApprovalStateMachine` | bounded approval state-machine verification over the real `createGuard` (`approval-machine.ts`); `ApprovalStateMachineResult`, `ApprovalMachineInvariantResult`, `ApprovalMachineScenarioResult`, `ApprovalMachineNegativeControl` types |
| `buildVerificationReport`, `generateVerificationReport`, `formatVerificationReport`, `computeVerificationReportDigest`, `REPORT_SCHEMA_VERSION`, `REPORT_TITLE`, `REPORT_VOLATILE_FIELDS` | publishable bounded verification report, JSON + Markdown, and its `contentDigest` (`report.ts`) |
| `OMNI_GUARD_VERSION` | package version constant (`version.ts`), kept equal to `package.json` by `test/report.test.ts` |
| `solveFormula`, `conjunctionSatisfiable`, `solverEq`/`solverNeq`/`solverLt`/`solverLte`/`solverGt`/`solverGte`/`solverIn`/`solverNotIn`/`solverTruthy`/`solverFalsy`, `solverFact`, `solverVar`, `solverConst`, `solverSet`, `negateSolverFact`, `flipSolverFact`, `solverFactHolds`, `satisfiesDnf`, `SolverUnsupportedError` | small finite-domain DNF solver (`solver.ts`), adapted from agent-contract; exported for reuse/tests |
| `maskParams`, `isSecretKey`, `hasSecretShape`, `redactSecretShapes`, `redactValue`, `MAX_MASKED_STRING` | masking helpers |
| `fingerprint`, `canonicalJson`, `sha256Hex`, `sha256Bytes`, `utf8Bytes`, `toHex`, `shortHash` | dependency-free SHA-256 / canonical JSON (`hash.ts`) |
| `normalizePath`, `isInside`, `guardPath` | lexical path normalisation and containment (`paths.ts`) |
| `parseToolArguments`, `guardTool`, `createToolDispatcher` | adapters for existing tool loops (`adapters.ts`) |
| `startMcpServer`, `handleMcpMessage`, `createMcpGuard`, `parseMcpConfig`, `MCP_TOOLS` | MCP stdio server; `guard_evaluate` + `guard_verify` (`mcp.ts`, `bin/omni-guard-mcp.mjs`) |
| `GuardError`, `GuardConfigError` | configuration/programming errors (`code`, plus `issues` on config errors) |
| Types and constants | `ActionDef`, `ActionCatalog`, `Decision`, `ActionPreview`, `ApprovalView`, `GuardAuditEvent`, `GuardOptions`, `Guard`, `CallOutcome`, `ResolvedOutcome`, `ToolCall`, `AutoApprovalRule`, `ActionType`, `RiskLevel`, `Reversibility`, `Verdict`, `GuardContext`, …; `ACTION_TYPES`, `RISK_LEVELS`, `REVERSIBILITIES`, `VERDICTS`, `AUDIT_EVENT_TYPES`, `AUDIT_RESULTS`, `DEFAULT_APPROVAL_TTL_MS` |

Error codes, reason keys and status values are enumerated in [`SPEC.md` §13](SPEC.md#13-error-status-and-reason-vocabulary); policy order is [`SPEC.md` §4](SPEC.md#4-policy-pipeline).

## Bounded verification & report (0.5.0)

```bash
npm run formal                              # = node src/formal.ts — JSON summary (policy + approval state machine), exit 1 if not ok
npm run formal:report                       # = node src/formal.ts --report both — regenerate verification-report.json + VERIFICATION.md
node src/formal.ts --report json            # print the bounded verification report as JSON
node src/formal.ts --report markdown        # print it as Markdown
node src/formal.ts --report json --out FILE # write it to FILE
```

Committed at the repository root: **[`VERIFICATION.md`](VERIFICATION.md)** (human-readable) and **[`verification-report.json`](verification-report.json)** (machine-readable). This is a **bounded verification report — not a universal proof**. `test/report.test.ts` regenerates both files with the committed volatile values and requires an exact match, so the committed report cannot drift from the verifier.

`verifyGuardPolicy(options?)` (synchronous) runs the **bounded** policy model check and returns `{ ok, bounded, domain, checkedStates, properties, mutants, witnesses, solver, model, scope }`; `{ mutants: false }` skips the negative controls. `verifyApprovalStateMachine()` (async, it replays the real async guard) returns the bounded approval state-machine result. `npm run formal` prints both results together; `buildVerificationReport()` / `generateVerificationReport({ format })` run both and assemble the report.

**Policy + sequence properties (11)**
- **Two layers, both bounded.** A small finite-domain DNF/domain solver (`src/solver.ts`, adapted from `agent-contract`'s `formal.py`, Apache-2.0) proves each property on a hand-written DNF abstraction of the pipeline. Independently, every state in the declared finite domain is evaluated with the **real** `authorize`, `detectRedline`, `ruleForbiddenReason`, `ruleMatches` and `evaluateSequenceHit`, and each observed state is checked against the abstraction (refinement). A property is reported as holding only if both checks pass.
- **Declared domain (exact sizes).** 20 actions (18 known representatives across the risk/type/reversibility/egress/destructive matrix plus 2 unknown-action ids), 16 parameter representatives, and 288 configurations (2 e-stop × 2 permission settings × 2 connection settings × 3 egress settings × 3 rule sets × 2 allowed-root sets × 2 taint states) = **92,160 states**.
- **Properties checked** (11; each has a natural-language statement and a formal-ish predicate in the report): the eight 0.2.0 properties (`redline-blocks`, `redline-blocks-regardless-of-config`, `redline-precedes-sequence`, `estop-dominance`, `forbidden-rule-classes-never-allowed`, `rule-matched-eligible-auto-approves`, `connection-layer-not-skipped`, `sequence-block-not-lifted`) plus the three default sequence-rule properties `seq-exfiltration-default-rule` (sensitive-tainted egress blocks regardless of later config), `seq-untrusted-execution-default-rule` (untrusted execute blocks when the exfiltration rule does not apply first) and `seq-exfiltration-precedes-untrusted` (rule-order precedence). The sequence properties are proven on the **composition** of the policy abstraction with a 5-variable / 7-term abstraction of the default rule mapping (`taintSensitive`/`taintUntrusted`/`egressAction`/`executeAction` → `exfiltration`/`untrusted`/`none`), checked against the real tracker/rules on every state (0 real states outside the rule model). **Custom sequence rules are not modeled.**
- **Negative controls (non-vacuity).** Six mutants run through a reference pipeline whose unmutated output is compared with the real `authorize` on all 92,160 states (0 mismatches): `remove-redline-layer`, `weaken-payment-redline`, `remove-estop-layer`, `remove-connection-layer`, `allow-forbidden-rule-class`, `remove-sequence-layer`. Each must produce a concrete witness; if any survives, `ok` is false. Shipped run: 11/11 properties hold (8 symbolic + exhaustive, 3 composite symbolic + exhaustive), 6/6 mutants caught, 13 policy variables / 13 policy terms (12 realizable), 5 rule variables / 7 rule terms, composite 91 terms, 0 real states outside either model.
- **What a pass means — and does not.** It means the listed properties hold across these representatives and the real code paths they exercise. It is **bounded model checking over a declared finite abstraction, not a general SMT proof**: it does not quantify over arbitrary catalogs, action ids, parameter shapes, rule sets or handler code; it does not cover hosts that bypass the guard, handlers that invoke tools directly, obfuscated parameters, or red-line regex evasion.

**Approval state machine (real `createGuard`)**
- `verifyApprovalStateMachine()` exhaustively replays **12,592 sequences of length 4** over three declared alphabets: `email-approval` (10 operations, 10,000 sequences); `catalog-redline` (6 operations, 1,296 sequences; mutable catalog swaps the action definition between call and execute); and **`state-binding`** (6 operations, 1,296 sequences; a confirmation approval is bound to state `state-a` and executed with `state-a` or stale `state-b`). Every prefix is checked.
- **Nine invariants**, each checked after every transition (50,368 checks each, 0 violations): the eight 0.3.0 invariants plus **`state-binding-prevents-stale-execute`** — an approved, unexpired request bound to a state digest, executed with a different digest, is refused with `APPR_STATE_CHANGED`, invokes no handler, and leaves the approval approved.
- **Coverage** (non-vacuity): allow-path executions (3,476), approved executions (59), handler failures consumed (26), pending/denied/expired/changed-params/replayed/missing-approval refusals (1,757 / 169 / 5 / 46 / 10 / 11,789), execute-time e-stop/sequence/red-line refusals (6 / 4 / 2), stale-state refusals (17), tainted calls blocked (490), red-line calls blocked (193), e-stop calls blocked (1,048). All required coverage keys are non-zero.
- **Negative controls:** three deliberately broken guard wrappers (a refused execute that still runs the handler; a successful execute that runs the handler twice; a stale-state execute refused with `APPR_STATE_CHANGED` that still runs the handler) are run over reduced alphabets and must be caught with an invariant witness — all three are.
- **What a pass means — and does not.** The state machine is checked over the declared operation alphabets and sequence length 4 against real guards; it is not a proof over arbitrary hosts, operations, TTLs, catalogs or handler implementations.

**Report format.** The JSON report records tool version, report schema version, declared domain, method, property statements/predicates/results, the mutant table with concrete witnesses, the approval state-machine results, assumptions, out-of-scope items, limits, reproduction commands, and environment. `generatedAt`, `nodeVersion` and `gitCommit` are **volatile**. `contentDigest = sha256Hex(canonicalJson(report without { generatedAt, nodeVersion, gitCommit, contentDigest }))`. `npm run formal:report` writes both files at the repo root; the freshness test compares regenerated non-volatile content (with the committed volatile values) to the committed JSON, Markdown and digest.

**CLI entry detection.** `import.meta.main` is used when available; otherwise (Node 24.0–24.1) `process.argv[1]` is compared with `import.meta.url` (basename `formal.ts` as a last resort for symlinked paths). Importing `formal.ts` is side-effect free; no `node:url` import is used at module top. The CLI starts without top-level await so the report generator can import `verifyGuardPolicy` from `formal.ts` without a deadlock.

## Design rules

1. **Deny by default.** Unknown actions are high-risk, irreversible, egress and destructive, and are never auto-allowed.
2. **Order is the spec.** e-stop → parameters → red lines → sequence/taint → connection → egress → permission → rule → risk. Each layer's tests live in `test/policy.test.ts`, `test/redlines.test.ts` and `test/sequence.test.ts`; the bounded properties of the order are checked in `test/formal.test.ts`.
3. **Blocked means the handler is never called.** Blocks and refusals are structured outcomes with an error code — never exceptions — and are audited.
4. **Approval binds the payload the human saw.** The fingerprint covers the exact normalized parameters; `execute` refuses anything else and consumes the approval once.
5. **Secrets are masked before the record exists.** Masking is inside the append path, so callers cannot accidentally write raw parameters through this API.
6. **Fail closed on bad input.** Invalid parameters, malformed tool arguments and missing approvers are refused, not coerced.
7. **Small and readable.** Zero dependencies, one concern per file, and a synchronous SHA-256 small enough to audit in one sitting — no framework, no build step, no transitive supply chain.
8. **Pure things stay pure.** `evaluate` and `preview` never execute, never create approvals and never write audit.

## Positioning: a patch for existing agent stacks

- **Not an agent framework or runtime.** There is no model client, no MCP server, no transport, no UI and no rewrite of your tool loop. It is one layer between "the model proposed a tool call" and "my handler runs".
- **Compared with writing it yourself.** The pieces here — conservative action catalog, fixed-order policy, TOCTOU-bound approvals, masking before write, hash-chained audit, adapters, tests — are the kind of thing each product re-implements slightly differently. Reading and adapting this is faster than rebuilding it, and the spec/format are small enough to audit.
- **Compared with general-purpose policy engines** (OPA/Rego, Cedar, and similar authorization systems): those are broader, more expressive policy languages for many resource types and distributed enforcement. omni-guard is deliberately much smaller and opinionated for LLM tool calls, with approval state, previews and audit included and no policy language to learn. If you need rich policy-as-code or organization-wide authorization, use a policy engine alongside (or instead of) this.
- **Compared with sandboxes and OS isolation.** Complementary, not a substitute. This is in-process policy; a sandbox contains what a compromised process can do. Use both for untrusted code.
- **Compared with governance/observability platforms.** Those centralize identity, evidence storage and alerting across an organization. omni-guard leaves persistence, identity, authentic approver UI, and external anchoring to you, and stays embeddable in a single product.
- **Fix one product now, stay compatible later.** The vocabulary, fingerprint format and audit chaining follow Omni, so adopting this does not close the door on the larger Trust OS later.

## Honest scope & limits

- **In-process guard, not a sandbox.** It cannot contain a hostile process running as the same user, and it cannot stop code that calls your handlers directly instead of going through the guard. Pair it with OS-level isolation for untrusted code.
- **Approvals are only trusted if the host's approve path is authentic.** `approve`/`deny`/`execute` are ordinary in-process functions; anyone who can call them can bypass policy. `approver` is a label, not an authenticated identity. Never expose `approve`/`execute` to the model or an untrusted caller.
- **What an approval binds — and what it does not.** It binds the action id, the frozen parameter snapshot (by fingerprint), optional host-supplied `stateDigest` and expiry. The digest is opaque: the guard does not verify that it reflects the real file/row/version; that is the host's job. It does **not** bind the handler implementation or the approver's real identity.
- **The MCP server is not an executor.** `guard_evaluate` is pure and `guard_verify` returns a pinned attestation; the server never runs a tool, creates an approval or writes audit. MCP transport/auth is the client's concern; the default server has no authentication.
- **Unchanged limit:** state outside the parameters.
- **Deny by default ≠ hard-block by default.** An unknown action falls through to explicit approval (high risk, irreversible, egress, destructive); it is hard-blocked only by red lines, the permission/connection layers, disabled egress or the e-stop. If you want unknown tools blocked outright, add a permission list or a red line.
- **The audit chain is tamper-evident, not tamper-proof.** It is not signed, MACed, encrypted or anchored outside the process. Editing, deleting or reordering the middle of a chain breaks verification, but anyone who can rewrite the whole chain can recompute a fresh valid one, and dropping events from the tail (or starting from an attacker-chosen prefix) cannot be detected without an external anchor. `createGuard({ audit })` only accepts a chain that verifies from seq 1.
- **Masking is best-effort.** It catches credential-looking keys and known credential shapes; a secret under an innocent key and in an unrecognised format is not detected. The handler's return value is passed through verbatim and never written to audit; handler error messages are returned bounded/redacted for known shapes but are not written to audit. Do not pass credentials as tool parameters.
- **Preview is bounded and best-effort.** It is a masked, length-capped summary — not a complete copy of the parameters and not an audit record. `evaluate` and `preview` are unaudited. Do not make a security decision from preview text alone; the approval binds the full parameters by fingerprint.
- **No persistence or keys.** Approvals and the audit chain live in memory; both are lost on restart unless you store the chain and pass it back as `audit`. There is no database, encryption, keychain, signing key or WORM storage. `crypto.randomUUID` is used for approval ids when available, with a time + counter fallback.
- **E-stop is an in-memory flag.** It takes effect for the next evaluation, is not audited by this library, and does not invalidate existing approvals — an approval that is still unexpired can run after `setEStop(false)` unless another layer blocks it.
- **Red lines and rules are heuristics, not proofs.** The dangerous-shell patterns can be evaded by obfuscation; the payment red line blocks all payment-ish actions by design; path containment is lexical only (no symlink/junction/URL decoding) and only inspects top-level `path`/`paths` parameters; rules are static allowlists with no runtime conditions. Your catalog's risk declarations are only as good as you make them.
- **Taint/sequence is heuristic, value-based taint — not a dataflow proof.** Only scalar string leaves of handler results are remembered (length 4..`maxValueLength`, truncated; at most 128 leaves / depth 8 scanned; only the first 4096 characters of a parameter string are scanned; at most `maxValuesPerLabel` values per label and 64 labels). Transforming, encoding, hashing, splitting or lengthening a value, or returning it as a non-string, drops or hides the taint; lookalike data can be flagged (false positives); and only the guard-observed calls + `markValue` populate it. A missing sequence block is not evidence that exfiltration is impossible. Labels and rules are configuration, not verified security policy.
- **Evidence ids are content hashes, not signatures or authentication.** `computeEvidenceId` binds an action id, a parameter fingerprint and a supply digest; anyone can recompute it, and `GuardContext.evidenceId` accepts any ≤128-character host string. The guard records the label; whether an evidence id is trustworthy depends on the host, the receipt/signature layer, and where the audit root is anchored.
- **The verification report is bounded.** `verifyGuardPolicy` / `verifyApprovalStateMachine` / `npm run formal` / `VERIFICATION.md` cover the listed properties over the declared finite domains (20 actions × 16 parameter representatives × 288 configurations = 92,160 policy states; 12,592 operation sequences × 4 steps = 50,368 transitions for the approval state machine; 9 invariants; 3 negative controls) and the real policy helpers/`createGuard` on those states. This is **bounded model checking, not a general SMT proof or a universal proof**: it does not cover arbitrary catalogs, rule sets, sequence-rule configurations (only the default rules are modeled symbolically; custom tag rules and session labels are test-covered, not modeled), shapes, hosts, handler code, concurrency or regex evasion. The policy mutant checks use a reference pipeline whose unmutated behaviour is compared with the real `authorize` on the same domain; the state machine uses a recording handler and, for the red-line re-check, a host-supplied mutable catalog wrapper. Passing demonstrates non-vacuity and agreement inside the declared bounds, not that the bounds are exhaustive. `generatedAt`, `nodeVersion` and `gitCommit` in the report are volatile and excluded from `contentDigest`; the report freshness test pins everything else.
- **No third-party security audit.** `0.2.x` is a preview; the API and formats may change before 1.0. Report vulnerabilities privately: see [`SECURITY.md`](SECURITY.md).
- **Packaging caveat.** `exports` points at TypeScript source so the package runs from a checkout on Node ≥ 22.18 without a build. Node's built-in type stripping refuses `.ts` files under `node_modules` (`ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`), so a plain `npm install` followed by a bare `import` on Node will not work until a built artifact is published; consume it from a checkout/vendored path, or bundle/transpile it yourself. Handlers receive parameters as `Record<string, unknown>`.
- **Not affiliated with The Omni Group.** "Omni" is used independently; no trademark claim is made.

## Relationship to Omni and sibling projects

`omni-guard` is **extracted/adapted from Omni and its [`omni-trust`](https://github.com/jiangyilun666/omni-trust) kernel** (Apache-2.0), repackaged as a single drop-in guard:

| part | origin |
| --- | --- |
| `hash.ts` (SHA-256, canonical JSON, `fingerprint`, `shortHash`) | adapted from `omni-trust/src/hash.ts` / Omni's `src/core/lib/hash.ts`; same output, so fingerprints match Omni's |
| `catalog.ts` | adapted from `omni-trust/src/risk.ts`: action-type / risk / reversibility vocabulary, unknown-action fallback, `defineAction` / `defineCatalog`; service is derived from the action id instead of stored |
| `policy.ts` | adapted from `omni-trust/src/kernel.ts`: fixed layer order, permissions, rule matching/validation, reason-key style; extended as noted below |
| `redlines.ts`, `paths.ts`, `mask.ts`, `audit.ts` | adapted from `omni-trust/src/redline.ts`, `paths.ts`, `audit.ts` (masking + hash chain); extended as noted below |
| approval fingerprinting | consistent with [`omni-connector-contract`](https://github.com/jiangyilun666/omni-connector-contract): fingerprint of the exact parameter payload, re-checked before execution |
| `guard.ts`, `preview.ts`, `adapters.ts` | new here: the single `createGuard` object with approval state machine, bounded preview and tool-loop adapters |
| `solver.ts` | adapted from [`agent-contract`](https://github.com/jiangyilun666/agent-contract)'s `src/agent_contract/formal.py` (Apache-2.0): DNF + per-variable domain-consistency reasoning; extended here with explicit finite domains, witnesses, a node budget and fail-loud unsupported handling |
| `sequence.ts`, `evidence.ts`, `formal.ts` | new here (0.2.0): cross-call taint/sequence layer, cross-repo evidence id + context/audit support, and the bounded policy verifier |

Notable differences from the `omni-trust` kernel (so nobody assumes identical behaviour):

- the guard is one configured object; `evaluate` is pure and `call` owns approvals, execution and audit;
- `confirm` and `approve` both use the approval flow, so `approvalRequired` is true for both (in Omni's kernel `confirm` is a dry-run confirmation handled outside the approval snapshot);
- `permissions` and `connectedServices` are optional layers (the kernel requires an agent and a connected-service list);
- `egressEnabled` as a record is an allowlist: only services mapped to `true` may egress (the kernel treats an unlisted service as enabled);
- rules target an exact action id with an optional `agentId`; forbidden classes additionally include `destructive`; a (possibly mis-declared) destructive action always needs approval;
- red lines are extended: credential-named keys with values count as credential egress, `paths` arrays are checked, execute-type actions are checked for dangerous command text, payment matching is by id segment, the egress-disabled rule blocks `send` and unknown actions, and audit-tamper also covers `guard.` / `trust.` prefixes;
- audit events carry `type`/`result` and approval fields, plus approval/execution lifecycle events and a masked `note`; refused `approve`/`deny` calls and e-stop toggles are not written to the chain.

Siblings: **[Omni](https://github.com/jiangyilun666/omni)** — self-hosted trustworthy digital employees; **[omni-trust](https://github.com/jiangyilun666/omni-trust)** — the policy/approval/audit/SSRF/vault kernel; **[omni-connector-contract](https://github.com/jiangyilun666/omni-connector-contract)** — connector protocol, manifests and approval-fingerprint primitives; **[omni-model-sign](https://github.com/jiangyilun666/omni-model-sign)** — provenance signatures for local model files; **[omni-receipt](https://github.com/jiangyilun666/omni-receipt)** — portable, dual-signed Agent Action Receipts; **[omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo)** — end-to-end demo running omni-guard, agent-supply and omni-receipt together as one evidence story.

## Tests

```bash
node --test
```

88 test cases, zero dependencies, no network:

- `test/hash.test.ts` — canonical JSON, SHA-256 against `node:crypto`, fingerprint stability/sensitivity.
- `test/catalog.test.ts` — definitions, service derivation, unknown fallback, normalization/validation, example catalog.
- `test/policy.test.ts` — risk → allow/confirm/approve, unknown actions, e-stop precedence, permissions, connection/egress switches, rule matching and expiry, forbidden rule classes, `validateRule`.
- `test/redlines.test.ts` — all nine red lines, path containment (POSIX and Windows), mass-delete boundary, segment-based payment matching, ordering/precedence.
- `test/audit.test.ts` — masking (including non-JSON input to the public helper), seq/prevHash chaining, JSON round-trip, tamper/edit/delete/reorder/duplicate detection.
- `test/guard.test.ts` — handler execution and audit, blocked calls never invoke the handler, handler failure handling, e-stop toggling, preview masking/bounds/purity, config validation, audit seeding and in-place event tamper detection.
- `test/approval.test.ts` — approval request bound to the fingerprint, mutation isolation of returned objects, approve/deny, TOCTOU mismatch and snapshot use, expiry and state errors, single-use/replay, e-stop after approval, `callWithApproval`.
- `test/adapters.test.ts` — `parseToolArguments`, OpenAI/Anthropic/MCP dispatch mapping, missing handlers, malformed arguments, `guardTool`.
- `test/sequence.test.ts` — tracker matching (exact vs substring), bounded memory/eviction, source labels, result propagation across transforms, declassify/`propagateResults`, custom rules and `appliesTo` AND semantics, default `seq.exfiltration` / `seq.untrusted-execution`, policy precedence, `evaluate` purity, approval re-check at `execute`, config validation.
- `test/evidence.test.ts` — vector A and `computeEvidenceId` validation, 0.1.0-compatible event hashing vs `evidenceId` hashing, append-time cleaning, allow-path `fingerprint` + `evidenceId` on executed events, blocked/approval/executed/refusal event storage, legacy chain continuation.
- `test/formal.test.ts` — solver domain reasoning and finite-domain witnesses/unsat/budget, plus the bounded verifier: exact domain sizes, all eleven properties (including the three default sequence-rule properties), the sequence-rule model refinement, mutant witnesses, refinement, reference-policy equivalence, `{ mutants: false }`, the `isCliEntry` fallback (`import.meta.main` absent), and a subprocess check that `node src/formal.ts` prints the JSON summary (now including the approval state machine) while importing `formal.ts` does not run the CLI.
- `test/state-binding.test.ts` — TOCTOU v2: state-bound approval flow, changed/missing/invalid state refusals, approval preservation on refusal, retry, unbound approvals, caller-object mutation isolation.
- `test/mcp.test.ts` — MCP message handling and a real stdio server process: initialize, tools/list, `guard_evaluate` allow/approve/block, `guard_verify` attestation matching `verification-report.json`.
- `test/approval-machine.test.ts` — bounded approval state-machine exploration over the real `createGuard`: exact sequence/transition counts (12,592 / 50,368), all nine invariants (each checked after every transition), exercise coverage for pending/denied/expired/changed-params/replayed/e-stop/sequence/red-line/stale-state paths, and three broken-guard negative controls with witnesses.
- `test/session-taint.test.ts` — 0.5.0 tag/session taint: `ActionDef.tags` normalization/validation, `appliesTo.tags` any-of, `TaintTracker.setSessionLabels` matching/bounds/clear, guard sequence blocks egress after a session `pii_read` tag and clears when the host clears.
- `test/report.test.ts` — committed verification report schema/version/summary/properties/mutants/machine assertions; `contentDigest` excludes only the volatile fields and changes with any non-volatile edit; regenerating with the committed volatile values reproduces both `verification-report.json` and `VERIFICATION.md` exactly (freshness against drift).

`npm run formal` (or `node src/formal.ts`) runs the bounded verifier and prints its JSON summary.

The normative behaviour is in [`SPEC.md`](SPEC.md). A `tsconfig.json` is included for strict, erasable-only typechecking (`tsc -p tsconfig.json`). This repository ships no devDependencies, so if you run that yourself, make Node's type definitions resolvable (for example by pointing `--typeRoots` at an existing `@types/node` install).

## Origin & license

Adapted from **[Omni](https://github.com/jiangyilun666/omni)** and its `omni-trust` kernel — a self-hosted desktop fleet of digital employees (Apache-2.0) — where the same policy gate, red lines, approval-snapshot fingerprints, masking and hash-chained audit guard real agent actions. "Omni" here refers to that project; this package is not affiliated with The Omni Group.

Apache-2.0. Copyright 2026 Omni contributors. See [`LICENSE`](LICENSE).