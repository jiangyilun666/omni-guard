# Security policy

`omni-guard` is a security-adjacent library; reports are taken seriously.

- **Reporting:** use GitHub **Security → Advisories → Report a vulnerability** on this repository
  (private vulnerability reporting). Do not put exploit details in a public issue.
- **Version:** `0.2.x` is a preview and has **not** had a third-party security audit. Do not rely
  on it as your only control for destructive, regulated or high-value actions without independent
  review.

## Trust model and scope

`omni-guard` is an in-process policy, approval, preview and audit layer for tool calls that the
host routes through it. The host owns the process, the handlers, persistence, the approval UI and
the real security boundary.

- It is **not a sandbox** and does not isolate code. Code that calls handlers or `guard.approve` /
  `guard.execute` directly bypasses the guard entirely.
- **Approvals are only trusted if the host's approve path is authentic.** The `approver` argument
  is an identity label, not an authenticated or signed token. `approve` / `deny` / `execute` are
  ordinary in-process functions; never expose them to the model or to an untrusted caller.
- An approval binds the action id, the frozen normalized parameter snapshot (by SHA-256
  fingerprint) and its expiry. It does **not** bind the handler implementation, the approver's
  identity, or state outside the parameters. Policy is re-evaluated at `execute` time with the
  guard's current configuration.
- **Unknown actions are not hard-blocked by default.** They fall through to explicit approval
  (high risk, irreversible, egress, destructive). They are hard-blocked when a red line, the
  permission/connection layer, disabled egress or the e-stop applies. "Deny by default" means
  "never auto-allowed".
- **The audit chain is tamper-evident, not tamper-proof.** It is not signed, MACed, encrypted or
  anchored externally. Editing, deleting or reordering the middle of a chain is detected by
  `verifyGuardAudit`; rewriting the whole chain, or dropping events from the tail, is not. The
  host must persist and (if needed) externally anchor `auditRoot()`.
- **Masking is best-effort.** Credential-looking keys and documented credential shapes are
  covered (see `SPEC.md` §11.2); a secret under an innocent key and in an unrecognised format is
  not. Handler results are returned verbatim and are not written to audit; handler error messages
  are returned bounded and redacted for known shapes only. The chain contains no lock or access
  control of its own.
- **Preview is a bounded, masked summary** and is not an audit record. `evaluate` and `preview`
  are pure and unaudited. Do not make a security decision from preview text alone; the approval
  binds the full parameters by fingerprint.
- **Red lines, path checks and rules are heuristics.** Dangerous-shell patterns can be evaded by
  obfuscation. Path containment is lexical and does not resolve symlinks, junctions, Windows short
  names or URL-encoded characters; it only inspects top-level `path` / `paths` parameters. Rules
  are static allowlists without runtime conditions, and the catalog's risk declarations are only
  as good as the integrator makes them.
- **No persistence, keys or network.** Approvals and the audit chain live in memory; there is no
  database, keychain, signature, encryption or external anchoring, and the package makes no
  network calls.
- **Cross-call taint/sequence is heuristic value-based taint, not a dataflow proof (0.2.0).** Only
  scalar string leaves of handler results are remembered (bounded length, count and scan budget).
  Changing, encoding, hashing or splitting a value drops or hides taint; values are tracked by
  their first `maxValueLength` characters; only the first 4096 characters of a parameter string
  are scanned; lookalike data can be flagged (false positives). The layer is off unless
  `createGuard({ sequence })` is configured. A missing sequence block says nothing about whether
  exfiltration is possible.
- **Evidence ids are content hashes, not signatures or authentication (0.2.0).**
  `computeEvidenceId` binds an action id, a parameter fingerprint and a supply digest; anyone can
  recompute it. `GuardContext.evidenceId` accepts any non-empty ≤128-character host string and is
  recorded on call/execute audit events; the guard does not verify that the id is meaningful.
  Trust in an evidence id depends on the host, the receipt/signature layer and where the audit
  root is anchored.
- **The formal verifier is bounded (0.2.0).** `verifyGuardPolicy` / `npm run formal` checks the
  listed properties over a declared finite abstraction (20 actions × 16 parameter
  representatives × 288 configurations = 92,160 states) against the real policy helpers. It is not
  a general SMT proof and does not cover arbitrary catalogs, shapes, handler code, host bypasses,
  obfuscated parameters or red-line regex evasion. The mutant negative controls use a reference
  pipeline that is compared with the real `authorize` on the same domain; they demonstrate
  non-vacuity inside the domain, not that the domain is exhaustive.

Reports most useful to us: a way through the documented policy order (e.g. a rule or permission
lifting a red line, or a sequence hit lifted by an approval or later layer), an approval executing
parameters that do not fingerprint to the approved snapshot, replay of a consumed or expired
approval, a blocked/invalid call still invoking a handler, a secret listed in `SPEC.md` §11.2
surviving `maskParams` or appearing in a preview, an event without `evidenceId` whose hash differs
from the 0.1.0 algorithm (or an `evidenceId` that is not covered by the hash), or a chain edit
that `verifyGuardAudit` accepts. Environment limitations already listed above (direct in-process
access, host-authenticated approval paths, unrecognised secret formats, obfuscated shell,
filesystem symlinks, heuristic taint, bounded verification) are outside the scope of this
library.
