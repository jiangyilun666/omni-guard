# Security policy

`omni-guard` is a security-adjacent library; reports are taken seriously.

- **Reporting:** use GitHub **Security → Advisories → Report a vulnerability** on this repository
  (private vulnerability reporting). Do not put exploit details in a public issue.
- **Version:** `0.1.x` is a preview and has **not** had a third-party security audit. Do not rely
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

Reports most useful to us: a way through the documented policy order (e.g. a rule or permission
lifting a red line), an approval executing parameters that do not fingerprint to the approved
snapshot, replay of a consumed or expired approval, a blocked/invalid call still invoking a
handler, a secret listed in `SPEC.md` §11.2 surviving `maskParams` or appearing in a preview, or a
chain edit that `verifyGuardAudit` accepts. Environment limitations already listed above (direct
in-process access, host-authenticated approval paths, unrecognised secret formats, obfuscated
shell, filesystem symlinks) are outside the scope of this library.
