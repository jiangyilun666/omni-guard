/**
 * omni-guard — shared types and vocabulary.
 *
 * The value sets (action type, risk level, reversibility, verdict) mirror
 * Omni's policy kernel and omni-connector-contract (`src/core/policy/risk.ts`
 * and `omni-connector-contract/src/types.ts`). They are part of the JSON shape
 * of decisions, previews and audit events.
 */
import type { SequenceOptions, TaintTracker } from './sequence.ts';

export const ACTION_TYPES = ['read', 'write', 'execute', 'send'] as const;
export type ActionType = (typeof ACTION_TYPES)[number];

export const RISK_LEVELS = ['low', 'medium', 'high'] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];

export const REVERSIBILITIES = ['reversible', 'compensable', 'irreversible'] as const;
export type Reversibility = (typeof REVERSIBILITIES)[number];

export const VERDICTS = ['allow', 'confirm', 'approve', 'block'] as const;
export type Verdict = (typeof VERDICTS)[number];

/** A plain JSON object passed to a tool handler. */
export type GuardParams = Record<string, unknown>;

/** A tool implementation. It receives its own copy of the normalized parameters. */
export type ToolHandler<T = unknown> = (params: GuardParams) => T | Promise<T>;

/** Risk classification of one action, as declared by the integrating product. */
export interface ActionDef {
  /** Action id, conventionally `service.verb` (e.g. `email.send`). */
  id: string;
  type: ActionType;
  riskLevel: RiskLevel;
  reversibility: Reversibility;
  /** True when the action carries content off the machine. `send` always egresses. */
  egress: boolean;
  /** Destructive even locally. */
  destructive?: boolean;
  /**
   * Optional host tags. Sequence rules can require any of them via
   * `SequenceAppliesTo.tags`; TrustGate derives these from its policy tags so
   * its tag-taint rules can be re-evaluated by the guard (0.5.0).
   */
  tags?: readonly string[];
  /** Optional i18n key; defaults to `action.<id>`. */
  labelKey?: string;
}

/** An ActionDef after validation and normalization, as stored in a catalog. */
export interface ResolvedActionDef extends ActionDef {
  /** First dot-separated segment of the id (or the whole id when there is no dot). */
  service: string;
  destructive: boolean;
  labelKey: string;
  /** Normalized host tags (absent when none were declared). */
  tags?: readonly string[];
}

export interface ActionCatalog {
  /** Number of declared actions. */
  readonly size: number;
  /** Declared action ids, in catalog order. */
  readonly ids: readonly string[];
  /** True only for declared actions. */
  has(id: string): boolean;
  /** The declared definition, or `undefined` for an unknown action. */
  find(id: string): ResolvedActionDef | undefined;
  /** The declared definition, or the deny-by-default unknown-action definition. */
  get(id: string): ResolvedActionDef;
}

/** A red-line predicate that matched. */
export interface RedlineHit {
  id: string;
  labelKey: string;
}

/** The sequence rule that matched. `labels` are the matched labels relevant to the rule. */
export interface SequenceHit {
  ruleId: string;
  labelKey: string;
  labels: string[];
}

/**
 * A structured auto-approval allowlist (never a regex).
 *
 * Matching requires the exact `action` id, every pattern entry to be present
 * on the top-level parameters and to equal one of its allowed strings (or the
 * wildcard element `'*'`). Expired rules and rules for high-risk,
 * irreversible, egress, send or destructive actions never match.
 */
export interface AutoApprovalRule {
  id: string;
  action: string;
  /** When set, the rule only applies to this agent id. */
  agentId?: string;
  paramsPattern: ReadonlyArray<{ key: string; allowed: readonly string[] }>;
  /** Defaults to true. */
  enabled?: boolean;
  /** Epoch milliseconds. */
  expiresAt: number;
}

/** The result of evaluating one action request. */
export interface Decision {
  action: string;
  service: string;
  /** False when the action is not declared in the catalog. */
  known: boolean;
  verdict: Verdict;
  riskLevel: RiskLevel;
  reversibility: Reversibility;
  actionType: ActionType;
  egress: boolean;
  destructive: boolean;
  /** True when the verdict is `approve` or `confirm`: an approval request is required. */
  approvalRequired: boolean;
  /** True when the verdict needs a dry-run preview (always for `approve`). */
  requiresDryRun: boolean;
  /** Rule id when an auto-approval rule produced `allow`. */
  autoApprovedBy?: string;
  /** The matching red line, when the verdict is `block` because of one. */
  redline?: RedlineHit;
  /** The matching sequence rule, when the verdict is `block` because of one. */
  sequence?: SequenceHit;
  reasonKeys: string[];
  errorCode?: string;
}

/** Bounded, masked display object for a proposed call. Never contains raw secrets. */
export interface ActionPreview {
  action: string;
  service: string;
  known: boolean;
  actionType: ActionType;
  riskLevel: RiskLevel;
  reversibility: Reversibility;
  egress: boolean;
  destructive: boolean;
  /** Best display candidate from the parameters (masked and bounded), else the action id. */
  resource: string;
  /** SHA-256 of the canonical, normalized parameters; `''` when the parameters are invalid. */
  fingerprint: string;
  /** Masked and length-bounded summary of the parameters (not a complete copy). */
  params: Record<string, unknown>;
  /** True when any value, key, item or the whole preview was shortened. */
  truncated: boolean;
  notes: string[];
}

export const AUDIT_EVENT_TYPES = [
  'blocked',
  'approval_requested',
  'approval_approved',
  'approval_denied',
  'executed',
] as const;
export type AuditEventType = (typeof AUDIT_EVENT_TYPES)[number];

export const AUDIT_RESULTS = [
  'success',
  'failure',
  'blocked',
  'pending',
  'approved',
  'denied',
] as const;
export type AuditResult = (typeof AUDIT_RESULTS)[number];

/** One record of the append-only, hash-chained audit log. */
export interface GuardAuditEvent {
  id: string;
  seq: number;
  prevHash: string;
  hash: string;
  ts: number;
  type: AuditEventType;
  /** Who initiated the operation (or the approver for approval decisions). */
  actor: string;
  /** Configured agent id, or `'unknown'`. */
  agent: string;
  action: string;
  service: string;
  resource: string;
  riskLevel: RiskLevel;
  verdict: Verdict;
  result: AuditResult;
  /** Parameters after masking. Raw secrets are never stored. */
  paramsMasked: Record<string, unknown>;
  reasonKeys: string[];
  requestId?: string;
  errorCode?: string;
  approvalId?: string;
  approver?: string;
  fingerprint?: string;
  /** Bounded, masked free-text note (currently the deny reason). */
  note?: string;
  /**
   * Caller-supplied evidence id for the call/execute this event belongs to
   * (≤128 chars, trimmed, shape-redacted). Absent on 0.1.0-style events and on
   * events whose context carried none; hashed only when present (SPEC §11).
   */
  evidenceId?: string;
}

export interface AuditVerdict {
  ok: boolean;
  checked: number;
  brokenAtSeq?: number;
  reason?: 'hash-mismatch' | 'prev-mismatch' | 'sequence-gap' | 'id-mismatch';
}

/** Per-call context. These fields only affect audit labels, never policy. */
export interface GuardContext {
  /** Audit label for who initiated this operation. Defaults to the guard's actor. */
  actor?: string;
  /** Correlation id copied to audit events (bounded to 80 characters). */
  requestId?: string;
  /**
   * Evidence id copied to the audit events written for this call/execute
   * (blocked, approval_requested, executed, refusals). Non-empty, trimmed,
   * shape-redacted, at most 128 characters; undefined or blank → absent. Any
   * string scheme is accepted (e.g. `computeEvidenceId(...)`, 64 hex).
   */
  evidenceId?: string;
  /**
   * Optional resource-state commitment (opaque, non-empty string ≤256 chars),
   * e.g. sha256(content) or a row version. On `call` it binds the approval to
   * that state; on `execute` the same value must be presented, otherwise the
   * execute is refused with APPR_STATE_CHANGED. It never affects policy.
   */
  stateDigest?: string;
}

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'consumed';

/** Public, parameter-free view of an approval (safe to show in a UI). */
export interface ApprovalView {
  approvalId: string;
  action: string;
  status: ApprovalStatus;
  verdict: 'confirm' | 'approve';
  fingerprint: string;
  /**
   * Resource-state commitment the approval was bound to (host-supplied opaque
   * digest), or absent when the host did not bind a state. The same digest must
   * be presented at execute (TOCTOU v2); a mismatch refuses with APPR_STATE_CHANGED.
   */
  stateDigest?: string;
  preview: ActionPreview;
  createdAt: number;
  expiresAt: number;
  approver?: string;
  decidedAt?: number;
  consumedAt?: number;
  denyReason?: string;
}

/** Result of `approve` / `deny`. */
export type ApprovalUpdate =
  | { ok: true; approval: ApprovalView }
  | { ok: false; approvalId: string; errorCode: string };

export interface SuccessOutcome<T = unknown> {
  status: 'success';
  action: string;
  /** How the call was authorized. */
  verdict: 'allow' | 'confirm' | 'approve';
  /** Whatever the handler returned. Passed through verbatim (not redacted, not audited). */
  result: T;
  decision: Decision;
  approvalId?: string;
  approver?: string;
}

export interface FailureOutcome {
  status: 'failure';
  action: string;
  errorCode: string;
  /** Bounded, secret-shape-redacted message. Returned to the caller; not written to audit. */
  message?: string;
  decision?: Decision;
  approvalId?: string;
}

export interface BlockedOutcome {
  status: 'blocked';
  action: string;
  errorCode: string;
  reasonKeys: string[];
  /** The blocking decision when policy was evaluated; absent for dispatcher-level errors. */
  decision?: Decision;
  redline?: RedlineHit;
  approvalId?: string;
  message?: string;
}

export interface ApprovalRequiredOutcome {
  status: 'approval_required' | 'confirmation_required';
  action: string;
  approvalId: string;
  /** Fingerprint of the exact parameters the approval is bound to. */
  fingerprint: string;
  /** Resource-state commitment the approval is bound to, if the host supplied one. */
  stateDigest?: string;
  preview: ActionPreview;
  expiresAt: number;
  decision: Decision;
  reasonKeys: string[];
}

export type CallOutcome<T = unknown> =
  | SuccessOutcome<T>
  | FailureOutcome
  | BlockedOutcome
  | ApprovalRequiredOutcome;

/**
 * Outcomes of `execute` and `callWithApproval`: they never return an approval
 * request, so anything other than `success` carries an `errorCode`.
 */
export type ResolvedOutcome<T = unknown> = SuccessOutcome<T> | FailureOutcome | BlockedOutcome;

/** What a host-side approver callback may return to `callWithApproval`. */
export interface ApprovalDecider {
  /** Identity recorded as the approver. Must be a non-empty string. */
  approver: string;
  /**
   * Return / resolve true to approve, false to deny. Defaults to true.
   * A thrown error is treated as a denial.
   */
  decide?: (request: ApprovalView) => boolean | Promise<boolean>;
}

export interface GuardOptions {
  /** Action catalog. Takes precedence over `actions`. Defaults to the example catalog. */
  catalog?: ActionCatalog;
  /** Build the catalog from this list instead of using the example catalog. */
  actions?: readonly ActionDef[];
  /** Agent id, or an object carrying the id and permissions. */
  agent?: string | { id: string; permissions?: readonly string[] };
  /**
   * Permission strings: exact `service.action` ids or `service.*`.
   * When neither this nor `agent.permissions` is given, the permission layer is skipped.
   */
  permissions?: readonly string[];
  /**
   * Services the host has connected: `service.action` ids or `service.*`.
   * When given (even empty), actions of other services are blocked. When omitted, the check is skipped.
   */
  connectedServices?: readonly string[];
  /**
   * Egress switch. `true`/omitted enables egress for every service; `false` disables it everywhere;
   * a record enables egress only for services mapped to `true`.
   */
  egressEnabled?: boolean | Readonly<Record<string, boolean>>;
  /** Lexical roots that file `path` / `paths` parameters must stay inside. */
  allowedRoots?: readonly string[];
  /** Structured auto-approval allowlists. */
  rules?: readonly AutoApprovalRule[];
  /** Initial emergency-stop state (default false). */
  eStop?: boolean;
  /** Injectable clock returning epoch milliseconds (default `Date.now`). */
  now?: () => number;
  /** Existing audit chain to continue. Must be a complete, valid chain starting at seq 1. */
  audit?: readonly GuardAuditEvent[];
  /** Lifetime of an approval request in milliseconds (default 5 minutes). */
  approvalTtlMs?: number;
  /** Default audit actor; falls back to the agent id, then `'host'`. */
  actor?: string;
  /** Upper bound for the serialized preview params (default 2000, minimum 200). */
  previewMaxChars?: number;
  /**
   * Cross-call taint / sequence configuration. When omitted the sequence layer
   * is skipped. When present, handler results may taint later calls; see
   * `SequenceOptions` and SPEC §4/§9.
   */
  sequence?: SequenceOptions;
}

export interface Guard {
  readonly catalog: ActionCatalog;
  /** Current emergency-stop state. Set it with `setEStop`. */
  readonly eStop: boolean;
  /**
   * The taint tracker created from `options.sequence`, or undefined when the
   * sequence layer is not configured. Hosts can call `markValue` on it to add
   * values the guard did not observe itself.
   */
  readonly taint?: TaintTracker;
  /** Pure policy evaluation. Never calls a handler, never writes audit, never creates an approval. */
  evaluate(actionId: string, params?: unknown, context?: GuardContext): Decision;
  /** Pure, bounded, masked dry-run preview. Never calls a handler, never writes audit. */
  preview(actionId: string, params?: unknown): ActionPreview;
  /** Evaluate, then execute / ask for approval / block. Never throws for handler or policy failures. */
  call<T = unknown>(
    actionId: string,
    params: unknown,
    handler: ToolHandler<T>,
    context?: GuardContext,
  ): Promise<CallOutcome<T>>;
  /** Approve a pending, unexpired request. `approver` is an identity label, not an authenticated token. */
  approve(approvalId: string, approver: string): ApprovalUpdate;
  /** Deny a pending, unexpired request. */
  deny(approvalId: string, approver: string, reason?: string): ApprovalUpdate;
  /** Parameter-free view of an approval, or undefined. */
  getApproval(approvalId: string): ApprovalView | undefined;
  /**
   * Execute an approved request once. Without `params`, the frozen snapshot is used.
   * With `params`, their fingerprint must equal the approved fingerprint. If the
   * approval was bound to a `context.stateDigest`, the execute must present the same
   * digest or it is refused with APPR_STATE_CHANGED (TOCTOU v2).
   */
  execute<T = unknown>(
    approvalId: string,
    handler: ToolHandler<T>,
    params?: unknown,
    context?: GuardContext,
  ): Promise<ResolvedOutcome<T>>;
  /** `call`, and if approval is required ask `approver` (string, or `{ approver, decide }`), then execute. */
  callWithApproval<T = unknown>(
    actionId: string,
    params: unknown,
    handler: ToolHandler<T>,
    approver: string | ApprovalDecider,
    context?: GuardContext,
  ): Promise<ResolvedOutcome<T>>;
  setEStop(active: boolean): void;
  /** A shallow copy of the append-only chain. Treat the events as immutable. */
  audit(): readonly GuardAuditEvent[];
  /** Verify sequence numbers, previous hashes and each recomputed hash. */
  verifyAudit(): AuditVerdict;
}

/** OpenAI / Anthropic / MCP style tool call. */
export interface ToolCall {
  name: string;
  /** OpenAI style: JSON string (or already-parsed object). Takes precedence over `input`. */
  arguments?: unknown;
  /** Anthropic / MCP style: object. */
  input?: unknown;
}

export type ParseToolArgumentsResult =
  | { ok: true; value: GuardParams }
  | { ok: false; errorCode: 'GUARD_INVALID_ARGUMENTS'; message: string };

/** A tool wrapped by `guardTool`. */
export type GuardedTool<T = unknown> = (
  params: unknown,
  context?: GuardContext,
) => Promise<CallOutcome<T>>;

/** A drop-in tool-call dispatcher built by `createToolDispatcher`. */
export type ToolDispatcher<T = unknown> = (
  call: ToolCall,
  context?: GuardContext,
) => Promise<CallOutcome<T>>;
