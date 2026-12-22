/**
 * Cross-call taint / sequence detection (bounded, heuristic).
 *
 * A value returned by one tool call is remembered together with the labels
 * that apply to it (for example `pii`, `secret`, `credential`, `untrusted`).
 * When a later call carries such a value as a parameter — exactly, or as a
 * substring for tracked strings of at least 8 characters — the sequence layer
 * may block the call before any connection, egress, permission, rule or risk
 * evaluation. This catches "read a secret, then send it out" and "read
 * untrusted input, then execute it" patterns that per-call policy cannot see.
 *
 * This is value-based taint, not a dataflow proof:
 * - only scalar string values are tracked (length 4..maxValueLength), not
 *   numbers, keys or derived values;
 * - changing a value (encoding, reformatting, hashing, splitting) drops the
 *   taint, so a determined transform evades it;
 * - lookalike data (a returned string that happens to appear in later
 *   parameters) can be flagged: false positives are possible;
 * - memory is bounded: at most `maxValuesPerLabel` values per label, a fixed
 *   number of labels, a fixed leaf/depth scan budget and length caps.
 *
 * Default rules (when `rules` is omitted):
 * - `seq.exfiltration`: labels `pii`, `secret`, `credential` + an egress action
 *   (send actions are normalized to `egress: true`);
 * - `seq.untrusted-execution`: label `untrusted` + an `execute`-type action.
 *
 * Providing `rules` replaces the default set; spread `DEFAULT_SEQUENCE_RULES`
 * if you want the defaults plus your own. A rule blocks when at least one
 * matched label is in `rule.labels` and every specified `appliesTo` condition
 * holds (AND); rules are evaluated in array order and the first hit wins.
 */
import { GuardConfigError } from './errors.ts';
import { ACTION_TYPES, RISK_LEVELS } from './types.ts';
import type { ActionType, RiskLevel, ResolvedActionDef, SequenceHit } from './types.ts';

/** Default cap on remembered values per label. */
export const DEFAULT_SEQUENCE_MAX_VALUES_PER_LABEL = 512;
/** Default maximum length of one remembered value (longer results are truncated). */
export const DEFAULT_SEQUENCE_MAX_VALUE_LENGTH = 256;
/** Minimum string length recorded/tracked as a value. */
export const SEQUENCE_MIN_VALUE_LENGTH = 4;
/** Tracked values at least this long also match as substrings of a parameter string. */
export const SEQUENCE_SUBSTRING_MIN_LENGTH = 8;
/** Hard cap on the number of distinct labels remembered (memory bound). */
export const MAX_SEQUENCE_LABELS = 64;
/** Hard cap on the number of string leaves inspected in one value. */
export const MAX_SEQUENCE_LEAVES = 128;
/** Hard cap on nesting depth inspected in one value. */
export const MAX_SEQUENCE_DEPTH = 8;
/** Hard cap on how many characters of one parameter string are scanned. */
export const MAX_SEQUENCE_SCAN_CHARS = 4096;
/** Hard cap on `maxValuesPerLabel` (larger values are clamped). */
export const MAX_SEQUENCE_VALUES_PER_LABEL_LIMIT = 10_000;
/** Hard cap on `maxValueLength` (larger values are clamped). */
export const MAX_SEQUENCE_VALUE_LENGTH_LIMIT = 4096;

/** Conditions on the action definition; all specified conditions must hold (AND). */
export interface SequenceAppliesTo {
  types?: readonly ActionType[];
  egress?: boolean;
  destructive?: boolean;
  riskLevels?: readonly RiskLevel[];
  /** Any of these host tags on the resolved action makes the condition hold (0.5.0). */
  tags?: readonly string[];
}

/** One sequence rule: any matched label in `labels` + `appliesTo` ⇒ block. */
export interface SequenceRule {
  /** Stable rule id, e.g. `seq.exfiltration`. */
  id: string;
  /** Labels, at least one of which must be matched. */
  labels: readonly string[];
  /** i18n key placed in `reasonKeys` and `decision.sequence.labelKey`. */
  labelKey: string;
  /** Action conditions (AND). Omitted → applies to every action. */
  appliesTo?: SequenceAppliesTo;
}

export interface SequenceOptions {
  /**
   * Action id → labels applied to strings returned by that action.
   * Exact action ids win; the fallbacks `service.*` and `*` are also honoured.
   */
  sources: Readonly<Record<string, readonly string[]>>;
  /** Rules to evaluate; omitted → `DEFAULT_SEQUENCE_RULES`. Provided → replaces the defaults. */
  rules?: readonly SequenceRule[];
  /** Remember at most this many values per label (default 512, clamped to 1..10000). */
  maxValuesPerLabel?: number;
  /** Truncate remembered values to this length (default 256, clamped to 4..4096). */
  maxValueLength?: number;
  /** Actions that declassify their result: no labels are recorded on their returned strings. */
  declassifyActions?: readonly string[];
  /**
   * Propagate the labels of tainted parameters consumed by a call to its
   * returned strings (default true). When false, results only get the
   * action's configured source labels.
   */
  propagateResults?: boolean;
}

/** The default rule set (see module comment). */
export const DEFAULT_SEQUENCE_RULES: readonly SequenceRule[] = Object.freeze([
  Object.freeze({
    id: 'seq.exfiltration',
    labelKey: 'sequence.exfiltration',
    labels: Object.freeze(['pii', 'secret', 'credential']) as readonly string[],
    appliesTo: Object.freeze({ egress: true }),
  }),
  Object.freeze({
    id: 'seq.untrusted-execution',
    labelKey: 'sequence.untrustedExecution',
    labels: Object.freeze(['untrusted']) as readonly string[],
    appliesTo: Object.freeze({ types: Object.freeze(['execute']) as readonly ActionType[] }),
  }),
]);

/** Read-only view of the taint state plus the operations the guard uses. */
export interface TaintTracker {
  readonly rules: readonly SequenceRule[];
  readonly declassifyActions: readonly string[];
  readonly propagateResults: boolean;
  readonly maxValuesPerLabel: number;
  readonly maxValueLength: number;
  /** Remember every scalar string leaf of `value` (length ≥ 4, bounded) under `labels`. */
  markValue(value: unknown, labels: readonly string[], sourceAction?: string): void;
  /**
   * Labels matched by `value`: session labels set by the host plus labels of
   * tracked values found in string leaves (no mutation, sorted). Session labels
   * are call-independent taints; value labels come from handler results.
   */
  match(value: unknown): string[];
  /**
   * Replace the call-independent session labels (TrustGate's tag taints, 0.5.0).
   * Bounded to MAX_SEQUENCE_LABELS, cleaned like value labels. Does not change
   * remembered values. Pass `[]` to clear.
   */
  setSessionLabels(labels: readonly string[]): void;
  /** Copy of the current session labels, sorted. */
  sessionLabels(): string[];
  /** Configured source labels for an action (exact id, then `service.*`, then `*`). */
  sourceLabels(actionId: string): string[];
  /**
   * Record labels on the string leaves of a handler result. `consumedLabels`
   * are the labels of tainted parameters consumed by the call (computed before
   * the handler ran); they are propagated unless `propagateResults` is false.
   * Returns the labels applied (empty for a declassify action or when no
   * label applies).
   */
  recordResult(actionId: string, result: unknown, consumedLabels?: readonly string[]): string[];
  /** Total number of remembered values across all labels. */
  size(): number;
  /** Copy of the remembered values, keyed by label, oldest first. */
  snapshot(): Record<string, string[]>;
}

/** Shared taint state attached to a `PolicyContext` / guard. */
export interface SequenceContext {
  tracker: TaintTracker;
}

function cleanLabel(value: unknown): string {
  return typeof value === 'string' ? value.trim().slice(0, 64) : '';
}

function cleanLabels(values: unknown): string[] {
  if (!Array.isArray(values)) return [];
  const out: string[] = [];
  for (const raw of values) {
    const label = cleanLabel(raw);
    if (label !== '' && !out.includes(label)) out.push(label);
  }
  return out;
}

function configError(message: string, issue: string): GuardConfigError {
  return new GuardConfigError('GUARD_CONFIG_INVALID', `omni-guard: ${message}`, [issue]);
}

function boundedInteger(value: unknown, fallback: number, min: number, max: number, name: string): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value) || value < min) {
    throw configError(`sequence.${name} must be an integer >= ${min}`, `sequence.${name}`);
  }
  return Math.min(value, max);
}

function validateRules(rules: readonly SequenceRule[]): readonly SequenceRule[] {
  if (!Array.isArray(rules)) throw configError('sequence.rules must be an array', 'sequence.rules');
  return rules.map((rule, index) => {
    if (rule === null || typeof rule !== 'object') {
      throw configError(`sequence.rules[${index}] must be an object`, `sequence.rules[${index}]`);
    }
    const id = typeof rule.id === 'string' ? rule.id.trim() : '';
    const labelKey = typeof rule.labelKey === 'string' ? rule.labelKey.trim() : '';
    const labels = cleanLabels(rule.labels);
    if (id === '') throw configError(`sequence.rules[${index}].id must be a non-empty string`, `sequence.rules[${index}].id`);
    if (labelKey === '') {
      throw configError(`sequence.rules[${index}].labelKey must be a non-empty string`, `sequence.rules[${index}].labelKey`);
    }
    if (labels.length === 0) {
      throw configError(`sequence.rules[${index}].labels must be a non-empty array of strings`, `sequence.rules[${index}].labels`);
    }
    const appliesTo = rule.appliesTo;
    if (appliesTo !== undefined) {
      if (appliesTo === null || typeof appliesTo !== 'object' || Array.isArray(appliesTo)) {
        throw configError(`sequence.rules[${index}].appliesTo must be an object`, `sequence.rules[${index}].appliesTo`);
      }
      if (appliesTo.types !== undefined) {
        if (
          !Array.isArray(appliesTo.types) ||
          appliesTo.types.some((type: unknown) => !ACTION_TYPES.includes(type as ActionType))
        ) {
          throw configError(`sequence.rules[${index}].appliesTo.types must be action types`, `sequence.rules[${index}].appliesTo.types`);
        }
      }
      if (appliesTo.riskLevels !== undefined) {
        if (
          !Array.isArray(appliesTo.riskLevels) ||
          appliesTo.riskLevels.some((level: unknown) => !RISK_LEVELS.includes(level as RiskLevel))
        ) {
          throw configError(
            `sequence.rules[${index}].appliesTo.riskLevels must be risk levels`,
            `sequence.rules[${index}].appliesTo.riskLevels`,
          );
        }
      }
      if (appliesTo.tags !== undefined) {
        if (!Array.isArray(appliesTo.tags) || appliesTo.tags.some((tag: unknown) => typeof tag !== 'string' || tag.trim() === '')) {
          throw configError(
            `sequence.rules[${index}].appliesTo.tags must be an array of non-empty strings`,
            `sequence.rules[${index}].appliesTo.tags`,
          );
        }
      }
      if (appliesTo.egress !== undefined && typeof appliesTo.egress !== 'boolean') {
        throw configError(`sequence.rules[${index}].appliesTo.egress must be a boolean`, `sequence.rules[${index}].appliesTo.egress`);
      }
      if (appliesTo.destructive !== undefined && typeof appliesTo.destructive !== 'boolean') {
        throw configError(
          `sequence.rules[${index}].appliesTo.destructive must be a boolean`,
          `sequence.rules[${index}].appliesTo.destructive`,
        );
      }
    }
    return {
      id,
      labelKey,
      labels,
      ...(appliesTo !== undefined
        ? {
            appliesTo: {
              ...(appliesTo.types !== undefined ? { types: [...appliesTo.types] } : {}),
              ...(appliesTo.egress !== undefined ? { egress: appliesTo.egress } : {}),
              ...(appliesTo.destructive !== undefined ? { destructive: appliesTo.destructive } : {}),
              ...(appliesTo.riskLevels !== undefined ? { riskLevels: [...appliesTo.riskLevels] } : {}),
              ...(appliesTo.tags !== undefined ? { tags: [...new Set((appliesTo.tags as readonly string[]).map((tag) => tag.trim()))] } : {}),
            },
          }
        : {}),
    };
  });
}

function servicePrefix(actionId: string): string {
  const dot = actionId.indexOf('.');
  return dot > 0 ? actionId.slice(0, dot) : actionId;
}

/** True when every specified `appliesTo` condition holds for `def`. */
export function sequenceApplies(rule: SequenceRule, def: ResolvedActionDef): boolean {
  const appliesTo = rule.appliesTo;
  if (appliesTo === undefined) return true;
  if (appliesTo.types !== undefined && !appliesTo.types.includes(def.type)) return false;
  if (appliesTo.egress !== undefined && def.egress !== appliesTo.egress) return false;
  if (appliesTo.destructive !== undefined && def.destructive !== appliesTo.destructive) return false;
  if (appliesTo.riskLevels !== undefined && !appliesTo.riskLevels.includes(def.riskLevel)) return false;
  if (appliesTo.tags !== undefined) {
    const ruleTags = appliesTo.tags as readonly string[];
    const actionTags = def.tags ?? [];
    if (!ruleTags.some((tag) => actionTags.includes(tag))) return false;
  }
  return true;
}

/**
 * Pure rule evaluation: given the labels matched on a call's parameters,
 * return the first matching rule hit or null. Exported so a host that runs
 * `authorize` directly can build the same `PolicyContext.sequence` decision.
 */
export function evaluateSequenceHit(
  def: ResolvedActionDef,
  matchedLabels: readonly string[],
  rules: readonly SequenceRule[],
): SequenceHit | null {
  if (matchedLabels.length === 0) return null;
  for (const rule of rules) {
    const labels = matchedLabels.filter((label) => rule.labels.includes(label));
    if (labels.length === 0) continue;
    if (!sequenceApplies(rule, def)) continue;
    return { ruleId: rule.id, labelKey: rule.labelKey, labels: [...labels] };
  }
  return null;
}

/** Bounded depth-first collection of scalar string leaves. */
function stringLeaves(value: unknown): string[] {
  const out: string[] = [];
  const seen = new Set<object>();
  const walk = (current: unknown, depth: number): void => {
    if (out.length >= MAX_SEQUENCE_LEAVES || depth > MAX_SEQUENCE_DEPTH) return;
    if (typeof current === 'string') {
      out.push(current);
      return;
    }
    if (current === null || typeof current !== 'object') return;
    if (seen.has(current)) return;
    seen.add(current);
    if (Array.isArray(current)) {
      for (const item of current.slice(0, MAX_SEQUENCE_LEAVES)) walk(item, depth + 1);
      return;
    }
    for (const key of Object.keys(current as Record<string, unknown>).slice(0, MAX_SEQUENCE_LEAVES)) {
      walk((current as Record<string, unknown>)[key], depth + 1);
    }
  };
  walk(value, 0);
  return out;
}

/**
 * Create a bounded, deterministic taint tracker. Throws `GuardConfigError`
 * for malformed sequence configuration.
 */
export function createTaintTracker(options: SequenceOptions): TaintTracker {
  if (options === null || typeof options !== 'object') {
    throw configError('sequence options must be an object', 'sequence');
  }
  const rawSources = options.sources;
  if (rawSources === null || typeof rawSources !== 'object' || Array.isArray(rawSources)) {
    throw configError('sequence.sources must be an object mapping action ids to label arrays', 'sequence.sources');
  }
  const sources = new Map<string, string[]>();
  for (const [actionId, labels] of Object.entries(rawSources)) {
    if (!Array.isArray(labels) || labels.some((label) => typeof label !== 'string')) {
      throw configError(`sequence.sources["${actionId}"] must be an array of labels`, `sequence.sources.${actionId}`);
    }
    sources.set(actionId, cleanLabels(labels));
  }
  const rules = options.rules === undefined ? DEFAULT_SEQUENCE_RULES : validateRules(options.rules);
  const maxValuesPerLabel = boundedInteger(
    options.maxValuesPerLabel,
    DEFAULT_SEQUENCE_MAX_VALUES_PER_LABEL,
    1,
    MAX_SEQUENCE_VALUES_PER_LABEL_LIMIT,
    'maxValuesPerLabel',
  );
  const maxValueLength = boundedInteger(
    options.maxValueLength,
    DEFAULT_SEQUENCE_MAX_VALUE_LENGTH,
    SEQUENCE_MIN_VALUE_LENGTH,
    MAX_SEQUENCE_VALUE_LENGTH_LIMIT,
    'maxValueLength',
  );
  if (
    options.declassifyActions !== undefined &&
    (!Array.isArray(options.declassifyActions) || options.declassifyActions.some((id) => typeof id !== 'string'))
  ) {
    throw configError('sequence.declassifyActions must be an array of action ids', 'sequence.declassifyActions');
  }
  const declassifyActions = [...new Set(options.declassifyActions ?? [])];
  if (options.propagateResults !== undefined && typeof options.propagateResults !== 'boolean') {
    throw configError('sequence.propagateResults must be a boolean', 'sequence.propagateResults');
  }
  const propagateResults = options.propagateResults !== false;

  // label -> remembered values, oldest first. Map insertion order is the label order.
  const byLabel = new Map<string, string[]>();
  // Call-independent session labels (e.g. TrustGate tag taints); bounded.
  let session = new Set<string>();

  const remember = (label: string, rawValue: string): void => {
    if (rawValue.length < SEQUENCE_MIN_VALUE_LENGTH) return;
    const value = rawValue.length > maxValueLength ? rawValue.slice(0, maxValueLength) : rawValue;
    let values = byLabel.get(label);
    if (values === undefined) {
      if (byLabel.size >= MAX_SEQUENCE_LABELS) return; // bounded: new labels are ignored
      values = [];
      byLabel.set(label, values);
    }
    if (values.includes(value)) return;
    values.push(value);
    if (values.length > maxValuesPerLabel) values.shift();
  };

  const sourceLabels = (actionId: string): string[] => {
    const id = typeof actionId === 'string' ? actionId : '';
    const exact = sources.get(id);
    if (exact !== undefined) return [...exact];
    const wildcard = sources.get(`${servicePrefix(id)}.*`);
    if (wildcard !== undefined) return [...wildcard];
    const any = sources.get('*');
    return any !== undefined ? [...any] : [];
  };

  const markValue = (value: unknown, labels: readonly string[], sourceAction?: string): void => {
    void sourceAction; // provenance is accepted for host bookkeeping; matching uses labels only
    const cleaned = cleanLabels(labels);
    if (cleaned.length === 0) return;
    for (const leaf of stringLeaves(value)) {
      if (leaf.length < SEQUENCE_MIN_VALUE_LENGTH) continue;
      for (const label of cleaned) remember(label, leaf);
    }
  };

  const setSessionLabels = (labels: readonly string[]): void => {
    session = new Set(cleanLabels(labels).slice(0, MAX_SEQUENCE_LABELS));
  };

  const sessionLabels = (): string[] => [...session].sort();

  const match = (value: unknown): string[] => {
    const matched = new Set<string>(session);
    const leaves = stringLeaves(value);
    if (leaves.length > 0 && byLabel.size > 0) {
      for (const rawLeaf of leaves) {
        const leaf = rawLeaf.length > MAX_SEQUENCE_SCAN_CHARS ? rawLeaf.slice(0, MAX_SEQUENCE_SCAN_CHARS) : rawLeaf;
        if (leaf.length < SEQUENCE_MIN_VALUE_LENGTH) continue;
        for (const [label, values] of byLabel) {
          for (const tracked of values) {
            if (tracked.length < SEQUENCE_MIN_VALUE_LENGTH) continue;
            const hit =
              leaf === tracked ||
              (tracked.length >= SEQUENCE_SUBSTRING_MIN_LENGTH && leaf.includes(tracked));
            if (hit) {
              matched.add(label);
              break;
            }
          }
        }
      }
    }
    return [...matched].sort();
  };

  const recordResult = (actionId: string, result: unknown, consumedLabels?: readonly string[]): string[] => {
    if (declassifyActions.includes(actionId)) return [];
    const labels = new Set<string>(sourceLabels(actionId));
    if (propagateResults) {
      for (const label of cleanLabels(consumedLabels)) labels.add(label);
    }
    if (labels.size === 0) return [];
    const leaves = stringLeaves(result);
    for (const leaf of leaves) {
      if (leaf.length < SEQUENCE_MIN_VALUE_LENGTH) continue;
      for (const label of labels) remember(label, leaf);
    }
    return [...labels].sort();
  };

  const size = (): number => {
    let total = 0;
    for (const values of byLabel.values()) total += values.length;
    return total;
  };

  const snapshot = (): Record<string, string[]> => {
    const out: Record<string, string[]> = {};
    for (const [label, values] of byLabel) out[label] = [...values];
    return out;
  };

  return {
    rules,
    declassifyActions,
    propagateResults,
    maxValuesPerLabel,
    maxValueLength,
    markValue,
    match,
    setSessionLabels,
    sessionLabels,
    sourceLabels,
    recordResult,
    size,
    snapshot,
  };
}
