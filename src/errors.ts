/**
 * Errors thrown for programming or configuration mistakes.
 *
 * Policy refusals are NOT exceptions: `evaluate` returns a decision with
 * `verdict: 'block'`, and `call` / `execute` return a structured
 * `{ status: 'blocked' }` outcome. These classes are only for invalid setup:
 * a malformed action definition, an unreadable audit seed, a broken clock, a
 * non-function handler, and similar mistakes by the integrating host.
 */

export class GuardError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'GuardError';
    this.code = code;
  }
}

export class GuardConfigError extends GuardError {
  readonly issues: readonly string[];

  constructor(code: string, message: string, issues: readonly string[] = []) {
    super(code, message);
    this.name = 'GuardConfigError';
    this.issues = issues;
  }
}
