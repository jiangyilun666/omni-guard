/**
 * omni-guard — public exports.
 *
 * createGuard (`guard.ts`) is the entry point; the other modules are the
 * pieces it composes and are exported for products that want to use a part
 * (e.g. only the red-line predicates or the audit chain) on its own.
 */
export * from './types.ts';
export * from './errors.ts';
export * from './hash.ts';
export * from './catalog.ts';
export * from './paths.ts';
export * from './mask.ts';
export * from './redlines.ts';
export * from './policy.ts';
export * from './preview.ts';
export * from './audit.ts';
export * from './sequence.ts';
export * from './evidence.ts';
export * from './guard.ts';
export * from './adapters.ts';
export * from './solver.ts';
export * from './formal.ts';
export * from './approval-machine.ts';
export * from './report.ts';
export * from './version.ts';
export * from './mcp.ts';
