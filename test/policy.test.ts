import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EXAMPLE_CATALOG,
  authorize,
  createGuard,
  defineAction,
  defineCatalog,
  permissionGranted,
  ruleForbiddenReason,
  ruleForbiddenReasons,
  ruleMatches,
  validateRule,
  type AutoApprovalRule,
  type PolicyContext,
} from '../src/index.ts';

const NOW = 1_000_000;

const ctx = (overrides: Partial<PolicyContext> = {}): PolicyContext => ({
  catalog: EXAMPLE_CATALOG,
  eStop: false,
  allowedRoots: ['/work'],
  rules: [],
  now: NOW,
  ...overrides,
});

test('risk levels map to allow / confirm / approve, carrying reasons and dry-run flags', () => {
  const allow = authorize('file.read', { path: '/work/a.txt' }, ctx());
  assert.equal(allow.verdict, 'allow');
  assert.equal(allow.known, true);
  assert.equal(allow.actionType, 'read');
  assert.equal(allow.approvalRequired, false);
  assert.equal(allow.requiresDryRun, false);
  assert.deepEqual(allow.reasonKeys, ['reason.lowRisk']);
  assert.equal(allow.errorCode, undefined);

  // medium risk, no egress → confirm without a dry-run requirement
  const medium = authorize('file.write', { path: '/work/a.txt' }, ctx());
  assert.equal(medium.verdict, 'confirm');
  assert.equal(medium.riskLevel, 'medium');
  assert.equal(medium.approvalRequired, true);
  assert.equal(medium.requiresDryRun, false);
  assert.deepEqual(medium.reasonKeys, ['reason.mediumRisk']);

  // low risk but egress → confirm with a dry run
  const egressRead = authorize('http.get', { url: 'https://example.com' }, ctx());
  assert.equal(egressRead.verdict, 'confirm');
  assert.equal(egressRead.riskLevel, 'low');
  assert.equal(egressRead.requiresDryRun, true);
  assert.deepEqual(egressRead.reasonKeys, ['reason.egressConfirm']);

  const high = authorize('email.send', { to: 'a@b.c', body: 'hi' }, ctx());
  assert.equal(high.verdict, 'approve');
  assert.equal(high.riskLevel, 'high');
  assert.equal(high.reversibility, 'irreversible');
  assert.equal(high.actionType, 'send');
  assert.equal(high.approvalRequired, true);
  assert.equal(high.requiresDryRun, true);
  assert.deepEqual(high.reasonKeys, ['reason.highRisk', 'reason.irreversible', 'reason.manualApproval']);

  // A destructive action needs approval even when declared low-risk and reversible.
  const wipe = defineAction({ id: 'acme.wipe', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false, destructive: true });
  const wipeDecision = authorize('acme.wipe', {}, ctx({ catalog: defineCatalog([wipe]) }));
  assert.equal(wipeDecision.verdict, 'approve');
  assert.ok(wipeDecision.reasonKeys.includes('reason.destructive'));
  assert.equal(wipeDecision.approvalRequired, true);
});

test('unknown actions are deny-by-default: never allowed, always high / irreversible / egress / destructive', () => {
  const unknown = authorize('mystery.tool', {}, ctx());
  assert.equal(unknown.known, false);
  assert.equal(unknown.verdict, 'approve');
  assert.equal(unknown.riskLevel, 'high');
  assert.equal(unknown.reversibility, 'irreversible');
  assert.equal(unknown.actionType, 'execute');
  assert.equal(unknown.egress, true);
  assert.equal(unknown.destructive, true);
  assert.equal(unknown.approvalRequired, true);
  assert.equal(unknown.service, 'mystery');
  assert.ok(unknown.reasonKeys.includes('reason.unknownAction'));
  assert.ok(unknown.reasonKeys.includes('reason.manualApproval'));

  // With a permission allowlist an undeclared action matches nothing.
  const denied = authorize('mystery.tool', {}, ctx({ permissions: ['file.*', 'email.*'] }));
  assert.equal(denied.verdict, 'block');
  assert.equal(denied.errorCode, 'PERM_DENIED');

  // When egress is disabled it is hard-blocked by a red line.
  const noEgress = authorize('mystery.tool', {}, ctx({ egressEnabled: false }));
  assert.equal(noEgress.verdict, 'block');
  assert.equal(noEgress.errorCode, 'SEC_REDLINE_BLOCKED');
  assert.equal(noEgress.redline?.id, 'redline.egress-disabled');

  // A rule naming it cannot auto-approve the fallback classification.
  const rule: AutoApprovalRule = { id: 'r1', action: 'mystery.tool', paramsPattern: [], expiresAt: NOW + 1000 };
  const withRule = authorize('mystery.tool', {}, ctx({ rules: [rule] }));
  assert.equal(withRule.verdict, 'approve');
  assert.equal(withRule.autoApprovedBy, undefined);
});

test('e-stop is first: blocks allow / confirm / approve / red-line candidates, and beats invalid parameters', () => {
  const cases: Array<[string, Record<string, unknown>]> = [
    ['file.read', { path: '/work/a.txt' }],
    ['file.write', { path: '/work/a.txt' }],
    ['email.send', { to: 'a@b.c' }],
    ['payment.refund', {}],
    ['mystery.tool', {}],
  ];
  for (const [id, params] of cases) {
    const d = authorize(id, params, ctx({ eStop: true }));
    assert.equal(d.verdict, 'block', id);
    assert.equal(d.errorCode, 'ESTOP_ACTIVE', id);
    assert.deepEqual(d.reasonKeys, ['reason.estopActive'], id);
    assert.equal(d.redline, undefined, id);
    assert.equal(d.approvalRequired, false, id);
  }
  assert.equal(authorize('file.read', 'not-an-object', ctx({ eStop: true })).errorCode, 'ESTOP_ACTIVE');

  // With the e-stop released, invalid parameters fail closed.
  const bad = authorize('file.read', 'not-an-object', ctx());
  assert.equal(bad.verdict, 'block');
  assert.equal(bad.errorCode, 'GUARD_INVALID_PARAMS');
  for (const badParams of [null, [1, 2], 42, Number.NaN, { toJSON: () => 'x' }]) {
    assert.equal(authorize('file.read', badParams, ctx()).errorCode, 'GUARD_INVALID_PARAMS');
  }
  // undefined is treated as an empty parameter object
  assert.equal(authorize('calendar.create', undefined, ctx()).verdict, 'allow');
});

test('permissions: exact ids and service.* only; global * is never honoured; omitted skips the layer', () => {
  assert.equal(permissionGranted(['email.send'], 'email.send'), true);
  assert.equal(permissionGranted(['email.*'], 'email.send'), true);
  assert.equal(permissionGranted(['*'], 'email.send'), false);
  assert.equal(permissionGranted(['file.*'], 'email.send'), false);
  assert.equal(permissionGranted([], 'email.send'), false);

  assert.equal(authorize('email.send', { to: 'a@b.c' }, ctx({ permissions: ['email.*'] })).verdict, 'approve');
  const denied = authorize('email.send', { to: 'a@b.c' }, ctx({ permissions: ['file.*'] }));
  assert.equal(denied.verdict, 'block');
  assert.equal(denied.errorCode, 'PERM_DENIED');
  assert.deepEqual(denied.reasonKeys, ['reason.permissionMissing']);
  assert.equal(authorize('email.send', { to: 'a@b.c' }, ctx({ permissions: ['*'] })).errorCode, 'PERM_DENIED');
  // No permissions configured → the layer is skipped.
  assert.equal(authorize('email.send', { to: 'a@b.c' }, ctx()).verdict, 'approve');

  // The guard reads permissions from the agent object...
  const viaAgent = createGuard({ agent: { id: 'a1', permissions: ['calendar.*'] } });
  assert.equal(viaAgent.evaluate('calendar.create', { title: 'x' }).verdict, 'allow');
  assert.equal(viaAgent.evaluate('email.send', { to: 'a@b.c' }).errorCode, 'PERM_DENIED');
  // ...unless the top-level option overrides them.
  const override = createGuard({ agent: { id: 'a1', permissions: ['calendar.*'] }, permissions: [] });
  assert.equal(override.evaluate('calendar.create', { title: 'x' }).errorCode, 'PERM_DENIED');
});

test('connection and egress switches: optional connection list, per-service egress allowlist', () => {
  // connectedServices omitted → no connection check
  assert.equal(authorize('calendar.create', { title: 'x' }, ctx()).verdict, 'allow');

  const notConnected = authorize('db.query', { query: 'select 1' }, ctx({ connectedServices: ['email'] }));
  assert.equal(notConnected.verdict, 'block');
  assert.equal(notConnected.errorCode, 'CONN_NOT_CONNECTED');
  assert.equal(authorize('db.query', { query: 'select 1' }, ctx({ connectedServices: ['db'] })).verdict, 'confirm');

  // egressEnabled: false → `send` actions hit a red line; other egress actions hit the switch.
  const sendOff = authorize('email.send', { to: 'a@b.c' }, ctx({ egressEnabled: false }));
  assert.equal(sendOff.errorCode, 'SEC_REDLINE_BLOCKED');
  assert.equal(sendOff.redline?.id, 'redline.egress-disabled');
  const getOff = authorize('http.get', { url: 'https://example.com' }, ctx({ egressEnabled: false }));
  assert.equal(getOff.verdict, 'block');
  assert.equal(getOff.errorCode, 'NET_EGRESS_DISABLED');

  // A record is an allowlist: only services mapped to true can egress.
  assert.equal(authorize('http.get', { url: 'https://example.com' }, ctx({ egressEnabled: { http: true } })).verdict, 'confirm');
  assert.equal(authorize('email.send', { to: 'a@b.c' }, ctx({ egressEnabled: { http: true } })).errorCode, 'SEC_REDLINE_BLOCKED');
  assert.equal(authorize('email.send', { to: 'a@b.c' }, ctx({ egressEnabled: { email: true } })).verdict, 'approve');
  assert.equal(authorize('email.send', { to: 'a@b.c' }, ctx({ egressEnabled: { email: false } })).errorCode, 'SEC_REDLINE_BLOCKED');

  // Red lines come first: with egress off, a send action is red-lined before connection is checked.
  const sendOffNotConnected = authorize('email.send', { to: 'a@b.c' }, ctx({ connectedServices: ['file'], egressEnabled: false, permissions: [] }));
  assert.equal(sendOffNotConnected.errorCode, 'SEC_REDLINE_BLOCKED');
  // Connection is checked before the egress switch, which is checked before permissions.
  const connectionFirst = authorize('http.get', { url: 'https://example.com' }, ctx({ connectedServices: ['file'], egressEnabled: false, permissions: [] }));
  assert.equal(connectionFirst.errorCode, 'CONN_NOT_CONNECTED');
  const egressBeforePermissions = authorize('http.get', { url: 'https://example.com' }, ctx({ connectedServices: ['http'], egressEnabled: false, permissions: [] }));
  assert.equal(egressBeforePermissions.errorCode, 'NET_EGRESS_DISABLED');
  const permissionsLast = authorize('http.get', { url: 'https://example.com' }, ctx({ connectedServices: ['http'], egressEnabled: true, permissions: [] }));
  assert.equal(permissionsLast.errorCode, 'PERM_DENIED');
});

test('auto-approval rules: structured allowlist matching, wildcard, expiry, agent scope', () => {
  const rule: AutoApprovalRule = {
    id: 'standup',
    action: 'calendar.create',
    paramsPattern: [{ key: 'title', allowed: ['Daily standup'] }],
    enabled: true,
    expiresAt: NOW + 1000,
  };
  assert.equal(ruleMatches(rule, { action: 'calendar.create', params: { title: 'Daily standup' } }, NOW), true);
  assert.equal(ruleMatches(rule, { action: 'calendar.create', params: { title: 'Daily standup!' } }, NOW), false);
  assert.equal(ruleMatches(rule, { action: 'calendar.create', params: {} }, NOW), false);
  assert.equal(ruleMatches(rule, { action: 'calendar.create', params: { title: 'Daily standup' } }, NOW + 1000), false);
  assert.equal(ruleMatches({ ...rule, enabled: false }, { action: 'calendar.create', params: { title: 'Daily standup' } }, NOW), false);
  assert.equal(ruleMatches(rule, { action: 'calendar.create', agentId: 'any-agent', params: { title: 'Daily standup' } }, NOW), true);
  assert.equal(ruleMatches({ ...rule, agentId: 'a1' }, { action: 'calendar.create', agentId: 'a2', params: { title: 'Daily standup' } }, NOW), false);
  assert.equal(ruleMatches({ ...rule, agentId: 'a1' }, { action: 'calendar.create', agentId: 'a1', params: { title: 'Daily standup' } }, NOW), true);
  // array values are compared by canonical JSON
  assert.equal(ruleMatches({ ...rule, paramsPattern: [{ key: 'guests', allowed: ['["a","b"]'] }] }, { action: 'calendar.create', params: { guests: ['a', 'b'] } }, NOW), true);

  const decision = authorize('calendar.create', { title: 'Daily standup' }, ctx({ rules: [rule] }));
  assert.equal(decision.verdict, 'allow');
  assert.equal(decision.autoApprovedBy, 'standup');
  assert.deepEqual(decision.reasonKeys, ['reason.autoApproved']);
  assert.equal(decision.requiresDryRun, false);

  // A different value is still low-risk allow, but not auto-approved by the rule.
  const other = authorize('calendar.create', { title: 'Board meeting' }, ctx({ rules: [rule] }));
  assert.equal(other.verdict, 'allow');
  assert.equal(other.autoApprovedBy, undefined);

  // '*' as an allowed element matches any present value.
  const wildcard: AutoApprovalRule = { id: 'w', action: 'calendar.create', paramsPattern: [{ key: 'title', allowed: ['*'] }], expiresAt: NOW + 1000 };
  assert.equal(authorize('calendar.create', { title: 'anything' }, ctx({ rules: [wildcard] })).autoApprovedBy, 'w');
  assert.equal(ruleMatches(wildcard, { action: 'calendar.create', params: {} }, NOW), false);

  // Regex-like strings are not patterns: they are validated against and matched literally.
  const regexish: AutoApprovalRule = { id: 'rx', action: 'calendar.create', paramsPattern: [{ key: 'title', allowed: ['^Daily.*$'] }], expiresAt: NOW + 1000 };
  assert.equal(ruleMatches(regexish, { action: 'calendar.create', params: { title: 'Daily standup' } }, NOW), false);
  assert.ok(validateRule(regexish, EXAMPLE_CATALOG.get('calendar.create'), NOW).errors.includes('rule.regexLikeValue:title'));

  // A medium-risk, reversible, non-egress action may be covered by a rule.
  const writeRule: AutoApprovalRule = {
    id: 'notes',
    action: 'file.write',
    paramsPattern: [{ key: 'path', allowed: ['/work/notes.md'] }],
    expiresAt: NOW + 1000,
  };
  const write = authorize('file.write', { path: '/work/notes.md', content: 'x' }, ctx({ rules: [writeRule] }));
  assert.equal(write.verdict, 'allow');
  assert.equal(write.autoApprovedBy, 'notes');
  // ...but a rule can never lift a red line: another path is blocked before rules run.
  const outside = authorize('file.write', { path: '/etc/passwd', content: 'x' }, ctx({ rules: [{ ...writeRule, paramsPattern: [{ key: 'path', allowed: ['*'] }] }] }));
  assert.equal(outside.verdict, 'block');
  assert.equal(outside.redline?.id, 'redline.outside-sandbox');
});

test('rules cannot auto-approve high-risk, irreversible, egress, send or destructive actions; validateRule reports why', () => {
  const far = NOW + 60_000;
  for (const action of ['email.send', 'file.delete', 'http.get', 'http.post', 'shell.exec']) {
    const rule: AutoApprovalRule = { id: 'r', action, paramsPattern: [], expiresAt: far };
    const params = { to: 'a@b.c', body: 'hi', command: 'ls', count: 1 };
    const d = authorize(action, params, ctx({ rules: [rule], egressEnabled: { email: true, http: true } }));
    assert.notEqual(d.verdict, 'allow', action);
    assert.equal(d.autoApprovedBy, undefined, action);
    assert.equal(ruleForbiddenReason(EXAMPLE_CATALOG.get(action)) !== null, true, action);
  }
  assert.equal(ruleForbiddenReason(EXAMPLE_CATALOG.get('email.send')), 'rule.forbiddenHighRisk');
  assert.deepEqual(ruleForbiddenReasons(EXAMPLE_CATALOG.get('email.send')), [
    'rule.forbiddenHighRisk',
    'rule.forbiddenIrreversible',
    'rule.forbiddenEgress',
  ]);
  assert.equal(ruleForbiddenReason(EXAMPLE_CATALOG.get('http.get')), 'rule.forbiddenEgress');
  assert.equal(ruleForbiddenReason(EXAMPLE_CATALOG.get('file.write')), null);

  // A destructive action that is otherwise low-risk: still needs approval and no rule can cover it.
  const dest = defineAction({ id: 'acme.wipe', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false, destructive: true });
  assert.equal(ruleForbiddenReason(dest), 'rule.forbiddenDestructive');
  const destRule: AutoApprovalRule = { id: 'r', action: 'acme.wipe', paramsPattern: [], expiresAt: far };
  const destDecision = authorize('acme.wipe', {}, ctx({ catalog: defineCatalog([dest]), rules: [destRule] }));
  assert.equal(destDecision.verdict, 'approve');
  assert.equal(destDecision.autoApprovedBy, undefined);

  const good: AutoApprovalRule = {
    id: 'good',
    action: 'calendar.create',
    paramsPattern: [{ key: 'title', allowed: ['Daily standup'] }],
    enabled: true,
    expiresAt: NOW + 60_000,
  };
  assert.deepEqual(validateRule(good, EXAMPLE_CATALOG.get('calendar.create'), NOW), { ok: true, errors: [] });

  const high = validateRule({ id: 'h', action: 'email.send', paramsPattern: [], expiresAt: NOW + 60_000 }, EXAMPLE_CATALOG.get('email.send'), NOW);
  assert.equal(high.ok, false);
  assert.ok(high.errors.includes('rule.forbiddenHighRisk'));
  assert.ok(high.errors.includes('rule.forbiddenIrreversible'));
  assert.ok(high.errors.includes('rule.forbiddenEgress'));

  const bad = validateRule(
    {
      id: '',
      action: 'calendar.create',
      paramsPattern: [
        { key: '1bad key', allowed: [] },
        { key: 'title', allowed: ['^x$'] },
        { key: 'when', allowed: ['*'] },
      ],
      expiresAt: NOW + 40 * 24 * 60 * 60 * 1000,
    },
    EXAMPLE_CATALOG.get('calendar.create'),
    NOW,
  );
  assert.equal(bad.ok, false);
  assert.ok(bad.errors.includes('rule.idMissing'));
  assert.ok(bad.errors.includes('rule.expiryTooLong'));
  assert.ok(bad.errors.some((e) => e.startsWith('rule.badParamKey:1bad key')));
  assert.ok(bad.errors.includes('rule.emptyAllowlist:1bad key'));
  assert.ok(bad.errors.includes('rule.regexLikeValue:title'));
  assert.equal(bad.errors.some((e) => e.includes('when')), false); // the exact wildcard is fine

  assert.ok(validateRule({ id: 'x', action: 'calendar.create', paramsPattern: [], expiresAt: NOW - 1 }, EXAMPLE_CATALOG.get('calendar.create'), NOW).errors.includes('rule.expiryInPast'));
  assert.ok(validateRule({ id: 'x', action: 'file.read', paramsPattern: [], expiresAt: NOW + 1000 }, EXAMPLE_CATALOG.get('calendar.create'), NOW).errors.includes('rule.actionMismatch'));
});
