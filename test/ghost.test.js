'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseHar, analyze, plan, redactPath,
  buildReplayPlan, replayPlanMarkdown, compareAB, generateReport,
} = require('../lib/ghost');

const after = () => parseHar(fs.readFileSync(path.join(__dirname, '../examples/after-revocation.har'), 'utf8'));
const before = () => parseHar(fs.readFileSync(path.join(__dirname, '../examples/before-revocation.har'), 'utf8'));

test('flags surviving document access with baseline ID match', () => {
  const r = analyze(after(), { baseline: before(), revokedAt: '2026-12-15T10:00:00Z' });
  assert.ok(r.findings.length >= 3);
  assert.ok(r.findings.some((f) => f.score >= 60));
  assert.match(r.verdict, /GHOST ACCESS/);
});

test('write after revocation scores higher than read', () => {
  const r = analyze(after(), {});
  const del = r.findings.find((f) => f.method === 'DELETE');
  assert.ok(del && del.score >= 60);
});

test('403 and static assets are not findings', () => {
  const r = analyze(after(), {});
  assert.ok(!r.findings.some((f) => f.status === 403));
  assert.ok(!r.findings.some((f) => f.path.includes('favicon')));
});

test('report never leaks token values, emails or object IDs', () => {
  const r = analyze(after(), { baseline: before() });
  const s = JSON.stringify(r);
  assert.ok(!s.includes('EXAMPLETOKENVALUE123'));
  assert.ok(!s.includes('owner@example.com'));
  assert.ok(!s.includes('987654'));
});

test('entries before revoked-at are ignored', () => {
  const r = analyze(after(), { revokedAt: '2026-12-15T11:00:00Z' });
  assert.strictEqual(r.considered, 0);
  assert.strictEqual(r.findings.length, 0);
});

test('clean capture gives no findings, honest verdict', () => {
  const har = JSON.stringify({ log: { entries: [
    { request: { method: 'GET', url: 'https://x.example/api/settings' }, response: { status: 401, content: { text: '' } } },
  ] } });
  const r = analyze(parseHar(har), {});
  assert.strictEqual(r.findings.length, 0);
  assert.match(r.verdict, /not proof/);
});

test('hostile input rejected safely', () => {
  assert.throws(() => parseHar('not json'));
  assert.throws(() => parseHar('{"log":{}}'));
  assert.throws(() => analyze([], { revokedAt: 'banana' }));
  const har = JSON.stringify({ log: { entries: [
    { request: { method: 'GET', url: 'javascript:alert(1)' }, response: { status: 200, content: { text: '<script>' } } },
    { request: { method: 'GET', url: 'https://x.example/' }, response: { status: 200, content: { text: '' } } },
  ] } });
  assert.strictEqual(parseHar(har).length, 1);
});

test('plan covers 12 lifecycle events', () => {
  assert.strictEqual(plan('json').length, 12);
  assert.match(plan('md'), /Rotated API key/);
});

test('redactPath hides long IDs', () => {
  assert.strictEqual(redactPath('/api/documents/987654'), '/api/documents/[id]');
  assert.strictEqual(redactPath('/api/settings'), '/api/settings');
});

const harOf = (entries) => parseHar(JSON.stringify({ log: { entries } }));
const entry = (method, url, status, text = '') => ({
  request: { method, url }, response: { status, content: { text } },
});

test('replay plan is offline dry-run with placeholders, no secrets', () => {
  const baseline = harOf([
    entry('GET', 'https://app.example.com/api/documents/987654', 200, '{"email":"o@example.com"}'),
    entry('GET', 'https://app.example.com/share?token=EXAMPLETOKENVALUE123', 200),
    entry('GET', 'https://app.example.com/favicon.ico', 200),
    entry('GET', 'https://app.example.com/api/settings', 403),
  ]);
  const replay = buildReplayPlan(baseline, {});
  assert.strictEqual(replay.network, false);
  assert.strictEqual(replay.executesRequests, false);
  assert.strictEqual(replay.steps.length, 2);
  const s = JSON.stringify(replay) + replayPlanMarkdown(replay);
  assert.ok(!s.includes('EXAMPLETOKENVALUE123'));
  assert.ok(!s.includes('987654'));
  assert.ok(!s.includes('o@example.com'));
  assert.match(s, /\{\{TOKEN_VALUE\}\}/);
  assert.match(s, /401 or 403/);
});

test('replay excludes writes by default; included writes are last + gated', () => {
  const baseline = harOf([
    entry('DELETE', 'https://app.example.com/api/documents/987654', 200),
    entry('GET', 'https://app.example.com/api/documents/987654', 200),
    entry('GET', 'https://app.example.com/api/documents/987654', 200), // duplicate
  ]);
  const def = buildReplayPlan(baseline, {});
  assert.strictEqual(def.steps.length, 1);
  assert.strictEqual(def.skipped.writesExcluded, 1);
  assert.strictEqual(def.skipped.duplicates, 1);
  const withWrites = buildReplayPlan(baseline, { includeWrites: true });
  assert.strictEqual(withWrites.steps.length, 2);
  assert.strictEqual(withWrites.steps[0].method, 'GET');
  const del = withWrites.steps[1];
  assert.strictEqual(del.method, 'DELETE');
  assert.strictEqual(del.destructive, true);
  assert.strictEqual(del.requiresManualConfirm, true);
  assert.match(del.warning, /disposable object/);
});

test('replay maxSteps is capped and counted', () => {
  const baseline = harOf(['documents', 'workspaces', 'members', 'invoices', 'exports'].map((r, i) =>
    entry('GET', `https://app.example.com/api/${r}/${100000 + i}`, 200)));
  const replay = buildReplayPlan(baseline, { maxSteps: 2 });
  assert.strictEqual(replay.steps.length, 2);
  assert.strictEqual(replay.skipped.overMaxSteps, 3);
  assert.throws(() => buildReplayPlan('nope'), TypeError);
});

test('compareAB: ghost candidate vs correctly revoked vs inconclusive', () => {
  const control = harOf([
    entry('GET', 'https://app.example.com/api/documents/987654', 200),
    entry('GET', 'https://app.example.com/api/settings', 200),
    entry('GET', 'https://app.example.com/api/profile', 500),
  ]);
  const revoked = harOf([
    entry('GET', 'https://app.example.com/api/documents/987654', 200),
    entry('GET', 'https://app.example.com/api/settings', 403),
    entry('GET', 'https://app.example.com/api/profile', 200),
    entry('GET', 'https://app.example.com/api/unmatched', 200),
  ]);
  const cmp = compareAB(control, revoked);
  assert.strictEqual(cmp.matched, 3);
  assert.strictEqual(cmp.ghostCandidates, 1);
  assert.strictEqual(cmp.correctlyRevoked, 1);
  assert.strictEqual(cmp.rows[0].verdict, 'ghost-candidate');
  assert.match(cmp.verdict, /GHOST CANDIDATE/);
  assert.ok(!JSON.stringify(cmp).includes('987654'));
  assert.strictEqual(compareAB([], []).matched, 0);
});

test('report generator: full draft, one severity, redacted, checklist', () => {
  const r = analyze(after(), { baseline: before(), revokedAt: '2026-12-15T10:00:00Z' });
  const md = generateReport(r, { target: 'ExampleApp', event: 'removed collaborator', reporter: 'Taseer Hussain' });
  assert.match(md, /^# \[Critical\] Access survives removed collaborator on ExampleApp/);
  assert.match(md, /\*\*Severity:\*\* Critical/);
  assert.match(md, /## Steps to reproduce/);
  assert.match(md, /## Expected vs actual/);
  assert.match(md, /## Suggested fix/);
  assert.match(md, /Verification checklist before submitting/);
  assert.ok(!md.includes('EXAMPLETOKENVALUE123'));
  assert.ok(!md.includes('owner@example.com'));
  assert.ok(!md.includes('987654'));
});

test('report generator: no findings means do-not-submit, inputs sanitized', () => {
  const clean = analyze(harOf([entry('GET', 'https://x.example/api/settings', 401)]), {});
  const md = generateReport(clean, { target: 'Evil\n# Injected heading', event: 'key rotation' });
  assert.match(md, /No reportable finding/);
  assert.match(md, /Do not submit/);
  assert.ok(!md.includes('\n# Injected'));
  assert.throws(() => generateReport(null), TypeError);
});
