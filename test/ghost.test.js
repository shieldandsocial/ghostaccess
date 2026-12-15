'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { parseHar, analyze, plan, redactPath } = require('../lib/ghost');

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
