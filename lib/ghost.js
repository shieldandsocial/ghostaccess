'use strict';
/**
 * GhostAccess — offline revocation-survival analyzer.
 * Zero dependencies. Zero network calls. Input is treated as hostile text:
 * nothing is executed, fetched, or rendered. Secrets are never echoed back;
 * findings carry field/parameter NAMES only, never values.
 */

const MAX_BYTES = 20 * 1024 * 1024;
const MAX_ENTRIES = 5000;
const MAX_BODY_SCAN = 200000;

const SENSITIVE_PATH = /(admin|billing|invoice|export|download|share|invite|member|setting|api[-_]?key|token|account|workspace|document|file|user|profile|password|session|oauth|role|permission|payment|order)/i;
const TOKEN_PARAM = /^(token|access_token|api_key|apikey|key|share|invite|signature|sig|code|secret|session|auth)$/i;
const SENSITIVE_FIELD = /"(password|passwd|api_key|apikey|access_token|refresh_token|secret|private_key|card_number|cvv|ssn|billing_email|email|phone|address|salary|balance)"/gi;
const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function assertSize(text) {
  if (typeof text !== 'string') throw new TypeError('input must be text');
  if (Buffer.byteLength(text, 'utf8') > MAX_BYTES) throw new RangeError('input exceeds 20 MB cap');
}

function parseHar(text) {
  assertSize(text);
  let data;
  try { data = JSON.parse(text); } catch { throw new Error('not valid JSON (expected a .har file)'); }
  const entries = data && data.log && Array.isArray(data.log.entries) ? data.log.entries : null;
  if (!entries) throw new Error('not a HAR file: log.entries missing');
  if (entries.length > MAX_ENTRIES) throw new RangeError(`too many entries (>${MAX_ENTRIES})`);
  return entries.map(normalizeEntry).filter(Boolean);
}

function normalizeEntry(e) {
  if (!e || typeof e !== 'object') return null;
  const req = e.request || {};
  const res = e.response || {};
  let url;
  try { url = new URL(String(req.url || '')); } catch { return null; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  const body = res.content && typeof res.content.text === 'string'
    ? res.content.text.slice(0, MAX_BODY_SCAN) : '';
  return {
    method: String(req.method || 'GET').toUpperCase().slice(0, 10),
    host: url.hostname,
    path: url.pathname.slice(0, 500),
    queryNames: [...url.searchParams.keys()].slice(0, 50),
    status: Number(res.status) || 0,
    startedAt: typeof e.startedDateTime === 'string' ? e.startedDateTime : null,
    body,
  };
}

/** Object IDs in a path: numeric, UUID, or long opaque segments. Values stay local; only counts leave. */
function objectIds(path) {
  const ids = new Set();
  for (const seg of path.split('/')) {
    if (/^\d{2,}$/.test(seg) || /^[0-9a-f]{8}-[0-9a-f-]{27,}$/i.test(seg) || /^[A-Za-z0-9_-]{16,}$/.test(seg)) {
      ids.add(seg);
    }
  }
  return ids;
}

function sensitiveFields(body) {
  const names = new Set();
  if (!body) return names;
  for (const m of body.matchAll(SENSITIVE_FIELD)) names.add(m[1].toLowerCase());
  return names;
}

/**
 * Analyze traffic captured AFTER access was revoked.
 * options: { revokedAt?: ISO string, baseline?: entries[] }
 * A finding = access that should be dead but still succeeded.
 */
function analyze(entries, options = {}) {
  if (!Array.isArray(entries)) throw new TypeError('entries must be an array');
  const revokedAt = options.revokedAt ? Date.parse(options.revokedAt) : null;
  if (options.revokedAt && Number.isNaN(revokedAt)) throw new Error('revokedAt must be an ISO date/time');

  const baselineIds = new Set();
  for (const b of options.baseline || []) for (const id of objectIds(b.path)) baselineIds.add(id);

  const findings = [];
  let considered = 0;
  for (const e of entries) {
    if (revokedAt && e.startedAt && Date.parse(e.startedAt) < revokedAt) continue;
    considered++;
    const success = e.status >= 200 && e.status < 300;
    if (!success) continue;
    const sensitive = SENSITIVE_PATH.test(e.path);
    const fields = sensitiveFields(e.body);
    const tokenParams = e.queryNames.filter((n) => TOKEN_PARAM.test(n));
    const survivingIds = [...objectIds(e.path)].filter((id) => baselineIds.has(id));
    const write = WRITE_METHODS.has(e.method);
    if (!sensitive && !fields.size && !tokenParams.length && !survivingIds.length) continue;

    let score = 30;
    const reasons = [];
    if (write) { score += 30; reasons.push(`${e.method} (write) succeeded after revocation`); }
    if (survivingIds.length) { score += 25; reasons.push('same object ID as pre-revocation baseline still accessible'); }
    if (tokenParams.length) { score += 20; reasons.push(`token-bearing URL parameter still accepted: ${tokenParams.join(', ')} (value redacted)`); }
    if (fields.size) { score += 15; reasons.push(`sensitive fields in response: ${[...fields].join(', ')} (values redacted)`); }
    if (sensitive) { score += 10; reasons.push('sensitive endpoint area'); }
    score = Math.min(score, 100);
    findings.push({
      severity: score >= 80 ? 'critical' : score >= 60 ? 'high' : score >= 45 ? 'medium' : 'low',
      score, method: e.method, host: e.host, path: redactPath(e.path),
      status: e.status, startedAt: e.startedAt, reasons,
    });
  }
  findings.sort((a, b) => b.score - a.score);
  return {
    considered,
    findings,
    verdict: findings.some((f) => f.score >= 60)
      ? 'GHOST ACCESS LIKELY — revoked access still works; verify manually with your own test accounts before reporting'
      : findings.length
        ? 'possible surviving access — review each finding manually'
        : 'no surviving access detected in this capture (not proof the target is clean)',
  };
}

/** Replace long opaque path segments so reports never carry live IDs/tokens. */
function redactPath(path) {
  return path.split('/').map((seg) =>
    (/^\d{4,}$/.test(seg) || /^[A-Za-z0-9_-]{16,}$/.test(seg)) ? '[id]' : seg
  ).join('/');
}

const PLAN = [
  ['Removed collaborator', 'Remove user B from workspace/org, then B reloads workspace, documents, exports and API', '401/403 everywhere; no cached object access'],
  ['Revoked invite link', 'Revoke/regenerate invite link, open the OLD link in a private window', 'old link rejected, cannot join'],
  ['Expired share link', 'Let share link expire (or shorten expiry), open it after expiry', 'link dead, no download/preview'],
  ['Disabled-owner share', 'Disable/delete the account that created a public share, open the share', 'share revoked with owner'],
  ['Rotated API key', 'Rotate/revoke API key, call API with the OLD key on every auth path (header, query, alternate host)', 'old key rejected on all paths'],
  ['Disabled account session', 'Disable account while logged in, keep using existing session + refresh token', 'session invalidated immediately'],
  ['Password reset sessions', 'Reset password in browser 1, check browser 2 session and old reset link reuse', 'other sessions killed; reset link single-use'],
  ['Role downgrade', 'Downgrade admin/editor to viewer, retry write/admin endpoints with same session', 'writes and admin actions denied'],
  ['OAuth disconnect', 'Disconnect third-party app, retry its access + refresh tokens', 'both tokens dead'],
  ['Deleted workspace/project', 'Delete workspace, retry its URLs, exports, webhooks and API keys', 'nothing reachable; keys dead'],
  ['Removed from group/SSO', 'Remove user from IdP group, retry bearer-token API access (not only web login)', 'group restriction enforced on token path too'],
  ['Transferred ownership', 'Transfer resource to new owner, old owner retries edit/delete/share', 'old owner has no residual rights'],
];

function plan(format = 'md') {
  if (format === 'json') return PLAN.map(([event, steps, expected]) => ({ event, steps, expected }));
  const rows = PLAN.map(([e, s, x], i) => `| ${i + 1} | ${e} | ${s} | ${x} |`).join('\n');
  return `# GhostAccess lifecycle test plan\n\nUse only accounts/workspaces you own, inside a program's published scope.\nCapture a HAR after each revocation and run: ghostaccess analyze after.har --revoked-at <time>\n\n| # | Revocation event | Test | Expected |\n|---|---|---|---|\n${rows}\n`;
}

function reportMarkdown(result) {
  const lines = [`# GhostAccess report`, ``, `Entries considered: ${result.considered}`, `Verdict: ${result.verdict}`, ``];
  if (!result.findings.length) lines.push('No findings.');
  for (const f of result.findings) {
    lines.push(`## ${f.severity.toUpperCase()} (${f.score}/100) ${f.method} ${f.host}${f.path} → ${f.status}`);
    for (const r of f.reasons) lines.push(`- ${r}`);
    lines.push('');
  }
  lines.push('All IDs, tokens and field values are redacted. Verify manually before reporting.');
  return lines.join('\n');
}

/* ------------------------------------------------------------------ */
/* Auto A/B revocation replay plan — OFFLINE ONLY.                     */
/* This builds a dry-run checklist from a baseline HAR. It never      */
/* sends a request: there is no network code in this file at all.     */
/* Auth, token values and object IDs become placeholders the tester   */
/* fills in locally, so a shared plan cannot leak a live session.     */
/* ------------------------------------------------------------------ */

function candidateScore(e) {
  let score = 0;
  const reasons = [];
  if (WRITE_METHODS.has(e.method)) { score += 30; reasons.push('write operation'); }
  if (SENSITIVE_PATH.test(e.path)) { score += 20; reasons.push('sensitive endpoint area'); }
  const tokenParams = e.queryNames.filter((n) => TOKEN_PARAM.test(n));
  if (tokenParams.length) { score += 20; reasons.push(`token-bearing parameter: ${tokenParams.join(', ')}`); }
  const fields = sensitiveFields(e.body);
  if (fields.size) { score += 15; reasons.push(`sensitive fields in baseline response: ${[...fields].join(', ')}`); }
  if (objectIds(e.path).size) { score += 15; reasons.push('object-specific URL'); }
  return { score, reasons, tokenParams };
}

/**
 * Build an offline A/B replay plan from Account B's pre-revocation HAR.
 * options: { includeWrites=false, maxSteps=50 }
 * Writes are excluded by default and, when included, are ordered last and
 * flagged requiresManualConfirm — replaying a DELETE is destructive.
 */
function buildReplayPlan(baselineEntries, options = {}) {
  if (!Array.isArray(baselineEntries)) throw new TypeError('baselineEntries must be an array');
  const includeWrites = options.includeWrites === true;
  const maxSteps = Math.min(Math.max(Number(options.maxSteps) || 50, 1), 500);

  const seen = new Set();
  const candidates = [];
  let skippedNonSuccess = 0, skippedInsensitive = 0, skippedDuplicate = 0, skippedWrites = 0;
  for (const e of baselineEntries) {
    if (!(e.status >= 200 && e.status < 300)) { skippedNonSuccess++; continue; }
    const { score, reasons, tokenParams } = candidateScore(e);
    if (score === 0) { skippedInsensitive++; continue; }
    const key = `${e.method} ${e.host}${redactPath(e.path)}?${[...e.queryNames].sort().join('&')}`;
    if (seen.has(key)) { skippedDuplicate++; continue; }
    seen.add(key);
    if (WRITE_METHODS.has(e.method) && !includeWrites) { skippedWrites++; continue; }
    candidates.push({ e, score, reasons, tokenParams });
  }
  // Reads first (safe), writes last; highest value first within each group.
  candidates.sort((a, b) =>
    (WRITE_METHODS.has(a.e.method) - WRITE_METHODS.has(b.e.method)) || (b.score - a.score));

  const steps = candidates.slice(0, maxSteps).map(({ e, score, reasons, tokenParams }, i) => {
    const write = WRITE_METHODS.has(e.method);
    return {
      n: i + 1,
      actor: 'B (revoked account)',
      method: e.method,
      host: e.host,
      path: redactPath(e.path),
      queryParams: e.queryNames.map((name) => ({
        name,
        value: TOKEN_PARAM.test(name) ? `{{${name.toUpperCase()}_VALUE}}` : '{{VALUE}}',
      })),
      auth: '{{AUTH_B}} — B\'s pre-revocation session/API key, filled in locally, never shared',
      baselineStatus: e.status,
      expectedAfterRevocation: '401 or 403 (access denied)',
      ghostIf: '2xx with the same object/data as baseline',
      priorityScore: score,
      reasons,
      destructive: write,
      requiresManualConfirm: write,
      ...(write ? { warning: 'WRITE — only replay on a disposable object you own, after manual confirmation' } : {}),
      ...(tokenParams.length ? { note: 'Replay the OLD token value exactly; a regenerated token proves nothing' } : {}),
    };
  });

  return {
    mode: 'offline-dry-run',
    network: false,
    executesRequests: false,
    generatedFrom: 'baseline HAR (Account B, before revocation)',
    sequence: [
      '1. Account A (owner/admin) and Account B (to be revoked) are both accounts you own, inside published scope.',
      '2. Baseline: B uses the target normally; save HAR (this plan was built from it).',
      '3. Revoke: A removes B / rotates the key / expires the share / downgrades the role. Note the exact time.',
      '4. Replay: as B, repeat each step below exactly once, capturing a new HAR. Do not refresh B\'s login first — a fresh login hides session-survival bugs.',
      '5. Control: as A, open the same object once. A succeeding proves the object still exists, so B succeeding is ghost access, not a deleted-object artifact.',
      '6. Analyze: ghostaccess analyze after.har --baseline before.har --revoked-at <time>, then ghostaccess report for a draft.',
    ],
    steps,
    skipped: {
      nonSuccessBaseline: skippedNonSuccess,
      insensitive: skippedInsensitive,
      duplicates: skippedDuplicate,
      writesExcluded: skippedWrites,
      overMaxSteps: Math.max(0, candidates.length - maxSteps),
    },
    safety: [
      'No request is sent by GhostAccess. You replay manually, in scope, on your own accounts.',
      'Writes are excluded unless --include-writes is passed, and always need manual confirmation.',
      'Placeholders only: this plan contains no session, token, or object-ID values.',
    ],
  };
}

function replayPlanMarkdown(replay) {
  const lines = [
    '# GhostAccess A/B revocation replay plan (offline dry-run)',
    '',
    '**No network. Nothing is executed.** Replay each step manually as Account B after revocation, capturing a HAR.',
    '',
    '## Sequence',
    ...replay.sequence.map((s) => `- ${s}`),
    '',
    `## Replay steps (${replay.steps.length})`,
    '',
  ];
  if (!replay.steps.length) lines.push('No sensitive successful baseline requests found — capture a richer baseline HAR first.', '');
  for (const s of replay.steps) {
    const qs = s.queryParams.length ? `?${s.queryParams.map((q) => `${q.name}=${q.value}`).join('&')}` : '';
    lines.push(`### ${s.n}. ${s.method} ${s.host}${s.path}${qs}`);
    lines.push(`- Actor: ${s.actor}; auth: ${s.auth}`);
    lines.push(`- Baseline: ${s.baselineStatus}; expected after revocation: ${s.expectedAfterRevocation}; ghost if: ${s.ghostIf}`);
    lines.push(`- Why: ${s.reasons.join('; ')} (priority ${s.priorityScore})`);
    if (s.warning) lines.push(`- ⚠️ ${s.warning}`);
    if (s.note) lines.push(`- Note: ${s.note}`);
    lines.push('');
  }
  lines.push('## Skipped', `- ${JSON.stringify(replay.skipped)}`, '', '## Safety', ...replay.safety.map((s) => `- ${s}`), '');
  return lines.join('\n');
}

/**
 * A/B comparison: control = Account A (still authorized) capture,
 * revoked = Account B capture after revocation. Matched on
 * method + host + redacted path. A-success + B-success = ghost candidate;
 * A-success + B-denied = revocation worked; anything else is inconclusive.
 */
function compareAB(controlEntries, revokedEntries) {
  if (!Array.isArray(controlEntries) || !Array.isArray(revokedEntries)) {
    throw new TypeError('controlEntries and revokedEntries must be arrays');
  }
  const keyOf = (e) => `${e.method} ${e.host}${redactPath(e.path)}`;
  const control = new Map();
  for (const e of controlEntries) if (!control.has(keyOf(e))) control.set(keyOf(e), e);
  const rows = [];
  const seen = new Set();
  for (const b of revokedEntries) {
    const key = keyOf(b);
    if (seen.has(key) || !control.has(key)) continue;
    seen.add(key);
    const a = control.get(key);
    const aOk = a.status >= 200 && a.status < 300;
    const bOk = b.status >= 200 && b.status < 300;
    const bDenied = b.status === 401 || b.status === 403 || b.status === 404;
    const verdict = aOk && bOk ? 'ghost-candidate'
      : aOk && bDenied ? 'correctly-revoked'
      : !aOk ? 'control-failed-inconclusive'
      : 'inconclusive';
    rows.push({ method: b.method, host: b.host, path: redactPath(b.path), controlStatus: a.status, revokedStatus: b.status, verdict });
  }
  rows.sort((x, y) => (x.verdict === 'ghost-candidate' ? -1 : 0) - (y.verdict === 'ghost-candidate' ? -1 : 0));
  return {
    matched: rows.length,
    ghostCandidates: rows.filter((r) => r.verdict === 'ghost-candidate').length,
    correctlyRevoked: rows.filter((r) => r.verdict === 'correctly-revoked').length,
    rows,
    verdict: rows.some((r) => r.verdict === 'ghost-candidate')
      ? 'GHOST CANDIDATE — revoked account still succeeds where the control succeeds; verify manually before reporting'
      : rows.length
        ? 'no A/B ghost candidate in matched requests (not proof the target is clean)'
        : 'no matched A/B requests — capture the same objects with both accounts',
  };
}

function compareMarkdown(cmp) {
  const lines = ['# GhostAccess A/B comparison', '', `Matched: ${cmp.matched} · Ghost candidates: ${cmp.ghostCandidates} · Correctly revoked: ${cmp.correctlyRevoked}`, `Verdict: ${cmp.verdict}`, ''];
  for (const r of cmp.rows) lines.push(`- [${r.verdict}] ${r.method} ${r.host}${r.path} — control ${r.controlStatus}, revoked ${r.revokedStatus}`);
  lines.push('', 'IDs/tokens redacted. Verify manually with your own accounts before reporting.');
  return lines.join('\n');
}

/* ---------------- Report generator ---------------- */

function cleanText(value, fallback, max = 120) {
  const s = String(value == null ? '' : value).replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
  return s || fallback;
}

/**
 * Full bug-bounty-style report draft from an analyze() result.
 * One chosen severity (the highest finding). Honest by construction:
 * no findings => explicitly "do not submit"; every claim is a candidate
 * until manually reproduced. All evidence stays redacted.
 */
function generateReport(result, options = {}) {
  if (!result || !Array.isArray(result.findings)) throw new TypeError('result must be an analyze() result');
  const target = cleanText(options.target, 'the target');
  const event = cleanText(options.event, 'access revocation');
  const reporter = cleanText(options.reporter, '', 80);
  const top = result.findings[0] || null;

  if (!top) {
    return [
      `# No reportable finding — ${target}`,
      '',
      `GhostAccess found no surviving access after ${event} in this capture (${result.considered} entries considered).`,
      '',
      '**Do not submit this.** Absence in one capture is not proof the target is clean: capture more of the lifecycle (see `ghostaccess plan`), include write endpoints and alternate auth paths, and re-check.',
      '',
    ].join('\n');
  }

  const severity = top.severity[0].toUpperCase() + top.severity.slice(1);
  const hasWrite = result.findings.some((f) => WRITE_METHODS.has(f.method));
  const hasToken = result.findings.some((f) => f.reasons.some((r) => r.includes('token-bearing')));
  const impact = hasWrite
    ? 'A revoked user/key can still modify or delete data they no longer have rights to, so offboarding, key rotation, or role downgrade does not actually remove their access.'
    : hasToken
      ? 'A revoked/expired share or invite link still grants access, so anyone holding the old link keeps reading data after it was supposedly killed.'
      : 'A revoked user can still read data they no longer have rights to, so removing access does not actually protect the workspace/object.';

  const lines = [
    `# [${severity}] Access survives ${event} on ${target}`,
    '',
    `**Severity:** ${severity} (GhostAccess score ${top.score}/100 — confirm against the program's own severity table before submitting)`,
    `**Target:** ${target}`,
    `**Revocation event:** ${event}`,
    ...(reporter ? [`**Reporter:** ${reporter}`] : []),
    '',
    '## Summary',
    '',
    `After ${event}, the revoked account/key/link could still successfully access protected resources. ${impact}`,
    '',
    '## Steps to reproduce (own test accounts only)',
    '',
    '1. Create Account A (owner/admin) and Account B (member/collaborator), plus a test object (document/workspace/share) owned by A.',
    '2. As B, open/use the object normally and confirm access works (baseline).',
    `3. As A, perform the revocation: ${event}. Note the exact time.`,
    '4. As B — without logging in again — repeat the requests in the evidence table below (old session/key/link exactly as before).',
    '5. Observe: requests still return 2xx with the protected data/action, where 401/403 is expected.',
    '6. Control: as A, open the same object to confirm it still exists and works for an authorized user.',
    '',
    '## Evidence (redacted — attach your own screenshots/HAR excerpts)',
    '',
    '| Severity | Score | Request | Status after revocation | Signals |',
    '|---|---|---|---|---|',
    ...result.findings.map((f) =>
      `| ${f.severity} | ${f.score}/100 | ${f.method} ${f.host}${f.path} | ${f.status} | ${f.reasons.join('; ')} |`),
    '',
    `Entries considered: ${result.considered}. Verdict: ${result.verdict}`,
    '',
    '## Expected vs actual',
    '',
    '- **Expected:** every request above returns 401/403 immediately after revocation, on every auth path (web session, API key, share/invite link, alternate host).',
    '- **Actual:** the requests above still succeed after revocation.',
    '',
    '## Impact',
    '',
    impact,
    '',
    '## Suggested fix',
    '',
    '- Check authorization/revocation server-side on every request, not only at login or link creation.',
    '- Invalidate sessions, refresh tokens, API keys and share/invite tokens at revocation time, including alternate auth paths and cached object access.',
    '- Add a regression test: revoke, then replay the old credential/link and assert 401/403.',
    '',
    '## Verification checklist before submitting',
    '',
    '- [ ] Reproduced cleanly a second time with fresh test accounts/objects.',
    '- [ ] Confirmed the object still exists for Account A (control).',
    '- [ ] Confirmed this is inside the program\'s published scope and not a known/accepted behavior.',
    '- [ ] Screenshots attached showing before (access), revocation, and after (still access), with timestamps.',
    '- [ ] No real user data touched; only own accounts/objects used.',
    '',
    '_Draft generated by GhostAccess from a redacted capture analysis. IDs, tokens and field values are redacted. A finding is a candidate until manually reproduced — verify before reporting._',
    '',
  ];
  return lines.join('\n');
}

module.exports = {
  parseHar, analyze, plan, reportMarkdown, redactPath, PLAN, MAX_BYTES,
  buildReplayPlan, replayPlanMarkdown, compareAB, compareMarkdown, generateReport,
};
