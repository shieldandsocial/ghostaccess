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

module.exports = { parseHar, analyze, plan, reportMarkdown, redactPath, PLAN, MAX_BYTES };
