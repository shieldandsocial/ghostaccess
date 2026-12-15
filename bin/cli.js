#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const { parseHar, analyze, plan, reportMarkdown } = require('../lib/ghost');

const HELP = `GhostAccess — find access that survived revocation (offline, zero network)

Usage:
  ghostaccess plan [--json]                 lifecycle revocation test matrix
  ghostaccess analyze after.har [--baseline before.har] [--revoked-at ISO] [--json|--md]

Capture the HAR yourself with your own test accounts, inside published scope,
AFTER revoking access. Exit codes: 0 clean, 3 high/critical ghost access, 2 usage error.

Free MIT core. Pro (hosted team revocation monitoring + report packs): https://shieldandsocial.com`;

function readCapped(file) {
  const st = fs.statSync(file);
  if (!st.isFile()) throw new Error(`${file} is not a file`);
  if (st.size > 20 * 1024 * 1024) throw new Error(`${file} exceeds 20 MB cap`);
  return fs.readFileSync(file, 'utf8');
}

function main(argv) {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '--help' || cmd === '-h') { console.log(HELP); return 0; }
  if (cmd === 'plan') {
    console.log(rest.includes('--json') ? JSON.stringify(plan('json'), null, 2) : plan('md'));
    return 0;
  }
  if (cmd === 'analyze') {
    const file = rest.find((a) => !a.startsWith('--') && a.endsWith('.har'));
    if (!file) { console.error('analyze needs a .har file\n' + HELP); return 2; }
    const opt = (name) => { const i = rest.indexOf(name); return i >= 0 ? rest[i + 1] : undefined; };
    const baselineFile = opt('--baseline');
    const result = analyze(parseHar(readCapped(file)), {
      revokedAt: opt('--revoked-at'),
      baseline: baselineFile ? parseHar(readCapped(baselineFile)) : [],
    });
    if (rest.includes('--json')) console.log(JSON.stringify(result, null, 2));
    else if (rest.includes('--md')) console.log(reportMarkdown(result));
    else {
      console.log(result.verdict);
      for (const f of result.findings) {
        console.log(`${f.severity.toUpperCase()} ${f.score}/100 ${f.method} ${f.host}${f.path} -> ${f.status}`);
        for (const r of f.reasons) console.log(`  - ${r}`);
      }
    }
    return result.findings.some((f) => f.score >= 60) ? 3 : 0;
  }
  console.error(`unknown command: ${cmd}\n` + HELP);
  return 2;
}

try { process.exitCode = main(process.argv.slice(2)); }
catch (err) { console.error(`error: ${err.message}`); process.exitCode = 2; }
