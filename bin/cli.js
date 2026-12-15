#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const {
  parseHar, analyze, plan, reportMarkdown,
  buildReplayPlan, replayPlanMarkdown, compareAB, compareMarkdown, generateReport,
} = require('../lib/ghost');

const HELP = `GhostAccess — find access that survived revocation (offline, zero network)

Usage:
  ghostaccess plan [--json]                 lifecycle revocation test matrix
  ghostaccess replay before.har [--include-writes] [--max-steps N] [--json|--md]
                                            offline A/B replay plan from B's baseline HAR
                                            (dry-run checklist; sends NOTHING)
  ghostaccess analyze after.har [--baseline before.har] [--revoked-at ISO] [--json|--md]
  ghostaccess compare a-control.har b-after.har [--json|--md]
                                            A (authorized) vs B (revoked) matched comparison
  ghostaccess report after.har [--baseline before.har] [--revoked-at ISO]
                     [--target name] [--event "removed collaborator"] [--reporter name]
                                            full redacted report draft (Markdown)

Capture HARs yourself with your own test accounts, inside published scope.
Exit codes: 0 no high/critical, 3 high/critical ghost access or A/B ghost
candidate, 2 usage error. There is no live/execute mode by design.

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
  if (rest.includes('--execute') || rest.includes('--live')) {
    console.error('GhostAccess is offline-only: no live/execute mode. Replay manually in scope.\n' + HELP);
    return 2;
  }
  const opt = (name) => { const i = rest.indexOf(name); return i >= 0 ? rest[i + 1] : undefined; };
  const harFiles = rest.filter((a) => !a.startsWith('--') && a.endsWith('.har'));

  if (cmd === 'plan') {
    console.log(rest.includes('--json') ? JSON.stringify(plan('json'), null, 2) : plan('md'));
    return 0;
  }
  if (cmd === 'replay') {
    if (!harFiles[0]) { console.error('replay needs a baseline .har file\n' + HELP); return 2; }
    const replay = buildReplayPlan(parseHar(readCapped(harFiles[0])), {
      includeWrites: rest.includes('--include-writes'),
      maxSteps: opt('--max-steps'),
    });
    console.log(rest.includes('--json') ? JSON.stringify(replay, null, 2) : replayPlanMarkdown(replay));
    return 0;
  }
  if (cmd === 'compare') {
    if (harFiles.length < 2) { console.error('compare needs a-control.har and b-after.har\n' + HELP); return 2; }
    const cmp = compareAB(parseHar(readCapped(harFiles[0])), parseHar(readCapped(harFiles[1])));
    console.log(rest.includes('--json') ? JSON.stringify(cmp, null, 2) : compareMarkdown(cmp));
    return cmp.ghostCandidates ? 3 : 0;
  }
  if (cmd === 'analyze' || cmd === 'report') {
    if (!harFiles[0]) { console.error(`${cmd} needs a .har file\n` + HELP); return 2; }
    const baselineFile = opt('--baseline');
    const result = analyze(parseHar(readCapped(harFiles[0])), {
      revokedAt: opt('--revoked-at'),
      baseline: baselineFile ? parseHar(readCapped(baselineFile)) : [],
    });
    if (cmd === 'report') {
      console.log(generateReport(result, {
        target: opt('--target'), event: opt('--event'), reporter: opt('--reporter'),
      }));
    } else if (rest.includes('--json')) console.log(JSON.stringify(result, null, 2));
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
