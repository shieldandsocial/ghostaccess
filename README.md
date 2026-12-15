# GhostAccess

**Find access that survived revocation.** The bug class cross-user IDOR tools miss: not "can B read A's data?" but "can B *still* read it after you removed B?"

Removed collaborators who keep workspace access, share links that outlive expiry or their disabled owner, rotated API keys that still work on an alternate auth path, sessions that survive a password reset or account disable — these are real, paid SaaS authorization bugs, and almost nobody tests them systematically.

GhostAccess is an offline analyzer + lifecycle test plan for security researchers. You capture traffic yourself with your own test accounts (DevTools → Save all as HAR), revoke access, capture again, and GhostAccess flags what should be dead but still succeeded.

## Quick start

```bash
git clone https://github.com/shieldandsocial/ghostaccess
cd ghostaccess
node bin/cli.js plan
node bin/cli.js replay examples/before-revocation.har
node bin/cli.js analyze examples/after-revocation.har \
  --baseline examples/before-revocation.har \
  --revoked-at 2026-12-15T10:00:00Z
node bin/cli.js report examples/after-revocation.har \
  --baseline examples/before-revocation.har \
  --target ExampleApp --event "removed collaborator"
```

## How to hunt with it

1. `ghostaccess plan` — 12 lifecycle revocation events (removed collaborator, revoked invite, expired share, disabled-owner share, rotated API key, disabled session, password-reset sessions, role downgrade, OAuth disconnect, deleted workspace, SSO group removal, ownership transfer), each with steps and the expected result.
2. With accounts you own, inside a program's published scope: capture a baseline HAR, revoke access, capture an after HAR.
3. `ghostaccess analyze after.har --baseline before.har --revoked-at <time>` — flags successful sensitive reads/writes after revocation, same object IDs as baseline, token-bearing URLs still accepted, and sensitive fields in responses. Exit code `3` when high/critical ghost access is found (CI-friendly).
4. `--json` for tooling, `--md` for a redacted report draft.

## Auto A/B revocation replay (offline)

Don't hand-pick which baseline requests to retest. `replay` reads Account B's pre-revocation HAR and builds the exact replay checklist automatically:

```bash
node bin/cli.js replay before.har                 # Markdown checklist
node bin/cli.js replay before.har --json          # machine-readable plan
node bin/cli.js replay before.har --include-writes --max-steps 20
```

- **Dry-run only — no network, nothing is executed.** There is no live/execute mode; `--execute`/`--live` are refused. You replay manually, in scope, on accounts you own, capturing a fresh HAR.
- Picks successful sensitive baseline requests (object URLs, token links, sensitive fields), deduplicates per endpoint, orders reads first and writes last.
- **Writes are excluded by default.** With `--include-writes` they are flagged destructive and require manual confirmation — only replay them on disposable objects you own.
- Auth, token values and object IDs are placeholders (`{{AUTH_B}}`, `{{TOKEN_VALUE}}`, `[id]`), so the plan itself can be shared without leaking a session.
- Built-in A/B sequence: baseline as B → revoke as A → replay as B *without logging in again* → control check as A → analyze. A fresh B login would hide session-survival bugs; the A control proves the object still exists.

Then compare the two accounts directly and generate the report:

```bash
node bin/cli.js compare a-control.har b-after.har   # exit 3 on ghost candidate
node bin/cli.js report after.har --baseline before.har \
  --revoked-at 2026-12-15T10:00:00Z \
  --target ExampleApp --event "removed collaborator" --reporter "Your Name"
```

`compare` matches A (still authorized) against B (revoked) per endpoint: A-success + B-success = ghost candidate, A-success + B-401/403 = revocation worked, control failure = inconclusive. `report` emits a full Markdown draft — one chosen severity, summary, numbered A/B reproduction steps, redacted evidence table, expected vs actual, impact, suggested fix, and a pre-submit verification checklist. With no findings it says **do not submit** instead of dressing up a clean capture. Findings are candidates, not proof: false positives are possible (e.g. intentionally public objects), so reproduce manually before reporting.

## Security design (not hackable by your own captures)

- **Zero dependencies, zero network calls.** HAR files are hostile input: parsed as data, never executed, fetched, or rendered. The replay planner is a checklist generator, not a scanner — it cannot send a request.
- **Secrets never echoed.** Findings carry parameter/field *names* only; object IDs and tokens are redacted from every output.
- **Hard caps:** 20 MB input, 5,000 entries, bounded body scanning. Non-http(s) URLs dropped.
- Honest verdicts: "no surviving access detected" is never claimed as "clean". Verify manually before reporting.

## Limits

Static analysis of your capture only — it cannot prove a bug alone, and it only sees requests you made. A finding is a lead: reproduce it cleanly with your own accounts before submitting.

## Pro

Free MIT core forever. Pro — hosted team revocation monitoring, scheduled re-checks after offboarding, and report packs — via [Shield & Social](https://shieldandsocial.com).

## License

MIT © Taseer Hussain. Use only on systems you own or are authorized to test, within published scope.
