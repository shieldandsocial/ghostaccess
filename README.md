# GhostAccess

**Find access that survived revocation.** The bug class cross-user IDOR tools miss: not "can B read A's data?" but "can B *still* read it after you removed B?"

Removed collaborators who keep workspace access, share links that outlive expiry or their disabled owner, rotated API keys that still work on an alternate auth path, sessions that survive a password reset or account disable — these are real, paid SaaS authorization bugs, and almost nobody tests them systematically.

GhostAccess is an offline analyzer + lifecycle test plan for security researchers. You capture traffic yourself with your own test accounts (DevTools → Save all as HAR), revoke access, capture again, and GhostAccess flags what should be dead but still succeeded.

## Demo

Watch GhostAccess in action — finding access that survived revocation:

https://github.com/user-attachments/assets/cdd54590-d243-4713-ab7f-48532152f6eb

How it works:

1. `node bin/cli.js plan` — get the lifecycle test plan: 12 revocation events (removed collaborator, expired share, rotated API key, password-reset sessions, and more), each with steps and the expected result.
2. With test accounts you own, capture a baseline HAR in DevTools (**Save all as HAR**), revoke the access, then capture again.
3. `node bin/cli.js analyze after.har --baseline before.har --revoked-at <time>` — GhostAccess flags what should be dead but still succeeded. Exit code `3` when high/critical ghost access is found, so it fits CI.

## Quick start

```bash
git clone https://github.com/shieldandsocial/ghostaccess
cd ghostaccess
node bin/cli.js plan
node bin/cli.js analyze examples/after-revocation.har \
  --baseline examples/before-revocation.har \
  --revoked-at 2026-12-15T10:00:00Z
```

## How to hunt with it

1. `ghostaccess plan` — 12 lifecycle revocation events (removed collaborator, revoked invite, expired share, disabled-owner share, rotated API key, disabled session, password-reset sessions, role downgrade, OAuth disconnect, deleted workspace, SSO group removal, ownership transfer), each with steps and the expected result.
2. With accounts you own, inside a program's published scope: capture a baseline HAR, revoke access, capture an after HAR.
3. `ghostaccess analyze after.har --baseline before.har --revoked-at <time>` — flags successful sensitive reads/writes after revocation, same object IDs as baseline, token-bearing URLs still accepted, and sensitive fields in responses. Exit code `3` when high/critical ghost access is found (CI-friendly).
4. `--json` for tooling, `--md` for a redacted report draft.

## Security design (not hackable by your own captures)

- **Zero dependencies, zero network calls.** HAR files are hostile input: parsed as data, never executed, fetched, or rendered.
- **Secrets never echoed.** Findings carry parameter/field *names* only; object IDs and tokens are redacted from every output.
- **Hard caps:** 20 MB input, 5,000 entries, bounded body scanning. Non-http(s) URLs dropped.
- Honest verdicts: "no surviving access detected" is never claimed as "clean". Verify manually before reporting.

## Limits

Static analysis of your capture only — it cannot prove a bug alone, and it only sees requests you made. A finding is a lead: reproduce it cleanly with your own accounts before submitting.

## Pro

Free MIT core forever. Pro — hosted team revocation monitoring, scheduled re-checks after offboarding, and report packs — via [Shield & Social](https://shieldandsocial.com).

## License

MIT © Taseer Hussain. Use only on systems you own or are authorized to test, within published scope.
