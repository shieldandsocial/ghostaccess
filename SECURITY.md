# Security Policy

GhostAccess is designed so a malicious HAR file cannot attack the researcher:

- Zero dependencies, zero network calls, no telemetry, no storage.
- Input is parsed as JSON data only — never executed, fetched, or rendered as HTML.
- Hard caps: 20 MB input, 5,000 entries, 200 KB body scan per entry.
- Outputs redact object IDs, token values and sensitive field values (names only).
- Only http/https URLs are considered; everything else is dropped.

Found a bypass (e.g. a secret leaking into output)? Report privately via https://shieldandsocial.com — please do not open a public issue with a live token in it.
