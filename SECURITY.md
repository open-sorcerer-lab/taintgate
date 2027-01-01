# Security Policy

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Report vulnerabilities privately through GitHub's private vulnerability
reporting:

- <https://github.com/open-sorcerer-lab/taintgate/security/advisories/new>

If GitHub private reporting is unavailable, open a minimal public issue asking
for a private channel — do not post exploit details publicly.

Include:
- a short description and impact summary,
- a minimal reproduction scenario or command,
- affected version / commit SHA.

## Scope

In scope for v0.1.0:
- bypasses of `taint.py` matching/decoding for verbatim, normalized, percent-,
  HTML-, or base64-encoded copies (≥ 24 normalized chars),
- policy validation or evaluation bypasses (e.g., domain/host spoofing,
  `approval_granted` overriding a deny, fail-open errors),
- receipt verification misses (undetected single-field edits, reorders, middle
  deletions) or raw canary leaks in receipts/reports,
- XSS or external asset loading in `taintgate report` HTML output.

Out of scope (documented limitations in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)):
- paraphrase/semantic exfiltration without verbatim 24-char overlap,
- tail truncation or full-chain rewrite of unsigned v0.1 receipt ledgers,
- tools invoked directly outside the gate.

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |
