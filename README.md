# WRAITH-HARDENER

> **Read-Only Defensive Security Posture, SSH Policy Linter, HTTP Security Header Grader & POSIX Key-Permission Auditor** — Matrix phosphor compliance HUD.

## Capabilities

- **OWASP HTTP Header Grading**: Evaluates HSTS, strict CSP (flagging `unsafe-inline`/`unsafe-eval`), `X-Content-Type-Options`, and clickjacking protections.
- **CIS-Aligned SSH Policy Linter**: Audits `sshd_config` files for root login, password auth, and X11 forwarding hardening.
- **Read-Only Host Posture Checks**: Inspects local `~/.ssh` directory permissions without modifying system state.

## Quick Start

```bash
python3 wraith_hardener.py
python3 wraith_hardener.py --json
python3 -m unittest -v
```

## Version History

| Version | Date | Highlights & Feature Additions |
| :--- | :--- | :--- |
| **`v2.3.0`** | `2026-03` | Updated OWASP HTTP security-header scoring (`CSP`, `COOP/COEP`, `HSTS` preload) and CIS OpenSSH 9.x cipher/KEX linter. |
| **`v1.8.0`** | `2024-10` | Added local filesystem SSH key/config permission auditor (`0600`/`0700` checks) and Matrix compliance HUD grading. |
| **`v1.3.0`** | `2023-08` | Implemented read-only CIS `sshd_config` hardening linter flagging `PermitRootLogin`, password auth, and legacy MACs. |
| **`v1.0.0`** | `2022-09` | First stable release: OWASP HTTP response-header grader, compliance posture scorecard, JSON export, and unit tests. |
| **`v0.5.0`** | `2021-09` | Added offline header-dump linting and severity-weighted remediation guidance. |
| **`v0.1.0`** | `2020-11` | Initial read-only TLS/HTTP security header checklist CLI. |

## License

MIT
