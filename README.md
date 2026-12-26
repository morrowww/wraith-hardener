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

## License

MIT
