#!/usr/bin/env python3
"""
WRAITH-HARDENER // Read-Only Security Posture, SSH Config Policy Linter,
HTTP Security Header Grader & Local Key-Permission Compliance Auditor.
Strictly defensive & read-only — never modifies files or sends network traffic.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional


@dataclass
class HardeningCheck:
    check_id: str
    domain: str
    status: str  # "PASS", "WARN", "FAIL"
    severity: str
    title: str
    remediation: str


def audit_http_headers(headers: Dict[str, str]) -> List[HardeningCheck]:
    """Grade HTTP response security headers against modern OWASP hardening baselines."""
    norm = {k.lower(): v for k, v in headers.items()}
    checks: List[HardeningCheck] = []

    hsts = norm.get("strict-transport-security", "")
    checks.append(HardeningCheck(
        "WR-HTTP-01", "HTTP",
        "PASS" if ("max-age=" in hsts.lower() and "31536000" in hsts) else "FAIL",
        "HIGH",
        "Strict-Transport-Security (HSTS >= 1 year)",
        "Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    ))

    csp = norm.get("content-security-policy", "")
    csp_ok = bool(csp) and "unsafe-inline" not in csp.lower() and "unsafe-eval" not in csp.lower()
    checks.append(HardeningCheck(
        "WR-HTTP-02", "HTTP",
        "PASS" if csp_ok else ("WARN" if csp else "FAIL"),
        "HIGH",
        "Strict Content-Security-Policy (no unsafe-inline / unsafe-eval)",
        "Enforce a nonce-based Content-Security-Policy without unsafe-inline or unsafe-eval",
    ))

    xcto = norm.get("x-content-type-options", "").lower()
    checks.append(HardeningCheck(
        "WR-HTTP-03", "HTTP",
        "PASS" if xcto == "nosniff" else "FAIL",
        "MEDIUM",
        "X-Content-Type-Options: nosniff",
        "Set X-Content-Type-Options: nosniff to block MIME-sniffing",
    ))

    xfo = norm.get("x-frame-options", "").upper()
    frame_ok = xfo in ("DENY", "SAMEORIGIN") or "frame-ancestors" in csp.lower()
    checks.append(HardeningCheck(
        "WR-HTTP-04", "HTTP",
        "PASS" if frame_ok else "FAIL",
        "MEDIUM",
        "Clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
        "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'",
    ))
    return checks


def audit_sshd_config_text(config_text: str) -> List[HardeningCheck]:
    """Lint an sshd_config policy snippet against CIS hardening recommendations."""
    directives: Dict[str, str] = {}
    for line in config_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            directives[parts[0].lower()] = parts[1].strip().lower()

    checks = [
        HardeningCheck(
            "WR-SSH-01", "SSH",
            "PASS" if directives.get("permitrootlogin") == "no" else "FAIL",
            "CRITICAL",
            "Disable direct root SSH login (PermitRootLogin no)",
            "Set 'PermitRootLogin no' in sshd_config",
        ),
        HardeningCheck(
            "WR-SSH-02", "SSH",
            "PASS" if directives.get("passwordauthentication") == "no" else "FAIL",
            "HIGH",
            "Enforce key-based SSH authentication (PasswordAuthentication no)",
            "Set 'PasswordAuthentication no' and require Ed25519/FIDO2 keys",
        ),
        HardeningCheck(
            "WR-SSH-03", "SSH",
            "PASS" if directives.get("x11forwarding") == "no" else "WARN",
            "LOW",
            "Disable X11 forwarding (X11Forwarding no)",
            "Set 'X11Forwarding no' unless explicitly required",
        ),
    ]
    return checks


def audit_local_ssh_permissions(ssh_dir: str) -> List[HardeningCheck]:
    """Read-only POSIX permission audit of a local .ssh directory."""
    checks: List[HardeningCheck] = []
    if not os.path.isdir(ssh_dir):
        return [HardeningCheck("WR-FS-01", "HOST", "PASS", "LOW", "~/.ssh directory not present", "No action required")]
    mode = stat.S_IMODE(os.stat(ssh_dir).st_mode)
    checks.append(HardeningCheck(
        "WR-FS-01", "HOST",
        "PASS" if (mode & 0o077) == 0 else "FAIL",
        "HIGH",
        f"SSH directory permissions restricted (mode {oct(mode)})",
        "Run chmod 700 ~/.ssh so group/other users have zero access",
    ))
    return checks


def compute_score(checks: List[HardeningCheck]) -> int:
    if not checks:
        return 100
    pts = sum(1.0 if c.status == "PASS" else (0.5 if c.status == "WARN" else 0.0) for c in checks)
    return int(round((pts / len(checks)) * 100))


def render_hud(checks: List[HardeningCheck]) -> None:
    G, C, D, R, A, Z = "\033[38;2;0;255;120m", "\033[38;2;0;240;255m", "\033[38;2;20;105;60m", "\033[38;2;255;64;102m", "\033[38;2;255;196;0m", "\033[0m"
    score = compute_score(checks)
    print(f"{G}WRAITH-HARDENER v1.5 // DEFENSIVE POSTURE & COMPLIANCE AUDITOR{Z}")
    print(f"{D}{'═' * 76}{Z}")
    print(f"{C}HARDENING SCORE:{Z} {G if score >= 80 else (A if score >= 50 else R)}{score}/100{Z}  ({len(checks)} controls evaluated)")
    print(f"{D}{'─' * 76}{Z}")
    for chk in checks:
        col = G if chk.status == "PASS" else (A if chk.status == "WARN" else R)
        print(f"  {col}[{chk.status:4s} · {chk.severity:8s}]{Z} {C}{chk.check_id}{Z} — {chk.title}")
        if chk.status != "PASS":
            print(f"     {D}FIX:{Z} {chk.remediation}")
    print(f"{D}{'═' * 76}{Z}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Wraith-Hardener — Read-Only Security Posture & Policy Auditor")
    parser.add_argument("--sshd-config", help="Path to an sshd_config file to lint")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    sample_headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'",
        "X-Content-Type-Options": "nosniff",
    }
    if args.sshd_config:
        with open(args.sshd_config, "r", encoding="utf-8", errors="ignore") as f:
            sshd_text = f.read()
    else:
        sshd_text = "PermitRootLogin no\nPasswordAuthentication yes\nX11Forwarding no\n"

    checks = audit_http_headers(sample_headers) + audit_sshd_config_text(sshd_text)
    checks += audit_local_ssh_permissions(os.path.expanduser("~/.ssh"))

    if args.json:
        print(json.dumps({"score": compute_score(checks), "checks": [asdict(c) for c in checks]}, indent=2))
    else:
        render_hud(checks)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
