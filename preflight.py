#!/usr/bin/env python3
"""fde-preflight: find out what breaks before you promise a date.

Usage:
    python preflight.py --profile profile.example.yml
    python preflight.py --demo                 # simulated hostile environment
    python preflight.py --profile p.yml --json # machine-readable, for CI

Exit codes:
    0  go
    1  no-go, at least one blocking failure
    2  could not run (bad profile, missing file)

The report is the deliverable, not the exit code. It is written to be pasted
into a status email to people who do not work for you.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import sys
from datetime import datetime, timezone

import checks
from checks import CUSTOMER, EITHER, FAIL, PASS, US, WARN

BOLD, DIM, RESET = "\033[1m", "\033[2m", "\033[0m"
RED, YEL, GRN = "\033[31m", "\033[33m", "\033[32m"
GLYPH = {PASS: "PASS", WARN: "WARN", FAIL: "FAIL"}
COLOR = {PASS: GRN, WARN: YEL, FAIL: RED}

DEMO_PROFILE = {
    "name": "Demo Corp (simulated)",
    "egress": [
        {"host": "api.anthropic.com", "port": 443},
        {"host": "vector-db.internal.democorp.invalid", "port": 5432},
    ],
    "secrets": [
        {"env": "PREFLIGHT_DEMO_PRESENT"},
        {"env": "MODEL_API_KEY",
         "fix": "Inject MODEL_API_KEY from the customer's secret manager. The workload "
                "identity needs secretAccessor on that secret, which is a separate "
                "grant from being able to see that the secret exists."},
    ],
    "compute": {"min_memory_gb": 2, "min_disk_gb": 1,
                "requires_binaries": ["python3", "nonexistent-binary-xyz"]},
    "clock": {"reference": "https://api.anthropic.com/"},
}


def load_profile(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    try:
        import yaml
        return yaml.safe_load(text)
    except ImportError:
        if path.endswith((".json",)):
            return json.loads(text)
        sys.exit("PyYAML not installed. pip install pyyaml, or pass a .json profile.")


def run(profile):
    results = []
    for check in checks.REGISTRY:
        try:
            got = check.fn(profile) or []
        except Exception as exc:                  # noqa: BLE001
            got = [checks.Result(
                check.name, FAIL, f"check raised {type(exc).__name__}: {exc}",
                fix="The probe itself failed here. Whatever broke it will break the "
                    "deployment too, so treat this as a finding, not a tool bug.",
                owner=EITHER)]
        for r in got:
            if not check.blocking:
                r.blocking = False
        results.append((check, got))
    return results


def render(results, profile, use_color=True):
    def c(s, col):
        return f"{col}{s}{RESET}" if use_color else s

    host = socket.gethostname()
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "",
        c("  FDE PREFLIGHT", BOLD),
        c(f"  {profile.get('name', 'unnamed environment')}", DIM),
        c(f"  {host} · {platform.system()} {platform.machine()} · {stamp}", DIM),
        "",
    ]

    blocking, advisory = [], []
    for check, got in results:
        if not got:
            continue
        lines.append(c(f"  {check.name}", BOLD))
        for r in got:
            name = r.name if len(r.name) <= 42 else r.name[:39] + "..."
            lines.append(f"    {c(GLYPH[r.status], COLOR[r.status])}  "
                         f"{name:<42} {c(r.detail, DIM)}")
            if r.status == FAIL and r.blocking:
                blocking.append(r)
            elif r.status in (FAIL, WARN):
                advisory.append(r)
        lines.append("")

    if blocking:
        lines.append(c("  BLOCKING — deployment will not work until these are closed", RED))
        lines.append("")
        for i, r in enumerate(blocking, 1):
            who = {CUSTOMER: "customer", US: "us", EITHER: "needs triage"}[r.owner]
            lines.append(f"  {i}. {c(r.name, BOLD)}  {c('[' + who + ']', DIM)}")
            lines.append(f"     {r.detail}")
            for seg in _wrap(r.fix, 76):
                lines.append(f"     {seg}")
            lines.append("")

    if advisory:
        lines.append(c("  ADVISORY — proceed, but these will surface later", YEL))
        lines.append("")
        for r in advisory:
            who = {CUSTOMER: "customer", US: "us", EITHER: "needs triage"}[r.owner]
            lines.append(f"  · {r.name} {c('[' + who + ']', DIM)}: {r.detail}")
        lines.append("")

    cust = sum(1 for r in blocking if r.owner == CUSTOMER)
    ours = sum(1 for r in blocking if r.owner == US)
    if blocking:
        verdict = c("  NO-GO", RED + BOLD)
        tail = f"{len(blocking)} blocking ({cust} customer-owned, {ours} ours)"
    else:
        verdict = c("  GO", GRN + BOLD)
        tail = f"{len(advisory)} advisory" if advisory else "clean"
    lines += [f"{verdict}  {tail}", ""]
    return "\n".join(lines)


def _wrap(text, width):
    words, line, out = text.split(), "", []
    for w in words:
        if len(line) + len(w) + 1 > width:
            out.append(line)
            line = w
        else:
            line = f"{line} {w}".strip()
    if line:
        out.append(line)
    return out


def as_json(results, profile):
    return {
        "environment": profile.get("name"),
        "host": socket.gethostname(),
        "generated": datetime.now(timezone.utc).isoformat(),
        "verdict": "no-go" if any(
            r.status == FAIL and r.blocking for _, g in results for r in g) else "go",
        "findings": [
            {"check": check.key, "name": r.name, "status": r.status,
             "detail": r.detail, "fix": r.fix, "owner": r.owner,
             "blocking": r.blocking}
            for check, got in results for r in got
        ],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", help="environment profile, YAML or JSON")
    ap.add_argument("--demo", action="store_true",
                    help="run against a simulated environment with known failures")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    if args.demo:
        os.environ.setdefault("PREFLIGHT_DEMO_PRESENT", "x" * 32)
        os.environ.pop("MODEL_API_KEY", None)
        profile = DEMO_PROFILE
    elif args.profile:
        if not os.path.exists(args.profile):
            sys.exit(2)
        profile = load_profile(args.profile)
    else:
        ap.error("pass --profile PATH or --demo")

    results = run(profile)

    if args.json:
        print(json.dumps(as_json(results, profile), indent=2))
    else:
        color = not args.no_color and sys.stdout.isatty()
        print(render(results, profile, use_color=color))

    failed = any(r.status == FAIL and r.blocking for _, got in results for r in got)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
