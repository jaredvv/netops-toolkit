"""netops command line.

netops qos-audit configs/                    # built-in QoS policy
netops qos-audit --policy qos.yml r1.cfg r2.cfg
netops compliance --rules rules.yml configs/ --format json
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

from . import __version__, compliance, qos
from .findings import Finding, Severity, render_json, render_text
from .ios import Config, load

CONFIG_SUFFIXES = {".cfg", ".conf", ".txt", ".ios"}


def collect(paths: list[str]) -> list[Config]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.suffix in CONFIG_SUFFIXES)
        elif p.exists():
            files.append(p)
        else:
            raise SystemExit(f"netops: no such file or directory: {p}")
    if not files:
        raise SystemExit("netops: no config files found")
    return [load(f) for f in files]


def report(findings: list[Finding], checked: int, fmt: str, fail_on: str) -> int:
    print(render_json(findings, checked) if fmt == "json" else render_text(findings, checked))
    threshold = Severity[fail_on.upper()]
    return 1 if any(f.severity >= threshold for f in findings) else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netops", description="Offline audits for network device configs")
    ap.add_argument("--version", action="version", version=f"netops {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("configs", nargs="+", help="config files or directories")
    common.add_argument("--format", choices=["text", "json"], default="text")
    common.add_argument(
        "--fail-on",
        choices=["error", "warning", "info"],
        default="error",
        help="lowest severity that makes the exit code non-zero (default: error)",
    )

    q = sub.add_parser("qos-audit", parents=[common], help="find QoS classification and queuing mistakes")
    q.add_argument("--policy", type=Path, help="YAML QoS policy (default: built-in EF/AF41/CS3 model)")

    c = sub.add_parser("compliance", parents=[common], help="check configs against YAML rules")
    c.add_argument("--rules", type=Path, required=True)

    args = ap.parse_args(argv)
    configs = collect(args.configs)

    if args.command == "qos-audit":
        policy = qos.QosPolicy.from_dict(yaml.safe_load(args.policy.read_text())) if args.policy else qos.DEFAULT_POLICY
        findings = [f for cfg in configs for f in qos.audit(cfg, policy)]
    else:
        try:
            rules = compliance.load_rules(yaml.safe_load(args.rules.read_text()))
        except (ValueError, KeyError) as err:
            raise SystemExit(f"netops: invalid rules file: {err}") from err
        findings = [f for cfg in configs for f in compliance.check(cfg, rules)]

    return report(findings, len(configs), args.format, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
