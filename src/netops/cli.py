"""netops command line.

Offline audits of config files:
    netops qos-audit configs/                    # built-in QoS policy
    netops qos-audit --policy qos.yml r1.cfg r2.cfg
    netops compliance --rules rules.yml configs/ --format json

Live devices (Nornir + NAPALM, `pip install 'netops-toolkit[device]'`):
    netops facts -i inventory/                   # also: interfaces, bgp
    netops qos-audit -i inventory/               # audit running configs pulled live
    netops backup -i inventory/ --out backups/   # save + diff running configs
    netops push -i inventory/ change.cfg         # dry run: show the diff, commit nothing
    netops push -i inventory/ change.cfg --commit

Exit codes: 0 clean, 1 findings / drift / BGP down / a device failed, 2 usage or input error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from . import UsageError, __version__, compliance, qos
from .findings import Finding, Severity, render_json, render_text
from .ios import Config, load, mask_secrets, parse

CONFIG_SUFFIXES = {".cfg", ".conf", ".txt", ".ios"}


def collect(paths: list[str]) -> list[Config]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.suffix in CONFIG_SUFFIXES)
        elif p.exists():
            files.append(p)
        else:
            raise UsageError(f"netops: no such file or directory: {p}")
    if not files:
        raise UsageError("netops: no config files found")
    return [load(f) for f in files]


def report_failures(failed: dict[str, str]) -> int:
    for host, error in failed.items():
        print(f"FAILED   {host}: {error}", file=sys.stderr)
    return 1 if failed else 0


def selected(args: argparse.Namespace):
    from . import device

    # An explicit but empty --hosts / --group (e.g. --hosts "$UNSET_VAR") is an error, not "all hosts".
    hosts = [h.strip() for h in args.hosts.split(",") if h.strip()] if args.hosts is not None else None
    group = args.group.strip() if args.group is not None else None
    return device.connect(args.inventory, hosts=hosts, group=group, workers=args.workers)


def read_yaml(path: Path, what: str):
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as err:
        raise UsageError(f"netops: cannot read {what} {path}: {err}") from None


def run_device(args: argparse.Namespace) -> int:
    from . import device

    if args.command == "push":
        try:
            change = args.change.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as err:
            raise UsageError(f"netops: cannot read change file {args.change}: {err}") from None

    nr = selected(args)
    if args.command in GETTERS:
        getter = GETTERS[args.command]
        data, failed = device.get(nr, [getter])
        if args.format == "json":
            print(json.dumps({"hosts": data, "failed": failed}, indent=2, sort_keys=True))
            return report_failures(failed)
        down: list[str] = []
        if getter == "facts":
            print(device.table(["HOST", "VENDOR", "MODEL", "OS", "SERIAL", "UPTIME"], device.facts_rows(data)))
        elif getter == "interfaces":
            rows = device.interface_rows(data)
            print(device.table(["HOST", "INTERFACE", "ADMIN", "OPER", "SPEED", "DESCRIPTION"], rows))
        else:
            rows, down = device.bgp_rows(data)
            headers = ["HOST", "VRF", "NEIGHBOR", "REMOTE-AS", "STATE", "UPTIME", "ACCEPTED/RECEIVED", "DESCRIPTION"]
            print(device.table(headers, rows))
            if down:
                print(f"\n{len(down)} enabled BGP neighbor(s) not established: {'; '.join(down)}")
        return max(report_failures(failed), 1 if down else 0)

    if args.command == "backup":
        configs, failed = device.running(nr, sanitized=args.sanitize)
        results = device.backup(configs, args.out, write=not args.check)
        for b in results:
            print(f"{b.status:9} {b.host:<16} {b.path.as_posix()}")
        for b in results:
            if b.diff:  # the saved files keep secrets unless --sanitize; what we print never does
                print(f"\n{mask_secrets(b.diff)}", end="")
        drift = [b for b in results if b.status != "unchanged"]
        return max(report_failures(failed), 1 if args.check and drift else 0)

    # push
    diffs, failed = device.push(nr, change, commit=args.commit)
    for host, diff in diffs.items():
        if not diff:
            print(f"--- {host}: no changes")
        else:
            verb = "committed" if args.commit else "would change"
            print(f"--- {host}: {verb} ({len(diff.splitlines())} line(s))\n{mask_secrets(diff.rstrip())}")
    if not args.commit:
        print("\nDRY RUN: candidates discarded, nothing committed. Re-run with --commit to apply.")
    return report_failures(failed)


GETTERS = {"facts": "facts", "interfaces": "interfaces", "bgp": "bgp_neighbors"}


def report(findings: list[Finding], checked: int, fmt: str, fail_on: str) -> int:
    print(render_json(findings, checked) if fmt == "json" else render_text(findings, checked))
    threshold = Severity[fail_on.upper()]
    return 1 if any(f.severity >= threshold for f in findings) else 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except UsageError as err:
        print(err, file=sys.stderr)
        raise


def _main(argv: list[str] | None) -> int:
    ap = argparse.ArgumentParser(prog="netops", description="Config audits and multi-device automation")
    ap.add_argument("--version", action="version", version=f"netops {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    targets = argparse.ArgumentParser(add_help=False)
    targets.add_argument("--hosts", help="comma-separated inventory hosts (default: all)")
    targets.add_argument("--group", help="only hosts in this inventory group")
    targets.add_argument("--workers", type=int, default=10, help="parallel device sessions (default: 10)")

    live = argparse.ArgumentParser(add_help=False, parents=[targets])
    live.add_argument("-i", "--inventory", type=Path, required=True, help="Nornir inventory directory (hosts.yaml)")

    common = argparse.ArgumentParser(add_help=False, parents=[targets])
    common.add_argument("configs", nargs="*", help="config files or directories")
    common.add_argument("-i", "--inventory", type=Path, help="also audit running configs fetched from these devices")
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

    for name, desc in [("facts", "NAPALM facts per device"), ("interfaces", "interface admin/oper state"),
                       ("bgp", "BGP neighbors; exit 1 if an enabled neighbor is down")]:  # fmt: skip
        g = sub.add_parser(name, parents=[live], help=desc)
        g.add_argument("--format", choices=["text", "json"], default="text")

    b = sub.add_parser("backup", parents=[live], help="save running configs and diff them against the last backup")
    b.add_argument("--out", type=Path, default=Path("backups"), help="backup directory (default: backups/)")
    b.add_argument("--check", action="store_true", help="only compare; exit 1 if any device drifted from its backup")
    b.add_argument("--sanitize", action="store_true", help="ask NAPALM to strip passwords and secrets from the backup")

    p = sub.add_parser("push", parents=[live], help="merge a config snippet: dry run unless --commit")
    p.add_argument("change", type=Path, help="config lines to merge into each device")
    p.add_argument("--commit", action="store_true", help="commit the candidate (default: show the diff and discard)")

    args = ap.parse_args(argv)
    if args.command not in ("qos-audit", "compliance"):
        return run_device(args)

    if not args.configs and not args.inventory:
        ap.error(f"{args.command}: give config files/directories, --inventory, or both")
    if not args.inventory and (args.hosts is not None or args.group is not None):
        ap.error(f"{args.command}: --hosts and --group select inventory devices, so they need --inventory")
    configs = collect(args.configs) if args.configs else []
    # Load the policy / rules before touching any device, so a bad file fails fast.
    if args.command == "qos-audit":
        try:
            policy = qos.QosPolicy.from_dict(read_yaml(args.policy, "policy")) if args.policy else qos.DEFAULT_POLICY
        except (ValueError, TypeError, KeyError, AttributeError) as err:
            raise UsageError(f"netops: invalid policy file {args.policy}: {err}") from None
    else:
        try:
            rules = compliance.load_rules(read_yaml(args.rules, "rules file"))
        except (ValueError, TypeError, KeyError) as err:
            raise UsageError(f"netops: invalid rules file {args.rules}: {err}") from None

    failed: dict[str, str] = {}
    if args.inventory:
        from . import device

        texts, failed = device.running(selected(args))
        configs += [parse(text, path=host) for host, text in texts.items()]

    if args.command == "qos-audit":
        findings = [f for cfg in configs for f in qos.audit(cfg, policy)]
    else:
        findings = [f for cfg in configs for f in compliance.check(cfg, rules)]

    return max(report(findings, len(configs), args.format, args.fail_on), report_failures(failed))


if __name__ == "__main__":
    sys.exit(main())
