"""Multi-device automation with Nornir + NAPALM.

Everything here talks to devices through NAPALM getters and its candidate-config
workflow, so the same code runs against IOS-XE, EOS, Junos, NX-OS or IOS-XR, and
against NAPALM's mock driver in tests:

    connect()     load a Nornir SimpleInventory (hosts.yaml / groups.yaml / defaults.yaml)
    get()         run NAPALM getters (facts, interfaces, bgp_neighbors, ...) on every host
    running()     fetch running configs, e.g. to feed the offline QoS / compliance audits
    backup()      save running configs and diff them against the previous backup
    push()        load_merge_candidate + compare_config; commit only when asked,
                  and always discard the candidate if anything fails

Nornir and NAPALM are an optional extra (`pip install 'netops-toolkit[device]'`),
so the offline audits keep PyYAML as their only dependency.
"""

from __future__ import annotations

import difflib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from . import UsageError

if TYPE_CHECKING:
    from nornir.core import Nornir
    from nornir.core.task import Result, Task

USERNAME_ENV = "NETOPS_USERNAME"
PASSWORD_ENV = "NETOPS_PASSWORD"
# Backups are written to <out>/<host>.cfg, so a host name must be a plain file name:
# no path separators, no "..", no leading dot, nothing a filesystem treats specially.
SAFE_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def _passwords_in(data: Any, path: str = "") -> list[str]:
    """Dotted paths of every non-empty `password` key in parsed inventory YAML."""
    found = []
    if isinstance(data, dict):
        for key, value in data.items():
            where = f"{path}.{key}" if path else str(key)
            if key == "password" and value not in (None, ""):
                found.append(where)
            else:
                found += _passwords_in(value, where)
    elif isinstance(data, list):
        for i, value in enumerate(data):
            found += _passwords_in(value, f"{path}[{i}]")
    return found


def _refuse_inventory_passwords(files: list[Path]) -> None:
    for f in files:
        if not f.exists():
            continue
        try:
            found = _passwords_in(yaml.safe_load(f.read_text(encoding="utf-8")))
        except yaml.YAMLError as err:
            raise UsageError(f"netops: invalid inventory file {f}: {err}") from None
        if found:
            raise UsageError(
                f"netops: {f} sets a password ({', '.join(found)}); remove it: credentials come only "
                f"from {USERNAME_ENV} / {PASSWORD_ENV}"
            )


def _apply_env_credentials(nr: Nornir) -> None:
    """NETOPS_USERNAME / NETOPS_PASSWORD win over anything in the inventory, on every host."""
    creds = {attr: os.environ.get(env) for attr, env in (("username", USERNAME_ENV), ("password", PASSWORD_ENV))}
    elements = [nr.inventory.defaults, *nr.inventory.groups.values(), *nr.inventory.hosts.values()]
    for attr, value in creds.items():
        if not value:
            continue
        for element in elements:
            setattr(element, attr, value)
            # connection_options.<plugin>.username would otherwise override the host attribute
            for opts in element.connection_options.values():
                setattr(opts, attr, value)


def connect(inventory: Path, hosts: list[str] | None = None, group: str | None = None, workers: int = 10) -> Nornir:
    """Nornir for the hosts in `inventory` (a directory with hosts.yaml, or a hosts file)."""
    try:
        from nornir import InitNornir
        from nornir.core.filter import F
    except ImportError as err:
        raise UsageError("netops: device commands need the device extra: pip install 'netops-toolkit[device]'") from err

    inventory = Path(inventory)
    host_file = inventory / "hosts.yaml" if inventory.is_dir() else inventory
    if not host_file.exists():
        raise UsageError(f"netops: no inventory at {host_file}")
    base = host_file.parent
    _refuse_inventory_passwords([host_file, base / "groups.yaml", base / "defaults.yaml"])
    nr = InitNornir(
        runner={"plugin": "threaded", "options": {"num_workers": workers}},
        inventory={
            "plugin": "SimpleInventory",
            "options": {
                "host_file": str(host_file),
                "group_file": str(base / "groups.yaml"),
                "defaults_file": str(base / "defaults.yaml"),
            },
        },
        logging={"enabled": False},
    )

    # Credentials come from the environment only: inventory passwords were refused above,
    # and the environment overrides any username set on a host, group or connection option.
    _apply_env_credentials(nr)

    # Mock-driver fixture paths are relative to the inventory, not the working directory.
    for host in nr.inventory.hosts.values():
        opts = host.connection_options.get("napalm")
        args = (opts.extras or {}).get("optional_args", {}) if opts else {}
        if "path" in args and not Path(args["path"]).is_absolute():
            args["path"] = str((base / args["path"]).resolve())

    # None means "no filter"; an explicitly empty selection is an error, never "all hosts".
    if hosts is not None:
        if not hosts:
            raise UsageError("netops: --hosts is empty")
        unknown = sorted(set(hosts) - set(nr.inventory.hosts))
        if unknown:
            raise UsageError(f"netops: not in inventory: {', '.join(unknown)}")
        nr = nr.filter(filter_func=lambda h: h.name in hosts)
    if group is not None:
        if not group:
            raise UsageError("netops: --group is empty")
        nr = nr.filter(F(groups__contains=group))
    if not nr.inventory.hosts:
        raise UsageError("netops: no hosts selected")
    return nr


def _run(nr: Nornir, task: Any, **kwargs: Any) -> tuple[dict[str, Any], dict[str, str]]:
    """Run a task on every host; return ({host: Result}, {host: error})."""
    results = nr.run(task=task, **kwargs)
    nr.close_connections()
    ok, failed = {}, {}
    for name in sorted(results):
        multi = results[name]
        if multi.failed:
            exc = next((r.exception for r in multi if r.exception), None)
            text = f"{type(exc).__name__}: {exc}" if exc else str(multi[0].result)
            failed[name] = text.strip().splitlines()[0] if text.strip() else type(exc).__name__
        else:
            ok[name] = multi[0]
    return ok, failed


def get(nr: Nornir, getters: list[str], options: dict | None = None) -> tuple[dict[str, dict], dict[str, str]]:
    """NAPALM getters per host: ({host: {getter: data}}, {host: error})."""
    from nornir_napalm.plugins.tasks import napalm_get

    ok, failed = _run(nr, napalm_get, getters=getters, getters_options=options or {})
    return {h: r.result for h, r in ok.items()}, failed


def running(nr: Nornir, sanitized: bool = False) -> tuple[dict[str, str], dict[str, str]]:
    """Running config per host; `sanitized` asks NAPALM to strip secrets (where the driver supports it)."""
    options = {"retrieve": "running", **({"sanitized": True} if sanitized else {})}
    data, failed = get(nr, ["config"], {"config": options})
    return {h: d["config"]["running"] for h, d in data.items()}, failed


@dataclass(frozen=True)
class Backup:
    host: str
    path: Path
    status: str  # new | unchanged | changed
    diff: str = ""


def backup(configs: dict[str, str], out: Path, write: bool = True) -> list[Backup]:
    """Compare each config with `out/<host>.cfg`; save it unless `write` is False.

    The saved files and `Backup.diff` are the config as fetched (secrets included unless it
    was fetched sanitized); mask diffs with ios.mask_secrets before showing them.
    """
    bad = [h for h in configs if not SAFE_FILE_NAME.fullmatch(h)]
    if bad:
        raise UsageError(f"netops: host name not usable as a backup file name: {', '.join(map(repr, bad))}")
    results = []
    for host, text in sorted(configs.items()):
        path = Path(out) / f"{host}.cfg"
        text = text if text.endswith("\n") else text + "\n"
        if not path.exists():
            status, diff = "new", ""
        else:
            old = path.read_text(encoding="utf-8")
            diff = "".join(
                difflib.unified_diff(
                    old.splitlines(True), text.splitlines(True), f"{path.as_posix()} (saved)", f"{host} (running)"
                )
            )
            status = "changed" if diff else "unchanged"
        if write and status != "unchanged":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
        results.append(Backup(host, path, status, diff))
    return results


def push(nr: Nornir, config: str, commit: bool = False) -> tuple[dict[str, str], dict[str, str]]:
    """Merge `config` into each host's candidate and return the per-host diff.

    Dry run by default: NAPALM loads the candidate, compares it with the running
    config and discards it. With commit=True the candidate is committed, and only
    on hosts where the diff is non-empty.
    """
    ok, failed = _run(nr, _merge, configuration=config, commit=commit)
    return {h: r.diff or "" for h, r in ok.items()}, failed


def _merge(task: Task, configuration: str, commit: bool) -> Result:
    """napalm_configure's merge workflow, but the candidate is discarded if any step raises."""
    from nornir.core.task import Result
    from nornir_napalm.plugins.connections import CONNECTION_NAME

    dev = task.host.get_connection(CONNECTION_NAME, task.nornir.config)
    try:
        dev.load_merge_candidate(config=configuration)
        diff = dev.compare_config()
        if commit and diff:
            dev.commit_config()
        else:
            dev.discard_config()
    except Exception:
        try:
            dev.discard_config()
        except Exception:
            pass  # keep the original error; the host is reported FAILED either way
        raise
    return Result(host=task.host, diff=diff, changed=bool(diff))


# --- text rendering --------------------------------------------------------------


def table(headers: list[str], rows: list[list[Any]]) -> str:
    cells = [headers] + [["" if c is None else str(c) for c in r] for r in rows]
    widths = [max(len(r[i]) for r in cells) for i in range(len(headers))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip() for r in cells)


def duration(seconds: float | int | None) -> str:
    if seconds is None or seconds < 0:
        return "-"
    s = int(seconds)
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    return f"{d}d{h}h" if d else f"{h}h{m}m" if h else f"{m}m{s % 60}s"


def facts_rows(data: dict[str, dict]) -> list[list[Any]]:
    rows = []
    for host, d in data.items():
        f = d["facts"]
        rows.append([host, f.get("vendor"), f.get("model"), f.get("os_version"), f.get("serial_number"),
                     duration(f.get("uptime"))])  # fmt: skip
    return rows


def interface_rows(data: dict[str, dict]) -> list[list[Any]]:
    rows = []
    for host, d in data.items():
        for name, i in d["interfaces"].items():
            admin = "up" if i.get("is_enabled") else "down"
            oper = "up" if i.get("is_up") else "down"
            speed = i.get("speed")
            rows.append([host, name, admin, oper, f"{speed:g}M" if speed and speed > 0 else "-", i.get("description")])
    return rows


def bgp_rows(data: dict[str, dict]) -> tuple[list[list[Any]], list[str]]:
    """Rows, plus 'host neighbor' for every enabled neighbor that is not established."""
    rows, down = [], []
    for host, d in data.items():
        for vrf, v in d["bgp_neighbors"].items():
            for peer, p in v.get("peers", {}).items():
                state = "up" if p.get("is_up") else "down" if p.get("is_enabled") else "admin-down"
                if state == "down":
                    down.append(f"{host} {peer}")
                pfx = [(af, a.get("received_prefixes", -1), a.get("accepted_prefixes", -1))
                       for af, a in p.get("address_family", {}).items()]  # fmt: skip
                prefixes = ", ".join(f"{af} {acc}/{rcv}" for af, rcv, acc in pfx if rcv >= 0) or "-"
                rows.append([host, vrf, peer, p.get("remote_as"), state, duration(p.get("uptime")), prefixes,
                             p.get("description")])  # fmt: skip
    return rows, down
