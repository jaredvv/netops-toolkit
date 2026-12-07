# netops-toolkit

Audits and multi-device automation for Cisco IOS / IOS-XE networks. Point it at rendered configs before a push, at config backups, or **straight at the devices through Nornir + NAPALM**, and it finds the **QoS mistakes that quietly degrade voice and video** and checks configs against **declarative compliance rules**. It also pulls facts, interface and BGP state from every device in parallel, backs up running configs and diffs them for drift, and pushes config changes **dry-run first**. The exit codes are built for CI, so a bad change fails the pipeline before it reaches a device.

![ci](https://github.com/jaredvv/netops-toolkit/actions/workflows/ci.yml/badge.svg)

```console
$ netops qos-audit examples/configs
ERROR    branch-rtr2:11    [QOS004] class-map VOICE is realtime traffic but matches DSCP cs3 (expected ef)
ERROR    branch-rtr2:19    [QOS005] class-map BACKUP matches ef, which is reserved for priority traffic; that traffic misses the priority queue
ERROR    branch-rtr2:23    [QOS002] policy-map WAN-EDGE class VOICE is realtime traffic but has no priority queue
ERROR    branch-rtr2:26    [QOS003] policy-map WAN-EDGE class VIDEO gives the priority queue 50% (limit 33%); it can starve every other class
ERROR    branch-rtr2:29    [QOS001] policy-map WAN-EDGE references undefined class-map GUEST
ERROR    branch-rtr2:30    [QOS005] policy-map WAN-EDGE class GUEST marks traffic ef; non-real-time traffic marked EF competes with voice downstream
ERROR    branch-rtr2:36    [QOS006] interface GigabitEthernet0/0/0 (WAN uplink to ISP-B) is an uplink with no output service-policy, so nothing is prioritized when it congests
ERROR    branch-rtr2:43    [QOS007] interface GigabitEthernet0/0/2 applies undefined policy-map WAN-EGDE
WARNING  branch-rtr2:26    [QOS009] policy-map WAN-EDGE class VIDEO uses the priority queue but is not a real-time class; it adds latency and jitter to voice
INFO     branch-rtr2:17    [QOS008] class-map SCAVENGER is defined but not used by any policy-map

2 device(s) checked: 8 error(s), 1 warning(s), 1 info
```

## Why a QoS audit

Bad call quality is rarely caused by a missing QoS policy. It comes from small inconsistencies that build up across many devices: a voice class that matches CS3 instead of EF, a backup job marked EF that competes with voice in the priority queue, a priority queue with no ceiling, a template typo in a `service-policy` name that the device rejects only at push time, leaving the change half-applied, a new WAN circuit nobody applied the policy to. Each looks fine on its own. This tool checks them all together, on every device, the same way every time.

| Check | Finds |
|---|---|
| QOS001 | policy-map references a class-map that doesn't exist |
| QOS002 | real-time class without a priority queue |
| QOS003 | priority queue over the cap (default 33%), per class or in total across priority classes, or unbounded (no percent/rate/police) |
| QOS004 | real-time/video/signaling class-map matching the wrong DSCP |
| QOS005 | non-real-time traffic **matching or marked** EF |
| QOS006 | uplink (by description) with no output service-policy |
| QOS007 | interface, or a class in a parent policy-map, applies a policy-map that doesn't exist |
| QOS008 | unused class-map (info) |
| QOS009 | non-real-time class in the priority queue |

DSCP values are normalized (`46` = `ef`), so numeric and named matches are both checked. The QoS model (class names, expected markings, priority cap, what counts as an uplink) is in [`examples/qos-policy.yml`](examples/qos-policy.yml); pass your own with `--policy`.

## Compliance rules

Rules are YAML: `require` and `forbid` regexes, optionally scoped to sections and filtered with `when`:

```yaml
- id: SEC002
  description: VTY lines accept SSH only
  section: '^line vty'
  require: ['^transport input ssh$']
  forbid: ['^transport input .*telnet']

- id: INT001
  description: Access ports have BPDU guard
  section: '^interface '
  when: ['^switchport mode access$']        # only access ports
  require: ['^spanning-tree bpduguard enable$']

- id: CON001
  description: Console times out idle sessions
  section: '^line con'
  require: ['^exec-timeout ']
  # if_present: true                        # uncomment to pass devices with no console line

- id: MGMT001
  description: At least two NTP servers
  require: ['^ntp server ']
  min_count: 2
  severity: warning
```

A section-scoped `require` rule fails with `section /^line con/ not found` when the device has no such section at all, since there is nothing that satisfies it. Set `if_present: true` to check the section only where it exists; rules with a `when` filter (like INT001) already work that way, and `forbid`-only rules pass when the section is absent. Config lines quoted in findings have passwords, secrets and keys replaced with `<removed>`, in text and JSON output.

Bad regexes, unknown severities, empty files, rules with nothing to check and duplicate IDs are rejected when the file loads (exit `2`), not partway through a run. See [`examples/compliance.yml`](examples/compliance.yml) for a hardening baseline.

## Live devices (Nornir + NAPALM)

`pip install 'netops-toolkit[device]'` adds [Nornir](https://github.com/nornir-automation/nornir) for inventory and parallel execution and [NAPALM](https://github.com/napalm-automation/napalm) for vendor-neutral getters and candidate configs. The offline audits don't need either.

Every command below takes a Nornir inventory directory (`hosts.yaml`, plus optional `groups.yaml` and `defaults.yaml`) and narrows it with `--hosts r1,r2` or `--group branch`. [`examples/lab`](examples/lab) is a two-router lab on **NAPALM's mock driver**: each host replays recorded getter output from `examples/lab/mock/<host>/`, so the output below is real output of this code, and CI runs the same commands, but no device was involved. For real routers, set `platform: ios` (or `eos`, `junos`, `nxos_ssh`, `iosxr`) and real management addresses in the inventory and drop the mock `extras`. Credentials come from `NETOPS_USERNAME` / `NETOPS_PASSWORD` in the environment: when set, they override any username on every host, group and connection option, and netops refuses to run (exit `2`) if `hosts.yaml`, `groups.yaml` or `defaults.yaml` contains a `password`. A username in the inventory is only a fallback when `NETOPS_USERNAME` is unset. An explicitly empty selection (`--hosts ""`, `--hosts ,`, `--group ""`) is an error, never "all hosts".

```console
$ netops facts -i examples/lab
HOST         VENDOR  MODEL        OS                                        SERIAL   UPTIME
branch-rtr1  Cisco   C8200-1N-4T  Cisco IOS XE Software, Version 17.09.04a  LAB0001  14d0h
branch-rtr2  Cisco   C8200-1N-4T  Cisco IOS XE Software, Version 17.09.04a  LAB0002  3d0h

$ netops bgp -i examples/lab
HOST         VRF     NEIGHBOR      REMOTE-AS  STATE  UPTIME  ACCEPTED/RECEIVED  DESCRIPTION
branch-rtr1  global  198.51.100.1  64500      up     13d23h  ipv4 812/812       ISP-A
branch-rtr2  global  203.0.113.1   64501      up     2d23h   ipv4 815/815       ISP-B
branch-rtr2  global  100.64.0.1    64502      down   -       ipv4 0/0           LTE-backup

1 enabled BGP neighbor(s) not established: branch-rtr2 100.64.0.1
```

`bgp` exits `1` when an enabled neighbor is not established, so it works as a post-change check. `interfaces` shows admin and oper state per port.

### Audit running configs

`qos-audit` and `compliance` take `-i` as well as (or instead of) config files: they fetch each running config with NAPALM `get_config` and run the same checks. The tests assert that the live audit of the lab gives exactly the same findings as the offline audit of [`examples/configs`](examples/configs).

```console
$ netops compliance --rules examples/compliance.yml -i examples/lab --hosts branch-rtr2
ERROR    branch-rtr2       [SEC001] SSH version 2 only: missing /^ip ssh version 2$/
ERROR    branch-rtr2       [SEC004] Local account uses a strong secret: missing /^username \S+ .*secret 9 /
ERROR    branch-rtr2       [MGMT003] SNMPv3 with privacy: missing /^snmp-server group \S+ v3 priv/
ERROR    branch-rtr2:7     [SEC003] No reversible or plaintext passwords: found 'enable password <removed>'
ERROR    branch-rtr2:8     [SEC003] No reversible or plaintext passwords: found 'username netadmin privilege 15 password 0 <removed>'
ERROR    branch-rtr2:62    [SEC002] VTY lines accept SSH only: line vty 0 4: missing /^transport input ssh$/
ERROR    branch-rtr2:64    [SEC002] VTY lines accept SSH only: line vty 0 4: found 'transport input telnet ssh'
WARNING  branch-rtr2       [MGMT001] At least two NTP servers: missing /^ntp server / (found 1, need 2)
WARNING  branch-rtr2       [MGMT002] Remote syslog configured: missing /^logging host /

1 device(s) checked: 7 error(s), 2 warning(s), 0 info
```

A device that can't be reached is reported as `FAILED` and fails the run: an audit that skipped a device is not a pass.

### Push changes, dry run first

`push` merges a config snippet into every selected device's candidate config (NAPALM `load_merge_candidate`), prints the diff from `compare_config`, and **discards it**. Nothing is committed unless you add `--commit`, and even then only on devices where the diff is non-empty. If any step fails on a device (load, compare or commit), its candidate is discarded and the device is reported `FAILED`. Secrets in printed diffs are masked. Here [`mgmt-baseline.cfg`](examples/changes/mgmt-baseline.cfg) fixes the MGMT001/MGMT002 warnings above; branch-rtr1 already has both lines:

```console
$ netops push -i examples/lab examples/changes/mgmt-baseline.cfg
--- branch-rtr1: no changes
--- branch-rtr2: would change (2 line(s))
+ntp server 192.0.2.11
+logging host 192.0.2.20

DRY RUN: candidates discarded, nothing committed. Re-run with --commit to apply.
```

In the lab the diffs are recorded fixtures (the mock driver returns whatever `compare_config` was recorded); the tests check the workflow: discard on every host in a dry run, commit only on the host with a diff. On real IOS-XE, NAPALM's merge needs SCP enabled on the device (`ip scp server enable`) to stage the candidate; see the [NAPALM IOS notes](https://napalm.readthedocs.io/en/latest/support/ios.html).

### Back up and detect drift

`backup` saves each running config to `--out` (default `backups/`) and shows a unified diff against the previous backup. `--check` compares without writing and exits `1` if any device changed since its last backup, or has no backup yet (status `new`), which makes a scheduled drift check. `--sanitize` asks NAPALM to strip secrets from the saved configs; without it, backups contain whatever the running config holds, including password hashes and plaintext or type-7 (reversible) passwords, so keep them out of public repos (`backups/` is in `.gitignore`). Diffs printed to the terminal always have secrets replaced with `<removed>`, with or without `--sanitize`; only the files on disk keep them.

```console
$ netops backup -i examples/lab --out backups --check
changed   branch-rtr1      backups/branch-rtr1.cfg
unchanged branch-rtr2      backups/branch-rtr2.cfg

--- backups/branch-rtr1.cfg (saved)
+++ branch-rtr1 (running)
@@ -7,7 +7,7 @@
 ip ssh version 2
 ntp server 192.0.2.10
 ntp server 192.0.2.11
-logging host 192.0.2.21
+logging host 192.0.2.20
 snmp-server group NETOPS v3 priv
 !
 class-map match-any VOICE
```

(Produced by taking a backup, then editing the saved `branch-rtr1.cfg` to simulate an out-of-band change.)

## Use it

```bash
pip install git+https://github.com/jaredvv/netops-toolkit
netops qos-audit configs/
netops qos-audit --policy my-qos.yml --fail-on warning configs/
netops compliance --rules baseline.yml configs/ --format json > report.json

pip install 'netops-toolkit[device] @ git+https://github.com/jaredvv/netops-toolkit'
export NETOPS_USERNAME=automation; read -rs NETOPS_PASSWORD; export NETOPS_PASSWORD
netops facts -i inventory/ --group branch
netops qos-audit -i inventory/
netops push -i inventory/ change.cfg            # review the diff
netops push -i inventory/ change.cfg --commit   # then apply it
```

Exit codes: `0` clean; `1` if any finding is at or above `--fail-on` (default `error`), a device drifted or has no backup (`backup --check`), an enabled BGP neighbor is down, or a device could not be reached; `2` for usage and input errors (bad arguments, unreadable or invalid rules/policy files, inventory problems). To gate config changes in a repo of device configs:

```yaml
# .github/workflows/audit.yml
name: audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/jaredvv/netops-toolkit
      - run: netops qos-audit configs/
      - run: netops compliance --rules baseline.yml configs/
```

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,device]"
pytest && ruff check .
```

The audits are a small indentation-aware IOS parser ([`ios.py`](src/netops/ios.py)) that every check builds on, with line numbers kept so each finding points at the exact line; their only runtime dependency is PyYAML. The device layer ([`device.py`](src/netops/device.py)) is Nornir's threaded runner over NAPALM tasks. Its tests ([`test_device.py`](tests/test_device.py)) run against NAPALM's mock driver and the recorded lab, so CI needs no devices. What that covers and what it doesn't: the tests verify inventory loading, getter parsing, failure handling and the dry-run/commit logic; they do not prove behavior against a real IOS-XE device, where NAPALM's driver does the work.

## License

MIT
