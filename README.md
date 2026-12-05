# netops-toolkit

Offline audits for Cisco IOS / IOS-XE configurations. Point it at rendered configs before a push, or at config backups (or a Git repo of them), and it finds the **QoS mistakes that quietly degrade voice and video** and checks configs against **declarative compliance rules**. The exit codes are built for CI, so a bad change fails the pipeline before it reaches a device.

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
| QOS007 | interface applies a policy-map that doesn't exist |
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

- id: MGMT001
  description: At least two NTP servers
  require: ['^ntp server ']
  min_count: 2
  severity: warning
```

Bad regexes, rules with nothing to check and duplicate IDs are rejected when the file loads, not partway through a run. See [`examples/compliance.yml`](examples/compliance.yml) for a hardening baseline.

## Use it

```bash
pip install git+https://github.com/jaredvv/netops-toolkit
netops qos-audit configs/
netops qos-audit --policy my-qos.yml --fail-on warning configs/
netops compliance --rules baseline.yml configs/ --format json > report.json
```

Exit code `1` if any finding is at or above `--fail-on` (default `error`). To gate config changes in a repo of device configs:

```yaml
# .github/workflows/audit.yml
- run: pip install git+https://github.com/jaredvv/netops-toolkit
- run: netops qos-audit configs/
- run: netops compliance --rules baseline.yml configs/
```

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest && ruff check .
```

The code is a small indentation-aware IOS parser ([`ios.py`](src/netops/ios.py)) that every check builds on, with line numbers kept so each finding points at the exact line. The only runtime dependency is PyYAML.

## License

MIT
