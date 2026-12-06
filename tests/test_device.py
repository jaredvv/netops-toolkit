"""Device layer tests against NAPALM's mock driver: no real devices, runs in CI.

The lab in examples/lab replays recorded getter output from examples/lab/mock/<host>/.
"""

import json
from pathlib import Path

import pytest

pytest.importorskip("nornir_napalm", exc_type=ImportError)
pytest.importorskip("napalm.base.mock", exc_type=ImportError)  # also skips if a native dependency fails to load

from napalm.base.mock import MockDriver  # noqa: E402

from netops import device  # noqa: E402
from netops.cli import main  # noqa: E402

EXAMPLES = Path(__file__).parent.parent / "examples"
LAB = str(EXAMPLES / "lab")
CHANGE = str(EXAMPLES / "changes" / "mgmt-baseline.cfg")


@pytest.fixture
def calls(monkeypatch):
    """Record which candidate-config methods the mock driver sees, per host."""
    seen: list[tuple[str, str]] = []
    for name in ("load_merge_candidate", "compare_config", "commit_config", "discard_config"):
        original = getattr(MockDriver, name)

        def spy(self, *args, _name=name, _original=original, **kwargs):
            seen.append((Path(self.path).name, _name))
            return _original(self, *args, **kwargs)

        monkeypatch.setattr(MockDriver, name, spy)
    return seen


def test_mock_running_configs_match_example_configs():
    # The lab's recorded running configs are the example configs, so offline and live audits agree.
    for host in ("branch-rtr1", "branch-rtr2"):
        recorded = json.loads((EXAMPLES / "lab" / "mock" / host / "get_config.1").read_text())["running"]
        assert recorded == (EXAMPLES / "configs" / f"{host}.cfg").read_text()


def test_facts(capsys):
    assert main(["facts", "-i", LAB]) == 0
    out = capsys.readouterr().out
    assert "branch-rtr1  Cisco   C8200-1N-4T" in out
    assert "LAB0002  3d0h" in out


def test_facts_json(capsys):
    assert main(["facts", "-i", LAB, "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["failed"] == {}
    assert out["hosts"]["branch-rtr2"]["facts"]["serial_number"] == "LAB0002"


def test_interfaces_show_admin_and_oper_state(capsys):
    assert main(["interfaces", "-i", LAB, "--hosts", "branch-rtr2"]) == 0
    out = capsys.readouterr().out
    assert "branch-rtr1" not in out
    assert "GigabitEthernet0/0/2  up     down  100M   LTE backup WAN" in out


def test_bgp_fails_when_an_enabled_neighbor_is_down(capsys):
    assert main(["bgp", "-i", LAB, "--hosts", "branch-rtr1"]) == 0
    assert main(["bgp", "-i", LAB]) == 1
    out = capsys.readouterr().out
    assert "not established: branch-rtr2 100.64.0.1" in out
    assert "ipv4 815/815" in out


def test_live_audit_matches_file_audit(capsys):
    for cmd in (["qos-audit"], ["compliance", "--rules", str(EXAMPLES / "compliance.yml")]):
        live_rc = main([*cmd, "--format", "json", "-i", LAB])
        live = capsys.readouterr().out
        file_rc = main([*cmd, "--format", "json", str(EXAMPLES / "configs")])
        assert (live_rc, live) == (file_rc, capsys.readouterr().out)
        assert json.loads(live)["checked"] == 2


def test_live_audit_by_group_and_host(capsys):
    assert main(["qos-audit", "-i", LAB, "--group", "branch", "--hosts", "branch-rtr1"]) == 0
    assert "OK: 1 device(s) checked" in capsys.readouterr().out


def test_audit_needs_files_or_inventory():
    with pytest.raises(SystemExit):
        main(["qos-audit"])


def statuses(capsys) -> list[str]:
    return [line.split()[0] for line in capsys.readouterr().out.splitlines() if "branch-rtr" in line]


def test_backup_new_unchanged_changed(tmp_path, capsys):
    out = tmp_path / "backups"
    assert main(["backup", "-i", LAB, "--out", str(out)]) == 0
    assert statuses(capsys) == ["new", "new"]
    saved = (out / "branch-rtr1.cfg").read_text()
    assert "hostname branch-rtr1" in saved

    assert main(["backup", "-i", LAB, "--out", str(out), "--check"]) == 0
    assert statuses(capsys) == ["unchanged", "unchanged"]

    # Someone changed the device since the last backup.
    (out / "branch-rtr1.cfg").write_text(saved.replace("ntp server 192.0.2.11", "ntp server 192.0.2.12"))
    assert main(["backup", "-i", LAB, "--out", str(out), "--check"]) == 1
    text = capsys.readouterr().out
    assert "changed   branch-rtr1" in text
    assert "-ntp server 192.0.2.12\n+ntp server 192.0.2.11" in text
    assert "192.0.2.12" in (out / "branch-rtr1.cfg").read_text()  # --check never writes

    assert main(["backup", "-i", LAB, "--out", str(out)]) == 0
    assert (out / "branch-rtr1.cfg").read_text() == saved


def test_backup_diff_logic_without_devices(tmp_path):
    first = device.backup({"r1": "hostname r1\n"}, tmp_path)
    assert [b.status for b in first] == ["new"]
    again = device.backup({"r1": "hostname r1"}, tmp_path)  # trailing newline normalized
    assert [b.status for b in again] == ["unchanged"]
    changed = device.backup({"r1": "hostname r1\nip ssh version 2\n"}, tmp_path, write=False)
    assert changed[0].status == "changed" and "+ip ssh version 2" in changed[0].diff
    assert (tmp_path / "r1.cfg").read_text() == "hostname r1\n"


def test_push_is_a_dry_run_by_default(calls, capsys):
    assert main(["push", "-i", LAB, CHANGE]) == 0
    out = capsys.readouterr().out
    assert "--- branch-rtr1: no changes" in out
    assert "--- branch-rtr2: would change (2 line(s))\n+ntp server 192.0.2.11\n+logging host 192.0.2.20" in out
    assert "DRY RUN" in out
    assert not [c for c in calls if c[1] == "commit_config"]
    assert sorted(h for h, m in calls if m == "discard_config") == ["branch-rtr1", "branch-rtr2"]


def test_push_commit_only_where_there_is_a_diff(calls, capsys):
    assert main(["push", "-i", LAB, CHANGE, "--commit"]) == 0
    assert "--- branch-rtr2: committed" in capsys.readouterr().out
    assert [h for h, m in calls if m == "commit_config"] == ["branch-rtr2"]
    assert [h for h, m in calls if m == "discard_config"] == ["branch-rtr1"]


def test_unreachable_device_fails_the_run(tmp_path, capsys):
    (tmp_path / "hosts.yaml").write_text(
        "down-rtr:\n  hostname: 192.0.2.250\n  platform: mock\n"
        "  connection_options:\n    napalm:\n      extras:\n        optional_args: {fail_on_open: true}\n"
    )
    assert main(["facts", "-i", str(tmp_path)]) == 1
    assert "FAILED   down-rtr: ConnectionException" in capsys.readouterr().err
    assert main(["qos-audit", "-i", str(tmp_path)]) == 1  # a device we couldn't audit is not a pass


def test_credentials_come_from_the_environment(monkeypatch):
    monkeypatch.setenv(device.USERNAME_ENV, "automation")
    monkeypatch.setenv(device.PASSWORD_ENV, "not-a-real-secret")
    nr = device.connect(Path(LAB))
    host = nr.inventory.hosts["branch-rtr1"]
    assert (host.username, host.password) == ("automation", "not-a-real-secret")


def test_unknown_host_is_a_clean_error():
    with pytest.raises(SystemExit, match="not in inventory: nope"):
        main(["facts", "-i", LAB, "--hosts", "nope"])


def test_missing_inventory_is_a_clean_error(tmp_path):
    with pytest.raises(SystemExit, match="no inventory"):
        main(["facts", "-i", str(tmp_path)])
