import json
import re
from pathlib import Path

import pytest

from netops.cli import main

EXAMPLES = Path(__file__).parent.parent / "examples"
CLEAN = str(EXAMPLES / "configs" / "branch-rtr1.cfg")
DRIFTED = str(EXAMPLES / "configs" / "branch-rtr2.cfg")
RULES = str(EXAMPLES / "compliance.yml")


def test_exit_codes(capsys):
    assert main(["qos-audit", CLEAN]) == 0
    assert main(["qos-audit", DRIFTED]) == 1
    assert main(["compliance", "--rules", RULES, CLEAN]) == 0
    assert main(["compliance", "--rules", RULES, DRIFTED]) == 1


def test_fail_on_threshold(tmp_path, capsys):
    # Only an INFO finding (unused class-map): passes by default, fails with --fail-on info.
    cfg = tmp_path / "r.cfg"
    cfg.write_text("class-map UNUSED\n match dscp af11\n")
    assert main(["qos-audit", str(cfg)]) == 0
    assert main(["qos-audit", "--fail-on", "info", str(cfg)]) == 1


def test_json_output_and_directory_input(capsys):
    main(["qos-audit", "--format", "json", str(EXAMPLES / "configs")])
    out = json.loads(capsys.readouterr().out)
    assert out["checked"] == 2
    assert {f["device"] for f in out["findings"]} == {"branch-rtr2"}
    assert all(set(f) == {"device", "check", "severity", "message", "line"} for f in out["findings"])


def test_policy_file_matches_builtin_defaults(capsys):
    builtin = main(["qos-audit", "--format", "json", DRIFTED])
    a = capsys.readouterr().out
    custom = main(["qos-audit", "--format", "json", "--policy", str(EXAMPLES / "qos-policy.yml"), DRIFTED])
    assert (builtin, a) == (custom, capsys.readouterr().out)


def test_missing_path_is_a_clean_error(capsys):
    assert "netops: no such file or directory" in usage_error(capsys, ["qos-audit", "does/not/exist.cfg"])


def usage_error(capsys, argv) -> str:
    """Run argv, expect a clean exit 2 (no traceback), return stderr."""
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2
    return capsys.readouterr().err


@pytest.mark.parametrize(
    "content,error",
    [
        ("- id: A\n  require: ['(']\n", r"invalid rules file .*rule A: bad regex /\(/"),
        ("", "invalid rules file .*expected a list of rules"),
        ("rules: [\n", "cannot read rules file"),
        ("- id: A\n  require: [x]\n  severity: fatal\n", "unknown severity"),
    ],
)
def test_bad_rules_file_is_a_usage_error(tmp_path, capsys, content, error):
    rules = tmp_path / "rules.yml"
    rules.write_text(content)
    err = usage_error(capsys, ["compliance", "--rules", str(rules), CLEAN])
    assert err.startswith("netops: ") and "Traceback" not in err
    assert re.search(error, err)


@pytest.mark.parametrize("content", ["classes: [\n", "", "- VOICE\n", "uplink_description: '('\n"])
def test_bad_policy_file_is_a_usage_error(tmp_path, capsys, content):
    policy = tmp_path / "qos.yml"
    policy.write_text(content)
    err = usage_error(capsys, ["qos-audit", "--policy", str(policy), CLEAN])
    assert re.match(r"netops: (invalid policy file|cannot read policy)", err)


def test_missing_rules_file_is_a_usage_error(tmp_path, capsys):
    assert "cannot read rules file" in usage_error(capsys, ["compliance", "--rules", str(tmp_path / "nope.yml"), CLEAN])


@pytest.mark.parametrize("flag", [["--hosts", "r1"], ["--group", "branch"], ["--hosts", ""]])
def test_host_selection_without_inventory_is_an_error(capsys, flag):
    err = usage_error(capsys, ["qos-audit", *flag, CLEAN])
    assert "--hosts and --group select inventory devices, so they need --inventory" in err


def test_json_findings_mask_secrets(capsys):
    main(["compliance", "--rules", RULES, "--format", "json", DRIFTED])
    out = capsys.readouterr().out
    assert "hunter2" not in out and "cisco123" not in out
    assert "password 0 <removed>" in out
