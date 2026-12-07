from pathlib import Path

import pytest
import yaml

from netops.compliance import Rule, check, load_rules
from netops.ios import load, parse

EXAMPLES = Path(__file__).parent.parent / "examples"


@pytest.fixture(scope="module")
def rules():
    return load_rules(yaml.safe_load((EXAMPLES / "compliance.yml").read_text()))


def test_clean_config_passes(rules):
    assert check(load(EXAMPLES / "configs" / "branch-rtr1.cfg"), rules) == []


def test_drifted_config_fails_the_expected_rules(rules):
    findings = check(load(EXAMPLES / "configs" / "branch-rtr2.cfg"), rules)
    assert sorted({f.check for f in findings}) == [
        "MGMT001",
        "MGMT002",
        "MGMT003",
        "SEC001",
        "SEC002",
        "SEC003",
        "SEC004",
    ]


def test_forbid_reports_the_offending_line_with_secrets_masked():
    rule = Rule.from_dict({"id": "X", "forbid": ["^enable password", "^username "]})
    findings = check(parse("hostname r\nenable password bad\nusername a privilege 15 password 0 hunter2\n"), [rule])
    assert [(f.line, f.message) for f in findings] == [
        (2, "X: found 'enable password <removed>'"),
        (3, "X: found 'username a privilege 15 password 0 <removed>'"),
    ]


def test_example_findings_never_contain_plaintext_passwords(rules):
    messages = " ".join(f.message for f in check(load(EXAMPLES / "configs" / "branch-rtr2.cfg"), rules))
    assert "cisco123" not in messages and "hunter2" not in messages
    assert "password 0 <removed>" in messages


SECTION_RULE = {"id": "CON", "section": "^line con", "require": ["^exec-timeout "]}


def test_missing_section_fails_a_require_rule():
    (f,) = check(parse("hostname r\n"), [Rule.from_dict(SECTION_RULE)])
    assert f.message == "CON: section /^line con/ not found" and f.line is None
    (f,) = check(parse("line con 0\n logging synchronous\n"), [Rule.from_dict(SECTION_RULE)])
    assert f.message == "CON: line con 0: missing /^exec-timeout /"
    assert check(parse("line con 0\n exec-timeout 5 0\n"), [Rule.from_dict(SECTION_RULE)]) == []


def test_missing_section_passes_with_if_present_when_or_forbid_only():
    assert check(parse("hostname r\n"), [Rule.from_dict({**SECTION_RULE, "if_present": True})]) == []
    assert check(parse("hostname r\n"), [Rule.from_dict({**SECTION_RULE, "when": ["^login"]})]) == []
    forbid_only = {"id": "T", "section": "^line vty", "forbid": ["telnet"]}
    assert check(parse("hostname r\n"), [Rule.from_dict(forbid_only)]) == []


def test_section_scope_with_when_filter():
    rule = Rule.from_dict(
        {
            "id": "INT001",
            "description": "access ports have bpduguard",
            "section": "^interface ",
            "when": ["^switchport mode access$"],
            "require": ["^spanning-tree bpduguard enable$"],
        }
    )
    cfg = parse(
        "interface Gi1\n switchport mode access\n spanning-tree bpduguard enable\n"
        "interface Gi2\n switchport mode access\n"
        "interface Gi3\n switchport mode trunk\n"
    )
    (f,) = check(cfg, [rule])
    assert "interface Gi2" in f.message and f.line == 4


def test_min_count():
    rule = Rule.from_dict({"id": "NTP", "require": ["^ntp server "], "min_count": 2})
    assert check(parse("ntp server 1.1.1.1\nntp server 2.2.2.2\n"), [rule]) == []
    (f,) = check(parse("ntp server 1.1.1.1\n"), [rule])
    assert "found 1, need 2" in f.message


@pytest.mark.parametrize(
    "bad,error",
    [
        ({"id": "A"}, "needs `require` or `forbid`"),
        ({"id": "A", "require": ["("]}, r"rule A: bad regex /\(/: missing \)"),
        ({"id": "A", "require": ["x"], "severity": "fatal"}, "unknown severity"),
        ({"id": "A", "require": "x"}, "must be a list"),
        ("just a string", "must be a mapping"),
    ],
)
def test_invalid_rules_fail_fast(bad, error):
    with pytest.raises(ValueError, match=error):
        Rule.from_dict(bad)


@pytest.mark.parametrize("data", [None, [], {"rules": None}, "rules"])
def test_empty_or_shapeless_rules_file_rejected(data):
    with pytest.raises(ValueError, match="expected a list of rules"):
        load_rules(data)


def test_duplicate_ids_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        load_rules([{"id": "A", "require": ["x"]}, {"id": "A", "require": ["y"]}])
