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


def test_forbid_reports_the_offending_line():
    rule = Rule.from_dict({"id": "X", "forbid": ["^enable password"]})
    (f,) = check(parse("hostname r\nenable password bad\n"), [rule])
    assert f.line == 2 and "enable password bad" in f.message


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
        ({"id": "A", "require": ["("]}, r"missing \)"),
    ],
)
def test_invalid_rules_fail_fast(bad, error):
    with pytest.raises(Exception, match=error):
        Rule.from_dict(bad)


def test_duplicate_ids_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        load_rules([{"id": "A", "require": ["x"]}, {"id": "A", "require": ["y"]}])
