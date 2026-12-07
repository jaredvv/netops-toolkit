from pathlib import Path

import pytest

from netops.ios import load, parse
from netops.qos import DEFAULT_POLICY, QosPolicy, audit, dscp_name

EXAMPLES = Path(__file__).parent.parent / "examples" / "configs"


def checks(findings):
    return sorted(f.check for f in findings)


def test_clean_config_has_no_findings():
    assert audit(load(EXAMPLES / "branch-rtr1.cfg")) == []


def test_drifted_config_reports_every_problem():
    findings = audit(load(EXAMPLES / "branch-rtr2.cfg"))
    assert checks(findings) == [
        "QOS001",  # GUEST class-map missing
        "QOS002",  # VOICE not in priority queue
        "QOS003",  # VIDEO priority 50% > 33%
        "QOS004",  # VOICE matches cs3
        "QOS005",  # BACKUP matches 46 (EF)
        "QOS005",  # GUEST marks EF
        "QOS006",  # ISP-B uplink without policy
        "QOS007",  # typo WAN-EGDE
        "QOS008",  # SCAVENGER unused
        "QOS009",  # VIDEO in priority queue
    ]


@pytest.mark.parametrize("token,name", [("46", "ef"), ("EF", "ef"), ("34", "af41"), ("cs3", "cs3"), ("0", "default")])
def test_dscp_numbers_and_names_normalize(token, name):
    assert dscp_name(token) == name


def test_unbounded_priority_is_a_warning_but_police_bounds_it():
    base = """\
class-map match-any VOICE
 match dscp ef
policy-map P
 class VOICE
  priority level 1
{extra}"""
    (finding,) = audit(parse(base.format(extra="")))
    assert finding.check == "QOS003" and str(finding.severity) == "warning"
    assert audit(parse(base.format(extra="  police cir percent 20\n"))) == []


def test_shutdown_uplink_is_not_flagged():
    cfg = parse("interface Gi1\n description WAN uplink\n shutdown\n")
    assert audit(cfg) == []


def test_custom_policy_changes_class_names_and_uplink_regex():
    policy = QosPolicy.from_dict(
        {
            "classes": {"realtime": {"names": ["RT"], "dscp": [46], "priority": True, "max_priority_percent": 25}},
            "uplink_description": "(?i)mpls",
        }
    )
    cfg = parse(
        "class-map RT\n match dscp ef\n"
        "policy-map P\n class RT\n  priority percent 30\n"
        "interface Gi1\n description MPLS circuit\n"
        "interface Gi2\n description WAN uplink\n"
    )
    findings = audit(cfg, policy)
    assert checks(findings) == ["QOS003", "QOS006"]
    assert "Gi1" in next(f.message for f in findings if f.check == "QOS006")


def test_priority_cap_applies_to_the_total_not_each_class():
    base = """class-map match-any VOICE
 match dscp ef
class-map match-any VOICE-2
 match dscp ef
policy-map P
 class VOICE
  priority percent {a}
 class VOICE-2
  priority percent {b}
"""
    policy = QosPolicy.from_dict(
        {
            "classes": {
                "realtime": {"names": ["VOICE", "VOICE-2"], "dscp": [46], "priority": True, "max_priority_percent": 33}
            }
        }
    )
    (finding,) = audit(parse(base.format(a=20, b=20)), policy)
    assert finding.check == "QOS003" and "40% in total" in finding.message
    assert audit(parse(base.format(a=20, b=13)), policy) == []  # 33% exactly is allowed


def test_default_policy_caps_priority_at_33_percent():
    assert DEFAULT_POLICY.priority_cap == 33


def test_undefined_child_policy_in_a_parent_policy_is_flagged():
    cfg = parse(
        "policy-map CHILD\n class class-default\n  fair-queue\n"
        "policy-map PARENT\n class class-default\n  shape average 50000000\n  service-policy CHLID\n"
        "interface Gi1\n service-policy output PARENT\n"
    )
    (finding,) = audit(cfg)
    assert finding.check == "QOS007" and finding.line == 7
    assert finding.message == "policy-map PARENT class class-default applies undefined policy-map CHLID"
    fixed = "policy-map CHILD\n class class-default\n  fair-queue\npolicy-map PARENT\n class class-default\n"
    assert audit(parse(fixed + "  service-policy CHILD\n")) == []


@pytest.mark.parametrize("bad", [None, [], {"classes": ["VOICE"]}, {"uplink_description": "("}])
def test_malformed_policy_is_rejected(bad):
    with pytest.raises(ValueError):
        QosPolicy.from_dict(bad)
