import pytest

from netops.ios import mask_secrets, parse

CONFIG = """\
hostname edge1
!
interface Gi1
 description WAN uplink
 service-policy output SHAPE
!
policy-map SHAPE
 class class-default
  shape average 1000000
  service-policy CHILD
end
"""


def test_builds_tree_with_line_numbers():
    cfg = parse(CONFIG)
    assert cfg.hostname == "edge1"
    (intf,) = cfg.sections(r"interface\s")
    assert intf.line == 3
    assert [c.text for c in intf.children] == ["description WAN uplink", "service-policy output SHAPE"]


def test_nested_sections():
    pm = parse(CONFIG).sections("policy-map")[0]
    cls = pm.child("class class-default")
    assert cls.has(r"shape average") and cls.has(r"service-policy CHILD")
    assert cls.parent is pm


def test_comments_blank_lines_and_end_are_skipped():
    cfg = parse(CONFIG)
    assert all(not s.text.startswith("!") and s.text != "end" for s in cfg.lines())


def test_hostname_falls_back_to_file_name():
    assert parse("interface Gi1\n", path="configs/core-sw9.cfg").hostname == "core-sw9"


@pytest.mark.parametrize(
    "line,masked",
    [
        ("enable password cisco123", "enable password <removed>"),
        ("enable secret 9 $9$abc", "enable secret 9 <removed>"),
        ("username a privilege 15 password 0 hunter2", "username a privilege 15 password 0 <removed>"),
        ("snmp-server community public RO", "snmp-server community <removed> RO"),
        (" neighbor 192.0.2.1 password 7 0822455D0A16", " neighbor 192.0.2.1 password 7 <removed>"),
        ("tacacs-server key 7 0822455D", "tacacs-server key 7 <removed>"),
        ("crypto isakmp key s3cret address 192.0.2.1", "crypto isakmp key <removed> address 192.0.2.1"),
        ("  key-string 7 ABC", "  key-string 7 <removed>"),
        (" ip ospf message-digest-key 1 md5 7 0822", " ip ospf message-digest-key 1 md5 7 <removed>"),
        ("+username b secret 9 $9$x", "+username b secret 9 <removed>"),  # diff lines too
        # not secrets
        ("service password-encryption", "service password-encryption"),
        ("key chain OSPF", "key chain OSPF"),
        (" key 1", " key 1"),
        ("crypto key generate rsa modulus 2048", "crypto key generate rsa modulus 2048"),
    ],
)
def test_mask_secrets(line, masked):
    assert mask_secrets(line) == masked
