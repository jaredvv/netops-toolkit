from netops.ios import parse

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
