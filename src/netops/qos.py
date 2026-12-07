"""QoS audit for IOS-XE MQC configs.

Finds the mistakes that quietly ruin voice and video: real-time traffic
classified into the wrong class, non-real-time traffic marked EF and competing
for the priority queue, priority queues with no ceiling, and uplinks that
never apply the policy at all.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .findings import Finding, Severity
from .ios import Config, Section

DSCP_NAMES = {
    0: "default", 8: "cs1", 10: "af11", 12: "af12", 14: "af13", 16: "cs2", 18: "af21", 20: "af22", 22: "af23",
    24: "cs3", 26: "af31", 28: "af32", 30: "af33", 32: "cs4", 34: "af41", 36: "af42", 38: "af43", 40: "cs5",
    44: "voice-admit", 46: "ef", 48: "cs6", 56: "cs7",
}  # fmt: skip


def dscp_name(token: str) -> str:
    """'46' -> 'ef', 'EF' -> 'ef'."""
    token = token.lower()
    return DSCP_NAMES.get(int(token), token) if token.isdigit() else token


@dataclass
class ClassPolicy:
    names: list[str]
    dscp: list[str]
    priority: bool = False
    max_priority_percent: int | None = None


@dataclass
class QosPolicy:
    classes: dict[str, ClassPolicy]
    protected_dscp: list[str] = field(default_factory=lambda: ["ef"])
    uplink_description: str = r"(?i)\b(uplink|wan|isp)\b"
    uplink_direction: str = "output"

    @staticmethod
    def from_dict(d: dict) -> QosPolicy:
        if not isinstance(d, dict):
            raise ValueError("expected a mapping with `classes:` (and optional protected_dscp, uplink_description)")
        classes = d.get("classes", {})
        if not isinstance(classes, dict) or not all(isinstance(v, dict) for v in classes.values()):
            raise ValueError("`classes` must map each role name to a mapping (names, dscp, priority, ...)")
        try:
            re.compile(d.get("uplink_description", QosPolicy.uplink_description))
        except re.error as err:
            raise ValueError(f"bad uplink_description regex: {err}") from None
        return QosPolicy(
            classes={
                k: ClassPolicy(
                    names=[n.upper() for n in v.get("names", [])],
                    dscp=[dscp_name(str(x)) for x in v.get("dscp", [])],
                    priority=v.get("priority", False),
                    max_priority_percent=v.get("max_priority_percent"),
                )
                for k, v in classes.items()
            },
            protected_dscp=[dscp_name(str(x)) for x in d.get("protected_dscp", ["ef"])],
            uplink_description=d.get("uplink_description", QosPolicy.uplink_description),
            uplink_direction=d.get("uplink_direction", "output"),
        )

    def role_of(self, class_name: str) -> tuple[str, ClassPolicy] | None:
        return next(((r, c) for r, c in self.classes.items() if class_name.upper() in c.names), None)

    @property
    def priority_cap(self) -> int | None:
        """Tightest priority-queue cap in the policy; applies to every priority queue."""
        caps = [c.max_priority_percent for c in self.classes.values() if c.max_priority_percent]
        return min(caps) if caps else None

    def is_priority_class(self, class_name: str) -> bool:
        role = self.role_of(class_name)
        return bool(role and role[1].priority)


DEFAULT_POLICY = QosPolicy.from_dict(
    {
        "classes": {
            "realtime": {"names": ["VOICE", "REALTIME"], "dscp": ["ef"], "priority": True, "max_priority_percent": 33},
            "video": {"names": ["VIDEO", "INTERACTIVE-VIDEO"], "dscp": ["af41", "af42", "af43", "cs4"]},
            "signaling": {"names": ["SIGNALING", "CALL-SIGNALING"], "dscp": ["cs3"]},
        }
    }
)

_CLASS_MAP = re.compile(r"class-map(?:\s+type\s+\S+)?(?:\s+match-(?:any|all))?\s+(\S+)")
_POLICY_MAP = re.compile(r"policy-map(?:\s+type\s+\S+)?\s+(\S+)")


def _name(section: Section, rx: re.Pattern) -> str:
    m = rx.match(section.text)
    return m.group(1) if m else section.text.split()[-1]


def _matched_dscp(class_map: Section) -> list[str]:
    out = []
    for m in class_map.find(r"match\s+(ip\s+)?dscp\s"):
        tokens = m.text.split()
        out += [dscp_name(t) for t in tokens[tokens.index("dscp") + 1 :]]
    return out


def audit(config: Config, policy: QosPolicy = DEFAULT_POLICY) -> list[Finding]:
    dev = config.hostname
    findings: list[Finding] = []

    def add(check: str, sev: Severity, msg: str, sec: Section | None = None) -> None:
        findings.append(Finding(dev, check, sev, msg, sec.line if sec else None))

    class_maps = {_name(s, _CLASS_MAP): s for s in config.sections(r"class-map\s")}
    policy_maps = {_name(s, _POLICY_MAP): s for s in config.sections(r"policy-map\s")}
    used_classes: set[str] = set()

    # Classification: what each class-map matches.
    for name, cm in class_maps.items():
        matched = _matched_dscp(cm)
        role = policy.role_of(name)
        if role and matched:
            wrong = [d for d in matched if d not in role[1].dscp]
            if wrong:
                add(
                    "QOS004",
                    Severity.ERROR,
                    f"class-map {name} is {role[0]} traffic but matches DSCP {', '.join(wrong)} "
                    f"(expected {', '.join(role[1].dscp)})",
                    cm,
                )
        if not policy.is_priority_class(name):
            stolen = [d for d in matched if d in policy.protected_dscp]
            if stolen:
                add(
                    "QOS005",
                    Severity.ERROR,
                    f"class-map {name} matches {', '.join(stolen)}, which is reserved for priority traffic; "
                    "that traffic misses the priority queue",
                    cm,
                )

    # Queuing and marking: what each policy-map does per class.
    for pname, pm in policy_maps.items():
        for cls in pm.find(r"class\s"):
            cname = cls.text.split(None, 1)[1]
            used_classes.add(cname)
            if cname != "class-default" and cname not in class_maps:
                add("QOS001", Severity.ERROR, f"policy-map {pname} references undefined class-map {cname}", cls)

            # Hierarchical QoS: a parent class can apply a child policy-map.
            for sp in cls.find(r"service-policy\s"):
                child = sp.text.split()[-1]
                if child not in policy_maps:
                    add(
                        "QOS007",
                        Severity.ERROR,
                        f"policy-map {pname} class {cname} applies undefined policy-map {child}",
                        sp,
                    )

            role = policy.role_of(cname)
            prio = cls.child(r"priority(\s|$)")
            if role and role[1].priority and not prio:
                add(
                    "QOS002",
                    Severity.ERROR,
                    f"policy-map {pname} class {cname} is {role[0]} traffic but has no priority queue",
                    cls,
                )
            if prio and not policy.is_priority_class(cname) and cname != "class-default":
                add(
                    "QOS009",
                    Severity.WARNING,
                    f"policy-map {pname} class {cname} uses the priority queue but is not a real-time class; "
                    "it adds latency and jitter to voice",
                    prio,
                )
            if prio:
                pct = re.search(r"percent\s+(\d+)", prio.text)
                limit = (role[1].max_priority_percent if role else None) or policy.priority_cap
                if pct and limit and int(pct.group(1)) > limit:
                    add(
                        "QOS003",
                        Severity.ERROR,
                        f"policy-map {pname} class {cname} gives the priority queue {pct.group(1)}% "
                        f"(limit {limit}%); it can starve every other class",
                        prio,
                    )
                elif not pct and not cls.has(r"police\s") and not re.search(r"priority\s+\d+", prio.text):
                    add(
                        "QOS003",
                        Severity.WARNING,
                        f"policy-map {pname} class {cname} has an unbounded priority queue "
                        "(no percent, rate or police)",
                        prio,
                    )

            if not policy.is_priority_class(cname):
                for mark in cls.find(r"set\s+(ip\s+)?dscp\s"):
                    value = dscp_name(mark.text.split()[-1])
                    if value in policy.protected_dscp:
                        add(
                            "QOS005",
                            Severity.ERROR,
                            f"policy-map {pname} class {cname} marks traffic {value}; non-real-time traffic "
                            "marked EF competes with voice downstream",
                            mark,
                        )

        # The cap is on the priority queue as a whole: two classes at 30% each pass the
        # per-class check but together give 60% of the link to strict priority.
        llq = []
        for cls in pm.find(r"class\s"):
            prio = cls.child(r"priority(\s|$)")
            pct = re.search(r"percent\s+(\d+)", prio.text) if prio else None
            if pct:
                llq.append((cls.text.split(None, 1)[1], int(pct.group(1))))
        total = sum(p for _, p in llq)
        if len(llq) > 1 and policy.priority_cap and total > policy.priority_cap:
            add(
                "QOS003",
                Severity.ERROR,
                f"policy-map {pname} gives its priority classes {total}% in total "
                f"({', '.join(f'{n} {p}%' for n, p in llq)}; limit {policy.priority_cap}%); "
                "together they can starve every other class",
                pm,
            )

    for name, cm in class_maps.items():
        if name not in used_classes:
            add("QOS008", Severity.INFO, f"class-map {name} is defined but not used by any policy-map", cm)

    # Attachment: is the policy actually applied where congestion happens?
    uplink_rx = re.compile(policy.uplink_description)
    for intf in config.sections(r"interface\s"):
        for sp in intf.find(r"service-policy\s"):
            pname = sp.text.split()[-1]
            if pname not in policy_maps:
                add("QOS007", Severity.ERROR, f"{intf.text} applies undefined policy-map {pname}", sp)
        desc = intf.child(r"description\s")
        if desc and uplink_rx.search(desc.text) and not intf.has(rf"service-policy\s+{policy.uplink_direction}\s"):
            if not intf.has(r"shutdown$"):
                add(
                    "QOS006",
                    Severity.ERROR,
                    f"{intf.text} ({desc.text.split(None, 1)[1]}) is an uplink with no "
                    f"{policy.uplink_direction} service-policy, so nothing is prioritized when it congests",
                    intf,
                )

    return findings
