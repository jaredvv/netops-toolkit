"""Declarative config compliance.

A rule is YAML:

    - id: SEC002
      description: VTY lines accept SSH only
      severity: error            # error | warning | info  (default error)
      section: '^line vty'       # optional: check inside each matching top-level section
      when: ['^transport input'] # optional: only sections containing all of these
      require: ['^transport input ssh$']
      min_count: 1               # optional: each `require` must match this many lines
      forbid: ['telnet']

Without `section`, `require` is checked against top-level lines and `forbid`
against every line in the config.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .findings import Finding, Severity
from .ios import Config, Section


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    severity: Severity = Severity.ERROR
    section: str | None = None
    when: tuple[str, ...] = ()
    require: tuple[str, ...] = ()
    forbid: tuple[str, ...] = ()
    min_count: int = 1
    compiled: dict = field(default_factory=dict, compare=False, repr=False)

    @staticmethod
    def from_dict(d: dict) -> Rule:
        if not d.get("require") and not d.get("forbid"):
            raise ValueError(f"rule {d.get('id')} needs `require` or `forbid`")
        rule = Rule(
            id=d["id"],
            description=d.get("description", d["id"]),
            severity=Severity[d.get("severity", "error").upper()],
            section=d.get("section"),
            when=tuple(d.get("when", ())),
            require=tuple(d.get("require", ())),
            forbid=tuple(d.get("forbid", ())),
            min_count=int(d.get("min_count", 1)),
        )
        for p in (rule.section, *rule.when, *rule.require, *rule.forbid):
            if p:
                rule.compiled[p] = re.compile(p)  # fail fast on bad regex
        return rule

    def rx(self, pattern: str) -> re.Pattern:
        return self.compiled[pattern]


def load_rules(data: dict | list) -> list[Rule]:
    rules = [Rule.from_dict(r) for r in (data["rules"] if isinstance(data, dict) else data)]
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule ids")
    return rules


def _check_scope(
    rule: Rule, dev: str, required_in: list[Section], forbidden_in: list[Section], where: str, anchor: Section | None
) -> list[Finding]:
    out = []
    for pat in rule.require:
        found = sum(1 for s in required_in if rule.rx(pat).search(s.text))
        if found < rule.min_count:
            need = f" (found {found}, need {rule.min_count})" if rule.min_count > 1 else ""
            out.append(
                Finding(
                    dev,
                    rule.id,
                    rule.severity,
                    f"{rule.description}: {where}missing /{pat}/{need}",
                    anchor.line if anchor else None,
                )
            )
    for pat in rule.forbid:
        for s in forbidden_in:
            if rule.rx(pat).search(s.text):
                out.append(Finding(dev, rule.id, rule.severity, f"{rule.description}: {where}found '{s.text}'", s.line))
    return out


def check(config: Config, rules: list[Rule]) -> list[Finding]:
    dev = config.hostname
    findings: list[Finding] = []
    for rule in rules:
        if rule.section is None:
            findings += _check_scope(rule, dev, config.root.children, list(config.lines()), "", None)
            continue
        for sec in config.root.find(rule.section):
            lines = list(sec.walk())
            if all(any(rule.rx(w).search(s.text) for s in lines) for w in rule.when):
                findings += _check_scope(rule, dev, lines, lines, f"{sec.text}: ", sec)
    return findings
