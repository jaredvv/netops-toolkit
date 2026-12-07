"""Declarative config compliance.

A rule is YAML:

    - id: SEC002
      description: VTY lines accept SSH only
      severity: error            # error | warning | info  (default error)
      section: '^line vty'       # optional: check inside each matching top-level section
      if_present: false          # optional: true = no finding when no such section exists
      when: ['^transport input'] # optional: only sections containing all of these
      require: ['^transport input ssh$']
      min_count: 1               # optional: each `require` must match this many lines
      forbid: ['telnet']

Without `section`, `require` is checked against top-level lines and `forbid`
against every line in the config. With `section`, a config that has no matching
section fails each `require` rule (the thing to check isn't there), unless the
rule sets `if_present: true` or has a `when` filter (which already means "only
where such sections exist"). Forbid-only rules pass when the section is absent.

Config lines quoted in findings have passwords, secrets and keys masked.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .findings import Finding, Severity
from .ios import Config, Section, mask_secrets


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
    if_present: bool = False
    compiled: dict = field(default_factory=dict, compare=False, repr=False)

    @staticmethod
    def from_dict(d: dict) -> Rule:
        if not isinstance(d, dict) or not d.get("id"):
            raise ValueError(f"each rule must be a mapping with an `id`, got {d!r}")
        rid = d["id"]
        if not d.get("require") and not d.get("forbid"):
            raise ValueError(f"rule {rid} needs `require` or `forbid`")
        for key in ("when", "require", "forbid"):
            if not isinstance(d.get(key, []), list):
                raise ValueError(f"rule {rid}: `{key}` must be a list of regexes")
        severity = str(d.get("severity", "error")).upper()
        if severity not in Severity.__members__:
            raise ValueError(f"rule {rid}: unknown severity {d['severity']!r} (error, warning or info)")
        try:
            min_count = int(d.get("min_count", 1))
        except (TypeError, ValueError):
            raise ValueError(f"rule {rid}: `min_count` must be an integer") from None
        rule = Rule(
            id=str(rid),
            description=str(d.get("description", rid)),
            severity=Severity[severity],
            section=d.get("section"),
            when=tuple(map(str, d.get("when", ()))),
            require=tuple(map(str, d.get("require", ()))),
            forbid=tuple(map(str, d.get("forbid", ()))),
            min_count=min_count,
            if_present=bool(d.get("if_present", False)),
        )
        for p in (rule.section, *rule.when, *rule.require, *rule.forbid):
            if p:
                try:
                    rule.compiled[p] = re.compile(p)  # fail fast on bad regex
                except re.error as err:
                    raise ValueError(f"rule {rid}: bad regex /{p}/: {err}") from None
        return rule

    def rx(self, pattern: str) -> re.Pattern:
        return self.compiled[pattern]


def load_rules(data: dict | list | None) -> list[Rule]:
    """Rules from parsed YAML: a list of rules, or a mapping with a `rules` list."""
    items = data.get("rules") if isinstance(data, dict) else data
    if not isinstance(items, list) or not items:
        raise ValueError("expected a list of rules (or a mapping with a `rules:` list)")
    rules = [Rule.from_dict(r) for r in items]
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
                text = mask_secrets(s.text)
                out.append(Finding(dev, rule.id, rule.severity, f"{rule.description}: {where}found '{text}'", s.line))
    return out


def check(config: Config, rules: list[Rule]) -> list[Finding]:
    dev = config.hostname
    findings: list[Finding] = []
    for rule in rules:
        if rule.section is None:
            findings += _check_scope(rule, dev, config.root.children, list(config.lines()), "", None)
            continue
        sections = list(config.root.find(rule.section))
        if not sections and rule.require and not rule.when and not rule.if_present:
            msg = f"{rule.description}: section /{rule.section}/ not found"
            findings.append(Finding(dev, rule.id, rule.severity, msg))
        for sec in sections:
            lines = list(sec.walk())
            if all(any(rule.rx(w).search(s.text) for s in lines) for w in rule.when):
                findings += _check_scope(rule, dev, lines, lines, f"{mask_secrets(sec.text)}: ", sec)
    return findings
