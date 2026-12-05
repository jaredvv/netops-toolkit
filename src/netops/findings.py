from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    WARNING = 1
    ERROR = 2

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    device: str
    check: str
    severity: Severity
    message: str
    line: int | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = str(self.severity)
        return d


def render_text(findings: list[Finding], checked: int) -> str:
    if not findings:
        return f"OK: {checked} device(s) checked, no findings."
    width = max(len(f.device) for f in findings)
    out = []
    for f in sorted(findings, key=lambda f: (f.device, -f.severity, f.line or 0)):
        where = f"{f.device}:{f.line}" if f.line else f.device
        out.append(f"{str(f.severity).upper():8} {where:<{width + 6}} [{f.check}] {f.message}")
    counts = {s: sum(f.severity == s for f in findings) for s in Severity}
    out.append(
        f"\n{checked} device(s) checked: {counts[Severity.ERROR]} error(s), "
        f"{counts[Severity.WARNING]} warning(s), {counts[Severity.INFO]} info"
    )
    return "\n".join(out)


def render_json(findings: list[Finding], checked: int) -> str:
    return json.dumps({"checked": checked, "findings": [f.to_dict() for f in findings]}, indent=2)
