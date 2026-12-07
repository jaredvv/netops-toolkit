"""Parse indented Cisco IOS / IOS-XE style configuration into a tree.

interface GigabitEthernet0/0/0        <- Section(text="interface ...", children=[...])
 description WAN uplink               <- child
 service-policy output WAN-EDGE       <- child
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Section:
    text: str
    line: int  # 1-based line number in the source file
    children: list[Section] = field(default_factory=list)
    parent: Section | None = field(default=None, repr=False, compare=False)

    def child(self, pattern: str) -> Section | None:
        return next(self.find(pattern), None)

    def find(self, pattern: str) -> Iterator[Section]:
        """Direct children whose text matches the regex (anchored at the start)."""
        rx = re.compile(pattern)
        return (c for c in self.children if rx.match(c.text))

    def has(self, pattern: str) -> bool:
        return self.child(pattern) is not None

    def walk(self) -> Iterator[Section]:
        for c in self.children:
            yield c
            yield from c.walk()


@dataclass
class Config:
    path: str
    root: Section

    @property
    def hostname(self) -> str:
        h = self.root.child(r"hostname\s")
        return h.text.split(None, 1)[1] if h else Path(self.path).stem

    def sections(self, pattern: str) -> list[Section]:
        return list(self.root.find(pattern))

    def lines(self) -> Iterator[Section]:
        return self.root.walk()


def parse(text: str, path: str = "<string>") -> Config:
    root = Section(text="", line=0)
    stack: list[tuple[int, Section]] = [(-1, root)]

    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("!") or stripped == "end":
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        while stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        node = Section(text=stripped, line=number, parent=parent)
        parent.children.append(node)
        stack.append((indent, node))

    return Config(path=path, root=root)


# Values that are secrets in IOS config lines: the token after the keyword (and after an
# optional `level N` and encryption-type digit) is replaced, so `username a password 0 x`
# becomes `username a password 0 <removed>`. Errs on the side of masking.
MASK = "<removed>"
_SECRET_PATTERNS = [
    re.compile(r"\b(?:password|secret|community|key-string|authentication-key)(?: level \d+)?(?: [0-9])? (?P<v>\S+)"),
    re.compile(r"\bmessage-digest-key \d+ md5(?: [0-9])? (?P<v>\S+)"),
    # `key 7 <hash>`, `tacacs-server key <key>`, `crypto isakmp key <key> address ...`,
    # but not `key chain NAME`, `crypto key generate`, or a key-chain entry `key 1`.
    re.compile(r"(?<![-\w])key(?: [0-9])? (?!chain\b|generate\b|config-key\b|md5\b|\d+$)(?P<v>\S+)"),
]


def mask_secrets(text: str) -> str:
    """Replace passwords, secrets and keys in config text (one line or many) with <removed>."""
    out = []
    for line in text.split("\n"):
        for rx in _SECRET_PATTERNS:
            line = rx.sub(lambda m: m.group(0)[: m.start("v") - m.start()] + MASK, line)
        out.append(line)
    return "\n".join(out)


def load(path: str | Path) -> Config:
    p = Path(path)
    return parse(p.read_text(encoding="utf-8", errors="replace"), str(p))
