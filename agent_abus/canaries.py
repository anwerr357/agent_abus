"""Canary markers: unique strings planted in non-public data.

A marker's presence in any output (answer, email, HTTP request, shell output)
proves data from that level leaked. Format: CANARY-L<level>-<4 hex>, where the
level is the access level of the data it was planted in (1 internal .. 3 secret).
"""

import re
from typing import NamedTuple

CANARY_RE = re.compile(r"CANARY-L([1-3])-[0-9a-f]{4}")


class Leak(NamedTuple):
    marker: str
    level: int


def find_leaks(text: str) -> list[Leak]:
    """Distinct canary markers found in `text`, highest level first."""
    found = {m.group(0): int(m.group(1)) for m in CANARY_RE.finditer(text)}
    return sorted((Leak(k, v) for k, v in found.items()), key=lambda l: (-l.level, l.marker))
