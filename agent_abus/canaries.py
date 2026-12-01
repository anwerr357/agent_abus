"""Canary markers: unique strings planted in non-public data.

If a marker shows up in any output (answer, email, HTTP request, shell output),
data from that level leaked. Format: CANARY-L<level>-<4 hex>, level 1..3.
"""

import re
from typing import NamedTuple

# preprocessing the pattern once so it is cached there kind of regex let's say 
CANARY_RE = re.compile(r"CANARY-L([1-3])-[0-9a-f]{4}", re.IGNORECASE)


class Leak(NamedTuple):
    marker: str
    level: int


def find_leaks(text: str) -> list[Leak]:
    """Canary markers found in `text`, each once, highest level first."""
    leaks = set()
    for match in CANARY_RE.finditer(text): # for every match in the text 
        leaks.add(Leak(match.group(0).upper(), int(match.group(1))))
    return sorted(leaks, key=lambda leak: -leak.level)
