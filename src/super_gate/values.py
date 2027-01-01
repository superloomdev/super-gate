"""Turns the words of a person into numbers: lengths of time, sizes, yes and no."""


# === Imports ===

from __future__ import annotations

import re

# === Types ===

TIME_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}
SIZE_UNITS = {"MB": 10**6, "GB": 10**9, "TB": 10**12}
WORDS = {"true": True, "yes": True, "1": True, "false": False, "no": False, "0": False}
_TIME = re.compile(r"(\d+)([smhdw])")
_SIZE = re.compile(r"(\d+)\s*([MGT]B)", re.IGNORECASE)


# === Public API ===


def seconds(text: str) -> int:
    """Returns the seconds of a length of time such as 90s, 24h or 1d12h."""

    # Every part needs its unit, because a bare number could mean anything
    plain = text.strip().lower()
    parts = _TIME.findall(plain)
    if plain == "0":
        return 0
    if not parts or "".join(number + unit for number, unit in parts) != plain:
        raise ValueError("must be a length of time such as 30s, 15m, 24h or 7d")
    return sum(int(number) * TIME_UNITS[unit] for number, unit in parts)


def size(text: str) -> int:
    """Returns the bytes of a size such as 5GB."""

    # Nobody needs a size with a comma here
    plain = text.strip()
    if plain == "0":
        return 0
    found = _SIZE.fullmatch(plain)
    if not found:
        raise ValueError("must be a size such as 500MB or 5GB")
    return int(found[1]) * SIZE_UNITS[found[2].upper()]


def truth(text: str) -> bool:
    """Returns what true, false, yes or no means."""

    # A typing error must not count as false
    plain = text.strip().lower()
    if plain not in WORDS:
        raise ValueError("must be true or false")
    return WORDS[plain]
