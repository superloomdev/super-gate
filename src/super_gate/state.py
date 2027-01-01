"""The memory between two runs: one small JSON file. It can be deleted at any time."""


# === Imports ===

from __future__ import annotations

import fcntl
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

# === Types ===

PARTS = (
    "failed",
    "blocked",
    "first_seen",
    "previous",
    "known",
    "builds",
    "errors",
    "available",
    "judged",
    "full",
    "newest",
)


class State:
    """Remembers what failed, what was blocked and what was already reported."""

    def __init__(self, path: Path) -> None:
        """Reads the file. A missing or damaged file is an empty memory."""

        # Each part is a table of its own
        self._path = path
        try:
            saved = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            saved = {}
        self._parts: dict[str, dict[str, Any]] = {name: dict(saved.get(name, {})) for name in PARTS}

    def part(self, name: str) -> dict[str, Any]:
        """Returns one table. Changes count after save()."""

        # The caller changes the table in place
        return self._parts[name]

    def save(self) -> None:
        """Writes the file in one step, so that a crash cannot leave half of it."""

        # Write beside the file, then take its place
        self._path.parent.mkdir(parents=True, exist_ok=True)
        beside = self._path.with_suffix(".tmp")
        beside.write_text(json.dumps(self._parts, indent=1), encoding="utf-8")
        beside.replace(self._path)


# === Public API ===


@contextmanager
def only_one(path: Path) -> Iterator[None]:
    """Lets one run at a time work. A second one waits for its turn."""

    # The lock ends with the process, also after a crash
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        yield
