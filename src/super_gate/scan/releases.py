"""Images that mix packages of several Debian releases.

Debian repairs a flaw and keeps the main version of the program. So a package
can only be compared with the list of its own release. Nearly every image has
one release. A few have more, for example Debian 12 with the C library of
Debian 13. Such an image is scanned once for each release, and each package
counts in the scan of its own release only.
"""


# === Imports ===

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# === Types ===

_MARK = re.compile(r"[+~]deb(\d+)u")
_SYSTEM = "operating-system"


@dataclass(frozen=True)
class Pass:
    """One scan of the package list."""

    release: str = ""
    usual: str = ""
    as_named: bool = True

    def takes(self, version: str, is_debian: bool) -> bool:
        """Says whether a package counts in this scan."""

        # Everything that is not from Debian counts once, in the scan that changes nothing
        if not self.release or not is_debian:
            return self.as_named
        mark = _MARK.search(version)
        return (mark[1] if mark else self.usual) == self.release


# The usual case: one scan that changes nothing
WHOLE = Pass()


# === Public API ===


def find(packages: Path) -> dict[str, Any]:
    """Returns the releases of an image as a note for its facts. Empty when there is only one."""

    # Trivy writes the system and every package into its list
    document = json.loads(packages.read_text(encoding="utf-8"))
    parts = document.get("components") or []
    system: dict[str, Any] = next((p for p in parts if p.get("type") == _SYSTEM), {})
    if system.get("name") != "debian":
        return {}
    named = str(system.get("version", "")).split(".")[0]
    versions = [str(p.get("version", "")) for p in parts if _is_debian(p)]
    marks = Counter(mark[1] for version in versions if (mark := _MARK.search(version)))
    if set(marks) <= {named}:
        return {}

    # Many packages have no mark. They belong to the release that most of the others have
    usual = max(sorted(marks), key=lambda release: marks[release])
    return {"named": named, "usual": usual, "all": sorted({named, *marks})}


def passes(folder: Path) -> list[Pass]:
    """Returns the scans that an image needs, the one of its own system first."""

    # Noted when the image was read
    path = folder / "facts.json"
    facts = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    note = facts.get("releases") or {}
    if not note:
        return [WHOLE]
    others = [release for release in note["all"] if release != note["named"]]
    first = Pass(note["named"], note["usual"])
    return [first, *(Pass(release, note["usual"], as_named=False) for release in others)]


# === Private Helpers ===


def _is_debian(part: dict[str, Any]) -> bool:
    # The address of a package begins with its kind
    return str(part.get("purl", "")).startswith("pkg:deb/")
