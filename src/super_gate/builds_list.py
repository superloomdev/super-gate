"""The list of images that Super Gate builds, from the file ``builds.json``."""


# === Imports ===

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

# === Public API ===


def load(folder: Path) -> dict[str, dict[str, Any]]:
    """Returns the list of images to build. No file means no list."""

    # Each entry needs a server and a folder
    path = folder / "builds.json"
    if not path.is_file():
        return {}
    rows = json.loads(path.read_text(encoding="utf-8"))
    return {name: {"args": {}, "before": [], "after": [], **row} for name, row in rows.items()}
