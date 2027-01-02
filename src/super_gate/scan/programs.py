"""The scanner programs: their versions, and how old their databases are."""


# === Imports ===

from __future__ import annotations

import datetime
import json
from typing import Any

from super_gate.runner import ToolError, run

# === Types ===

LIMIT_S = 60
LIVE = "asked live"

# Flaws are added every day, so an old database calls a bad image clean
OLDEST = datetime.timedelta(days=5)


# === Public API ===


def version(name: str) -> str:
    """Returns the version of a program."""

    # OSV-Scanner has no form for programs, so take the first number of its text
    if name == "osv":
        words = run(["osv-scanner", "--version"], LIMIT_S).out.split()
        return next((word for word in words if word[:1].isdigit()), "unknown")
    form = "--format" if name == "trivy" else "-o"
    answer = _json([name, "version", form, "json"])
    return str(answer.get("Version") or answer.get("version") or "unknown")


def database(name: str) -> str:
    """Returns the time at which the database of a scanner was made."""

    # OSV-Scanner asks the service of Google and keeps nothing
    if name == "osv":
        return LIVE
    if name == "trivy":
        answer = _json(["trivy", "version", "--format", "json"]).get("VulnerabilityDB") or {}
        return str(answer.get("UpdatedAt") or "")
    return str(_json(["grype", "db", "status", "-o", "json"]).get("built") or "")


def is_too_old(made: str, now: datetime.datetime | None = None) -> bool:
    """Says whether a database is too old for a decision. So is one without a time."""

    # Go writes more digits for a second than Python reads
    if made == LIVE:
        return False
    try:
        time = datetime.datetime.fromisoformat(made[:19]).replace(tzinfo=datetime.UTC)
    except ValueError:
        return True
    return (now or datetime.datetime.now(datetime.UTC)) - time > OLDEST


# === Private Helpers ===


def _json(command: list[str]) -> dict[str, Any]:
    # A program that is broken gives no JSON
    done = run(command, LIMIT_S)
    try:
        return dict(json.loads(done.out))
    except ValueError as exc:
        raise ToolError(f"{command[0]} gave no version: {done.err.strip()[-200:]}") from exc
