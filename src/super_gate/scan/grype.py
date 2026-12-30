"""Grype by Anchore: a second opinion, and the flaws that attackers already use (CISA KEV)."""


# === Imports ===

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from super_gate.runner import ToolError, run
from super_gate.scan.findings import Finding, ToolAnswer

# === Types ===

NAME = "grype"
PACKAGES = "grype.cdx.json"
NO_UPDATE = {"GRYPE_DB_AUTO_UPDATE": "false"}


# === Public API ===


def refresh(limit_s: int) -> None:
    """Gets the newest database."""

    # Exit code 0 also means that it was new already
    done = run(["grype", "db", "update", "--quiet"], limit_s)
    if done.code != 0:
        raise ToolError(f"grype could not update its database: {done.err.strip()[-300:]}")


def scan(folder: Path, limit_s: int) -> tuple[ToolAnswer, str]:
    """Compares a package list with the database. Returns the answer and the raw output."""

    # refresh() brings the database, so that this step is never slow
    done = run(["grype", f"sbom:{folder / PACKAGES}", "-o", "json", "--quiet"], limit_s, NO_UPDATE)
    if not done.out.strip():
        raise ToolError(f"grype gave no answer: {done.err.strip()[-300:]}")
    answer = parse(json.loads(done.out))
    answer.seconds = done.seconds
    return answer, done.out


def parse(data: dict[str, Any]) -> ToolAnswer:
    """Turns the output of Grype into findings."""

    # Each match is one flaw in one package
    answer = ToolAnswer(NAME)
    for match in data.get("matches") or []:
        flaw, package = match.get("vulnerability") or {}, match.get("artifact") or {}
        fix = flaw.get("fix") or {}
        places = package.get("locations") or [{}]
        answer.findings.append(
            Finding(
                id=flaw.get("id") or "unknown",
                package=package.get("name", ""),
                version=package.get("version", ""),
                severity=str(flaw.get("severity") or "unknown").lower(),
                source=NAME,
                fixed_in=", ".join(fix.get("versions") or [])
                if fix.get("state") == "fixed"
                else "",
                title=str(flaw.get("description") or "")[:200],
                path=places[0].get("path") or "",
                exploited=bool(flaw.get("knownExploited")),
                aliases=_others(match),
            )
        )
    return answer


# === Private Helpers ===


def _others(match: dict[str, Any]) -> tuple[str, ...]:
    # The same flaw under the numbers of other lists
    rows = match.get("relatedVulnerabilities") or []
    return tuple(sorted({str(row["id"]) for row in rows if row.get("id")}))
