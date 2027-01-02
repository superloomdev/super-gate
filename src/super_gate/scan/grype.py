"""Grype by Anchore: a second opinion, and the flaws that attackers already use (CISA KEV).

Grype needs the package list in the form of Syft, its sister program. Every
other form loses who installed a package. Then Grype compares a library that
Debian repaired with the version numbers of its maker, and finds flaws that are
not there.
"""


# === Imports ===

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from super_gate.runner import ToolError, run
from super_gate.scan import releases
from super_gate.scan.findings import Finding, ToolAnswer

# === Types ===

NAME = "grype"
PACKAGES = "grype.syft.json"

# The Go programs of the image once more, without the names of the functions inside them
WITHOUT_FUNCTIONS = "grype.go.syft.json"
NO_UPDATE = {"GRYPE_DB_AUTO_UPDATE": "false"}

# Grype gives up after 5 minutes, which is too short for a slow connection
SLOW = {"GRYPE_DB_UPDATE_DOWNLOAD_TIMEOUT": "30m"}


# === Public API ===


def refresh(limit_s: int) -> None:
    """Gets the newest database."""

    # Exit code 0 also means that it was new already. With --quiet, it would hide the reason
    done = run(["grype", "db", "update"], limit_s, SLOW)
    if done.code != 0:
        raise ToolError(f"grype could not update its database: {done.err.strip()[-300:]}")


def scan(folder: Path, limit_s: int) -> tuple[ToolAnswer, str]:
    """Compares a package list with the database. Returns the answer and the raw output."""

    # Nearly every image needs one pass
    answer, raw = ToolAnswer(NAME), []
    for row in releases.passes(folder):
        other = [] if row.as_named else ["--distro", f"debian:{row.release}"]
        seconds, text = _ask(folder / PACKAGES, other, limit_s)
        answer.findings += parse(json.loads(text), row).findings
        answer.seconds += seconds
        raw.append(text)

    # What Grype finds only without the functions is in no program of this image
    if (folder / WITHOUT_FUNCTIONS).exists():
        seconds, text = _ask(folder / WITHOUT_FUNCTIONS, [], limit_s)
        there = {_same(finding) for finding in answer.findings}
        found = parse(json.loads(text)).findings
        answer.absent = [finding for finding in found if _same(finding) not in there]
        answer.seconds += seconds
    return answer, "\n".join(raw)


def parse(data: dict[str, Any], scan: releases.Pass = releases.WHOLE) -> ToolAnswer:
    """Turns the output of Grype into findings."""

    # Each match is one flaw in one package
    answer = ToolAnswer(NAME)
    for match in data.get("matches") or []:
        is_debian = (match.get("artifact") or {}).get("type") == "deb"
        if not scan.takes((match.get("artifact") or {}).get("version", ""), is_debian):
            continue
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


def _ask(packages: Path, options: list[str], limit_s: int) -> tuple[float, str]:
    # refresh() brings the database, so that this step is never slow
    command = ["grype", f"sbom:{packages}", "-o", "json", "--quiet", *options]
    done = run(command, limit_s, NO_UPDATE)
    if done.code != 0 or not done.out.strip():
        raise ToolError(f"grype gave no answer: {done.err.strip()[-300:]}")
    return done.seconds, done.out


def _same(finding: Finding) -> tuple[str, str, str, str]:
    # One flaw in one program
    return finding.id, finding.package, finding.version, finding.path


def _others(match: dict[str, Any]) -> tuple[str, ...]:
    # The same flaw under the numbers of other lists
    rows = match.get("relatedVulnerabilities") or []
    return tuple(sorted({str(row["id"]) for row in rows if row.get("id")}))
