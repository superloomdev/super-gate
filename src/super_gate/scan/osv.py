"""OSV-Scanner by Google: flaws of libraries, and packages that are known to be malicious."""


# === Imports ===

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from super_gate.runner import ToolError, run
from super_gate.scan.contents import package_path
from super_gate.scan.findings import Finding, ToolAnswer, best_number

# === Types ===

NAME = "osv"
PACKAGES = "osv.cdx.json"

# The makers of these systems repair flaws without a new version number. Trivy and Grype read
# their lists. The plain number that OSV gives says less here.
SYSTEMS: tuple[str, ...] = (
    "Debian",
    "Ubuntu",
    "Alpine",
    "Wolfi",
    "Chainguard",
    "Red Hat",
    "Rocky",
    "AlmaLinux",
)
SYSTEMS += ("openSUSE", "SUSE", "Mageia", "Photon", "Azure Linux", "MinimOS", "openEuler", "Linux")


# === Public API ===


def scan(folder: Path, limit_s: int) -> tuple[ToolAnswer, str]:
    """Asks the OSV service about a package list. Returns the answer and the raw output."""

    # Exit codes: 0 no flaw, 1 flaws found, 128 no package in the list
    packages = folder / PACKAGES
    done = run(
        ["osv-scanner", "scan", "source", "--format", "json", "--lockfile", str(packages)], limit_s
    )
    if done.code == 128:
        return ToolAnswer(NAME, seconds=done.seconds), ""
    if done.code not in (0, 1) or not done.out.strip():
        raise ToolError(f"osv-scanner gave no answer: {done.err.strip()[-300:]}")
    answer = parse(json.loads(done.out), _paths(json.loads(packages.read_text(encoding="utf-8"))))
    answer.seconds = done.seconds
    return answer, done.out


def parse(data: dict[str, Any], paths: dict[tuple[str, str], str] | None = None) -> ToolAnswer:
    """Turns the output of OSV-Scanner into findings."""

    # One entry for each package, with groups of flaws that are the same under several numbers
    answer = ToolAnswer(NAME)
    rows = [row for result in data.get("results") or [] for row in result.get("packages") or []]
    for row in rows:
        package = row.get("package") or {}
        name, version = package.get("name", ""), package.get("version", "")
        flaws = {flaw["id"]: flaw for flaw in row.get("vulnerabilities") or []}
        for group in row.get("groups") or []:
            numbers = [*(group.get("ids") or []), *(group.get("aliases") or [])]
            malicious = any(number.startswith("MAL-") for number in numbers)
            if package.get("ecosystem", "").startswith(SYSTEMS) and not malicious:
                continue
            members = [flaws[number] for number in group.get("ids") or [] if number in flaws]
            answer.findings.append(
                Finding(
                    id=best_number(numbers),
                    aliases=tuple(sorted(set(numbers))),
                    package=name,
                    version=version,
                    severity="critical" if malicious else _severity(group.get("max_severity")),
                    source=NAME,
                    fixed_in=_fixed(members, name),
                    title=str(next((m.get("summary") for m in members if m.get("summary")), ""))[
                        :200
                    ],
                    path=(paths or {}).get((name.lower(), version), ""),
                    malicious=malicious,
                )
            )
    return answer


# === Private Helpers ===


def _severity(score: Any) -> str:
    # The CVSS number from 0 to 10 in words
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "unknown"
    for limit, word in ((9.0, "critical"), (7.0, "high"), (4.0, "medium")):
        if value >= limit:
            return word
    return "low"


def _fixed(members: list[dict[str, Any]], package: str) -> str:
    # All versions that repair the flaw in this package
    found = {
        str(event["fixed"])
        for member in members
        for affected in member.get("affected") or []
        if (affected.get("package") or {}).get("name", "").lower() == package.lower()
        for span in affected.get("ranges") or []
        if span.get("type") != "GIT"
        for event in span.get("events") or []
        if event.get("fixed")
    }
    return ", ".join(sorted(found))


def _paths(document: dict[str, Any]) -> dict[tuple[str, str], str]:
    # Where each package was found, by name and version
    found = {}
    for part in document.get("components") or []:
        name = "/".join(p for p in (part.get("group"), part.get("name")) if p)
        found[(name.lower(), str(part.get("version", "")))] = package_path(part)
    return found
