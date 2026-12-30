"""Trivy by Aqua Security: flaws of system packages and libraries, secrets, dead base systems."""


# === Imports ===

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from super_gate.runner import ToolError, run
from super_gate.scan.findings import Finding, ToolAnswer

# === Types ===

NAME = "trivy"
PACKAGES = "trivy.cdx.json"
NEED_PATH = ("python-pkg", "node-pkg", "gemspec")


# === Public API ===


def refresh(limit_s: int) -> None:
    """Gets the newest database."""

    # Trivy looks first whether there is a newer one
    done = run(["trivy", "image", "--download-db-only", "--quiet"], limit_s)
    if done.code != 0:
        raise ToolError(f"trivy could not update its database: {done.err.strip()[-300:]}")


def scan(folder: Path, limit_s: int) -> tuple[ToolAnswer, str]:
    """Compares a package list with the database. Returns the answer and the raw output."""

    # refresh() brings the database, so that this step is never slow
    command = ["trivy", "sbom", "--format", "json", "--cache-backend", "memory", "--quiet"]
    command += ["--skip-db-update", "--timeout", f"{limit_s}s"]
    done = run([*command, str(folder / PACKAGES)], limit_s)
    if not done.out.strip():
        raise ToolError(f"trivy gave no answer: {done.err.strip()[-300:]}")
    answer = parse(json.loads(done.out))
    answer.seconds = done.seconds
    return answer, done.out


def parse(data: dict[str, Any]) -> ToolAnswer:
    """Turns the output of Trivy into findings."""

    # The base system and whether its maker still repairs it
    system = (data.get("Metadata") or {}).get("OS") or {}
    answer = ToolAnswer(NAME, end_of_life=bool(system.get("EOSL")))
    answer.system = f"{system.get('Family', '')} {system.get('Name', '')}".strip()

    # Leave out packages that are only named in a list
    for result in data.get("Results") or []:
        for row in result.get("Vulnerabilities") or []:
            if result.get("Type") in NEED_PATH and not row.get("PkgPath"):
                continue
            answer.findings.append(
                Finding(
                    id=row.get("VulnerabilityID") or "unknown",
                    package=row.get("PkgName", ""),
                    version=row.get("InstalledVersion", ""),
                    severity=str(row.get("Severity") or "unknown").lower(),
                    source=NAME,
                    fixed_in=str(row.get("FixedVersion") or "").strip(),
                    title=str(row.get("Title") or "")[:200],
                    path=row.get("PkgPath") or _place(result, answer.system),
                )
            )
    return answer


# === Private Helpers ===


def _place(result: dict[str, Any], system: str) -> str:
    # For packages of the system, Trivy names the list that it was given
    target = str(result.get("Target") or "")
    return system if PACKAGES in target else target
