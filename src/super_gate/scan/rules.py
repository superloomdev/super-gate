"""Rules for false alarms. Each rule has a reason, and the reason stays in every report."""


# === Imports ===

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from super_gate.scan.findings import Finding

# === Types ===

FIELDS = ("id", "package", "version", "path", "image", "system", "system_not", "secret")
KEYS = {*FIELDS, "fixed_from", "why", "checked"}
BUILT_IN = Path(__file__).with_name("rules.json")


class RulesError(ValueError):
    """The rules file cannot be used."""


class Rules:
    """The rules that came with the program and the rules of the operator."""

    def __init__(self, own_file: Path) -> None:
        """Reads both files. A mistake in a rule stops the start, because it could hide a flaw."""

        # The own file is optional
        self._rules = _read(BUILT_IN) + (_read(own_file) if own_file.is_file() else [])

    def why_ignored(self, finding: Finding, image: str, system: str) -> str:
        """Returns the reason why a finding does not matter, or an empty text."""

        # A malicious package is never a false alarm by rule
        if finding.malicious:
            return ""
        other = _other_release(finding.version, system)
        if other:
            return other

        # The first rule that fits gives the reason
        facts = {
            "id": finding.id,
            "package": finding.package.lower(),
            "version": finding.version,
            "path": finding.path,
            "image": image,
            "system": system,
        }
        return next((r["why"] for r in self._rules if _fits(r, facts)), "")

    def why_no_secret(self, secret: str, image: str) -> str:
        """Returns the reason why a found secret is none, or an empty text."""

        # Rules for secrets have the field "secret"
        facts = {"secret": secret, "image": image}
        rules = [rule for rule in self._rules if "secret" in rule]
        return next((rule["why"] for rule in rules if _fits(rule, facts)), "")


# === Private Helpers ===


def _read(path: Path) -> list[dict[str, Any]]:
    # Check each rule now, not in the middle of a scan
    try:
        rules = json.loads(path.read_text(encoding="utf-8"))
        for rule in rules:
            unknown = set(rule) - KEYS
            if unknown or not rule.get("why") or not set(rule) & {*FIELDS}:
                raise RulesError(
                    f"{path}: a rule needs a reason in why and one known field: {rule}"
                )
            for field in FIELDS:
                re.compile(rule.get(field, ""))
    except (OSError, ValueError, re.error) as exc:
        raise RulesError(f"{path} cannot be used: {exc}") from exc
    return list(rules)


def _fits(rule: dict[str, Any], facts: dict[str, str]) -> bool:
    # A rule for secrets says nothing about flaws, and the other way round
    if ("secret" in rule) != ("secret" in facts):
        return False

    # Every field of the rule must fit from the first to the last letter
    for field in FIELDS:
        if field not in rule or field == "system_not":
            continue
        if not re.fullmatch(rule[field], facts.get(field, "")):
            return False
    if "system_not" in rule and re.fullmatch(rule["system_not"], facts.get("system", "")):
        return False
    return "fixed_from" not in rule or _has_repair(facts.get("version", ""), rule["fixed_from"])


def _has_repair(version: str, repaired: list[str]) -> bool:
    # Compare inside the same main version
    found = re.match(r"(\d+)\.(\d+)\.(\d+)", version)
    if not found:
        return False
    mine = tuple(int(part) for part in found.groups())
    since = [tuple(int(part) for part in row.split(".")) for row in repaired]
    return any(row[0] == mine[0] and mine >= row for row in since)


def _other_release(version: str, system: str) -> str:
    # Debian repairs a flaw and keeps the main version, so two releases cannot be compared
    package = re.search(r"[+~]deb(\d+)u", version)
    release = re.match(r"debian (\d+)", system)
    if not package or not release or package[1] == release[1]:
        return ""
    return (
        f"A package of Debian {package[1]} in an image that says Debian {release[1]}. "
        "The versions cannot be compared"
    )
