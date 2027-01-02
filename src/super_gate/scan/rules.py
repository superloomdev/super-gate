"""Findings that do not count: false alarms, and risks that the operator accepts.

A false alarm is a fact, so its rule names a source. An accepted risk is a
decision of the operator. Both stay in every report with their reason.
"""


# === Imports ===

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from super_gate.scan.findings import ACCEPTED, FALSE_ALARM, Finding, SetAside

# === Types ===

FIELDS = ("id", "package", "version", "path", "image", "system", "system_not", "secret")
KEYS = {*FIELDS, "fixed_from", "why", "checked", "kind", "source"}
KINDS = {"false-alarm": FALSE_ALARM, "accepted": ACCEPTED}
BUILT_IN = Path(__file__).with_name("rules.json")


class RulesError(ValueError):
    """The rules file cannot be used."""


class Rules:
    """The rules that came with the program and the rules of the operator."""

    def __init__(self, own_file: Path) -> None:
        """Reads both files. A mistake in a rule stops the start, because it could hide a flaw."""

        # The own file is optional
        self._rules = _read(BUILT_IN) + (_read(own_file) if own_file.is_file() else [])

    def set_aside(self, finding: Finding, image: str, system: str) -> SetAside | None:
        """Returns why a finding does not count, or None when it does."""

        # No rule can excuse a malicious package
        if finding.malicious:
            return None

        # The first rule that fits gives the reason
        facts = {
            "id": finding.id,
            "package": finding.package.lower(),
            "version": finding.version,
            "path": finding.path,
            "image": image,
            "system": system,
        }
        rule = next((rule for rule in self._rules if _fits(rule, facts)), None)
        if rule is None:
            return None
        why = f"{rule['why']} ({rule['source']})" if rule.get("source") else rule["why"]
        return SetAside(finding, KINDS[rule.get("kind", "accepted")], why)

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
            _check_kind(path, rule)
            for field in FIELDS:
                re.compile(rule.get(field, ""))
    except (OSError, ValueError, re.error) as exc:
        raise RulesError(f"{path} cannot be used: {exc}") from exc
    return list(rules)


def _check_kind(path: Path, rule: dict[str, Any]) -> None:
    # Without a source, nobody can check whether it really is a false alarm
    kind = rule.get("kind", "accepted")
    if kind not in KINDS:
        raise RulesError(f"{path}: kind must be one of: {', '.join(KINDS)}: {rule}")
    if kind == "false-alarm" and "secret" not in rule and not rule.get("source"):
        raise RulesError(f"{path}: a false alarm needs the address of a proof in source: {rule}")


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
