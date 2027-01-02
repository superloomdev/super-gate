"""Compares a new version with the one that runs, and decides whether it may come in."""


# === Imports ===

from __future__ import annotations

from typing import Any

from super_gate.scan.findings import Report

# === Public API ===


def differences(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Says what changed between two versions. Both sides are the facts of an image."""

    # Layers that both versions share stand at the beginning
    before, after = old["layers"], new["layers"]
    same = 0
    while same < min(len(before), len(after)) and before[same] == after[same]:
        same += 1

    # Everything that a person would look at first
    return {
        "start_before": _start(old),
        "start_after": _start(new),
        "start_changed": _start(old) != _start(new),
        "only_added": same == len(before) and len(after) > same,
        "layers_same": same,
        "layers_removed": len(before) - same,
        "layers_added": len(after) - same,
        "steps_added": [step for step in new["steps"] if step not in old["steps"]][:40],
        "variables_added": sorted(set(new["variables"]) - set(old["variables"])),
        "ports_added": sorted(set(new["ports"]) - set(old["ports"])),
        "user_before": old["user"],
        "user_after": new["user"],
        "version_before": old["version"],
        "version_after": new["version"],
        "created_before": old["created"],
        "created_after": new["created"],
        "size_mb_before": old["size_mb"],
        "size_mb_after": new["size_mb"],
    }


def reasons_against(
    new: Report, old: Report | None, change: dict[str, Any], approved: bool
) -> list[str]:
    """Returns why the new version must stay out. An empty list means that it may come in.

    A new version may have flaws, but not more than the one that runs.
    """

    # A malicious package is never acceptable, also when the old version has it too
    against = []
    if new.ids("malicious"):
        against.append(f"known malicious package: {', '.join(new.ids('malicious')[:6])}")

    # Malware is often placed in front of the real program
    if change.get("start_changed") and not approved:
        text = f"it starts another program. Before: {change['start_before'] or 'nothing'}. "
        text += f"Now: {change['start_after'] or 'nothing'}"
        if change["only_added"]:
            text += f". It is the old image with {change['layers_added']} layer(s) put on top"
        against.append(text)

    # Without an old report, the new version must be clean
    if old is None:
        return against + [text for text in new.flagged() if "malicious" not in text]

    # Flaws in use weigh more than critical ones
    mine, theirs = new.counts(), old.counts()
    now = (mine["exploited"], mine["critical"])
    before = (theirs["exploited"], theirs["critical"])
    if now > before:
        against.append(
            f"it has more known vulnerabilities. Before: {before[0]} actively exploited, "
            f"{before[1]} critical. Now: {now[0]} and {now[1]}. New: {_added(new, old)}"
        )
    added = set(new.secrets) - set(old.secrets)
    if len(new.secrets) > len(old.secrets):
        against.append(
            f"it holds secrets that were not there before: {', '.join(sorted(added)[:3])}"
        )
    if new.end_of_life and not old.end_of_life:
        against.append(f"its base system gets no more updates ({new.system})")
    return against


# === Private Helpers ===


def _added(new: Report, old: Report) -> str:
    # The numbers to look up, those that attackers use first
    found = [n for kind in ("exploited", "critical") for n in new.ids(kind)]
    fresh = [
        n for n in dict.fromkeys(found) if n not in {*old.ids("exploited"), *old.ids("critical")}
    ]
    return ", ".join(fresh[:6]) + (f" and {len(fresh) - 6} more" if len(fresh) > 6 else "")


def _start(facts: dict[str, Any]) -> str:
    # The program without its options, because options change often
    return " ".join([*facts["entrypoint"], *facts["command"][:1]])
