"""A summary of the log in Markdown, for a person or an AI agent."""


# === Imports ===

from __future__ import annotations

from pathlib import Path
from typing import Any

from super_gate import names
from super_gate.events import read
from super_gate.manual import READY

# === Types ===

ENDS = {
    "update.installed": "Installed",
    "update.blocked": "Blocked",
    "update.failed": "Failed",
    "update.available": "Waits for you",
    "update.waiting": "Too fresh, waits",
    "build.waiting": "Too fresh, waits",
    "update.no_space": "No disk space, waits",
    "build.not_installed": "Built, not installed",
}
Event = dict[str, Any]


# === Public API ===


def summary(data_dir: Path, days: int) -> str:
    """Returns what happened in the last days and what needs attention."""

    # Read the log once
    events = list(read(data_dir / "logs", days))
    lines = [f"# Super Gate: the last {days} day(s)", ""]
    for kind, name in (("check.finished", "Last check"), ("audit.finished", "Last audit")):
        last = next((e for e in reversed(events) if e["event"] == kind), None)
        lines.append(f"- {name}: {last['time']}. {last['message']}" if last else f"- {name}: none")

    # The newest result for each place
    ends: dict[tuple[str, str], Event] = {}
    for event in events:
        if event["event"] in ENDS:
            ends[(event["data"].get("image", ""), event["data"].get("server", ""))] = event
    lines += ["", "## Updates", ""]
    lines += [_row(event) for event in ends.values()] or ["None."]

    # Everything that a person has to do
    lines += _by_hand(events)

    # The newest scan of each running image
    scans = _running(events)
    flagged = [event for event in scans if event["data"]["flagged"]]
    lines += ["", f"## Running images that need attention: {len(flagged)} of {len(scans)}", ""]
    lines += [
        f"- `{e['data']['image']}` ({e['data']['server']}): {'; '.join(e['data']['flagged'])}. "
        f"All findings: `{e['data']['report']}`"
        for e in sorted(flagged, key=lambda e: _weight(e["data"]["counts"]), reverse=True)
    ] or ["None."]

    # Problems of the program itself
    errors = [e for e in events if e["level"] == "error" and e["event"] != "update.failed"]
    lines += ["", f"## Errors: {len(errors)}", ""]
    lines += [f"- {e['time']} {e['message']}" for e in errors[-10:]] or ["None."]
    return "\n".join(lines) + "\n"


def history(data_dir: Path, image: str, days: int) -> str:
    """Returns everything that the log knows about one image, with each comparison."""

    # A name without a tag finds all tags
    wanted, with_tag = names.normal(image), ":" in image.rsplit("/", 1)[-1]
    lines = [f"# {image}: the last {days} day(s)", ""]
    for event in read(data_dir / "logs", days):
        name = str(event["data"].get("image", ""))
        fits = names.normal(name) == wanted
        if not name or not (
            fits or (not with_tag and names.repository(name) == names.repository(image))
        ):
            continue
        lines.append(f"- {event['time']} **{event['event']}** {event['message']}")
        if event["event"] == "update.compared":
            lines += _comparison(event["data"])
    if len(lines) == 2:
        lines.append("The log has nothing about this image.")
    return "\n".join(lines) + "\n"


# === Private Helpers ===


def _running(events: list[Event]) -> list[Event]:
    # What was new becomes what runs when it gets installed
    scans: dict[tuple[str, str], Event] = {}
    running: dict[str, tuple[str, str]] = {}
    for event in events:
        data = event["data"]
        if event["event"] == "image.scanned":
            place = (data["image"], data["image_id"])
            scans[place] = event
            if data["which"] == "running":
                running[data["image"]] = place
        elif event["event"] == "update.installed" and data.get("new_image_id"):
            running[data["image"]] = (data["image"], data["new_image_id"])
    return [scans[place] for place in running.values() if place in scans]


def _by_hand(events: list[Event]) -> list[str]:
    # The newest list, those with a new version first
    last = next((e for e in reversed(events) if e["event"] == "manual.listed"), None)
    apps = last["data"]["apps"] if last else []
    counts = {e["data"]["image_id"]: e["data"]["counts"] for e in events if "counts" in e["data"]}
    ready = sum(app["state"] == READY for app in apps)
    lines = ["", f"## Updated by hand: {len(apps)}, with a new version: {ready}", ""]
    for app in sorted(apps, key=lambda app: app["state"] != READY):
        mark = f"**{app['state']}**" if app["state"] == READY else app["state"]
        lines.append(
            f"- `{app['image']}` on {app['server']}: {mark}. By hand, because {app['why']}. "
            f"Vulnerabilities: {_counts(counts.get(app['image_id']))}"
        )
    return lines if apps else [*lines, "None."]


def _row(event: Event) -> str:
    # One line for each result
    data = event["data"]
    place = f" on {data['server']}" if data.get("server") else ""
    why = "; ".join(data.get("why") or []) or data.get("problem", "")
    end = f": {why}" if why else ""
    return f"- {event['time']} **{ENDS[event['event']]}** `{data.get('image', '')}`{place}{end}"


def _weight(counts: dict[str, int]) -> tuple[int, int, int]:
    # The worst image stands first
    return counts["malicious"], counts["exploited"], counts["critical"]


def _comparison(data: Event) -> list[str]:
    # What changed, in the order in which a person would ask
    change = data.get("change") or {}
    lines = [f"  - Against it: {text}" for text in data.get("against") or []]
    if not change:
        return [*lines, "  - The running version could not be compared"]
    before, now = _counts(data.get("counts_running")), _counts(data.get("counts_new"))
    lines += [
        f"  - Version: {change['version_before'] or '?'} to {change['version_after'] or '?'}, "
        f"built {change['created_before'][:19]} and {change['created_after'][:19]}",
        f"  - Starts: `{change['start_before']}`"
        + (f", now `{change['start_after']}`" if change["start_changed"] else ", as before"),
        f"  - Layers: {change['layers_same']} the same, {change['layers_removed']} gone, "
        f"{change['layers_added']} new",
        f"  - Vulnerabilities before: {before}. Now: {now}",
    ]
    return lines + [f"  - New step: `{step}`" for step in change["steps_added"][:15]]


def _counts(counts: dict[str, int] | None) -> str:
    # Only what is not zero
    if not counts:
        return "not known"
    return ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in counts.items() if v) or "none"
