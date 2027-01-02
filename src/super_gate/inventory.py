"""The full list: every app, its rule, its state, its vulnerabilities and its last update."""


# === Imports ===

from __future__ import annotations

import datetime
import json
import time
from typing import Any

from super_gate import manual, names, policy
from super_gate.app import App
from super_gate.docker.client import DockerError
from super_gate.docker.server import Container
from super_gate.events import read
from super_gate.moves import place

# === Types ===

CURRENT, READY, BLOCKED, FAILED = "up to date", "waits for you", "blocked", "update failed"
FRESH, NEXT, UNKNOWN = "waiting", "comes at the next check", "not checked"
LATE = (FAILED, READY, BLOCKED)
HISTORY_DAYS = 90
Row = dict[str, Any]


# === Public API ===


def rows(app: App) -> tuple[list[Row], list[str]]:
    """Returns one entry for each running app, and the servers that did not answer."""

    # The log knows the last update of each app
    last, found, silent = _last_updates(app), [], []
    for name, server in app.servers.items():
        try:
            containers = server.containers()
        except (DockerError, KeyError, ValueError) as exc:
            silent.append(f"{name} did not answer: {exc}")
            continue
        for container in sorted(containers, key=lambda row: (row.stack, row.name)):
            rule, never = app.rule(container), manual.why_never(container)
            state, detail = _state(app, name, container, rule, never)
            counts, complete = _scanned(app, container.image_id)
            found.append(
                {
                    "server": name,
                    "app": container.name,
                    "stack": container.stack,
                    "image": names.normal(container.image),
                    "version": _version(app, container.image_id),
                    "digest": next(iter(container.digests), ""),
                    "image_id": container.image_id,
                    "mode": policy.OFF if never else rule.mode,
                    "why": never or rule.why,
                    "state": state,
                    "detail": detail,
                    "healthy": container.is_well,
                    "vulnerabilities": counts,
                    "scan_complete": complete,
                    "last_update": last.get((name, container.name)),
                }
            )
    return found, silent


def text(found: list[Row], silent: list[str]) -> str:
    """Returns the list in Markdown, for a person in a terminal."""

    # One part for each server
    lines: list[str] = []
    for server in dict.fromkeys(row["server"] for row in found):
        here = [row for row in found if row["server"] == server]
        lines += [f"# {len(here)} apps on {server}", "", _numbers(here), ""]

        # What needs a person stands first
        for row in sorted(here, key=lambda row: row["state"] not in LATE):
            stack = f" ({row['stack']})" if row["stack"] else ""
            state = f"**{row['state']}**" if row["state"] in LATE else row["state"]
            detail = f": {row['detail']}" if row["detail"] else ""
            sick = "" if row["healthy"] else " It is not healthy."
            lines += [
                f"- {row['app']}{stack}: {state}{detail}.{sick}",
                f"  - {_what(row)}",
                f"  - Rule: {row['mode']}, because: {row['why']}",
                f"  - Vulnerabilities: {_spoken(row)}. {_update(row)}",
            ]
        lines.append("")
    return "\n".join([*lines, *silent]).rstrip() + "\n"


def message(server: str, found: list[Row]) -> tuple[str, str]:
    """Returns title and text of the report that is sent at the times of REPORT_SCHEDULE."""

    # Short, because a phone shows it. The command gives the full list
    here = [row for row in found if row["server"] == server]
    lines = [_numbers(here)]
    for row in here:
        if row["state"] in LATE:
            lines.append(f"• {row['app']}: {row['state']}: {row['detail']}".rstrip(".: ") + ".")
    sick = [row["app"] for row in here if not row["healthy"]]
    if sick:
        lines.append(f"Not healthy: {', '.join(sick)}.")
    lines += ["", "Full list: super-gate report --apps"]
    return f"Report: {len(here)} apps on {server}", "\n".join(lines)


# === Private Helpers ===


def _state(
    app: App, server: str, container: Container, rule: policy.Rule, never: str
) -> tuple[str, str]:
    # Nobody asks for a new version of these
    newest = app.state.part("newest").get(names.normal(container.image), "")
    if never or rule.mode == policy.OFF or not newest:
        return UNKNOWN, "" if never or rule.mode == policy.OFF else "no check yet"
    if newest in container.digests:
        return CURRENT, ""

    # The gate remembers what it decided about exactly this version
    key = place(server, container)
    for part, word in (("failed", FAILED), ("blocked", BLOCKED)):
        row = app.state.part(part).get(key) or {}
        if row.get("digest") == newest:
            why = row.get("why") or ""
            return word, "; ".join(why) if isinstance(why, list) else str(why)
    if app.state.part("available").get(key) == newest:
        return READY, "the new version passed the gate"

    # The same question as in a check, but it must not begin the time
    first = app.state.part("first_seen").get(f"{names.normal(container.image)}@{newest}")
    ready_at = float(first or time.time()) + policy.min_age_s(app.settings, [container])
    if ready_at > time.time():
        return FRESH, f"until {datetime.datetime.fromtimestamp(ready_at):%Y-%m-%d %H:%M}"
    return NEXT, ""


def _last_updates(app: App) -> dict[tuple[str, str], Row]:
    # Later events replace earlier ones
    found: dict[tuple[str, str], Row] = {}
    for event in read(app.settings.data_dir / "logs", HISTORY_DAYS):
        if event["event"] in ("update.installed", "update.failed"):
            data = event["data"]
            result = event["event"].removeprefix("update.")
            for name in data.get("containers") or []:
                found[(data.get("server", ""), name)] = {"time": event["time"], "result": result}
    return found


def _version(app: App, image_id: str) -> str:
    # The maker writes it into a label of the image
    try:
        return str(app.contents.facts(image_id).get("version") or "")
    except (OSError, ValueError):
        return ""


def _scanned(app: App, image_id: str) -> tuple[dict[str, int] | None, bool]:
    # The newest report of this version, and whether every scanner answered
    try:
        report = json.loads(app.scanner.report_path(image_id).read_text(encoding="utf-8"))
        return dict(report["counts"]), bool(report.get("complete", True))
    except (OSError, ValueError, KeyError):
        return None, False


def _numbers(here: list[Row]) -> str:
    # One sentence, without what is zero
    states = [row["state"] for row in here]
    parts = [f"{states.count(state)} {state}" for state in dict.fromkeys(states)]
    return ", ".join(parts) + "."


def _what(row: Row) -> str:
    # The short digest is enough to find a version
    digest = row["digest"].removeprefix("sha256:")[:12]
    parts = [f"`{row['image']}`", f"version {row['version']}" if row["version"] else "", digest]
    return ", ".join(part for part in parts if part)


def _spoken(row: Row) -> str:
    # What nobody has to look at is left out
    counts = row["vulnerabilities"]
    if counts is None:
        return "not scanned yet"
    shown = ((v, k.replace("_", " ")) for k, v in counts.items() if v and k != "false_alarms")
    text = ", ".join(f"{v} {k}" for v, k in shown) or "none that count"
    return text if row["scan_complete"] else f"{text}, but a scanner gave no answer"


def _update(row: Row) -> str:
    # Only updates by this program stand in the log
    last = row["last_update"]
    if not last:
        return f"Not updated by Super Gate in the last {HISTORY_DAYS} days"
    return f"Last update: {last['time'][:16].replace('T', ' ')}, {last['result']}"
