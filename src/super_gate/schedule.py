"""Runs the jobs at their times, and says that it is alive."""


# === Imports ===

from __future__ import annotations

import datetime
import json
import time
from collections.abc import Callable
from pathlib import Path

from super_gate.cron import Cron

# === Types ===

BEAT_S = 20
QUIET_LIMIT_S = 180
JOB_LIMIT_S = 6 * 3600


# === Public API ===


def next_time(now: datetime.datetime, lines: tuple[Cron, ...]) -> datetime.datetime | None:
    """Returns the next moment out of some lines of cron. None when there is no line."""

    # The earliest one wins
    moments = [line.after(now) for line in lines]
    return min((moment for moment in moments if moment is not None), default=None)


def forever(
    jobs: list[tuple[str, tuple[Cron, ...], Callable[[], None]]],
    beat_file: Path,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime.datetime] = datetime.datetime.now,
    rounds: int = 0,
) -> None:
    """Runs each job at its times, one job at a time. ``rounds`` ends the loop in tests."""

    # Plan all jobs once, then plan each again after its run
    plan = {name: next_time(now(), lines) for name, lines, _ in jobs}
    count = 0
    while not rounds or count < rounds:
        count += 1
        beat(beat_file, "")
        for name, lines, job in jobs:
            due = plan[name]
            if due is None or now() < due:
                continue
            beat(beat_file, name)
            job()
            plan[name] = next_time(now(), lines)
        sleep(BEAT_S)


def beat(path: Path, job: str) -> None:
    """Notes the time and the job that begins."""

    # The health check of the container reads this file
    path.write_text(json.dumps({"time": time.time(), "job": job}), encoding="utf-8")


def is_alive(path: Path) -> bool:
    """Says whether the loop still turns. A long job is fine, a stuck one is not."""

    # No file means that the program has not started yet
    try:
        row = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    limit = JOB_LIMIT_S if row["job"] else QUIET_LIMIT_S
    return bool(time.time() - float(row["time"]) < limit)
