"""The log: one JSON object per line, written for people, programs and AI agents."""


# === Imports ===

from __future__ import annotations

import datetime
import json
import sys
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

# === Types ===

LEVELS = ("info", "warning", "error")


class EventLog:
    """Writes each event to the output of the container and to one file per day."""

    def __init__(self, folder: Path, output: str = "text", keep_days: int = 180) -> None:
        """Prepares the folder of the log files."""

        # The file always holds JSON, the output can hold plain sentences
        self.folder = folder
        self._json_output = output == "json"
        self._keep_days = keep_days
        self._lock = threading.Lock()
        self._run = ""
        folder.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def run(self) -> Iterator[str]:
        """Gives all events inside the block the same run number."""

        # A run inside a run keeps the outer number
        outer = self._run
        self._run = outer or uuid.uuid4().hex[:8]
        try:
            yield self._run
        finally:
            self._run = outer

    def write(self, event: str, message: str, level: str = "info", **data: Any) -> None:
        """Writes one event. The message is a full sentence, the data has the details."""

        # One flat head that is the same for every event
        now = datetime.datetime.now().astimezone()
        row = {
            "time": now.isoformat(timespec="seconds"),
            "level": level,
            "event": event,
            "run": self._run,
            "message": message,
            "data": data,
        }
        line = json.dumps(row, ensure_ascii=False, default=str)

        # The file is the record. A full disk must not stop an update that already began
        with self._lock:
            try:
                with self._file(now.date()).open("a", encoding="utf-8") as file:
                    file.write(line + "\n")
            except OSError as exc:
                sys.stderr.write(f"The log file cannot be written: {exc}\n")
            text = line if self._json_output else f"{row['time']} {level.upper():7} {message}"
            sys.stdout.write(text + "\n")
            sys.stdout.flush()

    def forget_old(self) -> None:
        """Deletes log files that are older than the setting allows."""

        # The date stands in the name of the file
        oldest = self._file(datetime.date.today() - datetime.timedelta(days=self._keep_days))
        for path in self.folder.glob("events-*.jsonl"):
            if path.name < oldest.name:
                path.unlink(missing_ok=True)

    def _file(self, day: datetime.date) -> Path:
        # One file per day
        return self.folder / f"events-{day.isoformat()}.jsonl"


# === Public API ===


def read(folder: Path, days: int) -> Iterator[dict[str, Any]]:
    """Yields the events of the last days, oldest first. A damaged line is left out."""

    # Files sort by their date
    first = (datetime.date.today() - datetime.timedelta(days=days - 1)).isoformat()
    for path in sorted(folder.glob("events-*.jsonl")):
        if path.name < f"events-{first}.jsonl":
            continue
        with path.open(encoding="utf-8") as file:
            for line in file:
                try:
                    yield json.loads(line)
                except ValueError:
                    continue
