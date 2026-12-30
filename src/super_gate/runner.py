"""Starts the scanner programs. No other file starts a program."""


# === Imports ===

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Mapping
from dataclasses import dataclass

# === Types ===


class ToolError(RuntimeError):
    """A program did not give a usable answer."""


@dataclass(frozen=True)
class Result:
    """What a program answered."""

    code: int
    out: str
    err: str
    seconds: float


# === Public API ===


def run(command: list[str], timeout_s: int, env: Mapping[str, str] | None = None) -> Result:
    """Runs a program to its end. Raises ToolError when it is missing or takes too long."""

    # Keep the time, because the log says how long each tool took
    begin = time.monotonic()
    try:
        done = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_s,
            env={**os.environ, **(env or {})},
            check=False,
        )
    except FileNotFoundError as exc:
        raise ToolError(f"{command[0]} is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"{command[0]} did not finish in {timeout_s} seconds") from exc

    # The caller decides what the exit code means
    return Result(done.returncode, done.stdout, done.stderr, round(time.monotonic() - begin, 1))
