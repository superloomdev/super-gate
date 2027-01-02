"""Old names of settings. They keep working until version 1.0."""


# === Imports ===

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

# === Types ===

_TIME = re.compile(r"([01]\d|2[0-3]):([0-5]\d)")


# === Public API ===


def update(env: Mapping[str, str]) -> tuple[dict[str, str], dict[str, str]]:
    """Returns the settings with their new names, and the old name of each that had one.

    ValueError says which old setting has a wrong value.
    """

    # A new name that is set wins over the old one
    found, used = dict(env), {}
    for old, (new, change) in RENAMED.items():
        if old not in env or new in env:
            continue
        try:
            found[new] = change(env[old].strip())
        except ValueError as exc:
            raise ValueError(f"{old} {exc}") from exc
        used[new] = old
    return found, used


def server(row: dict[str, Any]) -> dict[str, Any]:
    """Returns one entry of servers.json in the form of today."""

    # The name of the field said which provider it was
    found = dict(row)
    for old, provider in (("docker_host", "docker"), ("portainer_url", "portainer")):
        if old in found:
            found |= {"provider": provider, "address": found.pop(old)}
    if "token_file" in found:
        found["key_file"] = found.pop("token_file")
    return found


# === Private Helpers ===


def _same(text: str) -> str:
    # Only the name is new
    return text


def _unit(unit: str) -> Callable[[str], str]:
    # The unit stood in the old name, now it stands in the value
    def change(text: str) -> str:
        """Adds the unit to a whole number."""

        # The old form was a number alone
        if not text.isdigit():
            raise ValueError("must be a whole number")
        return f"{text}{unit}"

    # The table of old names calls it later
    return change


def _times(text: str) -> str:
    # 06:00,18:30 becomes one line of cron for each time
    if text.lower() == "never":
        return "off"
    found = [_TIME.fullmatch(part.strip()) for part in text.split(",") if part.strip()]
    if not found or None in found:
        raise ValueError("needs times such as 06:00,18:00, or the word never")
    return "; ".join(f"{int(time[2])} {int(time[1])} * * *" for time in found if time)


RENAMED: dict[str, tuple[str, Callable[[str], str]]] = {
    "DOCKER_HOST": ("PROVIDER_ADDRESS", _same),
    "CHECK_TIMES": ("CHECK_SCHEDULE", _times),
    "AUDIT_TIMES": ("AUDIT_SCHEDULE", _times),
    "CHECK_ON_START": ("RUN_ON_START", _same),
    "MIN_AGE_MINUTES": ("MIN_AGE", _unit("m")),
    "GROUPS": ("UPDATE_GROUPS", _same),
    "SCAN_TIMEOUT_S": ("SCAN_TIMEOUT", _unit("s")),
    "HEALTH_WAIT_S": ("HEALTH_TIMEOUT", _unit("s")),
    "STABLE_S": ("STABLE_PERIOD", _unit("s")),
    "KEEP_OLD_DAYS": ("KEEP_PREVIOUS", _unit("d")),
    "MIN_FREE_GB": ("MIN_FREE_SPACE", _unit("GB")),
    "LOG_KEEP_DAYS": ("LOG_RETENTION", _unit("d")),
    "NOTIFY_URL": ("NOTIFICATION_URL", _same),
    "NOTIFY_URL_FILE": ("NOTIFICATION_URL_FILE", _same),
    "NOTIFY_FORMAT": ("NOTIFICATION_TYPE", _same),
    "NOTIFY_TOKEN": ("NOTIFICATION_TOKEN", _same),
    "NOTIFY_TOKEN_FILE": ("NOTIFICATION_TOKEN_FILE", _same),
}
