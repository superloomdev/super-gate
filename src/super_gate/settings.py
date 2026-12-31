"""Settings: read once from the environment and from two optional files."""


# === Imports ===

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# === Types ===

SCANNERS = ("trivy", "grype", "osv")
FORMATS = ("apprise", "ntfy", "discord", "slack")
_TIME = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


class SettingsError(ValueError):
    """A setting has a value that cannot work. The text names the setting."""


@dataclass(frozen=True)
class ServerSettings:
    """One Docker server: a socket or address, or a Portainer environment."""

    name: str
    docker_host: str = ""
    portainer_url: str = ""
    endpoint: int = 0
    token: str = field(default="", repr=False)
    verify_tls: bool = True


@dataclass(frozen=True)
class Settings:
    """All settings of one run."""

    data_dir: Path
    servers: tuple[ServerSettings, ...]
    mode: str
    check_times: tuple[str, ...]
    audit_times: tuple[str, ...]
    check_on_start: bool
    scanners: tuple[str, ...]
    scan_timeout_s: int
    scan_workers: int
    health_wait_s: int
    stable_s: int
    min_age_minutes: int
    keep_old_days: int
    min_free_gb: int
    log_format: str
    log_keep_days: int
    exclude_images: tuple[str, ...]
    exclude_stacks: tuple[str, ...]
    notify_images: tuple[str, ...]
    groups: tuple[tuple[str, ...], ...]
    notify_url: str = field(repr=False)
    notify_format: str
    notify_token: str = field(repr=False)
    rules_file: Path
    builds_dir: Path

    def public(self) -> dict[str, Any]:
        """Returns the settings that may stand in a log. No token and no address with a key."""

        # Name each field, so that a new secret can never slip in
        return {
            "mode": self.mode,
            "servers": [server.name for server in self.servers],
            "check_times": list(self.check_times),
            "audit_times": list(self.audit_times),
            "scanners": list(self.scanners),
            "min_age_minutes": self.min_age_minutes,
            "keep_old_days": self.keep_old_days,
            "min_free_gb": self.min_free_gb,
            "exclude_images": list(self.exclude_images),
            "exclude_stacks": list(self.exclude_stacks),
            "notify_images": list(self.notify_images),
            "notifications": self.notify_format if self.notify_url else "off",
        }


# === Public API ===


def load(env: Mapping[str, str]) -> Settings:
    """Reads and checks all settings. SettingsError says what to change."""

    # Files first: they name the servers
    servers_file = Path(env.get("SERVERS_FILE", "/config/servers.json"))
    servers = _servers(servers_file) if servers_file.is_file() else (_local(env),)

    # Everything else has a value that works without a setting
    return Settings(
        data_dir=Path(env.get("DATA_DIR", "/data")),
        servers=servers,
        mode=_choice(env, "MODE", "update", ("update", "notify")),
        check_times=_times(env, "CHECK_TIMES", "00:00,06:00,12:00,18:00"),
        audit_times=_times(env, "AUDIT_TIMES", "03:00"),
        check_on_start=_choice(env, "CHECK_ON_START", "no", ("yes", "no")) == "yes",
        scanners=_scanners(env),
        scan_timeout_s=_number(env, "SCAN_TIMEOUT_S", 300),
        scan_workers=_number(env, "SCAN_WORKERS", 4),
        health_wait_s=_number(env, "HEALTH_WAIT_S", 900),
        stable_s=_number(env, "STABLE_S", 30),
        min_age_minutes=_number(env, "MIN_AGE_MINUTES", 1440, least=0),
        keep_old_days=_number(env, "KEEP_OLD_DAYS", 3, least=0),
        min_free_gb=_number(env, "MIN_FREE_GB", 5, least=0),
        log_format=_choice(env, "LOG_FORMAT", "text", ("text", "json")),
        log_keep_days=_number(env, "LOG_KEEP_DAYS", 180),
        exclude_images=_list(env, "EXCLUDE_IMAGES"),
        exclude_stacks=_list(env, "EXCLUDE_STACKS"),
        notify_images=_list(env, "NOTIFY_IMAGES"),
        groups=_groups(env),
        notify_url=_secret(env, "NOTIFY_URL"),
        notify_format=_choice(env, "NOTIFY_FORMAT", "apprise", FORMATS),
        notify_token=_secret(env, "NOTIFY_TOKEN"),
        rules_file=Path(env.get("RULES_FILE", "/config/rules.json")),
        builds_dir=Path(env.get("BUILDS_DIR", "/builds")),
    )


# === Private Helpers ===


def _local(env: Mapping[str, str]) -> ServerSettings:
    # The server whose Docker socket is mounted
    host = env.get("DOCKER_HOST", "unix:///var/run/docker.sock")
    if not host.startswith(("unix://", "tcp://", "http://", "https://")):
        raise SettingsError("DOCKER_HOST must begin with unix://, tcp://, http:// or https://")
    return ServerSettings(name=env.get("SERVER_NAME", "local"), docker_host=host)


def _servers(path: Path) -> tuple[ServerSettings, ...]:
    # Read the list of servers
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
        servers = tuple(_server(row, path) for row in rows)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise SettingsError(f"{path} cannot be read: {exc}") from exc

    # Two servers with one name could not be told apart in the logs
    if not servers or len({server.name for server in servers}) != len(servers):
        raise SettingsError(f"{path} needs at least one server, and each name only once")
    return servers


def _server(row: dict[str, Any], path: Path) -> ServerSettings:
    # A Docker address needs nothing else
    if row.get("docker_host"):
        return ServerSettings(name=row["name"], docker_host=row["docker_host"])

    # The token of Portainer stands in a file of its own
    token = Path(row["token_file"]).read_text(encoding="utf-8").strip()
    if not token:
        raise SettingsError(f"{path}: the token file of {row['name']} is empty")
    return ServerSettings(
        name=row["name"],
        portainer_url=row["portainer_url"].rstrip("/"),
        endpoint=int(row["endpoint"]),
        token=token,
        verify_tls=bool(row.get("verify_tls", True)),
    )


def _secret(env: Mapping[str, str], name: str) -> str:
    # A file wins over the plain setting, because other apps can read plain settings
    if env.get(f"{name}_FILE"):
        try:
            return Path(env[f"{name}_FILE"]).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SettingsError(f"{name}_FILE cannot be read: {exc}") from exc
    return env.get(name, "")


def _choice(env: Mapping[str, str], name: str, default: str, allowed: tuple[str, ...]) -> str:
    # One of a few words
    value = env.get(name, default).strip().lower()
    if value not in allowed:
        raise SettingsError(f"{name} must be one of: {', '.join(allowed)}")
    return value


def _number(env: Mapping[str, str], name: str, default: int, least: int = 1) -> int:
    # A whole number that is not too small
    text = env.get(name, str(default)).strip()
    if not text.isdigit() or int(text) < least:
        raise SettingsError(f"{name} must be a whole number of at least {least}")
    return int(text)


def _list(env: Mapping[str, str], name: str) -> tuple[str, ...]:
    # Values with a comma between them
    return tuple(part.strip() for part in env.get(name, "").split(",") if part.strip())


def _times(env: Mapping[str, str], name: str, default: str) -> tuple[str, ...]:
    # Times of the day, sorted. The word "never" switches the job off
    text = env.get(name, default)
    if text.strip().lower() == "never":
        return ()
    times = _list({name: text}, name)
    if not times or not all(_TIME.match(time) for time in times):
        raise SettingsError(f"{name} needs times such as 06:00,18:00, or the word never")
    return tuple(sorted(set(times)))


def _scanners(env: Mapping[str, str]) -> tuple[str, ...]:
    # Trivy reads the image, so it cannot be left out
    chosen = _list(env, "SCANNERS") or SCANNERS
    if "trivy" not in chosen or not set(chosen) <= set(SCANNERS):
        raise SettingsError(f"SCANNERS needs trivy and may add: {', '.join(SCANNERS[1:])}")
    return chosen


def _groups(env: Mapping[str, str]) -> tuple[tuple[str, ...], ...]:
    # "team/app+team/worker,other/a+other/b"
    groups = tuple(tuple(part.strip() for part in row.split("+")) for row in _list(env, "GROUPS"))
    if any(len(group) < 2 for group in groups):
        raise SettingsError("GROUPS needs two or more images with a + between them")
    return groups
