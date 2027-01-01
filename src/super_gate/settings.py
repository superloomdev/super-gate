"""Settings: read once from the environment and from two optional files."""


# === Imports ===

from __future__ import annotations

import json
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from super_gate import cron, renamed, values

# === Types ===

SCANNERS = ("trivy", "grype", "osv")
FORMATS = ("apprise", "ntfy", "discord", "slack")
MODES = ("update", "notify")
DAY_S = 86400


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
    check_schedule: tuple[cron.Cron, ...]
    audit_schedule: tuple[cron.Cron, ...]
    report_schedule: tuple[cron.Cron, ...]
    run_on_start: bool
    scanners: tuple[str, ...]
    scan_timeout_s: int
    scan_workers: int
    health_timeout_s: int
    stable_s: int
    min_age_s: int
    keep_previous_s: int
    min_free_bytes: int
    log_format: str
    log_keep_days: int
    label_enable: bool
    exclude_images: tuple[str, ...]
    exclude_stacks: tuple[str, ...]
    notify_images: tuple[str, ...]
    update_images: tuple[str, ...]
    groups: tuple[tuple[str, ...], ...]
    notification_url: str = field(repr=False)
    notification_type: str
    notification_token: str = field(repr=False)
    rules_file: Path
    builds_dir: Path
    old_names: dict[str, str]

    def public(self) -> dict[str, Any]:
        """Returns the settings that may stand in a log. No token and no address with a key."""

        # Name each field, so that a new secret can never slip in
        return {
            "mode": self.mode,
            "servers": [server.name for server in self.servers],
            "check_schedule": [line.text for line in self.check_schedule],
            "audit_schedule": [line.text for line in self.audit_schedule],
            "report_schedule": [line.text for line in self.report_schedule],
            "scanners": list(self.scanners),
            "min_age_s": self.min_age_s,
            "keep_previous_s": self.keep_previous_s,
            "min_free_bytes": self.min_free_bytes,
            "label_enable": self.label_enable,
            "exclude_images": list(self.exclude_images),
            "exclude_stacks": list(self.exclude_stacks),
            "notify_images": list(self.notify_images),
            "update_images": list(self.update_images),
            "notifications": self.notification_type if self.notification_url else "off",
        }


# === Public API ===


def load(given: Mapping[str, str]) -> Settings:
    """Reads and checks all settings. SettingsError says what to change."""

    # Settings with an old name come first. Every problem is told with the name that was used
    try:
        env, old_names = renamed.update(given)
    except ValueError as exc:
        raise SettingsError(str(exc)) from exc
    try:
        return _load(env, old_names)
    except _ValueError as exc:
        raise SettingsError(f"{old_names.get(exc.name, exc.name)} {exc.problem}") from exc


# === Private Helpers ===


class _ValueError(ValueError):
    # One setting and its problem
    def __init__(self, name: str, problem: str) -> None:
        # The name can change to the old one before a person sees it
        super().__init__(f"{name} {problem}")
        self.name, self.problem = name, problem


def _load(env: Mapping[str, str], old_names: dict[str, str]) -> Settings:
    # Everything has a value that works without a setting
    return Settings(
        data_dir=Path(env.get("DATA_DIR", "/data")),
        servers=_connections(env),
        mode=_choice(env, "MODE", "update", MODES),
        check_schedule=_schedule(env, "CHECK_SCHEDULE", "0 */6 * * *"),
        audit_schedule=_schedule(env, "AUDIT_SCHEDULE", "0 3 * * *"),
        report_schedule=_schedule(env, "REPORT_SCHEDULE", "off"),
        run_on_start=_read(env, "RUN_ON_START", "false", values.truth),
        scanners=_scanners(env),
        scan_timeout_s=_read(env, "SCAN_TIMEOUT", "5m", _above_zero(values.seconds)),
        scan_workers=_read(env, "SCAN_WORKERS", "4", _above_zero(_whole)),
        health_timeout_s=_read(env, "HEALTH_TIMEOUT", "15m", _above_zero(values.seconds)),
        stable_s=_read(env, "STABLE_PERIOD", "30s", _above_zero(values.seconds)),
        min_age_s=_read(env, "MIN_AGE", "24h", values.seconds),
        keep_previous_s=_read(env, "KEEP_PREVIOUS", "3d", values.seconds),
        min_free_bytes=_read(env, "MIN_FREE_SPACE", "5GB", values.size),
        log_format=_choice(env, "LOG_FORMAT", "text", ("text", "json")),
        log_keep_days=math.ceil(_read(env, "LOG_RETENTION", "180d", values.seconds) / DAY_S) or 1,
        label_enable=_read(env, "LABEL_ENABLE", "false", values.truth),
        exclude_images=_list(env, "EXCLUDE_IMAGES"),
        exclude_stacks=_list(env, "EXCLUDE_STACKS"),
        notify_images=_list(env, "NOTIFY_IMAGES"),
        update_images=_list(env, "UPDATE_IMAGES"),
        groups=_groups(env),
        notification_url=_secret(env, "NOTIFICATION_URL"),
        notification_type=_choice(env, "NOTIFICATION_TYPE", "apprise", FORMATS),
        notification_token=_secret(env, "NOTIFICATION_TOKEN"),
        rules_file=Path(env.get("RULES_FILE", "/config/rules.json")),
        builds_dir=Path(env.get("BUILDS_DIR", "/builds")),
        old_names=old_names,
    )


def _connections(env: Mapping[str, str]) -> tuple[ServerSettings, ...]:
    # A file with several servers, one Portainer, or Docker itself
    path = Path(env.get("SERVERS_FILE", "/config/servers.json"))
    portainer = env.get("PORTAINER_URL", "").strip().rstrip("/")
    if path.is_file():
        if portainer:
            raise SettingsError(f"PORTAINER_URL and {path} are both set. Use one of them")
        return _servers(path)
    return (_portainer(env, portainer) if portainer else _local(env),)


def _portainer(env: Mapping[str, str], url: str) -> ServerSettings:
    # The Portainer of this server
    if not url.startswith(("http://", "https://")):
        raise SettingsError("PORTAINER_URL must begin with http:// or https://")
    token = _secret(env, "PORTAINER_TOKEN")
    if not token:
        raise SettingsError("PORTAINER_TOKEN or PORTAINER_TOKEN_FILE must hold the access token")
    return ServerSettings(
        name=env.get("SERVER_NAME", "local"),
        portainer_url=url,
        endpoint=_read(env, "PORTAINER_ENDPOINT_ID", "", _above_zero(_whole)),
        token=token,
        verify_tls=_read(env, "PORTAINER_TLS_VERIFY", "true", values.truth),
    )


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
            raise _ValueError(f"{name}_FILE", f"cannot be read: {exc}") from exc
    return env.get(name, "")


def _choice(env: Mapping[str, str], name: str, default: str, allowed: tuple[str, ...]) -> str:
    # One of a few words
    value = env.get(name, default).strip().lower()
    if value not in allowed:
        raise _ValueError(name, f"must be one of: {', '.join(allowed)}")
    return value


def _read[Value](
    env: Mapping[str, str], name: str, default: str, parse: Callable[[str], Value]
) -> Value:
    # The reader says what is wrong, this adds the name of the setting
    try:
        return parse(env.get(name, default))
    except ValueError as exc:
        raise _ValueError(name, str(exc)) from exc


def _whole(text: str) -> int:
    # A number without a unit
    if not text.strip().isdigit():
        raise ValueError("must be a whole number")
    return int(text)


def _above_zero(parse: Callable[[str], int]) -> Callable[[str], int]:
    # Zero would switch off something that cannot be switched off
    def check(text: str) -> int:
        """Reads a value and refuses zero."""

        # The reader has its own rules
        found = parse(text)
        if found < 1:
            raise ValueError("must be more than zero")
        return found

    # Used in the place of the reader
    return check


def _list(env: Mapping[str, str], name: str) -> tuple[str, ...]:
    # Values with a comma between them
    return tuple(part.strip() for part in env.get(name, "").split(",") if part.strip())


def _schedule(env: Mapping[str, str], name: str, default: str) -> tuple[cron.Cron, ...]:
    # One line of cron, or several with a semicolon between them. The word "off" stops the job
    text = env.get(name, default).strip()
    if text.lower() == "off":
        return ()
    try:
        return tuple(cron.parse(line) for line in text.split(";"))
    except ValueError as exc:
        raise _ValueError(name, str(exc)) from exc


def _scanners(env: Mapping[str, str]) -> tuple[str, ...]:
    # Trivy reads the image, so it cannot be left out
    chosen = _list(env, "SCANNERS") or SCANNERS
    if "trivy" not in chosen or not set(chosen) <= set(SCANNERS):
        raise SettingsError(f"SCANNERS needs trivy and may add: {', '.join(SCANNERS[1:])}")
    return chosen


def _groups(env: Mapping[str, str]) -> tuple[tuple[str, ...], ...]:
    # "team/app+team/worker,other/a+other/b"
    rows = _list(env, "UPDATE_GROUPS")
    groups = tuple(tuple(part.strip() for part in row.split("+")) for row in rows)
    if any(len(group) < 2 for group in groups):
        raise _ValueError("UPDATE_GROUPS", "needs two or more images with a + between them")
    return groups
