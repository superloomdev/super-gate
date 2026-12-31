"""The parts that every job uses, built in one place."""


# === Imports ===

from __future__ import annotations

import math
import os
import time
from collections.abc import Callable
from dataclasses import dataclass

from super_gate import registry
from super_gate.docker.client import docker_api, portainer_api
from super_gate.docker.deploy import Deployer, Portainer, Recreate
from super_gate.docker.server import Container, Server
from super_gate.events import EventLog
from super_gate.notify import Notifier
from super_gate.scan.contents import Contents
from super_gate.scan.rules import Rules
from super_gate.scan.scanner import Scanner
from super_gate.settings import Settings
from super_gate.state import State

# === Types ===

OWN_NAME = "super-gate"


@dataclass
class App:
    """Everything that a job needs. Tests put their own parts in."""

    settings: Settings
    log: EventLog
    state: State
    notifier: Notifier
    contents: Contents
    scanner: Scanner
    servers: dict[str, Server]
    deployers: dict[str, Deployer]
    digest: Callable[[str], str] = registry.digest
    own_id: str = ""

    def is_own(self, container: Container) -> bool:
        """Says whether this is the container of this program. It cannot replace itself."""

        # Docker gives a container its short id as the host name
        name = container.image.split("@")[0].rsplit("/", 1)[-1].split(":")[0]
        return name == OWN_NAME or (self.own_id != "" and container.id.startswith(self.own_id))

    def minutes_to_wait(self, image: str, digest: str) -> int:
        """Returns how long a new version must still wait. Notes when it was first seen."""

        # Many compromised releases are found within a day, so waiting is a protection
        seen = self.state.part("first_seen")
        first = float(seen.setdefault(f"{image}@{digest}", time.time()))
        left_s = self.settings.min_age_minutes * 60 - (time.time() - first)
        return max(0, math.ceil(left_s / 60))


# === Public API ===


def build(settings: Settings) -> App:
    """Builds all parts from the settings."""

    # The log comes first, because the other parts write to it
    log = EventLog(settings.data_dir / "logs", settings.log_format, settings.log_keep_days)
    contents = Contents(settings)
    servers: dict[str, Server] = {}
    deployers: dict[str, Deployer] = {}

    # Portainer keeps the stacks, so it deploys them. Otherwise the container is replaced
    for row in settings.servers:
        server = Server(row.name, docker_api(row))
        servers[row.name] = server
        if row.portainer_url:
            limit = settings.health_wait_s
            deployers[row.name] = Portainer(server, portainer_api(row), row.endpoint, limit)
        else:
            deployers[row.name] = Recreate(server)
    return App(
        settings=settings,
        log=log,
        state=State(settings.data_dir / "state.json"),
        notifier=Notifier(settings.notify_url, settings.notify_format, settings.notify_token, log),
        contents=contents,
        scanner=Scanner(settings, contents, Rules(settings.rules_file)),
        servers=servers,
        deployers=deployers,
        own_id=os.uname().nodename if len(os.uname().nodename) == 12 else "",
    )
