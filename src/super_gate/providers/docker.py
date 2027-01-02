"""The adapter for plain Docker and Docker Compose. It talks to the Docker API itself."""


# === Imports ===

from __future__ import annotations

from super_gate.docker.client import Client
from super_gate.docker.replace import Replacer
from super_gate.docker.server import Container
from super_gate.providers.contract import Connection

# === Types ===

ADDRESS = "unix:///var/run/docker.sock"
KINDS = ("unix://", "tcp://", "http://", "https://")


class Docker:
    """Replaces a container by one with the same options, as Docker Compose would do."""

    def __init__(self, connection: Connection, _limit_s: int) -> None:
        """Opens nothing yet. The first call does."""

        # Docker has no keys and no environments
        self.api = Client(connection.address, verify=connection.verify_tls)
        self._replacer = Replacer(self.api)

    def deploy(self, _stack: str, containers: list[Container], image_ids: dict[str, str]) -> None:
        """Replaces the containers one after the other."""

        # The compose file is not needed, because every option stands in the old container
        self._replacer.replace(containers, image_ids)


# === Public API ===


def problems(connection: Connection) -> dict[str, str]:
    """Returns what is wrong with a connection, by the name of the field."""

    # A key for Docker means that the person wanted the other provider
    found = {}
    if not connection.address.startswith(KINDS):
        found["address"] = f"must begin with {', '.join(KINDS)}"
    if connection.key:
        found["key"] = "belongs to the provider portainer"
    if connection.endpoint:
        found["endpoint"] = "belongs to the provider portainer"
    return found
