"""What the rest of the program needs from a provider. Every adapter gives exactly this."""


# === Imports ===

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from super_gate.docker.client import Api
from super_gate.docker.server import Container

# === Types ===


@dataclass(frozen=True)
class Connection:
    """The way to one Docker server, as the operator wrote it."""

    name: str
    provider: str = "docker"
    address: str = ""
    key: str = field(default="", repr=False)
    endpoint: int = 0
    verify_tls: bool = True


class Provider(Protocol):
    """One way to reach a Docker server and to start new versions on it."""

    @property
    def api(self) -> Api:
        """The Docker API of the server, whatever the way to it."""
        ...

    def deploy(self, stack: str, containers: list[Container], image_ids: dict[str, str], /) -> None:
        """Starts the containers again with the images that their tags name now.

        The images are on the server already, and nothing may be downloaded.
        Raises DockerError when it did not work.
        """
        ...
