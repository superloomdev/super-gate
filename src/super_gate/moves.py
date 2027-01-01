"""New versions of running images, and which of them belong together."""


# === Imports ===

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from super_gate import names
from super_gate.docker.server import Container
from super_gate.settings import Settings

# === Types ===

Team = tuple[str, str, str]


@dataclass
class Move:
    """One image in one stack that has a new version."""

    server: str
    stack: str
    image: str
    containers: list[Container]
    digest: str
    new_id: str = ""

    @property
    def key(self) -> str:
        """Returns the name of this place in the memory."""

        # Reports look for the same name
        return place(self.server, self.containers[0])

    @property
    def old_id(self) -> str:
        """Returns the version that runs now."""

        # All containers of a move run the same version
        return self.containers[0].image_id

    def facts(self) -> dict[str, Any]:
        """Returns the details that every event about this move has."""

        # The same names in every event make the log easy to search
        return {
            "image": self.image,
            "server": self.server,
            "stack": self.stack,
            "containers": [container.name for container in self.containers],
            "running_digest": next(iter(self.containers[0].digests), ""),
            "new_digest": self.digest,
            "running_image_id": self.old_id,
            "new_image_id": self.new_id,
        }


# === Public API ===


def place(server: str, container: Container) -> str:
    """Returns the name of an image in a stack on a server, as the memory has it."""

    # A stack can hold several images
    return f"{server}/{container.stack or container.name}/{names.normal(container.image)}"


def team(settings: Settings, server: str, container: Container) -> Team:
    """Returns what a container is updated together with. Equal teams belong together."""

    # A label names the group. Containers without a stack can have one too
    label = container.label("group")
    if label:
        return server, container.stack, f"label {label}"

    # Otherwise the setting, or the image alone
    image = names.normal(container.image)
    short = names.repository(image)
    listed = next(("+".join(group) for group in settings.groups if short in group), image)
    return server, container.stack or container.name, listed


def groups(settings: Settings, moves: list[Move]) -> list[list[Move]]:
    """Returns the moves, those that only work together in one list."""

    # Every container of a move has the same image in the same stack. A label on one is enough
    together: dict[Team, list[Move]] = {}
    for move in moves:
        teams = sorted(
            (team(settings, move.server, container) for container in move.containers),
            key=lambda row: not row[2].startswith("label "),
        )
        together.setdefault(teams[0], []).append(move)
    return list(together.values())
