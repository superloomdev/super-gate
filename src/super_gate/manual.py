"""Apps that a person updates by hand: why, and whether a new version waits."""


# === Imports ===

from __future__ import annotations

from typing import Any

from super_gate import builds_list, names
from super_gate.app import App
from super_gate.docker.server import Container
from super_gate.moves import place
from super_gate.policy import OFF, UPDATE

# === Types ===

CURRENT = "up to date"
READY = "a new version waits for you"
KEPT_OUT = "a new version was blocked"
FRESH = "a new version is too fresh"
UNKNOWN = "not checked"


# === Public API ===


def why_by_hand(app: App, container: Container) -> str:
    """Returns why Super Gate does not update a container, or an empty text."""

    # A rule of a person comes first, because it is the better explanation
    rule = app.rule(container)
    return rule.why if rule.mode != UPDATE else why_never(app, container)


def why_never(app: App, container: Container) -> str:
    """Returns why no rule could update a container, or an empty text."""

    # Without a registry or a tag that moves, there is no new version
    if names.is_pinned(container.image):
        return "its digest is fixed"
    if not container.digests and not _is_built_here(app, container):
        return "it was built on the server"
    return ""


def is_checked(app: App, container: Container) -> bool:
    """Says whether the registry is asked for a new version of a container."""

    # An image from this server has no registry, and a fixed digest never moves
    if not container.digests or names.is_pinned(container.image):
        return False
    if _is_built_here(app, container):
        return False
    return app.rule(container).mode != OFF


def rows(
    app: App, running: list[tuple[str, Container]], digests: dict[str, str]
) -> list[dict[str, Any]]:
    """Returns one entry for each image and server that a person updates by hand."""

    # Several containers of one image share an entry
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for server, container in running:
        why = why_by_hand(app, container)
        if not why:
            continue
        image = names.normal(container.image)
        entry = found.setdefault(
            (server, image),
            {
                "image": image,
                "server": server,
                "containers": [],
                "why": why,
                "state": _state(app, server, container, digests.get(image, "")),
                "image_id": container.image_id,
            },
        )
        entry["containers"].append(container.name)
    return [found[place] for place in sorted(found, key=lambda place: (place[1], place[0]))]


# === Private Helpers ===


def _is_built_here(app: App, container: Container) -> bool:
    # Images in builds.json are updated by building them again
    return names.repository(container.image) in builds_list.load(app.settings.builds_dir)


def _state(app: App, server: str, container: Container, newest: str) -> str:
    # No answer from the registry, or nobody asked
    if not newest:
        return UNKNOWN
    if newest in container.digests:
        return CURRENT

    # The gate has remembered its decision
    key = place(server, container)
    if key in app.state.part("available"):
        return READY
    return KEPT_OUT if key in app.state.part("blocked") else FRESH
