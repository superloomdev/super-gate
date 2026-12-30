"""Apps that a person updates by hand: why, and whether a new version waits."""


# === Imports ===

from __future__ import annotations

from typing import Any

from super_gate import builds_list, names
from super_gate.app import App
from super_gate.docker.server import Container

# === Types ===

CURRENT = "up to date"
READY = "a new version waits for you"
KEPT_OUT = "a new version was blocked"
FRESH = "a new version is too fresh"
UNKNOWN = "not checked"


# === Public API ===


def why_by_hand(app: App, container: Container) -> str:
    """Returns why Super Gate does not update a container, or an empty text."""

    # The setting comes first, because it is the most exact word of a person
    settings, image = app.settings, container.image
    if names.matches(image, settings.notify_images):
        return "you chose it in NOTIFY_IMAGES"
    if names.matches(image, settings.exclude_images):
        return "EXCLUDE_IMAGES takes it out"
    if container.stack in settings.exclude_stacks:
        return "EXCLUDE_STACKS takes it out"
    if app.is_own(container):
        return "Super Gate cannot replace itself"
    if container.is_off:
        return "a label switches updates off"
    if container.is_notify_only:
        return "a label asks for a message only"
    if names.is_pinned(image):
        return "its digest is fixed"
    if not container.digests and not _is_built_here(app, container):
        return "it was built on the server"
    return ""


def is_checked(app: App, container: Container) -> bool:
    """Says whether the registry is asked for a new version of a container."""

    # An image from this server has no registry, and a fixed digest never moves
    if not container.digests or names.is_pinned(container.image):
        return False

    # A person who wants a message gets it, also when a label switches updates off
    settings = app.settings
    if names.matches(container.image, settings.notify_images):
        return True
    return not (
        container.is_off
        or container.stack in settings.exclude_stacks
        or names.matches(container.image, settings.exclude_images)
    )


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
    key = f"{server}/{container.stack or container.name}/{names.normal(container.image)}"
    if key in app.state.part("available"):
        return READY
    return KEPT_OUT if key in app.state.part("blocked") else FRESH
