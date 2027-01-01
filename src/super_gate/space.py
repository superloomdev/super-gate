"""Free space on the disks, so that a download never fills a server."""


# === Imports ===

from __future__ import annotations

import shutil
import time
from itertools import chain

from super_gate.app import App
from super_gate.docker.client import DockerError
from super_gate.docker.server import Container, Server
from super_gate.policy import UPDATE

# === Types ===

GB = 1_000_000_000


# === Public API ===


def missing(app: App, name: str, containers: list[Container]) -> str:
    """Says why new versions of these containers have no room. An empty text means enough."""

    # A new version is about as large as the running one
    reserve = app.settings.min_free_bytes
    if not reserve:
        return ""
    server = app.servers[name]
    sizes = [int(server.image(i).get("Size") or 0) for i in {c.image_id for c in containers}]

    # The server keeps all new versions, the scan needs a copy of one at a time. A server that only
    # tells downloads nothing, and the question would run a command there
    free = _free_on(server, containers) if app.settings.mode == UPDATE else None
    if free is not None and free < sum(sizes) + reserve:
        return f"{name} has {_gb(free)} free, and {_gb(sum(sizes) + reserve)} are needed"
    here = shutil.disk_usage(app.settings.data_dir).free
    if here < max(sizes) + reserve:
        return f"the data folder has {_gb(here)} free, and {_gb(max(sizes) + reserve)} are needed"
    return ""


def delete_old_versions(app: App) -> int:
    """Deletes the versions that were replaced some days ago. Returns the number of errors."""

    # The memory knows when each of them was replaced
    previous, errors = app.state.part("previous"), 0
    limit_s = app.settings.keep_previous_s
    for key, row in list(previous.items()):
        name, image_id = key.split("|", 1)
        if time.time() - float(row["since"]) < limit_s or name not in app.servers:
            continue
        image, facts = row["image"], {"image_id": image_id, "server": name}
        try:
            gone = app.servers[name].remove_image(image_id)
        except DockerError as exc:
            errors += 1
            text = f"An old {image} stays: {exc}"
            app.log.write(
                "image.not_deleted", text, "error", image=image, **facts, problem=str(exc)
            )
            continue
        previous.pop(key)
        text = f"Deleted the old version of {image} on {name}"
        if not gone:
            text = f"The old version of {image} on {name} is still used and stays"
        app.log.write("image.deleted", text, image=image, **facts)
    return errors


# === Private Helpers ===


def _free_on(server: Server, containers: list[Container]) -> int | None:
    # The root folder of a container lies on the disk where Docker keeps its images. A small image
    # has no df, then any other container of the server can answer
    for container in chain(containers, server.containers()):
        try:
            rows = server.ask(container.id, ["df", "-Pk", "/"]).strip().splitlines()
            return int(rows[-1].split()[3]) * 1024
        except (DockerError, KeyError, ValueError, IndexError):
            continue
    return None


def _gb(size: float) -> str:
    # One digit is enough for a person
    return f"{size / GB:.1f} GB"
