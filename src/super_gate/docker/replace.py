"""Replaces a container by one with the same options and a new image, as Watchtower does."""


# === Imports ===

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from super_gate.docker.client import Api, DockerError
from super_gate.docker.server import Container, Server

# === Types ===

COMPOSE_IMAGE = "com.docker.compose.image"


class Replacer:
    """Every provider uses it for a container that stands alone."""

    def __init__(self, api: Api) -> None:
        """Works on the server behind this API."""

        # It needs nothing else, so it does not know which provider it works for
        self._server = Server("", api)

    def replace(self, containers: list[Container], image_ids: dict[str, str]) -> None:
        """Replaces the containers one after the other."""

        # A container that lends its network to others would leave them without one
        lent = {c.network_mode.removeprefix("container:") for c in self._server.containers()}
        for container in containers:
            if container.id in lent:
                raise DockerError(
                    f"{container.name} shares its network with other containers. "
                    "Update it by hand together with them"
                )

        # Now each container can be replaced on its own
        for container in containers:
            self._replace(container, image_ids[container.name])

    def _replace(self, container: Container, image_id: str) -> None:
        # Read everything before the first change
        api = self._server.api
        old = json.loads(api.call("GET", f"/containers/{container.id}/json"))
        if (old.get("HostConfig") or {}).get("AutoRemove"):
            raise DockerError(f"{container.name} deletes itself when it stops (--rm)")
        body = new_container(old, self._server.image(old["Image"]), container.image)
        body["Labels"] |= self._compose_label(old, image_id)

        # The old container keeps its data and gets another name until the new one runs
        parked = f"{container.name}-before-update"
        api.call("POST", f"/containers/{container.id}/stop?t=30", timeout_s=120)
        api.call("POST", f"/containers/{container.id}/rename?name={quote(parked)}")
        new_id = ""
        try:
            answer = api.call("POST", f"/containers/create?name={quote(container.name)}", body)
            new_id = json.loads(answer)["Id"]
            api.call("POST", f"/containers/{new_id}/start", timeout_s=120)
        except DockerError:
            self._put_back(container, new_id)
            raise

        # The new one runs, so the old one can go. Its volumes stay
        api.call("DELETE", f"/containers/{container.id}?force=1", timeout_s=120)

    def _compose_label(self, old: dict[str, Any], image_id: str) -> dict[str, str]:
        # Docker Compose compares this label at its next start, and makes the container again when
        # it is another one. Some versions write the id of the image, others the digest of the
        # part for this processor. So write the same kind as before
        before = ((old["Config"].get("Labels") or {}).get(COMPOSE_IMAGE)) or ""
        part = old.get("ImageManifestDescriptor") or {}
        if not before:
            return {}
        if before == old["Image"] or not part:
            return {COMPOSE_IMAGE: image_id}
        return {COMPOSE_IMAGE: self._server.part(image_id, part.get("platform") or {}) or image_id}

    def _put_back(self, container: Container, new_id: str) -> None:
        # The new container never started, so no data was changed
        api = self._server.api
        if new_id:
            api.call("DELETE", f"/containers/{new_id}?force=1")
        api.call("POST", f"/containers/{container.id}/rename?name={quote(container.name)}")
        api.call("POST", f"/containers/{container.id}/start", timeout_s=120)


# === Public API ===


def new_container(old: dict[str, Any], old_image: dict[str, Any], image: str) -> dict[str, Any]:
    """Builds the order for the new container from the old one.

    Docker mixes the options of the person with the defaults of the image.
    What equals a default of the old image is left out, so that the new image
    can bring its own.
    """

    # Start with the options, without what belongs to the old container alone
    config = dict(old["Config"])
    defaults = old_image.get("Config") or {}
    if config.get("Hostname") == old["Id"][:12]:
        config.pop("Hostname")
    config.pop("MacAddress", None)

    # Single values: a value like the old default was not chosen by a person
    same_start = config.get("Entrypoint") == defaults.get("Entrypoint")
    if same_start and config.get("Cmd") == defaults.get("Cmd"):
        config.pop("Cmd", None)
    for key in ("Entrypoint", "User", "WorkingDir", "StopSignal", "Healthcheck", "Shell"):
        if config.get(key) == defaults.get(key):
            config.pop(key, None)

    # Lists and tables: take out the entries of the old image
    base_env = defaults.get("Env") or []
    config["Env"] = [row for row in config.get("Env") or [] if row not in base_env]
    for key in ("Labels", "ExposedPorts", "Volumes"):
        base = defaults.get(key) or {}
        mine = config.get(key) or {}
        config[key] = {k: v for k, v in mine.items() if k not in base or base[k] != v}

    # Volumes without a name would be lost, so name them now
    host = dict(old["HostConfig"])
    host["Binds"] = [*(host.get("Binds") or []), *_nameless_volumes(old)]
    if host.get("Mounts"):
        host["Mounts"] = [_with_name(row, old) for row in host["Mounts"]]
    body = {**config, "Image": image, "HostConfig": host}

    # Networks. A container in the network of the host or of another one has none
    mode = str(host.get("NetworkMode", ""))
    if mode not in ("host", "none") and not mode.startswith("container:"):
        body["NetworkingConfig"] = {"EndpointsConfig": _networks(old)}
    return body


# === Private Helpers ===


def _nameless_volumes(old: dict[str, Any]) -> list[str]:
    # Places that the options already name
    host = old["HostConfig"]
    named = {row.split(":")[1] for row in host.get("Binds") or [] if ":" in row}
    named |= {row.get("Target", "") for row in host.get("Mounts") or []}

    # The rest was made by the image or without a name
    return [
        f"{row['Name']}:{row['Destination']}"
        for row in old.get("Mounts") or []
        if row.get("Type") == "volume" and row["Destination"] not in named
    ]


def _with_name(row: dict[str, Any], old: dict[str, Any]) -> dict[str, Any]:
    # Docker Compose asks for a volume without a name in this form. The container knows which one
    # it got
    if row.get("Type") != "volume" or row.get("Source"):
        return row
    found = (m for m in old.get("Mounts") or [] if m.get("Destination") == row.get("Target"))
    name = next((m.get("Name") for m in found), None)
    return {**row, "Source": name} if name else row


def _networks(old: dict[str, Any]) -> dict[str, Any]:
    # Keep fixed addresses, other names and the order of the networks
    kept: dict[str, Any] = {}
    for name, row in (old["NetworkSettings"].get("Networks") or {}).items():
        aliases = [a for a in row.get("Aliases") or [] if a != old["Id"][:12]]
        chosen = {
            "Aliases": aliases or None,
            "IPAMConfig": row.get("IPAMConfig"),
            "Links": row.get("Links"),
            "DriverOpts": row.get("DriverOpts"),
            "GwPriority": row.get("GwPriority"),
        }
        kept[name] = {key: value for key, value in chosen.items() if value}
    return kept
