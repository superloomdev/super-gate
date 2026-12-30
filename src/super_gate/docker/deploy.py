"""Puts a downloaded version to work: a new stack deployment, or a new container."""


# === Imports ===

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import quote

from super_gate.docker.client import Api, DockerError
from super_gate.docker.server import Container, Server

# === Types ===

_DONE, _WORKING, _FAILED = 1, 3, 4


class Deployer(Protocol):
    """One way to start the new version."""

    def deploy(self, stack: str, containers: list[Container], image_ids: dict[str, str]) -> None:
        """Starts the containers again with the images that their tags name now."""
        ...


class Recreate:
    """Replaces a container by one with the same options, as Watchtower does."""

    def __init__(self, server: Server) -> None:
        """Works on one server."""

        # All calls go to this server
        self._server = server

    def deploy(self, stack: str, containers: list[Container], image_ids: dict[str, str]) -> None:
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
        body = new_container(old, self._server.image(old["Image"]), container.image, image_id)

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

    def _put_back(self, container: Container, new_id: str) -> None:
        # The new container never started, so no data was changed
        api = self._server.api
        if new_id:
            api.call("DELETE", f"/containers/{new_id}?force=1")
        api.call("POST", f"/containers/{container.id}/rename?name={quote(container.name)}")
        api.call("POST", f"/containers/{container.id}/start", timeout_s=120)


class Portainer:
    """Deploys the stack again with its own file, so that the stack stays the truth."""

    def __init__(
        self,
        server: Server,
        portainer: Api,
        endpoint: int,
        limit_s: int,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Works on one environment of one Portainer."""

        # A container without a stack is replaced directly
        self._portainer = portainer
        self._endpoint = endpoint
        self._limit_s = limit_s
        self._sleep = sleep
        self._clock = clock
        self._recreate = Recreate(server)

    def deploy(self, stack: str, containers: list[Container], image_ids: dict[str, str]) -> None:
        """Deploys the stack. Nothing is downloaded, because the images are already there."""

        # A stack that Portainer does not know was started in another way
        number = self._find(stack)
        if number is None:
            self._recreate.deploy(stack, containers, image_ids)
            return

        # Wait for a deployment that somebody else began
        end = self._clock() + self._limit_s
        before = self._wait(number, end, after=-1)
        file = self._json("GET", f"/stacks/{number}/file")["StackFileContent"]

        # The same file and the same variables. Portainer works on it in the background
        body = {
            "stackFileContent": file,
            "env": before.get("Env") or [],
            "prune": False,
            "pullImage": False,
        }
        endpoint = before.get("EndpointId") or self._endpoint
        path = f"/stacks/{number}?endpointId={endpoint}"
        self._portainer.call("PUT", path, body, timeout_s=300)
        self._wait(number, end, after=_last(before)[1])

    def _wait(self, number: int, end: float, after: int) -> dict[str, Any]:
        # Read the state until the newest deployment is over
        while True:
            detail = self._json("GET", f"/stacks/{number}")
            status, moment, text = _last(detail)
            busy = _WORKING in (detail.get("Status"), status)
            if not busy and (moment > after or moment == after == 0):
                break
            if self._clock() > end:
                raise DockerError("Portainer did not finish the deployment in time")
            self._sleep(5)

        # An old failure does not matter before our own deployment
        if after >= 0 and _FAILED in (detail.get("Status"), status):
            raise DockerError(f"Portainer could not deploy the stack: {text[:400]}")
        return dict(detail)

    def _find(self, stack: str) -> int | None:
        # Two environments can have a stack of the same name
        for row in self._json("GET", "/stacks"):
            if row["Name"] == stack and row.get("EndpointId") in (None, self._endpoint):
                return int(row["Id"])
        return None

    def _json(self, method: str, path: str) -> Any:
        # Every answer of Portainer that is read here is JSON
        return json.loads(self._portainer.call(method, path))


# === Public API ===


def new_container(
    old: dict[str, Any], old_image: dict[str, Any], image: str, image_id: str
) -> dict[str, Any]:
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

    # Docker Compose compares this label at its next start
    if "com.docker.compose.image" in config["Labels"]:
        config["Labels"]["com.docker.compose.image"] = image_id

    # Volumes without a name would be lost, so name them now
    host = dict(old["HostConfig"])
    host["Binds"] = [*(host.get("Binds") or []), *_nameless_volumes(old)]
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


def _last(detail: dict[str, Any]) -> tuple[int, int, str]:
    # Status, moment and text of the newest deployment
    row = (detail.get("DeploymentStatus") or [{}])[-1]
    return int(row.get("Status") or 0), int(row.get("Time") or 0), str(row.get("Message") or "")
