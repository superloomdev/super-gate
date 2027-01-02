"""The adapter for Portainer. It uses the API of Portainer only, and never a Docker socket."""


# === Imports ===

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from super_gate.docker.client import Api, Client, DockerError
from super_gate.docker.replace import Replacer
from super_gate.docker.server import Container
from super_gate.providers.contract import Connection

# === Types ===

ADDRESS = ""
_WORKING, _FAILED = 3, 4


class Portainer:
    """Deploys a stack again with its own file, so that the stack stays the truth."""

    def __init__(
        self,
        connection: Connection,
        limit_s: int,
        portainer: Api | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Works on one environment of one Portainer. Opens nothing yet."""

        # Portainer hands each call for Docker on to the server
        root, self._endpoint = f"{connection.address}/api", connection.endpoint
        key = {"X-API-Key": connection.key}
        self.api = Client(f"{root}/endpoints/{self._endpoint}/docker", key, connection.verify_tls)
        self._portainer = portainer or Client(root, key, connection.verify_tls)
        self._replacer = Replacer(self.api)
        self._limit_s, self._sleep, self._clock = limit_s, sleep, clock

    def deploy(self, stack: str, containers: list[Container], image_ids: dict[str, str]) -> None:
        """Deploys the stack. Nothing is downloaded, because the images are already there."""

        # A container without a stack of Portainer was started in another way
        number = self._find(stack) if stack else None
        if number is None:
            self._replacer.replace(containers, image_ids)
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


def problems(connection: Connection) -> dict[str, str]:
    """Returns what is wrong with a connection, by the name of the field."""

    # Everything at once, so that a person corrects the file one time
    found = {}
    if not connection.address.startswith(("http://", "https://")):
        found["address"] = "must be the address of Portainer, with http:// or https://"
    if not connection.key:
        found["key"] = "must hold an access token of Portainer"
    if connection.endpoint < 1:
        found["endpoint"] = "must be the number of the environment in Portainer"
    return found


# === Private Helpers ===


def _last(detail: dict[str, Any]) -> tuple[int, int, str]:
    # Status, moment and text of the newest deployment
    row = (detail.get("DeploymentStatus") or [{}])[-1]
    return int(row.get("Status") or 0), int(row.get("Time") or 0), str(row.get("Message") or "")
