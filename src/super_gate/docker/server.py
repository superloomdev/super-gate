"""One Docker server: its containers, its images, and the check that an update works."""


# === Imports ===

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, BinaryIO
from urllib.parse import quote, urlencode

from super_gate import names
from super_gate.docker.client import Api, DockerError

# === Types ===

LABEL = "super-gate"
OLD_LABEL = "com.centurylinklabs.watchtower"
Labels = dict[str, str]


@dataclass(frozen=True)
class Container:
    """A running container and the exact version of its image."""

    id: str
    name: str
    image: str
    image_id: str
    state: str
    status: str
    stack: str
    network_mode: str
    labels: Labels
    digests: tuple[str, ...] = ()
    image_labels: Labels = field(default_factory=dict)

    def label(self, name: str) -> str:
        """Returns one of our labels, such as ``min-age``. Only when a person wrote it."""

        # Docker mixes in the labels of the image, and the maker of an image must not decide here
        key = f"{LABEL}.{name}"
        value = self.labels.get(key, "")
        return "" if value == self.image_labels.get(key) else value.strip()

    @property
    def is_well(self) -> bool:
        """Says whether the container runs and is not sick or still starting."""

        # The health check stands in the text of the status
        text = self.status.lower()
        return self.state == "running" and "unhealthy" not in text and "starting" not in text


class Server:
    """The Docker API with the calls that this program needs."""

    store = "image store"

    def __init__(self, name: str, api: Api) -> None:
        """Remembers the name for the log and the way to the server."""

        # The deployer uses the same way
        self.name = name
        self.api = api

    def containers(self) -> list[Container]:
        """Returns all running containers with the digests of their images."""

        # Many containers share an image, so ask for each image once
        rows = json.loads(self.api.call("GET", "/containers/json"))
        known: dict[str, tuple[tuple[str, ...], Labels]] = {}
        found = []
        for row in rows:
            image, image_id = self._image_name(row), row["ImageID"]
            if image_id not in known:
                known[image_id] = self._image_facts(image_id)
            found.append(_container(row, image, *known[image_id]))
        return found

    def image(self, ref: str) -> dict[str, Any]:
        """Returns what Docker knows about an image."""

        # The name can hold slashes and a digest
        answer = self.api.call("GET", f"/images/{quote(ref, safe='/:@')}/json")
        return dict(json.loads(answer))

    def part(self, image_id: str, platform: dict[str, Any]) -> str:
        """Returns the digest of an image for one processor. Empty with the older image store."""

        # The newer store keeps an image as a list of images, one for each processor
        answer = self.api.call("GET", f"/images/{image_id}/json?manifests=1")
        for row in json.loads(answer).get("Manifests") or []:
            about = (row.get("Descriptor") or {}).get("platform") or {}
            if row.get("Kind") == "image" and row.get("Available") and about == platform:
                return str(row["ID"])
        return ""

    def steps(self, image_id: str) -> list[str]:
        """Returns the build steps of an image, oldest first."""

        # Docker lists the newest step first
        rows = json.loads(self.api.call("GET", f"/images/{image_id}/history"))
        return [str(row.get("CreatedBy") or "") for row in reversed(rows)]

    def export(self, image_id: str, target: BinaryIO, timeout_s: int) -> None:
        """Copies an image into a file."""

        # The server reads it from its own disk
        self.api.save(f"/images/{image_id}/get", target, timeout_s)

    def files(self, image_id: str, target: BinaryIO, timeout_s: int) -> None:
        """Copies all files of an image that is on the server. Nothing starts or is downloaded."""

        # Docker gives the files only through a container, so make one that never starts. A crash
        # can leave one behind, so look for it first
        path = f"/containers/super-gate-reads-{image_id.removeprefix('sha256:')[:12]}"
        body = {
            "Image": image_id,
            "Entrypoint": ["never-started"],
            "Labels": {f"{LABEL}.enable": "false"},
            "HostConfig": {"NetworkMode": "none"},
        }
        self._remove_container(path)
        name = path.rsplit("/", 1)[-1]
        self.api.call("POST", f"/containers/create?name={name}", body, timeout_s=300)
        try:
            self.api.save(f"{path}/export", target, timeout_s)
        finally:
            self._remove_container(path)

    def download(self, image: str, digest: str) -> str:
        """Lets the server download exactly this version. It gets no tag and does not run."""

        # The answer is a list of progress lines, and an error is one of them
        repository = names.split(image)[0]
        query = urlencode({"fromImage": repository, "tag": digest})
        answer = self.api.call("POST", f"/images/create?{query}", timeout_s=1800)
        for line in answer.decode("utf-8", "replace").splitlines():
            if '"error"' in line:
                raise DockerError(f"the download of {image} failed: {line[:300]}")
        return str(self.image(f"{repository}@{digest}")["Id"])

    def ask(self, container_id: str, command: list[str]) -> str:
        """Runs a small command in a running container and returns what it prints."""

        # A terminal gives the plain text, without the frames that Docker adds
        body = {"AttachStdout": True, "Tty": True, "Cmd": command}
        number = json.loads(self.api.call("POST", f"/containers/{container_id}/exec", body))["Id"]
        begin = {"Detach": False, "Tty": True}
        answer = self.api.call("POST", f"/exec/{number}/start", begin, timeout_s=20)
        return answer.decode("utf-8", "replace")

    def tag(self, image: str, image_id: str) -> None:
        """Lets the tag of the image point to this version."""

        # No other image is touched
        repository, tag = names.split(image)
        query = urlencode({"repo": repository, "tag": tag})
        self.api.call("POST", f"/images/{image_id}/tag?{query}")

    def remove_image(self, image_id: str, force: bool = False) -> bool:
        """Deletes an image. Says False when something still uses it."""

        # A used image is not an error, it goes away later
        try:
            self.api.call("DELETE", f"/images/{image_id}?force={int(force)}", timeout_s=120)
        except DockerError as exc:
            if exc.status in (404, 409):
                return exc.status == 404
            raise
        return True

    def wait_until_well(
        self,
        stack: str,
        wanted: dict[str, str],
        ignore: set[str],
        limit_s: int,
        stable_s: int,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> str:
        """Waits until each container runs the wanted image and stays well.

        ``wanted`` has the image id for each container name. Returns an empty
        text when all is well, and the last problem when the time is over.
        """

        # The problem must stay away for some time, because a crash can come late
        end, good_since = clock() + limit_s, None
        problem = ""
        while clock() < end:
            try:
                problem = _problem(self.containers(), stack, wanted, ignore)
            except DockerError as exc:
                problem = str(exc)
            if problem:
                good_since = None
            elif good_since is None:
                good_since = clock()
            elif clock() - good_since >= stable_s:
                return ""
            sleep(5)
        return problem or "it did not stay well for long enough"

    def _remove_container(self, path: str) -> None:
        # With its empty volumes. One that does not exist is no problem
        try:
            self.api.call("DELETE", f"{path}?force=1&v=1", timeout_s=120)
        except DockerError as exc:
            if exc.status != 404:
                raise

    def _image_name(self, row: dict[str, Any]) -> str:
        # Docker hides the name when the tag already points to a newer version
        image = str(row["Image"])
        if not image.startswith("sha256:"):
            return image
        details = json.loads(self.api.call("GET", f"/containers/{row['Id']}/json"))
        return str(details["Config"]["Image"])

    def _image_facts(self, image_id: str) -> tuple[tuple[str, ...], Labels]:
        # The digests, and the labels of the maker. An image that was built here has no digest
        try:
            details = self.image(image_id)
        except DockerError:
            return (), {}
        rows = [] if _is_built_here(details) else details.get("RepoDigests") or []
        digests = tuple(str(row).split("@", 1)[1] for row in rows if "@" in str(row))
        return digests, dict((details.get("Config") or {}).get("Labels") or {})


# === Private Helpers ===


def _is_built_here(details: dict[str, Any]) -> bool:
    # The newer image store gives a digest also to an image that was built on the server. Asking a
    # registry for it would be wrong: somebody else could publish an image under the same name
    origin = details.get("Identity") or {}
    return "Build" in origin and "Pull" not in origin


def _container(
    row: dict[str, Any], image: str, digests: tuple[str, ...], image_labels: Labels
) -> Container:
    # The first name is the name that people use
    labels = row.get("Labels") or {}
    container_names = row.get("Names") or [row["Id"][:12]]
    return Container(
        id=row["Id"],
        name=container_names[0].lstrip("/"),
        image=image,
        image_id=row["ImageID"],
        state=row.get("State", ""),
        status=row.get("Status", ""),
        stack=labels.get("com.docker.compose.project", ""),
        network_mode=(row.get("HostConfig") or {}).get("NetworkMode", ""),
        labels=labels,
        digests=digests,
        image_labels=image_labels,
    )


def _problem(running: list[Container], stack: str, wanted: dict[str, str], ignore: set[str]) -> str:
    # Every updated container must run its new version
    by_name = {container.name: container for container in running}
    for name, image_id in wanted.items():
        if name not in by_name:
            return f"{name} does not run"
        if by_name[name].image_id != image_id:
            return f"{name} still runs the old version"

    # The others in the stack must not suffer. What was sick before does not count
    for container in running:
        same = container.name in wanted or (stack != "" and container.stack == stack)
        if same and not container.is_well and container.name not in ignore:
            return f"{container.name} is {container.status or container.state}"
    return ""
