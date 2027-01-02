"""A Docker server, scanners and a registry that exist only in memory."""

# === Imports ===

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import parse_qs, unquote

from super_gate.app import App
from super_gate.docker.client import DockerError
from super_gate.docker.replace import Replacer
from super_gate.docker.server import Container, Server
from super_gate.events import EventLog, read
from super_gate.notify import Notifier
from super_gate.registry import RegistryError
from super_gate.scan.contents import Contents
from super_gate.scan.findings import Finding, ToolAnswer
from super_gate.scan.remote import RemoteImage
from super_gate.scan.rules import Rules
from super_gate.scan.scanner import Scanner
from super_gate.settings import Settings, load
from super_gate.state import State

# === Types ===


class FakeDocker:
    """Answers the calls of the Docker API that the program uses."""

    def __init__(self) -> None:
        """Begins with an empty server."""

        # Tests change these tables directly
        self.images: dict[str, dict[str, Any]] = {}
        self.tags: dict[str, str] = {}
        self.containers: dict[str, dict[str, Any]] = {}
        self.calls: list[str] = []
        self.broken_start: set[str] = set()
        self.sick_images: set[str] = set()
        self.free_kb = 0
        self._count = 0

    def add_image(self, name: str, letter: str, **changes: Any) -> str:
        """Adds one version of an image. The letter makes its id and its digest."""

        # Ids look like real ones
        image_id, digest = "sha256:" + letter * 64, "sha256:" + letter.upper() * 64
        config = {"Entrypoint": ["/app"], "Cmd": ["run"], "Env": ["PATH=/bin"], "Labels": {}}
        self.images[image_id] = {
            "Id": image_id,
            "RepoDigests": [f"{name}@{digest}"],
            "Created": "2026-12-01T00:00:00Z",
            "Size": 50_000_000,
            "Config": {**config, **changes.pop("config", {})},
            "RootFS": {"Layers": changes.pop("layers", ["base", letter])},
            "steps": changes.pop("steps", ["COPY app /app"]),
            "repository": name,
        }
        return image_id

    def add_container(self, name: str, image: str, image_id: str, **changes: Any) -> str:
        """Adds a running container."""

        # The parts that the program reads
        self._count += 1
        number = f"{self._count:064x}"[::-1]
        stack = changes.get("stack", "")
        labels = {**self.images[image_id]["Config"]["Labels"], **changes.get("labels", {})}
        labels |= {"com.docker.compose.project": stack} if stack else {}
        self.tags.setdefault(image, image_id)
        self.containers[number] = {
            "Id": number,
            "Name": "/" + name,
            "Image": image_id,
            "Config": {
                "Image": image,
                "Hostname": number[:12],
                "Labels": labels,
                **{k: v for k, v in self.images[image_id]["Config"].items() if k != "Labels"},
            },
            "HostConfig": {"NetworkMode": changes.get("network", "bridge"), "Binds": []},
            "NetworkSettings": {"Networks": {"bridge": {"Aliases": [number[:12], name]}}},
            "Mounts": [],
            "status": changes.get("status", "Up 3 hours"),
        }
        return number

    def call(self, method: str, path: str, body: Any = None, timeout_s: int = 60) -> bytes:
        """Answers one call."""

        # Split the address the way Docker does
        self.calls.append(f"{method} {path.split('?', maxsplit=1)[0]}")
        place, _, query = path.partition("?")
        options = {key: rows[0] for key, rows in parse_qs(query).items()}
        parts = [unquote(part) for part in place.strip("/").split("/")]
        answer = getattr(self, f"_{parts[0]}")(method, parts[1:], options, body)
        return answer if isinstance(answer, bytes) else json.dumps(answer).encode()

    def save(self, path: str, target: BinaryIO, timeout_s: int) -> None:
        """Writes something that stands for an image."""

        # The fake scanners never look inside
        self.calls.append(f"SAVE {path}")
        target.write(b"image")

    def running(self, name: str) -> dict[str, Any]:
        """Returns the container with this name."""

        # A test wants exactly one
        return next(row for row in self.containers.values() if row["Name"] == "/" + name)

    def image_with(self, digest: str) -> dict[str, Any]:
        """Returns the version with this digest."""

        # The digest is the letter of the image in upper case
        return self.images["sha256:" + digest.removeprefix("sha256:").lower()]

    def _find(self, ref: str) -> dict[str, Any]:
        # By id, by digest or by tag
        if ref in self.images:
            return self.images[ref]
        for row in self.images.values():
            if ref in row["RepoDigests"]:
                return row
        if ref in self.tags:
            return self.images[self.tags[ref]]
        raise DockerError(f"no such image: {ref}", 404)

    def _images(self, method: str, parts: list[str], options: dict[str, str], body: Any) -> Any:
        # Names of images hold slashes, so the last part is the command
        if parts == ["create"]:
            self._find(f"{options['fromImage']}@{options['tag']}")
            return b'{"status":"done"}'
        if method == "DELETE":
            ref = "/".join(parts)
            if any(row["Image"] == ref for row in self.containers.values()):
                raise DockerError("in use", 409)
            self.images.pop(self._find(ref)["Id"])
            return b""
        row = self._find("/".join(parts[:-1]))
        if parts[-1] == "tag":
            self.tags[f"{options['repo']}:{options['tag']}"] = row["Id"]
            return b""
        if parts[-1] == "history":
            return [{"CreatedBy": step} for step in reversed(row["steps"])]
        return row

    def _containers(self, method: str, parts: list[str], options: dict[str, str], body: Any) -> Any:
        # The list and the new container have no id
        if parts == ["json"]:
            return [self._row(row) for row in self.containers.values()]
        if parts == ["create"]:
            image_id = self.tags.get(body["Image"], body["Image"])
            labels = body.get("Labels") or {}
            number = self.add_container(options["name"], body["Image"], image_id, labels=labels)
            self.containers[number]["status"] = "Created"
            return {"Id": number}

        # Everything else is about one container. Docker takes the id or the name
        by_name = {row["Name"].lstrip("/"): number for number, row in self.containers.items()}
        parts = [by_name.get(parts[0], parts[0]), *parts[1:]]
        if parts[0] not in self.containers:
            raise DockerError("no such container", 404)
        row = self.containers[parts[0]]
        if method == "DELETE":
            self.containers.pop(parts[0])
        elif parts[1] == "exec":
            return {"Id": "e1"}
        elif parts[1] == "rename":
            row["Name"] = "/" + options["name"]
        elif parts[1] == "stop":
            row["status"] = "Exited"
        elif parts[1] == "start":
            if row["Image"] in self.broken_start:
                raise DockerError("cannot start", 500)
            row["status"] = "Up 1 second"
            if row["Image"] in self.sick_images:
                row["status"] += " (unhealthy)"
        return row

    def _exec(self, method: str, parts: list[str], options: dict[str, str], body: Any) -> Any:
        # The answer of df, or of a container that has no df
        if not self.free_kb:
            return b'exec failed: "df": executable file not found'
        return f"Filesystem 1024-blocks Used Free\r\noverlay 9 9 {self.free_kb} 9% /\r\n".encode()

    def _row(self, row: dict[str, Any]) -> dict[str, Any]:
        # The short form of the list
        return {
            "Id": row["Id"],
            "Names": [row["Name"]],
            "Image": row["Config"]["Image"],
            "ImageID": row["Image"],
            "State": "running" if row["status"].startswith("Up") else "exited",
            "Status": row["status"],
            "Labels": row["Config"]["Labels"],
            "HostConfig": row["HostConfig"],
        }


class FakeContents(Contents):
    """Notes the facts of an image without a scanner program."""

    def _trivy(self, copy: Path, found: Path) -> list[str]:
        # No secrets unless a test asks for them
        (found / "trivy.cdx.json").write_text("{}")
        return []

    def _syft(self, copy: Path, found: Path) -> None:
        # Nothing to write
        return None

    def _readers(self) -> dict[str, str]:
        # No program is installed for the tests
        return {"form": "test"}


class FakeProvider:
    """The adapter of the tests. It keeps the same contract as Docker and Portainer."""

    def __init__(self, api: FakeDocker) -> None:
        """Works on a server in memory."""

        # Nothing leaves the test
        self.api = api

    def deploy(self, _stack: str, containers: list[Container], image_ids: dict[str, str]) -> None:
        """Replaces the containers with the code that every provider shares."""

        # The fake server keeps the result
        Replacer(self.api).replace(containers, image_ids)


class FakeNotifier(Notifier):
    """Keeps the messages."""

    def __init__(self, log: EventLog) -> None:
        """Begins without messages."""

        # Tag, title and body
        super().__init__("", "apprise", "", log)
        self.sent: list[tuple[str, str, str]] = []

    def send(self, tag: str, title: str, body: str) -> bool:
        """Keeps one message."""

        # Nothing leaves the test
        self.sent.append((tag, title, body))
        return True


class World:
    """One server with a program that is ready to run."""

    def __init__(self, **env: str) -> None:
        """Builds the program with a folder of its own."""

        # Times are short, because nothing here is slow
        self.folder = Path(tempfile.mkdtemp())
        base = {"DATA_DIR": str(self.folder), "HEALTH_TIMEOUT": "1s", "SCANNERS": "trivy"}
        base |= {"MIN_AGE": "0", "MIN_FREE_SPACE": "0"}
        base |= {"SERVERS_FILE": str(self.folder / "none"), "RULES_FILE": str(self.folder / "none")}
        self.settings: Settings = load({**base, **env})
        self.docker = FakeDocker()
        self.registry: dict[str, str] = {}
        self.flaws: dict[str, list[Finding]] = {}
        log = EventLog(self.folder / "logs", "json")
        self.notifier = FakeNotifier(log)
        contents = FakeContents(self.settings)
        server = FastServer("local", self.docker)
        rules = Rules(self.settings.rules_file)
        scanner = Scanner(self.settings, contents, rules, {"trivy": self._scan})
        self.app = App(
            settings=self.settings,
            log=log,
            state=State(self.folder / "state.json"),
            notifier=self.notifier,
            contents=contents,
            scanner=scanner,
            servers={"local": server},
            providers={"local": FakeProvider(self.docker)},
            digest=self._digest,
            remote=self._remote,
        )

    def events(self, name: str = "") -> list[dict[str, Any]]:
        """Returns the events of the log, all or of one kind."""

        # Read the file, because the file is what people get
        return [e for e in read(self.folder / "logs", 2) if not name or e["event"] == name]

    def publish(self, image: str, letter: str, **changes: Any) -> str:
        """Puts a new version into the registry."""

        # The server can download it, but does not have its tag
        image_id = self.docker.add_image(image.split(":", maxsplit=1)[0], letter, **changes)
        self.registry[image] = "sha256:" + letter.upper() * 64
        return image_id

    def _digest(self, image: str) -> str:
        # An unknown image is an unreachable registry
        if image not in self.registry:
            raise RegistryError(f"no answer for {image}")
        return self.registry[image]

    def _remote(self, image: str, digest: str, like: dict[str, Any]) -> RemoteImage:
        # A registry with the images of this world. One image id is enough as a piece
        row = self.docker.image_with(digest)
        config = {
            "config": row["Config"],
            "rootfs": {"diff_ids": row["RootFS"]["Layers"]},
            "history": [{"created_by": step} for step in row["steps"]],
        }

        def piece(_image: str, _digest: str, target: BinaryIO) -> None:
            """Gives the configuration for every piece."""

            # The fake scanners never look at a layer
            target.write(json.dumps(config).encode())

        manifest = {"config": {"digest": row["Id"]}, "layers": []}
        return RemoteImage(image, digest, like, lambda _image, _digest: manifest, piece)

    def _scan(self, folder: Path, limit_s: int) -> tuple[ToolAnswer, str]:
        # The folder has the id of the image as its name
        findings = self.flaws.get(f"sha256:{folder.name}", [])
        return ToolAnswer("trivy", findings=findings, system="debian 13"), "{}"


class FastServer(Server):
    """A server on which waiting takes no time."""

    def wait_until_well(self, *args: Any, **kwargs: Any) -> str:
        """Uses a clock that runs as fast as the calls."""

        # Each look at the clock is one second later
        ticks = iter(range(10_000))
        kwargs |= {"sleep": lambda _s: None, "clock": lambda: float(next(ticks))}
        stack, wanted, ignore, _limit, _stable = args
        return super().wait_until_well(stack, wanted, ignore, 60, 3, **kwargs)


# === Public API ===


def flaw(number: str = "CVE-2026-1", **changes: Any) -> Finding:
    """Returns a critical flaw with a fix. The changes make it something else."""

    # Everything that a rule could look at
    values: dict[str, Any] = {
        "id": number,
        "package": "openssl",
        "version": "3.0.1",
        "severity": "critical",
        "source": "trivy",
        "fixed_in": "3.0.2",
    }
    return Finding(**{**values, **changes})
