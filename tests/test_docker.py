"""The way to a server, and the order for a new container."""

from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, BinaryIO, ClassVar

from super_gate.docker.client import Client, DockerError
from super_gate.docker.replace import COMPOSE_IMAGE, Replacer, new_container
from super_gate.docker.server import Server
from super_gate.providers import ADAPTERS, connect
from super_gate.providers.contract import Connection
from super_gate.providers.docker import Docker
from super_gate.providers.portainer import Portainer
from tests.support import FakeDocker


class ClientTest(unittest.TestCase):
    """Real HTTP over a real socket file."""

    def setUp(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                code = 404 if self.path == "/missing" else 200
                self.send_response(code)
                self.end_headers()
                self.wfile.write(json.dumps({"path": self.path}).encode())

            def address_string(self) -> str:
                return "test"

            def log_message(self, *args: Any) -> None:
                return None

        self.path = Path(tempfile.mkdtemp()) / "docker.sock"
        self.server = socketserver.UnixStreamServer(str(self.path), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.client = Client(f"unix://{self.path}")

    def test_should_answer_when_the_call_goes_through_the_socket(self) -> None:
        self.assertEqual(json.loads(self.client.call("GET", "/version"))["path"], "/version")

    def test_should_keep_the_status_when_docker_refuses(self) -> None:
        with self.assertRaises(DockerError) as caught:
            self.client.call("GET", "/missing")
        self.assertEqual(caught.exception.status, 404)

    def test_should_raise_when_nobody_listens(self) -> None:
        with self.assertRaises(DockerError):
            Client("unix:///does/not/exist.sock").call("GET", "/version")


class NewContainerTest(unittest.TestCase):
    """Options of a person stay, defaults of the old image go."""

    def setUp(self) -> None:
        self.image = {
            "Config": {
                "Env": ["PATH=/bin", "VERSION=1"],
                "Cmd": ["serve"],
                "Entrypoint": ["/app"],
                "Labels": {"version": "1"},
                "WorkingDir": "/srv",
                "ExposedPorts": {"80/tcp": {}},
            }
        }
        self.old: dict[str, Any] = {
            "Id": "f" * 64,
            "Config": {
                "Hostname": "f" * 12,
                "Env": ["PATH=/bin", "VERSION=1", "MINE=yes"],
                "Cmd": ["serve"],
                "Entrypoint": ["/app"],
                "Labels": {"version": "1", "mine": "yes", "com.docker.compose.image": "old"},
                "WorkingDir": "/srv",
                "ExposedPorts": {"80/tcp": {}},
            },
            "HostConfig": {"NetworkMode": "front", "Binds": ["data:/data"]},
            "Mounts": [
                {"Type": "volume", "Name": "data", "Destination": "/data"},
                {"Type": "volume", "Name": "9f3c", "Destination": "/cache"},
            ],
            "NetworkSettings": {
                "Networks": {
                    "front": {
                        "Aliases": ["f" * 12, "web"],
                        "IPAMConfig": {"IPv4Address": "1.2.3.4"},
                    },
                    "back": {"Aliases": None, "GwPriority": 100},
                }
            },
        }

    def _new(self) -> dict[str, Any]:
        return new_container(self.old, self.image, "team/app:latest")

    def test_should_drop_defaults_when_they_came_from_the_old_image(self) -> None:
        body = self._new()
        self.assertEqual(body["Env"], ["MINE=yes"])
        for key in ("Cmd", "Entrypoint", "WorkingDir", "Hostname"):
            self.assertNotIn(key, body)
        self.assertEqual(body["Labels"], {"mine": "yes", "com.docker.compose.image": "old"})

    def test_should_keep_the_command_when_a_person_chose_it(self) -> None:
        self.old["Config"]["Cmd"] = ["serve", "--fast"]
        self.assertEqual(self._new()["Cmd"], ["serve", "--fast"])

    def test_should_keep_data_when_a_volume_has_no_name(self) -> None:
        self.assertEqual(self._new()["HostConfig"]["Binds"], ["data:/data", "9f3c:/cache"])

    def test_should_keep_data_when_compose_asked_for_a_volume_without_a_name(self) -> None:
        mounts: list[dict[str, Any]] = [
            {"Type": "volume", "Target": "/cache", "VolumeOptions": {}},
            {"Type": "volume", "Target": "/data", "Source": "data"},
            {"Type": "tmpfs", "Target": "/tmp"},
        ]
        self.old["HostConfig"]["Mounts"] = mounts
        found = self._new()["HostConfig"]["Mounts"]
        self.assertEqual(found, [{**mounts[0], "Source": "9f3c"}, *mounts[1:]])

    def test_should_keep_addresses_when_networks_have_them(self) -> None:
        networks = self._new()["NetworkingConfig"]["EndpointsConfig"]
        fixed = {"IPv4Address": "1.2.3.4"}
        self.assertEqual(networks["front"], {"Aliases": ["web"], "IPAMConfig": fixed})
        self.assertEqual(networks["back"], {"GwPriority": 100})

    def test_should_name_no_network_when_it_uses_the_host(self) -> None:
        self.old["HostConfig"]["NetworkMode"] = "host"
        self.assertNotIn("NetworkingConfig", self._new())


class ComposeLabelTest(unittest.TestCase):
    """Docker Compose must recognize its container, whatever its version."""

    PLATFORM: ClassVar[dict[str, str]] = {"architecture": "amd64", "os": "linux"}

    def _label(self, before: str, *, newer_store: bool) -> str:
        docker = FakeDocker()
        old, new = docker.add_image("team/app", "a"), docker.add_image("team/app", "b")
        labels = {COMPOSE_IMAGE: before.replace("ID", old)} if before else {}
        number = docker.add_container("app", "team/app:1", old, labels=labels)
        if newer_store:
            part = {"digest": "sha256:part-a", "platform": self.PLATFORM}
            docker.containers[number]["ImageManifestDescriptor"] = part
            docker.images[new]["Manifests"] = [
                self._part("sha256:arm", {"architecture": "arm64", "os": "linux"}),
                self._part("sha256:part-b", self.PLATFORM),
            ]
        docker.tags["team/app:1"] = new
        server = Server("local", docker)
        Replacer(docker).replace(server.containers(), {"app": new})
        found = docker.running("app")["Config"]["Labels"].get(COMPOSE_IMAGE, "")
        return str(found).replace(new, "NEW")

    def _part(self, digest: str, platform: dict[str, str]) -> dict[str, Any]:
        row: dict[str, Any] = {"ID": digest, "Kind": "image", "Available": True}
        return {**row, "Descriptor": {"digest": digest, "platform": platform}}

    def test_should_write_the_same_kind_of_number_as_before(self) -> None:
        for before, newer, wanted in (
            ("ID", False, "NEW"),
            ("ID", True, "NEW"),
            ("sha256:part-a", True, "sha256:part-b"),
            ("", True, ""),
        ):
            with self.subTest(before=before, newer=newer):
                self.assertEqual(self._label(before, newer_store=newer), wanted)


class FakePortainer:
    """One stack whose deployment takes two looks to finish."""

    def __init__(self, end: int) -> None:
        self.end = end
        self.body: dict[str, Any] = {}
        self.looks = 0

    def call(self, method: str, path: str, body: Any = None, timeout_s: int = 60) -> bytes:
        if path == "/stacks":
            return json.dumps([{"Id": 7, "Name": "web", "EndpointId": 2}]).encode()
        if path.endswith("/file"):
            return b'{"StackFileContent": "services: {}"}'
        if method == "PUT":
            self.body = body
            return b"{}"
        state = {"Status": 1, "Env": [{"name": "A", "value": "1"}], "EndpointId": 2}
        history: list[dict[str, Any]] = [{"Status": 1, "Time": 100}]
        if self.body:
            self.looks += 1
            state["Status"] = 3 if self.looks < 2 else self.end
            history.append({"Status": state["Status"], "Time": 200, "Message": "text"})
        return json.dumps({**state, "DeploymentStatus": history}).encode()

    def save(self, path: str, target: BinaryIO, timeout_s: int) -> None:
        raise AssertionError("not used")


class PortainerTest(unittest.TestCase):
    """A stack is deployed with its own file and variables."""

    def _deploy(self, end: int) -> FakePortainer:
        fake = FakePortainer(end)
        way = Connection("local", "portainer", "https://p", "secret", 2)
        Portainer(way, 60, fake, sleep=lambda _s: None).deploy("web", [], {})
        return fake

    def test_should_send_file_and_variables_when_it_deploys(self) -> None:
        fake = self._deploy(end=1)
        self.assertEqual(fake.body["env"], [{"name": "A", "value": "1"}])
        self.assertEqual((fake.body["pullImage"], fake.body["prune"]), (False, False))
        self.assertGreaterEqual(fake.looks, 2)

    def test_should_raise_when_portainer_failed_in_the_background(self) -> None:
        with self.assertRaisesRegex(DockerError, "could not deploy"):
            self._deploy(end=4)


class ProvidersTest(unittest.TestCase):
    """Every adapter keeps the same contract."""

    WAYS = (
        Connection("a", "docker", "unix:///var/run/docker.sock"),
        Connection("b", "portainer", "https://p", "secret", 2),
    )

    def test_should_have_one_example_for_each_adapter(self) -> None:
        self.assertEqual({way.provider for way in self.WAYS}, set(ADAPTERS))

    def test_should_give_the_docker_api_and_nothing_more(self) -> None:
        for way in self.WAYS:
            with self.subTest(way.provider):
                found = connect(way, 60)
                self.assertEqual({n for n in dir(found) if n[0] != "_"}, {"api", "deploy"})

    def test_should_reach_docker_through_portainer(self) -> None:
        plain, through = (connect(way, 60).api for way in self.WAYS)
        self.assertEqual(getattr(plain, "_prefix"), "")  # noqa: B009
        self.assertEqual(getattr(through, "_prefix"), "/api/endpoints/2/docker")  # noqa: B009

    def _container(self, docker: FakeDocker, stack: str) -> Server:
        old, new = docker.add_image("team/app", "a"), docker.add_image("team/app", "b")
        docker.add_container("app", "team/app:1", old, stack=stack)
        docker.tags["team/app:1"] = new
        return Server("local", docker)

    def test_should_replace_the_container_when_portainer_does_not_know_its_stack(self) -> None:
        for way, stack in ((self.WAYS[0], "web"), (self.WAYS[1], ""), (self.WAYS[1], "other")):
            with self.subTest(provider=way.provider, stack=stack):
                docker = FakeDocker()
                server = self._container(docker, stack)
                portainer = FakePortainer(1)
                found = (
                    Docker(way, 60)
                    if way.provider == "docker"
                    else Portainer(way, 60, portainer, sleep=lambda _s: None)
                )
                found._replacer._server = server
                found.deploy(stack, server.containers(), {"app": "sha256:" + "b" * 64})
                self.assertEqual(docker.running("app")["Image"], "sha256:" + "b" * 64)
                self.assertEqual(portainer.body, {})


class ServerTest(unittest.TestCase):
    """What runs, under its real name."""

    def test_should_find_the_name_when_docker_shows_an_id(self) -> None:
        docker = FakeDocker()
        image_id = docker.add_image("team/app", "a")
        number = docker.add_container("app", "team/app:1", image_id)
        plain = docker._row
        docker._row = lambda row: {**plain(row), "Image": image_id}  # type: ignore[method-assign]
        found = Server("local", docker).containers()[0]
        self.assertEqual((found.id, found.image), (number, "team/app:1"))
        self.assertEqual(found.digests, ("sha256:" + "A" * 64,))


if __name__ == "__main__":
    unittest.main()
