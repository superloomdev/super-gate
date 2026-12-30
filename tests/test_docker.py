"""The way to a server, and the order for a new container."""

from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, BinaryIO

from super_gate.docker.client import Client, DockerError
from super_gate.docker.deploy import Portainer, new_container
from super_gate.docker.server import Server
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
        return new_container(self.old, self.image, "team/app:latest", "sha256:new")

    def test_should_drop_defaults_when_they_came_from_the_old_image(self) -> None:
        body = self._new()
        self.assertEqual(body["Env"], ["MINE=yes"])
        for key in ("Cmd", "Entrypoint", "WorkingDir", "Hostname"):
            self.assertNotIn(key, body)
        self.assertEqual(body["Labels"], {"mine": "yes", "com.docker.compose.image": "sha256:new"})

    def test_should_keep_the_command_when_a_person_chose_it(self) -> None:
        self.old["Config"]["Cmd"] = ["serve", "--fast"]
        self.assertEqual(self._new()["Cmd"], ["serve", "--fast"])

    def test_should_keep_data_when_a_volume_has_no_name(self) -> None:
        self.assertEqual(self._new()["HostConfig"]["Binds"], ["data:/data", "9f3c:/cache"])

    def test_should_keep_addresses_when_networks_have_them(self) -> None:
        networks = self._new()["NetworkingConfig"]["EndpointsConfig"]
        fixed = {"IPv4Address": "1.2.3.4"}
        self.assertEqual(networks["front"], {"Aliases": ["web"], "IPAMConfig": fixed})
        self.assertEqual(networks["back"], {"GwPriority": 100})

    def test_should_name_no_network_when_it_uses_the_host(self) -> None:
        self.old["HostConfig"]["NetworkMode"] = "host"
        self.assertNotIn("NetworkingConfig", self._new())


class FakePortainer:
    """One stack whose deployment takes two looks to finish."""

    def __init__(self, end: int) -> None:
        self.end = end
        self.body: dict[str, Any] = {}
        self.looks = 0

    def call(
        self, method: str, path: str, body: Any = None, timeout_s: int = 60, kind: str = ""
    ) -> bytes:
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
        server = Server("local", FakeDocker())
        Portainer(server, fake, 2, 60, sleep=lambda _s: None).deploy("web", [], {})
        return fake

    def test_should_send_file_and_variables_when_it_deploys(self) -> None:
        fake = self._deploy(end=1)
        self.assertEqual(fake.body["env"], [{"name": "A", "value": "1"}])
        self.assertEqual((fake.body["pullImage"], fake.body["prune"]), (False, False))
        self.assertGreaterEqual(fake.looks, 2)

    def test_should_raise_when_portainer_failed_in_the_background(self) -> None:
        with self.assertRaisesRegex(DockerError, "could not deploy"):
            self._deploy(end=4)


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
