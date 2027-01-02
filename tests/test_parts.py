"""The small parts: names, settings, registry, memory, times, own images, commands."""

from __future__ import annotations

import datetime
import hashlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from typing import Any
from unittest import mock

from super_gate import builds, cron, names, registry, schedule
from super_gate.docker.client import DockerError
from super_gate.main import main
from super_gate.notify import Notifier, message
from super_gate.settings import FORMATS, SettingsError, load
from super_gate.state import State
from super_gate.updates import Updates
from tests.support import World, flaw

NOW = datetime.datetime(2026, 12, 31, 12, 0)


class NamesTest(unittest.TestCase):
    """One written form for every name."""

    def test_should_split_when_the_registry_has_a_port(self) -> None:
        self.assertEqual(names.split("host:5000/a/b"), ("host:5000/a/b", "latest"))
        self.assertEqual(names.split("host:5000/a:2@sha256:1"), ("host:5000/a", "2"))

    def test_should_be_equal_when_docker_hub_is_written_in_three_ways(self) -> None:
        for name in ("redis", "library/redis", "docker.io/library/redis:latest"):
            self.assertEqual(names.normal(name), "redis:latest")

    def test_should_match_when_a_pattern_has_a_star(self) -> None:
        self.assertTrue(names.matches("ghcr.io/a/b:1", ("ghcr.io/a/*",)))
        self.assertTrue(names.matches("redis:8", ("redis:8",)))
        self.assertFalse(names.matches("redis:8", ("redis:7", "red")))


class SettingsTest(unittest.TestCase):
    """Every setting is checked at the start."""

    def test_should_work_without_any_setting(self) -> None:
        settings = load({})
        self.assertEqual((settings.mode, settings.servers[0].name), ("update", "local"))
        self.assertEqual(settings.scanners, ("trivy", "grype", "osv"))
        self.assertEqual(settings.min_age_s, 24 * 3600)

    def test_should_name_the_setting_when_a_value_is_wrong(self) -> None:
        for name, value in (
            ("MODE", "yes"),
            ("CHECK_TIMES", "6"),
            ("CHECK_SCHEDULE", "6 *"),
            ("MIN_AGE", "24"),
            ("MIN_FREE_SPACE", "5"),
            ("HEALTH_TIMEOUT", "0s"),
            ("LABEL_ENABLE", "maybe"),
            ("SCANNERS", "grype"),
            ("SCAN_TIMEOUT_S", "0"),
            ("GROUPS", "a"),
            ("DOCKER_HOST", "ssh://x"),
            ("NOTIFY_URL_FILE", "/does/not/exist"),
        ):
            with self.subTest(name), self.assertRaisesRegex(SettingsError, name):
                load({name: value})

    def test_should_read_the_token_when_a_server_uses_portainer(self) -> None:
        folder = Path(tempfile.mkdtemp())
        (folder / "token").write_text("secret\n")
        row = {"name": "one", "portainer_url": "https://p/", "endpoint": 2}
        row |= {"token_file": str(folder / "token"), "verify_tls": False}
        (folder / "servers.json").write_text(
            json.dumps([row, {"name": "b", "docker_host": "tcp://b"}])
        )
        servers = load({"SERVERS_FILE": str(folder / "servers.json")}).servers
        self.assertEqual((servers[0].token, servers[0].portainer_url), ("secret", "https://p"))
        self.assertNotIn("secret", repr(servers))

    def test_should_refuse_when_two_servers_have_one_name(self) -> None:
        path = Path(tempfile.mkdtemp()) / "servers.json"
        path.write_text(json.dumps([{"name": "a", "docker_host": "tcp://a"}] * 2))
        with self.assertRaises(SettingsError):
            load({"SERVERS_FILE": str(path)})


class FakeAnswer(io.BytesIO):
    """An answer with headers."""

    def __init__(self, body: bytes = b"", **headers: str) -> None:
        super().__init__(body)
        self.headers = {key.replace("_", "-"): value for key, value in headers.items()}


class RegistryTest(unittest.TestCase):
    """The question for a version."""

    def _ask(self, image: str, answers: list[Any]) -> tuple[str, list[Any]]:
        seen: list[Any] = []

        def open_url(request: Any, timeout: int) -> FakeAnswer:
            seen.append(request)
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer  # type: ignore[no-any-return]

        return registry.digest(image, open_url, lambda _s: None), seen

    def _refusal(self, code: int, challenge: str = "") -> urllib.error.HTTPError:
        headers = Message()
        headers["WWW-Authenticate"] = challenge
        return urllib.error.HTTPError("u", code, "no", headers, None)

    def test_should_sign_in_when_the_registry_wants_a_token(self) -> None:
        challenge = 'Bearer realm="https://auth.example.com/token",service="r"'
        good = FakeAnswer(Docker_Content_Digest="sha256:1")
        answers = [self._refusal(401, challenge), FakeAnswer(b'{"token": "t"}'), good]
        found, seen = self._ask("redis:8", answers)
        self.assertEqual(found, "sha256:1")
        self.assertTrue(seen[0].full_url.endswith("/library/redis/manifests/8"))
        self.assertIn(
            "repository:library/redis:pull", seen[1].replace("%3A", ":").replace("%2F", "/")
        )
        self.assertEqual(seen[2].unredirected_hdrs["Authorization"], "Bearer t")

    def test_should_ask_again_when_the_registry_is_busy(self) -> None:
        good = FakeAnswer(Docker_Content_Digest="sha256:1")
        self.assertEqual(
            self._ask("ghcr.io/a/b", [self._refusal(503), OSError(), good])[0], "sha256:1"
        )

    def test_should_give_up_when_the_image_is_gone(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, "404"):
            self._ask("a/b", [self._refusal(404)])

    def _piece(self, digest: str, content: bytes) -> tuple[bytes, str]:
        file, seen = io.BytesIO(b"left from the first try"), []

        def open_url(request: Any, timeout: int) -> io.BytesIO:
            seen.append(request.full_url)
            return io.BytesIO(content)

        registry.piece("ghcr.io/a/b:3", digest, file, open_url, lambda _s: None)
        return file.getvalue(), seen[0]

    def test_should_give_one_piece_when_its_digest_is_right(self) -> None:
        digest = f"sha256:{hashlib.sha256(b'layer').hexdigest()}"
        found, url = self._piece(digest, b"layer")
        self.assertEqual(found, b"layer")
        self.assertEqual(url, f"https://ghcr.io/v2/a/b/blobs/{digest}")

    def test_should_refuse_a_piece_when_its_content_is_wrong(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, "other content"):
            self._piece("sha256:1234", b"something else")


class NotifyTest(unittest.TestCase):
    """The same message in the form of each service."""

    def test_should_fit_every_service(self) -> None:
        made = {form: message(form, "info", "Title", "Body") for form in FORMATS}
        apprise = json.loads(made["apprise"][0])
        self.assertEqual((apprise["tag"], apprise["type"]), ("info", "warning"))
        self.assertEqual(json.loads(made["discord"][0])["content"], "**Title**\nBody")
        self.assertEqual(json.loads(made["slack"][0])["text"], "*Title*\nBody")
        self.assertEqual((made["ntfy"][0], made["ntfy"][1]["Title"]), (b"Body", "Title"))

    def test_should_go_on_and_log_when_the_service_is_down(self) -> None:
        world = World()
        address = "http://127.0.0.1:9/secret-path"
        sent = Notifier(address, "apprise", "", world.app.log).send("info", "Title", "Body")
        self.assertFalse(sent)
        self.assertEqual(world.events("notify.failed")[0]["data"]["title"], "Title")
        self.assertNotIn("secret-path", str(world.events()))


class StateTest(unittest.TestCase):
    """The memory between two runs."""

    def test_should_keep_changes_and_survive_damage(self) -> None:
        path = Path(tempfile.mkdtemp()) / "state.json"
        state = State(path)
        state.part("failed")["a"] = 1
        state.save()
        self.assertEqual(State(path).part("failed"), {"a": 1})
        path.write_text("{")
        self.assertEqual(State(path).part("failed"), {})


class ScheduleTest(unittest.TestCase):
    """Times and the sign of life."""

    def test_should_take_the_earliest_when_there_are_several_lines(self) -> None:
        lines = (cron.parse("0 6 * * *"), cron.parse("30 18 * * *"))
        self.assertEqual(schedule.next_time(NOW, lines), NOW.replace(hour=18, minute=30))
        self.assertEqual(schedule.next_time(NOW, lines[:1]), datetime.datetime(2027, 1, 1, 6, 0))
        self.assertIsNone(schedule.next_time(NOW, ()))

    def test_should_run_a_job_once_when_its_time_comes(self) -> None:
        minutes = iter(range(0, 1000, 30))
        ran: list[int] = []
        schedule.forever(
            [("job", (cron.parse("0 13 * * *"),), lambda: ran.append(1))],
            Path(tempfile.mkdtemp()) / "alive.json",
            sleep=lambda _s: None,
            now=lambda: NOW + datetime.timedelta(minutes=next(minutes)),
            rounds=8,
        )
        self.assertEqual(len(ran), 1)

    def test_should_be_dead_when_the_loop_stopped(self) -> None:
        path = Path(tempfile.mkdtemp()) / "alive.json"
        self.assertFalse(schedule.is_alive(path))
        schedule.beat(path, "")
        self.assertTrue(schedule.is_alive(path))
        path.write_text(json.dumps({"time": 0, "job": ""}))
        self.assertFalse(schedule.is_alive(path))


class BuildsTest(unittest.TestCase):
    """Images that a person builds."""

    def setUp(self) -> None:
        folder = Path(tempfile.mkdtemp())
        (folder / "mine").mkdir()
        (folder / "mine" / "Dockerfile").write_text("FROM x\n")
        spec = {
            "mine/app": {"host": "local", "folder": "mine", "args": {"BASE": "team/base:latest"}}
        }
        (folder / "builds.json").write_text(json.dumps(spec))
        self.world = World(BUILDS_DIR=str(folder))
        self.old = self.world.docker.add_image("mine/app", "a")
        self.world.docker.images[self.old]["RepoDigests"] = []
        self.world.docker.add_container("app", "mine/app:latest", self.old)
        self.base, self.base_id = "sha256:" + "E" * 64, self.world.publish("team/base:latest", "e")
        self.world.docker._build = self._build  # type: ignore[attr-defined]
        self.built = 0

    def _build(self, _method: str, parts: list[str], options: dict[str, str], _body: Any) -> bytes:
        if parts != ["prune"]:
            self.built += 1
            self.args = json.loads(options["buildargs"])
            self.seen = list(self.world.docker.calls)
            new = self.world.docker.add_image("mine/app", "b")
            self.world.docker.tags["mine/app:new"] = new
        return b""

    def test_should_build_and_install_when_the_base_is_newer(self) -> None:
        builds.run(self.world.app, "test")
        self.assertEqual(self.args, {"BASE": f"team/base@{self.base}"})
        self.assertNotEqual(self.world.docker.running("app")["Image"], self.old)
        builds.run(self.world.app, "test")
        self.assertEqual(self.built, 1)

    def test_should_fetch_the_base_first_and_delete_it_after(self) -> None:
        # Older versions of Docker cannot fetch it during the build
        server = self.world.app.servers["local"]
        known = server.image
        first = [True]

        def image(ref: str) -> dict[str, Any]:
            if first and ref.startswith("team/base@"):
                first.clear()
                raise DockerError("no such image", 404)
            return known(ref)

        with mock.patch.object(server, "image", image):
            builds.run(self.world.app, "test")
        self.assertIn("POST /images/create", self.seen)
        self.assertNotIn(self.base_id, self.world.docker.images)

    def test_should_keep_the_base_when_it_was_there_before(self) -> None:
        builds.run(self.world.app, "test")
        self.assertNotIn("POST /images/create", self.seen)
        self.assertIn(self.base_id, self.world.docker.images)

    def test_should_never_take_its_image_from_a_registry(self) -> None:
        self.world.docker.images[self.old]["RepoDigests"] = ["mine/app@sha256:1"]
        self.world.registry["mine/app:latest"] = "sha256:stranger"
        self.assertEqual(Updates(self.world.app).run("test")["checked"], 0)

    def test_should_wait_when_the_base_is_fresh(self) -> None:
        folder = str(self.world.settings.builds_dir)
        fresh = World(BUILDS_DIR=folder, MIN_AGE="1h")
        fresh.docker, fresh.app.servers = self.world.docker, self.world.app.servers
        fresh.registry["team/base:latest"] = "sha256:base"
        builds.run(fresh.app, "test")
        self.assertEqual(self.built, 0)
        self.assertEqual(len(fresh.events("build.waiting")), 1)

    def test_should_build_nothing_when_the_server_only_tells(self) -> None:
        quiet = World(BUILDS_DIR=str(self.world.settings.builds_dir), MODE="notify")
        quiet.docker, quiet.app.servers = self.world.docker, self.world.app.servers
        quiet.registry["team/base:latest"] = "sha256:base"
        builds.run(quiet.app, "test")
        self.assertEqual(self.built, 0)

    def test_should_keep_the_old_image_when_the_new_build_is_worse(self) -> None:
        self.world.flaws = {"sha256:" + "b" * 64: [flaw()]}
        builds.run(self.world.app, "test")
        self.assertEqual(self.world.docker.running("app")["Image"], self.old)
        self.assertEqual(self.world.notifier.sent[0][1], "Blocked: mine/app")


class MainTest(unittest.TestCase):
    """The command line."""

    def test_should_say_what_is_wrong_when_a_setting_is_bad(self) -> None:
        env = {"DATA_DIR": tempfile.mkdtemp(), "MODE": "maybe"}
        with mock.patch.dict(os.environ, env), mock.patch("sys.stderr", io.StringIO()) as output:
            self.assertEqual(main(["check"]), 2)
        self.assertIn("MODE must be one of", output.getvalue())

    def test_should_fail_the_health_check_when_nothing_runs(self) -> None:
        with mock.patch.dict(os.environ, {"DATA_DIR": tempfile.mkdtemp()}):
            self.assertEqual(main(["health"]), 1)


if __name__ == "__main__":
    unittest.main()
