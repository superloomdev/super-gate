"""Which rule wins, labels, groups, a server that only tells, and the list of all apps."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tarfile
import time
import unittest
from typing import Any, BinaryIO
from unittest import mock

from super_gate import inventory, main, policy, schedule
from super_gate.docker.server import Container
from super_gate.runner import ToolError
from super_gate.scan import pieces
from super_gate.scan.remote import RemoteImage
from super_gate.settings import load
from super_gate.updates import Updates
from tests.support import World, flaw

APP = "team/app:latest"
OFF = {"super-gate.enable": "false"}
TELL = {"super-gate.mode": "notify"}
GROUP = {"super-gate.group": "team"}
HOUR = 3600


def container(labels: dict[str, str], image: dict[str, str] | None = None) -> Container:
    """One app. Docker shows the labels of the image and of the person in one list."""
    every = {**(image or {}), **labels}
    row = ("1", "app", APP, "sha256:1", "running", "Up", "web", "bridge", every, ("sha256:1",))
    return Container(*row, image_labels=image or {})


def grouped(**env: str) -> World:
    """An app and its worker in one stack, both with a new version."""
    world = World(**env)
    for name, letter in (("app", "a"), ("worker", "b")):
        image_id = world.docker.add_image(f"team/{name}", letter)
        image = f"team/{name}:latest"
        world.docker.add_container(name, image, image_id, stack="team", labels=GROUP)
    world.publish(APP, "c")
    world.publish("team/worker:latest", "d")
    return world


class RuleTest(unittest.TestCase):
    """The table in docs/configuration.md, row by row."""

    def _mode(self, labels: dict[str, str] | None = None, own: bool = False, **env: str) -> str:
        return policy.rule(load(env), container(labels or {}), own).mode

    def test_should_never_install_when_the_server_only_tells(self) -> None:
        self.assertEqual(self._mode(MODE="notify"), "notify")
        self.assertEqual(self._mode({"super-gate.mode": "update"}, MODE="notify"), "notify")
        self.assertEqual(self._mode(MODE="notify", UPDATE_IMAGES="team/*"), "notify")
        self.assertEqual(self._mode(OFF, MODE="notify"), "off")

    def test_should_take_the_stricter_list_when_an_image_is_in_several(self) -> None:
        many, one = "team/*", "team/app"
        self.assertEqual(self._mode(UPDATE_IMAGES=many, NOTIFY_IMAGES=one), "notify")
        self.assertEqual(self._mode(NOTIFY_IMAGES=many, EXCLUDE_IMAGES=one), "off")
        self.assertEqual(self._mode(UPDATE_IMAGES=many, EXCLUDE_STACKS="web"), "off")

    def test_should_take_the_setting_when_a_label_says_something_else(self) -> None:
        self.assertEqual(self._mode(OFF, UPDATE_IMAGES="team/app"), "update")
        self.assertEqual(self._mode(OFF, NOTIFY_IMAGES="team/app"), "notify")

    def test_should_follow_the_labels_when_no_setting_names_the_image(self) -> None:
        old = "com.centurylinklabs.watchtower"
        for labels, wanted in (
            ({}, "update"),
            (OFF, "off"),
            (TELL, "notify"),
            ({f"{old}.enable": "false"}, "off"),
            ({f"{old}.monitor-only": "true"}, "notify"),
        ):
            with self.subTest(labels):
                self.assertEqual(self._mode(labels), wanted)

    def test_should_need_a_label_when_the_operator_wants_to_choose(self) -> None:
        self.assertEqual(self._mode(LABEL_ENABLE="true"), "off")
        self.assertEqual(self._mode({"super-gate.enable": "true"}, LABEL_ENABLE="true"), "update")

    def test_should_only_tell_about_itself(self) -> None:
        self.assertEqual(self._mode(own=True, UPDATE_IMAGES="team/*"), "notify")

    def test_should_get_stricter_when_a_label_is_wrong(self) -> None:
        for name, value in (
            ("enable", "maybe"),
            ("mode", "updates"),
            ("min-age", "48"),
            ("health-timeout", "long"),
        ):
            with self.subTest(name):
                found = policy.rule(load({}), container({f"super-gate.{name}": value}))
                self.assertEqual(found.mode, "notify")
                self.assertIn(f"super-gate.{name}", found.why)


class LabelTest(unittest.TestCase):
    """Labels of the person count, labels of the maker only when they are stricter."""

    def test_should_ignore_a_shorter_wait_when_the_image_brings_it(self) -> None:
        bad = {"super-gate.min-age": "0s", "super-gate.group": "x", "super-gate.enable": "true"}
        settings = load({"LABEL_ENABLE": "true"})
        self.assertEqual(policy.min_age_s(settings, [container({}, bad)]), 24 * HOUR)
        self.assertEqual(container({}, bad).label("group"), "")
        self.assertEqual(policy.rule(settings, container({}, bad)).mode, "off")

    def test_should_keep_a_stricter_label_when_image_and_person_agree(self) -> None:
        self.assertEqual(policy.rule(load({}), container(OFF, OFF)).mode, "off")

    def test_should_use_the_times_of_the_labels(self) -> None:
        one = container({"super-gate.min-age": "48h", "super-gate.health-timeout": "1h"})
        other = container({"super-gate.min-age": "1h"})
        settings = load({})
        self.assertEqual(policy.min_age_s(settings, [other]), HOUR)
        self.assertEqual(policy.min_age_s(settings, [one, other]), 48 * HOUR)
        self.assertEqual(policy.health_timeout_s(settings, [one, other]), HOUR)

    def test_should_wait_as_long_as_the_label_says(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a", config={"Labels": {"super-gate.mode": "x"}})
        world.docker.add_container("app", APP, old, labels={"super-gate.min-age": "2h"})
        world.publish(APP, "b")
        self.assertEqual(Updates(world.app).run("test")["waiting"], 1)
        self.assertEqual(world.events("update.waiting")[0]["data"]["minutes_left"], 120)

    def test_should_say_which_label_is_wrong(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old, labels={"super-gate.min-age": "soon"})
        world.publish(APP, "b")
        self.assertEqual(Updates(world.app).run("test")["installed"], 0)
        self.assertIn("super-gate.min-age", world.events("label.wrong")[0]["data"]["problem"])


class GroupTest(unittest.TestCase):
    """Together or not at all."""

    def test_should_begin_the_wait_of_all_images_at_once(self) -> None:
        # Once the wait of the second image began only when the first one was done
        world = grouped(MIN_AGE="24h")
        self.assertEqual(Updates(world.app).run("test")["waiting"], 2)
        seen = world.app.state.part("first_seen")
        self.assertEqual(len(seen), 2)
        seen.update(dict.fromkeys(seen, time.time() - 25 * HOUR))
        self.assertEqual(Updates(world.app).run("test")["installed"], 2)

    def test_should_hold_all_when_one_image_is_blocked(self) -> None:
        world = grouped()
        world.flaws = {"sha256:" + "d" * 64: [flaw()]}
        numbers = Updates(world.app).run("test")
        self.assertEqual((numbers["blocked"], numbers["installed"]), (1, 0))

    def test_should_take_the_group_along_when_a_person_approves_one(self) -> None:
        world = grouped(MIN_AGE="24h")
        other = world.docker.add_image("team/other", "e")
        world.docker.add_container("other", "team/other:latest", other)
        world.publish("team/other:latest", "f")
        self.assertEqual(Updates(world.app, [APP]).run("test", [APP])["installed"], 2)
        self.assertEqual(world.docker.running("other")["Image"], other)

    def test_should_still_ask_when_another_image_starts_another_program(self) -> None:
        world = grouped()
        world.publish("team/worker:latest", "d", config={"Entrypoint": ["/agent"]})
        self.assertEqual(Updates(world.app, [APP]).run("test", [APP])["installed"], 0)
        world.publish(APP, "c")
        world.publish("team/worker:latest", "d", config={"Entrypoint": ["/agent"]})
        both = [APP, "team/worker:latest"]
        self.assertEqual(Updates(world.app, both).run("test", both)["installed"], 2)

    def test_should_not_join_apps_of_two_stacks(self) -> None:
        world = World()
        for name, letter, new in (("one", "a", "c"), ("two", "b", "d")):
            image_id = world.docker.add_image(f"team/{name}", letter)
            image = f"team/{name}:latest"
            world.docker.add_container(name, image, image_id, stack=name, labels=GROUP)
            world.publish(image, new)
        world.flaws = {"sha256:" + "d" * 64: [flaw()]}
        numbers = Updates(world.app).run("test")
        self.assertEqual((numbers["blocked"], numbers["installed"]), (1, 1))


class NotifyOnlyTest(unittest.TestCase):
    """A server on which nothing may change."""

    def test_should_change_nothing_when_it_only_tells(self) -> None:
        world = grouped(MODE="notify", MIN_FREE_SPACE="1GB")
        numbers = Updates(world.app).run("test")
        self.assertEqual((numbers["waiting"], numbers["installed"], numbers["errors"]), (2, 0, 0))
        changing = [row for row in world.docker.calls if not row.startswith(("GET ", "SAVE "))]
        self.assertEqual(changing, [])
        self.assertEqual(world.notifier.sent[0][1], "Update by hand: 2 apps")

    def test_should_still_block_when_the_new_version_is_bad(self) -> None:
        world = World(MODE="notify")
        world.docker.add_container("app", APP, world.docker.add_image("team/app", "a"))
        world.publish(APP, "b", config={"Entrypoint": ["/agent"]}, layers=["base", "a", "x"])
        self.assertEqual(Updates(world.app).run("test")["blocked"], 1)
        read = world.events("image.read")
        self.assertEqual({row["data"]["read_from"] for row in read}, {"registry", "image store"})


class RemoteTest(unittest.TestCase):
    """An image that comes from the registry as files."""

    def setUp(self) -> None:
        self.blobs: dict[str, bytes] = {}
        layer = self._add(b"layer")
        details = {"config": {"Entrypoint": ["/app"]}, "history": [{"created_by": "COPY x"}]}
        config = self._add(json.dumps({**details, "rootfs": {"diff_ids": ["sha256:d"]}}).encode())
        layers = [{"digest": layer, "size": 5}] * 2
        manifest = {"config": {"digest": config}, "layers": layers}
        self.lists: dict[str, dict[str, Any]] = {"arm": manifest, "index": {"manifests": []}}
        for system, processor, variant, digest in (
            ("unknown", "unknown", "", "proof"),
            ("linux", "amd64", "", "amd"),
            ("linux", "arm", "v6", "old"),
            ("linux", "arm", "v7", "arm"),
        ):
            place = {"os": system, "architecture": processor, "variant": variant}
            self.lists["index"]["manifests"].append({"digest": digest, "platform": place})
        self.config = config

    def _add(self, content: bytes) -> str:
        digest = f"sha256:{hashlib.sha256(content).hexdigest()}"
        self.blobs[digest] = content
        return digest

    def _open(self, **like: str) -> RemoteImage:
        def piece(_image: str, digest: str, target: BinaryIO) -> None:
            target.write(self.blobs[digest])

        return RemoteImage("a/b:1", "index", like, lambda _i, digest: self.lists[digest], piece)

    def test_should_take_the_version_for_the_processor_of_the_server(self) -> None:
        remote = self._open(Os="linux", Architecture="arm", Variant="v7")
        self.assertEqual(remote.id, self.config)
        self.assertEqual(remote.image("")["Config"]["Entrypoint"], ["/app"])
        self.assertEqual(remote.steps(""), ["COPY x"])

    def test_should_say_so_when_there_is_none_for_this_processor(self) -> None:
        with self.assertRaisesRegex(ToolError, "no version for linux/riscv64"):
            self._open(Os="linux", Architecture="riscv64")

    def test_should_write_a_copy_that_holds_everything(self) -> None:
        file = io.BytesIO()
        self._open(Os="linux", Architecture="arm", Variant="v7").export("", file, 1)
        file.seek(0)
        with tarfile.open(fileobj=file) as archive:
            names = archive.getnames()
            listed = archive.extractfile("manifest.json")
            row = json.loads(listed.read())[0] if listed else {}
        self.assertEqual(len(names), 3)
        self.assertEqual(len(row["Layers"]), 2)
        self.assertLessEqual({row["Config"], *row["Layers"]}, set(names))
        self.assertTrue(row["Config"].startswith(pieces.FOLDER))


class InventoryTest(unittest.TestCase):
    """Every app with its rule and its state."""

    def _world(self) -> World:
        world = World(MIN_AGE="24h", NOTIFY_IMAGES="team/hand")
        for name, old, new in (
            ("same", "a", "a"),
            ("fresh", "b", "c"),
            ("bad", "d", "e"),
            ("hand", "f", "1"),
            ("off", "2", "3"),
        ):
            image_id = world.docker.add_image(f"team/{name}", old)
            labels = OFF if name == "off" else {}
            labels = {"super-gate.min-age": "0"} if name in ("bad", "hand") else labels
            world.docker.add_container(name, f"team/{name}:latest", image_id, labels=labels)
            if old != new:
                image_id = world.publish(f"team/{name}:latest", new)
            world.registry[f"team/{name}:latest"] = "sha256:" + new.upper() * 64
            if name == "bad":
                world.flaws = {image_id: [flaw()]}
        Updates(world.app).run("test")
        return world

    def test_should_show_the_state_and_the_rule_of_every_app(self) -> None:
        found, silent = inventory.rows(self._world().app)
        states = {row["app"]: (row["state"], row["mode"]) for row in found}
        wanted = {
            "same": ("up to date", "update"),
            "fresh": ("too fresh, waits", "update"),
            "bad": ("blocked", "update"),
            "hand": ("waits for you", "notify"),
            "off": ("not checked", "off"),
        }
        self.assertEqual((states, silent), (wanted, []))
        row = next(row for row in found if row["app"] == "bad")
        self.assertIn("more known vulnerabilities", row["detail"])
        self.assertEqual(row["vulnerabilities"]["critical"], 0)
        text = inventory.text(found, silent)
        self.assertIn("# 5 apps on local", text)
        self.assertLess(text.index("- bad: **blocked**"), text.index("- fresh: too fresh"))
        self.assertIn("because: a label switches updates off", text)

    def test_should_show_the_last_update(self) -> None:
        world = World()
        world.docker.add_container("app", APP, world.docker.add_image("team/app", "a"))
        world.publish(APP, "b")
        Updates(world.app).run("test")
        row = inventory.rows(world.app)[0][0]
        self.assertEqual((row["state"], row["last_update"]["result"]), ("up to date", "installed"))

    def test_should_send_a_short_report_when_its_time_comes(self) -> None:
        world = self._world()
        world.notifier.sent.clear()
        main._send_report(world.app)
        tag, title, body = world.notifier.sent[0]
        self.assertEqual((tag, title), ("updates", "Report: 5 apps on local"))
        self.assertIn("• hand: waits for you", body)
        self.assertNotIn("• same", body)

    def test_should_print_json_when_a_program_asks(self) -> None:
        world, output = self._world(), io.StringIO()
        env = {"DATA_DIR": str(world.folder)}
        with (
            mock.patch.dict(os.environ, env),
            mock.patch("super_gate.main.build", return_value=world.app),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(main.main(["report", "--apps", "--json"]), 0)
        self.assertEqual(len(json.loads(output.getvalue())), 5)


class ServeTest(unittest.TestCase):
    """The start of the service."""

    def test_should_tell_the_new_name_when_an_old_one_is_used(self) -> None:
        world = World(MIN_AGE_MINUTES="5", CHECK_TIMES="never")
        with mock.patch.object(schedule, "forever"), mock.patch("signal.signal"):
            main._serve(world.app, mock.Mock())
        old = {row["data"]["old"]: row["data"]["new"] for row in world.events("setting.old_name")}
        self.assertEqual(old, {"CHECK_TIMES": "CHECK_SCHEDULE"})


if __name__ == "__main__":
    unittest.main()
