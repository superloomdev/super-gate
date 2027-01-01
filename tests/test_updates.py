"""The gate: what comes in, what stays out, and what happens when something breaks."""

from __future__ import annotations

import time
import unittest

from super_gate import report
from super_gate.updates import Updates
from tests.support import World, flaw

APP = "team/app:latest"


class InstallTest(unittest.TestCase):
    """New versions that are fine."""

    def test_should_install_when_the_new_version_is_clean(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        new = world.publish(APP, "b")
        numbers = Updates(world.app).run("test")
        self.assertEqual(numbers["installed"], 1)
        self.assertEqual(world.docker.running("app")["Image"], new)
        self.assertEqual(len(world.docker.containers), 1)
        self.assertEqual(world.notifier.sent[0][0], "updates")
        self.assertIn(f"• {APP} on local", world.notifier.sent[0][2])
        back = world.events("update.installed")[0]["data"]["back"]
        self.assertEqual(back, f"docker tag {old} {APP}")

    def test_should_do_nothing_when_the_version_runs_already(self) -> None:
        world = World()
        image_id = world.publish(APP, "a")
        world.docker.add_container("app", APP, image_id)
        numbers = Updates(world.app).run("test")
        self.assertEqual((numbers["checked"], numbers["new"]), (1, 0))
        self.assertNotIn("POST /images/create", world.docker.calls)

    def test_should_install_flaws_when_the_old_version_is_not_better(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        new = world.publish(APP, "b")
        world.flaws = {old: [flaw("CVE-1"), flaw("CVE-2")], new: [flaw("CVE-1"), flaw("CVE-3")]}
        self.assertEqual(Updates(world.app).run("test")["installed"], 1)

    def test_should_update_every_moving_tag_when_it_is_not_called_latest(self) -> None:
        world = World()
        old = world.docker.add_image("postgres", "a")
        world.docker.add_container("db", "postgres:18", old)
        world.publish("postgres:18", "b")
        self.assertEqual(Updates(world.app).run("test")["installed"], 1)

    def test_should_never_leave_the_tag_when_newer_ones_exist(self) -> None:
        # 18 gets the next 18.x and never 19. A full version stays as it is
        world = World()
        old = world.docker.add_image("postgres", "a")
        for name, tag in (("major", "18"), ("exact", "18.1.0")):
            world.docker.add_container(name, f"postgres:{tag}", old)
        world.registry["postgres:18.1.0"] = "sha256:" + "A" * 64
        new = world.publish("postgres:18", "b")
        world.publish("postgres:19", "c")
        world.publish("postgres:latest", "c")
        self.assertEqual(Updates(world.app).run("test")["installed"], 1)
        found = {name: world.docker.running(name) for name in ("major", "exact")}
        self.assertEqual((found["major"]["Image"], found["exact"]["Image"]), (new, old))
        self.assertEqual(found["major"]["Config"]["Image"], "postgres:18")

    def test_should_keep_the_old_version_for_days_when_updated(self) -> None:
        world = World(KEEP_PREVIOUS="3d")
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        world.publish(APP, "b")
        Updates(world.app).run("test")
        self.assertIn(old, world.docker.images)
        world.app.state.part("previous")[f"local|{old}"]["since"] = time.time() - 4 * 86400
        Updates(world.app).run("test")
        self.assertNotIn(old, world.docker.images)


class BlockTest(unittest.TestCase):
    """New versions that must stay out."""

    def test_should_block_when_a_program_was_put_in_front(self) -> None:
        # A compromised image: one layer more, another start, no known flaw
        world = World()
        start = {"Entrypoint": ["/entrypoint.sh"], "Cmd": ["/run.sh"]}
        old = world.docker.add_image("team/app", "a", config=start, layers=["1", "2"])
        world.docker.add_container("app", APP, old)
        bad = {"Entrypoint": ["/usr/local/bin/agent", "/entrypoint.sh", "/run.sh"]}
        steps = ["COPY app /app", "COPY agent-bin /usr/local/bin/agent"]
        new = world.publish(
            APP, "b", config={**bad, "Cmd": []}, layers=["1", "2", "3"], steps=steps
        )
        self.assertEqual(Updates(world.app).run("test")["blocked"], 1)
        self.assertEqual(world.docker.running("app")["Image"], old)
        self.assertNotIn(new, world.docker.images)

        # The log explains the attack to somebody who reads it later
        change = world.events("update.compared")[0]["data"]["change"]
        self.assertTrue(change["only_added"])
        self.assertEqual(change["steps_added"], [steps[1]])
        self.assertIn("1 layer(s) put on top", world.events("update.blocked")[0]["message"])

    def test_should_block_when_the_new_version_has_more_flaws(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        new = world.publish(APP, "b")
        world.flaws = {new: [flaw()]}
        self.assertEqual(Updates(world.app).run("test")["blocked"], 1)

    def test_should_block_when_a_package_is_malicious_in_both_versions(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        new = world.publish(APP, "b")
        bad = [flaw("MAL-2026-1", malicious=True)]
        world.flaws = {old: bad, new: bad}
        self.assertEqual(Updates(world.app).run("test")["blocked"], 1)

    def test_should_tell_a_blocked_version_once(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        new = world.publish(APP, "b")
        world.flaws = {new: [flaw()]}
        Updates(world.app).run("test")
        world.publish(APP, "b")
        world.app.state.part("judged").clear()
        Updates(world.app).run("test")
        self.assertEqual(len(world.notifier.sent), 1)
        self.assertEqual(len(world.events("update.blocked")), 2)

    def test_should_not_download_again_when_a_version_was_judged_today(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        world.flaws = {world.publish(APP, "b"): [flaw()]}
        Updates(world.app).run("test")
        self.assertEqual(Updates(world.app).run("test")["waiting"], 1)
        self.assertEqual(world.docker.calls.count("POST /images/create"), 1)

    def test_should_install_when_a_person_approved_the_new_start(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        world.publish(APP, "b", config={"Entrypoint": ["/new"]})
        numbers = Updates(world.app, approved=["team/app"]).run("test", ["team/app"])
        self.assertEqual(numbers["installed"], 1)

    def test_should_hold_the_group_when_one_image_is_blocked(self) -> None:
        world = World(UPDATE_GROUPS="team/app+team/worker")
        for name, letter in (("app", "a"), ("worker", "b")):
            image_id = world.docker.add_image(f"team/{name}", letter)
            world.docker.add_container(name, f"team/{name}:latest", image_id, stack="team")
        bad = world.publish("team/worker:latest", "c")
        world.publish(APP, "d")
        world.flaws = {bad: [flaw()]}
        numbers = Updates(world.app).run("test")
        self.assertEqual((numbers["blocked"], numbers["waiting"], numbers["installed"]), (1, 1, 0))


class ProblemTest(unittest.TestCase):
    """Updates that go wrong."""

    def test_should_put_the_old_container_back_when_the_new_one_cannot_start(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        world.docker.broken_start.add(world.publish(APP, "b"))
        self.assertEqual(Updates(world.app).run("test")["failed"], 1)
        self.assertEqual(world.docker.running("app")["Image"], old)
        self.assertEqual(world.docker.running("app")["status"], "Up 1 second")
        self.assertEqual(world.notifier.sent[0][0], "critical")

    def test_should_say_failed_when_the_new_container_is_sick(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        world.docker.sick_images.add(world.publish(APP, "b"))
        Updates(world.app).run("test")
        self.assertIn("unhealthy", world.events("update.failed")[0]["data"]["problem"])

    def test_should_not_try_again_when_a_version_failed(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        world.docker.broken_start.add(world.publish(APP, "b"))
        Updates(world.app).run("test")
        self.assertEqual(Updates(world.app).run("test")["waiting"], 1)
        world.publish(APP, "c")
        self.assertEqual(Updates(world.app).run("test")["installed"], 1)

    def test_should_go_on_when_one_registry_is_silent(self) -> None:
        world = World()
        for name, letter in (("app", "a"), ("other", "b")):
            image_id = world.docker.add_image(f"team/{name}", letter)
            world.docker.add_container(name, f"team/{name}:latest", image_id)
        world.publish("team/other:latest", "c")
        numbers = Updates(world.app).run("test")
        self.assertEqual((numbers["errors"], numbers["installed"]), (1, 1))

    def test_should_tell_a_silent_registry_when_it_lasts(self) -> None:
        world = World()
        image_id = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, image_id)
        for _ in range(4):
            Updates(world.app).run("test")
        self.assertEqual([row[1] for row in world.notifier.sent], [f"Cannot check {APP}"])

    def test_should_refuse_when_others_use_the_network_of_the_container(self) -> None:
        world = World()
        old = world.docker.add_image("team/vpn", "a")
        number = world.docker.add_container("vpn", "team/vpn:latest", old)
        world.docker.add_container("app", APP, old, network=f"container:{number}")
        world.publish("team/vpn:latest", "b")
        world.registry[APP] = "sha256:" + "A" * 64
        Updates(world.app).run("test")
        self.assertEqual(world.docker.running("vpn")["Image"], old)
        self.assertIn("shares its network", world.events("update.failed")[0]["message"])


class ChoiceTest(unittest.TestCase):
    """Settings and labels that keep an update out."""

    def _one(self, world: World, **changes: object) -> dict[str, int]:
        # One container with a new version
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old, **changes)
        world.publish(APP, "b")
        return Updates(world.app).run("test")

    def test_should_leave_a_container_when_its_label_says_so(self) -> None:
        for label in ("super-gate.enable", "com.centurylinklabs.watchtower.enable"):
            with self.subTest(label):
                self.assertEqual(self._one(World(), labels={label: "false"})["checked"], 0)

    def test_should_leave_a_container_when_a_setting_says_so(self) -> None:
        self.assertEqual(self._one(World(EXCLUDE_IMAGES="team/*"))["checked"], 0)
        self.assertEqual(self._one(World(EXCLUDE_STACKS="web"), stack="web")["checked"], 0)

    def test_should_only_tell_when_a_person_wants_to_decide(self) -> None:
        for world, changes in (
            (World(MODE="notify"), {}),
            (World(NOTIFY_IMAGES="team/app"), {}),
            (World(), {"labels": {"super-gate.mode": "notify"}}),
        ):
            numbers = self._one(world, **changes)
            self.assertEqual((numbers["installed"], numbers["waiting"]), (0, 1))
            self.assertEqual(world.notifier.sent[0][0], "updates")

    def test_should_wait_when_the_version_is_younger_than_the_setting(self) -> None:
        world = World(MIN_AGE="24h")
        self.assertEqual(self._one(world)["waiting"], 1)
        self.assertNotIn("POST /images/create", world.docker.calls)
        seen = world.app.state.part("first_seen")
        seen[next(iter(seen))] = time.time() - 25 * 3600
        self.assertEqual(Updates(world.app).run("test")["installed"], 1)

    def test_should_only_tell_when_a_new_version_of_itself_exists(self) -> None:
        world = World()
        old = world.docker.add_image("superloomdev/super-gate", "a")
        world.docker.add_container("gate", "superloomdev/super-gate:latest", old)
        world.publish("superloomdev/super-gate:latest", "b")
        self.assertEqual(Updates(world.app).run("test")["installed"], 0)
        self.assertEqual(world.notifier.sent[0][1], "Update by hand: 1 app")


class ManualTest(unittest.TestCase):
    """Apps that a person updates."""

    def _states(self, world: World) -> dict[str, tuple[str, str]]:
        # The list of the last run
        apps = world.events("manual.listed")[-1]["data"]["apps"]
        return {app["image"]: (app["state"], app["why"]) for app in apps}

    def test_should_tell_once_when_a_chosen_image_has_an_off_label(self) -> None:
        # A VPN container that must never be replaced alone, but that nobody should forget
        world = World(NOTIFY_IMAGES="team/vpn")
        old = world.docker.add_image("team/vpn", "a")
        off = {"com.centurylinklabs.watchtower.enable": "false"}
        world.docker.add_container("vpn", "team/vpn:latest", old, labels=off)
        for _ in range(2):
            world.publish("team/vpn:latest", "b")
            Updates(world.app).run("test")
        self.assertEqual(world.docker.running("vpn")["Image"], old)
        self.assertEqual(len(world.notifier.sent), 1)
        self.assertEqual(self._states(world)["team/vpn:latest"][0], "a new version waits for you")
        text = report.summary(world.folder, 1)
        self.assertIn("## Updated by hand: 1, with a new version: 1", text)

    def test_should_list_an_image_when_it_was_built_on_the_server(self) -> None:
        world = World()
        image_id = world.docker.add_image("home/tool", "a")
        world.docker.images[image_id]["RepoDigests"] = []
        world.docker.add_container("tool", "home/tool:local", image_id)
        Updates(world.app).run("test")
        wanted = ("not checked", "it was built on the server")
        self.assertEqual(self._states(world)["home/tool:local"], wanted)

    def test_should_not_ask_a_registry_when_the_image_was_built_here(self) -> None:
        # The newer image store has a digest for it. A stranger has published the same name
        world = World()
        image_id = world.docker.add_image("home/tool", "a")
        world.docker.images[image_id]["Identity"] = {"Build": [{"Ref": "x"}]}
        world.docker.add_container("tool", "home/tool:latest", image_id)
        world.publish("home/tool:latest", "b")
        numbers = Updates(world.app).run("test")
        self.assertEqual((numbers["checked"], numbers["installed"], numbers["errors"]), (0, 0, 0))
        wanted = ("not checked", "it was built on the server")
        self.assertEqual(self._states(world)["home/tool:latest"], wanted)
        world.docker.images[image_id]["Identity"] = {"Pull": [{"Repository": "home/tool"}]}
        self.assertEqual(Updates(world.app).run("test")["installed"], 1)

    def test_should_say_blocked_or_up_to_date_when_it_knows(self) -> None:
        world = World(NOTIFY_IMAGES="team/*")
        for name, letter in (("bad", "a"), ("same", "b")):
            image_id = world.docker.add_image(f"team/{name}", letter)
            world.docker.add_container(name, f"team/{name}:latest", image_id)
        world.flaws = {world.publish("team/bad:latest", "c"): [flaw()]}
        world.registry["team/same:latest"] = "sha256:" + "B" * 64
        Updates(world.app).run("test")
        states = {image: state for image, (state, _) in self._states(world).items()}
        wanted = {"team/bad:latest": "a new version was blocked", "team/same:latest": "up to date"}
        self.assertEqual(states, wanted)


class SpaceTest(unittest.TestCase):
    """A download must not fill the disk."""

    def _world(self, free_gb: int) -> World:
        # One app of 50 MB with a new version, and 1 GB that must stay free
        world = World(MIN_FREE_SPACE="1GB")
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", APP, old)
        world.publish(APP, "b")
        world.docker.free_kb = free_gb * 1_000_000
        return world

    def test_should_wait_and_tell_once_when_the_disk_is_nearly_full(self) -> None:
        world = self._world(1)
        for _ in range(2):
            self.assertEqual(Updates(world.app).run("test")["waiting"], 1)
        self.assertNotIn("POST /images/create", world.docker.calls)
        self.assertEqual([row[0] for row in world.notifier.sent], ["critical"])
        self.assertEqual(len(world.events("update.no_space")), 2)

    def test_should_update_when_there_is_room_or_nobody_knows(self) -> None:
        for free_gb in (30, 0):
            self.assertEqual(Updates(self._world(free_gb).app).run("test")["installed"], 1)


class MessageTest(unittest.TestCase):
    """One message for a run, not one for each server."""

    def test_should_send_one_message_when_many_apps_are_updated(self) -> None:
        world = World()
        for name, letter in (("one", "a"), ("two", "b")):
            image_id = world.docker.add_image(f"team/{name}", letter)
            world.docker.add_container(name, f"team/{name}:latest", image_id)
            world.publish(f"team/{name}:latest", letter.replace("a", "c").replace("b", "d"))
        Updates(world.app).run("test")
        self.assertEqual([row[1] for row in world.notifier.sent], ["2 apps updated"])
        self.assertIn("• team/one:latest on local\n• team/two:latest", world.notifier.sent[0][2])


if __name__ == "__main__":
    unittest.main()
