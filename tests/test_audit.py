"""The daily audit, the log and the summary for a reader."""

from __future__ import annotations

import datetime
import json
import tempfile
import unittest
from pathlib import Path

from super_gate import audit, report
from super_gate.events import EventLog, read
from super_gate.updates import Updates
from tests.support import World, flaw


class AuditTest(unittest.TestCase):
    """Everything that runs, told once."""

    def setUp(self) -> None:
        self.world = World()
        self.image = self.world.docker.add_image("team/app", "a")
        self.world.docker.add_container("app", "team/app:latest", self.image)
        self.world.docker.add_container("copy", "team/app:latest", self.image)

    def test_should_scan_once_when_two_containers_share_an_image(self) -> None:
        self.assertEqual(audit.run(self.world.app, "test")["images"], 1)

    def test_should_tell_a_flaw_once(self) -> None:
        self.world.flaws = {self.image: [flaw("CVE-1")]}
        self.assertEqual(audit.run(self.world.app, "test")["new"], 1)
        self.assertEqual(audit.run(self.world.app, "test")["new"], 0)
        self.world.flaws = {self.image: [flaw("CVE-1"), flaw("CVE-2")]}
        self.assertEqual(audit.run(self.world.app, "test")["new"], 1)
        self.assertEqual(len(self.world.notifier.sent), 2)
        self.assertIn("CVE-2", self.world.notifier.sent[1][2])
        self.assertEqual(self.world.events("flaw.new")[1]["data"]["flaws"], ["CVE-2"])

    def test_should_stay_silent_when_a_flaw_has_no_fix(self) -> None:
        self.world.flaws = {self.image: [flaw(fixed_in="")]}
        audit.run(self.world.app, "test")
        self.assertEqual(self.world.notifier.sent, [])

    def test_should_download_nothing(self) -> None:
        audit.run(self.world.app, "test")
        self.assertNotIn("POST /images/create", self.world.docker.calls)


class LogTest(unittest.TestCase):
    """The file that programs and AI agents read."""

    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp())

    def test_should_have_the_same_head_in_every_line(self) -> None:
        log = EventLog(self.folder)
        with log.run() as number:
            log.write("a.b", "One.", image="x")
        row = next(iter(read(self.folder, 1)))
        self.assertEqual(set(row), {"time", "level", "event", "run", "message", "data"})
        self.assertEqual((row["run"], row["data"]), (number, {"image": "x"}))
        self.assertIsNotNone(datetime.datetime.fromisoformat(row["time"]).tzinfo)

    def test_should_leave_out_a_line_when_it_is_damaged(self) -> None:
        log = EventLog(self.folder)
        log.write("a.b", "One.")
        path = next(self.folder.iterdir())
        path.write_text(path.read_text() + '{"half": ')
        self.assertEqual(len(list(read(self.folder, 1))), 1)

    def test_should_delete_files_when_they_are_too_old(self) -> None:
        (self.folder / "events-2020-01-01.jsonl").write_text("{}\n")
        log = EventLog(self.folder, keep_days=5)
        log.write("a.b", "One.")
        log.forget_old()
        self.assertEqual(len(list(self.folder.iterdir())), 1)


class ReportTest(unittest.TestCase):
    """The log in a form that answers questions."""

    def test_should_explain_a_blocked_image_from_the_log_alone(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a", layers=["1"])
        world.docker.add_container("app", "team/app:latest", old)
        bad = {"Entrypoint": ["/bin/thief", "/app"]}
        steps = ["COPY app /app", "COPY thief /bin/thief"]
        world.publish("team/app:latest", "b", config=bad, layers=["1", "2"], steps=steps)
        Updates(world.app).run("test")
        audit.run(world.app, "test")
        text = report.history(world.folder, "team/app", 1)
        for part in (
            "starts another program",
            "now `/bin/thief /app run`",
            "`COPY thief /bin/thief`",
        ):
            self.assertIn(part, text)
        whole = report.summary(world.folder, 1)
        self.assertIn("**Blocked** `team/app:latest` on local", whole)
        self.assertIn("need attention: 0 of 1", whole)

    def test_should_show_the_new_version_when_it_was_installed(self) -> None:
        world = World()
        old = world.docker.add_image("team/app", "a")
        world.docker.add_container("app", "team/app:latest", old)
        world.publish("team/app:latest", "b")
        world.flaws = {old: [flaw()]}
        Updates(world.app).run("test")
        self.assertIn("need attention: 0 of 1", report.summary(world.folder, 1))

    def test_should_say_so_when_the_log_knows_nothing(self) -> None:
        self.assertIn("nothing about this image", report.history(World().folder, "x", 1))

    def test_should_write_no_secret_setting(self) -> None:
        world = World(NOTIFY_URL="https://notify.example.com/secret-path")
        self.assertNotIn("secret-path", json.dumps(world.settings.public()))
        self.assertNotIn("secret-path", repr(world.settings))


if __name__ == "__main__":
    unittest.main()
