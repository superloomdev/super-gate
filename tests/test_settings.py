"""How a person writes times, sizes and schedules, and the old names of settings."""

from __future__ import annotations

import datetime
import re
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar

from super_gate import cron, renamed, values
from super_gate.settings import SettingsError, load

MONDAY = datetime.datetime(2026, 12, 28, 12, 0)


class ValuesTest(unittest.TestCase):
    """Numbers with their unit."""

    def test_should_read_times_and_sizes(self) -> None:
        for text, wanted in (("30s", 30), ("15m", 900), ("1d12h", 129_600), ("2w", 1_209_600)):
            self.assertEqual(values.seconds(text), wanted)
        self.assertEqual(values.seconds("0"), 0)
        self.assertEqual((values.size("5GB"), values.size("500 mb")), (5 * 10**9, 5 * 10**8))

    def test_should_refuse_when_the_unit_is_missing_or_unknown(self) -> None:
        for text in ("", "24", "24 hours", "h", "-1h", "1.5h", "1y"):
            with self.subTest(text), self.assertRaises(ValueError):
                values.seconds(text)
        for text in ("", "5", "5G", "-5GB"):
            with self.subTest(text), self.assertRaises(ValueError):
                values.size(text)


class CronTest(unittest.TestCase):
    """The five fields."""

    def _next(self, line: str, now: datetime.datetime = MONDAY) -> str:
        moment = cron.parse(line).after(now)
        return f"{moment:%Y-%m-%d %H:%M}" if moment else ""

    def test_should_find_the_next_moment(self) -> None:
        for line, wanted in (
            ("0 */6 * * *", "2026-12-28 18:00"),
            ("0 12 * * *", "2026-12-29 12:00"),
            ("1 12 * * *", "2026-12-28 12:01"),
            ("30 2,14 * * *", "2026-12-28 14:30"),
            ("0 9 * * 1-5", "2026-12-29 09:00"),
            ("0 9 * * 7", "2027-01-03 09:00"),
            ("0 0 1 */3 *", "2027-01-01 00:00"),
            ("@daily", "2026-12-29 00:00"),
            ("0 0 29 2 *", "2028-02-29 00:00"),
        ):
            with self.subTest(line):
                self.assertEqual(self._next(line), wanted)

    def test_should_take_either_when_day_and_weekday_are_given(self) -> None:
        # The rule of cron: on the 15th, and on every Friday
        self.assertEqual(self._next("0 0 15 * 5"), "2027-01-01 00:00")

    def test_should_refuse_when_a_line_makes_no_sense(self) -> None:
        for line in ("", "* * * *", "60 * * * *", "5-1 * * * *", "*/0 * * * *", "0 0 31 2 *", "a"):
            with self.subTest(line), self.assertRaises(ValueError):
                cron.parse(line)


class OldNamesTest(unittest.TestCase):
    """Settings of version 0.1 still work."""

    OLD: ClassVar[dict[str, str]] = {
        "DOCKER_HOST": "tcp://proxy:2375",
        "CHECK_TIMES": "02:00,14:30",
        "AUDIT_TIMES": "never",
        "CHECK_ON_START": "yes",
        "MIN_AGE_MINUTES": "90",
        "GROUPS": "a/b+a/c",
        "SCAN_TIMEOUT_S": "900",
        "HEALTH_WAIT_S": "60",
        "STABLE_S": "5",
        "KEEP_OLD_DAYS": "0",
        "MIN_FREE_GB": "7",
        "LOG_KEEP_DAYS": "10",
        "NOTIFY_URL": "http://x",
        "NOTIFY_FORMAT": "ntfy",
        "NOTIFY_TOKEN": "t",
    }

    def test_should_mean_the_same_as_the_new_name(self) -> None:
        new = {
            "PROVIDER_ADDRESS": "tcp://proxy:2375",
            "CHECK_SCHEDULE": "0 2 * * *; 30 14 * * *",
            "AUDIT_SCHEDULE": "off",
            "RUN_ON_START": "true",
            "MIN_AGE": "90m",
            "UPDATE_GROUPS": "a/b+a/c",
            "SCAN_TIMEOUT": "15m",
            "HEALTH_TIMEOUT": "1m",
            "STABLE_PERIOD": "5s",
            "KEEP_PREVIOUS": "0",
            "MIN_FREE_SPACE": "7GB",
            "LOG_RETENTION": "10d",
            "NOTIFICATION_URL": "http://x",
            "NOTIFICATION_TYPE": "ntfy",
            "NOTIFICATION_TOKEN": "t",
        }
        old, settings = load(self.OLD), load(new)
        for name in settings.__dataclass_fields__:
            if name != "old_names":
                with self.subTest(name):
                    self.assertEqual(getattr(old, name), getattr(settings, name))
        self.assertEqual(settings.old_names, {})

    def test_should_cover_every_old_name(self) -> None:
        names = {name.removesuffix("_FILE") for name in renamed.RENAMED}
        self.assertEqual(names, set(self.OLD))

    def test_should_take_the_new_name_when_both_are_set(self) -> None:
        settings = load({"MIN_AGE": "2h", "MIN_AGE_MINUTES": "5"})
        self.assertEqual((settings.min_age_s, settings.old_names), (7200, {}))

    def test_should_name_the_setting_that_the_person_used(self) -> None:
        for name, value in (("SCAN_TIMEOUT_S", "0"), ("MIN_AGE_MINUTES", "1h"), ("GROUPS", "a")):
            with self.subTest(name), self.assertRaisesRegex(SettingsError, f"^{name} "):
                load({name: value})

    def test_should_list_old_and_new_in_the_documents(self) -> None:
        root = Path(__file__).resolve().parent.parent
        text = (root / "docs/configuration.md").read_text(encoding="utf-8")
        part = text.split("## Old names", 1)[1]
        rows = re.findall(r"^\| `([A-Z_]+)[^`]*` \| `([A-Z_]+)[^`]*` \|", part, flags=re.MULTILINE)
        wanted = {
            (old, new) for old, (new, _) in renamed.RENAMED.items() if not old.endswith("_FILE")
        }
        self.assertEqual(set(rows), wanted)


class ConnectionTest(unittest.TestCase):
    """PROVIDER says how the server is reached. Nothing is guessed."""

    PORTAINER: ClassVar[dict[str, str]] = {
        "SERVER_NAME": "home",
        "PROVIDER": "portainer",
        "PROVIDER_ADDRESS": "https://p/",
        "PROVIDER_KEY": "secret",
        "PROVIDER_ENDPOINT_ID": "2",
        "PROVIDER_TLS_VERIFY": "false",
    }

    def test_should_use_the_socket_of_docker_when_nothing_is_set(self) -> None:
        server = load({}).servers[0]
        found = (server.name, server.provider, server.address)
        self.assertEqual(found, ("local", "docker", "unix:///var/run/docker.sock"))

    def test_should_use_portainer_when_it_is_the_provider(self) -> None:
        server = load(self.PORTAINER).servers[0]
        found = (server.name, server.provider, server.address, server.endpoint, server.verify_tls)
        self.assertEqual(found, ("home", "portainer", "https://p", 2, False))
        self.assertNotIn("secret", repr(server) + str(load(self.PORTAINER).public()))

    def test_should_name_everything_that_is_missing_at_once(self) -> None:
        with self.assertRaises(SettingsError) as caught:
            load({"PROVIDER": "portainer"})
        for name in ("PROVIDER_ADDRESS", "PROVIDER_KEY_FILE", "PROVIDER_ENDPOINT_ID"):
            self.assertIn(name, str(caught.exception))

    def test_should_refuse_when_the_settings_belong_to_the_other_provider(self) -> None:
        for name in ("PROVIDER_KEY", "PROVIDER_ENDPOINT_ID"):
            with self.subTest(name), self.assertRaisesRegex(SettingsError, name):
                load({name: "2"})
        with self.assertRaisesRegex(SettingsError, "PROVIDER must be one of"):
            load({"PROVIDER": "podman"})

    def test_should_refuse_when_two_ways_are_set(self) -> None:
        path = Path(tempfile.mkdtemp()) / "servers.json"
        path.write_text('[{"name": "a", "address": "tcp://a"}]')
        self.assertEqual(load({"SERVERS_FILE": str(path)}).servers[0].provider, "docker")
        with self.assertRaisesRegex(SettingsError, "both"):
            load({**self.PORTAINER, "SERVERS_FILE": str(path)})

    def test_should_check_every_entry_of_the_file(self) -> None:
        path = Path(tempfile.mkdtemp()) / "servers.json"
        path.write_text('[{"name": "a", "provider": "portainer", "address": "https://p"}]')
        with self.assertRaisesRegex(SettingsError, "a uses portainer, but key"):
            load({"SERVERS_FILE": str(path)})


if __name__ == "__main__":
    unittest.main()
