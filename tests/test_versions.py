"""The program that finds old versions of everything that this project is built with."""

from __future__ import annotations

import datetime
import importlib.util
import re
import sys
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SHA = "ab" * 20
PYTHON = """Tags: 99.2.0a1-alpine, 99.2-rc-alpine
Tags: 99.1.3-alpine3.99, 99.1-alpine3.99, 99.1.3-alpine, 99.1-alpine, alpine
"""


def load() -> Any:
    """Loads the script, whose name is not one for an import."""
    spec = importlib.util.spec_from_file_location("versions", ROOT / "scripts/update-versions.py")
    if spec is None or spec.loader is None:
        raise ImportError("scripts/update-versions.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["versions"] = module
    spec.loader.exec_module(module)
    return module


versions = load()


class FakeWeb:
    """Makers that published version 99 of everything."""

    def __init__(self, version: str = "99.1.0", days: int = 30, sums: str = "c" * 64) -> None:
        self.version, self.days, self.sums = version, days, sums
        self.both = (version, "0.0.1")

    def __call__(self, url: str) -> str:
        if url.endswith("/python"):
            return PYTHON
        if url.endswith(("/alpine", "/registry")):
            return "Tags: 20990101, edge\nTags: 99.1.3, 99.1, 99, latest\n"
        if url.endswith("README.md"):
            return "| x64 | `ubuntu-latest` or `ubuntu-99.04` |"
        if "/info/refs?" in url:
            pairs = ("e" * 40, ""), (SHA, "^{}")
            return "".join(f"{c} refs/tags/v{v}{end}\n" for v in self.both for c, end in pairs)
        if url.endswith("/releases.atom"):
            rows = ((self.version, self.days), ("99", 90), ("99.2.0-rc1", 90), ("0.0.1", 90))
            return "".join(self._row(*row) for row in rows)
        return self._sums()

    def _row(self, version: str, days: int) -> str:
        moment = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=days)
        link = f'<link href="https://github.com/a/b/releases/tag/v{version}"/>'
        return f"<entry><updated>{moment:%Y-%m-%dT%H:%M:%SZ}</updated>{link}</entry>"

    def _sums(self) -> str:
        files = [name for _, _, _, rows in versions.SCANNERS for name in rows.values()]
        both = [name.format(v=version) for name in files for version in self.both]
        return "\n".join(f"{self.sums}  {name}" for name in both)


class VersionsTest(unittest.TestCase):
    """Nothing old stays without a word."""

    def test_should_find_and_change_everything(self) -> None:
        project = versions.Project(ROOT)
        rows = versions.look(project, FakeWeb())
        self.assertEqual([row.name for row in rows if row.now == row.newest], [])
        docker = project.text("Dockerfile")
        self.assertIn("FROM python:99.1-alpine\n", docker)
        self.assertEqual(docker.count("_VERSION=99.1.0\n"), len(versions.SCANNERS))
        self.assertEqual(docker.count("=" + "c" * 64), 2 * len(versions.SCANNERS))
        for name in project.workflows():
            with self.subTest(name):
                text = project.text(name)
                self.assertEqual(set(re.findall(r"runs-on: (\S+)", text)), {"ubuntu-99.04"})
                self.assertEqual(set(re.findall(r"uses: \S+@(.+)", text)), {f"{SHA} # v99.1.0"})
        self.assertEqual(
            versions.look(project, FakeWeb()),
            [versions.Row(row.name, row.newest, row.newest) for row in rows],
        )

    def test_should_wait_a_week_and_say_so(self) -> None:
        project = versions.Project(ROOT)
        rows = versions.look(project, FakeWeb(days=2))
        trivy = next(row for row in rows if row.name == "Trivy")
        self.assertEqual((trivy.newest, trivy.younger), ("0.0.1", "99.1.0"))

    def test_should_stop_when_the_same_version_has_other_content(self) -> None:
        project = versions.Project(ROOT)
        versions.look(project, FakeWeb())
        with self.assertRaisesRegex(SystemExit, "another checksum"):
            versions.look(project, FakeWeb(sums="d" * 64))

    def test_should_stop_when_a_place_is_gone(self) -> None:
        with self.assertRaisesRegex(SystemExit, "no place"):
            versions.Project(ROOT).swap("Dockerfile", r"^FROM nothing:(.*)$", "1")

    def test_should_take_the_commit_of_a_tag_without_a_signature_too(self) -> None:
        text = f"003e{'1' * 40} refs/tags/v1.0\n003e{SHA} refs/tags/v1.0.1\n"
        self.assertEqual(versions._commit(lambda _url: text, "a/b", "v1.0.1"), SHA)
        self.assertEqual(versions._commit(lambda _url: text, "a/b", "v1.0"), "1" * 40)

    def test_should_put_ten_after_nine(self) -> None:
        self.assertEqual(max(("1.9.0", "1.10.0"), key=versions._number), "1.10.0")

    def test_should_know_every_image_that_is_named_with_a_number(self) -> None:
        # Whoever adds an image with a number must add it to the script too
        named = re.compile(r"(?:FROM |\")([\w./-]+):\d[\w.-]*(?:\"|$)", re.MULTILINE)
        files = ("Dockerfile", versions.BENCH, versions.CASES)
        found = {name for file in files for name in named.findall((ROOT / file).read_text())}
        script = (ROOT / "scripts/update-versions.py").read_text(encoding="utf-8")

        # The images that the tests make themselves, a port and the kind of a key
        mine = {name for name in found if name.startswith("team/")} | {"8080", "rsa"}
        self.assertTrue(found - mine)
        for name in found - mine:
            with self.subTest(name):
                self.assertIn(f"{name}:(", script)


if __name__ == "__main__":
    unittest.main()
