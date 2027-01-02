"""The documents say what the code does."""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path

from super_gate import __version__
from super_gate.providers.contract import Connection

ROOT = Path(__file__).resolve().parent.parent
CODE = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "src").rglob("*.py"))


def cells(text: str) -> set[str]:
    """The first cells of all tables of a text, as far as they are code."""
    found = re.findall(r"^\| (`[^|]+`) \|", text, flags=re.MULTILINE)
    return {name for cell in found for name in re.findall(r"`([^`]+)`", cell)}


def table(page: str) -> set[str]:
    """The same for a page."""
    return cells((ROOT / "docs" / page).read_text(encoding="utf-8"))


class DocsTest(unittest.TestCase):
    """Tables, links, versions and examples."""

    def test_should_list_every_setting(self) -> None:
        code = (ROOT / "src/super_gate/settings.py").read_text(encoding="utf-8")
        used = set(re.findall(r'env(?:\.get\(|, )"([A-Z_]+)"', code))
        page = (ROOT / "docs/configuration.md").read_text(encoding="utf-8").split("## Old names")[0]
        listed = {name for name in cells(page) if re.fullmatch("[A-Z_]+", name)}
        self.assertEqual(used, listed - {"TZ"})

    def test_should_list_every_event(self) -> None:
        kinds = "audit|check|compare|database|flaw|image|job|label|manual|notify|registry|scan"
        form = rf"(?:{kinds}|server|service|setting|update)\.[a-z_]+"
        used = set(re.findall(rf'"({form})"', CODE)) - {"image.tar"}
        listed = {name for name in table("logs.md") if re.fullmatch(form, name)}
        self.assertEqual(used, listed)

    def test_should_have_one_version(self) -> None:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(project["project"]["version"], __version__)
        self.assertIn(f"## {__version__}", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))

    def test_should_link_to_files_that_exist(self) -> None:
        for page in (*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md")):
            text = page.read_text(encoding="utf-8")
            for link in re.findall(r"\]\((?!https?:|mailto:|#)([^)#]+)", text):
                with self.subTest(page=page.name, link=link):
                    self.assertTrue((page.parent / link).exists())

    def test_should_keep_the_front_page_short_and_honest(self) -> None:
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(text.splitlines()), 170)
        self.assertIn("AI writes and maintains almost all\nof the code", text)

    def test_should_have_an_example_that_works(self) -> None:
        row = json.loads((ROOT / "examples/servers.json").read_text(encoding="utf-8"))[0]
        known = set(Connection.__dataclass_fields__) - {"key"} | {"key_file"}
        self.assertLessEqual(set(row), known)


if __name__ == "__main__":
    unittest.main()
