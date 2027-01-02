"""The scanners: their output, the rules, the comparison."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Any, BinaryIO
from unittest import mock

from super_gate.compare import differences, reasons_against
from super_gate.registry import RegistryError
from super_gate.runner import Result, ToolError
from super_gate.scan import grype, osv, pieces, trivy
from super_gate.scan.contents import (
    Contents,
    _secrets,
    _step,
    _write_installed,
    package_path,
)
from super_gate.scan.findings import ACCEPTED, FALSE_ALARM, Finding, Report, ToolAnswer
from super_gate.scan.rules import Rules, RulesError
from tests.support import World, flaw


def report(*findings: Finding, **changes: Any) -> Report:
    """A report with these findings."""
    values: dict[str, Any] = {
        "image": "team/app:latest",
        "image_id": "sha256:1",
        "system": "debian 13",
        "end_of_life": False,
        "findings": list(findings),
        "set_aside": [],
        "secrets": [],
        "ignored_secrets": [],
        "tools": {},
    }
    return Report(**{**values, **changes})


class ParseTest(unittest.TestCase):
    """The output of each program in one form."""

    def test_should_leave_out_lists_when_trivy_has_no_path(self) -> None:
        # Crawl4AI once had 25 flaws, and 23 were from a uv.lock that nobody had installed
        row = {"VulnerabilityID": "CVE-1", "Severity": "CRITICAL", "FixedVersion": "2"}
        found = trivy.parse(
            {
                "Metadata": {"OS": {"Family": "debian", "Name": "11", "EOSL": True}},
                "Results": [
                    {"Type": "python-pkg", "Vulnerabilities": [row, {**row, "PkgPath": "a/b"}]},
                    {"Type": "debian", "Target": "os", "Vulnerabilities": [row]},
                ],
            }
        )
        self.assertEqual([f.path for f in found.findings], ["a/b", "os"])
        self.assertEqual((found.system, found.end_of_life), ("debian 11", True))

    def test_should_mark_a_flaw_when_grype_knows_attacks(self) -> None:
        match = {
            "vulnerability": {
                "id": "CVE-1",
                "severity": "High",
                "fix": {"state": "not-fixed", "versions": []},
                "knownExploited": [{"cve": "CVE-1"}],
            },
            "artifact": {"name": "x", "version": "1", "locations": [{"path": "/x"}]},
        }
        finding = grype.parse({"matches": [match]}).findings[0]
        self.assertTrue(finding.exploited and finding.counts)
        self.assertEqual((finding.fixed_in, finding.path), ("", "/x"))

    def test_should_join_numbers_and_find_malware_when_osv_answers(self) -> None:
        fixed = [{"package": {"name": "x"}, "ranges": [{"events": [{"fixed": "2.0"}]}]}]
        library = {
            "package": {"name": "x", "version": "1", "ecosystem": "PyPI"},
            "vulnerabilities": [{"id": "GHSA-1", "summary": "bad", "affected": fixed}],
            "groups": [{"ids": ["GHSA-1"], "aliases": ["CVE-9"], "max_severity": "9.8"}],
        }
        malware = {
            "package": {"name": "y", "version": "1", "ecosystem": "npm"},
            "vulnerabilities": [{"id": "MAL-2026-1"}],
            "groups": [{"ids": ["MAL-2026-1"], "aliases": [], "max_severity": ""}],
        }
        system = {**library, "package": {"name": "z", "version": "1", "ecosystem": "Debian:13"}}
        answer = osv.parse(
            {"results": [{"packages": [library, malware, system]}]}, {("x", "1"): "p"}
        )
        first, second = answer.findings
        self.assertEqual((first.id, first.severity, first.fixed_in), ("CVE-9", "critical", "2.0"))
        self.assertEqual((first.path, first.title), ("p", "bad"))
        self.assertTrue(second.malicious)


class ContentsTest(unittest.TestCase):
    """What is noted about an image."""

    def test_should_hide_values_when_a_step_sets_a_variable(self) -> None:
        self.assertEqual(_step("ENV API_KEY=abc123"), "ENV API_KEY")
        run = "RUN |2 TOKEN=abc123 X=1 /bin/sh -c make all # buildkit"
        self.assertEqual(_step(run), "RUN /bin/sh -c make all # buildkit")
        self.assertEqual(_step('/bin/sh -c #(nop)  CMD ["run"]'), 'CMD ["run"]')

    def test_should_name_rule_and_place_when_trivy_finds_a_secret(self) -> None:
        secret = {"RuleID": "private-key", "Severity": "HIGH", "Match": "BEGIN"}
        low = {"RuleID": "guess", "Severity": "LOW"}
        rows = {"Results": [{"Target": "/k.pem", "Secrets": [secret, low]}]}
        self.assertEqual(_secrets(rows), ["private-key: /k.pem"])

    def test_should_drop_packages_without_a_path_when_it_writes_the_list(self) -> None:
        folder = Path(tempfile.mkdtemp())
        place = [{"name": "aquasecurity:trivy:PkgPath", "value": "lib/a"}]
        parts: list[dict[str, Any]] = [
            {"bom-ref": "1", "purl": "pkg:pypi/a@1", "properties": place},
            {"bom-ref": "2", "purl": "pkg:pypi/b@1"},
            {"bom-ref": "3", "purl": "pkg:deb/debian/c@1"},
        ]
        links = [{"ref": "3", "dependsOn": ["1", "2"]}, {"ref": "2"}]
        (folder / "in").write_text(json.dumps({"components": parts, "dependencies": links}))
        _write_installed(folder / "in", folder / "out")
        document = json.loads((folder / "out").read_text())
        self.assertEqual([p["bom-ref"] for p in document["components"]], ["1", "3"])
        self.assertEqual(document["dependencies"], [{"ref": "3", "dependsOn": ["1"]}])
        self.assertEqual(package_path(parts[0]), "lib/a")


class SyftListTest(unittest.TestCase):
    """The package list for Grype is kept for a long time, so it must be complete."""

    def test_should_refuse_an_empty_list(self) -> None:
        folder = Path(tempfile.mkdtemp())

        def run(command: list[str], *_rest: Any) -> Result:
            Path(command[4].split("=", 1)[1]).touch()
            return Result(1, "", "no database", 0.1)

        reader = Contents(World().settings)
        with (
            mock.patch("super_gate.scan.contents.run", run),
            self.assertRaisesRegex(ToolError, "no database"),
        ):
            reader._syft(folder / "image.tar", folder)


class RulesTest(unittest.TestCase):
    """False alarms with a reason."""

    def setUp(self) -> None:
        self.file = Path(tempfile.mkdtemp()) / "rules.json"

    def _why(self, finding: Finding, system: str = "debian 13") -> str:
        row = Rules(self.file).set_aside(finding, "team/app:latest", system)
        return row.why if row else ""

    def test_should_ignore_kernel_headers(self) -> None:
        self.assertIn("kernel", self._why(flaw(package="linux-libc-dev")))

    def test_should_compare_the_version_when_a_rule_names_repairs(self) -> None:
        old, new = "22.22.0-1nodesource1", "22.23.4-1nodesource1"
        self.assertEqual(self._why(flaw("CVE-2026-111497", version=old)), "")
        self.assertIn("repair", self._why(flaw("CVE-2026-111497", version=new)))

    def test_should_look_at_the_system_when_a_rule_excludes_one(self) -> None:
        self.assertIn("musl", self._why(flaw("CVE-2026-123158")))
        self.assertEqual(self._why(flaw("CVE-2026-123158"), "alpine 3.22"), "")

    def test_should_tell_a_fact_from_a_decision(self) -> None:
        self.file.write_text('[{"package": "openssl", "why": "never reached from outside"}]')
        rules = Rules(self.file)
        for package, kind in (("openssl", ACCEPTED), ("linux-libc-dev", FALSE_ALARM)):
            row = rules.set_aside(flaw(package=package), "team/app:1", "debian 13")
            self.assertEqual(row.kind if row else "", kind)

    def test_should_want_a_proof_for_a_false_alarm(self) -> None:
        rule = '[{"kind": "false-alarm", "package": "x", "why": "y"%s}]'
        self.file.write_text(rule % "")
        with self.assertRaisesRegex(RulesError, "proof"):
            Rules(self.file)
        self.file.write_text(rule % ', "source": "https://x"')
        self.assertIn("https://x", self._why(flaw(package="x")))

    def test_should_never_ignore_malware(self) -> None:
        self.file.write_text('[{"package": ".*", "why": "all"}]')
        self.assertEqual(self._why(flaw(malicious=True)), "")
        self.assertEqual(self._why(flaw()), "all")

    def test_should_refuse_a_rule_when_it_has_no_reason_or_a_typing_error(self) -> None:
        for text in (
            '[{"package": "x"}]',
            '[{"pakage": "x", "why": "y"}]',
            '[{"id": "(", "why": "y"}]',
            '[{"id": "x", "why": "y", "kind": "maybe"}]',
        ):
            self.file.write_text(text)
            with self.assertRaises(RulesError):
                Rules(self.file)

    def test_should_use_secret_rules_for_secrets_only(self) -> None:
        rules = Rules(self.file)
        self.assertTrue(rules.why_no_secret("key: /etc/ssl/private/ssl-cert-snakeoil.key", "x"))
        self.assertEqual(rules.why_no_secret("key: /app/key.pem", "x"), "")


class CompareTest(unittest.TestCase):
    """The decision."""

    def test_should_name_each_reason_when_the_new_version_is_worse(self) -> None:
        new = report(flaw(exploited=True), secrets=["key: /a"], end_of_life=True)
        self.assertEqual(len(reasons_against(new, report(), {}, False)), 3)

    def test_should_weigh_attacks_more_than_numbers(self) -> None:
        old = report(flaw("CVE-1", exploited=True))
        new = report(*(flaw(f"CVE-{n}") for n in range(5)))
        self.assertEqual(reasons_against(new, old, {}, False), [])

    def test_should_want_a_clean_version_when_the_old_one_is_unknown(self) -> None:
        self.assertEqual(reasons_against(report(), None, {}, False), [])
        self.assertEqual(len(reasons_against(report(flaw()), None, {}, False)), 1)

    def test_should_count_layers_when_the_base_changed(self) -> None:
        facts: dict[str, Any] = {
            "entrypoint": ["/a"],
            "command": ["b", "c"],
            "steps": [],
            "variables": [],
        }
        facts |= {"ports": [], "user": "", "version": "", "created": "", "size_mb": 1}
        change = differences({**facts, "layers": ["1", "2"]}, {**facts, "layers": ["1", "3", "4"]})
        self.assertEqual((change["layers_same"], change["layers_added"]), (1, 2))
        self.assertFalse(change["only_added"] or change["start_changed"])


class PiecesTest(unittest.TestCase):
    """The repair of a copy that Docker gave only in part."""

    def _copy(self, held: tuple[str, ...], names: tuple[str, ...] = ("c", "l1", "l2")) -> Path:
        copy = Path(tempfile.mkdtemp()) / "image.tar"
        paths = [f"blobs/sha256/{name}" for name in names]
        listed = json.dumps([{"Config": paths[0], "Layers": paths[1:]}]).encode()
        with tarfile.open(copy, "w") as archive:
            for path, content in (
                ("manifest.json", listed),
                *((f"blobs/sha256/{name}", b"old") for name in held),
            ):
                info = tarfile.TarInfo(path)
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
        return copy

    def test_should_add_the_missing_layers_when_docker_gave_only_a_part(self) -> None:
        copy, asked = self._copy(("l1",)), []

        def fetch(image: str, digest: str, file: BinaryIO) -> None:
            asked.append((image, digest))
            file.write(b"new")

        gone = pieces.missing(copy)
        self.assertEqual(gone, ["sha256:c", "sha256:l2"])
        pieces.from_registry(copy, "a/b:1", gone, fetch)
        self.assertEqual(asked, [("a/b:1", "sha256:c"), ("a/b:1", "sha256:l2")])
        self.assertEqual(pieces.missing(copy), [])
        with tarfile.open(copy) as archive:
            file = archive.extractfile("blobs/sha256/l2")
            self.assertEqual(file.read() if file else b"", b"new")
        self.assertEqual([path.name for path in copy.parent.iterdir()], ["image.tar"])

    def test_should_say_what_is_wrong_when_the_registry_does_not_help(self) -> None:
        def fetch(image: str, digest: str, file: BinaryIO) -> None:
            raise RegistryError("404")

        copy = self._copy(())
        with self.assertRaisesRegex(ToolError, "3 pieces are missing"):
            pieces.from_registry(copy, "a/b", pieces.missing(copy), fetch)

    def _read(
        self, held: tuple[str, ...], installed: bool, mode: str = "update"
    ) -> tuple[World, str, list[str]]:
        # A server whose image store gives the prepared copy
        world, asked, part = World(MODE=mode), [], self._copy(held).read_bytes()
        image_id = world.docker.add_image("team/app", "a")

        def save(path: str, target: BinaryIO, timeout_s: int) -> None:
            world.docker.calls.append(f"SAVE {path}")
            target.write(part if path.startswith("/images/") else b"all files")

        def fetch(image: str, digest: str, file: BinaryIO) -> None:
            asked.append(digest)

        world.app.contents._fetch = fetch
        with mock.patch.object(world.docker, "save", save):
            server = world.app.servers["local"]
            world.app.contents.read(server, "team/app", image_id, installed)
        return world, world.app.contents.facts(image_id)["read_from"], asked

    def test_should_download_nothing_when_an_installed_image_has_missing_layers(self) -> None:
        world, source, asked = self._read(("l1",), installed=True)
        self.assertEqual((source, asked), ("installed files", []))
        self.assertTrue(any(call.endswith("/export") for call in world.docker.calls))
        self.assertFalse(any("/start" in call for call in world.docker.calls))
        self.assertFalse(any("super-gate-reads" in row["Name"] for row in self._all(world)))

    def test_should_ask_the_registry_when_a_new_image_has_missing_layers(self) -> None:
        world, source, asked = self._read(("l1",), installed=False)
        self.assertEqual((source, len(asked)), ("image store and registry", 2))
        self.assertFalse(any("create" in call for call in world.docker.calls))

    def test_should_make_no_container_when_the_server_only_tells(self) -> None:
        world, source, asked = self._read(("l1",), installed=True, mode="notify")
        self.assertEqual((source, len(asked)), ("image store and registry", 2))
        self.assertFalse(any(call.startswith(("POST", "DELETE")) for call in world.docker.calls))

    def test_should_ask_nobody_when_the_image_store_has_everything(self) -> None:
        for installed in (True, False):
            _, source, asked = self._read(("c", "l1", "l2"), installed)
            self.assertEqual((source, asked), ("image store", []))

    def _all(self, world: World) -> list[dict[str, Any]]:
        return list(world.docker.containers.values())

    def test_should_keep_settings_and_steps_when_it_reads_the_installed_files(self) -> None:
        folder = Path(tempfile.mkdtemp())
        (folder / "files").write_bytes(b"all files")
        details = {"Architecture": "arm64", "Os": "linux", "Config": {"Env": ["A=1"]}}
        pieces.from_files(folder / "files", folder / "image.tar", details, ["RUN one"])
        with tarfile.open(folder / "image.tar") as archive:
            config = json.load(archive.extractfile("config.json") or io.BytesIO())
            layer = (archive.extractfile("layer.tar") or io.BytesIO()).read()
        digest = f"sha256:{hashlib.sha256(layer).hexdigest()}"
        self.assertEqual(config["rootfs"]["diff_ids"], [digest])
        self.assertEqual(config["config"], {"Env": ["A=1"]})
        self.assertEqual([row.get("empty_layer") for row in config["history"]], [True, None])


class ScannerTest(unittest.TestCase):
    """The chain."""

    def test_should_go_on_when_a_second_opinion_fails(self) -> None:
        world = World()
        image_id = world.docker.add_image("team/app", "a")
        world.app.contents.read(world.app.servers["local"], "team/app", image_id, True)

        def broken(*_: Any) -> tuple[ToolAnswer, str]:
            raise ValueError("no database")

        world.app.scanner._tools = {"trivy": world._scan, "grype": broken}
        result = world.app.scanner.scan("team/app", image_id)
        self.assertFalse(result.tools["grype"]["ok"])
        self.assertEqual(result.unanswered, ["grype: no database"])
        self.assertIn("no database", str(result.tools["grype"]["error"]))
        saved = json.loads(world.app.scanner.report_path(image_id).read_text())
        self.assertEqual((saved["counts"]["critical"], saved["complete"]), (0, False))

    def test_should_read_again_when_a_reader_is_newer(self) -> None:
        world = World()
        image_id, server = world.docker.add_image("team/app", "a"), world.app.servers["local"]
        world.app.contents.read(server, "team/app", image_id, True)
        with mock.patch.object(world.app.contents, "_readers", lambda: {"form": "newer"}):
            self.assertTrue(world.app.contents.read(server, "team/app", image_id, True))

    def test_should_read_an_image_once(self) -> None:
        world = World()
        image_id = world.docker.add_image("team/app", "a")
        server = world.app.servers["local"]
        self.assertTrue(world.app.contents.read(server, "team/app", image_id, True))
        self.assertFalse(world.app.contents.read(server, "team/app", image_id, True))
        self.assertEqual(sum(call.startswith("SAVE") for call in world.docker.calls), 1)


if __name__ == "__main__":
    unittest.main()
