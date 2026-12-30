"""The scanners: their output, the rules, the comparison."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from super_gate.compare import differences, reasons_against
from super_gate.scan import grype, osv, trivy
from super_gate.scan.contents import _secrets, _step, _write_installed, package_path
from super_gate.scan.findings import Finding, Report, ToolAnswer, one_number_each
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
        "ignored": [],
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


class NumbersTest(unittest.TestCase):
    """One flaw counts once."""

    def test_should_count_once_when_three_lists_have_a_number_of_their_own(self) -> None:
        findings = [
            flaw("GHSA-1", source="grype", aliases=("CVE-7",)),
            flaw("GO-1", source="osv", aliases=("GHSA-1",)),
            flaw("CVE-7"),
        ]
        self.assertEqual({f.id for f in one_number_each(findings)}, {"CVE-7"})

    def test_should_keep_two_numbers_when_one_advisory_has_two_flaws(self) -> None:
        both = flaw("GHSA-1", aliases=("CVE-7", "CVE-8"))
        numbers = [f.id for f in one_number_each([both, flaw("CVE-7"), flaw("CVE-8")])]
        self.assertEqual(numbers, ["CVE-7", "CVE-7", "CVE-8"])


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


class RulesTest(unittest.TestCase):
    """False alarms with a reason."""

    def setUp(self) -> None:
        self.file = Path(tempfile.mkdtemp()) / "rules.json"

    def _why(self, finding: Finding, system: str = "debian 13") -> str:
        return Rules(self.file).why_ignored(finding, "team/app:latest", system)

    def test_should_ignore_kernel_headers(self) -> None:
        self.assertIn("kernel", self._why(flaw(package="linux-libc-dev")))

    def test_should_compare_the_version_when_a_rule_names_repairs(self) -> None:
        old, new = "22.22.0-1nodesource1", "22.23.4-1nodesource1"
        self.assertEqual(self._why(flaw("CVE-2026-111497", version=old)), "")
        self.assertIn("repair", self._why(flaw("CVE-2026-111497", version=new)))

    def test_should_look_at_the_system_when_a_rule_excludes_one(self) -> None:
        self.assertIn("musl", self._why(flaw("CVE-2026-123158")))
        self.assertEqual(self._why(flaw("CVE-2026-123158"), "alpine 3.22"), "")

    def test_should_ignore_packages_when_they_are_from_another_debian(self) -> None:
        self.assertIn("Debian 12", self._why(flaw(version="1.0+deb12u3")))
        self.assertEqual(self._why(flaw(version="1.0+deb13u3")), "")

    def test_should_never_ignore_malware(self) -> None:
        self.file.write_text('[{"package": ".*", "why": "all"}]')
        self.assertEqual(self._why(flaw(malicious=True)), "")
        self.assertEqual(self._why(flaw()), "all")

    def test_should_refuse_a_rule_when_it_has_no_reason_or_a_typing_error(self) -> None:
        for text in (
            '[{"package": "x"}]',
            '[{"pakage": "x", "why": "y"}]',
            '[{"id": "(", "why": "y"}]',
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


class ScannerTest(unittest.TestCase):
    """The chain."""

    def test_should_go_on_when_a_second_opinion_fails(self) -> None:
        world = World()
        image_id = world.docker.add_image("team/app", "a")
        world.app.contents.read(world.app.servers["local"], "team/app", image_id)

        def broken(*_: Any) -> tuple[ToolAnswer, str]:
            raise ValueError("no database")

        world.app.scanner._tools = {"trivy": world._scan, "grype": broken}
        result = world.app.scanner.scan("team/app", image_id)
        self.assertFalse(result.tools["grype"]["ok"])
        self.assertIn("no database", str(result.tools["grype"]["error"]))
        saved = json.loads(world.app.scanner.report_path(image_id).read_text())
        self.assertEqual(saved["counts"]["critical"], 0)

    def test_should_read_an_image_once(self) -> None:
        world = World()
        image_id = world.docker.add_image("team/app", "a")
        server = world.app.servers["local"]
        self.assertTrue(world.app.contents.read(server, "team/app", image_id))
        self.assertFalse(world.app.contents.read(server, "team/app", image_id))
        self.assertEqual(sum(call.startswith("SAVE") for call in world.docker.calls), 1)


if __name__ == "__main__":
    unittest.main()
