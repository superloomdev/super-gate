"""One result out of several answers: numbers, severity, releases, age of the databases."""

from __future__ import annotations

import datetime
import json
import random
import tempfile
import unittest
from pathlib import Path

from super_gate.scan import programs, releases
from super_gate.scan.findings import Finding, Report, ToolAnswer
from super_gate.scan.join import join, one_number_each
from tests.support import flaw


def counts(*findings: Finding) -> dict[str, int]:
    """The numbers of a report with these findings."""
    return Report("a", "b", "", False, list(findings), [], [], [], {}).counts()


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


class JoinTest(unittest.TestCase):
    """One answer out of three, always the same."""

    def _join(self, *findings: Finding, absent: tuple[Finding, ...] = ()) -> list[Finding]:
        answers = {name: ToolAnswer(name) for name in ("trivy", "grype", "osv")}
        for finding in findings:
            answers[finding.source].findings.append(finding)
        answers["grype"].absent = list(absent)
        return join(list(answers.values()))[0]

    def test_should_take_the_severity_of_trivy_and_show_the_others(self) -> None:
        low, worst = flaw(severity="low"), flaw(source="grype")
        rows = self._join(low, worst)
        self.assertEqual({row.severity for row in rows}, {"low"})
        self.assertEqual(rows[0].ratings, {"grype": "critical", "trivy": "low"})
        found = counts(*rows)
        self.assertEqual((found["critical"], found["disputed"]), (0, 1))

    def test_should_take_the_next_scanner_when_the_first_has_no_opinion(self) -> None:
        rows = self._join(flaw(severity="unknown"), flaw(source="grype", severity="high"))
        self.assertEqual({row.severity for row in rows}, {"high"})
        self.assertEqual(self._join(flaw(source="grype"))[0].severity, "critical")

    def test_should_count_what_attackers_use_whatever_its_severity(self) -> None:
        rows = self._join(flaw(severity="low"), flaw(source="grype", exploited=True))
        found = counts(*rows)
        self.assertEqual((found["exploited"], found["disputed"]), (1, 0))

    def test_should_drop_a_flaw_when_its_code_is_in_no_program(self) -> None:
        go = flaw("CVE-5", package="stdlib", version="v1.24.6", path="usr/bin/tool")
        gone = flaw(
            "GO-5", package="stdlib", version="go1.24.6", source="grype", aliases=("CVE-5",)
        )
        self.assertEqual(self._join(go, absent=(gone,)), [])
        also = flaw("CVE-5", package="stdlib", source="grype", path="/usr/bin/other")
        self.assertEqual(len(self._join(go, also, absent=(gone,))), 2)

    def test_should_never_drop_malware(self) -> None:
        bad = flaw("MAL-1", malicious=True, source="osv", severity="unknown")
        rows = self._join(bad, absent=(flaw("MAL-1", source="grype"),))
        self.assertEqual([row.severity for row in rows], ["critical"])

    def test_should_know_a_java_package_under_both_names(self) -> None:
        rows = self._join(
            flaw(package="org.team:tool", severity="medium"), flaw(package="tool", source="grype")
        )
        self.assertEqual({row.severity for row in rows}, {"medium"})

    def test_should_give_the_same_answer_in_any_order(self) -> None:
        rows = [
            flaw(f"CVE-{number}", source=source, severity=word, path=path)
            for number in range(4)
            for source, word in (("trivy", "high"), ("grype", "critical"), ("osv", "unknown"))
            for path in ("", "a", "b")
        ]
        first = self._join(*rows)
        for seed in range(5):
            random.Random(seed).shuffle(rows)
            self.assertEqual(self._join(*rows), first)


class ReleasesTest(unittest.TestCase):
    """Every package is compared with the list of its own release."""

    def _folder(self, named: str, *versions: str) -> Path:
        folder = Path(tempfile.mkdtemp())
        parts = [{"type": "operating-system", "name": "debian", "version": named}]
        parts += [{"purl": "pkg:deb/debian/x", "version": version} for version in versions]
        (folder / "list").write_text(json.dumps({"components": parts}))
        facts = {"releases": releases.find(folder / "list")}
        (folder / "facts.json").write_text(json.dumps(facts))
        return folder

    def test_should_scan_once_when_there_is_one_release(self) -> None:
        for folder in (self._folder("13.8", "1+deb13u1", "2"), Path(tempfile.mkdtemp())):
            self.assertEqual(releases.passes(folder), [releases.WHOLE])
        self.assertTrue(releases.WHOLE.takes("1+deb12u1", True))

    def test_should_scan_twice_when_an_image_is_mixed(self) -> None:
        folder = self._folder("13.8", "1+deb13u1", "2+deb12u1", "3~deb12u2", "4")
        first, second = releases.passes(folder)
        self.assertEqual((first.release, second.release, second.as_named), ("13", "12", False))

        # No mark means the release that most packages have. A library counts once
        for version, is_debian, wanted in (
            ("1+deb13u1", True, (True, False)),
            ("2+deb12u1", True, (False, True)),
            ("4", True, (False, True)),
            ("1.2.3", False, (True, False)),
        ):
            with self.subTest(version):
                found = (first.takes(version, is_debian), second.takes(version, is_debian))
                self.assertEqual(found, wanted)

    def test_should_trust_the_packages_when_only_the_name_is_wrong(self) -> None:
        first, second = releases.passes(self._folder("13.8", "1+deb12u1", "2"))
        self.assertEqual((first.takes("2", True), second.takes("2", True)), (False, True))


class ProgramsTest(unittest.TestCase):
    """An old database calls a bad image clean."""

    def test_should_refuse_an_old_database_and_one_without_a_date(self) -> None:
        now = datetime.datetime(2027, 1, 10, tzinfo=datetime.UTC)
        for made, old in (
            ("2027-01-09T07:08:14.143578721Z", False),
            ("2027-01-06T00:00:00Z", False),
            ("2027-01-04T00:00:00Z", True),
            ("", True),
            (programs.LIVE, False),
        ):
            with self.subTest(made):
                self.assertEqual(programs.is_too_old(made, now), old)


if __name__ == "__main__":
    unittest.main()
