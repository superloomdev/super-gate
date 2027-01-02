"""Runs the scanners one after the other and joins their answers."""


# === Imports ===

from __future__ import annotations

import gzip
import json
import threading
import time
from collections.abc import Callable
from functools import partial
from pathlib import Path

from super_gate.runner import ToolError
from super_gate.scan import grype, osv, programs, trivy
from super_gate.scan.contents import Contents
from super_gate.scan.findings import FALSE_ALARM, Finding, Report, SetAside, ToolAnswer
from super_gate.scan.join import join
from super_gate.scan.rules import Rules
from super_gate.settings import Settings

# === Types ===

Tool = Callable[[Path, int], tuple[ToolAnswer, str]]
DATABASES: dict[str, Callable[[int], None]] = {"trivy": trivy.refresh, "grype": grype.refresh}
FRESH_S = 4 * 3600
DATABASE_LIMIT_S = 1800
TOOLS: dict[str, Tool] = {"trivy": trivy.scan, "grype": grype.scan, "osv": osv.scan}
NOT_THERE = "The code of the flaw is not in this program. Grype compared the functions inside it"

# A service can be away for a moment
AGAIN_AFTER_S = 10


class Scanner:
    """The chain: package list, Trivy, Grype, OSV-Scanner, rules, report."""

    def __init__(
        self,
        settings: Settings,
        contents: Contents,
        rules: Rules,
        tools: dict[str, Tool] | None = None,
    ) -> None:
        """Prepares the folder of the reports."""

        # Trivy locks its database, so only one can run at a time
        self._contents = contents
        self._rules = rules
        self._limit_s = settings.scan_timeout_s
        self._tools = {name: (tools or TOOLS)[name] for name in settings.scanners}
        self._databases = {} if tools else {n: DATABASES[n] for n in self._tools if n in DATABASES}
        self._refreshed = 0.0
        self._programs: dict[str, dict[str, str]] = {}
        self._has_programs = tools is None
        self._trivy_lock = threading.Lock()
        self.folder = settings.data_dir / "reports"
        self.folder.mkdir(parents=True, exist_ok=True)

    @property
    def is_fresh(self) -> bool:
        """Says whether the flaw databases are new enough."""

        # They change a few times a day
        return not self._databases or time.time() - self._refreshed < FRESH_S

    def refresh(self) -> list[str]:
        """Gets the newest flaw databases. Returns the problems."""

        # The database of yesterday still works, so a problem is told and does not stop anything
        problems = []
        for update in self._databases.values():
            try:
                _twice(partial(update, DATABASE_LIMIT_S))
            except ToolError as exc:
                problems.append(str(exc))
        self._programs = {}
        if not problems:
            self._refreshed = time.time()
        return problems

    def programs(self) -> dict[str, dict[str, str]]:
        """Returns the version of each scanner and the age of its database."""

        # They change only when a database is renewed
        if not self._programs and self._has_programs:
            self._programs = {
                name: {"version": programs.version(name), "database": programs.database(name)}
                for name in self._tools
            }
        return self._programs

    def scan(self, image: str, image_id: str) -> Report:
        """Scans one version that was read before. Writes the report file."""

        # Without Trivy there is no answer. Any other gap stands in the report, and who reads it
        # must not decide with it
        folder = self._contents.path(image_id)
        answers = [self._ask(name, folder, image_id) for name in self._tools]
        first = answers[0]
        if first.error:
            raise ToolError(first.error)

        # Take out what does not count, but keep it with its reason
        found, absent = join(answers)
        aside = [SetAside(finding, FALSE_ALARM, NOT_THERE) for finding in absent]
        real: list[Finding] = []
        for finding in found:
            row = self._rules.set_aside(finding, image, first.system)
            if row:
                aside.append(row)
            else:
                real.append(finding)

        # Secrets were found when the image was read
        secrets = self._contents.facts(image_id)["secrets"]
        reasons = {secret: self._rules.why_no_secret(secret, image) for secret in secrets}
        report = Report(
            image=image,
            image_id=image_id,
            system=first.system,
            end_of_life=first.end_of_life,
            findings=real,
            set_aside=aside,
            secrets=[secret for secret, why in reasons.items() if not why],
            ignored_secrets=[(secret, why) for secret, why in reasons.items() if why],
            tools={a.tool: {**_summary(a), **self.programs().get(a.tool, {})} for a in answers},
            seconds=round(sum(answer.seconds for answer in answers), 1),
        )
        text = json.dumps(report.as_dict(), indent=1)
        self.report_path(image_id).write_text(text, encoding="utf-8")
        return report

    def report_path(self, image_id: str) -> Path:
        """Returns the file that has every finding of a version."""

        # The first twelve letters are the short id of Docker
        return self.folder / f"{image_id.removeprefix('sha256:')[:12]}.json"

    def tidy(self) -> None:
        """Deletes reports of versions whose package list is gone."""

        # Both have the id in their name
        known = {folder.name[:12] for folder in self._contents.folder.iterdir()}
        for path in self.folder.iterdir():
            if path.name[:12] not in known:
                path.unlink(missing_ok=True)

    def _ask(self, name: str, folder: Path, image_id: str) -> ToolAnswer:
        # An old database does not know the newest flaws
        made = self.programs().get(name, {}).get("database", programs.LIVE)
        if programs.is_too_old(made):
            return ToolAnswer(name, error=f"{name}: its database is too old: {made or 'no date'}")

        # One more try, because a gap in the report stops every update of this image
        try:
            answer, raw = _twice(partial(self._run, name, folder))
        except (ToolError, OSError, ValueError, KeyError) as exc:
            return ToolAnswer(name, error=f"{name}: {exc}")

        # The untouched output, for whoever wants to check this program
        path = self.report_path(image_id).with_suffix(f".{name}.json.gz")
        path.write_bytes(gzip.compress(raw.encode()))
        return answer

    def _run(self, name: str, folder: Path) -> tuple[ToolAnswer, str]:
        # Only one Trivy at a time, because it locks its database
        if name != "trivy":
            return self._tools[name](folder, self._limit_s)
        with self._trivy_lock:
            return self._tools[name](folder, self._limit_s)


# === Private Helpers ===


def _twice[Answer](work: Callable[[], Answer]) -> Answer:
    # A download or a service can break off for a moment
    try:
        return work()
    except ToolError:
        time.sleep(AGAIN_AFTER_S)
        return work()


def _summary(answer: ToolAnswer) -> dict[str, object]:
    # The input for the log: how it went and what it found
    words = [finding.severity for finding in answer.findings]
    return {
        "ok": not answer.error,
        "error": answer.error,
        "seconds": answer.seconds,
        "findings": len(words),
        "critical": words.count("critical"),
        "high": words.count("high"),
        "exploited": len({f.id for f in answer.findings if f.exploited}),
        "malicious": len({f.id for f in answer.findings if f.malicious}),
    }
