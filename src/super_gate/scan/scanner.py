"""Runs the scanners one after the other and joins their answers."""


# === Imports ===

from __future__ import annotations

import gzip
import json
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from super_gate.runner import ToolError, run
from super_gate.scan import grype, osv, trivy
from super_gate.scan.contents import Contents
from super_gate.scan.findings import Finding, Report, ToolAnswer, one_number_each
from super_gate.scan.rules import Rules
from super_gate.settings import Settings

# === Types ===

Tool = Callable[[Path, int], tuple[ToolAnswer, str]]
DATABASES: dict[str, Callable[[int], None]] = {"trivy": trivy.refresh, "grype": grype.refresh}
FRESH_S = 4 * 3600
DATABASE_LIMIT_S = 1800
TOOLS: dict[str, Tool] = {"trivy": trivy.scan, "grype": grype.scan, "osv": osv.scan}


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

        # An old database is better than no scan, so a problem is told and does not stop anything
        problems = []
        for update in self._databases.values():
            try:
                update(DATABASE_LIMIT_S)
            except ToolError as exc:
                problems.append(str(exc))
        if not problems:
            self._refreshed = time.time()
        return problems

    def scan(self, image: str, image_id: str) -> Report:
        """Scans one version that was read before. Writes the report file."""

        # Trivy must work. The others are second opinions
        folder = self._contents.path(image_id)
        answers = [self._ask(name, folder, image_id) for name in self._tools]
        first = answers[0]
        if first.error:
            raise ToolError(first.error)

        # Take the false alarms out, but keep them with their reason
        real: list[Finding] = []
        ignored: list[tuple[Finding, str]] = []
        for finding in _same_place(one_number_each([f for a in answers for f in a.findings])):
            why = self._rules.why_ignored(finding, image, first.system)
            if why:
                ignored.append((finding, why))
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
            ignored=ignored,
            secrets=[secret for secret, why in reasons.items() if not why],
            ignored_secrets=[(secret, why) for secret, why in reasons.items() if why],
            tools={answer.tool: _summary(answer) for answer in answers},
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
        # A second opinion that fails is noted and does not stop the scan
        try:
            if name == "trivy":
                with self._trivy_lock:
                    answer, raw = self._tools[name](folder, self._limit_s)
            else:
                answer, raw = self._tools[name](folder, self._limit_s)
        except (ToolError, OSError, ValueError, KeyError) as exc:
            return ToolAnswer(name, error=f"{name}: {exc}")

        # The untouched output, for whoever wants to check this program
        path = self.report_path(image_id).with_suffix(f".{name}.json.gz")
        path.write_bytes(gzip.compress(raw.encode()))
        return answer


# === Public API ===


def versions(scanners: tuple[str, ...]) -> dict[str, str]:
    """Returns the version of each scanner program."""

    # The number stands in the first lines
    commands = {"trivy": "trivy", "grype": "grype", "osv": "osv-scanner"}
    found = {}
    for name in scanners:
        try:
            text = run([commands[name], "--version"], 30).out
        except ToolError as exc:
            text = str(exc)
        found[name] = next((word for word in text.split() if word[:1].isdigit()), text.strip()[:80])
    return found


# === Private Helpers ===


def _same_place(findings: list[Finding]) -> list[Finding]:
    # When two scanners know a flaw, one of them often knows where. A rule needs the place
    places = {(f.id, f.package.lower()): f.path for f in findings if f.path}
    return [replace(f, path=f.path or places.get((f.id, f.package.lower()), "")) for f in findings]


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
