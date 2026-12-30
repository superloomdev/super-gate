"""What a scan says, in one form for all scanners."""


# === Imports ===

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field, replace
from typing import Any

# === Types ===

# The form of a number that most people and tools know stands first
NUMBER_KINDS = ("MAL-", "CVE-", "GHSA-")


@dataclass(frozen=True)
class Finding:
    """One known flaw in one package."""

    id: str
    package: str
    version: str
    severity: str
    source: str
    fixed_in: str = ""
    title: str = ""
    path: str = ""
    exploited: bool = False
    malicious: bool = False
    aliases: tuple[str, ...] = ()

    @property
    def counts(self) -> bool:
        """Says whether it counts against the image."""

        # In use by attackers, malicious, or critical with a fix. Without one, nobody can act
        return (
            self.exploited
            or self.malicious
            or (self.severity == "critical" and bool(self.fixed_in))
        )


@dataclass
class ToolAnswer:
    """What one scanner said, and how it went."""

    tool: str
    findings: list[Finding] = field(default_factory=list)
    seconds: float = 0.0
    error: str = ""
    end_of_life: bool = False
    system: str = ""


@dataclass
class Report:
    """The joined result of all scanners for one version of an image."""

    image: str
    image_id: str
    system: str
    end_of_life: bool
    findings: list[Finding]
    ignored: list[tuple[Finding, str]]
    secrets: list[str]
    ignored_secrets: list[tuple[str, str]]
    tools: dict[str, dict[str, Any]]
    seconds: float = 0.0

    def ids(self, kind: str) -> list[str]:
        """Returns the numbers of the flaws of one kind, such as critical."""

        # A flaw that two scanners know counts once
        tests: dict[str, Callable[[Finding], bool]] = {
            "malicious": lambda f: f.malicious,
            "exploited": lambda f: f.exploited,
            "critical": lambda f: f.severity == "critical" and bool(f.fixed_in),
            "unfixed": lambda f: f.severity == "critical" and not f.fixed_in,
            "high": lambda f: f.severity == "high",
        }
        return sorted({f.id for f in self.findings if tests[kind](f)})

    def counts(self) -> dict[str, int]:
        """Returns the numbers that decide about an update."""

        # The order is the order of importance. A fixed flaw is not an unfixed one as well
        fixed = set(self.ids("critical"))
        return {
            "malicious": len(self.ids("malicious")),
            "exploited": len(self.ids("exploited")),
            "critical": len(fixed),
            "critical_without_fix": len(set(self.ids("unfixed")) - fixed),
            "high": len(self.ids("high")),
            "secrets": len(self.secrets),
            "ignored": len({f.id for f, _ in self.ignored}),
        }

    def flagged(self) -> list[str]:
        """Returns the reasons why this image needs attention. Empty means clean."""

        # One sentence for each kind
        numbers = self.counts()
        reasons = []
        for kind, text in (
            ("malicious", "known malicious package(s)"),
            ("exploited", "flaw(s) that attackers already use"),
            ("critical", "critical flaw(s) with a fix"),
        ):
            if numbers[kind]:
                reasons.append(f"{numbers[kind]} {text}: {', '.join(self.ids(kind)[:6])}")
        if self.secrets:
            reasons.append(f"{len(self.secrets)} secret(s) inside the image")
        if self.end_of_life:
            reasons.append(f"its base system gets no more updates ({self.system})")
        return reasons

    def as_dict(self) -> dict[str, Any]:
        """Returns everything as plain data for the report file."""

        # The reasons why something was ignored stay visible
        return {
            "image": self.image,
            "image_id": self.image_id,
            "system": self.system,
            "end_of_life": self.end_of_life,
            "counts": self.counts(),
            "flagged": self.flagged(),
            "tools": self.tools,
            "seconds": self.seconds,
            "secrets": self.secrets,
            "findings": [asdict(finding) for finding in self.findings],
            "ignored": [{**asdict(finding), "why": why} for finding, why in self.ignored],
            "ignored_secrets": [{"secret": s, "why": why} for s, why in self.ignored_secrets],
        }


# === Public API ===


def best_number(numbers: Iterable[str]) -> str:
    """Returns the number that people know best out of several for the same flaw."""

    # The oldest number wins inside a kind, so that the choice is always the same
    ordered = sorted(set(numbers))
    for kind in NUMBER_KINDS:
        for number in ordered:
            if number.startswith(kind):
                return number
    return ordered[0] if ordered else "unknown"


def one_number_each(findings: list[Finding]) -> list[Finding]:
    """Gives a flaw the same number in every finding.

    One flaw can have a CVE number, a GHSA number and a number of its
    language. Without this step it would count three times.
    """

    # Join all numbers that some scanner calls the same
    group: dict[str, set[str]] = {}
    for finding in findings:
        joined = {finding.id, *finding.aliases}
        for number in tuple(joined):
            joined |= group.get(number, set())
        for number in joined:
            group[number] = joined

    # Two flaws of one advisory can have two CVE numbers. Then each keeps its own
    result = []
    for finding in findings:
        known = {n for n in group[finding.id] if n.startswith("CVE-")}
        own = finding.id if finding.id.startswith(("CVE-", "MAL-")) and len(known) > 1 else ""
        result.append(replace(finding, id=own or best_number(group[finding.id])))
    return result
