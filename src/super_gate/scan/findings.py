"""What a scan says, in one form for all scanners."""


# === Imports ===

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from typing import Any

# === Types ===

# The form of a number that most people and tools know stands first
NUMBER_KINDS = ("MAL-", "CVE-", "GHSA-")

# Why a finding does not count. The first is a fact, the second is the decision of a person
FALSE_ALARM, ACCEPTED = "false alarm", "accepted"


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
    ratings: dict[str, str] = field(default_factory=dict)

    @property
    def counts(self) -> bool:
        """Says whether it counts against the image."""

        # In use by attackers, malicious, or critical with a fix. Without one, nobody can act
        return (
            self.exploited
            or self.malicious
            or (self.severity == "critical" and bool(self.fixed_in))
        )

    @property
    def is_disputed(self) -> bool:
        """Says whether only another scanner calls it critical. It is shown and does not count."""

        # The severity of this finding is the one that decides
        others = "critical" in self.ratings.values() and self.severity != "critical"
        return others and bool(self.fixed_in) and not self.counts


@dataclass(frozen=True)
class SetAside:
    """A finding that does not count, and why."""

    finding: Finding
    kind: str
    why: str


@dataclass
class ToolAnswer:
    """What one scanner said, and how it went."""

    tool: str
    findings: list[Finding] = field(default_factory=list)
    absent: list[Finding] = field(default_factory=list)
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
    set_aside: list[SetAside]
    secrets: list[str]
    ignored_secrets: list[tuple[str, str]]
    tools: dict[str, dict[str, Any]]
    seconds: float = 0.0

    @property
    def unanswered(self) -> list[str]:
        """Returns the problems of the scanners that gave no answer. Empty means complete."""

        # A report without one scanner can look cleaner than the image is
        return [str(row["error"]) for _, row in sorted(self.tools.items()) if row.get("error")]

    def ids(self, kind: str) -> list[str]:
        """Returns the numbers of the flaws of one kind, such as critical."""

        # A flaw that two scanners know counts once
        tests: dict[str, Callable[[Finding], bool]] = {
            "malicious": lambda f: f.malicious,
            "exploited": lambda f: f.exploited,
            "critical": lambda f: f.severity == "critical" and bool(f.fixed_in),
            "unfixed": lambda f: f.severity == "critical" and not f.fixed_in,
            "high": lambda f: f.severity == "high",
            "disputed": lambda f: f.is_disputed,
        }
        return sorted({f.id for f in self.findings if tests[kind](f)})

    def put_aside(self, kind: str) -> list[str]:
        """Returns the numbers that would count without a fact or a decision against them."""

        # Nobody looks for a false alarm that would not count anyway
        return sorted(
            {row.finding.id for row in self.set_aside if row.kind == kind and row.finding.counts}
        )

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
            "disputed": len(set(self.ids("disputed")) - fixed - set(self.ids("exploited"))),
            "accepted": len(self.put_aside(ACCEPTED)),
            "false_alarms": len(self.put_aside(FALSE_ALARM)),
        }

    def flagged(self) -> list[str]:
        """Returns the reasons why this image needs attention. Empty means clean."""

        # One sentence for each kind
        numbers = self.counts()
        reasons = []
        for kind, text in (
            ("malicious", "known malicious package(s)"),
            ("exploited", "actively exploited"),
            ("critical", "critical with a fix"),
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

        # The reasons why something does not count stay visible
        return {
            "image": self.image,
            "image_id": self.image_id,
            "system": self.system,
            "end_of_life": self.end_of_life,
            "complete": not self.unanswered,
            "counts": self.counts(),
            "flagged": self.flagged(),
            "tools": self.tools,
            "seconds": self.seconds,
            "secrets": self.secrets,
            "findings": [asdict(finding) for finding in self.findings],
            "set_aside": [
                {**asdict(row.finding), "kind": row.kind, "why": row.why} for row in self.set_aside
            ],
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
