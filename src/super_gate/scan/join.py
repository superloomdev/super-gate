"""Makes one answer out of the answers of all scanners. The same input gives the same answer."""


# === Imports ===

from __future__ import annotations

from dataclasses import replace

from super_gate.scan.findings import Finding, ToolAnswer, best_number

# === Types ===

# Who decides how bad a flaw is. Trivy gives the word of the maker of the system or the library,
# who knows the package. Grype often gives the number of a general list, which is the worst case
ORDER = ("trivy", "grype", "osv")
WORDS = ("critical", "high", "medium", "low", "negligible")
Key = tuple[str, str]


# === Public API ===


def join(answers: list[ToolAnswer]) -> tuple[list[Finding], list[Finding]]:
    """Returns the flaws, and those whose code is not in the program.

    Every flaw has one number and one severity, whoever found it.
    """

    # Give all rows the same numbers first, so that they can be compared
    rows = [finding for answer in answers for finding in answer.findings]
    absent = [finding for answer in answers for finding in answer.absent]
    numbered = one_number_each([*rows, *absent])
    rows, absent = numbered[: len(rows)], numbered[len(rows) :]

    # One severity and one place for each flaw in each package
    ratings, places = _ratings(rows), _places(rows)
    rows = [
        replace(
            row,
            severity="critical" if row.malicious else _decided(ratings[_key(row)]),
            ratings=ratings[_key(row)],
            path=row.path or places.get(_key(row), ""),
        )
        for row in rows
    ]

    # Grype looked into the program and the code of the flaw is not there. Trivy does not look
    there = {_key(row) for row in rows if row.source == "grype"}
    gone = {_key(row) for row in absent} - there
    rows = sorted(rows, key=_order)
    real = [row for row in rows if row.malicious or _key(row) not in gone]
    return real, [row for row in rows if not row.malicious and _key(row) in gone]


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


# === Private Helpers ===


def _key(finding: Finding) -> Key:
    # Trivy writes the group of a Java package in front of its name, Grype does not
    return finding.id, finding.package.lower().rsplit(":", 1)[-1].replace("_", "-")


def _order(finding: Finding) -> tuple[str, ...]:
    # The scanners answer in any order, the report must not
    return (*_key(finding), finding.version, finding.path, finding.source, finding.fixed_in)


def _ratings(rows: list[Finding]) -> dict[Key, dict[str, str]]:
    # What each scanner says. When it says two things about one flaw, the worse one counts
    found: dict[Key, dict[str, str]] = {}
    for row in rows:
        mine = found.setdefault(_key(row), {})
        mine[row.source] = min(row.severity, mine.get(row.source, "unknown"), key=_rank)
    return {key: dict(sorted(mine.items())) for key, mine in found.items()}


def _rank(word: str) -> int:
    # A word that nobody knows is the last one
    return WORDS.index(word) if word in WORDS else len(WORDS)


def _decided(ratings: dict[str, str]) -> str:
    # The first scanner that has an opinion
    for source in (*ORDER, *sorted(ratings)):
        if ratings.get(source) in WORDS:
            return ratings[source]
    return "unknown"


def _places(rows: list[Finding]) -> dict[Key, str]:
    # When two scanners know a flaw, one of them often knows where. A rule needs the place
    found: dict[Key, str] = {}
    for row in rows:
        if row.path:
            found[_key(row)] = min(row.path, found.get(_key(row), row.path))
    return found
