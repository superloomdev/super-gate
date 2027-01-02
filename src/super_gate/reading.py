"""Reads and scans one image, and writes down how it went. Every job uses it."""


# === Imports ===

from __future__ import annotations

import time

from super_gate.app import App
from super_gate.scan.findings import Report
from super_gate.scan.remote import Source

# === Public API ===


def refresh_databases(app: App) -> None:
    """Gets the newest flaw databases and writes down a problem."""

    # The first download is more than a gigabyte, so say what takes so long
    if app.scanner.is_fresh:
        return
    app.log.write("database.started", "Getting the newest vulnerability databases")

    # A scan with a database of yesterday is still a scan
    for problem in app.scanner.refresh():
        app.log.write("database.failed", problem, "error")


def read_image(
    app: App, source: Source, image: str, image_id: str, *, installed: bool = True
) -> None:
    """Reads an image that nobody has read before, and writes down that it did."""

    # A large image takes a minute or more, so the log shows the progress
    begin = time.monotonic()
    if app.contents.read(source, image, image_id, installed):
        app.log.write(
            "image.read",
            f"Read the content of {image} on {source.name}",
            image=image,
            image_id=image_id,
            server=source.name,
            size_mb=app.contents.facts(image_id)["size_mb"],
            read_from=app.contents.facts(image_id)["read_from"],
            seconds=round(time.monotonic() - begin),
        )


def log_scan(app: App, report: Report, which: str, server: str) -> None:
    """Writes one event with the result of every scanner."""

    # The numbers stand in the log, every single finding stands in the report file
    flagged = report.flagged()
    counts = report.counts()
    app.log.write(
        "image.scanned",
        f"Scanned {report.image} ({which}): "
        + (", ".join(f"{v} {k.replace('_', ' ')}" for k, v in counts.items() if v) or "clean"),
        "warning" if report.ids("malicious") else "info",
        image=report.image,
        image_id=report.image_id,
        which=which,
        server=server,
        system=report.system,
        counts=counts,
        flagged=flagged,
        tools=report.tools,
        report=str(app.scanner.report_path(report.image_id)),
    )

    # Say it loudly, because the numbers can be too good
    if report.unanswered:
        why = "; ".join(report.unanswered)
        text = f"The scan of {report.image} is not complete: {why}"
        app.log.write(
            "scan.incomplete", text, "error", image=report.image, server=server, problem=why
        )
