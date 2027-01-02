"""The daily look at everything that already runs, with the newest flaw databases."""


# === Imports ===

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from super_gate import names
from super_gate.app import App
from super_gate.docker.client import DockerError
from super_gate.reading import log_scan, read_image, refresh_databases
from super_gate.runner import ToolError
from super_gate.scan.findings import Report

# === Types ===


@dataclass
class Running:
    """One version of an image and all places where it runs."""

    image: str
    image_id: str
    server: str
    places: list[str] = field(default_factory=list)


# === Public API ===


def run(app: App, reason: str) -> dict[str, int]:
    """Scans every running image. Tells only what is new since the last time."""

    # Images are read from their servers over the network of the house. Nothing is downloaded
    begin = time.monotonic()
    with app.log.run():
        app.log.write("audit.started", f"Scanning everything that runs ({reason})", reason=reason)
        app.contents.tidy()
        refresh_databases(app)
        images, errors = _collect(app)
        results = _scan_all(app, images)

        # Compare with what was already told
        flagged, new = 0, []
        known = app.state.part("known")
        seen: dict[str, set[str]] = {}
        for item, result in results:
            if isinstance(result, Exception):
                errors += 1
                text = f"{item.image} could not be scanned: {result}"
                app.log.write("audit.error", text, "error", image=item.image, places=item.places)
                continue
            flagged += bool(result.flagged())
            fresh = _fresh(result, known)
            place = names.repository(item.image)
            seen.setdefault(place, set()).update(_numbers(result))

            # What a scanner did not say today is not gone, and tomorrow it must not be new
            if result.unanswered:
                errors += 1
                seen[place].update(known.get(place, []))
            if fresh:
                new.append((item, fresh))
                app.log.write(
                    "flaw.new",
                    f"New in {item.image}: {', '.join(fresh[:10])}",
                    "warning",
                    image=item.image,
                    image_id=item.image_id,
                    places=item.places,
                    flaws=fresh,
                    details=_details(result, fresh),
                )

        # Remember today as the measure for tomorrow. Images that failed keep their old entry
        known.update({image: sorted(ids) for image, ids in seen.items()})
        app.state.save()
        app.scanner.tidy()
        app.log.forget_old()
        _tell(app, new)
        numbers = {"images": len(results), "flagged": flagged, "new": len(new), "errors": errors}
        app.log.write(
            "audit.finished",
            f"Scanned {len(results)} images: {flagged} need attention, "
            f"{len(new)} have something new, {errors} errors",
            numbers=numbers,
            seconds=round(time.monotonic() - begin),
        )
    return numbers


# === Private Helpers ===


def _collect(app: App) -> tuple[list[Running], int]:
    # One entry for each version, whatever the number of containers
    found: dict[str, Running] = {}
    errors = 0
    for name, server in app.servers.items():
        try:
            containers = server.containers()
        except (DockerError, KeyError, ValueError) as exc:
            errors += 1
            app.log.write(
                "server.unreachable", f"{name} did not answer: {exc}", "error", server=name
            )
            continue
        for container in containers:
            image_id = container.image_id
            entry = found.setdefault(image_id, Running(container.image, image_id, name))
            entry.places.append(f"{name}/{container.name}")
    return list(found.values()), errors


def _scan_all(app: App, images: list[Running]) -> list[tuple[Running, Report | Exception]]:
    # Read new images one after the other, because each copy needs space on the disk
    def check(item: Running) -> Report | Exception:
        """Scans one image and never raises."""

        # One image that fails must not end the audit
        try:
            report = app.scanner.scan(item.image, item.image_id)
        except (ToolError, OSError, ValueError, KeyError) as exc:
            return exc
        log_scan(app, report, "running", item.server)
        return report

    # An image that cannot be read has no list to scan
    ready: list[Running] = []
    results: list[tuple[Running, Report | Exception]] = []
    for item in images:
        try:
            read_image(app, app.servers[item.server], item.image, item.image_id)
            ready.append(item)
        except (DockerError, ToolError, OSError, ValueError, KeyError) as exc:
            results.append((item, exc))

    # Several scans run side by side
    with ThreadPoolExecutor(app.settings.scan_workers) as pool:
        results += list(zip(ready, pool.map(check, ready), strict=True))
    return results


def _numbers(report: Report) -> list[str]:
    # The flaws that count, and a word for a base system without repairs
    kinds = ("malicious", "exploited", "critical")
    found = [number for kind in kinds for number in report.ids(kind)]
    return found + (["END-OF-LIFE"] if report.end_of_life else [])


def _fresh(report: Report, known: dict[str, Any]) -> list[str]:
    # Everything that was not told before for this image
    told = known.get(names.repository(report.image), [])
    return sorted({number for number in _numbers(report) if number not in told})


def _details(report: Report, fresh: list[str]) -> list[dict[str, str]]:
    # Enough to judge a flaw without opening the report file
    return [
        {
            "id": f.id,
            "package": f.package,
            "version": f.version,
            "fixed_in": f.fixed_in,
            "path": f.path,
            "title": f.title,
            "source": f.source,
        }
        for f in report.findings
        if f.id in fresh and f.counts
    ][:30]


def _tell(app: App, new: list[tuple[Running, list[str]]]) -> None:
    # One message for the whole audit
    if not new:
        return
    rows = [
        f"- {item.image}: {', '.join(fresh[:5])}\n  {', '.join(item.places)}" for item, fresh in new
    ]
    title = f"New vulnerabilities in {len(new)} running image(s)"
    app.notifier.send("critical", title, "\n".join(rows))
