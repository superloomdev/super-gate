"""The command line. ``super-gate serve`` is the program in the container."""


# === Imports ===

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
from collections.abc import Callable
from functools import partial
from pathlib import Path
from types import FrameType

from super_gate import __version__, audit, builds, inventory, report, schedule
from super_gate.app import App, build
from super_gate.cron import Cron
from super_gate.docker.client import DockerError
from super_gate.reading import log_scan, read_image, refresh_databases
from super_gate.runner import ToolError
from super_gate.scan.rules import RulesError
from super_gate.scan.scanner import versions
from super_gate.settings import SettingsError, load
from super_gate.state import State, only_one
from super_gate.updates import Updates

# === Public API ===


def main(arguments: list[str]) -> int:
    """Runs one command. Returns the exit code."""

    # These two only read files, so they need no server
    options = _parser().parse_args(arguments)
    data_dir = Path(os.environ.get("DATA_DIR", "/data"))
    if options.command == "health":
        return 0 if schedule.is_alive(data_dir / "alive.json") else 1
    if options.command == "report" and not (options.apps or options.json):
        text = (
            report.history(data_dir, options.image, options.days)
            if options.image
            else report.summary(data_dir, options.days)
        )
        sys.stdout.write(text)
        return 0

    # Everything else needs the settings
    try:
        app = build(load(os.environ))
    except (SettingsError, RulesError) as exc:
        sys.stderr.write(f"super-gate cannot start: {exc}\n")
        return 2
    return _COMMANDS[options.command](app, options)


# === Private Helpers ===


def _parser() -> argparse.ArgumentParser:
    # One command for each job
    parser = argparse.ArgumentParser(
        prog="super-gate", description="Checks every container update before it is installed."
    )
    parser.add_argument("--version", action="version", version=f"super-gate {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="run all jobs at their times")
    commands.add_parser("audit", help="scan everything that runs now")
    commands.add_parser("health", help="say whether the program is alive")
    check = commands.add_parser("check", help="look for new versions now")
    check.add_argument("image", nargs="?", default="", help="only this image")
    approve = commands.add_parser(
        "approve", help="install a version that starts another program, after you checked it"
    )
    approve.add_argument("image", nargs="+", help="its group comes along")
    rebuild = commands.add_parser("build", help="build and install one of your own images now")
    rebuild.add_argument("image")
    scan = commands.add_parser("scan", help="scan an image that is on a server")
    scan.add_argument("image")
    scan.add_argument("--server", default="", help="the server, when there is more than one")
    scan.add_argument("--json", action="store_true", help="print every finding")
    commands.add_parser("notify", help="send a test message")
    show = commands.add_parser("report", help="show what happened")
    show.add_argument("--days", type=int, default=7)
    show.add_argument("--image", default="", help="everything about one image")
    show.add_argument("--apps", action="store_true", help="every app with its rule and its state")
    show.add_argument("--json", action="store_true", help="the list of the apps for a program")
    return parser


def _serve(app: App, _options: argparse.Namespace) -> int:
    # Docker sends SIGTERM and waits ten seconds. Every file is written in one step, so stop now
    signal.signal(signal.SIGTERM, _stop)
    settings = app.settings
    app.log.write(
        "service.started",
        f"Super Gate {__version__} is running for {len(app.servers)} server(s). "
        f"Checks: {_spoken(settings.check_schedule)}. Audits: {_spoken(settings.audit_schedule)}",
        version=__version__,
        settings=settings.public(),
        scanners=versions(settings.scanners),
    )

    # Old names work, but nobody should forget them
    for new, old in settings.old_names.items():
        text = f"The setting {old} is called {new} now. The old name works until version 1.0"
        app.log.write("setting.old_name", text, "warning", old=old, new=new)

    # A job that fails must not end the program
    jobs: list[tuple[str, tuple[Cron, ...], Callable[[], None]]] = [
        ("check", settings.check_schedule, partial(_safely, app, "check", _full_check)),
        ("audit", settings.audit_schedule, partial(_safely, app, "audit", _full_audit)),
        ("report", settings.report_schedule, partial(_safely, app, "report", _send_report)),
    ]
    alive = settings.data_dir / "alive.json"
    if settings.run_on_start:
        schedule.beat(alive, "check")
        jobs[0][2]()
    schedule.forever(jobs, alive)
    return 0


def _spoken(lines: tuple[Cron, ...]) -> str:
    # What the person wrote
    return "; ".join(line.text for line in lines) or "off"


def _stop(_signal: int, _frame: FrameType | None) -> None:
    # The normal way out of a Python program
    raise SystemExit(0)


def _safely(app: App, name: str, job: Callable[[App], None]) -> None:
    # The memory can be newer, when somebody ran a command by hand
    try:
        with only_one(app.settings.data_dir / "run.lock"):
            app.state = State(app.settings.data_dir / "state.json")
            job(app)
    except Exception as exc:
        text = f"The job {name} stopped: {type(exc).__name__}: {exc}"
        app.log.write("job.failed", text, "error", job=name)
        app.notifier.send("critical", f"Super Gate: the job {name} stopped", str(exc)[:500])


def _full_check(app: App) -> None:
    # Images from registries first, then your own
    Updates(app).run("schedule")
    builds.run(app, "schedule")


def _full_audit(app: App) -> None:
    # The return value is for the command line
    audit.run(app, "schedule")


def _send_report(app: App) -> None:
    # One message for each server
    found, _ = inventory.rows(app)
    for server in dict.fromkeys(row["server"] for row in found):
        app.notifier.send("updates", *inventory.message(server, found))


def _report(app: App, options: argparse.Namespace) -> int:
    # The list needs the servers, all other reports only need the log
    found, silent = inventory.rows(app)
    if options.json:
        sys.stdout.write(json.dumps(found, indent=1) + "\n")
        sys.stderr.write("".join(f"{line}\n" for line in silent))
    else:
        sys.stdout.write(inventory.text(found, silent))
    return 1 if silent else 0


def _check(app: App, options: argparse.Namespace) -> int:
    # One image or all
    with only_one(app.settings.data_dir / "run.lock"):
        app.state = State(app.settings.data_dir / "state.json")
        numbers = Updates(app).run("by hand", [options.image] if options.image else [])
        if not options.image:
            builds.run(app, "by hand")
    return 1 if numbers["failed"] or numbers["errors"] else 0


def _approve(app: App, options: argparse.Namespace) -> int:
    # The person takes the responsibility for a new start program
    with only_one(app.settings.data_dir / "run.lock"):
        app.state = State(app.settings.data_dir / "state.json")
        for image in options.image:
            text = f"A person approved the new version of {image}"
            app.log.write("update.approved", text, image=image)
        numbers = Updates(app, options.image).run("approved by hand", options.image)
    return 0 if numbers["installed"] else 1


def _build(app: App, options: argparse.Namespace) -> int:
    # Always builds, also when nothing is newer
    with only_one(app.settings.data_dir / "run.lock"):
        app.state = State(app.settings.data_dir / "state.json")
        builds.run(app, "by hand", options.image)
    return 0


def _audit(app: App, _options: argparse.Namespace) -> int:
    # The same as the daily job
    with only_one(app.settings.data_dir / "run.lock"):
        app.state = State(app.settings.data_dir / "state.json")
        numbers = audit.run(app, "by hand")
    return 1 if numbers["errors"] else 0


def _scan(app: App, options: argparse.Namespace) -> int:
    # The image must be on the server
    name = options.server or next(iter(app.servers))
    if name not in app.servers:
        sys.stderr.write(f"There is no server {name}. Known: {', '.join(app.servers)}\n")
        return 2
    try:
        refresh_databases(app)
        image_id = str(app.servers[name].image(options.image)["Id"])
        read_image(app, app.servers[name], options.image, image_id)
        result = app.scanner.scan(options.image, image_id)
    except (DockerError, ToolError) as exc:
        sys.stderr.write(f"The scan failed: {exc}\n")
        return 2

    # The exit code tells a script whether the image is clean
    log_scan(app, result, "by hand", name)
    if options.json:
        sys.stdout.write(json.dumps(result.as_dict(), indent=1) + "\n")
    else:
        sys.stdout.write("".join(f"- {reason}\n" for reason in result.flagged()) or "Clean.\n")
    return 1 if result.flagged() else 0


def _notify(app: App, _options: argparse.Namespace) -> int:
    # The person sees whether the address works
    body = "Messages from Super Gate arrive here.\n\n• An app and its server look like this"
    if app.notifier.send("info", "Test from Super Gate", body):
        return 0
    if not app.settings.notification_url:
        sys.stderr.write("NOTIFICATION_URL is empty, so no message is sent\n")
    return 1


_COMMANDS: dict[str, Callable[[App, argparse.Namespace], int]] = {
    "serve": _serve,
    "check": _check,
    "approve": _approve,
    "audit": _audit,
    "build": _build,
    "scan": _scan,
    "notify": _notify,
    "report": _report,
}
