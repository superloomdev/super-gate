"""The gate: find new versions, scan them, compare them, install them, and check that they work."""


# === Imports ===

from __future__ import annotations

import time
from collections.abc import Iterable
from typing import Any

from super_gate import manual, names, policy, space
from super_gate.app import App
from super_gate.compare import differences, reasons_against
from super_gate.docker.client import DockerError
from super_gate.docker.server import Container
from super_gate.moves import Move, groups, place, team
from super_gate.news import News
from super_gate.reading import log_scan, read_image, refresh_databases
from super_gate.registry import RegistryError
from super_gate.runner import ToolError
from super_gate.scan.findings import Report

# === Types ===

REPORT_AFTER_ERRORS = 3
JUDGE_AGAIN_S = 23 * 3600


class Updates:
    """One run over all servers."""

    def __init__(self, app: App, approved: Iterable[str] = ()) -> None:
        """Prepares a run. ``approved`` are images that a person has checked by hand."""

        # The numbers for the last event of the run
        self._app = app
        self._approved = {names.normal(image) for image in approved}
        self._numbers: dict[str, int] = dict.fromkeys(
            ("checked", "new", "installed", "blocked", "failed", "waiting", "errors"), 0
        )
        self._news = News()
        self._running: list[tuple[str, Container]] = []
        self._digests: dict[str, str] = {}

    def run(self, reason: str, only: Iterable[str] = ()) -> dict[str, int]:
        """Checks all images, or some with their groups, and installs what may come in."""

        # All events of this run get the same number
        app, begin = self._app, time.monotonic()
        only = {names.normal(image) for image in only}
        with app.log.run():
            app.log.write("check.started", f"Looking for new versions ({reason})", reason=reason)
            moves = self._find(only)
            if moves:
                refresh_databases(app)
            for group in groups(app.settings, moves):
                self._handle(group)

            # Forget blocked versions of places that are up to date or gone
            if not only:
                current = {move.key for move in moves}
                for part in ("blocked", "available", "judged"):
                    table = app.state.part(part)
                    for key in [key for key in table if key not in current]:
                        table.pop(key)
                self._forget_gone()
                self._delete_old_versions()
                self._list_manual()
            app.state.save()
            self._news.send(app.notifier)
            numbers = self._numbers
            app.log.write(
                "check.finished",
                f"Checked {numbers['checked']} images: {numbers['new']} new, "
                f"{numbers['installed']} installed, {numbers['blocked']} blocked, "
                f"{numbers['failed']} failed, {numbers['waiting']} waiting, "
                f"{numbers['errors']} errors",
                numbers=numbers,
                seconds=round(time.monotonic() - begin),
            )
        return numbers

    def _find(self, only: set[str]) -> list[Move]:
        # Compare what runs with what the registry has. One question for each image
        app, digests = self._app, {}
        moves: dict[tuple[str, ...], Move] = {}
        for name, container in self._chosen(only):
            image = names.normal(container.image)
            if image not in digests:
                digests[image] = self._ask(image)
            new = digests[image]
            if not new or new in container.digests:
                continue
            key = (place(name, container), container.image_id)
            if key not in moves:
                moves[key] = Move(name, container.stack, image, [], new)
            moves[key].containers.append(container)

        # Write down each find before anything happens
        self._digests = digests
        app.state.part("newest").update({image: new for image, new in digests.items() if new})
        self._numbers["checked"] = len(digests)
        self._numbers["new"] = len(moves)
        for move in moves.values():
            text = f"New version of {move.image} for {_list(move)} on {move.server}"
            app.log.write("update.found", text, **move.facts())
        return list(moves.values())

    def _chosen(self, only: set[str]) -> list[tuple[str, Container]]:
        # Every running container, except those that a rule takes out
        app = self._app
        for name, server in app.servers.items():
            try:
                found = server.containers()
            except (DockerError, KeyError, ValueError) as exc:
                self._error("server.unreachable", f"{name} did not answer", exc, server=name)
                continue
            self._running += [(name, container) for container in found]
            for container in found:
                for problem in policy.wrong_labels(container):
                    text = f"A label of {container.name} on {name} is wrong: {problem}"
                    facts = {"server": name, "container": container.name}
                    app.log.write("label.wrong", text, "warning", **facts, problem=problem)
        checked = [row for row in self._running if manual.is_checked(app, row[1])]
        if not only:
            return checked

        # An image of a group never goes alone
        teams = {team(app.settings, *row) for row in checked if names.normal(row[1].image) in only}
        return [row for row in checked if team(app.settings, *row) in teams]

    def _ask(self, image: str) -> str:
        # A registry can be down for a while. Say so only when it lasts
        app, errors = self._app, self._app.state.part("errors")
        try:
            found = app.digest(image)
        except RegistryError as exc:
            errors[image] = int(errors.get(image, 0)) + 1
            text = f"No answer from the registry for {image}"
            self._error("registry.failed", text, exc, image=image, times=errors[image])
            if errors[image] == REPORT_AFTER_ERRORS:
                app.notifier.send("info", f"Cannot check {image}", f"Tried 3 times. {exc}")
            return ""
        errors.pop(image, None)
        return found

    def _handle(self, group: list[Move]) -> None:
        # Ask about every image, so that the time of all of them starts now
        app = self._app
        waits = [self._must_wait(move) for move in group]
        if any(waits) or self._were_judged(group):
            return

        # Download, scan and compare each image. A problem ends the work on this group only
        try:
            if self._has_no_room(group):
                return
            verdicts = [(move, self._judge(move)) for move in group]
        except (DockerError, RegistryError, ToolError, OSError, ValueError, KeyError) as exc:
            text = f"{group[0].image} could not be checked"
            self._error("update.not_checked", text, exc, **group[0].facts())
            self._count_error(group[0], exc)
            return

        # Remember the answer, because a version that is not installed is found again next time
        for move in group:
            row = {"digest": move.digest, "old_id": move.old_id, "at": time.time()}
            app.state.part("judged")[move.key] = row

        # One image that must stay out keeps its whole group out
        if any(against for _, against in verdicts):
            self._block(verdicts)
        elif any(app.rule(c).mode == policy.NOTIFY for move in group for c in move.containers):
            self._tell(group)
        else:
            self._install(group)

    def _has_no_room(self, group: list[Move]) -> bool:
        # A full disk stops every app of a server, so say it at once, and only once
        app, name, full = self._app, group[0].server, self._app.state.part("full")
        why = space.missing(app, name, [c for move in group for c in move.containers])
        if not why:
            full.pop(name, None)
            return False
        self._numbers["waiting"] += len(group)
        for move in group:
            text = f"{move.image} waits, because {why}"
            app.log.write("update.no_space", text, "warning", **move.facts(), problem=why)
        if name not in full:
            full[name] = _now()
            body = f"{why}.\nUpdates wait until there is room. Delete images that nothing uses."
            app.notifier.send("critical", f"Not enough disk space on {name}", body)
        return True

    def _list_manual(self) -> None:
        # The report shows them, so that nobody forgets them
        rows = manual.rows(self._app, self._running, self._digests)
        waiting = sum(row["state"] == manual.READY for row in rows)
        text = f"{len(rows)} apps are updated by hand, {waiting} have a new version"
        self._app.log.write("manual.listed", text, apps=rows)

    def _must_wait(self, move: Move) -> bool:
        # A version that failed before stays out until there is a newer one
        app = self._app
        age = policy.min_age_s(app.settings, move.containers)
        left = app.minutes_to_wait(move.image, move.digest, age)
        if self._approved:
            return False
        if app.state.part("failed").get(move.key, {}).get("digest") == move.digest:
            self._numbers["waiting"] += 1
            text = f"{move.image} stays as it is, because this version already failed"
            app.log.write("update.skipped", text, **move.facts())
            return True
        if not left:
            return False
        self._numbers["waiting"] += 1
        text = f"{move.image} on {move.server} waits {left} more minutes, because it is very fresh"
        app.log.write("update.waiting", text, **move.facts(), minutes_left=left)
        return True

    def _were_judged(self, group: list[Move]) -> bool:
        # The same version against the same version gives the same answer, so a new download would
        # be a waste. After a day the vulnerability databases may know more
        judged = self._app.state.part("judged")
        for move in group:
            row = judged.get(move.key, {})
            same = row.get("digest") == move.digest and row.get("old_id") == move.old_id
            fresh = time.time() - float(row.get("at", 0)) < JUDGE_AGAIN_S
            if self._approved or not (same and fresh):
                return False
        self._numbers["waiting"] += len(group)
        for move in group:
            text = f"{move.image} on {move.server} still waits. This version was scanned today"
            self._app.log.write("update.skipped", text, **move.facts())
        return True

    def _forget_download(self, move: Move) -> None:
        # On a server that only tells, nothing was downloaded
        if self._app.settings.mode == policy.UPDATE:
            server = self._app.servers[move.server]
            server.remove_image(move.new_id, force=move.new_id != move.old_id)

    def _judge(self, move: Move) -> list[str]:
        # The server downloads exactly this version. The running container is not touched
        app, server = self._app, self._app.servers[move.server]
        if app.settings.mode == policy.UPDATE:
            move.new_id = server.download(move.image, move.digest)
            read_image(app, server, move.image, move.new_id, installed=False)
        else:
            remote = app.remote(move.image, move.digest, server.image(move.old_id))
            move.new_id = remote.id
            read_image(app, remote, move.image, move.new_id, installed=False)
        new = self._scan(move, move.new_id, "new")

        # The running version is the measure. When nobody can read it, the new one must be clean
        old, change = None, {}
        try:
            read_image(app, server, move.image, move.old_id)
        except (DockerError, ToolError, OSError, ValueError, KeyError) as exc:
            text = f"The running version of {move.image} could not be compared"
            self._error("compare.failed", text, exc, **move.facts())
        else:
            old = self._scan(move, move.old_id, "running")
            change = differences(app.contents.facts(move.old_id), app.contents.facts(move.new_id))

        # Write down the whole comparison, also when all is well
        against = reasons_against(new, old, change, move.image in self._approved)
        app.log.write(
            "update.compared",
            f"{move.image}: " + ("must stay out" if against else "may come in"),
            "warning" if against else "info",
            **move.facts(),
            against=against,
            counts_running=old.counts() if old else None,
            counts_new=new.counts(),
            change=change,
        )
        return against

    def _scan(self, move: Move, image_id: str, which: str) -> Report:
        # Both versions are compared with the same databases
        app = self._app
        report = app.scanner.scan(move.image, image_id)
        log_scan(app, report, which, move.server)

        # A missing answer looks like a clean image, so nobody decides with it
        if report.unanswered:
            raise ToolError(f"the scan is not complete: {'; '.join(report.unanswered)}")
        return report

    def _block(self, verdicts: list[tuple[Move, list[str]]]) -> None:
        # Keep the reason, delete the download, tell it once
        app, blocked = self._app, self._app.state.part("blocked")
        for move, against in verdicts:
            self._forget_download(move)
            if not against:
                text = f"{move.image} waits, because it must be updated together with others"
                app.log.write("update.held", text, **move.facts())
                self._numbers["waiting"] += 1
                continue
            self._numbers["blocked"] += 1
            told = blocked.get(move.key, {}).get("digest") == move.digest
            blocked[move.key] = {"digest": move.digest, "why": against, "time": _now()}
            text = f"Blocked {move.image} on {move.server}: {'; '.join(against)}"
            report = str(app.scanner.report_path(move.new_id))
            app.log.write(
                "update.blocked", text, "warning", **move.facts(), why=against, report=report
            )
            if not told:
                self._news.add("blocked", move.image, move.server, against)

    def _tell(self, group: list[Move]) -> None:
        # The scan is done, a person decides
        app, told = self._app, self._app.state.part("available")
        for move in group:
            self._forget_download(move)
            self._numbers["waiting"] += 1
            text = f"{move.image} has a new version that passed the gate"
            app.log.write("update.available", text, **move.facts())
            if told.get(move.key) != move.digest:
                told[move.key] = move.digest
                self._news.add("by_hand", move.image, move.server)

    def _install(self, group: list[Move]) -> None:
        # What was sick before the update does not count against it
        app, first = self._app, group[0]
        server, label = app.servers[first.server], ", ".join(move.image for move in group)
        containers = [container for move in group for container in move.containers]
        wanted = {c.name: move.new_id for move in group for c in move.containers}
        begin, problem = time.monotonic(), ""
        try:
            sick = {c.name for c in server.containers() if not c.is_well}
            for move in group:
                server.tag(move.image, move.new_id)
            app.providers[first.server].deploy(first.stack, containers, wanted)
            limit = policy.health_timeout_s(app.settings, containers)
            problem = server.wait_until_well(
                first.stack, wanted, sick, limit, app.settings.stable_s
            )
        except (DockerError, ValueError, KeyError) as exc:
            problem = str(exc)

        # The way back stands in the log
        seconds = round(time.monotonic() - begin)
        for move in group:
            back = f"docker tag {move.old_id} {move.image}"
            self._remember(move, problem)
            if problem:
                self._numbers["failed"] += 1
                text = f"The update of {move.image} on {move.server} failed: {problem}"
                app.log.write(
                    "update.failed", text, "error", **move.facts(), problem=problem, back=back
                )
            else:
                self._numbers["installed"] += 1
                text = f"Installed {move.image} on {move.server}. It runs and stays well"
                app.log.write("update.installed", text, **move.facts(), seconds=seconds, back=back)
        # A failure cannot wait for the end of the run, and it needs the way back
        if problem:
            undo = "\n".join(f"docker tag {move.old_id} {move.image}" for move in group)
            body = (
                f"Problem: {problem}\nIt is not tried again until there is a newer version.\n\n"
                f"To go back, run on {first.server} and deploy again without a download:\n{undo}"
            )
            app.notifier.send("critical", f"Update failed: {label} on {first.server}", body)
            return
        for move in group:
            self._news.add("installed", move.image, move.server)

    def _remember(self, move: Move, problem: str) -> None:
        # Failed versions are not tried again. Old versions stay for some days
        state = self._app.state
        for part in ("blocked", "available", "failed", "judged"):
            state.part(part).pop(move.key, None)
        if problem:
            state.part("failed")[move.key] = {"digest": move.digest, "why": problem, "time": _now()}
        else:
            row = {"image": move.image, "since": time.time()}
            state.part("previous")[f"{move.server}|{move.old_id}"] = row
        state.save()

    def _forget_gone(self) -> None:
        # The newest version of an image that nobody runs any more is of no use
        newest = self._app.state.part("newest")
        running = {names.normal(container.image) for _, container in self._running}
        for image in [image for image in newest if image not in running]:
            newest.pop(image)

    def _delete_old_versions(self) -> None:
        # Forget when a version was first seen after three months, so that the memory stays small
        seen = self._app.state.part("first_seen")
        for key in [key for key, first in seen.items() if time.time() - float(first) > 90 * 86400]:
            seen.pop(key)

        # The way back is open for some days, then the disk gets its space back
        self._numbers["errors"] += space.delete_old_versions(self._app)

    def _count_error(self, move: Move, exc: Exception) -> None:
        # Tell it when it lasts
        errors = self._app.state.part("errors")
        errors[move.key] = int(errors.get(move.key, 0)) + 1
        if errors[move.key] == REPORT_AFTER_ERRORS:
            text = f"The scan failed 3 times. The old version keeps running.\n{str(exc)[:500]}"
            self._app.notifier.send("info", f"Cannot check {move.image}", text)

    def _error(self, event: str, text: str, exc: Exception, **data: Any) -> None:
        # Every problem is in the log with its cause
        self._numbers["errors"] += 1
        self._app.log.write(event, f"{text}: {exc}", "error", **data, problem=str(exc))


# === Private Helpers ===


def _list(move: Move) -> str:
    # The names that people know
    return ", ".join(container.name for container in move.containers)


def _now() -> str:
    # The time in the memory file is for people
    return time.strftime("%Y-%m-%d %H:%M:%S")
