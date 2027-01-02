"""Images that you build yourself: build them again when their base image is newer.

The list is ``builds.json`` beside the build folders. ``docs/builds.md`` has the form.
"""


# === Imports ===

from __future__ import annotations

import io
import json
import tarfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from super_gate import builds_list, names, policy
from super_gate.app import App
from super_gate.compare import differences, reasons_against
from super_gate.docker.client import DockerError
from super_gate.docker.server import Container, Server
from super_gate.reading import log_scan, read_image, refresh_databases
from super_gate.registry import RegistryError
from super_gate.runner import ToolError

# === Types ===

AGAIN_AFTER_DAYS = 3
_SKIP = ("__pycache__", ".git", ".bak")


# === Public API ===


def run(app: App, reason: str, only: str = "") -> None:
    """Checks every image of the list, or one. One that is named is always built."""

    # Nothing is built or installed on a server that only tells
    if app.settings.mode != policy.UPDATE:
        return

    # A build that fails must not stop the others
    with app.log.run():
        for name, spec in builds_list.load(app.settings.builds_dir).items():
            if only and names.repository(only) != name:
                continue
            try:
                _handle(app, name, spec, by_hand=bool(only))
            except (DockerError, RegistryError, ToolError, OSError, ValueError, KeyError) as exc:
                text = f"{name} could not be built: {exc}"
                app.log.write("build.failed", text, "error", image=name, reason=reason)
                body = f"The old version keeps running.\n{str(exc)[:600]}"
                app.notifier.send("info", f"Cannot build {name}", body)
        app.state.save()


def run_step(server: Server, step: dict[str, Any]) -> None:
    """Runs one command in a running container, or beside a stopped one with the same data."""

    # Some programs lock their data while they run
    if step.get("offline"):
        _run_offline(server, step)
        return
    body = {"AttachStdout": True, "AttachStderr": True, "Cmd": step["cmd"]}
    call = server.api.call
    path = f"/containers/{step['container']}"
    number = json.loads(call("POST", f"{path}/exec", body))["Id"]
    begin = {"Detach": False, "Tty": False}
    output = call("POST", f"/exec/{number}/start", begin, timeout_s=900)
    code = json.loads(call("GET", f"/exec/{number}/json")).get("ExitCode")
    if code != 0:
        raise DockerError(f"a step in {step['container']} ended with {code}: {_text(output)}")
    if step.get("restart"):
        call("POST", f"{path}/restart", timeout_s=300)


# === Private Helpers ===


def _handle(app: App, name: str, spec: dict[str, Any], by_hand: bool) -> None:
    # Only an image that runs is worth a build
    server, image = app.servers[spec["host"]], f"{name}:latest"
    mine = [c for c in server.containers() if names.normal(c.image) == image]
    if not mine:
        return

    # The exact versions of the base images now
    bases = {
        arg: f"{names.split(tag)[0]}@{app.digest(tag)}" for arg, tag in sorted(spec["args"].items())
    }
    memory = app.state.part("builds")
    known = memory.get(name, {})
    old_id = mine[0].image_id
    refresh_databases(app)
    read_image(app, server, image, old_id)
    running = app.scanner.scan(image, old_id)

    # Build for a new base, or now and then when the running image has a flaw
    same = bases == known.get("sources")
    rested = time.time() - float(known.get("tried", 0)) > AGAIN_AFTER_DAYS * 86400
    if not by_hand and same and not (running.flagged() and rested):
        return

    # A fresh base waits like every other new version
    pairs = (base.split("@", 1) for base in bases.values())
    left = max((app.minutes_to_wait(image, digest) for image, digest in pairs), default=0)
    if left and not by_hand:
        text = f"{name} waits {left} more minutes, because a base image is very fresh"
        app.log.write("build.waiting", text, image=name, minutes_left=left)
        return
    memory[name] = {**known, "sources": bases, "tried": time.time()}
    app.state.save()
    app.log.write("build.started", f"Building {name} on {server.name}", image=name, bases=bases)
    new_id = _build(server, name, app.settings.builds_dir / spec["folder"], bases)

    # The same gate as for every other image
    read_image(app, server, image, new_id)
    report = app.scanner.scan(image, new_id)
    log_scan(app, report, "built", server.name)
    change = differences(app.contents.facts(old_id), app.contents.facts(new_id))
    against = reasons_against(report, running, change, approved=by_hand)
    unchanged = same and not by_hand and report.counts() == running.counts()
    if against or unchanged:
        server.remove_image(new_id, force=new_id != old_id)
        why = against or ["the new build repairs nothing"]
        text = f"{name} was built and not installed: {'; '.join(why)}"
        app.log.write("build.not_installed", text, image=name, why=why, change=change)
        if against:
            app.notifier.send("info", f"Blocked: {name}", "Your own image.\n- " + "\n- ".join(why))
        return
    _install(app, server, name, spec, mine, new_id)


def _install(
    app: App, server: Server, name: str, spec: dict[str, Any], mine: list[Container], new_id: str
) -> None:
    # The steps before the update, for example a copy of the database
    image, old_id = f"{name}:latest", mine[0].image_id
    back = f"docker tag {old_id} {image}"
    problem = ""
    try:
        for step in spec["before"]:
            run_step(server, step)
        sick = {c.name for c in server.containers() if not c.is_well}
        server.tag(image, new_id)

        # A list can run in more than one stack
        for stack in sorted({c.stack for c in mine}):
            here = [c for c in mine if c.stack == stack]
            wanted = {c.name: new_id for c in here}
            app.deployers[server.name].deploy(stack, here, wanted)
            limit, stable = policy.health_timeout_s(app.settings, here), app.settings.stable_s
            problem = problem or server.wait_until_well(stack, wanted, sick, limit, stable)
    except DockerError as exc:
        problem = str(exc)

    # The steps after the update, for example an update of plug-ins
    if not problem:
        app.state.part("previous")[f"{server.name}|{old_id}"] = {
            "image": image,
            "since": time.time(),
        }
        try:
            for step in spec["after"]:
                run_step(server, step)
        except DockerError as exc:
            problem = f"the new version runs, but a step after it failed: {exc}"

    # Say how it ended
    if problem:
        text = f"The update of {name} failed: {problem}"
        app.log.write("update.failed", text, "error", image=image, server=server.name, back=back)
        body = f"Problem: {problem}\nTo go back: {back}"
        app.notifier.send("critical", f"Update failed: {name}", body)
        return
    text = f"Installed a new build of {name} on {server.name}. It runs and stays well"
    app.log.write("update.installed", text, image=image, server=server.name, back=back)
    app.notifier.send(
        "updates", f"Updated: {name}", f"Built, scanned, installed.\nTo go back: {back}"
    )


def _build(server: Server, name: str, folder: Path, bases: dict[str, str]) -> str:
    # Send the folder to the server as one archive
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz", format=tarfile.GNU_FORMAT) as tar:
        tar.add(
            folder, arcname=".", filter=lambda i: None if any(s in i.name for s in _SKIP) else i
        )
    query = urlencode(
        {"t": f"{name}:new", "version": "2", "nocache": "1", "buildargs": json.dumps(bases)}
    )

    # Before version 28, Docker cannot fetch a base image during a build that comes over its API
    fetched = [_fetch(server, base) for base in bases.values()]
    try:
        answer = server.api.call(
            "POST", f"/build?{query}", archive.getvalue(), timeout_s=2400, kind="application/x-tar"
        )
    finally:
        for image_id in filter(None, fetched):
            server.remove_image(image_id, force=True)
    errors = [row for row in answer.decode("utf-8", "replace").splitlines() if '"error"' in row]
    if errors:
        raise DockerError(f"the build failed: {errors[-1][:400]}")

    # The id is enough from here on. Keep no build cache, it grows without an end
    image_id = str(server.image(f"{name}:new")["Id"])
    server.api.call("POST", "/build/prune?all=1", timeout_s=300)
    return image_id


def _fetch(server: Server, base: str) -> str:
    # Returns the id of what was not there before, so that it can go away after the build
    try:
        server.image(base)
    except DockerError:
        return server.download(*base.split("@", 1))
    return ""


def _run_offline(server: Server, step: dict[str, Any]) -> None:
    # The same image, data and variables, with another command
    call, name = server.api.call, step["container"]
    info = json.loads(call("GET", f"/containers/{name}/json"))
    networks = {
        net: {"GwPriority": row.get("GwPriority", 0)}
        for net, row in info["NetworkSettings"]["Networks"].items()
    }
    body = {
        "Image": info["Image"],
        "User": info["Config"].get("User", ""),
        "Env": info["Config"].get("Env") or [],
        "Cmd": step["cmd"],
        "HostConfig": {
            "Binds": info["HostConfig"].get("Binds") or [],
            "NetworkMode": next(iter(networks), "none"),
        },
        "NetworkingConfig": {"EndpointsConfig": networks},
    }

    # The app starts again, whatever happens
    call("POST", f"/containers/{name}/stop?t=30", timeout_s=120)
    helper = ""
    try:
        helper = json.loads(call("POST", "/containers/create", body))["Id"]
        call("POST", f"/containers/{helper}/start")
        code = json.loads(call("POST", f"/containers/{helper}/wait", timeout_s=600))["StatusCode"]
        if code != 0:
            output = call("GET", f"/containers/{helper}/logs?stdout=1&stderr=1&tail=5")
            raise DockerError(f"a step beside {name} ended with {code}: {_text(output)}")
    finally:
        if helper:
            call("DELETE", f"/containers/{helper}?force=1")
        call("POST", f"/containers/{name}/start")


def _text(output: bytes) -> str:
    # Docker mixes control letters into the output
    return "".join(c for c in output.decode("utf-8", "replace") if c.isprintable())[-300:]
