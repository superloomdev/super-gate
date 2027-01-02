"""Tests Super Gate with a real Docker that exists only for the test.

Starts a Docker inside a container, a registry with images made here, and runs
the image of Super Gate against them. It never talks to the Docker of this
machine about other containers, and deletes everything at the end.

    python3 scripts/test-docker.py super-gate:dev
    python3 scripts/test-docker.py super-gate:dev --older-store

Docker has two kinds of image store, and they behave differently. The second line
uses the older one.
"""


# === Imports ===

from __future__ import annotations

import json
import secrets
import sys
import time
from collections.abc import Callable

from bench import DIND, HOST, PORTAINER, PROXY, READING, RUN, Bench, docker, names, same, wait

# === Types ===

COMPOSE = f"""
services:
  front:
    image: {HOST}/team/front:1
    environment:
      COLOR: blue
    labels:
      mine: "yes"
    ports:
      - "8080:80"
    networks:
      web:
        aliases: [shop]
    depends_on: [back]
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    mem_limit: 64m
  back:
    image: {HOST}/team/back:1
    networks: [web]
    volumes:
      - keep:/keep
      - /anonymous
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
networks:
  web:
volumes:
  keep:
"""


# === Public API ===


def good_update(bench: Bench) -> None:
    """A new version comes in, and the options and the data stay."""

    # Options of every kind that a person could set
    bench.publish("team/app", "1.0", "1")
    bench.inside("network", "create", "web")
    options = ("-e", "COLOR=blue", "-v", "keep:/keep", "--restart", "unless-stopped")
    options += ("--network", "web", "--network-alias", "shop", "--label", "mine=yes")
    bench.app("app", "team/app:1", *options)
    bench.inside("exec", "app", "sh", "-c", "echo data > /keep/file")
    bench.publish("team/app", "1.1", "1")
    events = bench.gate("check")
    same("installed", names(events, "update.installed"), ["team/app:1"])
    same("version", bench.version("app"), "1.1")
    same("data", bench.inside("exec", "app", "cat", "/keep/file").strip(), "data")
    row = json.loads(bench.inside("inspect", "app"))[0]
    same("variable", "COLOR=blue" in row["Config"]["Env"], True)
    same("restart", row["HostConfig"]["RestartPolicy"]["Name"], "unless-stopped")
    same("alias", "shop" in row["NetworkSettings"]["Networks"]["web"]["Aliases"], True)
    same("label", row["Config"]["Labels"]["mine"], "yes")
    same("one container", len(bench.inside("ps", "-aq").split()), 1)


def stays_inside_its_tag(bench: Bench) -> None:
    """The tag says how far an update may go. 1 stays in 1, and 1.0.0 never moves."""

    # Newer major versions exist in every case
    bench.publish("team/db", "1.0.0", "1", "1.0", "1.0.0", "latest")
    for name, tag in (("major", "1"), ("minor", "1.0"), ("exact", "1.0.0"), ("newest", "latest")):
        bench.app(name, f"team/db:{tag}")
    bench.publish("team/db", "1.1.0", "1", "1.1", "1.1.0")
    bench.publish("team/db", "2.0.0", "2", "2.0", "2.0.0", "latest")
    bench.gate("check")
    found = {name: bench.version(name) for name in ("major", "minor", "exact", "newest")}
    wanted = {"major": "1.1.0", "minor": "1.0.0", "exact": "1.0.0", "newest": "2.0.0"}
    same("versions", found, wanted)
    tag = bench.inside("inspect", "major", "--format", "{{.Config.Image}}").strip()
    same("the tag of the app", tag, f"{HOST}/team/db:1")


def sick_update(bench: Bench) -> None:
    """A new version that never gets healthy is told with the way back, and not tried again."""

    # The health check fails from the first second
    bench.publish("team/sick", "1.0", "1")
    bench.app("sick", "team/sick:1")
    check = "HEALTHCHECK --interval=2s --retries=2 CMD false"
    bench.publish("team/sick", "1.1", "1", extra=check)
    events = bench.gate("check")
    failed = [row["data"] for row in events if row["event"] == "update.failed"]
    same("failed", len(failed), 1)
    same("problem", "unhealthy" in failed[0]["problem"], True)

    # The command of the message really brings the old version back
    bench.inside(*failed[0]["back"].split()[1:])
    bench.inside("rm", "-f", "sick")
    bench.inside("run", "-d", "--name", "sick", "--pull", "never", f"{HOST}/team/sick:1")
    same("back", bench.version("sick"), "1.0")
    same("not again", names(bench.gate("check"), "update.installed"), [])


def foreign_start(bench: Bench) -> None:
    """A program in front of the real one stays out, is deleted and never started."""

    # Harmless here. Malware was found in this form
    bench.publish("team/shop", "1.0", "1")
    bench.app("shop", "team/shop:1")

    # The events of Docker count in whole seconds, so leave the start of the old version behind
    time.sleep(2)
    since = str(int(time.time()))
    bench.publish("team/shop", "1.1", "1", start='ENTRYPOINT ["/usr/bin/env", "sleep"]')
    events = bench.gate("check")
    same("blocked", names(events, "update.blocked"), ["team/shop:1"])
    same("version", bench.version("shop"), "1.0")
    left = bench.inside("images", f"{HOST}/team/shop", "-q").split()
    same("deleted", len(set(left)), 1)
    starts = bench.inside(
        *("events", "--since", since, "--until", str(int(time.time()) + 1)),
        *("--filter", "event=start", "--format", "{{.Actor.Attributes.image}}"),
    )
    same("never started", starts.strip(), "")

    # A person looked at it and agrees
    bench.gate("approve", f"{HOST}/team/shop:1")
    same("approved", bench.version("shop"), "1.1")


def group(bench: Bench) -> None:
    """Two apps with one group label come in together or not at all."""

    # Compose sets the label of the stack in the same way
    labels = ("--label", "super-gate.group=pair", "--label", "com.docker.compose.project=pair")
    for name in ("web", "worker"):
        bench.publish(f"team/{name}", "1.0", "1")
        bench.app(name, f"team/{name}:1", *labels)
    bench.publish("team/web", "1.1", "1")
    bench.publish("team/worker", "1.1", "1", start='ENTRYPOINT ["/usr/bin/env", "sleep"]')
    events = bench.gate("check")
    same("blocked", names(events, "update.blocked"), ["team/worker:1"])
    same("held", names(events, "update.held"), ["team/web:1"])
    bench.publish("team/web", "1.2", "1")
    bench.publish("team/worker", "1.2", "1")
    bench.gate("check")
    same("both", (bench.version("web"), bench.version("worker")), ("1.2", "1.2"))


def compose_project(bench: Bench) -> None:
    """After an update, Docker Compose sees its own project and has nothing to do."""

    # Options of many kinds, because Compose compares all of them
    for name in ("front", "back"):
        bench.publish(f"team/{name}", "1.0", "1")
    docker(
        "exec", "-i", DIND, "sh", "-c", "mkdir -p /shop && cat > /shop/compose.yml", text=COMPOSE
    )
    compose = ("compose", "-f", "/shop/compose.yml")
    bench.inside(*compose, "up", "-d", "--wait")
    places = ("/keep/file", "/anonymous/file")
    for place in places:
        bench.inside("exec", "shop-back-1", "sh", "-c", f"echo data > {place}")
    for name in ("front", "back"):
        bench.publish(f"team/{name}", "1.1", "1")
    events = bench.gate("check")
    same("installed", names(events, "update.installed"), ["team/back:1", "team/front:1"])
    versions = [bench.version(name) for name in ("shop-front-1", "shop-back-1")]
    same("versions", versions, ["1.1", "1.1"])

    # The volume without a name is the one that gets lost most easily
    data = [bench.inside("exec", "shop-back-1", "cat", place).strip() for place in places]
    same("data", data, ["data", "data"])

    # Compose must not make a single container again, and must know all of them
    form = (*compose, "ps", "-q", "--no-trunc")
    before = sorted(bench.inside(*form).split())
    bench.inside(*compose, "up", "-d", "--wait")
    same("nothing to do", sorted(bench.inside(*form).split()), before)
    same("two containers", len(before), 2)
    bench.inside(*compose, "down", "-v")
    same("nothing left", bench.inside("ps", "-aq").split(), [])


def only_reading(bench: Bench) -> None:
    """notify works behind a proxy that allows reading only, and leaves no trace."""

    # The list of addresses stands in SECURITY.md
    bench.publish("team/quiet", "1.0", "1")
    bench.app("quiet", "team/quiet:1")
    bench.publish("team/quiet", "1.1", "1")
    bench.start_one(
        *(PROXY, "--user", "0", "-v", f"{RUN}:/run/docker:ro", "wollomatic/socket-proxy:1"),
        *("-socketpath=/run/docker/docker.sock", "-listenip=0.0.0.0", "-allowfrom=0.0.0.0/0"),
        f"-allowGET={READING}",
    )
    time.sleep(3)

    def look() -> list[str]:
        """Everything that a change would touch."""

        # Containers with their state, and images. Without ages, because those always change
        rows = bench.inside("ps", "-a", "--no-trunc", "--format", "{{.ID}} {{.Image}} {{.State}}")
        form = "{{.ID}} {{.Repository}}:{{.Tag}}"
        images = bench.inside("images", "-a", "--no-trunc", "--format", form)
        return sorted([*rows.splitlines(), *images.splitlines()])

    before = look()
    env = {"MODE": "notify", "PROVIDER_ADDRESS": f"tcp://{PROXY}:2375", "MIN_FREE_SPACE": "1GB"}
    events = bench.gate("check", **env)
    same("told", names(events, "update.available"), ["team/quiet:1"])
    same("errors", [row["message"] for row in events if row["level"] == "error"], [])
    read = {row["data"]["read_from"] for row in events if row["event"] == "image.read"}
    same("from the registry", "registry" in read, True)
    bench.gate("audit", **env)
    same("nothing changed", look(), before)
    refused = [line for line in docker("logs", PROXY).splitlines() if "blocked" in line.lower()]
    same("no refused call", refused, [])


def portainer_stack(bench: Bench) -> None:
    """A stack is deployed again by Portainer, and its file stays the same."""

    # A Portainer with a password that nobody ever sees
    password = secrets.token_urlsafe(24)
    (bench.folder / "password").write_text(password)
    bench.start_one(
        *(PORTAINER, "-v", f"{bench.folder}:/certs:ro", "portainer/portainer-ce:lts"),
        *("--http-enabled", "--admin-password-file", "/certs/password"),
    )
    wait("Portainer", lambda: bool(bench.api("GET", "/status")))
    login = bench.api("POST", "/auth", {"Username": "admin", "Password": password})["jwt"]
    place = f"Name=test&EndpointCreationType=1&URL=tcp%3A%2F%2F{DIND}%3A2375"
    endpoint = bench.api("POST", "/endpoints", token=login, form=place)["Id"]
    order = {"password": password, "description": "test"}
    key = bench.api("POST", "/users/1/tokens", order, login)["rawAPIKey"]

    # One stack with a variable
    bench.publish("team/stacked", "1.0", "1")
    image = f"{HOST}/team/stacked:1"
    lines = f"services:\n  one:\n    image: {image}\n    environment:\n      - COLOR=${{COLOR}}\n"
    stack = {"name": "shop", "stackFileContent": lines, "env": [{"name": "COLOR", "value": "red"}]}
    number = bench.api(
        "POST", f"/stacks/create/standalone/string?endpointId={endpoint}", stack, login
    )
    bench.publish("team/stacked", "1.1", "1")
    env = {
        "PROVIDER": "portainer",
        "PROVIDER_ADDRESS": f"http://{PORTAINER}:9000",
        "PROVIDER_KEY": key,
        "PROVIDER_ENDPOINT_ID": str(endpoint),
    }
    events = bench.gate("check", **env)
    same("installed", names(events, "update.installed"), ["team/stacked:1"])
    same("version", bench.version("shop-one-1"), "1.1")
    found = bench.api("GET", f"/stacks/{number['Id']}/file", token=login)["StackFileContent"]
    same("file", found, lines)
    variables = bench.inside("inspect", "shop-one-1", "--format", "{{.Config.Env}}")
    same("variable", "COLOR=red" in variables, True)


CASES: tuple[Callable[[Bench], None], ...] = (
    good_update,
    stays_inside_its_tag,
    sick_update,
    foreign_start,
    group,
    compose_project,
    only_reading,
    portainer_stack,
)


def main(arguments: list[str]) -> int:
    """Runs all cases, or those that are named. Returns 1 when one fails or something is left."""

    # The image must exist on this machine
    older = "--older-store" in arguments
    image, *chosen = [word for word in arguments if word != "--older-store"]
    bench, failed = Bench(image, older), 0
    try:
        bench.start()
        for case in CASES:
            if chosen and case.__name__ not in chosen:
                continue
            begin = time.monotonic()
            try:
                case(bench)
                word = "ok"
            except (AssertionError, RuntimeError, KeyError, ValueError) as exc:
                failed += 1
                word = f"FAILED: {type(exc).__name__}: {exc}. The log says: {bench.problems}"
            sys.stdout.write(f"{case.__name__}: {word} ({time.monotonic() - begin:.0f} s)\n")
            sys.stdout.flush()
            bench.clear()
    finally:
        left = bench.stop()

    # Nothing of the test may stay on the machine
    sys.stdout.write(f"left behind: {left or 'nothing'}\n")
    return 1 if failed or left else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
