"""Tests Super Gate with a real Docker that exists only for the test.

Starts a Docker inside a container, a registry with images made here, and runs
the image of Super Gate against them. It never talks to the Docker of this
machine about other containers, and deletes everything at the end.

    python3 scripts/test-docker.py super-gate:dev
"""


# === Imports ===

from __future__ import annotations

import json
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

# === Types ===

LABEL = "super-gate-test"
NET, SUBNET = "sgt-net", "198.18.250.0/24"
DIND, REGISTRY, PROXY = "sgt-docker", "sgt-registry", "sgt-proxy"
PORTAINER, TOOLS = "sgt-portainer", "sgt-tools"
DATA, RUN = "sgt-data", "sgt-run"
HOST, MAKER = "registry.test", "maker.test"
READING = r"(/v1\.[0-9]+)?/(containers/json|containers/[a-f0-9]+/json|images/.+/(json|history|get))"
Event = dict[str, Any]


class Bench:
    """The throwaway servers and the program under test."""

    def __init__(self, image: str) -> None:
        """Remembers the image. Nothing is started yet."""

        # The folder holds the certificate of the registry
        self.image = image
        self.folder = Path(tempfile.mkdtemp(prefix="super-gate-test-"))
        self.folder.chmod(0o755)
        self.problems: list[str] = []

    def start(self) -> None:
        """Starts the network, the registry and the throwaway Docker."""

        # A certificate for the registry, added to those that this machine trusts
        folder, names = self.folder, f"subjectAltName=DNS:{HOST},DNS:{MAKER}"
        run(
            *("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2"),
            *("-subj", f"/CN={HOST}", "-addext", names),
            *("-keyout", f"{folder}/key.pem", "-out", f"{folder}/cert.pem"),
        )
        own = (folder / "cert.pem").read_text()
        trusted = Path("/etc/ssl/certs/ca-certificates.crt").read_text()
        (folder / "all.pem").write_text(f"{trusted}\n{own}")
        for name in (HOST, MAKER):
            (folder / "certs.d" / name).mkdir(parents=True)
            (folder / "certs.d" / name / "ca.crt").write_text(own)
        (folder / "key.pem").chmod(0o644)

        # The network has an address range of its own
        docker("network", "create", "--label", LABEL, "--subnet", SUBNET, NET)
        for volume in (DATA, RUN):
            docker("volume", "create", "--label", LABEL, volume)
        self._run(
            *(
                REGISTRY,
                "--network-alias",
                HOST,
                "--network-alias",
                MAKER,
                "-v",
                f"{folder}:/certs:ro",
            ),
            *("-e", "REGISTRY_HTTP_ADDR=0.0.0.0:443"),
            *("-e", "REGISTRY_HTTP_TLS_CERTIFICATE=/certs/cert.pem"),
            *("-e", "REGISTRY_HTTP_TLS_KEY=/certs/key.pem", "registry:2"),
        )
        self._run(
            *(DIND, "--privileged", "-e", "DOCKER_TLS_CERTDIR=", "-v", f"{RUN}:/var/run"),
            *("-v", f"{folder}/certs.d:/etc/docker/certs.d:ro", "docker:dind"),
        )
        self._run(TOOLS, "--entrypoint", "sleep", self.image, "7200")
        wait("the throwaway Docker", lambda: "Server" in self.inside("info"))

    def stop(self) -> list[str]:
        """Deletes everything and returns what is still there."""

        # Names come from the label, so that nothing else can be hit
        mine = ("--filter", f"label={LABEL}", "-q")
        for numbers, words in (
            (docker("ps", "-a", *mine).split(), ("rm", "-f", "-v")),
            (docker("volume", "ls", *mine).split(), ("volume", "rm", "-f")),
            (docker("network", "ls", *mine).split(), ("network", "rm")),
        ):
            if numbers:
                docker(*words, *numbers, check=False)
        shutil.rmtree(self.folder, ignore_errors=True)
        kinds = (("ps", "-a"), ("volume", "ls"), ("network", "ls"))
        return [line for kind in kinds for line in docker(*kind, *mine).split()]

    def inside(self, *words: str, text: str = "", check: bool = True) -> str:
        """Runs a command of Docker on the throwaway server."""

        # The program docker is part of that image
        return docker("exec", "-i", DIND, "docker", *words, text=text, check=check)

    def publish(self, name: str, version: str, *tags: str, extra: str = "", start: str = "") -> str:
        """Builds an image, puts it into the registry under some tags, and returns its id."""

        # The makers use another name of the registry, so the images of the server do not change.
        # STOPSIGNAL saves half a minute for each stop
        lines = [
            "FROM alpine:3.22",
            f"LABEL org.opencontainers.image.version={version}",
            f"RUN echo {version} > /version",
            "STOPSIGNAL SIGKILL",
            extra,
            start or 'ENTRYPOINT ["sleep"]',
            'CMD ["86400"]',
        ]
        full = f"{MAKER}/{name}"
        self.inside("build", "-q", "-t", f"{full}:build", "-", text="\n".join(lines))
        number = self.inside("image", "inspect", f"{full}:build", "--format", "{{.Id}}").strip()
        for tag in tags:
            self.inside("tag", f"{full}:build", f"{full}:{tag}")
            self.inside("push", "-q", f"{full}:{tag}")
            self.inside("rmi", f"{full}:{tag}")
        self.inside("rmi", "-f", f"{full}:build")
        return number

    def app(self, name: str, image: str, *options: str) -> None:
        """Starts an app on the throwaway server."""

        # A download makes sure that it has the digest of the registry
        self.inside("pull", "-q", f"{HOST}/{image}")
        self.inside("run", "-d", "--name", name, *options, f"{HOST}/{image}")

    def version(self, name: str) -> str:
        """Returns the version that an app runs now."""

        # Written into the image when it was built
        return self.inside("exec", name, "cat", "/version", check=False).strip()

    def clear(self) -> None:
        """Deletes all apps of the throwaway server."""

        # Images stay, because layers save time
        numbers = self.inside("ps", "-aq").split()
        if numbers:
            self.inside("rm", "-f", "-v", *numbers)

    def gate(self, *words: str, **env: str) -> list[Event]:
        """Runs one command of Super Gate and returns the events that it wrote."""

        # Short times, because nothing here is slow
        base = {
            "DOCKER_HOST": f"tcp://{DIND}:2375",
            "SERVER_NAME": "test",
            "LOG_FORMAT": "json",
            "MIN_AGE": "0",
            "MIN_FREE_SPACE": "0",
            "STABLE_PERIOD": "5s",
            "HEALTH_TIMEOUT": "40s",
            "SSL_CERT_FILE": "/certs/all.pem",
        }
        options = [part for row in {**base, **env}.items() for part in ("-e", "=".join(row))]
        mounts = ("-v", f"{DATA}:/data", "-v", f"{self.folder}:/certs:ro")
        out = docker(
            *("run", "--rm", "--label", LABEL, "--network", NET, *mounts, *options),
            *(self.image, *words),
            check=False,
        )
        events = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
        self.problems = [row["message"] for row in events if row["level"] != "info"]
        return events

    def api(self, method: str, path: str, body: Any = None, token: str = "", form: str = "") -> Any:
        """Calls Portainer from inside the test network."""

        # The image of Super Gate has Python, so no other program is needed
        order = json.dumps([method, f"http://{PORTAINER}:9000/api{path}", body, token, form])
        answer = docker("exec", "-i", TOOLS, "python3", "-c", CALL, text=order)
        return json.loads(answer or "null")

    def _run(self, name: str, *words: str) -> None:
        # Every container has the label, so that the end finds it
        docker("run", "-d", "--name", name, "--label", LABEL, "--network", NET, *words)


CALL = """
import json, sys, urllib.request
method, url, body, token, form = json.load(sys.stdin)
data = form.encode() if form else None if body is None else json.dumps(body).encode()
kind = "application/x-www-form-urlencoded" if form else "application/json"
request = urllib.request.Request(url, data, {"Content-Type": kind}, method=method)
if token:
    request.add_header("Authorization" if "." in token else "X-API-Key",
                       ("Bearer " if "." in token else "") + token)
try:
    sys.stdout.write(urllib.request.urlopen(request, timeout=120).read().decode())
except urllib.error.HTTPError as exc:
    sys.exit(f"{method} {url}: {exc.code} {exc.read()[:300]}")
"""


# === Public API ===


def run(*command: str, text: str = "", check: bool = True) -> str:
    """Runs a program and returns what it prints."""

    # The problem of a program stands on its second output
    done = subprocess.run(command, input=text, capture_output=True, text=True, check=False)
    if check and done.returncode:
        raise RuntimeError(
            f"{' '.join(command[:6])}: {(done.stderr or done.stdout).strip()[-600:]}"
        )
    return done.stdout if check or not done.returncode else done.stdout or ""


def docker(*words: str, text: str = "", check: bool = True) -> str:
    """Runs a command of Docker on this machine."""

    # Only containers of this test are named anywhere
    return run("docker", *words, text=text, check=check)


def wait(what: str, ready: Callable[[], bool], limit_s: int = 90) -> None:
    """Waits until something is ready."""

    # A throwaway server needs some seconds
    end = time.monotonic() + limit_s
    while time.monotonic() < end:
        try:
            if ready():
                return
        except RuntimeError:
            pass
        time.sleep(2)
    raise RuntimeError(f"{what} did not start")


def same(what: str, found: object, wanted: object) -> None:
    """Ends a case when two things are different."""

    # The text says which step it was
    if found != wanted:
        raise AssertionError(f"{what}: found {found!r}, wanted {wanted!r}")


def names(events: list[Event], event: str) -> list[str]:
    """Returns the images of all events of one kind."""

    # Without the name of the registry
    found = (str(row["data"].get("image", "")) for row in events if row["event"] == event)
    return sorted(name.removeprefix(f"{HOST}/") for name in found)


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


def only_reading(bench: Bench) -> None:
    """notify works behind a proxy that allows reading only, and leaves no trace."""

    # The list of addresses stands in SECURITY.md
    bench.publish("team/quiet", "1.0", "1")
    bench.app("quiet", "team/quiet:1")
    bench.publish("team/quiet", "1.1", "1")
    bench._run(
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
    env = {"MODE": "notify", "DOCKER_HOST": f"tcp://{PROXY}:2375", "MIN_FREE_SPACE": "1GB"}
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
    bench._run(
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
        "PORTAINER_URL": f"http://{PORTAINER}:9000",
        "PORTAINER_TOKEN": key,
        "PORTAINER_ENDPOINT_ID": str(endpoint),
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
    only_reading,
    portainer_stack,
)


def main(arguments: list[str]) -> int:
    """Runs all cases, or those that are named. Returns 1 when one fails or something is left."""

    # The image must exist on this machine
    image, chosen = arguments[0], arguments[1:]
    bench, failed = Bench(image), 0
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
