"""A throwaway Docker with a registry, for the tests with real programs."""


# === Imports ===

from __future__ import annotations

import json
import shutil
import subprocess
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

    def __init__(self, image: str, older_store: bool = False) -> None:
        """Remembers the image and the kind of image store. Nothing is started yet."""

        # The folder holds the certificate of the registry
        self.image = image
        self.older_store = older_store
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
        self.start_one(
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
            *("-e", "REGISTRY_HTTP_TLS_KEY=/certs/key.pem", "registry:3"),
        )
        self.start_one(
            *(DIND, "--privileged", "-e", "DOCKER_TLS_CERTDIR=", "-v", f"{RUN}:/var/run"),
            *("-v", f"{folder}/certs.d:/etc/docker/certs.d:ro", "docker:dind"),
            *(("--feature", "containerd-snapshotter=false") if self.older_store else ()),
        )
        self.start_one(TOOLS, "--entrypoint", "sleep", self.image, "7200")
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
        # The title makes each image a different one, as in real life.
        # STOPSIGNAL saves half a minute for each stop
        lines = [
            "FROM alpine:3.25",
            f"LABEL org.opencontainers.image.version={version}",
            f"LABEL org.opencontainers.image.title={name}",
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
            "PROVIDER_ADDRESS": f"tcp://{DIND}:2375",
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

    def start_one(self, name: str, *words: str) -> None:
        """Starts one container of the test on this machine."""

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
