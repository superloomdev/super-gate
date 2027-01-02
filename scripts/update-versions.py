"""Brings everything that this project is built with to its newest version.

    uv run python scripts/update-versions.py           # looks and writes
    uv run python scripts/update-versions.py --check   # looks only, 1 means old

It covers the scanners and their checksums, Python and Alpine, the actions and
the machine of GitHub, the images of the tests, and the tools that check the
code. Nothing is skipped in silence: a place that it cannot find is an error.

A release on GitHub or PyPI must be a week old, because a poisoned one is often
found in its first days. A younger one is shown, and it comes next time.
"""


# === Imports ===

from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# === Types ===

ROOT = Path(__file__).resolve().parent.parent
TRIES, LIMIT_S = 4, 20
OLD_ENOUGH = datetime.timedelta(days=7)
API = "https://api.github.com/repos"
OFFICIAL = "https://raw.githubusercontent.com/docker-library/official-images/master/library"
MACHINES = "https://raw.githubusercontent.com/actions/runner-images/main/README.md"
WORKFLOWS = ".github/workflows"
BENCH, CASES = "scripts/bench.py", "scripts/test-docker.py"

# Name, repository, file with the checksums, names of the two downloads
SCANNERS = (
    (
        "TRIVY",
        "aquasecurity/trivy",
        "trivy_{v}_checksums.txt",
        {"AMD64": "trivy_{v}_Linux-64bit.tar.gz", "ARM64": "trivy_{v}_Linux-ARM64.tar.gz"},
    ),
    (
        "GRYPE",
        "anchore/grype",
        "grype_{v}_checksums.txt",
        {"AMD64": "grype_{v}_linux_amd64.tar.gz", "ARM64": "grype_{v}_linux_arm64.tar.gz"},
    ),
    (
        "SYFT",
        "anchore/syft",
        "syft_{v}_checksums.txt",
        {"AMD64": "syft_{v}_linux_amd64.tar.gz", "ARM64": "syft_{v}_linux_arm64.tar.gz"},
    ),
    (
        "OSV",
        "google/osv-scanner",
        "osv-scanner_SHA256SUMS",
        {"AMD64": "osv-scanner_linux_amd64", "ARM64": "osv-scanner_linux_arm64"},
    ),
)


@dataclass(frozen=True)
class Row:
    """One thing with a version: what stands here, and what is the newest."""

    name: str
    now: str
    newest: str
    younger: str = ""


class Project:
    """The files of this project, changed in memory until everything is known."""

    def __init__(self, root: Path) -> None:
        """Reads nothing yet."""

        # A failure in the middle leaves every file alone
        self.root = root
        self._texts: dict[Path, str] = {}

    def text(self, name: str) -> str:
        """Returns a file with the changes that were made so far."""

        # Read once
        path = self.root / name
        return self._texts.setdefault(path, path.read_text(encoding="utf-8"))

    def swap(self, name: str, pattern: str, value: str) -> str:
        """Writes a value in the place of the group of a pattern. Returns what stood there."""

        # Each place must exist, or a change of a file would hide an old version
        text = self.text(name)
        found = [match[1] for match in re.finditer(pattern, text, flags=re.MULTILINE)]
        if not found:
            raise SystemExit(f"{name} has no place for {pattern}")

        def change(match: re.Match[str]) -> str:
            """Keeps everything around the group."""

            # Positions count from the beginning of the file
            begin, end = match.start(1) - match.start(), match.end(1) - match.start()
            return match[0][:begin] + value + match[0][end:]

        self._texts[self.root / name] = re.sub(pattern, change, text, flags=re.MULTILINE)
        return ", ".join(dict.fromkeys(found))

    def workflows(self) -> list[str]:
        """Returns the names of all files for GitHub."""

        # A new file is covered without a change here
        return [f"{WORKFLOWS}/{path.name}" for path in sorted((self.root / WORKFLOWS).iterdir())]

    def write(self) -> None:
        """Writes all changed files."""

        # Everything is known now
        for path, text in self._texts.items():
            path.write_text(text, encoding="utf-8")


# === Public API ===


def main(arguments: list[str]) -> int:
    """Looks at everything. Returns 1 when something is old and nothing may be written."""

    # The same work in both cases, only the end is different
    only_look = arguments == ["--check"]
    if arguments and not only_look:
        sys.stderr.write("usage: update-versions.py [--check]\n")
        return 2
    project = Project(ROOT)
    rows = look(project, get)
    rows += tools(ROOT, only_look)
    if not only_look:
        project.write()

    # One line for each, so that a person sees that nothing was forgotten
    old = [row for row in rows if row.now != row.newest]
    for row in rows:
        state = "newest" if row.now == row.newest else f"OLD, the newest is {row.newest}"
        if row in old and not only_look:
            state = f"updated to {row.newest}"
        wait = f" ({row.younger} is younger than a week)" if row.younger else ""
        sys.stdout.write(f"{row.name}: {row.now}, {state}{wait}\n")
    if old and only_look:
        sys.stdout.write(f"{len(old)} old. Run: uv run python scripts/update-versions.py\n")
        return 1
    return 0


def look(project: Project, web: Callable[[str], str]) -> list[Row]:
    """Compares and changes everything that stands in a file of this project."""

    # The order of the list is the order of importance
    rows = [_scanner(project, web, *row) for row in SCANNERS]
    rows += _python(project, web)
    rows += _actions(project, web)
    rows += [_machine(project, web), *_test_images(project, web)]
    return rows


def get(url: str) -> str:
    """Returns the text of an address. A token of GitHub allows more questions."""

    # GitHub answers 60 questions in an hour without a token, and the token goes to GitHub only
    request = urllib.request.Request(url, headers={"User-Agent": "super-gate"})
    token = os.environ.get("GITHUB_TOKEN", "")
    if token and url.startswith(API):
        request.add_header("Authorization", f"Bearer {token}")

    # A connection can hang for a moment. A refusal is an answer, so it is not asked again
    for attempt in range(TRIES):
        try:
            with urllib.request.urlopen(request, timeout=LIMIT_S) as answer:
                return str(answer.read().decode())
        except urllib.error.HTTPError as exc:
            raise SystemExit(f"{url}: {exc}{_until(exc)}") from exc
        except OSError as exc:
            problem = exc
            time.sleep(attempt)
    raise SystemExit(f"{url} did not answer: {problem}")


def tools(root: Path, only_look: bool) -> list[Row]:
    """Updates the lock file of the tools that check the code. uv knows their versions."""

    # pyproject.toml has the week of waiting for them
    before = _locked((root / "uv.lock").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as folder:
        for name in ("pyproject.toml", "uv.lock", "README.md", "LICENSE"):
            shutil.copy(root / name, folder)
        command = ["uv", "lock", "--upgrade", "--quiet"]
        subprocess.run(command, cwd=folder, check=True)
        text = (Path(folder) / "uv.lock").read_text(encoding="utf-8")
    if not only_look:
        (root / "uv.lock").write_text(text, encoding="utf-8")

    # A package that came or went is a change too
    after = _locked(text)
    names = sorted({*before, *after})
    return [Row(name, before.get(name, "none"), after.get(name, "none")) for name in names]


# === Private Helpers ===


def _scanner(
    project: Project, web: Callable[[str], str], name: str, repo: str, sums: str, files: Any
) -> Row:
    # The checksums come from the release page of each maker
    version, younger = _release(web, repo)
    base = f"https://github.com/{repo}/releases/download/v{version}"
    lines = web(f"{base}/{sums.format(v=version)}").splitlines()
    found = {line.split()[1]: line.split()[0] for line in lines if line.strip()}
    now = project.swap("Dockerfile", rf"^ARG {name}_VERSION=(.*)$", version)
    for arch, file in files.items():
        value = found[file.format(v=version)]
        before = project.swap("Dockerfile", rf"^ARG {name}_SHA256_{arch}=(.*)$", value)

        # A maker never changes a finished release, so this would be an attack or a mistake
        if now == version and before != value:
            raise SystemExit(f"{repo} {version} has another checksum than before. Look at it first")
    return Row(name.capitalize(), now, version, younger)


def _python(project: Project, web: Callable[[str], str]) -> list[Row]:
    # Docker publishes the official images. The tag "alpine" stands on the newest finished Python
    tags = _tags(web, "python", "alpine")
    version = _minor(tags)
    now = project.swap("Dockerfile", r"^FROM python:([\d.]+)-alpine$", version)

    # The checks run with the oldest Python that is promised and with the newest
    first = project.text("pyproject.toml").split('requires-python = ">=', 1)[1].split('"', 1)[0]
    matrix = project.swap(
        f"{WORKFLOWS}/checks.yml", r"^ +python: (\[.*\])$", f'["{first}", "{version}"]'
    )
    pattern = r'^ +python-version: "([\d.]+)"$'
    files = [file for file in project.workflows() if re.search(pattern, project.text(file), re.M)]
    release = ", ".join(sorted({project.swap(file, pattern, version) for file in files}))
    return [
        Row("Python of the image", now, version),
        Row("Python of the checks", matrix, f'["{first}", "{version}"]'),
        Row("Python of GitHub", release, version),
    ]


def _actions(project: Project, web: Callable[[str], str]) -> list[Row]:
    # An action is named by its commit, because a tag can be moved by whoever steals an account
    uses = r"uses: ([\w.-]+/[\w.-]+)@"
    names = {m for file in project.workflows() for m in re.findall(uses, project.text(file))}
    rows = []
    for name in sorted(names):
        version, younger = _release(web, name)
        commit = json.loads(web(f"{API}/{name}/commits/v{version}"))["sha"]
        pattern = rf"uses: {re.escape(name)}@(\S+ # \S+)$"
        files = [file for file in project.workflows() if f"{name}@" in project.text(file)]
        now = {project.swap(file, pattern, f"{commit} # v{version}") for file in files}
        rows.append(Row(name, _short(", ".join(sorted(now))), f"v{version}", younger))

        # The same version with another commit would be an attack or a mistake
        if now != {f"{commit} # v{version}"} and rows[-1].now == rows[-1].newest:
            raise SystemExit(f"{name} {version} has another commit than before. Look at it first")
    return rows


def _machine(project: Project, web: Callable[[str], str]) -> Row:
    # GitHub says which machine "latest" is. The name with a number never changes by surprise
    found = re.search(r"`ubuntu-latest` or `(ubuntu-[\d.]+)`", web(MACHINES))
    if not found:
        raise SystemExit(f"{MACHINES} does not say what ubuntu-latest is")
    files = project.workflows()
    now = {project.swap(file, r"^ +runs-on: (\S+)$", found[1]) for file in files}
    return Row("Machine of GitHub", ", ".join(sorted(now)), found[1])


def _test_images(project: Project, web: Callable[[str], str]) -> list[Row]:
    # Images with a tag such as "lts" move by themselves, so they are not here
    alpine = _minor(_tags(web, "alpine", "latest"))
    registry = min(_tags(web, "registry", "latest"), key=len)
    proxy, younger = _release(web, "wollomatic/socket-proxy")
    major = proxy.split(".")[0]
    return [
        Row("Alpine of the tests", project.swap(BENCH, r"FROM alpine:([\d.]+)", alpine), alpine),
        Row("Registry of the tests", project.swap(BENCH, r'"registry:(\d+)"', registry), registry),
        Row(
            "Proxy of the tests",
            project.swap(CASES, r'"wollomatic/socket-proxy:(\d+)"', major),
            major,
            younger if younger.split(".")[0] != major else "",
        ),
    ]


def _until(exc: urllib.error.HTTPError) -> str:
    # Without a token, GitHub answers 60 questions in an hour. One run needs about 10
    if exc.headers.get("X-RateLimit-Remaining") != "0":
        return ""
    end = datetime.datetime.fromtimestamp(int(exc.headers.get("X-RateLimit-Reset") or 0))
    return f". Try again after {end:%H:%M}, or set GITHUB_TOKEN"


def _release(web: Callable[[str], str], repo: str) -> tuple[str, str]:
    # The highest finished release that is old enough, and a higher one that is not
    now = datetime.datetime.now(datetime.UTC)
    old, young = [], []
    for row in json.loads(web(f"{API}/{repo}/releases?per_page=12")):
        version = str(row["tag_name"]).removeprefix("v")
        if row["draft"] or row["prerelease"] or not re.fullmatch(r"\d+(\.\d+)*", version):
            continue
        age = now - datetime.datetime.fromisoformat(row["published_at"])
        (old if age >= OLD_ENOUGH else young).append(version)
    if not old:
        raise SystemExit(f"No release of {repo} is old enough")
    best = max(old, key=_number)
    higher = [version for version in young if _number(version) > _number(best)]
    return best, max(higher, key=_number, default="")


def _number(version: str) -> tuple[int, ...]:
    # 1.10 comes after 1.9
    return tuple(int(part) for part in version.split("."))


def _tags(web: Callable[[str], str], image: str, wanted: str) -> list[str]:
    # All tags that stand on the same version as the wanted one. Only numbers are of interest
    for line in web(f"{OFFICIAL}/{image}").splitlines():
        tags = [tag.strip() for tag in line.removeprefix("Tags:").split(",")]
        if line.startswith("Tags:") and wanted in tags:
            return [found[1] for tag in tags if (found := re.match(r"(\d[\d.]*)(-alpine)?$", tag))]
    raise SystemExit(f"The list of {image} has no tag {wanted}")


def _minor(tags: list[str]) -> str:
    # 3.15 gets every repair of 3.15 with the next build
    return next(tag for tag in tags if tag.count(".") == 1)


def _locked(text: str) -> dict[str, str]:
    # Name and version of each package, without this project
    found = re.findall(r'^name = "(.+)"\nversion = "(.+)"$', text, flags=re.MULTILINE)
    return {name: version for name, version in found if name != "super-gate"}


def _short(text: str) -> str:
    # The version without the commit
    return ", ".join(sorted({part.split("# ")[-1] for part in text.split(", ")}))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
