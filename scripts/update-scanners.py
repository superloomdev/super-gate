"""Writes the newest scanner versions and their checksums into the Dockerfile.

A version must be a week old, because a poisoned release is often found in its
first days. The checksums come from the release page of each maker.
"""

# === Imports ===

from __future__ import annotations

import datetime
import json
import re
import sys
import urllib.request
from pathlib import Path

# === Types ===

DOCKERFILE = Path(__file__).resolve().parent.parent / "Dockerfile"
OLD_ENOUGH = datetime.timedelta(days=7)

# Name, repository, file with the checksums, names of the two downloads
TOOLS = (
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
        "OSV",
        "google/osv-scanner",
        "osv-scanner_SHA256SUMS",
        {"AMD64": "osv-scanner_linux_amd64", "ARM64": "osv-scanner_linux_arm64"},
    ),
)


# === Public API ===


def main() -> int:
    """Updates the lines of all scanners."""

    # Change the text in memory first, so that a failure leaves the file alone
    text = DOCKERFILE.read_text(encoding="utf-8")
    for name, repository, sums_name, files in TOOLS:
        version = _version(repository)
        base = f"https://github.com/{repository}/releases/download/v{version}"
        lines = _get(f"{base}/{sums_name.format(v=version)}").splitlines()
        sums = {line.split()[1]: line.split()[0] for line in lines if line.strip()}
        text = _set(text, f"{name}_VERSION", version)
        for arch, file in files.items():
            text = _set(text, f"{name}_SHA256_{arch}", sums[file.format(v=version)])
        sys.stdout.write(f"{name}: {version}\n")
    DOCKERFILE.write_text(text, encoding="utf-8")
    return 0


# === Private Helpers ===


def _version(repository: str) -> str:
    # The newest full release that is old enough
    rows = json.loads(_get(f"https://api.github.com/repos/{repository}/releases?per_page=20"))
    now = datetime.datetime.now(datetime.UTC)
    for row in rows:
        age = now - datetime.datetime.fromisoformat(row["published_at"])
        if not row["draft"] and not row["prerelease"] and age >= OLD_ENOUGH:
            return str(row["tag_name"]).removeprefix("v")
    raise SystemExit(f"No release of {repository} is old enough")


def _get(url: str) -> str:
    # Text only
    with urllib.request.urlopen(url, timeout=60) as answer:
        return str(answer.read().decode())


def _set(text: str, name: str, value: str) -> str:
    # Exactly one line has this name
    text, count = re.subn(rf"^ARG {name}=.*$", f"ARG {name}={value}", text, flags=re.MULTILINE)
    if count != 1:
        raise SystemExit(f"The Dockerfile has {count} lines for {name}")
    return text


if __name__ == "__main__":
    sys.exit(main())
