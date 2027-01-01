"""Reads an image once and keeps the list of what is inside.

An image never changes, so one reading is enough. Later scans compare the
list with the newest flaw databases and need neither the image nor a download.
"""


# === Imports ===

from __future__ import annotations

import json
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from super_gate import registry
from super_gate.runner import ToolError, run
from super_gate.scan import pieces
from super_gate.scan.grype import NO_UPDATE
from super_gate.scan.remote import Source
from super_gate.settings import Settings

# === Types ===

# Installed packages of these kinds always have a path. Without one they come from a list that the
# build left behind, such as uv.lock. They are not installed, and their versions are often old.
NEED_PATH = ("pkg:pypi/", "pkg:npm/", "pkg:gem/")
READ_IMAGE = ["trivy", "image", "--scanners", "vuln,secret", "--list-all-pkgs"]
READ_IMAGE += ["--format", "json", "--cache-backend", "memory", "--quiet", "--skip-db-update"]


class Contents:
    """The lists of all images, one folder for each version."""

    def __init__(self, settings: Settings) -> None:
        """Prepares the folders. Copies of images are deleted right after the reading."""

        # The copy of an image can be larger than the system disk
        # A Java program makes Trivy fetch a second database in the middle of the reading
        self._limit_s = settings.scan_timeout_s * 3
        self._scanners = settings.scanners
        self._may_change = settings.mode == "update"
        self._fetch: pieces.Fetch = registry.piece
        self.folder = settings.data_dir / "contents"
        self._work = settings.data_dir / "tmp"
        for folder in (self.folder, self._work):
            folder.mkdir(parents=True, exist_ok=True)

    def path(self, image_id: str) -> Path:
        """Returns the folder of one version."""

        # The id is the name
        return self.folder / image_id.removeprefix("sha256:")

    def facts(self, image_id: str) -> dict[str, Any]:
        """Returns what was noted about a version, such as its start program and its layers."""

        # Written at the end of the reading
        text = (self.path(image_id) / "facts.json").read_text(encoding="utf-8")
        return dict(json.loads(text))

    def read(self, source: Source, image: str, image_id: str, installed: bool) -> bool:
        """Reads an image from its server or registry. Says False when that was done before.

        On a server with updates, nothing of an installed version is ever downloaded.
        """

        # Mark it as used, because unused lists are deleted
        if (self.path(image_id) / "facts.json").exists():
            (self.path(image_id) / "facts.json").touch()
            return False

        # Copy, read, delete the copy
        work = Path(tempfile.mkdtemp(dir=self._work))
        try:
            copy = work / "image.tar"
            read_from = self._copy(source, image, image_id, copy, installed)
            found = work / "found"
            found.mkdir()
            secrets = self._trivy(copy, found)
            if "grype" in self._scanners:
                self._grype(copy, found)
            facts = {**_facts(source, image, image_id, secrets), "read_from": read_from}
            (found / "facts.json").write_text(json.dumps(facts, indent=1), encoding="utf-8")
            shutil.rmtree(self.path(image_id), ignore_errors=True)
            found.rename(self.path(image_id))
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return True

    def tidy(self, keep_days: int = 30) -> None:
        """Deletes lists that no scan used for a month, and copies that a crash left behind."""

        # A crash can leave a large file
        for left in self._work.iterdir():
            shutil.rmtree(left, ignore_errors=True)
        oldest = time.time() - keep_days * 86400
        for folder in self.folder.iterdir():
            facts = folder / "facts.json"
            if not facts.exists() or facts.stat().st_mtime < oldest:
                shutil.rmtree(folder, ignore_errors=True)

    def _copy(self, source: Source, image: str, image_id: str, copy: Path, installed: bool) -> str:
        # The image store of the server has every layer in nearly all cases
        with copy.open("wb") as file:
            source.export(image_id, file, self._limit_s)
        gone = pieces.missing(copy)
        if not gone:
            return source.store

        # A new version comes from the registry anyway. Where nothing may change, no container can
        # be made for the reading, so the registry helps there too
        if not installed or not self._may_change:
            pieces.from_registry(copy, image, gone, self._fetch)
            return "image store and registry"

        # An installed version is unpacked on the server, so take the files from there
        files = copy.with_suffix(".files")
        try:
            with files.open("wb") as file:
                source.files(image_id, file, self._limit_s)
            pieces.from_files(files, copy, source.image(image_id), source.steps(image_id))
        finally:
            files.unlink(missing_ok=True)
        return "installed files"

    def _trivy(self, copy: Path, found: Path) -> list[str]:
        # One reading gives the packages and the secrets
        full = found / "full.json"
        done = run(
            [
                *READ_IMAGE,
                "--timeout",
                f"{self._limit_s}s",
                "--output",
                str(full),
                "--input",
                str(copy),
            ],
            self._limit_s,
        )
        if done.code != 0:
            raise ToolError(f"trivy could not read the image: {done.err.strip()[-300:]}")

        # Keep the package list in the form that all scanners read
        packages = found / "trivy.cdx.json"
        convert = ["trivy", "convert", "--format", "cyclonedx", "--output", str(packages)]
        done = run([*convert, str(full)], self._limit_s)
        if done.code != 0:
            raise ToolError(f"trivy could not write the package list: {done.err.strip()[-300:]}")
        secrets = _secrets(json.loads(full.read_text(encoding="utf-8")))
        full.unlink()
        _write_installed(packages, found / "osv.cdx.json")
        return secrets

    def _grype(self, copy: Path, found: Path) -> None:
        # Grype finds other packages than Trivy, so it makes a list of its own
        packages = found / "grype.cdx.json"
        done = run(
            ["grype", f"docker-archive:{copy}", "-o", f"cyclonedx-json={packages}", "--quiet"],
            self._limit_s,
            NO_UPDATE,
        )
        if not packages.exists() or not packages.stat().st_size:
            raise ToolError(f"grype could not read the image: {done.err.strip()[-300:]}")


# === Public API ===


def package_path(part: dict[str, Any]) -> str:
    """Returns where a package of a CycloneDX list was found, or an empty text."""

    # Trivy notes it as a property
    for row in part.get("properties") or []:
        if row.get("name") in ("aquasecurity:trivy:FilePath", "aquasecurity:trivy:PkgPath"):
            return str(row.get("value") or "")
    return ""


# === Private Helpers ===


def _facts(source: Source, image: str, image_id: str, secrets: list[str]) -> dict[str, Any]:
    # Names of variables only. Their values can be secret
    details = source.image(image_id)
    config = details.get("Config") or {}
    labels = config.get("Labels") or {}
    label = "org.opencontainers.image."
    return {
        "image": image,
        "image_id": image_id,
        "digests": details.get("RepoDigests") or [],
        "created": details.get("Created", ""),
        "size_mb": round(int(details.get("Size") or 0) / 1e6),
        "version": labels.get(f"{label}version", ""),
        "source": labels.get(f"{label}source", ""),
        "revision": labels.get(f"{label}revision", ""),
        "start": [*(config.get("Entrypoint") or []), *(config.get("Cmd") or [])],
        "entrypoint": config.get("Entrypoint") or [],
        "command": config.get("Cmd") or [],
        "user": config.get("User", ""),
        "ports": sorted(config.get("ExposedPorts") or {}),
        "variables": sorted(row.split("=", 1)[0] for row in config.get("Env") or []),
        "layers": (details.get("RootFS") or {}).get("Layers") or [],
        "steps": [_step(step) for step in source.steps(image_id)],
        "secrets": secrets,
    }


def _step(text: str) -> str:
    # An ENV or ARG step can hold a password, so keep the name alone. A RUN step repeats the
    # values of all arguments before the command
    words = text.replace("/bin/sh -c #(nop)", "").strip()
    words = re.sub(r"^RUN \|\d+ .*?(?=/bin/\w+ -)", "RUN ", words, flags=re.DOTALL)
    if words.startswith(("ENV ", "ARG ")):
        return words.split("=", 1)[0]
    return words[:300]


def _secrets(full: dict[str, Any]) -> list[str]:
    # The rule and the place. Never the secret itself
    return sorted(
        f"{secret.get('RuleID', 'secret')}: {result.get('Target', '')}"
        for result in full.get("Results") or []
        for secret in result.get("Secrets") or []
        if str(secret.get("Severity", "")).upper() in ("CRITICAL", "HIGH")
    )


def _write_installed(source: Path, target: Path) -> None:
    # OSV-Scanner does not say where a package was found, so take the lists out before
    document = json.loads(source.read_text(encoding="utf-8"))
    document["components"] = [
        part
        for part in document.get("components") or []
        if not str(part.get("purl", "")).startswith(NEED_PATH) or package_path(part)
    ]
    kept = {part.get("bom-ref") for part in document["components"]}
    document["dependencies"] = [
        {**row, "dependsOn": [ref for ref in row.get("dependsOn") or [] if ref in kept]}
        for row in document.get("dependencies") or []
        if row.get("ref") in kept
    ]
    target.write_text(json.dumps(document), encoding="utf-8")
