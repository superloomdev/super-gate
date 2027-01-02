"""Tests that Super Gate finds exactly what each scanner finds when it runs alone.

Super Gate keeps a package list and scans the list, not the image. This is only
right when the list holds everything that a scanner looks at. So this test scans
real images in both ways and compares every single finding. It also repeats the
scan, because the same input must always give the same report.

    python3 scripts/test-accuracy.py super-gate:dev postgres:18 redis:7-alpine

The images must be on this machine. The databases stay in the folder
``--cache``, so that a second run is quick.
"""


# === Imports ===

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

# Only the container has the program. The machine around it just starts the container
with contextlib.suppress(ImportError):
    from super_gate.scan import grype, releases, trivy
    from super_gate.scan.contents import Contents
    from super_gate.scan.join import join
    from super_gate.settings import load

# === Types ===

# Not the label of test-docker.py, because that test deletes everything with its label
LABEL = "super-gate-accuracy"
ROUNDS = 3
Row = tuple[str, str, str, str, str, str]


# === Public API ===


def main(arguments: list[str]) -> int:
    """Runs the comparison for each image. Returns 1 when one is not exact."""

    # The second form is for the container only
    if arguments[:1] == ["--inside"]:
        return inside(Path("/work"))
    parser = argparse.ArgumentParser(description="Compares Super Gate with each scanner alone.")
    parser.add_argument("gate", help="the image of Super Gate")
    parser.add_argument("images", nargs="+")
    parser.add_argument("--cache", default="", help="a folder for the databases")
    options = parser.parse_args(arguments)

    # Everything happens in the container, because all scanners are there
    cache = Path(options.cache or tempfile.mkdtemp(prefix="super-gate-cache-"))
    cache.mkdir(parents=True, exist_ok=True)
    wrong = 0
    try:
        for image in options.images:
            work = Path(tempfile.mkdtemp(prefix="super-gate-accuracy-"))
            try:
                subprocess.run(["docker", "save", image, "-o", f"{work}/image.tar"], check=True)
                sys.stdout.write(f"{image}\n")
                sys.stdout.flush()
                code = subprocess.run(_command(options.gate, cache, work), check=False).returncode
                if code not in (0, 1):
                    sys.stdout.write(f"  broke off with code {code}, so this is no result\n")
                wrong += bool(code)
            finally:
                shutil.rmtree(work, ignore_errors=True)
    finally:
        if not options.cache:
            shutil.rmtree(cache, ignore_errors=True)
    sys.stdout.write(f"{len(options.images) - wrong} of {len(options.images)} images are exact\n")
    return 1 if wrong else 0


def inside(work: Path) -> int:
    """Compares one image. Runs in the container of Super Gate."""

    # Read the image in the way of Super Gate
    settings = load({"DATA_DIR": str(work / "data"), "SCANNERS": "trivy,grype"})
    contents, copy, lists = Contents(settings), work / "image.tar", work / "lists"
    lists.mkdir()
    for refresh in (trivy.refresh, grype.refresh):
        refresh(1800)
    contents._trivy(copy, lists)
    contents._syft(copy, lists)
    mixed = releases.find(lists / trivy.PACKAGES)
    (lists / "facts.json").write_text(json.dumps({"releases": mixed}), encoding="utf-8")

    # Each scanner alone with the image itself
    limit, ok = settings.scan_timeout_s * 3, True
    alone = {
        "trivy": ["trivy", "image", "--input", str(copy), "--scanners", "vuln", "--quiet"],
        "grype": ["grype", f"docker-archive:{copy}", "--quiet"],
    }
    alone["trivy"] += ["--format", "json", "--skip-db-update", "--timeout", f"{limit}s"]
    alone["grype"] += ["-o", "json"]
    for name, tool in (("trivy", trivy), ("grype", grype)):
        env = {**os.environ, **grype.NO_UPDATE}
        text = subprocess.run(alone[name], capture_output=True, text=True, check=True, env=env)
        want = _rows(tool.parse(json.loads(text.stdout)).findings)
        have = _rows(tool.scan(lists, limit)[0].findings)

        # Nobody can compare an image of two releases with one scan, so leave out its system
        if mixed:
            want, have = (_without_debian(rows, lists) for rows in (want, have))
        lost, extra = sorted(want - have), sorted(have - want)
        ok = ok and not lost and not extra
        note = " without the packages of the system, because it mixes releases" if mixed else ""
        sys.stdout.write(
            f"  {name}: alone {len(want)}, Super Gate {len(have)}, "
            f"lost {len(lost)}, added {len(extra)}{note}\n"
        )
        for row in [*lost, *extra][:5]:
            sys.stdout.write(f"    {row}\n")

    # The whole chain several times, with the same numbers in the same order
    answers = [[tool.scan(lists, limit)[0] for tool in (trivy, grype)] for _ in range(ROUNDS)]
    results = [join(row) for row in answers]
    equal = all(result == results[0] for result in results)
    real, absent = results[0]
    counting = sorted({finding.id for finding in real if finding.counts})
    disputed = sorted({finding.id for finding in real if finding.is_disputed})
    sys.stdout.write(
        f"  {ROUNDS} rounds are equal: {'yes' if equal else 'NO'}. That count: "
        f"{', '.join(counting) or 'none'}. Disputed: {len(disputed)}. "
        f"Not in the program: {len({finding.id for finding in absent})}\n"
    )
    return 0 if ok and equal else 1


# === Private Helpers ===


def _command(gate: str, cache: Path, work: Path) -> list[str]:
    # The user of the folders is root, and nothing else of this machine is mounted
    mounts = [f"{cache}:/data/cache", f"{work}:/work", f"{Path(__file__).resolve()}:/test.py:ro"]
    options = [part for mount in mounts for part in ("-v", mount)]
    for name, value in (("TMPDIR", "/work"), ("PYTHONPATH", "/app")):
        options += ["-e", f"{name}={value}"]
    start = ["--entrypoint", "python3", gate, "/test.py", "--inside"]
    return ["docker", "run", "--rm", "--label", LABEL, "--user", "0", *options, *start]


def _rows(findings: list[Any]) -> set[Row]:
    # Everything that a decision looks at
    return {
        (f.id, f.package, f.version, f.severity, f.fixed_in, str(f.exploited)) for f in findings
    }


def _without_debian(rows: set[Row], lists: Path) -> set[Row]:
    # The list of Trivy knows which packages are from the system
    document = json.loads((lists / "trivy.cdx.json").read_text(encoding="utf-8"))
    system = {
        part["name"]
        for part in document["components"]
        if str(part.get("purl", "")).startswith("pkg:deb/")
    }
    return {row for row in rows if row[1] not in system}


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
