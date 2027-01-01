"""Makes a full copy of an image when Docker gives only a part of it.

The newer image store of Docker shares content between images. When two images
have the same layer, packed in two ways, it downloads only one package. Both
apps run, but a copy of the second image has no layers, and no scanner can read
it.

There are two ways out. A version that is not installed yet comes from the
registry, so the registry gives the missing layers too. A version that is
installed is never downloaded again. Its files are already on the server, so
they are read there.
"""


# === Imports ===

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, BinaryIO

from super_gate.registry import RegistryError
from super_gate.runner import ToolError

# === Types ===

FOLDER = "blobs/sha256/"
Fetch = Callable[[str, str, BinaryIO], None]


# === Public API ===


def missing(copy: Path) -> list[str]:
    """Returns the digests of all pieces that the copy names but does not hold."""

    # The list of the pieces is a file in the copy. Without it, the scanner tells the problem
    try:
        with tarfile.open(copy) as archive:
            held = set(archive.getnames())
            listed = archive.extractfile("manifest.json") if "manifest.json" in held else None
            rows = json.loads(listed.read()) if listed else []
    except (tarfile.TarError, ValueError):
        return []

    # An older store names its files in another way and always gives all of them
    wanted = [path for row in rows for path in [row.get("Config"), *(row.get("Layers") or [])]]
    gone = [path for path in wanted if path and path not in held and path.startswith(FOLDER)]
    return [f"sha256:{path.removeprefix(FOLDER)}" for path in dict.fromkeys(gone)]


def from_registry(copy: Path, image: str, digests: list[str], fetch: Fetch) -> None:
    """Gets the missing pieces of a new version from the registry and adds them."""

    # One piece after the other, because a layer can be very large
    part = copy.with_suffix(".piece")
    try:
        with tarfile.open(copy, "a") as archive:
            for digest in digests:
                with part.open("w+b") as file:
                    fetch(image, digest, file)
                archive.add(part, FOLDER + digest.removeprefix("sha256:"))
    except RegistryError as exc:
        raise ToolError(
            f"Docker gave only a part of the image, {len(digests)} pieces are missing, "
            f"and the registry did not help: {exc}"
        ) from exc
    finally:
        part.unlink(missing_ok=True)


def from_files(files: Path, copy: Path, details: dict[str, Any], steps: list[str]) -> None:
    """Writes a copy with one layer that holds all files of an installed version."""

    # The digest of the layer stands in the configuration
    with files.open("rb") as file:
        layer = hashlib.file_digest(file, "sha256").hexdigest()

    # Settings and build steps can hold secrets too, so the scanner must see them
    history: list[dict[str, Any]] = [{"created_by": step, "empty_layer": True} for step in steps]
    config = {
        "architecture": details.get("Architecture", "amd64"),
        "os": details.get("Os", "linux"),
        "config": details.get("Config") or {},
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{layer}"]},
        "history": [*history, {"created_by": "all files of the installed version"}],
    }
    listed = [{"Config": "config.json", "RepoTags": None, "Layers": ["layer.tar"]}]
    with tarfile.open(copy, "w") as archive:
        for name, content in (("config.json", config), ("manifest.json", listed)):
            text = json.dumps(content).encode()
            info = tarfile.TarInfo(name)
            info.size = len(text)
            archive.addfile(info, io.BytesIO(text))
        archive.add(files, "layer.tar")
