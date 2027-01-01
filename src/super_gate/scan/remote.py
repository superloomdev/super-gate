"""An image in the registry that answers like one on a server.

For a server that only tells about updates. Nothing may change there, so a new
version is not downloaded by Docker. Its files come from the registry straight
into the folder of this program, where the scanners read them.
"""


# === Imports ===

from __future__ import annotations

import io
import json
import tarfile
import tempfile
from collections.abc import Callable
from typing import Any, BinaryIO, Protocol

from super_gate import registry
from super_gate.runner import ToolError

# === Types ===

FOLDER = "blobs/sha256/"


class Source(Protocol):
    """Where an image can be read: a server or a registry."""

    name: str
    store: str

    def image(self, ref: str) -> dict[str, Any]:
        """Returns the details of the image in the form of Docker."""
        ...

    def steps(self, image_id: str) -> list[str]:
        """Returns the build steps, oldest first."""
        ...

    def export(self, image_id: str, target: BinaryIO, timeout_s: int) -> None:
        """Copies the image into a file."""
        ...

    def files(self, image_id: str, target: BinaryIO, timeout_s: int) -> None:
        """Copies all files of an installed image."""
        ...


class RemoteImage:
    """One version in a registry, chosen for the processor of a server."""

    name = "registry"
    store = "registry"

    def __init__(
        self,
        image: str,
        digest: str,
        like: dict[str, Any],
        document: Callable[[str, str], dict[str, Any]] = registry.document,
        piece: Callable[[str, str, BinaryIO], None] = registry.piece,
    ) -> None:
        """Reads the lists. ``like`` is the running version, which has the same processor."""

        # An image for several processors is a list of images
        self._image, self._piece, self._digest = image, piece, digest
        listed = document(image, digest)
        if "manifests" in listed:
            listed = document(image, _choose(image, listed["manifests"], like))
        self._manifest = listed

        # The configuration has the start program, the variables and the build steps
        file = io.BytesIO()
        piece(image, self.id, file)
        self._config: dict[str, Any] = json.loads(file.getvalue())

    @property
    def id(self) -> str:
        """Returns the digest of the configuration, which Docker uses as the id."""

        # The newer image store of Docker has other ids. This one is only a name here
        return str(self._manifest["config"]["digest"])

    def image(self, ref: str) -> dict[str, Any]:
        """Returns the details in the form of Docker."""

        # There is one image only, so the name does not matter
        return {
            "Id": self.id,
            "RepoDigests": [f"{self._image}@{self._digest}"],
            "Created": self._config.get("created", ""),
            "Size": sum(int(layer.get("size", 0)) for layer in self._manifest["layers"]),
            "Config": self._config.get("config") or {},
            "RootFS": {"Layers": (self._config.get("rootfs") or {}).get("diff_ids") or []},
        }

    def steps(self, image_id: str) -> list[str]:
        """Returns the build steps, oldest first."""

        # Some tools write no steps
        return [str(row.get("created_by") or "") for row in self._config.get("history") or []]

    def export(self, image_id: str, target: BinaryIO, timeout_s: int) -> None:
        """Writes the image in the form that Docker writes. Every piece is checked."""

        # Layers stay packed, because every scanner can read them so
        pieces = [self._manifest["config"], *self._manifest["layers"]]
        names = [FOLDER + row["digest"].removeprefix("sha256:") for row in pieces]
        listed = json.dumps([{"Config": names[0], "RepoTags": None, "Layers": names[1:]}]).encode()
        with tarfile.open(fileobj=target, mode="w") as archive:
            head = tarfile.TarInfo("manifest.json")
            head.size = len(listed)
            archive.addfile(head, io.BytesIO(listed))

            # The same layer can stand in an image twice
            for name, row in dict(zip(names, pieces, strict=True)).items():
                with tempfile.TemporaryFile() as file:
                    self._piece(self._image, row["digest"], file)
                    info = tarfile.TarInfo(name)
                    info.size = file.seek(0, io.SEEK_END)
                    file.seek(0)
                    archive.addfile(info, file)

    def files(self, image_id: str, target: BinaryIO, timeout_s: int) -> None:
        """Never happens, because the registry has every layer."""

        # Only an installed version is read in this way
        raise ToolError("an image in a registry has no unpacked files")


# === Private Helpers ===


def _choose(image: str, rows: list[dict[str, Any]], like: dict[str, Any]) -> str:
    # The same system and processor as the running version
    system, processor = like.get("Os") or "linux", like.get("Architecture") or "amd64"
    fitting = [
        row
        for row in rows
        if (row.get("platform") or {}).get("os") == system
        and row["platform"].get("architecture") == processor
    ]

    # Small processors have variants such as v7
    variant = like.get("Variant") or ""
    exact = [row for row in fitting if (row["platform"].get("variant") or "") == variant]
    if not fitting:
        raise ToolError(f"{image} has no version for {system}/{processor}")
    return str((exact or fitting)[0]["digest"])
