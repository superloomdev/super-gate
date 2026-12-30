"""Image names: the parts of a name, and one written form to compare names."""


# === Imports ===

from __future__ import annotations

from fnmatch import fnmatchcase

# === Public API ===


def split(image: str) -> tuple[str, str]:
    """Returns the repository and the tag. The tag is ``latest`` when none is given."""

    # A colon before the last slash belongs to the port of a registry
    name = image.split("@", 1)[0]
    slash, colon = name.rfind("/"), name.rfind(":")
    if colon <= slash:
        return name, "latest"
    return name[:colon], name[colon + 1 :]


def repository(image: str) -> str:
    """Returns the repository without tag, digest and the prefixes of Docker Hub."""

    # Docker Hub names exist in three written forms
    name = split(image)[0].removeprefix("docker.io/").removeprefix("index.docker.io/")
    return name.removeprefix("library/")


def normal(image: str) -> str:
    """Returns the one written form of a name with its tag."""

    # Repository and tag, both in their short form
    return f"{repository(image)}:{split(image)[1]}"


def is_pinned(image: str) -> bool:
    """Says whether the name holds a digest. Such an image never changes."""

    # A digest follows the sign @, a bare id begins with its method
    return "@sha256:" in image or image.startswith("sha256:")


def matches(image: str, patterns: tuple[str, ...]) -> bool:
    """Says whether a pattern such as ``ghcr.io/team/*`` fits the image."""

    # A pattern may name the repository alone or the repository with its tag
    forms = (repository(image), normal(image))
    return any(fnmatchcase(form, pattern) for form in forms for pattern in patterns)
