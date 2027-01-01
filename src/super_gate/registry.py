"""Asks an image registry which version a tag points to, and gets single pieces of an image."""


# === Imports ===

from __future__ import annotations

import hashlib
import io
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from http.client import HTTPException
from typing import Any, BinaryIO

from super_gate import names

# === Types ===

ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)
TRIES = 3
_FINAL = (400, 401, 403, 404)


class RegistryError(RuntimeError):
    """The registry gave no answer that helps."""


# === Public API ===


def digest(
    image: str,
    open_url: Callable[..., Any] = urllib.request.urlopen,
    sleep: Callable[[float], None] = time.sleep,
) -> str:
    """Returns the digest that the registry serves for the tag now."""

    # The address of the manifest
    base, path = _address(image)
    url = f"{base}/v2/{path}/manifests/{urllib.parse.quote(names.split(image)[1])}"
    return _patient(lambda: _head(url, path, open_url), image, sleep)


def piece(
    image: str,
    digest: str,
    target: BinaryIO,
    open_url: Callable[..., Any] = urllib.request.urlopen,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Writes one piece of an image to a file. Raises RegistryError when it is not the right one."""

    # A layer and the configuration have the same address, only the digest is different
    base, path = _address(image)
    url = f"{base}/v2/{path}/blobs/{digest}"
    found = _patient(lambda: _copy(url, path, target, open_url), image, sleep)
    if found != digest:
        raise RegistryError(f"the registry gave other content for {digest[:19]} of {image}")


def document(
    image: str,
    digest: str,
    open_url: Callable[..., Any] = urllib.request.urlopen,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Returns the list of the pieces of exactly this version, or of its versions."""

    # The digest is the checksum of the text
    base, path = _address(image)
    url, file = f"{base}/v2/{path}/manifests/{digest}", io.BytesIO()
    found = _patient(lambda: _copy(url, path, file, open_url), image, sleep)
    if found != digest:
        raise RegistryError(f"the registry gave another version of {image}")
    return dict(json.loads(file.getvalue()))


# === Private Helpers ===


def _patient[Answer](
    ask: Callable[[], Answer], image: str, sleep: Callable[[float], None]
) -> Answer:
    # A registry can be busy for a moment, so ask again before giving up
    for attempt in range(1, TRIES + 1):
        try:
            return ask()
        except urllib.error.HTTPError as exc:
            if exc.code in _FINAL or attempt == TRIES:
                raise RegistryError(f"the registry answered {exc.code} for {image}") from exc
            sleep(60 if exc.code == 429 else 5 * attempt)
        except (OSError, HTTPException) as exc:
            if attempt == TRIES:
                raise RegistryError(f"the registry of {image} is not reachable: {exc}") from exc
            sleep(5 * attempt)
    raise RegistryError(f"no answer for {image}")


def _address(image: str) -> tuple[str, str]:
    # A first part with a dot or a port is the name of a registry
    name = names.split(image)[0]
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first) and first not in ("docker.io", "index.docker.io"):
        return f"https://{first}", rest

    # Everything else lives on Docker Hub
    short = names.repository(image)
    return "https://registry-1.docker.io", short if "/" in short else f"library/{short}"


def _head(url: str, path: str, open_url: Callable[..., Any]) -> str:
    # Only a digest is an answer
    with _open("HEAD", url, path, open_url) as answer:
        found = str(answer.headers.get("Docker-Content-Digest", ""))
    if not found.startswith("sha256:"):
        raise RegistryError("the registry gave no digest")
    return found


def _copy(url: str, path: str, target: BinaryIO, open_url: Callable[..., Any]) -> str:
    # A second try begins again with an empty file
    target.seek(0)
    target.truncate()
    found = hashlib.sha256()
    with _open("GET", url, path, open_url) as answer:
        while part := answer.read(1 << 20):
            target.write(part)
            found.update(part)
    return f"sha256:{found.hexdigest()}"


def _open(method: str, url: str, path: str, open_url: Callable[..., Any]) -> Any:
    # Ask without a token first. A registry that wants one says where to get it
    token = ""
    for _ in range(2):
        request = urllib.request.Request(url, method=method, headers={"Accept": ACCEPT})
        if token:
            request.add_unredirected_header("Authorization", f"Bearer {token}")
        try:
            return open_url(request, timeout=30)
        except urllib.error.HTTPError as exc:
            if exc.code != 401 or token:
                raise
            token = _token(exc.headers.get("WWW-Authenticate", ""), path, open_url)
            if not token:
                raise
    raise RegistryError("the registry refused the token")


def _token(challenge: str, path: str, open_url: Callable[..., Any]) -> str:
    # The answer names the sign-in service
    fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    if not fields.get("realm", "").startswith("https://"):
        return ""

    # A token for reading this one repository, without an account
    query = urllib.parse.urlencode(
        {"service": fields.get("service", ""), "scope": f"repository:{path}:pull"}
    )
    with open_url(f"{fields['realm']}?{query}", timeout=30) as answer:
        body = json.loads(answer.read())
    return str(body.get("token") or body.get("access_token") or "")
