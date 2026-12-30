"""Asks an image registry which version a tag points to. Downloads no image."""


# === Imports ===

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from http.client import HTTPException
from typing import Any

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

    # A registry can be busy for a moment, so ask again before giving up
    for attempt in range(1, TRIES + 1):
        try:
            return _head(url, path, open_url)
        except urllib.error.HTTPError as exc:
            if exc.code in _FINAL or attempt == TRIES:
                raise RegistryError(f"the registry answered {exc.code} for {image}") from exc
            sleep(60 if exc.code == 429 else 5 * attempt)
        except (OSError, HTTPException) as exc:
            if attempt == TRIES:
                raise RegistryError(f"the registry of {image} is not reachable: {exc}") from exc
            sleep(5 * attempt)
    raise RegistryError(f"no answer for {image}")


# === Private Helpers ===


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
    # Ask without a token first. A registry that wants one says where to get it
    token = ""
    for _ in range(2):
        request = urllib.request.Request(url, method="HEAD", headers={"Accept": ACCEPT})
        if token:
            request.add_unredirected_header("Authorization", f"Bearer {token}")
        try:
            with open_url(request, timeout=30) as answer:
                found = str(answer.headers.get("Docker-Content-Digest", ""))
        except urllib.error.HTTPError as exc:
            if exc.code != 401 or token:
                raise
            token = _token(exc.headers.get("WWW-Authenticate", ""), path, open_url)
            if not token:
                raise
            continue

        # Only a digest is an answer
        if not found.startswith("sha256:"):
            raise RegistryError("the registry gave no digest")
        return found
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
