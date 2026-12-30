"""Calls the Docker API through a socket, an address or Portainer."""


# === Imports ===

from __future__ import annotations

import http.client
import json
import shutil
import socket
import ssl
from typing import Any, BinaryIO, Protocol
from urllib.parse import urlsplit

from super_gate.settings import ServerSettings

# === Types ===


class DockerError(RuntimeError):
    """The server refused a call or did not answer."""

    def __init__(self, text: str, status: int = 0) -> None:
        """Keeps the HTTP status. It is 0 when there was no answer."""

        # The status tells a missing thing from a broken server
        super().__init__(text)
        self.status = status


class Api(Protocol):
    """What the rest of the program needs from a server."""

    def call(
        self, method: str, path: str, body: Any = None, timeout_s: int = 60, kind: str = ""
    ) -> bytes:
        """Sends one call and returns the answer."""
        ...

    def save(self, path: str, target: BinaryIO, timeout_s: int) -> None:
        """Writes a large answer to a file."""
        ...


class _SocketConnection(http.client.HTTPConnection):
    # HTTP over the Docker socket
    def __init__(self, path: str, timeout_s: int) -> None:
        # The host name is never used, but HTTP wants one
        super().__init__("docker", timeout=timeout_s)
        self._path = path

    def connect(self) -> None:
        # Open the socket file in place of a network address
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


class Client:
    """One address with its headers."""

    def __init__(self, address: str, headers: dict[str, str] | None = None, verify: bool = True):
        """Remembers the address. Nothing is opened yet."""

        # tcp:// is the word of Docker for http://
        self._parts = urlsplit(address.replace("tcp://", "http://", 1))
        self._prefix = "" if self._parts.scheme == "unix" else self._parts.path.rstrip("/")
        self._headers = headers or {}
        self._verify = verify

    def call(
        self, method: str, path: str, body: Any = None, timeout_s: int = 60, kind: str = ""
    ) -> bytes:
        """Sends one call and returns the answer. Raises DockerError for a refusal."""

        # Bytes go out as they are, everything else as JSON
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        headers = {**self._headers, "Content-Type": kind or "application/json"}
        connection = self._open(timeout_s)
        try:
            connection.request(method, self._prefix + path, data, headers)
            answer = connection.getresponse()
            content = answer.read()
        except (OSError, http.client.HTTPException) as exc:
            raise DockerError(f"{method} {_plain(path)}: {exc or type(exc).__name__}") from exc
        finally:
            connection.close()

        # Docker explains a refusal in a short text
        if answer.status >= 400:
            text = content.decode("utf-8", "replace")[:300].strip()
            raise DockerError(f"{method} {_plain(path)}: {answer.status} {text}", answer.status)
        return content

    def save(self, path: str, target: BinaryIO, timeout_s: int) -> None:
        """Writes a large answer to a file, piece by piece."""

        # The timeout counts for each piece, not for the whole answer
        connection = self._open(timeout_s)
        try:
            connection.request("GET", self._prefix + path, headers=self._headers)
            answer = connection.getresponse()
            if answer.status >= 400:
                raise DockerError(f"GET {_plain(path)}: {answer.status}", answer.status)
            shutil.copyfileobj(answer, target, 1 << 20)
        except (OSError, http.client.HTTPException) as exc:
            raise DockerError(f"GET {_plain(path)}: {exc}") from exc
        finally:
            connection.close()

    def _open(self, timeout_s: int) -> http.client.HTTPConnection:
        # The socket of this machine
        if self._parts.scheme == "unix":
            return _SocketConnection(self._parts.path, timeout_s)

        # A plain address inside a trusted network
        host = self._parts.hostname or ""
        if self._parts.scheme == "http":
            return http.client.HTTPConnection(host, self._parts.port, timeout=timeout_s)

        # HTTPS. Many home servers have a certificate that nobody signed
        context = ssl.create_default_context()
        if not self._verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return http.client.HTTPSConnection(
            host, self._parts.port, timeout=timeout_s, context=context
        )


# === Public API ===


def docker_api(server: ServerSettings) -> Client:
    """Returns the client for the Docker API of a server."""

    # The mounted socket or an address
    if server.docker_host:
        return Client(server.docker_host)

    # Portainer hands each call on to the server
    path = f"{server.portainer_url}/api/endpoints/{server.endpoint}/docker"
    return Client(path, {"X-API-Key": server.token}, server.verify_tls)


def portainer_api(server: ServerSettings) -> Client:
    """Returns the client for Portainer itself."""

    # The stacks live beside the Docker API
    return Client(f"{server.portainer_url}/api", {"X-API-Key": server.token}, server.verify_tls)


# === Private Helpers ===


def _plain(path: str) -> str:
    # The part after the question mark can be very long
    return path.split("?", 1)[0]
