"""The providers: one contract, one adapter for each way to reach a Docker server.

The rest of the program knows the contract only. To add a provider, write one
file with an adapter and a check, and name both here.
"""


# === Imports ===

from __future__ import annotations

from collections.abc import Callable

from super_gate.providers import docker, portainer
from super_gate.providers.contract import Connection, Provider

# === Types ===

Adapter = Callable[[Connection, int], Provider]
Check = Callable[[Connection], dict[str, str]]

# The adapter, its check and its usual address
ADAPTERS: dict[str, tuple[Adapter, Check, str]] = {
    "docker": (docker.Docker, docker.problems, docker.ADDRESS),
    "portainer": (portainer.Portainer, portainer.problems, portainer.ADDRESS),
}
NAMES = tuple(ADAPTERS)


# === Public API ===


def problems(connection: Connection) -> dict[str, str]:
    """Returns what is wrong with a connection. Empty means that it can work."""

    # Each adapter knows what it needs
    return ADAPTERS[connection.provider][1](connection)


def connect(connection: Connection, limit_s: int) -> Provider:
    """Returns the adapter for a connection. ``limit_s`` is the time for one deployment."""

    # The only place that chooses between the adapters
    return ADAPTERS[connection.provider][0](connection, limit_s)
