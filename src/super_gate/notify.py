"""Messages to one address: plain JSON, or the form that an Apprise server takes."""


# === Imports ===

from __future__ import annotations

import json
import urllib.request

from super_gate.events import EventLog

# === Types ===

TAGS = ("updates", "info", "critical")


class Notifier:
    """Sends a message, and never stops the work when that fails."""

    def __init__(self, url: str, log: EventLog) -> None:
        """Remembers the address. An empty address switches messages off."""

        # The log keeps what was sent
        self._url = url
        self._log = log

    def send(self, tag: str, title: str, body: str) -> None:
        """Sends one message. The tag says how much it matters: updates, info or critical."""

        # The log is the only record when no address is set
        if not self._url:
            return

        # Both forms are the same object: Apprise reads tag, title and body
        payload = json.dumps({"tag": tag, "title": title, "body": body}).encode()
        request = urllib.request.Request(
            self._url, data=payload, headers={"Content-Type": "application/json"}
        )

        # A broken message service must not stop an update
        try:
            with urllib.request.urlopen(request, timeout=15) as answer:
                answer.read()
        except OSError as exc:
            self._log.write(
                "notify.failed", f"A message could not be sent: {title}", "error", reason=str(exc)
            )
