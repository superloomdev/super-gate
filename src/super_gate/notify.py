"""Messages to one address, in the form that Apprise, ntfy, Discord or Slack takes."""


# === Imports ===

from __future__ import annotations

import json
import urllib.request

from super_gate.events import EventLog

# === Types ===

# How much a message matters: the type for Apprise, the priority and the sign for ntfy
WEIGHTS = {
    "updates": ("success", "low", "white_check_mark"),
    "info": ("warning", "default", "no_entry"),
    "critical": ("failure", "high", "rotating_light"),
}
DISCORD_LIMIT = 2000


class Notifier:
    """Sends a message, and never stops the work when that fails."""

    def __init__(self, url: str, form: str, token: str, log: EventLog) -> None:
        """Remembers the address. An empty address switches messages off."""

        # The log keeps what was sent
        self._url = url
        self._form = form
        self._token = token
        self._log = log

    def send(self, tag: str, title: str, body: str) -> bool:
        """Sends one message. The tag says how much it matters: updates, info or critical."""

        # The log is the only record when no address is set
        if not self._url:
            return False
        data, headers = message(self._form, tag, title, body)
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        request = urllib.request.Request(self._url, data=data, headers=headers)

        # A broken message service must not stop an update
        try:
            with urllib.request.urlopen(request, timeout=15) as answer:
                answer.read()
        except OSError as exc:
            text = f"A message could not be sent: {title}"
            self._log.write("notify.failed", text, "error", title=title, reason=str(exc))
            return False
        self._log.write("notify.sent", f"Message sent: {title}", tag=tag, title=title, body=body)
        return True


# === Public API ===


def message(form: str, tag: str, title: str, body: str) -> tuple[bytes, dict[str, str]]:
    """Returns the content and the headers of a message in the form of a service."""

    # ntfy takes plain text, and the rest stands in headers
    kind, priority, sign = WEIGHTS[tag]
    headers = {"User-Agent": "super-gate"}
    if form == "ntfy":
        plain = title.encode("ascii", "replace").decode()
        return body.encode(), {**headers, "Title": plain, "Priority": priority, "Tags": sign}

    # The others take JSON
    headers["Content-Type"] = "application/json"
    payload: dict[str, str] = {
        "apprise": {"tag": tag, "title": title, "body": body, "type": kind, "format": "text"},
        "discord": {"content": f"**{title}**\n{body}"[:DISCORD_LIMIT]},
        "slack": {"text": f"*{title}*\n{body}"},
    }[form]
    return json.dumps(payload).encode(), headers
