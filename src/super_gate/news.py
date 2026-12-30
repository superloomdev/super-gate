"""Collects the results of one run, so that a person gets one message and not twenty."""


# === Imports ===

from __future__ import annotations

from super_gate.notify import Notifier

# === Types ===

# Kind, tag of the message, title for one app, title for several apps, last line
KINDS = (
    (
        "installed",
        "updates",
        "1 app updated",
        "{n} apps updated",
        "Scanned first. They run well.",
    ),
    (
        "by_hand",
        "updates",
        "Update by hand: 1 app",
        "Update by hand: {n} apps",
        "The new versions passed the gate. Super Gate does not install them.",
    ),
    (
        "blocked",
        "info",
        "1 update blocked",
        "{n} updates blocked",
        "The old versions keep running.",
    ),
)


class News:
    """The results of one run, sorted by kind and image."""

    def __init__(self) -> None:
        """Begins empty."""

        # Kind, then image, then where and why
        self._places: dict[str, dict[str, list[str]]] = {row[0]: {} for row in KINDS}
        self._notes: dict[tuple[str, str], list[str]] = {}

    def add(self, kind: str, image: str, server: str, notes: list[str] | None = None) -> None:
        """Adds one result. The same image on several servers becomes one entry."""

        # The reasons are nearly always the same on each server, so each stands once
        places = self._places[kind].setdefault(image, [])
        if server not in places:
            places.append(server)
        known = self._notes.setdefault((kind, image), [])
        known += [note for note in notes or [] if note not in known]

    def send(self, notifier: Notifier) -> None:
        """Sends one message for each kind that has something."""

        # An empty kind is no news
        for kind, tag, one, many, end in KINDS:
            images = self._places[kind]
            if not images:
                continue
            title = one if len(images) == 1 else many.format(n=len(images))
            rows = [self._row(kind, image) for image in sorted(images)]
            notifier.send(tag, title, "\n".join([*rows, "", end]))

    def _row(self, kind: str, image: str) -> str:
        # A list that every app can show, also one without Markdown
        head = f"• {image} on {', '.join(self._places[kind][image])}"
        return "\n".join([head, *(f"   {note}" for note in self._notes[(kind, image)])])
