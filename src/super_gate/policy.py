"""Which rule counts for an app: update it, only tell about it, or leave it alone."""


# === Imports ===

from __future__ import annotations

from dataclasses import dataclass

from super_gate import names, values
from super_gate.docker.server import LABEL, OLD_LABEL, Container
from super_gate.settings import MODES, Settings

# === Types ===

UPDATE, NOTIFY, OFF = "update", "notify", "off"


@dataclass(frozen=True)
class Rule:
    """What happens with an app, and the words that explain it in a report."""

    mode: str
    why: str


# === Public API ===


def rule(settings: Settings, container: Container, is_own: bool = False) -> Rule:
    """Returns the rule for an app. The order is in ``docs/configuration.md``."""

    # Nothing is installed on a server that only tells
    found = _setting(settings, container, is_own) or _label(settings, container)
    if found.mode == UPDATE and settings.mode == NOTIFY:
        return Rule(NOTIFY, "MODE is notify")
    return found


def min_age_s(settings: Settings, containers: list[Container]) -> int:
    """Returns how long a new version waits. The longest time of some containers counts."""

    # A label can make the time shorter too, because a person wrote it
    return max(_time(container, "min-age", settings.min_age_s) for container in containers)


def health_timeout_s(settings: Settings, containers: list[Container]) -> int:
    """Returns how long some containers have to become healthy."""

    # The slowest one needs the time
    wait = settings.health_timeout_s
    return max(_time(container, "health-timeout", wait) for container in containers)


def wrong_labels(container: Container) -> list[str]:
    """Returns what is wrong with the labels of a container."""

    # A name of a group can be any word
    problems = []
    choices = {"enable": ("true", "false"), "mode": MODES}
    for name, allowed in choices.items():
        value = container.label(name)
        if value and value.lower() not in allowed:
            problems.append(f"{LABEL}.{name} must be one of: {', '.join(allowed)}")
    for name in ("min-age", "health-timeout"):
        try:
            values.seconds(container.label(name) or "0")
        except ValueError as exc:
            problems.append(f"{LABEL}.{name} {exc}")
    return problems


# === Private Helpers ===


def _setting(settings: Settings, container: Container, is_own: bool) -> Rule | None:
    # The settings are the word of the operator. The stricter list comes first
    image = container.image
    if names.matches(image, settings.exclude_images):
        return Rule(OFF, "EXCLUDE_IMAGES takes it out")
    if container.stack in settings.exclude_stacks:
        return Rule(OFF, "EXCLUDE_STACKS takes it out")
    if names.matches(image, settings.notify_images):
        return Rule(NOTIFY, "you chose it in NOTIFY_IMAGES")
    if is_own:
        return Rule(NOTIFY, "Super Gate cannot replace itself")
    if names.matches(image, settings.update_images):
        return Rule(UPDATE, "you chose it in UPDATE_IMAGES")
    return None


def _label(settings: Settings, container: Container) -> Rule:
    # A label that makes an app stricter counts from everybody, also from the image
    every = container.labels
    if any(every.get(f"{prefix}.enable", "").lower() == "false" for prefix in (LABEL, OLD_LABEL)):
        return Rule(OFF, "a label switches updates off")
    if settings.label_enable and container.label("enable").lower() != "true":
        return Rule(OFF, f"LABEL_ENABLE is on, and the label {LABEL}.enable=true is missing")
    told = every.get(f"{OLD_LABEL}.monitor-only", "").lower() == "true"
    if told or every.get(f"{LABEL}.mode", "").lower() == NOTIFY:
        return Rule(NOTIFY, "a label asks for a message only")

    # Nobody knows what a wrong label should do, so do not install anything
    wrong = wrong_labels(container)
    if wrong:
        return Rule(NOTIFY, f"a label is wrong: {wrong[0]}")
    if container.label("mode").lower() == UPDATE:
        return Rule(UPDATE, "a label asks for updates")
    return Rule(UPDATE, "the default")


def _time(container: Container, name: str, default: int) -> int:
    # A wrong value never makes the time shorter
    text = container.label(name)
    if not text:
        return default
    try:
        return values.seconds(text)
    except ValueError:
        return default
