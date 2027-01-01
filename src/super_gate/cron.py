"""Times in the form of cron: five fields for minute, hour, day, month and weekday."""


# === Imports ===

from __future__ import annotations

import datetime
from dataclasses import dataclass

# === Types ===

FIELDS = (("minute", 0, 59), ("hour", 0, 23), ("day", 1, 31), ("month", 1, 12), ("weekday", 0, 7))
SHORT = {
    "@hourly": "0 * * * *",
    "@daily": "0 0 * * *",
    "@weekly": "0 0 * * 0",
    "@monthly": "0 0 1 * *",
}

# The 29th of February comes every four years, and once in a century after eight
LOOK_AHEAD_DAYS = 366 * 8


@dataclass(frozen=True)
class Cron:
    """One line of cron. ``text`` is what the person wrote."""

    text: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days: frozenset[int]
    months: frozenset[int]
    weekdays: frozenset[int]
    any_day: bool
    any_weekday: bool

    def after(self, now: datetime.datetime) -> datetime.datetime | None:
        """Returns the next moment after ``now``. None when there is none, such as 31 February."""

        # Look for the day first, because most days do not fit in a monthly line
        begin = now.replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
        for ahead in range(LOOK_AHEAD_DAYS):
            day = begin.date() + datetime.timedelta(days=ahead)
            if not self._fits(day):
                continue
            for hour in sorted(self.hours):
                for minute in sorted(self.minutes):
                    moment = datetime.datetime.combine(day, datetime.time(hour, minute))
                    if moment >= begin:
                        return moment
        return None

    def _fits(self, day: datetime.date) -> bool:
        # Cron counts Sunday as 0. With a day and a weekday, one of them is enough
        if day.month not in self.months:
            return False
        by_day, by_weekday = day.day in self.days, day.isoweekday() % 7 in self.weekdays
        if self.any_day or self.any_weekday:
            return by_day and by_weekday
        return by_day or by_weekday


# === Public API ===


def parse(text: str) -> Cron:
    """Reads one line such as ``0 */6 * * *``. ValueError says what is wrong."""

    # A word such as @daily stands for a whole line
    plain = " ".join(text.split())
    parts = SHORT.get(plain, plain).split(" ")
    if len(parts) != len(FIELDS):
        raise ValueError("needs five fields, such as 0 */6 * * * for every six hours")
    minutes, hours, days, months, weekdays = (
        _field(part, *field) for part, field in zip(parts, FIELDS, strict=True)
    )

    # Sunday has two numbers
    found = Cron(
        text=plain,
        minutes=minutes,
        hours=hours,
        days=days,
        months=months,
        weekdays=frozenset(number % 7 for number in weekdays),
        any_day=parts[2] == "*",
        any_weekday=parts[4] == "*",
    )
    if found.after(datetime.datetime(2024, 1, 1)) is None:
        raise ValueError("names a day that does not exist")
    return found


# === Private Helpers ===


def _field(text: str, name: str, least: int, most: int) -> frozenset[int]:
    # A list of numbers, ranges and steps
    found: set[int] = set()
    for part in text.split(","):
        span, _, step = part.partition("/")
        first, _, last = span.partition("-")
        if span == "*":
            first, last = str(least), str(most)
        elif step and not last:
            last = str(most)
        numbers = (first, last or first, step or "1")
        if not all(number.isdigit() for number in numbers) or ("/" in part and not step):
            raise ValueError(f"has a wrong {name}: {part}")
        begin, end, jump = (int(number) for number in numbers)
        if not least <= begin <= end <= most or jump < 1:
            raise ValueError(f"has a wrong {name}: {part}")
        found.update(range(begin, end + 1, jump))
    return frozenset(found)
