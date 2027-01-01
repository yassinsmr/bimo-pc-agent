"""Trusted heat reading gate: freshness and fail-closed validation.

The one-path runner already refuses a missing, invalid, or over-limit
heat value. What it cannot judge is whether the caller's number is
fresh: a reading taken minutes ago, or fabricated with a future
timestamp, would pass. This piece closes that gap locally.

A heat source returns (value_c, taken_at_monotonic). The gate accepts
only a finite, non-negative value whose age is within max_age_s and
whose timestamp is not ahead of now beyond a small skew allowance.
Every other case -- stale, future-dated, invalid, source raising --
refuses. There is no fallback value and no silent pass.

This is not yet a trusted sensor on Yassin's PC: the real source
(Windows thermal counters / vendor tool) still needs his entry word
and on-machine proof. This module is the contract that source must
satisfy, testable without the machine.
"""

import math
import time


class HeatSourceRefused(Exception):
    """Raised when no fresh, valid heat reading can be proven."""


def _valid_number(name, value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise HeatSourceRefused(f"{name} is not a number: {value!r}")
    if not math.isfinite(value) or value < 0:
        raise HeatSourceRefused(f"{name} is not a valid reading: {value!r}")
    return float(value)


def fresh_heat_c(source, max_age_s=10.0, skew_s=1.0, clock=time.monotonic):
    """Return a fresh heat value in Celsius, or refuse.

    source: zero-arg callable returning (value_c, taken_at) where
    taken_at is on the same monotonic clock as `clock`.
    """
    max_age_s = _valid_number("max_age_s", max_age_s)
    skew_s = _valid_number("skew_s", skew_s)
    # Bounded windows: an unbounded max_age or skew lets a caller
    # pass an hour-old or future-dated reading as fresh, defeating
    # the gate (hole hunt 2026-12-31). Refuse, never clamp silently.
    if max_age_s > 60.0:
        raise HeatSourceRefused(
            f"max_age_s {max_age_s}s over 60s bound; refusing")
    if skew_s > 5.0:
        raise HeatSourceRefused(
            f"skew_s {skew_s}s over 5s bound; refusing")
    try:
        reading = source()
    except HeatSourceRefused:
        raise
    except Exception as exc:  # source failure is a refusal, never a pass
        raise HeatSourceRefused(f"heat source failed: {exc!r}") from exc
    try:
        value_c, taken_at = reading
    except (TypeError, ValueError) as exc:
        raise HeatSourceRefused(f"malformed heat reading: {reading!r}") from exc
    value_c = _valid_number("heat", value_c)
    if value_c == 0.0:
        # A running machine never reads exactly 0C; that is a dead
        # sensor sentinel, not a cool reading.
        raise HeatSourceRefused("heat reading 0C is a dead sensor; refusing")
    if not 10.0 <= value_c <= 150.0:
        # Below ambient or above any silicon limit is sensor garbage
        # (blank field parsed as a number), never a cool/hot machine.
        raise HeatSourceRefused(
            f"heat reading {value_c}C implausible; refusing")
    taken_at = _valid_number("taken_at", taken_at)
    try:
        now_raw = clock()
    except Exception as exc:
        raise HeatSourceRefused(f"heat clock failed: {exc!r}") from exc
    now = _valid_number("clock", now_raw)
    age = now - taken_at
    if age < -skew_s:
        raise HeatSourceRefused(
            f"heat reading dated {(-age):.3f}s in the future; refusing")
    if age > max_age_s:
        raise HeatSourceRefused(
            f"heat reading is {age:.3f}s old, over {max_age_s}s; refusing")
    return value_c
