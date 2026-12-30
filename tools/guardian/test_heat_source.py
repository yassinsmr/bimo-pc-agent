"""Acceptance tests for heat_source.fresh_heat_c.

Run: python3 test_heat_source.py  (exit 0 = all pass)
"""

import math
import sys

from heat_source import HeatSourceRefused, fresh_heat_c

NOW = 1000.0
clock = lambda: NOW  # noqa: E731


def expect_refused(label, source, **kw):
    try:
        fresh_heat_c(source, clock=clock, **kw)
    except HeatSourceRefused:
        print(f"ok refused: {label}")
        return
    print(f"FAIL accepted: {label}")
    sys.exit(1)


def main():
    # Fresh reading passes and returns the value.
    assert fresh_heat_c(lambda: (62.5, NOW - 2.0), clock=clock) == 62.5
    print("ok fresh reading accepted")
    # Exactly at max age passes; just past it refuses.
    assert fresh_heat_c(lambda: (60.0, NOW - 10.0), clock=clock) == 60.0
    expect_refused("stale reading", lambda: (60.0, NOW - 10.001))
    # Future-dated beyond skew refuses; within skew passes.
    expect_refused("future reading", lambda: (60.0, NOW + 5.0))
    assert fresh_heat_c(lambda: (60.0, NOW + 0.5), clock=clock) == 60.0
    print("ok within-skew reading accepted")
    # Invalid values refuse.
    for bad in (math.nan, math.inf, -1.0, True, "62", None):
        expect_refused(f"invalid value {bad!r}", lambda b=bad: (b, NOW))
    # Malformed shapes and source failure refuse, never pass.
    expect_refused("malformed tuple", lambda: (62.0,))
    expect_refused("not a tuple", lambda: 62.0)
    def boom():
        raise OSError("sensor gone")
    expect_refused("source raises", boom)
    print("ALL PASS")


if __name__ == "__main__":
    main()
