#!/usr/bin/env python3
"""trace-suite.py - run the seal-doctor suite under a line tracer
and record which lines of scripts/test-seal-doctor.py executed.

Consumer: scripts/assertion-fuzz.py (council 101, condition 3 -
the proof standard). One traced run of the ORIGINAL suite proves
a site's line executes at all; a site that never executes cannot
be judged "covered" by any fuzz verdict.

Why this driver and not `python -m trace --count`: the `-m trace`
CLI cannot run this suite faithfully. N76 passes
sys.modules[__name__] (the test module) to corrupt_fix_text,
and under `-m trace` sys.modules['__main__'] is the trace module
itself, so the case aborts spuriously
(AttributeError("module '__main__' has no attribute
'table_entry_span'")) and the suite reports 70/71 with the cover
file stopping at the abort (measured in cycle 162, probes
trace-n76.py and the direct `-m trace` re-run). This driver runs
the suite via runpy with run_name '__main__', so
sys.modules['__main__'] IS the test module and the traced run is
the real run (71/71, measured 24s untraced vs ~25s traced).

Usage: python3 scripts/trace-suite.py TREE_DIR OUT_JSON
  TREE_DIR holds scripts/test-seal-doctor.py (usually a temp tree).
  OUT_JSON gets {"rc": int, "total": "71/71" | "?", "executed": [...]}.
The tracer records only lines of the test file (sys.settrace,
stdlib). Exits 0 iff the suite passes. ASCII only.
"""
import io
import json
import runpy
import sys
from contextlib import redirect_stdout
from pathlib import Path


def main(argv):
    if len(argv) != 3:
        print("usage: trace-suite.py TREE_DIR OUT_JSON")
        return 2
    tree = Path(argv[1])
    out_path = Path(argv[2])
    test = tree / "scripts" / "test-seal-doctor.py"
    test_str = str(test.resolve())
    executed = set()

    def tracer(frame, event, arg):
        if event == "line" and frame.f_code.co_filename == test_str:
            executed.add(frame.f_lineno)
        return tracer

    buf = io.StringIO()
    rc = 0
    sys.settrace(tracer)
    try:
        with redirect_stdout(buf):
            runpy.run_path(test_str, run_name="__main__")
    except SystemExit as e:
        rc = e.code if isinstance(e.code, int) else 1
    except Exception:  # noqa: BLE001 - a crashing suite is data
        rc = 1
    finally:
        sys.settrace(None)
    total = "?"
    for line in buf.getvalue().splitlines():
        if "seal-doctor fixtures:" in line:
            total = line.split("seal-doctor fixtures:")[-1].strip()
    out_path.write_text(json.dumps(
        {"rc": rc, "total": total,
         "executed": sorted(executed),
         "file": "scripts/test-seal-doctor.py"}) + "\n")
    print(f"trace-suite: rc={rc} total={total} "
          f"executed={len(executed)} lines -> {out_path}")
    return 0 if rc == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
