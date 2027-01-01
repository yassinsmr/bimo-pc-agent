"""One-path entry point (shadow only; execution disabled by default).

Predecessor pattern for CLI runners: safe by default, explicit
opt-in flag for the mutating path, strict input, documented named
exit codes, result JSON on stdout, refusals named on stderr.

Default (no --shadow): refuses EXECUTION_DISABLED, zero effect --
no child, no ledger, no island file, no journal. With --shadow it
runs one-path (pinned card + heat gate + supervisor + island) and
writes the durable ledger plus the island projection JSON file.
Shadow is the ceiling: this runner has no real-execution mode.

Card file (JSON):
  {"task": str, "argv": [str, ...], "timeout_s": number,
   "action": str, "step": str, "evidence": {...}, "now": number,
   "card": {"part": ..., "scope": [...], "steps": {...}}}
Heat file (JSON): {"heat_c": number}
"""
import argparse
import contextlib
import json
import math
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from island_feed import IslandFeed
from one_path import HeatGateRefused, run_one_path
from part_card import CardRefused, PinnedRun

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_EXECUTION_DISABLED = 3
EXIT_CHILD_STOPPED = 4
EXIT_CHILD_ERROR = 5
EXIT_GATE_REFUSED = 6

EXIT_NAMES = {
    EXIT_OK: "OK",
    EXIT_USAGE: "USAGE",
    EXIT_EXECUTION_DISABLED: "EXECUTION_DISABLED",
    EXIT_CHILD_STOPPED: "CHILD_STOPPED",
    EXIT_CHILD_ERROR: "CHILD_ERROR",
    EXIT_GATE_REFUSED: "GATE_REFUSED",
}


MAX_INPUT_BYTES = 1_048_576
MAX_TIMEOUT_S = 1200.0
MAX_ARGV = 256
MAX_ARG_CHARS = 8192


def _no_dup_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _no_constants(name):
    raise ValueError(f"non-finite constant {name} not allowed")


def _load_json(path, what):
    if os.path.getsize(path) > MAX_INPUT_BYTES:
        raise ValueError(f"{what} file over {MAX_INPUT_BYTES} bytes")
    with open(path, encoding="utf-8") as f:
        raw = f.read(MAX_INPUT_BYTES + 1)
    if len(raw.encode("utf-8")) > MAX_INPUT_BYTES:
        raise ValueError(f"{what} file over {MAX_INPUT_BYTES} bytes")
    obj = json.loads(raw, object_pairs_hook=_no_dup_keys,
                     parse_constant=_no_constants)
    if not isinstance(obj, dict):
        raise ValueError(f"{what} file must hold a JSON object")
    return obj


def _check_paths(args):
    named = [("card", args.card), ("heat", args.heat),
             ("ledger", args.ledger), ("island", args.island)]
    if args.journal:
        named.append(("journal", args.journal))
    seen = {}
    for name, path in named:
        real = os.path.realpath(path)
        if real in seen:
            raise ValueError(
                f"{name} path is the same file as {seen[real]}; "
                "refusing to let one role destroy another")
        seen[real] = name
    for name, path in (("card", args.card), ("heat", args.heat)):
        if not os.path.isfile(path):
            raise ValueError(f"{name} file missing or not a file")
    for name, path in named[2:]:
        if os.path.islink(path):
            raise ValueError(f"{name} path is a symlink; refusing "
                             "to write through it")
        if os.path.isdir(path):
            raise ValueError(f"{name} path is a directory")
        parent = os.path.dirname(os.path.abspath(path))
        if not os.path.isdir(parent):
            raise ValueError(f"{name} parent directory missing")


@contextlib.contextmanager
def _child_stdout_to_stderr():
    # The child inherits stdout; a child printing a fake result
    # JSON must not fake this runner's result line. Child output
    # goes to stderr during the run; stdout is the runner's alone.
    sys.stdout.flush()
    saved = os.dup(1)
    try:
        os.dup2(2, 1)
        yield
    finally:
        sys.stdout.flush()
        os.dup2(saved, 1)
        os.close(saved)


def _validate_spec(spec):
    task = spec.get("task")
    argv = spec.get("argv")
    if not isinstance(task, str) or not task.strip():
        raise ValueError("card file: task must be a non-empty string")
    if not isinstance(argv, list) or not argv \
            or len(argv) > MAX_ARGV \
            or not all(isinstance(a, str) and a
                       and len(a) <= MAX_ARG_CHARS
                       and "\x00" not in a for a in argv):
        raise ValueError("card file: argv must be a non-empty "
                         "list of bounded non-empty strings")
    timeout_s = spec.get("timeout_s", 10)
    if isinstance(timeout_s, bool) \
            or not isinstance(timeout_s, (int, float)) \
            or not math.isfinite(timeout_s) \
            or not 0 < timeout_s <= MAX_TIMEOUT_S:
        raise ValueError("card file: timeout_s must be finite, "
                         f"over 0 and at most {MAX_TIMEOUT_S:g}")
    if not isinstance(spec.get("card"), dict):
        raise ValueError("card file: card must be an object")
    for field in ("action", "step"):
        value = spec.get(field)
        if value is not None and (not isinstance(value, str)
                                  or not value.strip()):
            raise ValueError(f"card file: {field} must be a "
                             "non-empty string")
    if spec.get("evidence") is not None \
            and not isinstance(spec["evidence"], dict):
        raise ValueError("card file: evidence must be an object")
    now = spec.get("now")
    if now is not None and (isinstance(now, bool)
                            or not isinstance(now, (int, float))
                            or not math.isfinite(now)):
        raise ValueError("card file: now must be a finite number")
    return task, argv, float(timeout_s)


def build_parser():
    p = argparse.ArgumentParser(
        prog="one_path_runner",
        description="Run one pinned task through the guardian "
                    "one-path. Execution is disabled by default; "
                    "--shadow is the only running mode.",
        allow_abbrev=False)
    p.add_argument("--card", required=True,
                   help="task card JSON file")
    p.add_argument("--heat", required=True,
                   help="heat reading JSON file {\"heat_c\": number}")
    p.add_argument("--ledger", required=True,
                   help="durable ledger file to append")
    p.add_argument("--island", required=True,
                   help="island projection JSON file to write")
    p.add_argument("--journal", default=None,
                   help="card journal file (durable pin/steps)")
    p.add_argument("--shadow", action="store_true",
                   help="run in shadow; without it, refuse "
                        "EXECUTION_DISABLED with zero effect")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not args.shadow:
        print("EXECUTION_DISABLED: refusing; pass --shadow for "
              "the shadow run (zero effect)", file=sys.stderr)
        return EXIT_EXECUTION_DISABLED
    try:
        _check_paths(args)
        spec = _load_json(args.card, "card")
        heat = _load_json(args.heat, "heat")
        task, child_argv, timeout_s = _validate_spec(spec)
        if "heat_c" not in heat:
            raise ValueError("heat file: heat_c missing; a blank "
                             "reading is a dead sensor, not good")
        heat_c = heat["heat_c"]
        if isinstance(heat_c, bool) \
                or not isinstance(heat_c, (int, float)) \
                or not math.isfinite(heat_c):
            raise ValueError("heat file: heat_c must be a finite "
                             "number")
    except (OSError, ValueError) as exc:
        print(f"USAGE: {exc}", file=sys.stderr)
        return EXIT_USAGE
    feed = IslandFeed()
    try:
        card_run = PinnedRun(spec["card"],
                             journal_path=args.journal)
    except CardRefused as exc:
        print(f"GATE_REFUSED: {exc}", file=sys.stderr)
        return EXIT_GATE_REFUSED
    except (OSError, ValueError) as exc:
        print(f"USAGE: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        with _child_stdout_to_stderr():
            result, feed = run_one_path(
                args.ledger, task, child_argv, timeout_s,
                heat_c=heat_c, feed=feed, card_run=card_run,
                card_action=spec.get("action"),
                card_step=spec.get("step"),
                card_evidence=spec.get("evidence"),
                card_now=spec.get("now"))
    except (HeatGateRefused, CardRefused) as exc:
        print(f"GATE_REFUSED: {exc}", file=sys.stderr)
        return EXIT_GATE_REFUSED
    except (OSError, ValueError) as exc:
        # Child could not start / ledger write failed: the ledger
        # terminal record is the truth; never a bare traceback.
        print(f"CHILD_ERROR: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return EXIT_CHILD_ERROR
    view = feed.view()
    try:
        parent = os.path.dirname(os.path.abspath(args.island))
        fd, tmp = tempfile.mkstemp(dir=parent, prefix=".island-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(view, f, ensure_ascii=False,
                          sort_keys=True)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, args.island)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
    except OSError as exc:
        print(f"USAGE: island write failed: {exc}; the ledger "
              "holds the run truth", file=sys.stderr)
        return EXIT_USAGE
    print(json.dumps({"status": result.status,
                      "returncode": result.returncode,
                      "containment": result.containment,
                      "island_state": view.get("state")},
                     sort_keys=True))
    if result.status == "ok":
        return EXIT_OK
    if result.status == "stopped":
        return EXIT_CHILD_STOPPED
    return EXIT_CHILD_ERROR


if __name__ == "__main__":
    sys.exit(main())
