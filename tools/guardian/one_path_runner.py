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
import json
import os
import sys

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


def _load_json(path, what):
    with open(path, encoding="utf-8") as f:
        obj = json.load(f)
    if not isinstance(obj, dict):
        raise ValueError(f"{what} file must hold a JSON object")
    return obj


def _validate_spec(spec):
    task = spec.get("task")
    argv = spec.get("argv")
    if not isinstance(task, str) or not task.strip():
        raise ValueError("card file: task must be a non-empty string")
    if not isinstance(argv, list) or not argv \
            or not all(isinstance(a, str) for a in argv):
        raise ValueError("card file: argv must be a non-empty "
                         "list of strings")
    timeout_s = spec.get("timeout_s", 10)
    if isinstance(timeout_s, bool) \
            or not isinstance(timeout_s, (int, float)):
        raise ValueError("card file: timeout_s must be a number")
    if not isinstance(spec.get("card"), dict):
        raise ValueError("card file: card must be an object")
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
        spec = _load_json(args.card, "card")
        heat = _load_json(args.heat, "heat")
        task, child_argv, timeout_s = _validate_spec(spec)
        if "heat_c" not in heat:
            raise ValueError("heat file: heat_c missing; a blank "
                             "reading is a dead sensor, not good")
    except (OSError, ValueError) as exc:
        print(f"USAGE: {exc}", file=sys.stderr)
        return EXIT_USAGE
    feed = IslandFeed()
    try:
        card_run = PinnedRun(spec["card"],
                             journal_path=args.journal)
        result, feed = run_one_path(
            args.ledger, task, child_argv, timeout_s,
            heat_c=heat["heat_c"], feed=feed, card_run=card_run,
            card_action=spec.get("action"),
            card_step=spec.get("step"),
            card_evidence=spec.get("evidence"),
            card_now=spec.get("now"))
    except (HeatGateRefused, CardRefused) as exc:
        print(f"GATE_REFUSED: {exc}", file=sys.stderr)
        return EXIT_GATE_REFUSED
    view = feed.view()
    with open(args.island, "w", encoding="utf-8") as f:
        json.dump(view, f, ensure_ascii=False, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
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
