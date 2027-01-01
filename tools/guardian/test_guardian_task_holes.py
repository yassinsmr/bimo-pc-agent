"""Adversarial hole hunt on guardian_task.run_guarded (never hole-hunted).

Invariant under attack: every started task lands exactly one terminal
record, the caller outcome never disagrees with the ledger, refusals
are zero-effect (no fn, no start record), and hostile caller objects
(mutating dict get, evil __str__/__repr__, surrogates, huge/deep
results, ledger deletion/swap mid-task, racing threads) cannot fake
an ok, mask the real error, or corrupt the chain.

Known limits (named, not claimed fixed): a heat provider or fn that
hangs (no timeout here; guardian_monitor bounds cooperative tasks),
cross-process ledger append races and hardlink aliases of the ledger
path (the per-path lock is in-process, keyed by realpath), and a real
interrupt landing inside ledger.finish itself.
"""
import json
import os
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from guardian_ledger import GuardianLedger, HeatStop, ScopeError
from guardian_task import HeatUnavailable, run_guarded

try:
    from guardian_task import ResultUnrecordable
except ImportError:  # pre-fix: behavioral failures below, not import noise
    class ResultUnrecordable(Exception):
        pass

COOL = {"cpu_c": 60, "gpu_c": 50}


def rows(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path) as fh:
        return [json.loads(line) for line in fh if line.strip()]


def run(path, fn, **kw):
    return run_guarded(path, "t", "x", fn, **kw)


class MutGet(dict):
    """Cool on the first read of each key, blank/hot on every re-read.

    snapshot_heat reads via .get, so a __getitem__ override (the older
    heat test) never sees this; required_heat used to snapshot three
    times (check, return, clean) and recorded the blank re-read."""

    def __init__(self, later):
        super().__init__()
        self.later = later
        self.n = {}

    def get(self, key, default=None):
        self.n[key] = self.n.get(key, 0) + 1
        if key in ("cpu_c", "gpu_c"):
            if self.n[key] == 1:
                return COOL[key]
            return self.later
        return None


def test_mutating_get_cannot_defeat_require_heat():
    for later in (None, 95):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            out = run(path, lambda: "ok",
                      heat_provider=lambda: MutGet(later),
                      require_heat=True)
            assert out == "ok"
            recs = rows(path)
            # One snapshot, checked == recorded: never ok on blank
            # heat, never ok with a hot reading in the ledger.
            assert recs[0]["heat"] == {"cpu_c": 60.0, "gpu_c": 50.0}, recs
            assert recs[1]["status"] == "ok", recs
            assert recs[1]["heat"] == {"cpu_c": 60.0, "gpu_c": 50.0}, recs
            assert GuardianLedger.verify(path)[0]


def test_base_exception_still_lands_terminal_record():
    for exc in (KeyboardInterrupt(), SystemExit(3)):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")

            def fn(exc=exc):
                raise exc

            try:
                run(path, fn)
                raise AssertionError("expected the interrupt to propagate")
            except type(exc):
                pass
            recs = rows(path)
            assert [r["event"] for r in recs] == ["start", "end"], recs
            assert recs[1]["status"] == "stopped", recs
            assert GuardianLedger.verify(path)[0]


def test_unrecordable_result_lands_terminal_error_not_crash():
    deep = cur = []
    for _ in range(200):
        nxt = []
        cur.append(nxt)
        cur = nxt
    bad = [{1, 2}, (1, 2), float("nan"), float("inf"), object(), b"x",
           {1: "a"}, 10 ** 5000, "x" * 2_000_000, "\ud800bad", deep,
           {"k": [object()]}]
    for result in bad:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            try:
                run(path, lambda r=result: r)
                raise AssertionError(f"unrecordable result returned: "
                                     f"{type(result).__name__}")
            except ResultUnrecordable:
                pass
            recs = rows(path)
            assert [r["event"] for r in recs] == ["start", "end"], recs
            assert recs[1]["status"] == "error", recs
            assert recs[1]["result"] is None, recs
            assert GuardianLedger.verify(path)[0]
            assert os.path.getsize(path) < 100_000


def test_plain_result_subclasses_recorded_as_plain_data():
    class SneakyStr(str):
        def __len__(self):
            return 3

    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        out = run(path, lambda: {"note": SneakyStr("done"), "n": [1, 2.5,
                                                                True, None]})
        assert out["note"] == "done"
        recs = rows(path)
        assert recs[1]["status"] == "ok", recs
        assert recs[1]["result"] == {"note": "done",
                                     "n": [1, 2.5, True, None]}, recs


def test_evil_huge_surrogate_error_text_never_masks_or_bloats():
    class EvilStr(Exception):
        def __str__(self):
            raise RuntimeError("str boom")

    class HugeStr(Exception):
        def __str__(self):
            return "y" * 3_000_000

    for exc in (EvilStr(), HugeStr(), ValueError("\ud800bad")):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")

            def fn(exc=exc):
                raise exc

            try:
                run(path, fn)
                raise AssertionError("expected the task error")
            except type(exc):
                pass  # original, not the __str__/encode failure
            recs = rows(path)
            assert recs[1]["status"] == "error", recs
            assert len(recs[1]["error"]) <= 600, len(recs[1]["error"])
            assert GuardianLedger.verify(path)[0]
            assert os.path.getsize(path) < 100_000


def test_blank_or_evil_heatstop_still_lands_stopped_record():
    class EvilStop(HeatStop):
        def __str__(self):
            raise RuntimeError("str boom")

    for exc in (HeatStop(), HeatStop("   "), EvilStop()):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")

            def fn(exc=exc):
                raise exc

            try:
                run(path, fn)
                raise AssertionError("expected HeatStop")
            except HeatStop:
                pass
            recs = rows(path)
            assert recs[1]["status"] == "stopped", recs
            assert recs[1]["stopped"].strip(), recs
            assert GuardianLedger.verify(path)[0]


def test_evil_repr_heat_refuses_named_zero_effect():
    class EvilRepr:
        def __repr__(self):
            raise RuntimeError("repr boom")

    for provider in (lambda: {"cpu_c": EvilRepr(), "gpu_c": 50},
                     lambda: EvilRepr()):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            ran = []
            try:
                run(path, lambda: ran.append(1), heat_provider=provider,
                    require_heat=True)
                raise AssertionError("expected HeatUnavailable")
            except HeatUnavailable:
                pass
            assert ran == [] and rows(path) == []


def test_malformed_params_refuse_before_provider_or_fn():
    calls = []

    def provider():
        calls.append(1)
        return dict(COOL)

    cases = [
        # (ledger_path, task, actor, fn, kw)
        (None, "t", "x", lambda: "ok", {}),
        (42, "t", "x", lambda: "ok", {}),
        ("", "t", "x", lambda: "ok", {}),
        ("PLACEHOLDER", "\ud800t", "x", lambda: "ok", {}),
        ("PLACEHOLDER", "t" * 100_000, "x", lambda: "ok", {}),
        ("PLACEHOLDER", "t", "  ", lambda: "ok", {}),
        ("PLACEHOLDER", "t", "x", 42, {}),
        ("PLACEHOLDER", "t", "x", lambda: "ok",
         {"heat_provider": 42}),
        ("PLACEHOLDER", "t", "x", lambda: "ok",
         {"heat_provider": 0, "require_heat": True}),
        ("PLACEHOLDER", "t", "x", lambda: "ok",
         {"require_heat": "false"}),
    ]
    for ledger_path, task, actor, fn, kw in cases:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            if ledger_path == "PLACEHOLDER":
                ledger_path = path
            kw = dict(kw)
            kw.setdefault("heat_provider", provider)
            ran = []
            orig_fn = fn
            wrapped = (lambda: ran.append(1) or orig_fn()) \
                if callable(orig_fn) else orig_fn
            try:
                run_guarded(ledger_path, task, actor, wrapped, **kw)
                raise AssertionError(f"accepted {(task, actor, kw)!r:.80}")
            except (ValueError, TypeError, ScopeError, HeatUnavailable):
                pass
            assert ran == [], (task, kw)
            assert rows(path) == [], (task, kw)
    assert calls == [], "provider called on a malformed-param refusal"


def test_fn_deleting_or_swapping_ledger_never_returns_ok():
    def delete(path):
        os.remove(path)

    def truncate(path):
        open(path, "w").close()

    def swap(path):
        os.remove(path)
        other = GuardianLedger(path)
        other.start("other", actor="y")
        other.finish("done")

    for sabotage in (delete, truncate, swap):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")

            def fn(sabotage=sabotage):
                sabotage(path)
                return "ok"

            try:
                run(path, fn)
                raise AssertionError("ok returned on a broken ledger")
            except ScopeError:
                pass
            # No orphan end record laundered onto the broken chain.
            assert all(r["event"] != "end" or r["task_id"] is None
                       for r in rows(path)) or sabotage is swap
            if sabotage is not swap:
                assert rows(path) == [], rows(path)


def test_fn_deleting_ledger_and_raising_names_both():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")

        def fn():
            os.remove(path)
            raise ValueError("real error")

        try:
            run(path, fn)
            raise AssertionError("expected refusal")
        except ScopeError as exc:
            chain = []
            cur = exc
            while cur is not None:
                chain.append(cur)
                cur = cur.__cause__ or cur.__context__
            assert any(isinstance(c, ValueError) for c in chain), chain
        assert rows(path) == [], "orphan end record written"


def test_provider_deleting_ledger_pre_start_refuses_zero_effect():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        prev = GuardianLedger(path)
        prev.start("prev", actor="y")
        prev.finish("done")
        calls = [0]

        def provider():
            calls[0] += 1
            if calls[0] == 1:
                os.remove(path)
            return dict(COOL)

        ran = []
        try:
            run(path, lambda: ran.append(1), heat_provider=provider,
                require_heat=True)
            raise AssertionError("expected refusal")
        except ScopeError:
            pass
        assert ran == [], "fn ran although the start was not provably "
        "recorded on the verified chain"


def test_garbage_heat_without_require_is_source_failure():
    # Monitor contract, same here: absent/None stays partial-allowed,
    # present-but-garbage or a dying provider is a dead source.
    bad_providers = [
        lambda: (_ for _ in ()).throw(OSError("sensor gone")),
        lambda: "87C",
        lambda: {"cpu_c": "hot", "gpu_c": 50},
        lambda: {"cpu_c": float("nan"), "gpu_c": 50},
        lambda: {"cpu_c": "", "gpu_c": 50},
    ]
    for provider in bad_providers:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            ran = []
            try:
                run(path, lambda: ran.append(1), heat_provider=provider)
                raise AssertionError("garbage heat accepted")
            except HeatUnavailable:
                pass
            assert ran == [] and rows(path) == []
    for partial in ({}, {"cpu_c": None}, {"cpu_c": 60}):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            out = run(path, lambda: "ok",
                      heat_provider=lambda p=partial: dict(p))
            assert out == "ok"
            assert rows(path)[1]["status"] == "ok"


def test_provider_dying_or_garbage_post_task_never_ok():
    for second in ("raise", {"cpu_c": "hot", "gpu_c": 50}):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            calls = [0]

            def provider(second=second):
                calls[0] += 1
                if calls[0] == 1:
                    return dict(COOL)
                if second == "raise":
                    raise OSError("sensor gone")
                return second

            try:
                run(path, lambda: "ok", heat_provider=provider)
                raise AssertionError("ok on a dead/garbage sensor")
            except HeatUnavailable:
                pass
            recs = rows(path)
            assert recs[1]["status"] == "stopped", recs
            assert "heat" in recs[1]["stopped"].lower(), recs
            assert GuardianLedger.verify(path)[0]


def test_hostile_heat_source_string_bounded_and_encodable():
    class SneakyStr(str):
        def __len__(self):
            return 3

    for source in (SneakyStr("s" * 2_000_000), "\ud800src", "ok-src"):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            out = run(path, lambda: "ok",
                      heat_provider=lambda s=source: dict(
                          COOL, source=s),
                      require_heat=True)
            assert out == "ok"
            recs = rows(path)
            recorded = recs[0]["heat"].get("source")
            assert recorded is None or len(recorded) <= 128, recorded
            assert GuardianLedger.verify(path)[0]
            assert os.path.getsize(path) < 100_000


def test_concurrent_threads_same_ledger_chain_intact():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        errors = []

        def work(i):
            try:
                out = run_guarded(path, f"t{i}", "x", lambda: i)
                assert out == i
            except BaseException as exc:  # noqa: BLE001 - collected
                errors.append((i, type(exc).__name__, str(exc)[:80]))

        threads = [threading.Thread(target=work, args=(i,))
                   for i in range(30)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == [], errors
        recs = rows(path)
        assert len(recs) == 60, len(recs)
        assert GuardianLedger.verify(path)[0], GuardianLedger.verify(path)


def test_nested_run_guarded_same_ledger_still_works():
    # Pin (already held): the per-path lock must be reentrant.
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        out = run(path, lambda: run(path, lambda: "inner"))
        assert out == "inner"
        assert len(rows(path)) == 4
        assert GuardianLedger.verify(path)[0]


def test_huge_int_heat_value_named_not_overflow_crash():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        ran = []
        try:
            run(path, lambda: ran.append(1),
                heat_provider=lambda: {"cpu_c": 10 ** 400, "gpu_c": 50},
                require_heat=True)
            raise AssertionError("expected HeatUnavailable")
        except HeatUnavailable:
            pass
        assert ran == [] and rows(path) == []


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_")]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except BaseException as exc:  # noqa: BLE001 - report all
            failed += 1
            print(f"FAIL {name}: {type(exc).__name__}: {exc}")
    print(f"{len(tests) - failed}/{len(tests)}")
    sys.exit(1 if failed else 0)
