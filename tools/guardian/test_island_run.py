"""Journey tests for island_run: guardian + ledger + island together."""
import json
import os
import tempfile
import time

from guardian_ledger import GuardianLedger, HeatStop
from guardian_monitor import GuardianStop
from guardian_task import HeatUnavailable
from island_feed import IslandFeed
from island_run import ledger_ok, run_island_task

PASS = 0


def check(name, cond):
    global PASS
    assert cond, name
    PASS += 1
    print("ok", name)


def tmp():
    fd, path = tempfile.mkstemp(suffix=".jsonl")
    os.close(fd)
    os.unlink(path)
    return path


def records(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


# 1. Clean run: island done, ledger start+end ok, chain verifies.
p = tmp()
def clean(ctx):
    ctx.step("reading")
    ctx.eye_events([{"to": "Code", "title": "secret window title"}])
    ctx.checkpoint()
    return {"rows": 3}
result, feed = run_island_task(p, "read-thing", "bimo", clean,
                               heat_provider=lambda: {"cpu_c": 60})
check("clean result", result == {"rows": 3})
check("clean island done", feed.view()["state"] == "done")
check("eye title never shown", "secret" not in str(feed.view()))
recs = records(p)
check("ledger ok end", [r["event"] for r in recs] == ["start", "end"]
      and recs[1]["status"] == "ok")
check("ledger chain", ledger_ok(p)[0] is True)

# 2. Task error: island failed, ledger error, exception propagates.
p = tmp()
def boom(ctx):
    ctx.step("before boom")
    raise ValueError("nope")
try:
    run_island_task(p, "boom-task", "bimo", boom,
                    heat_provider=lambda: {"cpu_c": 60})
    check("error propagates", False)
except ValueError:
    check("error propagates", True)
# feed was internal; rerun with explicit feed to inspect state
p = tmp(); feed = IslandFeed()
try:
    run_island_task(p, "boom-task", "bimo", boom, feed=feed,
                    heat_provider=lambda: {"cpu_c": 60})
except ValueError:
    pass
check("error island failed", feed.view()["state"] == "failed")
check("error ledger", records(p)[1]["status"] == "error")

# 3. Heat crosses mid-task: guardian stops, island stopped.
p = tmp(); feed = IslandFeed()
heat = {"cpu_c": 60}
def hot(ctx):
    heat["cpu_c"] = 95
    for _ in range(100):
        ctx.checkpoint()
        time.sleep(0.01)
    return "never"
try:
    run_island_task(p, "hot-task", "bimo", hot, feed=feed,
                    heat_provider=lambda: dict(heat), poll_s=0.02)
    check("heat stop propagates", False)
except GuardianStop:
    check("heat stop propagates", True)
check("heat island stopped", feed.view()["state"] == "stopped")
check("heat ledger stopped", records(p)[1]["status"] == "stopped")

# 4. Missing heat with require_heat: refused, island stays idle,
#    nothing written to the ledger.
p = tmp(); feed = IslandFeed()
try:
    run_island_task(p, "no-heat", "bimo", clean, feed=feed,
                    heat_provider=lambda: {}, require_heat=True)
    check("heat refused", False)
except HeatUnavailable:
    check("heat refused", True)
check("refused island idle", feed.view()["state"] == "idle")
check("refused no ledger", not os.path.exists(p))

# 5. Confirmation inside a run: press returns decision, executes
#    nothing, task still completes clean.
p = tmp(); feed = IslandFeed()
seen = {}
def confirming(ctx):
    ctx.propose_confirmation("c1", "delete file", "file is gone")
    seen["waiting"] = feed.view()["state"]
    seen["decision"] = ctx.press("c1", "safe")
    return "kept"
result, feed = run_island_task(p, "confirm-task", "bimo", confirming,
                               feed=feed,
                               heat_provider=lambda: {"cpu_c": 60})
check("waiting shown", seen["waiting"] == "waiting_confirmation")
check("safe press not approved", seen["decision"]["approved"] is False)
check("confirm run done", result == "kept"
      and feed.view()["state"] == "done")

# 6. Scope violation stops the run and shows stopped, not done.
p = tmp(); feed = IslandFeed()
def scoped(ctx):
    for _ in range(100):
        ctx.checkpoint()
        time.sleep(0.01)
    return "never"
try:
    run_island_task(p, "scope-task", "bimo", scoped, feed=feed,
                    heat_provider=lambda: {"cpu_c": 60}, poll_s=0.02,
                    scope_check=lambda: "left the read-only scope")
    check("scope stop propagates", False)
except GuardianStop:
    check("scope stop propagates", True)
check("scope island stopped", feed.view()["state"] == "stopped")

print(f"{PASS}/{PASS} island_run tests passed")
