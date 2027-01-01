import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from eye_observer import EyeObserver, EyeError, diff_snapshots
from guardian_ledger import GuardianLedger, ScopeError

passed = failed = 0
def check(name, cond):
    global passed, failed
    if cond: passed += 1; print(f"PASS {name}")
    else: failed += 1; print(f"FAIL {name}")

def snap(p, t=None, f=True): return {"program": p, "window_title": t, "focused": f}

def main():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ledger.jsonl")
        eye = EyeObserver(path)

        # 1 first observation emits focus
        ev = eye.observe(lambda: snap("notepad.exe", "Untitled"))
        check("first-focus", len(ev) == 1 and ev[0]["event"] == "focus")

        # 2 no change emits nothing
        ev = eye.observe(lambda: snap("notepad.exe", "Untitled"))
        check("no-change-empty", ev == [])

        # 3 program change
        ev = eye.observe(lambda: snap("chrome.exe", "News"))
        check("program-change", len(ev) == 1 and ev[0]["event"] == "program_change"
              and ev[0]["from"] == "notepad.exe" and ev[0]["to"] == "chrome.exe")

        # 4 window title change same program
        ev = eye.observe(lambda: snap("chrome.exe", "Mail"))
        check("window-change", len(ev) == 1 and ev[0]["event"] == "window_change")

        # 5 write action refused
        try:
            eye.act("click"); check("write-refused", False)
        except ScopeError:
            check("write-refused", True)

        # 6 out-of-scope snapshot field refused + recorded
        try:
            eye.observe(lambda: {"program": "x.exe", "keystrokes": "secret"})
            check("scope-field-refused", False)
        except EyeError:
            check("scope-field-refused", True)

        # 7 snapshot source failure recorded and re-raised
        def boom(): raise RuntimeError("source down")
        try:
            eye.observe(boom); check("source-failure-raised", False)
        except RuntimeError:
            check("source-failure-raised", True)
        lines = [json.loads(l) for l in open(path) if l.strip()]
        check("source-failure-in-ledger",
              any(r.get("status") == "error" and "source down" in (r.get("error") or "")
                  for r in lines))

        # 8 ledger chain intact
        ok, msg = GuardianLedger.verify(path)
        check("ledger-chain-ok", ok)

        # 9 tamper detected
        raw = open(path).read().replace("chrome.exe", "evil.exe", 1)
        open(path, "w").write(raw)
        ok, msg = GuardianLedger.verify(path)
        check("tamper-detected", not ok)

    print(f"\n{passed}/{passed+failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
