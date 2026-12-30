import os, tempfile, threading
from atomic_permission import AtomicPermission, PermissionRefused

def check(name, fn):
    fn(); print("PASS", name)

with tempfile.TemporaryDirectory() as d:
    p = AtomicPermission(d)
    def t1():
        p.issue("tok1"); assert p.consume("tok1", lambda: "done") == "done"
    check("issue+consume+effect", t1)
    def t2():
        try:
            p.consume("tok1"); assert False
        except PermissionRefused: pass
    check("reuse refused, zero second effect", t2)
    def t3():  # restart = new instance, same dir
        p2 = AtomicPermission(d)
        try:
            p2.consume("tok1"); assert False
        except PermissionRefused: pass
        try:
            p2.issue("tok1"); assert False
        except PermissionRefused: pass
    check("reuse after restart refused", t3)
    def t4():
        try:
            p.consume("never-issued"); assert False
        except PermissionRefused: pass
    check("never issued refused", t4)
    def t5():  # race: 20 threads, exactly one wins, effect once
        p.issue("race")
        wins, effects = [], []
        def racer():
            try:
                p.consume("race", lambda: effects.append(1)); wins.append(1)
            except PermissionRefused: pass
        ts = [threading.Thread(target=racer) for _ in range(20)]
        [t.start() for t in ts]; [t.join() for t in ts]
        assert len(wins) == 1 and len(effects) == 1, (wins, effects)
    check("race 20 threads: one winner, one effect", t5)
print("5/5")
