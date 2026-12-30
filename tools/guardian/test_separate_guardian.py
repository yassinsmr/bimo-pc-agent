import copy
import tempfile

from separate_guardian import GuardianRefused, SeparateGuardian

ACTION = {"op": "read", "path": "C:/tmp/a.txt"}


def expect_refused(fn):
    try:
        fn()
    except GuardianRefused:
        return
    raise AssertionError("expected GuardianRefused")


def main():
    effects = []
    with tempfile.TemporaryDirectory() as d:
        g = SeparateGuardian(d)
        # 1 valid acceptance runs effect exactly once
        tok = g.issue(ACTION, generation=1, now=1000.0)
        g.authorize(tok, ACTION, 1, effect=lambda: effects.append(1), now=1001.0)
        assert effects == [1]
        # 2 replay: zero second effect
        expect_refused(lambda: g.authorize(
            tok, ACTION, 1, effect=lambda: effects.append(2), now=1002.0))
        assert effects == [1]
        # 3 forged signature rejected
        tok2 = g.issue(ACTION, generation=1, now=1000.0)
        forged = copy.deepcopy(tok2)
        forged["sig"] = "0" * 64
        expect_refused(lambda: g.authorize(
            forged, ACTION, 1, effect=lambda: effects.append(3), now=1001.0))
        # 4 scope widening (extra field) rejected, permit not consumed
        widened = dict(ACTION, recursive=True)
        expect_refused(lambda: g.authorize(
            tok2, widened, 1, effect=lambda: effects.append(4), now=1001.0))
        g.authorize(tok2, ACTION, 1, effect=lambda: effects.append(4), now=1001.0)
        # 5 different action rejected
        tok3 = g.issue(ACTION, generation=2, now=1000.0)
        expect_refused(lambda: g.authorize(
            tok3, {"op": "delete", "path": "C:/tmp/a.txt"}, 2,
            effect=lambda: effects.append(5), now=1001.0))
        # 6 expired rejected
        tok4 = g.issue(ACTION, generation=2, ttl_s=10.0, now=1000.0)
        expect_refused(lambda: g.authorize(
            tok4, ACTION, 2, effect=lambda: effects.append(6), now=1011.0))
        # 7 old generation refused at issue and at authorize after restart
        expect_refused(lambda: g.issue(ACTION, generation=1, now=1000.0))
        g2 = SeparateGuardian(d)  # restart: key + generation persist
        expect_refused(lambda: g2.authorize(
            tok3, ACTION, 1, effect=lambda: effects.append(7), now=1001.0))
        assert effects == [1, 4], effects
    print("separate_guardian 7/7")


if __name__ == "__main__":
    main()
