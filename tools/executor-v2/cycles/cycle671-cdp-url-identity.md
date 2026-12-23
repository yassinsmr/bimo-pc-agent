# Cycle 671 (2026-12-23) — CDP expect_url is an origin pin, bound to a unique tab

Defect proven (fake transport): cdp_click with expect_url="example.test"
clicked with ok=True on https://example.test.evil.test/, on
https://evil.test/?next=example.test and on https://evil.test/example.test
— expect_url was a substring test. Also every _eval re-listed targets and
took pages[0], so the verified tab and the clicked tab could differ, and
cdp_page_text read pages[0] unverified.

Fix: the needle pins an origin [scheme://][*.]host[:port][/path] — https +
default port unless named, EXACT host unless "*.host" opts into subdomains,
path case-sensitive, bare labels rejected (localhost excepted), IDN needles
must be punycode. The unique matching page target is resolved from the
/json/list url (no eval of every tab) and bound to the action; ambiguity
refuses. The origin check also runs INSIDE the click/type JS, so
check-and-act are one synchronous instant (no navigation TOCTOU).
cdp_page_text now requires expect_url and reads the verified tab. Invalid
needles fail plan validation before any step runs. Websocket errors surface
as PlanError, not raw exceptions.

Council light 3/3 ADOPT-WITH-CONDITIONS; all conditions applied same cycle:
exact-host default + scheme/port pin (contrarian counterexamples:
attacker.github.io vs github.io, http downgrade + :8080, file://, IP
fragment 0.1), atomic in-page guard, resolve-from-target-list, needle
validation at plan time, page_text binding, path case + trailing slash.
Synthesis: ~/workspace/council/2026-12-23-cycle671-cdp-url-identity/synthesis.md

Caller breakage (deliberate narrowing): expect_url must now name a host
("web.whatsapp.com"), not a bare label or query-bearing URL; cdp_page_text
plans must add expect_url. No in-repo callers.

Tests 139/139 direct. CI on previous head c904fb1 verified green
(T1-T5#238, Integration#200, Secret#251 all Success). Re-gate on real PC
still pending (main session); gate ratio 0.742 FAIL stands.
