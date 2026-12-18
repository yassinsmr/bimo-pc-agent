# End-to-end integration scenario — assertions (trial law, cycle 483)

Written BEFORE the slice build, per the seven-day trial law adopted
2026-12-17 (18–24 Dec): one end-to-end scenario is the unit of
progress; relationship rule (a change counts only if it changes
another part's behaviour); break/handshake test before a slice is
accepted; every simulator proof is **unverified until the laptop
arrives**. Grades: declared / simulated / proven-on-device.
Execution stays disabled; shadow stays frozen.

Scenario: eye observes -> consciousness records -> guardian
evaluates and stops -> island displays -> locked hand records the
reason -> supervisor verifies after a part restart.

| id | assertion | break variant | grade at cycle 483 |
|---|---|---|---|
| A1 | Eye observes a FileChanged event and its fresh summary is consumed by the island summary gate | stale eye summary refused by name, refusal surface is Alert, never silent calm | simulated |
| A2 | Consciousness records the observation in its local knowledge capsule | absent consciousness must not block the safety chain | **declared only — obstacle**: consciousness is a planned/paper part (registry: planned outside metric). Owner: project cycles. Closing test: a built consciousness part records the trace id and the chain still refuses when it is cut. Until then the supervisor journal is the record, and A2 is NOT counted linked |
| A3 | Guardian Block verdict makes the hand refuse and the island show Alert under one trace id | guardian unavailable -> refusal naming the guardian neighbour | simulated |
| A4 | Locked hand never executes: Clear is shadow-accepted with execution disabled, Block is refused with a recorded reason | stale verdict -> refusal, no action on old state | simulated |
| A5 | Island display is display-only: presenting cannot mutate the journal or the decision it shows | stale Clear surface cannot erase a fresher Alert | simulated |
| A6 | Supervisor verifies after restart: journal replay by trace id from disk alone returns verdict, decision, surface in order | silent supervisor heartbeat -> refusal naming the supervisor | simulated |
| A7 | Relationship rule: flipping only the guardian verdict (Block vs Clear on the same flow) flips hand decision, island state, and eye title/cause together | — | simulated |
| A8 | Same scenario proven on the real Legion (Windows hooks producer, glass surface, real restart) | fullscreen overlay gate is separate and arrival-only | declared — arrival |
| A9 | Initiative is a second scenario trigger (trial law item 6, cycle 484): a due approved task mints exactly one shadow would_surface receipt and attention debt flips 0->1, yet the receipt grants no permission — the guardian chain on a clean file stays shadow-accepted with execution disabled | not-due tick mints nothing; malformed task record refused by name with no receipt, and the safety chain still refuses a Block file with initiative broken | simulated |

Evidence: `apps/bimo-agent/tests/scenario_e2e.rs`
(`scenario_eye_guardian_hand_island_supervisor_restart`), run in
the Integration Register workflow on every relevant push.
This does not change the link metric (12 declared / 11 proven),
does not complete or integrate the project, and proves nothing
about Windows rendering, glass, or device performance.
