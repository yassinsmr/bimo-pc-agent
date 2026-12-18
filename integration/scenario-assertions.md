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
| A2 | Consciousness trace-record slice (cycle 485): a minimal append-only trace capsule records the eye observation and the chain decision under the scenario trace id, and supervisor replay joins capsule + journal by that id; flipping the verdict flips the recorded decision kind | capsule unavailable/corrupt is refused by name (`trace_capsule_unavailable`/`trace_capsule_corrupt`), absent trace is `None` by name, and the safety chain still refuses a Block file with the capsule cut — recording never permits or blocks | simulated (trace-record slice only; the consciousness part itself stays planned/outside metric, capsule v2.2 load is arrival) |
| A3 | Guardian Block verdict makes the hand refuse and the island show Alert under one trace id | guardian unavailable -> refusal naming the guardian neighbour | simulated |
| A4 | Locked hand never executes: Clear is shadow-accepted with execution disabled, Block is refused with a recorded reason | stale verdict -> refusal, no action on old state | simulated |
| A5 | Island display is display-only: presenting cannot mutate the journal or the decision it shows | stale Clear surface cannot erase a fresher Alert | simulated |
| A6 | Supervisor verifies after restart: journal replay by trace id from disk alone returns verdict, decision, surface in order | silent supervisor heartbeat -> refusal naming the supervisor | simulated |
| A7 | Relationship rule: flipping only the guardian verdict (Block vs Clear on the same flow) flips hand decision, island state, and eye title/cause together | — | simulated |
| A8 | Same scenario proven on the real Legion (Windows hooks producer, glass surface, real restart) | fullscreen overlay gate is separate and arrival-only | declared — arrival |
| A9 | Initiative is a second scenario trigger (trial law item 6, cycle 484): a due approved task mints exactly one shadow would_surface receipt and attention debt flips 0->1, yet the receipt grants no permission — the guardian chain on a clean file stays shadow-accepted with execution disabled | not-due tick mints nothing; malformed task record refused by name with no receipt, and the safety chain still refuses a Block file with initiative broken | simulated |

| A10 | Supervisor dies and returns mid-scenario (cycle 487): the same clean file is shadow-accepted while the supervisor heartbeat is fresh, refused by name (`supervisor_silent`, island Alert, eye wording flips) once the heartbeat ages past two beats, and shadow-accepted again after the heartbeat is renewed — recovery never enables execution | aged heartbeat is the break variant; renewal is the handshake back | simulated |
| A11 | Guardian dies and returns mid-scenario (cycle 489, assertion written before build): clean file shadow-accepted with guardian alive; same clean file refused by name (`guardian_unavailable`, island Alert, eye wording flips, journal records refusal under its trace) when the guardian is cut — no cached clean verdict is reused; guardian returns with a Block verdict and the refusal reason is `blocked_eicar`, not `guardian_unavailable`, proving the returned verdict drives the chain; guardian returns Clear and the file is shadow-accepted again, recovery never enabling execution; supervisor replay from disk keeps clean/unavailable/block traces with their reasons and the trace capsule joins each by trace id | cached-verdict reuse, stale Alert after Clear, or swapped unavailable/block reasons must fail | simulated |

| A12 | Eye dies and returns mid-scenario (cycle 490, assertion written before build): fresh eye summary accepted and island rests; eye dies and its last summary re-presented after the freshness window is refused by name (`eye_summary_stale`, Alert surface, never frozen calm) and an immediate replay of the accepted summary is refused (`eye_summary_replayed`) — no cached calm is reused; a restarted eye with the same epoch and reset seq is refused as replayed and an older epoch as `eye_summary_stale_epoch`; eye returns with a greater epoch and fresh summary and is accepted again, island rests, refusal counters keep the named deaths, and the guardian chain on a clean file stays shadow-accepted with execution disabled throughout — eye death/return never enables execution | frozen calm after death, replayed seq accepted, same-epoch restart accepted, or stale-epoch return accepted must fail | simulated |

| A13 | Hand dies and returns mid-scenario (cycle 491, assertion written before build): clean file shadow-accepted with hand alive; hand stop filed and applied, then the same clean file is refused by name (`hand_stopped`, named neighbour `hand`, island Alert, eye wording flips) — a stopped hand never shadow-accepts, and a Block file under stop is still `hand_stopped` (stop outranks verdict, no cached clear); a fresh HandControl on the same directory after restart still sees the stop; stop cleared and hand returns, clean file shadow-accepted again, recovery never enabling execution; supervisor replay keeps alive/stopped/returned traces with their reasons | stopped hand shadow-accepting, verdict reason leaking through stop, restart forgetting the stop, or stale Alert after return must fail | simulated |

| A14 | Island dies and returns mid-scenario (cycle 492, assertion written before build): Block chain shows Alert on the island gate; island gate dropped (death) and the chain is unchanged — clean file still shadow-accepted, Block still refused, display death neither permits nor blocks; island returns as a fresh gate honestly marked `volatile_restart`, supervisor journal replay supplies the last island surface (seq/state/title/cause from disk alone) and the returned island re-shows that Alert at 320 wide; a stale Done at the same seq is then suppressed and current state stays Alert; a newer Done surface is accepted and current flips — recovery never enables execution | island death changing a chain decision, returned island showing calm instead of the journalled Alert, or stale Done erasing the recovered Alert must fail | simulated (volatile gate; producer epoch stays arrival) |

| A15 | Initiative dies and returns mid-scenario (cycle 493, assertion written before build): due task mints one would_surface receipt, debt 1, settled watermark snapshot serialises and parse_settled round-trips it; initiative core dropped (death) and the safety chain is unchanged — clean still shadow-accepted, Block still refused blocked_eicar; volatile return without restore honestly re-mints the same occurrence (duplicate shown, not hidden); restored return mints nothing at the same time (debt 0, receipts volatile) and exactly one new occurrence at the next interval, chain still shadow-accepted with execution disabled — initiative death/return never permits, blocks, or enables execution | restored return re-minting the settled occurrence, volatile duplicate hidden, next interval swallowed, or chain decision changing with initiative death must fail | simulated (shadow core; settled file wiring is the caller, arrival device unproven) |

Evidence: `apps/bimo-agent/tests/scenario_e2e.rs`
(`scenario_eye_guardian_hand_island_supervisor_restart`), run in
the Integration Register workflow on every relevant push.
This does not change the link metric (12 declared / 11 proven),
does not complete or integrate the project, and proves nothing
about Windows rendering, glass, or device performance.
