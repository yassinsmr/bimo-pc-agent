//! Public-repo era (2026-12-13): single public writer; arrival activation still pending.
//! BIMO watchdog — the independent supervisor (Unit 4, cycle 119).
//!
//! Spec: `track-a-unit4-watchdog.md` §1–§17 (design v1 + council 59
//! conditions, all five closed in writing in cycle 118; council 60
//! conditions 1/2/3/5 closed in code in cycle 120).
//!
//! Rules enforced here, by construction:
//! - The watchdog watches ONLY: it never executes queue commands, never
//!   deletes / quarantines / scans any file, never launches anything but
//!   the main agent itself, never sends anything over the network.
//! - A missing heartbeat file is "unknown", never "dead": the first
//!   90 seconds after start are a grace period, not a restart trigger.
//! - An intended stop (exit code 0 + `agent.stopped` flag written BEFORE
//!   the exit) is respected: no restart, ever, until the flag is cleared
//!   at the next boot. A stale flag (> 24h) is "unknown", not a blocker.
//! - No restart without an `agent.exit` file is driven by exit code:
//!   without the file the only trigger is heartbeat silence (90s).
//! - Restart cap: 3 attempts per 10-minute window, backoff 5/15/45s.
//!   A success means 5 continuous minutes of heartbeat, not one beat.
//!   3 cap-hits in one day stop restarts for that day.
//! - Time is monotonic-first: the heartbeat carries a `seq`; `mtime` of
//!   the file rules decisions, `ts` is for logging only. A clock jump
//!   (> 60s into the future, or an age jump > 120s between two 5s
//!   polls) => "unknown", no restart, `watchdog.clock_jump` event.
//! - The canary (`guardian.canary`) is refreshed with every beat
//!   (30s): `{token, ts, seq}`. The cleaner verifies token + freshness
//!   (120s window) before any hold release; a missing/stale canary
//!   blocks the release, never silently.
//! - Second instance: a named Windows mutex
//!   (`Global\BIMO-Watchdog-Singleton`); a second copy logs
//!   `watchdog.second_instance` and exits without acting.
//! - The trust anchor (`watchdog.json`) holds the agent binary path +
//!   SHA-256; any other binary is refused and logged
//!   (`watchdog.binary_rejected`).
//! - Shadow mode (`--shadow` / `"shadow": true`): records what it
//!   WOULD do, performs no restart and no kill.
//! - Two council-59 ideas ride with this build: (a) a post-mortem
//!   diagnostic bundle (<= 64KB) attached to every `restart_cap_hit`,
//!   (b) a heartbeat-jitter probe (p50/p95/max) in a daily summary.
//! - Council 60 (cycle 120): the snapshot-failure wait is bounded —
//!   after `unknown_wait_max_polls` consecutive unknown polls the
//!   daemon writes a `watchdog.alert-*-snapshot-unknown.json` alert
//!   and logs `watchdog.snapshot_unknown_alert`, and still never
//!   relaunches blind. The second opinion logs the audit event
//!   `watchdog.second_opinion_used` whenever a relaunch/cap
//!   decision came from the snapshot branch. An unreadable
//!   same-name process makes the snapshot answer `Unknown`, never
//!   `Absent`. The agent holds `Global\BIMO-Agent-Singleton` for
//!   its whole lifetime; a second copy exits at once (code 3).
//!   The heartbeat lock (`hb_lock`) is a spike only: the daemon
//!   does not use it yet — its verdict was "viable, complement".
//! - The games-account probe (§7b) is NOT built here: it waits behind
//!   the §18.7 spike, by council 51's explicit order.

pub mod bootscan;
pub mod canary;
pub mod config;
pub mod decision;
pub mod diagnostics;
pub mod execute;
pub mod hb_lock;
pub mod heartbeat;
pub mod jitter;
pub mod process;
pub mod recheck;
pub mod revive;
pub mod rollback;
pub mod session;
pub mod state;
