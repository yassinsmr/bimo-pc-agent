//! BIMO guardian dashboard — local file readers (read-only surfaces).
//!
//! First file (cycle 109): the counters file reader + persistence test.
//! Spec: `track-a-unit4-guardian-dashboard.md` §12.3 / §12.4.
//! Second file (cycle 110): the definitions manifest reader + freshness
//! stamp. Spec: §12.2 / §12.4 / §2.
//
//! Rules enforced here, by construction:
//! - `counters.json` lives at `%ProgramData%\BIMO Agent\guardian\counters.json`
//!   on the Legion; this reader takes the path as an argument (no path is
//!   invented here — the caller supplies the real one).
//! - `schema == 1` is mandatory: any other schema is rejected, never coerced.
//! - Missing / corrupt / tampered file => an error, NEVER a silent zero.
//!   The dashboard displays "counter unknown" for a failed load (§12.4).
//! - Hash chain: `chain_hash = SHA256(chain_prev || canonical-JSON-without-chain-fields)`.
//!   A broken chain => `CountersError::ChainBroken`, and every derived
//!   number becomes "unknown" at the display layer (§12.4).
//! - Writes are atomic: temp file in the same directory + fsync + rename
//!   + directory fsync (council 53 condition 4).
//! - One writer at a time: `CountersFile::update` holds a real OS file lock
//!   for the whole load-modify-save (council 53 condition 3).
//! - A broken chain builds a `counters.tamper` record + supervisor alert
//!   via `tamper::report_tamper` (council 53 condition 2).
//! - Age is computed from `fetched_at`, never from `signed_at` and never
//! - `hold_stuck_current` only decreases on a recorded janitor release
//!   (`record_hold_released`); it never decreases silently.
//! - Age is computed from `fetched_at`, never from `signed_at` and never
//!   from rollback time; a manifest with `signed_at < fetched_at` is
//!   corrupt and the stamp is "unknown" (§12.2 / §12.4).
//! - The "rolled back" marker never comes from the manifest: it comes from
//!   the event log (`definitions.rollback`).
//! - The display surface (`display.rs`, cycle 113) renders the stamp
//!   (always with the signature state), the counters, the hold-stuck
//!   alert, the hash-chain indicator and the health rows — every failed
//!   load renders "unknown", never a silent zero; the word "safe" never
//!   appears.
//! - The clock watermark (`watermark.rs`, cycle 113) stores the greatest
//!   `now` ever observed, so a backwards clock can never rewind the
//!   "last seen hour" row.
//! - The rollback dry-run preview (`rollback.rs`, cycle 114) is pure
//!   computation over already-loaded data: target manifest, held files
//!   with stored hashes, target known-bad set. It counts the files to
//!   re-scan and the verdicts that would flip (retro-match) — and it
//!   releases nothing, by construction.
//! - `has_alert()` (cycle 114) reads structured flags set in `build()`,
//!   never the rendered text, so a wording change can never silence an
//!   alert.
//! - The `dashboard show` command (`show.rs`, cycle 115) prints the same
//!   view as a text snapshot on arrival day: read-only (the watermark is
//!   read, never observed), exit 0 clean / 3 alert / 2 usage error.
//! - The final confirmation screen (`confirm.rs`, cycle 126) re-displays
//!   screen 1's values, recomputes the receipt from what it shows, and
//!   cancels the rollback — with the mismatching fields named — on any
//!   drift; the supervisor writes the preview/confirmed/cancelled audit
//!   lines to `dashboard.log.jsonl` through `events.rs`.
//! - The replay validator (`replay.rs`, cycle 127) replays that log
//!   offline and announces any rollback executed without confirmation,
//!   any confirmation without a later execution, or any event name
//!   outside the six-name vocabulary — read-only, never a writer.

pub mod confirm;
pub mod counters;
pub mod display;
pub mod events;
pub mod manifest;
pub mod replay;
pub mod rollback;
pub mod show;
pub mod tamper;
pub mod watermark;
