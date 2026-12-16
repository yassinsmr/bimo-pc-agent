# Epoch minting checklist + fixtures (council 275 survivors, cycle 455)

Hard adoption condition: NO new caller that mints or carries a
`boot_epoch` is adopted (no proven-link claim, no percentage raise)
until every box below is checked in the dev log for that caller AND
the fixtures pass on the exact head. This file is machine-checked by
`scripts/check-epoch-minting-checklist.py` in Integration Register;
deleting a required line turns CI red instead of silently dropping
the condition.

## Caller checklist (all required)
- [ ] Epoch comes from `mint_boot_epoch` on a named persisted counter
      file owned by that caller — never a constant, clock, random
      value, process id, or a guess after a failure.
- [ ] Mint failure sends epoch 0, which the gate refuses named
      `eye_summary_epoch_unknown`; failure never guesses an epoch.
- [ ] Counter is incremented and durably replaced (temp + fsync +
      rename) BEFORE the epoch is handed out, under the exclusive
      mint lock, so a crash or a second producer cannot reissue it.
- [ ] Epoch is non-zero, strictly increasing across producer boots,
      and never reused; overflow refuses (0) instead of wrapping.
- [ ] `seq` strictly increases within one boot and resets only with
      a greater epoch; equal epoch + equal/lower seq is replay.
- [ ] Ordering is not authenticity: epoch+seq proves order only.
      A second producer sharing an epoch can steal the baseline
      (adversarial vectors name this); authenticity is arrival work.
- [ ] Gate restart volatility is named to the consumer: a fresh gate
      reopens the replay window until epoch rollover/state persist.
- [ ] Approval is bound to an exact head: the dev-log entry names
      the caller, the head SHA, and the fixture-run evidence on
      that head; an old tick never covers a later caller or change.
- [ ] Double-producer disposition: two producers sharing one epoch
      are OUTSIDE the supported invariant — the exclusive mint lock
      is the sole protection, baseline theft is counted and named,
      and no second caller is adopted until producer identity /
      session binding exists (ordering is not authenticity).

## Fixtures (exact expected behaviour)
Minting fixtures, proven by `mint_boot_epoch_increases_and_fails_closed`
in `crates/bimo-core/src/lib.rs`:
| counter before | mint result |
| --- | --- |
| missing file (first boot) | 1 |
| 1, then 2 | 2, then 3 (strictly increasing) |
| `not-a-number` (corrupt) | 0 (refused, never a first boot) |
| `u64::MAX` (overflow) | 0 (never wraps to a reused epoch) |
| 10 with 8 concurrent mints | exactly 11..=18, no duplicates |
| missing parent directory | 0 |

Gate adversarial fixtures, proven by
`epoch_adversarial_vectors_double_producer_race_and_table_harness`
in `crates/bimo-island/src/lib.rs`: double producer on one epoch
interleaving (baseline theft named, replay refused), stale epoch,
epoch 0, future/stale/silent summaries from a huge epoch never
advancing the baseline, epoch jump, `u64::MAX` poisoning locking
the gate instance, exact refusal counters, and a deterministic
random harness (accepted epoch+seq strictly lexicographically
increasing; every refusal counted exactly once).

Execution stays disabled, shadow frozen, glass unproven. This
checklist proves ordering discipline only — not device truth, not
authenticity, not arrival.
