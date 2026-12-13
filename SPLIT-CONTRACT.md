# Merge record — single public repo (2026-12-13)

**Status:** by Yassin's explicit direction, confirmed twice after an
explicit warning on 2026-12-13, contrary to the CI-split council
verdict of the same day and the repo-split law in force since
2026-11-24. His stated priority: the project continues and never
stops; future work happens in this public repo.

## What changed

- `crates/bimo-hand`, `crates/bimo-dashboard`, `crates/bimo-watchdog`,
  `scripts/` and `tools/` moved here from the private repo
  `bimo-pc-agent-private` at its HEAD `2fcb409` (tagged there
  `pre-public-merge-2026-12-13`). Only the current tree moved;
  private history stays private.
- The public-surface guard was removed in the same commit.
- Secret scan before the move: 1,255 blobs across all private
  history scanned for tokens, keys, passwords and personal data —
  clean. Secrets, keys, credentials and personal data never enter
  this repo, whatever the direction; a secret-scan workflow guards
  every push.
- Hand execution remains disabled; the shadow remains frozen.
  Council 206 conditions 1-3 are the next build, in this repo.
- The private repo is an archive/rollback snapshot until one full
  hourly cycle completes here; then it is archived read-only.
