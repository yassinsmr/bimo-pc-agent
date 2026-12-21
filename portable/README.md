# BIMO portable (Monday entry form)

Honest facts, no installer exists yet:

- This folder IS the install: `bimo-agent.exe` + `start.ps1` /
  `stop.ps1` / `remove.ps1`. Nothing is written outside this folder
  (data lives in `data\`), no autostart, no service, no registry.
- The exe is **unsigned** (no code-signing certificate yet), so
  Windows SmartScreen will warn on first run. That warning is
  expected; verify `SHA256SUMS.txt` against the hash BIMO gives you
  before running. A Defender scan runs before first start, and no
  Defender exclusion is ever added.
- **Execution is disabled in the build.** The resident observes,
  records and presents island states; a clear guardian verdict
  yields `shadow_accepted_execution_disabled`, never an execution.
- Glass is unproven (Council 128 gate + Yassin's eye); the island
  renders its honest black form.
- Downloaded scripts are blocked by Windows execution policy /
  Mark of the Web (expected, not a fault). Run each script as
  `powershell -ExecutionPolicy Bypass -File .\start.ps1` — no
  permanent system change. The artifact download itself needs a
  GitHub sign-in (account yassinsmr), and the exe hash is verified
  against the value BIMO gives from the CI log, not against the
  `SHA256SUMS.txt` inside the same zip (that only detects a
  corrupted download).
- Removal is one step: `remove.ps1` stops the agent and deletes
  this whole folder. It refuses to run in a folder without the
  `.bimo-portable` marker and the exe.
- Start/stop/remove are rehearsed on a clean Windows runner in CI
  (`.github/workflows/portable-rehearsal.yml`) before Monday.

- `settings-audit.ps1` is read-only: it records power scheme,
  battery, display refresh and Defender status to
  `data\settings-audit.json` and diffs against the previous audit.
  It changes no setting. Any settings recipe (before/after/
  rollback) is applied only gate-by-gate in front of Yassin.
- The in-PC mailbox ledger (`crates/bimo-core/src/mailbox.rs`) is
  append-only and hash-chained with identities yassin/bimo/ganter;
  Ganter proposes/reviews only, only Yassin decides, a decision
  without review is recorded as an override, and the ledger
  executes nothing.

- `settings-snapshot.ps1` is read-only and records the reversible
  state (power scheme GUID, display, Defender) to
  `data\settings-snapshot.json`. `settings-rollback.ps1` is the
  rollback button: dry-run by default (changes nothing), apply
  needs `-Apply -IConfirmGate` in front of Yassin, and its only
  writable class is restoring the power scheme. Recipes with
  before/after/rollback and the day/night profile diff live in
  `settings-recipes.md`; the Monday step-by-step pack with hard
  gates and the rollback card is `monday-session.md`.
- Island boot/event states are presented with honest Arabic text
  stating execution is disabled. `mailbox_surface` in bimo-island
  maps ledger states (Idle rests, awaiting-review works,
  awaiting-Yassin alerts). The boot reader (cycle 603) reads
  only an explicitly configured machine-format ledger
  (`BIMO_MAILBOX_LEDGER`); the human-visible session ledger is
  free text and is never parsed. Unconfigured, missing or
  corrupt presents generic Resting with the named reason logged
  — never a claim that the mailbox is empty.
