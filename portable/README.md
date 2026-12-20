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
