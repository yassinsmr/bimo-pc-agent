# Settings rollback button (acceleration council 2026-12-20).
# DEFAULT IS DRY-RUN: prints exactly what would change and
# changes NOTHING. Applying requires BOTH -Apply and
# -IConfirmGate (the gate-by-gate confirmation in front of
# Yassin); unattended apply is refused by construction.
# Scope is deliberately the safest reversible class only:
# restoring the active power scheme from the snapshot.
# Display refresh / charge limit / Defender are NEVER written
# here: refresh is a manual recipe, G-Helper owns charge limit,
# Defender exclusions are forbidden outright.
param(
  [switch]$Apply,
  [switch]$IConfirmGate,
  [string]$Snapshot = ""
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Snapshot) { $Snapshot = Join-Path $here "data\settings-snapshot.json" }
if (-not (Test-Path $Snapshot)) { throw "snapshot missing: $Snapshot (run settings-snapshot.ps1 first)" }
$snap = Get-Content $Snapshot -Raw | ConvertFrom-Json
if ($snap.schema -ne "settings-snapshot:v1") { throw "unknown snapshot schema: $($snap.schema)" }
if (-not $snap.power_scheme_guid) { throw "snapshot has no power scheme GUID; nothing safe to roll back" }

$currentRaw = (powercfg /getactivescheme) -join " "
$currentGuid = $null
if ($currentRaw -match "([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})") {
  $currentGuid = $Matches[1].ToLower()
}
Write-Host "snapshot power scheme: $($snap.power_scheme_guid)"
Write-Host "current  power scheme: $currentGuid"
# Refusal FIRST (cycle 546 fix): unattended apply is refused even
# when already at snapshot state. The rehearsal on 5af011a failed
# because the already-at check returned before this refusal, so
# -Apply without the gate looked accepted. Also return, never
# exit: exit kills a host that called this script with &.
if ($Apply -and -not $IConfirmGate) {
  throw "refused: -Apply without -IConfirmGate. Rollback is gate-by-gate in front of Yassin, never unattended."
}
if ($currentGuid -eq $snap.power_scheme_guid) {
  Write-Host "already at snapshot state; nothing to roll back"
  return
}
if (-not $Apply) {
  Write-Host "DRY-RUN: would run: powercfg /setactive $($snap.power_scheme_guid)"
  Write-Host "DRY-RUN: no setting was changed. Apply needs -Apply -IConfirmGate in front of Yassin."
  return
}
powercfg /setactive $snap.power_scheme_guid
if ($LASTEXITCODE -ne 0) { throw "powercfg /setactive failed with exit $LASTEXITCODE" }
$afterRaw = (powercfg /getactivescheme) -join " "
Write-Host "rolled back. active scheme now: $($afterRaw.Trim())"
