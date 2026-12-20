# Settings snapshot (acceleration council 2026-12-20, B hardened).
# Read-only: records the reversible settings state to
# data\settings-snapshot.json so a later rollback has a named
# before-state. Changes NOTHING. The snapshot is the rollback
# button's ammunition; applying anything stays gate-by-gate in
# front of Yassin (settings-rollback.ps1 defaults to dry-run).
$ErrorActionPreference = "Continue"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$data = Join-Path $here "data"
New-Item -ItemType Directory -Force -Path $data | Out-Null
$out = Join-Path $data "settings-snapshot.json"

$powerRaw = (powercfg /getactivescheme) -join " "
$guid = $null
if ($powerRaw -match "([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})") {
  $guid = $Matches[1].ToLower()
}
# Record EVERY controller: on a dual-GPU laptop (iGPU + RTX) the
# first Win32_VideoController is arbitrary and may report a null or
# wrong refresh rate, which would poison the 300Hz/60Hz recipe's
# before-state. The array keeps the panel-driving controller visible.
$display = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue |
  Select-Object Name, CurrentRefreshRate, CurrentHorizontalResolution, CurrentVerticalResolution)
$defender = $null
try {
  $mp = Get-MpComputerStatus -ErrorAction Stop
  $defender = [ordered]@{
    antivirus_enabled  = [bool]$mp.AntivirusEnabled
    realtime_enabled   = [bool]$mp.RealTimeProtectionEnabled
    signature_age_days = [int]$mp.AntivirusSignatureAge
  }
} catch { $defender = "unavailable" }

$snap = [ordered]@{
  schema          = "settings-snapshot:v1"
  ts_unix         = [int][double]::Parse((Get-Date -UFormat %s))
  power_scheme_guid = $guid
  power_scheme_raw  = $powerRaw.Trim()
  display         = $display
  defender        = $defender
  charge_limit    = "unknown-readonly: G-Helper owns the 80% limit, not readable here"
  execution       = "disabled"
}
$json = $snap | ConvertTo-Json -Depth 4
Set-Content -Path $out -Value $json -Encoding UTF8
Write-Host "settings snapshot (read-only) written: $out"
Write-Host $json
if (-not $guid) { Write-Host "WARNING: power scheme GUID not parsed; rollback of power scheme unavailable from this snapshot" }
