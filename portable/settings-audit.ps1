# Settings read-only audit (acceleration council 2026-12-20, B hardened).
# Reads current state, writes data\settings-audit.json, and diffs
# against the previous audit if one exists. Changes NOTHING: no
# setting is written here. Recipes with before/after/rollback and a
# snapshot rollback button come only after this audit is reviewed;
# safest reversible classes are applied gate-by-gate in front of
# Yassin, never unattended.
$ErrorActionPreference = "Continue"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$data = Join-Path $here "data"
New-Item -ItemType Directory -Force -Path $data | Out-Null
$out = Join-Path $data "settings-audit.json"
$prev = $null
if (Test-Path $out) { $prev = Get-Content $out -Raw }

$power = (powercfg /getactivescheme) -join " "
$battery = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue |
  Select-Object -First 1 EstimatedChargeRemaining, BatteryStatus
$display = Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue |
  Select-Object -First 1 Name, CurrentRefreshRate, CurrentHorizontalResolution, CurrentVerticalResolution
$defender = $null
try {
  $mp = Get-MpComputerStatus -ErrorAction Stop
  $defender = [ordered]@{
    antivirus_enabled = [bool]$mp.AntivirusEnabled
    realtime_enabled  = [bool]$mp.RealTimeProtectionEnabled
    signature_age_days = [int]$mp.AntivirusSignatureAge
  }
} catch { $defender = "unavailable" }

$audit = [ordered]@{
  ts_unix        = [int][double]::Parse((Get-Date -UFormat %s))
  power_scheme   = $power.Trim()
  battery        = $battery
  display        = $display
  defender       = $defender
  charge_limit   = "unknown-readonly: G-Helper owns the 80% limit, not readable here"
  execution      = "disabled"
}
$json = $audit | ConvertTo-Json -Depth 4
Set-Content -Path $out -Value $json -Encoding UTF8
Write-Host "settings audit (read-only) written: $out"
Write-Host $json
if ($prev) {
  if ($prev.Trim() -eq $json.Trim()) { Write-Host "diff vs previous audit: none" }
  else { Write-Host "diff vs previous audit: CHANGED (compare data\settings-audit.json history in ledger)" }
}
