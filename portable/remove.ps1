# BIMO portable - one-step removal: stop, then delete this whole folder.
# Guard: refuses unless the folder carries our marker and the exe.
param([switch]$Force)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not (Test-Path (Join-Path $here ".bimo-portable"))) { throw "marker .bimo-portable missing - refusing" }
if (-not (Test-Path (Join-Path $here "bimo-agent.exe"))) { throw "bimo-agent.exe missing - refusing" }
& (Join-Path $here "stop.ps1")
if (-not $Force) {
  $answer = Read-Host "Delete the whole BIMO folder $here ? (yes/no)"
  if ($answer -ne "yes") { Write-Host "cancelled"; exit 0 }
}
Set-Location $env:TEMP
Remove-Item -LiteralPath $here -Recurse -Force
Write-Host "removed $here"
