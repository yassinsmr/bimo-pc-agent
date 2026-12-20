# BIMO portable - stop (one step, only our recorded pid)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$pidFile = Join-Path $here "data\agent.pid"
if (-not (Test-Path $pidFile)) { Write-Host "not running (no pid file)"; exit 0 }
$agentPid = Get-Content $pidFile
$proc = Get-Process -Id $agentPid -ErrorAction SilentlyContinue
if ($proc) {
  if ($proc.ProcessName -ne "bimo-agent") { throw "pid $agentPid is $($proc.ProcessName), refusing to stop it" }
  Stop-Process -Id $agentPid -Force
  $proc.WaitForExit(10000) | Out-Null
  Write-Host "stopped pid $agentPid"
} else { Write-Host "already stopped" }
Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
