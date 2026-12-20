# BIMO portable - start (monitor-only, execution disabled in the build)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $here "bimo-agent.exe"
if (-not (Test-Path $exe)) { throw "bimo-agent.exe missing next to start.ps1" }
$data = Join-Path $here "data"
New-Item -ItemType Directory -Force -Path $data | Out-Null
$pidFile = Join-Path $data "agent.pid"
if (Test-Path $pidFile) {
  $old = Get-Content $pidFile -ErrorAction SilentlyContinue
  $oldProc = if ($old) { Get-Process -Id $old -ErrorAction SilentlyContinue }
  if ($oldProc -and $oldProc.ProcessName -eq "bimo-agent") {
    Write-Host "already running (pid $old)"; exit 0
  }
}
$env:BIMO_DATA_DIR = $data
$p = Start-Process -FilePath $exe -ArgumentList "--log" -WorkingDirectory $here -PassThru
Set-Content -Path $pidFile -Value $p.Id
Write-Host "started pid $($p.Id) - execution disabled, monitor-only"
