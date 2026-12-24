# Run on PC interactive WHEN Yassin turns it on.
# DEFAULT: side-by-side shadow on port 8767 (v1 stays live on 8766).
# -Replace: only AFTER ten-task gate passes; stops v1 and takes 8766.
param([int]$Port=8767,[switch]$Replace)
if($Replace){$Port=8766}
# Council fix F9: stop v1 first, assert port free, assert version, ledger ONLY on success.
# Reversible: stop task, restore bimo-executor.py.bak-v1, re-register/start. Token unchanged.
$ErrorActionPreference="Stop"
$dir="$env:USERPROFILE\Documents\BIMO\executor"; New-Item -ItemType Directory -Force $dir | Out-Null
# cycle 753: a latched STOP means an operator halted execution --
# never deploy over it, never delete it; abort named, before
# stopping any running task.
if(Test-Path -LiteralPath "$dir\STOP"){ Write-Output "DEPLOY_ABORT stop_flag_present $dir\STOP (remove STOP deliberately and re-run)"; exit 1 }
# 1) verify target port free (stop v1 only in -Replace mode)
if($Replace){
  Stop-ScheduledTask -TaskName "BIMO Executor V2 Shadow" -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName "BIMO Executor V2 Shadow" -Confirm:$false -ErrorAction SilentlyContinue
  Get-NetTCPConnection -LocalPort 8767 -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
    $proc=Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
    if($proc -and $proc.ProcessName -match "python"){ Stop-Process -Id $_.OwningProcess -Force } }
  Stop-ScheduledTask -TaskName "BIMO Executor" -ErrorAction SilentlyContinue
  Get-NetTCPConnection -LocalPort 8766 -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
    $proc=Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
    if($proc -and $proc.ProcessName -match "python"){ Stop-Process -Id $_.OwningProcess -Force }
    else{ Write-Output "DEPLOY_ABORT 8766 owner is not python executor"; exit 1 } }
  Start-Sleep 2 }
if(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue){
  Write-Output "DEPLOY_ABORT port $Port still busy"; exit 1 }
# 2) backup + copy
if(Test-Path "$dir\bimo-executor.py"){ Copy-Item "$dir\bimo-executor.py" "$dir\bimo-executor.py.bak-v1" -Force }
Copy-Item "$PSScriptRoot\bimo-executor-v2.py" "$dir\bimo-executor-v2.py" -Force
Copy-Item "$PSScriptRoot\test-executor-v2.py" "$dir\test-executor-v2.py" -Force
# 3) register task with stderr log (pythonw hides tracebacks otherwise)
$py="$env:USERPROFILE\Documents\BIMO\venv-pywinauto\Scripts\pythonw.exe"; if(!(Test-Path $py)){$py="pythonw.exe"}
$env:BIMO_EXECUTOR_PORT="$Port"
$action=New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c set BIMO_EXECUTOR_PORT=$Port&& `"$py`" `"$dir\bimo-executor-v2.py`" >> `"$dir\executor-stderr.log`" 2>&1"
$trigger=New-ScheduledTaskTrigger -AtLogOn
$principal=New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
$settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $(if($Replace){"BIMO Executor"}else{"BIMO Executor V2 Shadow"}) -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $(if($Replace){"BIMO Executor"}else{"BIMO Executor V2 Shadow"})
# 4) health loop asserting version 2.1.0 (never trust a bare OK: v1 could be serving)
for($i=0;$i -lt 15 -and -not (Test-Path "$dir\token.txt");$i++){ Start-Sleep 1 }
$tok=(Get-Content "$dir\token.txt" -Raw).Trim()
icacls "$dir\token.txt" /inheritance:r /grant:r "$env:USERNAME:(R,W)" | Out-Null
$ok=$false
for($i=0;$i -lt 15;$i++){
  Start-Sleep 1
  try{ $h=Invoke-RestMethod http://127.0.0.1:$Port/ -Headers @{Authorization="Bearer $tok"} -TimeoutSec 3
       if($h.version -eq "2.1.0" -and $h.bind -eq "127.0.0.1"){ $ok=$true; break } }catch{} }
if(-not $ok){ Write-Output "EXECUTOR_V2_NOT_READY (ledger NOT written; check task + port owner)"; exit 1 }
# 5) wrong token must refuse; dry-run must validate
try{ Invoke-RestMethod http://127.0.0.1:$Port/ -Headers @{Authorization="Bearer wrong"} -TimeoutSec 3 | Out-Null
     Write-Output "DEPLOY_ABORT wrong token accepted"; exit 1 }catch{ if($_.Exception.Response.StatusCode.value__ -ne 401){ throw } }
$body='{"plan_id":"deploy-dryrun","dry_run":true,"steps":[{"verb":"snapshot_text"}]}'
$d=Invoke-RestMethod http://127.0.0.1:$Port/ -Method Post -Body $body -ContentType "application/json" -Headers @{Authorization="Bearer $tok"} -TimeoutSec 5
if(-not $d.ok){ Write-Output "DEPLOY_ABORT dry-run failed"; exit 1 }
# real probe: executor must actually see the foreground window (pywinauto alive)
$body='{"steps":[{"verb":"snapshot_text"}]}'
$d=Invoke-RestMethod http://127.0.0.1:$Port/ -Method Post -Body $body -ContentType "application/json" -Headers @{Authorization="Bearer $tok"} -TimeoutSec 15
if(-not $d.ok){ Write-Output "DEPLOY_ABORT snapshot probe failed (blind executor)"; exit 1 }
Add-Content "$env:USERPROFILE\Documents\BIMO\ledger.md" "$(Get-Date -Format s) BIMO executor v2.1 deployed+verified 127.0.0.1:$Port (shadow=$(-not $Replace)) version assert ok, wrong-token 401, dry-run ok, v1 backed up, reversible"
Write-Output "EXECUTOR_V2_OK version=2.1.0 bind=127.0.0.1"
