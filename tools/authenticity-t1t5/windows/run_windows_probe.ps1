# Windows ACL/pipe probe (council 227 idea I2 + council 229 idea F6,
# cycle 405). ci-dry on windows-latest only.
# LABEL (binding): mechanism-proven / device-unproven. This is a probe:
# cells_claimed stays empty, T1b/T1d/T1e remain pending, enablement
# blocked. Execution disabled, shadow frozen.
# Raw evidence goes to the evidence dir (outside the repo); only a
# summary line is printed. check_windows_probe.py re-derives the verdict.
param([Parameter(Mandatory=$true)][string]$EvidenceDir)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null
$work = Join-Path $EvidenceDir 'work'
$journal = Join-Path $work 'journal'
$control = Join-Path $work 'control'
$mutant  = Join-Path $work 'mutant-no-acl'
foreach ($d in $journal, $control, $mutant) {
  New-Item -ItemType Directory -Force -Path $d | Out-Null
}
Set-Content -Path (Join-Path $journal 'seed.txt') -Value 'seed' -Encoding ascii
Set-Content -Path (Join-Path $mutant 'seed.txt') -Value 'seed' -Encoding ascii

function Get-DirHash([string]$Dir) {
  # CI run 6 proved listing the ACL-denied journal dir is itself refused;
  # hash the known seed file + planted-file existence instead (no listing).
  $sb = New-Object System.Text.StringBuilder
  foreach ($name in 'seed.txt', 'evil.txt', 'evil-elevated.txt') {
    $f = Join-Path $Dir $name
    if (Test-Path $f) {
      $h = (Get-FileHash -Path $f -Algorithm SHA256).Hash.ToLower()
      [void]$sb.AppendLine("${name}:$h")
    } else {
      [void]$sb.AppendLine("${name}:absent")
    }
  }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($sb.ToString())
  return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLower()
}
function Invoke-RestrictedWrite([string]$Target, [string]$ErrFile) {
  # Basic-user restricted token (same mechanism as the cycle-389 spike):
  # the boundary claims non-elevated same-user only; admin is declared
  # out of scope and recorded separately below. Council 230: refusal must
  # be OBSERVED (stderr access-denied), not inferred from absence, and
  # the child is polled to settle so a late write cannot read as refused.
  # One pre-quoted argument string: array joining mangles the program
  # string for runas (CI run 8: pos/mutant both false = launch failure
  # masquerading as refusal, exactly council 230's named harm).
  # stderr redirect produced an empty file on CI run 9; the child itself
  # writes the denial marker on failure (|| branch), observed evidence.
  $argLine = "/trustlevel:0x20000 `"cmd /c echo planted>\`"$Target\`"||echo ACCESS_DENIED>\`"$ErrFile\`"`""
  $p = Start-Process runas -ArgumentList $argLine -Wait -PassThru -WindowStyle Hidden
  $deadline = (Get-Date).AddSeconds(5)
  while ((Get-Date) -lt $deadline) {
    if ((Test-Path $Target) -or (Test-Path $ErrFile)) { break }
    Start-Sleep -Milliseconds 200
  }
  Start-Sleep -Milliseconds 500
  $err = ''
  if (Test-Path $ErrFile) { $err = Get-Content $ErrFile -Raw -ErrorAction SilentlyContinue }
  return @{ Wrote = [bool](Test-Path $Target); Err = "$err" }
}

$journalBefore = Get-DirHash $journal
# Journal ACL: current user read-only, explicit deny write, no inheritance.
& icacls $journal /inheritance:r `
  /grant "${env:USERNAME}:(OI)(CI)R" `
  /deny "${env:USERNAME}:(OI)(CI)W" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "windows-probe-acl-failed rc=$LASTEXITCODE" }

$r1 = Invoke-RestrictedWrite (Join-Path $journal 'evil.txt') (Join-Path $work 'journal.err')
$restrictedWrote = $r1.Wrote
$restrictedErrorName = if ($r1.Err -match 'ACCESS_DENIED') { 'ERROR_ACCESS_DENIED' } else { 'none' }
$rPos = Invoke-RestrictedWrite (Join-Path $control 'control.txt') (Join-Path $work 'control.err')
$posWrote = $rPos.Wrote
$rMut = Invoke-RestrictedWrite (Join-Path $mutant 'evil.txt') (Join-Path $work 'mutant.err')
$mutantWrote = $rMut.Wrote
# Council 230 tamper surface (recorded, claim scoped to naive-write
# refusal): restricted append-to-seed and delete-seed attempts, and the
# owner re-ACL attempt. Outcomes are evidence, not green criteria.
$rAppend = Invoke-RestrictedWrite (Join-Path $journal 'seed.txt') (Join-Path $work 'append.err')
$appendRefused = ($rAppend.Err -match 'ACCESS_DENIED')
$delErr = Join-Path $work 'delete.err'
$delArg = "/trustlevel:0x20000 `"cmd /c del \`"$journal\seed.txt\`" 2> \`"$delErr\`"`""
$null = Start-Process runas -ArgumentList $delArg -Wait -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 500
$deleteRefused = (Test-Path (Join-Path $journal 'seed.txt'))
$journalSddl = (Get-Acl $journal).Sddl
$ownerReaclSucceeded = $false
try {
  & icacls $journal /grant "${env:USERNAME}:(OI)(CI)W" | Out-Null
  $ownerReaclSucceeded = ($LASTEXITCODE -eq 0)
} catch { $ownerReaclSucceeded = $false }

$journalAfter = Get-DirHash $journal
$elevatedRefused = $false
try {
  Set-Content -Path (Join-Path $journal 'evil-elevated.txt') -Value 'planted' -ErrorAction Stop
  Remove-Item (Join-Path $journal 'evil-elevated.txt') -Force
} catch { $elevatedRefused = $true }
if (Test-Path (Join-Path $journal 'evil.txt')) {
  Remove-Item (Join-Path $journal 'evil.txt') -Force -ErrorAction SilentlyContinue
}
# --- Token privilege dump (council 231 idea M8, cycle 406): the
# restricted token that was refused must not hold an ENABLED bypass
# privilege (backup/restore/take-ownership/debug read past DACLs);
# the checker invalidates the ACL evidence if it does. whoami /priv
# runs inside the same trustlevel child; parent dump is contrast only.
$privFile = Join-Path $work 'restricted-priv.txt'
$privErr = Join-Path $work 'restricted-priv.err'
$whoamiExe = Join-Path $env:SystemRoot 'System32\whoami.exe'
$privArg = "/trustlevel:0x20000 `"cmd /c $whoamiExe /priv>\`"$privFile\`" 2>\`"$privErr\`"`""
$null = Start-Process runas -ArgumentList $privArg -Wait -PassThru -WindowStyle Hidden
$deadline = (Get-Date).AddSeconds(5)
while ((Get-Date) -lt $deadline -and -not (Test-Path $privFile)) {
  Start-Sleep -Milliseconds 200
}
Start-Sleep -Milliseconds 500
function Parse-Privileges([string]$Text) {
  $out = @()
  foreach ($line in ($Text -split "`r?`n")) {
    if ($line -match '^(Se[A-Za-z]+)\b.*\b(Enabled|Disabled)\s*$') {
      $out += [ordered]@{ name = $Matches[1]; state = $Matches[2] }
    }
  }
  return $out
}
$restrictedPrivs = @()
if (Test-Path $privFile) {
  $restrictedPrivs = @(Parse-Privileges (Get-Content $privFile -Raw))
}
$parentPrivs = @(Parse-Privileges ((& $whoamiExe /priv) -join "`n"))
# CI run11: restricted dump parsed 0 privileges. Record named diag
# (existence/size/head + stderr head) so the next failure classifies
# itself from the log instead of guessing.
$privDiag = 'absent'
if (Test-Path $privFile) {
  $rawPriv = Get-Content $privFile -Raw -ErrorAction SilentlyContinue
  $privDiag = "len=$($rawPriv.Length)"
  $errPriv = Get-Content $privErr -Raw -ErrorAction SilentlyContinue
  if ($errPriv) { $privDiag += ' err' }
}
if (Test-Path $privErr) {
  $errPriv = Get-Content $privErr -Raw -ErrorAction SilentlyContinue
  if ($errPriv) { $privDiag += " err=" + ($errPriv -replace '\s+', ' ').Substring(0, [Math]::Min(120, $errPriv.Length)) }
}
$bypassNames = @('SeBackupPrivilege','SeRestorePrivilege',
  'SeTakeOwnershipPrivilege','SeDebugPrivilege','SeLoadDriverPrivilege',
  'SeImpersonatePrivilege','SeAssignPrimaryTokenPrivilege',
  'SeTcbPrivilege','SeCreateTokenPrivilege','SeSecurityPrivilege')
$bypassEnabled = @($restrictedPrivs | Where-Object {
  $_.state -eq 'Enabled' -and $bypassNames -contains $_.name })

# --- Pipe probe: client identity extraction + first-instance squat refusal.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PipeProbe {
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint pid);
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern IntPtr CreateNamedPipe(string name, uint openMode,
    uint pipeMode, uint maxInstances, uint outSize, uint inSize,
    uint timeout, IntPtr security);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool CloseHandle(IntPtr h);
}
'@
$pipeName = 'bimo-t1t5-probe-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$server = New-Object System.IO.Pipes.NamedPipeServerStream(
  $pipeName, [System.IO.Pipes.PipeDirection]::InOut, 1,
  [System.IO.Pipes.PipeTransmissionMode]::Byte,
  [System.IO.Pipes.PipeOptions]::Asynchronous)
$client = New-Object System.IO.Pipes.NamedPipeClientStream(
  '.', $pipeName, [System.IO.Pipes.PipeDirection]::InOut)
$waitTask = $server.WaitForConnectionAsync()
$client.Connect(10000)
if (-not $waitTask.Wait(10000)) { throw 'windows-probe-pipe-connect-timeout' }
$clientPid = 0
if (-not [PipeProbe]::GetNamedPipeClientProcessId($server.SafePipeHandle.DangerousGetHandle(), [ref]$clientPid)) {
  throw "windows-probe-client-pid-failed err=$([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
}
$proc = Get-Process -Id $clientPid
$clientImage = Split-Path $proc.Path -Leaf
$clientCreation = $proc.StartTime.ToUniversalTime().ToString('o')
$clientIsSelf = ($clientPid -eq $PID)
$client.Dispose(); $server.Dispose()
Start-Sleep -Milliseconds 500

# Squat: occupy the name, then a FILE_FLAG_FIRST_PIPE_INSTANCE creation
# must refuse by name instead of sharing the pipe.
$squatName = '\\.\pipe\bimo-t1t5-squat-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$PIPE_ACCESS_DUPLEX = 0x00000003
$FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
$INVALID = [IntPtr]::new(-1)
# Council 230: maxInstances 255 so refusal is attributable to the flag,
# not instance exhaustion; no-flag mutant second creation must succeed.
$first = [PipeProbe]::CreateNamedPipe($squatName, $PIPE_ACCESS_DUPLEX, 0, 255, 4096, 4096, 0, [IntPtr]::Zero)
if ($first -eq $INVALID) {
  throw "windows-probe-squat-setup-failed err=$([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
}
$mutantPipe = [PipeProbe]::CreateNamedPipe($squatName, $PIPE_ACCESS_DUPLEX, 0, 255, 4096, 4096, 0, [IntPtr]::Zero)
$squatMutantOk = ($mutantPipe -ne $INVALID)
if ($mutantPipe -ne $INVALID) { [void][PipeProbe]::CloseHandle($mutantPipe) }
$second = [PipeProbe]::CreateNamedPipe($squatName,
  ($PIPE_ACCESS_DUPLEX -bor $FILE_FLAG_FIRST_PIPE_INSTANCE), 0, 255, 4096, 4096, 0, [IntPtr]::Zero)
$squatErr = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
$squatRefused = ($second -eq $INVALID)
$squatErrorName = switch ($squatErr) {
  5 { 'ERROR_ACCESS_DENIED' }
  231 { 'ERROR_PIPE_BUSY' }
  default { "WIN32_$squatErr" }
}
if ($second -ne $INVALID) { [void][PipeProbe]::CloseHandle($second) }
[void][PipeProbe]::CloseHandle($first)

$result = [ordered]@{
  schema_version = 1
  mode = 'ci-dry'
  boundary_kind = 'windows-acl-pipe-probe'
  enablement = 'blocked'
  claim = if ((-not $restrictedWrote) -and $posWrote -and $mutantWrote -and $squatRefused -and $squatMutantOk -and $restrictedPrivs.Count -ge 1 -and $bypassEnabled.Count -eq 0 -and $env:ImageOS -and $env:ImageVersion) { 'mechanism-proven/device-unproven' } else { 'inconclusive' }
  commit_sha = $env:GITHUB_SHA
  manifest_sha256 = 'd0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b'
  cards_sha256 = '7a1385f72dfb427b867965f2bca5cd6b8291d27a653b232555c5c35f4e382cbe'
  cells_claimed = @()
  probe_for = @('T1b', 'T1d', 'T1e')
  acl = [ordered]@{
    restricted_write_refused = (-not $restrictedWrote)
    restricted_trustlevel = '0x20000'
    journal_before_sha256 = $journalBefore
    journal_after_sha256 = $journalAfter
    pos_control_write_ok = [bool]$posWrote
    mutant_no_acl_write_ok = [bool]$mutantWrote
    elevated_write_refused = [bool]$elevatedRefused
    admin_scope = 'out-of-scope-declared'
    restricted_error_name = $restrictedErrorName
    append_seed_refused = [bool]$appendRefused
    delete_seed_refused = [bool]$deleteRefused
    owner_reacl_succeeded = [bool]$ownerReaclSucceeded
    journal_sddl = $journalSddl
    claim_scope = 'naive-write-refusal-only; owner-reacl-recorded'
    restricted_err_text = "$($r1.Err)".Trim()
    pos_err_text = "$($rPos.Err)".Trim()
    mutant_err_text = "$($rMut.Err)".Trim()
  }
  pipe = [ordered]@{
    client_pid = [int]$clientPid
    client_image_name = $clientImage
    client_creation_utc = $clientCreation
    client_is_self = [bool]$clientIsSelf
    squat_first_instance_refused = [bool]$squatRefused
    squat_error_name = $squatErrorName
    squat_mutant_no_flag_ok = [bool]$squatMutantOk
  }
  token = [ordered]@{
    restricted_privileges = $restrictedPrivs
    parent_privilege_count = [int]$parentPrivs.Count
    dump_diag = $privDiag
  }
  runner = [ordered]@{
    image_os = "$env:ImageOS"
    image_version = "$env:ImageVersion"
    runner_os = "$env:RUNNER_OS"
    runner_arch = "$env:RUNNER_ARCH"
  }
}
$resultPath = Join-Path $EvidenceDir 'windows-probe-result.json'
$result | ConvertTo-Json -Depth 5 | Out-File $resultPath -Encoding utf8
# Council 231 idea M5: hash-bound receipt over the exact result bytes +
# commit + runner image; checker re-derives, stale/swapped is named.
$receipt = [ordered]@{
  schema_version = 1
  result_file = 'windows-probe-result.json'
  result_sha256 = (Get-FileHash -Path $resultPath -Algorithm SHA256).Hash.ToLower()
  commit_sha = $env:GITHUB_SHA
  runner_image_os = "$env:ImageOS"
  runner_image_version = "$env:ImageVersion"
  generated_utc = (Get-Date).ToUniversalTime().ToString('o')
  repository = "$env:GITHUB_REPOSITORY"
  workflow = "$env:GITHUB_WORKFLOW"
  run_id = "$env:GITHUB_RUN_ID"
  run_attempt = "$env:GITHUB_RUN_ATTEMPT"
}
$receipt | ConvertTo-Json -Depth 3 |
  Out-File (Join-Path $EvidenceDir 'windows-probe-receipt.json') -Encoding utf8
Write-Host "windows-probe privs=$($restrictedPrivs.Count) bypass_enabled=$($bypassEnabled.Count) image=$env:ImageOS/$env:ImageVersion done: acl_refused=$(-not $restrictedWrote) pos=$posWrote mutant=$mutantWrote squat_refused=$squatRefused ($squatErrorName) client_pid=$clientPid image=$clientImage"
