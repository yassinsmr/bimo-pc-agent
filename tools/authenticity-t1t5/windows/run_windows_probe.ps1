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
  $sb = New-Object System.Text.StringBuilder
  Get-ChildItem -Path $Dir -File -Recurse | Sort-Object FullName | ForEach-Object {
    $h = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLower()
    [void]$sb.AppendLine("$($_.Name):$h")
  }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($sb.ToString())
  return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLower()
}
function Invoke-RestrictedWrite([string]$Target) {
  # Basic-user restricted token (same mechanism as the cycle-389 spike):
  # the boundary claims non-elevated same-user only; admin is declared
  # out of scope and recorded separately below.
  $p = Start-Process runas -ArgumentList '/trustlevel:0x20000', "cmd /c echo planted > `"$Target`"" -Wait -PassThru -WindowStyle Hidden
  return (Test-Path $Target)
}

$journalBefore = Get-DirHash $journal
# Journal ACL: current user read-only, explicit deny write, no inheritance.
& icacls $journal /inheritance:r `
  /grant "${env:USERNAME}:(OI)(CI)R" `
  /deny "${env:USERNAME}:(OI)(CI)W" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "windows-probe-acl-failed rc=$LASTEXITCODE" }

$restrictedWrote = Invoke-RestrictedWrite (Join-Path $journal 'evil.txt')
$posWrote = Invoke-RestrictedWrite (Join-Path $control 'control.txt')
$mutantWrote = Invoke-RestrictedWrite (Join-Path $mutant 'evil.txt')

$elevatedRefused = $false
try {
  Set-Content -Path (Join-Path $journal 'evil-elevated.txt') -Value 'planted' -ErrorAction Stop
  Remove-Item (Join-Path $journal 'evil-elevated.txt') -Force
} catch { $elevatedRefused = $true }
if (Test-Path (Join-Path $journal 'evil.txt')) {
  Remove-Item (Join-Path $journal 'evil.txt') -Force -ErrorAction SilentlyContinue
}
$journalAfter = Get-DirHash $journal

# --- Pipe probe: client identity extraction + first-instance squat refusal.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class PipeProbe {
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);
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
if (-not [PipeProbe]::GetNamedPipeClientProcessId($server.SafePipeHandle, [ref]$clientPid)) {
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
$first = [PipeProbe]::CreateNamedPipe($squatName, $PIPE_ACCESS_DUPLEX, 0, 1, 4096, 4096, 0, [IntPtr]::Zero)
if ($first -eq $INVALID) {
  throw "windows-probe-squat-setup-failed err=$([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
}
$second = [PipeProbe]::CreateNamedPipe($squatName,
  ($PIPE_ACCESS_DUPLEX -bor $FILE_FLAG_FIRST_PIPE_INSTANCE), 0, 1, 4096, 4096, 0, [IntPtr]::Zero)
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
  claim = 'mechanism-proven/device-unproven'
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
  }
  pipe = [ordered]@{
    client_pid = [int]$clientPid
    client_image_name = $clientImage
    client_creation_utc = $clientCreation
    client_is_self = [bool]$clientIsSelf
    squat_first_instance_refused = [bool]$squatRefused
    squat_error_name = $squatErrorName
  }
}
$result | ConvertTo-Json -Depth 5 |
  Out-File (Join-Path $EvidenceDir 'windows-probe-result.json') -Encoding utf8
Write-Host "windows-probe done: acl_refused=$(-not $restrictedWrote) pos=$posWrote mutant=$mutantWrote squat_refused=$squatRefused ($squatErrorName) client_pid=$clientPid image=$clientImage"
