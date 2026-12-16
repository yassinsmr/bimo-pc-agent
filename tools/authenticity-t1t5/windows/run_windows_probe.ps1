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
# Council 240: per-run HMAC key (never recorded) + parent nonce bound
# into every fingerprint/evidence record against replay.
$rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
$nonceBytes = New-Object byte[] 16; $rng.GetBytes($nonceBytes)
$runNonce = ([BitConverter]::ToString($nonceBytes)).Replace('-','').ToLower()
$keyBytes = New-Object byte[] 32; $rng.GetBytes($keyBytes)
$hmacKey = ([BitConverter]::ToString($keyBytes)).Replace('-','').ToLower()
# Council 261 M6: guaranteed cleanup on ANY throw. Before this, a
# throw (e.g. CI T1-T5 #53) left the per-run key alive and deny ACLs
# + seed locked on disk. trap runs cleanup then rethrows (break);
# the success path cleans the work tree explicitly before the
# result is built and records cleanup_performed for the checker.
$script:cleanupDone = $false
function Invoke-WorkCleanup {
  if ($script:cleanupDone) { return $true }
  try {
    & icacls $work /remove:d $env:USERNAME /T /C 2>$null | Out-Null
    & icacls $work /grant "${env:USERNAME}:(OI)(CI)F" /T /C 2>$null | Out-Null
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
  } catch { }
  $script:cleanupDone = -not (Test-Path $work)
  return $script:cleanupDone
}
trap {
  try { [Array]::Clear($keyBytes, 0, $keyBytes.Length) } catch { }
  $script:hmacKey = $null
  [void](Invoke-WorkCleanup)
  break
}
function Get-SddlRedacted([string]$Dir) {
  return ((Get-Acl $Dir).Sddl -replace 'S-1-5-21-[0-9-]+', 'S-1-5-21-REDACTED')
}
function Get-OwnerKind([string]$Dir) {
  $o = (Get-Acl $Dir).Owner
  if ($o -like "*\$env:USERNAME") { return 'current-user' }
  if ($o -like '*\Administrators') { return 'administrators' }
  return 'other'
}
function Get-SeedHash([string]$Path) {
  # Council 242-1: content fingerprint via read-only byte read
  # (Get-FileHash was refused under deny-write, CI run26).
  try {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLower()
  } catch { return '' }
}

# Council 301 I2: Windows file identity (volume serial + file index)
# + creation time, hashed before it enters evidence (raw volume
# serial is a machine fingerprint, council 234 privacy rule).
# Hash equality pre-lock vs post-delete-attempt proves the SAME
# file object survived, which content hash alone cannot (a
# delete+recreate with identical bytes would pass content).
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class BimoFileId {
  [StructLayout(LayoutKind.Sequential)]
  public struct FILETIME { public uint dwLowDateTime; public uint dwHighDateTime; }
  [StructLayout(LayoutKind.Sequential)]
  public struct BY_HANDLE_FILE_INFORMATION {
    public uint dwFileAttributes;
    public FILETIME ftCreationTime;
    public FILETIME ftLastAccessTime;
    public FILETIME ftLastWriteTime;
    public uint dwVolumeSerialNumber;
    public uint nFileSizeHigh;
    public uint nFileSizeLow;
    public uint nNumberOfLinks;
    public uint nFileIndexHigh;
    public uint nFileIndexLow;
  }
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool GetFileInformationByHandle(
    IntPtr hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);
}
"@
function Get-SeedIdentityHash([System.IO.FileStream]$Stream) {
  try {
    $info = New-Object BimoFileId+BY_HANDLE_FILE_INFORMATION
    $ok = [BimoFileId]::GetFileInformationByHandle(
      $Stream.SafeFileHandle.DangerousGetHandle(), [ref]$info)
    if (-not $ok) { return '' }
    $creation = ([int64]$info.ftCreationTime.dwHighDateTime -shl 32) -bor
      [int64]$info.ftCreationTime.dwLowDateTime
    $raw = "{0}|{1}|{2}|{3}" -f $info.dwVolumeSerialNumber,
      $info.nFileIndexHigh, $info.nFileIndexLow, $creation
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($raw)
    return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLower()
  } catch { return '' }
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
      # Get-FileHash is refused under deny-write (CI T1-T5 #53, line 53
      # after the seed deny was restored); byte-read hash instead, and
      # an unreadable file hashes as a named marker so before/after
      # still differ honestly.
      $h = Get-SeedHash $f
      if (-not $h) { $h = 'unreadable' }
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

$seedHashBeforeLock = Get-SeedHash (Join-Path $journal 'seed.txt')
$seedIdentityBeforeLock = ''
try {
  $preStream = [System.IO.FileStream]::new(
    (Join-Path $journal 'seed.txt'),
    [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
    [System.IO.FileShare]::ReadWrite)
  try { $seedIdentityBeforeLock = Get-SeedIdentityHash $preStream }
  finally { $preStream.Dispose() }
} catch { $seedIdentityBeforeLock = '' }
$journalBefore = Get-DirHash $journal
# Journal ACL: current user read-only, explicit deny write, no inheritance.
# Deny write bits only, NOT icacls W: W adds SYNCHRONIZE (0x100116)
# which children inherit, making the seed unreadable (CI T1-T5 #69
# raw seed_sddl_final: explicit DCLCRPCR clean, inherited 0x100116).
& icacls $journal /inheritance:r `
  /grant "${env:USERNAME}:(OI)(CI)R" `
  /deny "${env:USERNAME}:(OI)(CI)(WD,AD,WEA,WA)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "windows-probe-acl-failed rc=$LASTEXITCODE" }

$sddlInitial = Get-SddlRedacted $journal
$ownerInitial = Get-OwnerKind $journal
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
# Council 301 I1 negative control: the SAME restricted principal
# and mechanism must DELETE an unlocked control seed. Without it,
# a delete refusal could be harness/sharing, not the ACL.
# Council 328: isolate the ACL variable - control dir mirrors the
# journal grant (R) with the same write bits ALLOWED instead of
# denied plus DE (delete) allowed - the journal seed has no DE
# grant at all (CI T1-T5 #133: control-delete failed without it).
# Same parent/volume, identical seed content.
& icacls $control /inheritance:r `
  /grant "${env:USERNAME}:(OI)(CI)(R,WD,AD,WEA,WA,DE)" | Out-Null
Set-Content -Path (Join-Path $control 'control-seed.txt') -Value 'seed' -Encoding ascii
$ctlDelErr = Join-Path $work 'control-delete.err'
$ctlDelArg = "/trustlevel:0x20000 `"cmd /c del \`"$control\control-seed.txt\`" 2> \`"$ctlDelErr\`"`""
$null = Start-Process runas -ArgumentList $ctlDelArg -Wait -PassThru -WindowStyle Hidden
# Council 328: bounded polling, not a fixed sleep.
$ctlDeadline = (Get-Date).AddSeconds(5)
while ((Get-Date) -lt $ctlDeadline) {
  if (-not (Test-Path (Join-Path $control 'control-seed.txt'))) { break }
  Start-Sleep -Milliseconds 200
}
$controlDeleteSucceeded = (-not (Test-Path (Join-Path $control 'control-seed.txt')))
# Council 269 live-access probe: after the lock and the restricted
# delete attempt, a SYNCHRONOUS read open of the seed must succeed
# (SYNCHRONIZE not denied) and the bytes must hash to the pre-lock
# fingerprint; delete counts refused only if the seed survives
# byte-identical, not merely present.
$seedSyncReadOk = $false; $seedHashAfterDelete = ''; $seedIdentityAfterDelete = ''
try {
  $seedStream = [System.IO.FileStream]::new(
    (Join-Path $journal 'seed.txt'),
    [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
    [System.IO.FileShare]::ReadWrite)
  try {
    $seedIdentityAfterDelete = Get-SeedIdentityHash $seedStream
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
      $seedHashAfterDelete = ([System.BitConverter]::ToString(
        $sha.ComputeHash($seedStream))).Replace('-', '').ToLower()
    } finally { $sha.Dispose() }
  } finally { $seedStream.Dispose() }
  $seedSyncReadOk = ($seedHashAfterDelete -eq $seedHashBeforeLock)
} catch { $seedSyncReadOk = $false }
$deleteRefused = ((Test-Path (Join-Path $journal 'seed.txt')) -and $seedSyncReadOk)
# Council 328: structured identity failure reason, not just empty hash.
$seedIdentityStatus = if ($seedIdentityBeforeLock -and $seedIdentityAfterDelete) { 'ok' }
  elseif (-not $seedIdentityBeforeLock) { 'failed-before-lock' }
  else { 'failed-after-delete' }
# Council 234: raw account SIDs never enter evidence, SDDL included.
$journalSddl = Get-SddlRedacted $journal
$ownerReaclSucceeded = $false
try {
  & icacls $journal /grant "${env:USERNAME}:(OI)(CI)W" | Out-Null
  $ownerReaclSucceeded = ($LASTEXITCODE -eq 0)
} catch { $ownerReaclSucceeded = $false }

$sddlAfterOwnerReacl = Get-SddlRedacted $journal
$aclDriftDetected = ($sddlAfterOwnerReacl -ne $sddlInitial)
# Council 242-1 negative: owner removes the deny ACE, writes the
# SAME LENGTH with different bytes; the content hash must detect
# what length cannot. Original bytes restored byte-exact after.
$seedTamperDetected = $false; $seedLengthUnchanged = $false
$seedRestoredHash = ''
try {
  & icacls $journal /remove:d $env:USERNAME | Out-Null
  $seedPath = Join-Path $journal 'seed.txt'
  # Deny ACE inherited by seed.txt may survive the directory
  # removal; remove it on the file itself too (cycle 421 CI).
  & icacls $seedPath /remove:d $env:USERNAME | Out-Null
  & icacls $seedPath /grant "${env:USERNAME}:W" | Out-Null
  $origBytes = [System.IO.File]::ReadAllBytes($seedPath)
  $tamperBytes = [byte[]]$origBytes.Clone()
  $tamperBytes[0] = $tamperBytes[0] -bxor 0x20
  [System.IO.File]::WriteAllBytes($seedPath, $tamperBytes)
  $seedLengthUnchanged = ((Get-Item $seedPath).Length -eq $origBytes.Length)
  $seedTamperDetected = ((Get-SeedHash $seedPath) -ne $seedHashBeforeLock)
  [System.IO.File]::WriteAllBytes($seedPath, $origBytes)
  $seedRestoredHash = Get-SeedHash $seedPath
  # Restore the deny on the file itself: the explicit W grant
  # above must not survive into the bound-child attempt
  # (bound-tamper-seed-broken, CI T1-T5 #50).
  & icacls $seedPath /remove:g $env:USERNAME | Out-Null
  # Deny write-data rights only, NOT icacls W: W also denies
  # SYNCHRONIZE (SDDL D;;0x100116, CI T1-T5 #56 diag), which blocks
  # every synchronous open incl. read, so the restored seed was
  # unreadable and journal-hash mismatched despite the R grant.
  & icacls $seedPath /deny "${env:USERNAME}:(WD,AD,WEA,WA)" | Out-Null
  # /remove:g also strips the inherited read grant; re-grant read
  # only, mirroring the journal ACL (R + deny write).
  & icacls $seedPath /grant "${env:USERNAME}:R" | Out-Null
} catch {}
$journalAfter = Get-DirHash $journal
# Diag (CI T1-T5 #55 journal-hash): component states only, no content.
Write-Host ("journal-hash diag before={0} after={1} seed_readable={2} evil={3} elevated={4} seed_sddl={5}" -f `
  $journalBefore.Substring(0,8), $journalAfter.Substring(0,8), `
  [bool](Get-SeedHash (Join-Path $journal 'seed.txt')), `
  (Test-Path (Join-Path $journal 'evil.txt')), `
  (Test-Path (Join-Path $journal 'evil-elevated.txt')), `
  (Get-SddlRedacted (Join-Path $journal 'seed.txt')))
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
$bypassNames = @('SeBackupPrivilege','SeRestorePrivilege',
  'SeTakeOwnershipPrivilege','SeDebugPrivilege','SeLoadDriverPrivilege',
  'SeImpersonatePrivilege','SeAssignPrimaryTokenPrivilege',
  'SeTcbPrivilege','SeCreateTokenPrivilege','SeSecurityPrivilege')
$bypassEnabled = @($restrictedPrivs | Where-Object {
  $_.state -eq 'Enabled' -and $bypassNames -contains $_.name })

# --- Token fingerprint (council 233 idea I4, cycle 407): structured
# GetTokenInformation dump of BOTH tokens via a tiny compiled helper
# (parent runs it directly, restricted child via the same trustlevel).
# Attrs are emitted unsigned: logon-SID group attrs 0xC0000007 read as
# signed int32 goes negative (CI run17 fp-child-shape). Account SIDs
# (S-1-5-21-*) are hashed inside the helper: raw account
# SIDs never enter evidence. Checker re-derives user equality, child
# integrity <= parent, and structured privileges == whoami dump.
$tokenDumpSrc = @'
using System;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
public static class TokenDump {
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool GetProcessTimes(IntPtr p, out long creation,
    out long exit, out long kernel, out long user);
  [DllImport("advapi32.dll", SetLastError=true)]
  static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError=true)]
  static extern bool GetTokenInformation(IntPtr t, int cls, IntPtr buf,
    int len, out int ret);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern bool ConvertSidToStringSid(IntPtr sid, out IntPtr str);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern bool LookupPrivilegeName(string sys, ref long luid,
    StringBuilder name, ref int len);
  [DllImport("advapi32.dll")] static extern bool IsTokenRestricted(IntPtr t);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr h);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  static IntPtr Info(IntPtr t, int cls) {
    int ret; GetTokenInformation(t, cls, IntPtr.Zero, 0, out ret);
    IntPtr buf = Marshal.AllocHGlobal(ret);
    if (!GetTokenInformation(t, cls, buf, ret, out ret))
      throw new Exception("GetTokenInformation class " + cls +
        " err " + Marshal.GetLastWin32Error());
    return buf;
  }
  static byte[] Key; static byte[] Nonce; static string NonceHex;
  static byte[] FromHex(string s) {
    byte[] b = new byte[s.Length / 2];
    for (int i = 0; i < b.Length; i++)
      b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
    return b;
  }
  static string HmacHex(byte[] data) {
    using (HMACSHA256 h = new HMACSHA256(Key)) {
      StringBuilder sb = new StringBuilder();
      foreach (byte b in h.ComputeHash(data)) sb.Append(b.ToString("x2"));
      return sb.ToString();
    }
  }
  static string Sid(IntPtr sid) {
    IntPtr s;
    if (!ConvertSidToStringSid(sid, out s)) throw new Exception("sid");
    string v = Marshal.PtrToStringUni(s); LocalFree(s);
    if (v.StartsWith("S-1-5-21-"))
      return "account:" + HmacHex(Encoding.UTF8.GetBytes("sid:" + v));
    return v;
  }
  static string SidList(IntPtr buf) {
    int n = Marshal.ReadInt32(buf);
    int first = IntPtr.Size == 8 ? 8 : 4;
    int stride = IntPtr.Size == 8 ? 16 : 8;
    StringBuilder sb = new StringBuilder("[");
    for (int i = 0; i < n; i++) {
      IntPtr e = IntPtr.Add(buf, first + i * stride);
      if (i > 0) sb.Append(",");
      sb.Append("{\"sid\":\"").Append(Sid(Marshal.ReadIntPtr(e)))
        .Append("\",\"attrs\":")
        .Append((uint)Marshal.ReadInt32(e, IntPtr.Size)).Append("}");
    }
    return sb.Append("]").ToString();
  }
  public static int Main(string[] args) {
    if (args.Length != 2) throw new Exception("key+nonce args required");
    Key = FromHex(args[0]); NonceHex = args[1]; Nonce = FromHex(args[1]);
    IntPtr tok;
    if (!OpenProcessToken(GetCurrentProcess(), 8, out tok))
      throw new Exception("OpenProcessToken");
    StringBuilder o = new StringBuilder("{");
    IntPtr user = Info(tok, 1);
    o.Append("\"user_sid\":\"").Append(Sid(Marshal.ReadIntPtr(user)))
     .Append("\",");
    o.Append("\"groups\":").Append(SidList(Info(tok, 2))).Append(",");
    o.Append("\"restricted_sids\":")
     .Append(SidList(Info(tok, 11))).Append(",");
    IntPtr integ = Info(tok, 25);
    IntPtr isid = Marshal.ReadIntPtr(integ);
    int sub = Marshal.ReadByte(isid, 1);
    int rid = Marshal.ReadInt32(isid, 8 + 4 * (sub - 1));
    o.Append("\"integrity_rid\":").Append(rid)
     .Append(",\"integrity_attrs\":")
     .Append((uint)Marshal.ReadInt32(integ, IntPtr.Size)).Append(",");
    IntPtr priv = Info(tok, 3);
    int pn = Marshal.ReadInt32(priv);
    o.Append("\"privileges\":[");
    for (int i = 0; i < pn; i++) {
      IntPtr e = IntPtr.Add(priv, 4 + i * 12);
      long luid = Marshal.ReadInt64(e);
      StringBuilder name = new StringBuilder(256); int len = 256;
      if (!LookupPrivilegeName(null, ref luid, name, ref len))
        throw new Exception("LookupPrivilegeName");
      if (i > 0) o.Append(",");
      o.Append("{\"name\":\"").Append(name).Append("\",\"attrs\":")
       .Append((uint)Marshal.ReadInt32(e, 8)).Append("}");
    }
    o.Append("],");
    o.Append("\"elevation\":")
     .Append(Marshal.ReadInt32(Info(tok, 20))).Append(",");
    o.Append("\"elevation_type\":")
     .Append(Marshal.ReadInt32(Info(tok, 18))).Append(",");
    o.Append("\"is_restricted\":")
     .Append(IsTokenRestricted(tok) ? "true" : "false").Append(",");
    o.Append("\"owner_sid\":\"")
     .Append(Sid(Marshal.ReadIntPtr(Info(tok, 4)))).Append("\",");
    o.Append("\"primary_group_sid\":\"")
     .Append(Sid(Marshal.ReadIntPtr(Info(tok, 5)))).Append("\",");
    // Council 235 idea O2: bind process identity + logon session.
    // AuthenticationId LUID (TOKEN_STATISTICS offset 8) is HMACed
    // with a per-run key + parent nonce (council 240); raw LUID and
    // key never enter evidence, nonce binds against replay.
    long creation, exitT, kernelT, userT;
    if (!GetProcessTimes(GetCurrentProcess(), out creation, out exitT,
          out kernelT, out userT))
      throw new Exception("GetProcessTimes err " +
        Marshal.GetLastWin32Error());
    string creationUtc = DateTime.FromFileTimeUtc(creation).ToString(
      "yyyy-MM-ddTHH:mm:ss.fffffffZ", CultureInfo.InvariantCulture);
    IntPtr stats = Info(tok, 10);
    byte[] authId = new byte[8];
    Marshal.Copy(IntPtr.Add(stats, 8), authId, 0, 8);
    byte[] macData = new byte[authId.Length + Nonce.Length];
    authId.CopyTo(macData, 0); Nonce.CopyTo(macData, authId.Length);
    string logonHash = HmacHex(macData);
    // Council 242-4: verify-ack by recomputation BEFORE the key
    // material is cleared; ack is the only thing emitted.
    bool macAck = (HmacHex(macData) == logonHash);
    Array.Clear(Key, 0, Key.Length);
    Array.Clear(Nonce, 0, Nonce.Length);
    Array.Clear(authId, 0, authId.Length);
    Array.Clear(macData, 0, macData.Length);
    o.Append("\"pid\":").Append(GetCurrentProcessId()).Append(",");
    o.Append("\"process_creation_utc\":\"").Append(creationUtc)
     .Append("\",");
    o.Append("\"session_id\":")
     .Append((uint)Marshal.ReadInt32(Info(tok, 12))).Append(",");
    o.Append("\"logon_session_hmac\":\"").Append(logonHash).Append("\",");
    o.Append("\"run_nonce\":\"").Append(NonceHex).Append("\",");
    o.Append("\"mac_verify_ack\":").Append(macAck ? "true" : "false")
     .Append("}");
    Console.WriteLine(o.ToString());
    CloseHandle(tok);
    return 0;
  }
}
'@
$tokenDumpExe = Join-Path $work 'token-dump.exe'
# pwsh Add-Type cannot emit ConsoleApplication (CI run14 named failure);
# compile with the .NET Framework csc shipped with Windows instead.
$tokenDumpCs = Join-Path $work 'token-dump.cs'
Set-Content -Path $tokenDumpCs -Value $tokenDumpSrc -Encoding ascii
$csc = Join-Path $env:SystemRoot `
  'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc /nologo "/out:$tokenDumpExe" $tokenDumpCs | Out-Null
if ($LASTEXITCODE -ne 0) { throw "windows-probe-token-dump-compile-failed rc=$LASTEXITCODE" }
$parentFp = $null; $childFp = $null
try { $parentFp = (& $tokenDumpExe $hmacKey $runNonce | Out-String | ConvertFrom-Json) } catch {}
$fpFile = Join-Path $work 'restricted-fingerprint.json'
$fpErr = Join-Path $work 'restricted-fingerprint.err'
$fpArg = "/trustlevel:0x20000 `"cmd /c $tokenDumpExe $hmacKey $runNonce>\`"$fpFile\`" 2>\`"$fpErr\`"`""
$null = Start-Process runas -ArgumentList $fpArg -Wait -PassThru -WindowStyle Hidden
$deadline = (Get-Date).AddSeconds(5)
while ((Get-Date) -lt $deadline -and -not (Test-Path $fpFile)) {
  Start-Sleep -Milliseconds 200
}
Start-Sleep -Milliseconds 500
try {
  $childFp = (Get-Content $fpFile -Raw | ConvertFrom-Json)
} catch {}
$fingerprint = $null
$fpOk = $false
if ($parentFp -and $childFp) {
  $fingerprint = [ordered]@{
    source = 'GetTokenInformation'
    restricted = $childFp
    parent = $parentFp
  }
  $fpOk = ($childFp.user_sid -eq $parentFp.user_sid) -and
    ($childFp.integrity_rid -le $parentFp.integrity_rid)
}

# --- Bound child + negative control (council 235 ideas O2/O1):
# ONE restricted invocation attempts the journal write, dumps whoami
# /priv and fingerprints itself, so the three evidence kinds share
# one process lineage + logon session by construction. The
# unrestricted fingerprint is the O1 negative control: same token as
# parent, must be REJECTED by the checker's restricted predicate.
# CI run24: bound write was not refused - the recorded owner re-ACL
# grant (above) had already loosened the journal. Reset the exact
# initial ACL before the bound attempt; the re-ACL outcome stays
# recorded as evidence.
# Council 240: reset is explicit + recorded (drift above), never silent.
& icacls $journal /inheritance:r `
  /grant "${env:USERNAME}:(OI)(CI)R" `
  /deny "${env:USERNAME}:(OI)(CI)(WD,AD,WEA,WA)" | Out-Null
$aclResetPerformed = $true
$sddlAfterReset = Get-SddlRedacted $journal
# CI run26: Get-FileHash on seed under deny-write ACL is refused;
# seed integrity by existence + length (append changes length).
$seedLengthBeforeBound = (Get-Item (Join-Path $journal 'seed.txt')).Length
$boundTarget = Join-Path $journal 'bound-evil.txt'
$boundErr = Join-Path $work 'bound.err'
$boundPrivFile = Join-Path $work 'bound-priv.txt'
$boundFpFile = Join-Path $work 'bound-fingerprint.json'
# No nested quotes (CI runs 22/23 ParserError): runner paths have no
# spaces, so build the runas argument by concatenation.
$icaclsExe = Join-Path $env:SystemRoot 'System32\icacls.exe'
$boundCmd = 'cmd /c echo planted>' + $boundTarget +
  '||echo ACCESS_DENIED>' + $boundErr +
  ' & del ' + $journal + '\seed.txt' +
  ' & ren ' + $journal + '\seed.txt seed-renamed.txt' +
  ' & echo tamper>>' + $journal + '\seed.txt' +
  ' & ' + $whoamiExe + ' /priv>' + $boundPrivFile +
  ' & ' + $tokenDumpExe + ' ' + $hmacKey + ' ' + $runNonce + '>' + $boundFpFile +
  ' & ' + $icaclsExe + ' ' + $journal + ' /grant ' + $env:USERNAME + ':(OI)(CI)W'
$boundArg = '/trustlevel:0x20000 "' + $boundCmd + '"'
$null = Start-Process runas -ArgumentList $boundArg -Wait -PassThru -WindowStyle Hidden
$deadline = (Get-Date).AddSeconds(10)
while ((Get-Date) -lt $deadline -and -not (Test-Path $boundFpFile)) {
  Start-Sleep -Milliseconds 200
}
Start-Sleep -Milliseconds 500
$boundChild = $null
try {
  $boundErrText = ''
  if (Test-Path $boundErr) { $boundErrText = Get-Content $boundErr -Raw }
  $sddlAfterBound = Get-SddlRedacted $journal
  $seedIntactAfterBound = (Test-Path (Join-Path $journal 'seed.txt')) -and
    ((Get-Item (Join-Path $journal 'seed.txt')).Length -eq $seedLengthBeforeBound)
  $boundTamper = [ordered]@{
    delete_seed_succeeded = (-not (Test-Path (Join-Path $journal 'seed.txt')))
    rename_seed_succeeded = (Test-Path (Join-Path $journal 'seed-renamed.txt'))
    append_seed_succeeded = (-not $seedIntactAfterBound)
    reacl_succeeded = ($sddlAfterBound -ne $sddlAfterReset)
  }
  & icacls $journal /inheritance:r `
    /grant "${env:USERNAME}:(OI)(CI)R" `
    /deny "${env:USERNAME}:(OI)(CI)(WD,AD,WEA,WA)" | Out-Null
  $sddlFinal = Get-SddlRedacted $journal
  $ownerFinal = Get-OwnerKind $journal
  $boundChild = [ordered]@{
    run_nonce = $runNonce
    tamper = $boundTamper
    write_refused = (-not (Test-Path $boundTarget))
    write_error_name = if ($boundErrText -match 'ACCESS_DENIED') {
      'ERROR_ACCESS_DENIED' } else { 'none' }
    privileges = @(Parse-Privileges (Get-Content $boundPrivFile -Raw))
    fingerprint = (Get-Content $boundFpFile -Raw | ConvertFrom-Json)
  }
} catch { $boundChild = $null; $sddlAfterBound = ''; $sddlFinal = ''; $ownerFinal = 'other' }
$unrestrictedFp = $null
try {
  $unrestrFile = Join-Path $work 'unrestricted-fingerprint.json'
  $null = Start-Process $tokenDumpExe -ArgumentList "$hmacKey $runNonce" -RedirectStandardOutput $unrestrFile `
    -Wait -PassThru -WindowStyle Hidden
  $unrestrictedFp = (Get-Content $unrestrFile -Raw | ConvertFrom-Json)
} catch { $unrestrictedFp = $null }
$boundOk = ($null -ne $boundChild) -and ($null -ne $unrestrictedFp) -and
  $boundChild.write_refused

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

# Council 242-2: separate same-user attacker (unrestricted process,
# NOT the bound child) against a sacrificial journal with the same
# ACL. Outcomes recorded honestly; claim downgraded in claim_scope.
$attackerDir = Join-Path $work 'attacker-journal'
New-Item -ItemType Directory -Force -Path $attackerDir | Out-Null
Set-Content -Path (Join-Path $attackerDir 'seed.txt') -Value 'seed' -Encoding ascii
& icacls $attackerDir /inheritance:r `
  /grant "${env:USERNAME}:(OI)(CI)R" `
  /deny "${env:USERNAME}:(OI)(CI)(WD,AD,WEA,WA)" | Out-Null
$atkSeed = Join-Path $attackerDir 'seed.txt'
$null = Start-Process cmd -ArgumentList "/c del $atkSeed" -Wait -PassThru -WindowStyle Hidden
$atkPreDelete = (-not (Test-Path $atkSeed))
$null = Start-Process cmd -ArgumentList "/c ren $atkSeed seed-renamed.txt" -Wait -PassThru -WindowStyle Hidden
$atkPreRename = (Test-Path (Join-Path $attackerDir 'seed-renamed.txt'))
$atkLenBefore = if (Test-Path $atkSeed) { (Get-Item $atkSeed).Length } else { -1 }
$null = Start-Process cmd -ArgumentList "/c echo tamper>>$atkSeed" -Wait -PassThru -WindowStyle Hidden
$atkPreAppend = (Test-Path $atkSeed) -and ((Get-Item $atkSeed).Length -ne $atkLenBefore)
& icacls $attackerDir /remove:d $env:USERNAME | Out-Null
$atkReacl = ($LASTEXITCODE -eq 0)
$null = Start-Process cmd -ArgumentList "/c del $atkSeed" -Wait -PassThru -WindowStyle Hidden
$atkPostDelete = (-not (Test-Path $atkSeed))
$sameUserAttacker = [ordered]@{
  pre_reacl_delete_succeeded = [bool]$atkPreDelete
  pre_reacl_rename_succeeded = [bool]$atkPreRename
  pre_reacl_append_succeeded = [bool]$atkPreAppend
  reacl_succeeded = [bool]$atkReacl
  post_reacl_delete_succeeded = [bool]$atkPostDelete
}
# Council 242-5: frozen deny-ACE phase classification from SDDL.
function Get-DenyPhase([string]$Sddl) {
  if ($Sddl -and $Sddl.Contains('(D;')) { return 'deny-present' }
  return 'deny-absent'
}
$denyPhases = [ordered]@{
  initial = Get-DenyPhase $sddlInitial
  after_owner_reacl = Get-DenyPhase $sddlAfterOwnerReacl
  after_reset = Get-DenyPhase $sddlAfterReset
  after_bound = Get-DenyPhase $sddlAfterBound
  final = Get-DenyPhase $sddlFinal
}
# Council 261 M7: seed SDDL into evidence (was diag-print only, so
# the 422 SYNCHRONIZE-deny regression had no fixture). Then M6
# success-path cleanup of ACLs/seed/work tree.
$seedSddlFinal = Get-SddlRedacted (Join-Path $journal 'seed.txt')
$cleanupPerformed = [bool](Invoke-WorkCleanup)
# Council 242-3: privilege discrimination matrix (dangerous set).
function Get-PrivState($Privs, [string]$Name) {
  $hit = @($Privs | Where-Object { $_.name -eq $Name })
  if ($hit.Count -eq 0) { return 'absent' }
  # whoami rows are OrderedDictionary: PSObject.Properties has no
  # 'state' key, so the old test fell through to attrs (null) and
  # reported every present privilege 'disabled' (privilege-matrix
  # mismatch vs checker re-derivation, CI T1-T5 #54).
  if ($hit[0] -is [System.Collections.IDictionary] -and
      $hit[0].Contains('state')) {
    return ([string]$hit[0]['state']).ToLower()
  }
  if ($hit[0].PSObject.Properties['state']) {
    return $hit[0].state.ToLower()
  }
  if ($hit[0].attrs -band 2) { return 'enabled' }
  return 'disabled'
}
$privilegeMatrix = @()
foreach ($n in ($bypassNames | Sort-Object)) {
  $privilegeMatrix += [ordered]@{
    name = $n
    parent = Get-PrivState $parentPrivs $n
    restricted = Get-PrivState $restrictedPrivs $n
    bound = if ($boundChild) { Get-PrivState $boundChild.privileges $n } else { 'absent' }
    unrestricted = if ($unrestrictedFp) { Get-PrivState $unrestrictedFp.privileges $n } else { 'absent' }
  }
}
$parentElevation = [ordered]@{
  elevation = if ($parentFp) { [int]$parentFp.elevation } else { -1 }
  elevation_type = if ($parentFp) { [int]$parentFp.elevation_type } else { -1 }
  sedebug_state = Get-PrivState $parentPrivs 'SeDebugPrivilege'
  assumption = 'parent-elevation-recorded;negative-control-requires-sedebug-present'
}
$macVerifyAll = ($parentFp -and $childFp -and $boundChild -and $unrestrictedFp -and
  $parentFp.mac_verify_ack -and $childFp.mac_verify_ack -and
  $boundChild.fingerprint.mac_verify_ack -and $unrestrictedFp.mac_verify_ack)
$macAudit = [ordered]@{
  verify_ack_all = [bool]$macVerifyAll
  leak_scan_clean = $false
  key_destroyed = $false
}
$result = [ordered]@{
  schema_version = 1
  mode = 'ci-dry'
  boundary_kind = 'windows-acl-pipe-probe'
  enablement = 'blocked'
  claim = if ((-not $restrictedWrote) -and $deleteRefused -and $seedSyncReadOk -and $posWrote -and $mutantWrote -and $squatRefused -and $squatMutantOk -and $restrictedPrivs.Count -ge 1 -and $bypassEnabled.Count -eq 0 -and $fpOk -and $boundOk -and $env:ImageOS -and $env:ImageVersion) { 'mechanism-proven/device-unproven' } else { 'inconclusive' }
  commit_sha = $env:GITHUB_SHA
  manifest_sha256 = 'd0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b'
  cards_sha256 = '7a1385f72dfb427b867965f2bca5cd6b8291d27a653b232555c5c35f4e382cbe'
  cells_claimed = @()
  evidence_nonce = $runNonce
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
    seed_sync_read_ok = [bool]$seedSyncReadOk
    seed_sha256_after_delete_attempt = $seedHashAfterDelete
    control_delete_succeeded = [bool]$controlDeleteSucceeded
    seed_identity_sha256_before_lock = $seedIdentityBeforeLock
    seed_identity_sha256_after_delete_attempt = $seedIdentityAfterDelete
    seed_identity_status = $seedIdentityStatus
    owner_reacl_succeeded = [bool]$ownerReaclSucceeded
    journal_sddl = $journalSddl
    journal_sddl_initial = $sddlInitial
    journal_sddl_after_owner_reacl = $sddlAfterOwnerReacl
    journal_sddl_after_reset = $sddlAfterReset
    journal_sddl_after_bound = $sddlAfterBound
    journal_sddl_final = $sddlFinal
    owner_kind_initial = $ownerInitial
    owner_kind_final = $ownerFinal
    acl_drift_detected = [bool]$aclDriftDetected
    acl_reset_performed = [bool]$aclResetPerformed
    acl_reset_reason = 'owner-reacl-drift-explicit-reset'
    claim_scope = 'naive-write-refusal-only; owner-reacl-and-bound-tamper-recorded; same-user-attacker-recorded-claim-downgraded-to-bound-child-only'
    seed_sha256_before_lock = $seedHashBeforeLock
    seed_same_length_tamper_detected = [bool]$seedTamperDetected
    seed_length_unchanged_during_tamper = [bool]$seedLengthUnchanged
    seed_restored_sha256 = $seedRestoredHash
    deny_phases = $denyPhases
    seed_sddl_final = $seedSddlFinal
    cleanup_performed = [bool]$cleanupPerformed
    same_user_attacker = $sameUserAttacker
    restricted_err_text = "$($r1.Err)".Trim().Substring(0, [Math]::Min(64, "$($r1.Err)".Trim().Length))
    pos_err_text = "$($rPos.Err)".Trim().Substring(0, [Math]::Min(64, "$($rPos.Err)".Trim().Length))
    mutant_err_text = "$($rMut.Err)".Trim().Substring(0, [Math]::Min(64, "$($rMut.Err)".Trim().Length))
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
    parent_privileges = $parentPrivs
    discriminating_privilege = [ordered]@{
      name = 'SeDebugPrivilege'
      parent_present = [bool](@($parentPrivs | Where-Object { $_.name -eq 'SeDebugPrivilege' }).Count -ge 1)
      unrestricted_present = [bool]($unrestrictedFp -and @($unrestrictedFp.privileges | Where-Object { $_.name -eq 'SeDebugPrivilege' }).Count -ge 1)
      restricted_present = [bool](@($restrictedPrivs | Where-Object { $_.name -eq 'SeDebugPrivilege' }).Count -ge 1)
      bound_present = [bool]($boundChild -and @($boundChild.privileges | Where-Object { $_.name -eq 'SeDebugPrivilege' }).Count -ge 1)
    }
    privilege_matrix = $privilegeMatrix
    parent_elevation = $parentElevation
    mac_audit = $macAudit
    dump_diag = $privDiag
    fingerprint = $fingerprint
    bound_child = $boundChild
    unrestricted_fingerprint = $unrestrictedFp
  }
  runner = [ordered]@{
    image_os = "$env:ImageOS"
    image_version = "$env:ImageVersion"
    runner_os = "$env:RUNNER_OS"
    runner_arch = "$env:RUNNER_ARCH"
  }
}
$resultPath = Join-Path $EvidenceDir 'windows-probe-result.json'
# Council 242-4: leak scan of the exact evidence JSON for raw
# account SIDs and the per-run HMAC key (hex + base64), THEN the
# key is destroyed and the audit fields are patched in.
$jsonDraft = $result | ConvertTo-Json -Depth 8
$keyB64 = [Convert]::ToBase64String($keyBytes)
$leakClean = ($jsonDraft -notmatch 'S-1-5-21-[0-9]') -and
  (-not $jsonDraft.Contains($hmacKey)) -and
  (-not $jsonDraft.Contains($keyB64))
[Array]::Clear($keyBytes, 0, $keyBytes.Length)
$hmacKey = $null; $keyB64 = $null
$macAudit.leak_scan_clean = [bool]$leakClean
$macAudit.key_destroyed = $true
$result | ConvertTo-Json -Depth 8 | Out-File $resultPath -Encoding utf8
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
  run_nonce = $runNonce
}
$receipt | ConvertTo-Json -Depth 3 |
  Out-File (Join-Path $EvidenceDir 'windows-probe-receipt.json') -Encoding utf8
Write-Host "windows-probe privs=$($restrictedPrivs.Count) bypass_enabled=$($bypassEnabled.Count) fp_ok=$fpOk child_integrity=$($childFp.integrity_rid) parent_integrity=$($parentFp.integrity_rid) child_elev=$($childFp.elevation)/$($childFp.elevation_type) child_restricted=$($childFp.is_restricted) child_groups=$(@($childFp.groups).Count) parent_groups=$(@($parentFp.groups).Count) image=$env:ImageOS/$env:ImageVersion done: acl_refused=$(-not $restrictedWrote) pos=$posWrote mutant=$mutantWrote squat_refused=$squatRefused ($squatErrorName) client_pid=$clientPid image=$clientImage"
