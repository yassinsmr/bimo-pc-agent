# Authenticity spike orchestrator (council 202 condition 2 / idea S1;
# hardened cycle 390 under council 204 conditions 2-4: adversarial
# spoof matrix + bound seal chain + written claim limit in README.md).
# MECHANISM-PROVEN / DEVICE-UNPROVEN: a green run proves the Windows
# mechanisms on a CI runner only. It is never arrival evidence.
$ErrorActionPreference = 'Stop'
trap {
  @{ label='mechanism-proven/device-unproven'; verdict='fail'; error=$_.Exception.Message; line=$_.InvocationInfo.ScriptLineNumber } |
    ConvertTo-Json | Out-File (Join-Path $PWD 'auth-spike-summary.json') -Encoding utf8
  break
}
$svc = 'BimoAuthSpike'
$work = Join-Path $env:RUNNER_TEMP 'bimo-auth-spike'
$journal = Join-Path $work 'journal'
$export = Join-Path $work 'export'
New-Item -ItemType Directory -Force -Path $journal | Out-Null
New-Item -ItemType Directory -Force -Path $export | Out-Null
$expectedSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Write-Host "expected caller SID: $expectedSid"

# Compile with the in-box .NET Framework csc (no downloads).
$csc = Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework64\v4*" -Filter csc.exe -Recurse |
  Sort-Object FullName -Descending | Select-Object -First 1
if (-not $csc) { throw 'auth-spike-csc-missing: no in-box csc.exe found' }
$exe = Join-Path $work 'AuthSpike.exe'
& $csc.FullName /nologo /target:exe /out:$exe `
  /reference:System.ServiceProcess.dll /reference:System.Security.dll `
  /reference:System.Management.dll `
  (Join-Path $PSScriptRoot 'AuthSpike.cs')
if ($LASTEXITCODE -ne 0) { throw "auth-spike-compile-failed rc=$LASTEXITCODE" }
Write-Host "compiled: $exe"

function Wait-ServiceStopped {
  $deadline = (Get-Date).AddSeconds(60)
  while ((Get-Date) -lt $deadline) {
    $q = & sc.exe query $svc 2>$null | Out-String
    if ($q -match 'STOPPED') { return }
    Start-Sleep -Milliseconds 500
  }
  throw 'auth-spike-service-not-stopped: service did not stop in 60s'
}
function Wait-Result {
  $resultPath = Join-Path $export 'result.json'
  $deadline = (Get-Date).AddSeconds(90)
  while (-not (Test-Path $resultPath)) {
    if ((Get-Date) -gt $deadline) { throw 'auth-spike-result-missing: service wrote no result.json in 90s' }
    Start-Sleep -Milliseconds 500
  }
  Start-Sleep -Milliseconds 500
  return (Get-Content $resultPath -Raw | ConvertFrom-Json)
}

# Create the service under its virtual account (NT SERVICE\<name>).
& sc.exe delete $svc | Out-Null
$bin = '"' + $exe + '" service "' + $journal + '" "' + $export + '" "' + $expectedSid + '"'
& sc.exe create $svc binPath= $bin obj= "NT SERVICE\$svc" start= demand | Out-Null
if ($LASTEXITCODE -ne 0) { throw "auth-spike-service-create-failed rc=$LASTEXITCODE" }

$otherUser = 'BimoSpikeOther'
$squatter = $null
try {
  # Journal ACL: service account full, current user read-only, no
  # inheritance. This is the real boundary the arrival design relies on.
  & icacls $journal /inheritance:r `
    /grant "NT SERVICE\${svc}:(OI)(CI)F" `
    /grant "${env:USERNAME}:(OI)(CI)R" `
    /deny "${env:USERNAME}:(OI)(CI)W" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "auth-spike-acl-failed rc=$LASTEXITCODE" }

  # Negative first. Threat fence (arrival package S10): the boundary
  # claims NON-ELEVATED same-user only; admin is out of scope. CI run 1
  # proved the elevated runner token writes despite grant-read, so we
  # record the elevated result honestly and REQUIRE refusal under a
  # restricted (basic-user) token.
  $elevatedWriteRefused = $false
  try {
    Set-Content -Path (Join-Path $journal 'evil.txt') -Value 'planted' -ErrorAction Stop
  } catch { $elevatedWriteRefused = $true }
  Write-Host "elevated user write refused: $elevatedWriteRefused (admin out of scope if false)"
  $evil2 = Join-Path $journal 'evil2.txt'
  $proc = Start-Process runas -ArgumentList '/trustlevel:0x20000', "cmd /c echo planted > `"$evil2`"" -Wait -PassThru -WindowStyle Hidden
  $userWriteRefused = -not (Test-Path $evil2)
  if (-not $userWriteRefused) { throw 'auth-spike-acl-not-enforced: restricted-token user write succeeded' }
  Write-Host 'restricted-token user write refused by journal ACL'

  # --- Matrix 1: pipe squatting. A same-user squatter grabs the pipe
  # name before the service starts; first-instance creation must make
  # the service refuse by name instead of sharing the pipe.
  $readyFile = Join-Path $work 'squat-ready.txt'
  Remove-Item $readyFile -ErrorAction SilentlyContinue
  $squatErr = Join-Path $work 'squat.err'
  $squatter = Start-Process $exe -ArgumentList 'squat', $readyFile -PassThru -WindowStyle Hidden -RedirectStandardError $squatErr
  $deadline = (Get-Date).AddSeconds(30)
  while (-not (Test-Path $readyFile)) {
    if ((Get-Date) -gt $deadline) { throw "auth-spike-squatter-not-ready: $(Get-Content $squatErr -Raw -ErrorAction SilentlyContinue)" }
    Start-Sleep -Milliseconds 250
  }
  & sc.exe start $svc | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "auth-spike-service-start-failed rc=$LASTEXITCODE" }
  $squatRep = Wait-Result
  Write-Host "squat phase result: ok=$($squatRep.ok) error=$($squatRep.error)"
  $pipeSquatRefused = ($squatRep.ok -eq $false) -and ($squatRep.error -match 'pipe-squat-refused')
  if (-not $pipeSquatRefused) { throw "auth-spike-squat-not-refused: $($squatRep.error)" }
  Wait-ServiceStopped
  Stop-Process -Id $squatter.Id -Force -ErrorAction SilentlyContinue
  $squatter = $null
  Start-Sleep -Seconds 1
  Remove-Item (Join-Path $export 'result.json') -ErrorAction SilentlyContinue
  Write-Host 'pipe squatting refused by name (first-instance)'

  # --- Matrix 2-4 setup: unauthorized other-user caller, copied
  # client at a different installed path, seal-oracle verb.
  $publicDir = 'C:\Users\Public\bimo-auth-spike'
  New-Item -ItemType Directory -Force -Path $publicDir | Out-Null
  $otherExe = Join-Path $publicDir 'AuthSpike.exe'
  Copy-Item $exe $otherExe -Force
  & icacls $publicDir /grant 'Everyone:(OI)(CI)RX' | Out-Null
  $evilDir = Join-Path $work 'evil'
  New-Item -ItemType Directory -Force -Path $evilDir | Out-Null
  $copiedExe = Join-Path $evilDir 'AuthSpike.exe'
  Copy-Item $exe $copiedExe -Force

  $pw = 'Spike!' + [guid]::NewGuid().ToString('N').Substring(0, 16) + '9a'
  try {
    New-LocalUser -Name $otherUser -Password (ConvertTo-SecureString $pw -AsPlainText -Force) `
      -AccountNeverExpires -PasswordNeverExpires -ErrorAction Stop | Out-Null
  } catch { throw "auth-spike-other-user-create-failed: $($_.Exception.Message)" }
  $cred = New-Object System.Management.Automation.PSCredential(
    ".\$otherUser", (ConvertTo-SecureString $pw -AsPlainText -Force))

  & sc.exe start $svc | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "auth-spike-service-start2-failed rc=$LASTEXITCODE" }
  Start-Sleep -Seconds 2

  # Unauthorized same-machine caller: different user SID.
  $otherOut = Join-Path $publicDir 'other-client.out'
  $otherProc = Start-Process $otherExe -ArgumentList 'client', 'ping' `
    -Credential $cred -WorkingDirectory $publicDir `
    -RedirectStandardOutput $otherOut -Wait -PassThru -WindowStyle Hidden
  $otherReply = Get-Content $otherOut -Raw
  Write-Host "other-user client reply: $otherReply"
  if ($otherReply -notmatch 'refused:unauthorized-caller-sid') {
    throw "auth-spike-other-user-not-refused: $otherReply"
  }

  # Copied client: same user, same bytes, wrong installed path.
  $copiedReply = & $copiedExe client ping
  Write-Host "copied client reply: $copiedReply"
  if ($copiedReply -notmatch 'refused:unauthorized-caller-image') {
    throw "auth-spike-copied-client-not-refused: $copiedReply"
  }

  # Forced unknown-image cell (council 206 condition 2): the legit
  # binary asks the decision layer to see an unavailable image
  # (fault injection, labelled forced-cell in the raw result). The
  # refusal must be the exact image-unknown verdict, counted
  # independently of the copied-image cell above.
  $unknownReply = & $exe client 'cell-unknown-image'
  Write-Host "unknown-image cell reply: $unknownReply"
  if ($unknownReply -notmatch 'refused:unauthorized-caller-image-unknown') {
    throw "auth-spike-unknown-image-not-refused: $unknownReply"
  }

  # Forced unknown-creation cell (council 208): empty creation
  # stamp must refuse by exact verdict, counted independently.
  $creationReply = & $exe client 'cell-unknown-creation'
  Write-Host "unknown-creation cell reply: $creationReply"
  if ($creationReply -notmatch 'refused:unauthorized-caller-creation-unknown') {
    throw "auth-spike-unknown-creation-not-refused: $creationReply"
  }

  # Seal oracle: legitimate caller asking to seal arbitrary payload.
  $oracleReply = & $exe client 'seal:planted-payload'
  Write-Host "seal-oracle reply: $oracleReply"
  if ($oracleReply -notmatch 'refused:seal-oracle-refused') {
    throw "auth-spike-seal-oracle-not-refused: $oracleReply"
  }

  # Legitimate caller completes the matrix.
  & $exe client ping
  if ($LASTEXITCODE -ne 0) { throw "auth-spike-client-failed rc=$LASTEXITCODE" }

  $rep = Wait-Result
  Copy-Item (Join-Path $export 'result.json') (Join-Path $PWD 'auth-spike-result.json') -Force
  # Raw result printed verbatim (council 206 condition 1): the run
  # log itself carries the evidence, not only a summary of it.
  Write-Host '--- raw result.json ---'
  Write-Host (Get-Content (Join-Path $export 'result.json') -Raw)
  Write-Host '--- end raw result.json ---'
  & icacls $journal

  # External assertions: the contract lives here, not in the binary.
  if ($rep.label -ne 'mechanism-proven/device-unproven') { throw "auth-spike-label-wrong: $($rep.label)" }
  if ($rep.ok -ne $true) { throw "auth-spike-not-ok: $($rep.error) attempts=$($rep.attempts | ConvertTo-Json -Compress)" }
  if ($rep.service_identity -notmatch 'BimoAuthSpike') { throw "auth-spike-identity-wrong: $($rep.service_identity)" }
  if ($rep.unauthorized_sid_refused -ne $true) { throw 'auth-spike-sid-matrix-failed' }
  if ($rep.copied_image_refused -ne $true) { throw 'auth-spike-copied-matrix-failed' }
  if ($rep.unknown_image_refused -ne $true) { throw 'auth-spike-unknown-image-matrix-failed' }
  if ($rep.revert_to_self_verified -ne $true) { throw 'auth-spike-revert-not-verified' }
  if ($rep.wmi_under_impersonation_by_construction -ne $false) { throw 'auth-spike-wmi-under-impersonation' }
  if ($rep.unknown_creation_refused -ne $true) { throw 'auth-spike-unknown-creation-matrix-failed' }
  if ($rep.creation_gate_held -ne $true) { throw 'auth-spike-creation-gate-failed' }
  # External per-attempt assertions (206-1): image_source and
  # creation are checked here, outside the binary, per attempt.
  foreach ($a in $rep.attempts) {
    if (-not $a.image_source) { throw "auth-spike-attempt-image-source-missing: pid=$($a.pid)" }
    if ($a.revert_ok -ne $true) { throw "auth-spike-attempt-revert-failed: pid=$($a.pid)" }
  }
  $legit = $rep.attempts | Where-Object { $_.verdict -eq 'identity-recorded' } | Select-Object -First 1
  if (-not $legit) { throw 'auth-spike-legit-attempt-missing' }
  if ($legit.image_source -notin 'openprocess','wmi') { throw "auth-spike-legit-image-source-wrong: $($legit.image_source)" }
  if (-not $legit.creation) { throw 'auth-spike-legit-creation-missing' }
  $unknown = $rep.attempts | Where-Object { $_.verdict -eq 'refused:unauthorized-caller-image-unknown' } | Select-Object -First 1
  if (-not $unknown) { throw 'auth-spike-unknown-attempt-missing' }
  if ($unknown.image_source -ne 'forced-cell') { throw "auth-spike-unknown-source-wrong: $($unknown.image_source)" }
  if (-not $unknown.real_image) { throw 'auth-spike-unknown-real-image-missing' }
  $copied = $rep.attempts | Where-Object { $_.verdict -eq 'refused:unauthorized-caller-image' } | Select-Object -First 1
  if (-not $copied) { throw 'auth-spike-copied-attempt-missing' }
  if ($copied.image_source -notin 'openprocess','wmi') { throw "auth-spike-copied-image-source-wrong: $($copied.image_source)" }
  if ($rep.seal_oracle_refused -ne $true) { throw 'auth-spike-oracle-matrix-failed' }
  if ($rep.legit_accepted -ne $true) { throw 'auth-spike-legit-not-accepted' }
  if ($rep.pid_reuse_refused -ne $true) { throw 'auth-spike-pid-reuse-not-refused' }
  if ($rep.dpapi_roundtrip -ne $true) { throw 'auth-spike-dpapi-failed' }
  if ($rep.chain_verifies -ne $true) { throw 'auth-spike-chain-failed' }
  foreach ($f in 'type','provenance','shadow','consumable','nonce','seq','prev') {
    if ($rep.tamper_matrix.$f -ne $true) { throw "auth-spike-tamper-$f-not-refused" }
  }
  if ($rep.journal_written -ne $true) { throw 'auth-spike-journal-not-written' }

  # The user can read the journal (evidence) but not write it (above).
  $log = Get-Content (Join-Path $export 'journal.log') -Raw
  if ($log -notmatch 'seal=') { throw 'auth-spike-journal-unsealed' }
  if ($log -notmatch 'shadow=true\|consumable=false') { throw 'auth-spike-journal-shadow-binding-missing' }

  $summary = [ordered]@{
    label                  = 'mechanism-proven/device-unproven'
    user_write_refused     = $userWriteRefused
    elevated_write_refused = $elevatedWriteRefused
    admin_scope            = 'out-of-scope-declared'
    pipe_squat_refused     = $pipeSquatRefused
    unauthorized_sid_refused = $rep.unauthorized_sid_refused
    copied_image_refused   = $rep.copied_image_refused
    unknown_image_refused  = $rep.unknown_image_refused
    revert_to_self_verified = $rep.revert_to_self_verified
    wmi_under_impersonation_by_construction = $rep.wmi_under_impersonation_by_construction
    unknown_creation_refused = $rep.unknown_creation_refused
    creation_gate_held     = $rep.creation_gate_held
    seal_oracle_refused    = $rep.seal_oracle_refused
    legit_accepted         = $rep.legit_accepted
    legit_creation_recorded = $rep.legit_creation_recorded
    pid_reuse_refused      = $rep.pid_reuse_refused
    service_identity       = $rep.service_identity
    attempts               = $rep.attempts
    dpapi_roundtrip        = $rep.dpapi_roundtrip
    chain_verifies         = $rep.chain_verifies
    tamper_matrix          = $rep.tamper_matrix
    journal_written        = $rep.journal_written
    verdict                = 'pass'
  }
  $summary | ConvertTo-Json -Depth 6 | Out-File (Join-Path $PWD 'auth-spike-summary.json') -Encoding utf8
  Write-Host 'AUTH-SPIKE PASS (mechanism-proven/device-unproven)'
} finally {
  if ($squatter) { Stop-Process -Id $squatter.Id -Force -ErrorAction SilentlyContinue }
  & sc.exe stop $svc | Out-Null
  Start-Sleep -Seconds 2
  & sc.exe delete $svc | Out-Null
  Remove-LocalUser -Name $otherUser -ErrorAction SilentlyContinue
}
