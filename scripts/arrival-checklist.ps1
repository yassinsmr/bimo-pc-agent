#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Arrival-day checklist for the BIMO PC agent (cycle 116).
.DESCRIPTION
    Runs the arrival checklist from `arrival-package-spec.md` Sec.3 (steps 1-9
    plus the Sec.3.5 orphan gate) and the Defender sequence (Sec.4) and the
    dashboard step (Sec.13), records every step with its evidence in a JSON
    transcript, and exits with a code the operator can act on.

    Exit contract (mirrors `dashboard-show` 0/3/2):
      0 = clean pass (full mode: all four first-hour criteria passed, the
          frozen installer hash-checked, and no step left
          `not-implemented`; dry-run mode: every executed step passed).
      3 = completed but not clean: an alert (dashboard exit 3), or -- in
          full mode only -- first-hour criteria left unpassed. The script
          NEVER stops at a dashboard exit 3: it finishes the whole list
          first (spec Sec.13), because a broken chain must be investigated,
          not obeyed as a stop.
      1 = a step FAILED (dashboard usage error, hash mismatch, dead link).
      2 = usage error of this script itself (missing binary, bad args).

    Step statuses: pass | alert | fail | skipped-runner | not-implemented
    | deferred | manual | blocked. `blocked` means a live step was NOT
    run because the safety net failed (step 1): no execution or install
    without a restore point. In --DryRun the runner-only steps (restore
    point, frozen install, link, Sec.18.7, Defender) are `skipped-runner`
    by design: the cloud runner has no System Restore, no frozen
    installer, no Tailscale link and no games account. The dry-run
    proves the script mechanics + the dashboard step, never the live
    steps -- the verdict is `dry-run-partial` and the transcript says
    so in plain text, with executed/skipped/deferred counts.
    Step commands (steps 4-6) must be native executables with real exit
    codes: a cmdlet or function name is refused (its failure would leave
    a stale $LASTEXITCODE and record a false `pass`).
.PARAMETER DataDir
    Guardian data directory (manifest.json / counters.json /
    clock-watermark.json). Default: %ProgramData%\BIMO Agent\guardian.
.PARAMETER DashboardShow
    Path to the dashboard-show binary. Default: `dashboard-show` on PATH.
.PARAMETER BootScan
    Path to the boot-scan binary (spec Sec.3.5 orphan gate). Default:
    `boot-scan` on PATH.
.PARAMETER DryRun
    Runner mode: live steps become `skipped-runner`, the verdict only
    covers executed steps.
.PARAMETER TranscriptPath
    Where to write the JSON transcript. Default: arrival-checklist.json
    in the current directory.
.PARAMETER SnapshotCommand
    Optional command line for step 4 (one snapshot). Without it the step
    is `not-implemented` -- the eye snapshot command is not in the package
    yet, and the script records that instead of faking a pass.
.PARAMETER TestCommand
    Optional command line for step 5 (one execution command).
.PARAMETER StopCommand
    Optional command line for step 6 (one stop from the PC).
.PARAMETER FrozenPackage
    Path to the frozen installer (step 2, full mode only).
.PARAMETER FrozenHash
    Expected SHA-256 of the frozen installer (step 2, full mode only).
.PARAMETER HeartbeatPath
    Path to the agent heartbeat file (step 3, full mode only).
.PARAMETER GamesAccount
    Games-account name for Sec.18.7 (step 9, full mode only). Without it --
    and without -HeldTestFile -- the step stays `manual`: the operator
    runs Sec.18.7 by hand from the spec.
.PARAMETER HeldTestFile
    Held test file for the Sec.18.7 effective-access check (step 9).
#>
param(
    [string]$DataDir = (Join-Path $env:ProgramData 'BIMO Agent\guardian'),
    [string]$DashboardShow = 'dashboard-show',
    [string]$BootScan = 'boot-scan',
    [switch]$DryRun,
    [string]$TranscriptPath = 'arrival-checklist.json',
    [string]$SnapshotCommand = '',
    [string]$TestCommand = '',
    [string]$StopCommand = '',
    [string]$FrozenPackage = '',
    [string]$FrozenHash = '',
    [string]$HeartbeatPath = '',
    [string]$GamesAccount = '',
    [string]$HeldTestFile = ''
)

$ErrorActionPreference = 'Continue'
$steps = @()
$snapshotText = $null

function Add-Step([string]$Name, [string]$Status, [string]$Evidence) {
    $script:steps += [ordered]@{
        name     = $Name
        status   = $Status
        evidence = $Evidence
    }
    Write-Host "[$Status] $Name -- $Evidence"
}

function UtcNowIso() {
    return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Invoke-StepCommand([string]$Command) {
    # Runs an operator-supplied command line; returns its exit code
    # (or -1 when the command itself throws, -2 when the command is
    # not a native executable).
    # Council 58, condition 1 (executor): $LASTEXITCODE only moves for
    # a native executable -- a cmdlet or function name would fail while
    # the stale code still reads 0, recording a false `pass`. So the
    # first token must resolve to an executable file; anything else is
    # refused before it runs.
    $first = ''
    if ($Command -match '^\s*"?([^"\s]+)"?') { $first = $Matches[1] }
    $resolved = Get-Command $first -ErrorAction SilentlyContinue
    $isExe = $false
    if ($resolved) {
        if ($resolved.CommandType -eq 'Application') { $isExe = $true }
        elseif ($resolved.Path -and ($resolved.Path -match '\.exe$')) { $isExe = $true }
    }
    if (-not $isExe) {
        Write-Host "refused: '$first' is not a native executable (cmdlet/function names are not accepted -- their failure leaves a stale exit code)"
        return -2
    }
    try {
        $sb = [scriptblock]::Create($Command)
        & $sb | Out-Null
        return $LASTEXITCODE
    }
    catch {
        return -1
    }
}

$started = UtcNowIso
$mode = if ($DryRun) { 'dry-run' } else { 'full' }
Write-Host "BIMO arrival checklist -- mode: $mode -- started $started"

# --- Step 1: restore point (spec Sec.3.1) ---
# Council 58, condition 4 (executor + contrarian): preflight BEFORE
# Checkpoint-Computer (admin + System Restore enabled), freshness
# AFTER it (Windows throttles restore-point creation to ~24h, so a
# stale point must never read as a fresh one). If this step fails,
# live steps 4-6 are recorded `blocked` below and never execute.
$restorePointOk = $false
if ($DryRun) {
    Add-Step 'restore-point' 'skipped-runner' 'no System Restore on the cloud runner; created on arrival day only'
}
else {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Add-Step 'restore-point' 'fail' 'not running as Administrator -- restart PowerShell as Administrator before arrival day'
    }
    else {
        $preflightOk = $true
        try {
            $null = Get-ComputerRestorePoint -ErrorAction Stop
        }
        catch {
            $preflightOk = $false
            Add-Step 'restore-point' 'fail' "System Restore is not enabled on the system drive -- enable it before arrival day: $($_.Exception.Message)"
        }
        if ($preflightOk) {
            try {
                Checkpoint-Computer -Description 'BIMO arrival' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
                $latest = Get-ComputerRestorePoint | Sort-Object CreationTime -Descending | Select-Object -First 1
                $ageMin = ((Get-Date) - $latest.CreationTime).TotalMinutes
                if ($ageMin -gt 10) {
                    # Council 84, condition 4 (recovery loop): Windows
                    # throttles new restore points to ~24h, so a
                    # re-run after a fix taking over 10 minutes can
                    # never mint a fresh point -- the loop was dead by
                    # the project's own rule. A point from TODAY with
                    # this checklist's own description, made by an
                    # earlier run, IS the safety net: accept it and
                    # name it as reused. Any other stale point (other
                    # description, other day) still fails.
                    if ($latest.Description -eq 'BIMO arrival' -and $latest.CreationTime.Date -eq (Get-Date).Date) {
                        Add-Step 'restore-point' 'pass' "reusing today's restore point from an earlier run: $($latest.Description) at $($latest.CreationTime) ($([math]::Round($ageMin)) min old -- Windows throttles new points to ~24h)"
                        $restorePointOk = $true
                    }
                    else {
                        Add-Step 'restore-point' 'fail' "newest restore point is $([math]::Round($ageMin)) min old -- Windows throttled creation (24h); this point is not from this run"
                    }
                }
                else {
                    Add-Step 'restore-point' 'pass' "restore point created: $($latest.Description) at $($latest.CreationTime)"
                    $restorePointOk = $true
                }
            }
            catch {
                Add-Step 'restore-point' 'fail' "Checkpoint-Computer failed: $($_.Exception.Message)"
            }
        }
    }
}

# --- Step 2: frozen install hash (spec Sec.3.2) ---
if ($DryRun) {
    Add-Step 'install-frozen' 'skipped-runner' 'no frozen installer on the cloud runner; hash-checked on arrival day only'
}
elseif (-not $FrozenPackage -or -not $FrozenHash) {
    # Council 58, condition 1: a frozen installer that was never
    # hash-checked must not pass silently. Missing inputs are a FAIL
    # here (not `not-implemented`), and the verdict logic below also
    # forbids any `not-implemented` step from coexisting with exit 0
    # in full mode.
    Add-Step 'install-frozen' 'fail' 'needs -FrozenPackage and -FrozenHash; none given -- an unchecked installer must never read as passed'
}
elseif (-not (Test-Path $FrozenPackage)) {
    Add-Step 'install-frozen' 'fail' "frozen package not found: $FrozenPackage"
}
else {
    $actual = (Get-FileHash -Algorithm SHA256 -Path $FrozenPackage).Hash.ToLower()
    if ($actual -eq $FrozenHash.ToLower()) {
        Add-Step 'install-frozen' 'pass' "installer hash matches recorded hash ($($actual.Substring(0, 12))...)"
    }
    else {
        Add-Step 'install-frozen' 'fail' "installer hash MISMATCH: got $($actual.Substring(0, 12))..., expected $($FrozenHash.Substring(0, 12))..."
    }
}

# --- Step 3: link (spec Sec.3.3) ---
if ($DryRun) {
    Add-Step 'link' 'skipped-runner' 'no Tailscale/NetBird link on the cloud runner; first heartbeat checked on arrival day only'
}
elseif (-not $HeartbeatPath) {
    Add-Step 'link' 'not-implemented' 'needs -HeartbeatPath; none given'
}
elseif (-not (Test-Path $HeartbeatPath)) {
    Add-Step 'link' 'fail' "heartbeat file not found: $HeartbeatPath"
}
else {
    $age = ((Get-Date) - (Get-Item $HeartbeatPath).LastWriteTime).TotalMinutes
    if ($age -le 10) {
        Add-Step 'link' 'pass' "heartbeat fresh ($([math]::Round($age, 1)) min old)"
    }
    else {
        Add-Step 'link' 'fail' "heartbeat stale ($([math]::Round($age, 1)) min old, limit 10 min)"
    }
}

# --- Step 3.5: orphan gate (spec Sec.3.5; council 83, idea A, cycle 145) ---
# A precondition, not a later note: no execution or install on an
# unresolved guardian state. Runs `boot-scan --orphan-status
# --strict` (read-only) on the same data dir. Exit 0 = the screen is
# clean; exit 3 = an undecided orphan, a decision taken on other
# bytes, or sidecar-only evidence -- the gate refuses and the live
# steps 4-6 are recorded `blocked` below, exactly as a failed
# restore point blocks them (council 58, condition 4 -- the same
# pattern). The JSON `gate` field is the `--strict` verdict on
# this screen alone -- pass only when the strict exit would be 0
# -- not a verdict on the run as a whole; the step's pass/fail is
# decided by the exit code, and the gate field is what the
# supervisor reads to know why (council 85, condition 2;
# council 86, condition 6). A missing binary is `fail`, never a
# pass: an absent gate must never read as a clean screen. This
# step RUNS in DryRun
# too: it is a read-only check on the fixture dir, and the dry run
# is what proves the gate cannot be skipped by forgetting.
# Placement analysis (council 58, no-reorder rule): inserting a new
# step between 3 and 4 moves no existing step relative to another,
# and the dashboard stays after the live steps -- the order rule is
# about the existing steps, not about forbidding a precondition.
$orphanGateOk = $false
$gateBinHash = '?'
$gateBinPath = ''
$gateCmd = Get-Command $BootScan -ErrorAction SilentlyContinue
$gateIsExe = $false
if ($gateCmd) {
    # Council 58, condition 1 (same guard as Invoke-StepCommand): a
    # bare name must resolve to a native executable -- a cmdlet or
    # function name would leave a stale $LASTEXITCODE that could read
    # 0 and record a false `pass`.
    if ($gateCmd.CommandType -eq 'Application') { $gateIsExe = $true }
    elseif ($gateCmd.Path -and ($gateCmd.Path -match '\.exe$')) { $gateIsExe = $true }
    if ($gateIsExe -and $gateCmd.Path) {
        $gateBinPath = $gateCmd.Path
        try { $gateBinHash = (Get-FileHash -Algorithm SHA256 -Path $gateBinPath).Hash.ToLower().Substring(0, 12) } catch { $gateBinHash = '?' }
    }
}
if (-not $gateIsExe) {
    Add-Step 'orphan-status-strict' 'fail' "boot-scan binary not found or not a native executable: $BootScan -- expected boot-scan.exe on PATH (the frozen installer places it there) or pass -BootScan <path>; an absent gate must never read as a clean screen"
}
else {
    $gateOut = [System.IO.Path]::GetTempFileName()
    try {
        & $BootScan --data-dir $DataDir --orphan-status --strict > $gateOut 2>&1
        $gateCode = $LASTEXITCODE
    }
    catch {
        $gateCode = -1
    }
    $gateText = ''
    try { $gateText = [System.IO.File]::ReadAllText($gateOut, [System.Text.Encoding]::UTF8) } catch { $gateText = '' }
    Remove-Item $gateOut -ErrorAction SilentlyContinue
    Write-Host '--- orphan status --strict ---'
    Write-Host $gateText
    Write-Host '--- end orphan status ---'
    $gateOrphans = '?'
    $gateOutcome = '?'
    $gateNames = ''
    try {
        $gateJson = $gateText | ConvertFrom-Json -ErrorAction Stop
        $gateOrphans = @($gateJson.orphans).Count
        $gateOutcome = $gateJson.outcome
        # Council 84, condition 3: the failure evidence names the
        # orphans and the literal next step -- a supervisor reading
        # the transcript alone must know WHAT to do, not just THAT
        # something failed. Each row: name, quarantine path, decision.
        $gateNames = (@($gateJson.orphans | ForEach-Object {
            "$($_.name) [$($_.quarantine_path), decision: $($_.decision)]"
        }) -join '; ')
    }
    catch {
        # Unparseable output: the exit code below still decides the
        # step -- a broken report is never parsed into a pass.
    }
    # Council 84, idea A (gate receipt, shortened form): the evidence
    # carries the SHA-256 of the binary that actually ran (resolved
    # path, not the bare name) -- a substitute binary that always
    # exits 0 can no longer stand in for the real guard silently.
    # The JSON itself is already printed whole above, so only the
    # hash is new here.
    $gateReceipt = "bin sha256 $gateBinHash"
    $gateNext = "next: run scripts/rehearsal/match-real.ps1 -Bin `"$BootScan`" -DataDir `"$DataDir`" for the literal work step (or boot-scan --orphan-status --human for the screen with next_step)"
    if ($gateCode -eq 0) {
        Add-Step 'orphan-status-strict' 'pass' "boot-scan --orphan-status --strict exited 0 (outcome $gateOutcome, $gateOrphans orphan(s) -- screen clean; $gateReceipt)"
        $orphanGateOk = $true
    }
    elseif ($gateCode -eq 3) {
        $gateFailDetail = if ($gateNames) { "orphans: $gateNames; " } else { "orphan list unreadable (report unparseable); " }
        Add-Step 'orphan-status-strict' 'fail' "boot-scan --orphan-status --strict exited 3 (outcome $gateOutcome, $gateOrphans orphan(s) -- undecided orphan, byte mismatch, or sidecar-only evidence; $gateFailDetail$gateNext; $gateReceipt)"
    }
    elseif ($gateCode -eq 2) {
        Add-Step 'orphan-status-strict' 'fail' "boot-scan --orphan-status --strict exited 2 (usage error -- fix the invocation; $gateReceipt)"
    }
    else {
        Add-Step 'orphan-status-strict' 'fail' "boot-scan --orphan-status --strict exited $gateCode ($gateReceipt)"
    }
}

# --- Steps 4-6: one snapshot / one command / one stop (spec Sec.3.4-3.6) ---
foreach ($pair in @(
    @('snapshot', $SnapshotCommand, 'eye snapshot command'),
    @('one-command', $TestCommand, 'one execution command'),
    @('one-stop', $StopCommand, 'stop from the PC')
)) {
    $name, $cmd, $label = $pair
    if ($DryRun) {
        Add-Step $name 'skipped-runner' "no live agent on the cloud runner; $label runs on arrival day only"
    }
    elseif (-not $restorePointOk -or -not $orphanGateOk) {
        # Council 58, condition 4 (contrarian): no execution or install
        # without a restore point -- and (cycle 145, council 83 idea A)
        # without a clean orphan screen. The step is recorded `blocked`
        # and never runs. Council 84, condition 2: the evidence names
        # EVERY failed net, not just the first -- at a double failure
        # the operator must not fix one net, re-run, and meet the
        # other as a surprise second wasted morning.
        $failedNets = @()
        if (-not $restorePointOk) { $failedNets += 'restore point failed' }
        if (-not $orphanGateOk) { $failedNets += 'orphan gate failed' }
        $cause = $failedNets -join ' + '
        Add-Step $name 'blocked' "$cause -- $label blocked until the safety net exists"
    }
    elseif (-not $cmd) {
        Add-Step $name 'not-implemented' "$label not supplied (-$($name.Replace('-', ''))Command); recorded, not faked"
    }
    else {
        $code = Invoke-StepCommand $cmd
        if ($code -eq 0) {
            Add-Step $name 'pass' "$label exited 0"
        }
        elseif ($code -eq -2) {
            Add-Step $name 'fail' "$label refused: not a native executable (cmdlet/function names are not accepted)"
        }
        else {
            Add-Step $name 'fail' "$label exited $code"
        }
    }
}

# --- Step 7: performance at install (spec Sec.3.7) ---
# v1: the gate harness measures this at install time; the checklist records
# the budget it is measured against, it does not measure it itself.
Add-Step 'perf-at-install' 'deferred' 'budget: RAM <= ~1GB, storage 4-6GB, CPU <= ~5%, idle ~0% -- measured by the gate harness, not by this script'

# --- Step 8: guardian dashboard (spec Sec.3.8 + Sec.13) ---
# NEVER stops the list on dashboard exit 3: the snapshot is printed whole
# and the checklist continues (spec Sec.13 -- a broken chain is investigated,
# it does not halt the arrival).
if (-not (Get-Command $DashboardShow -ErrorAction SilentlyContinue)) {
    Add-Step 'guardian-dashboard' 'fail' "dashboard-show binary not found: $DashboardShow"
}
else {
    $tmpOut = [System.IO.Path]::GetTempFileName()
    try {
        & $DashboardShow --strict --data-dir $DataDir > $tmpOut 2>&1
        $code = $LASTEXITCODE
    }
    catch {
        $code = -1
    }
    $snapshotText = [System.IO.File]::ReadAllText($tmpOut, [System.Text.Encoding]::UTF8)
    Remove-Item $tmpOut -ErrorAction SilentlyContinue
    Write-Host '--- dashboard show --strict ---'
    Write-Host $snapshotText
    Write-Host '--- end dashboard show ---'
    if ($code -eq 0) {
        Add-Step 'guardian-dashboard' 'pass' 'dashboard-show --strict exited 0 (clean snapshot)'
    }
    elseif ($code -eq 3) {
        Add-Step 'guardian-dashboard' 'alert' 'dashboard-show --strict exited 3 (snapshot with alert -- checklist continued, investigate before any execution or install)'
    }
    elseif ($code -eq 2) {
        Add-Step 'guardian-dashboard' 'fail' 'dashboard-show exited 2 (usage error -- fix the invocation)'
    }
    else {
        Add-Step 'guardian-dashboard' 'fail' "dashboard-show exited $code"
    }
}

# --- Step 9: section 18.7 (spec Sec.11) ---
if ($DryRun) {
    Add-Step 'section-18-7' 'skipped-runner' 'no games account on the cloud runner; runs on arrival day only, on the real machine'
}
elseif (-not $GamesAccount -or -not $HeldTestFile) {
    Add-Step 'section-18-7' 'manual' 'run Sec.18.7 by hand from the spec: effective-access + real launch from the games account -- both must say forbidden, or arrival fails'
}
else {
    Add-Step 'section-18-7' 'manual' "games account $GamesAccount + held file $HeldTestFile given, but v1 does not automate the launch -- run Sec.18.7 by hand and record both results"
}

# --- Step 10: Defender sequence (spec Sec.4) ---
if ($DryRun) {
    Add-Step 'defender-sequence' 'skipped-runner' 'Defender is never touched on the cloud runner; the Sec.4 sequence runs on arrival day only, after the guardian proof'
}
else {
    Add-Step 'defender-sequence' 'manual' 'Sec.4 sequence, operator-run: guardian proof BEFORE disabling Defender, then disable, then guardian proof AFTER -- never automatic, never before the first proof'
}

# --- Verdict ---
# NOTE (run 4 lesson): every count below MUST use @(...) -- a bare
# ($steps | Where-Object {...}).Count returns 3, not 1, when the match
# is a single [ordered]@{} step (its three keys), which is exactly how
# run 4 reported coverage 3/8/3 instead of 1/8/1.
$anyFail = @($steps | Where-Object { $_.status -eq 'fail' }).Count -gt 0
$anyAlert = @($steps | Where-Object { $_.status -eq 'alert' }).Count -gt 0
$anyNotImplemented = @($steps | Where-Object { $_.status -eq 'not-implemented' }).Count -gt 0
$executedCount = @($steps | Where-Object { $_.status -in @('pass', 'alert', 'fail') }).Count
$skippedCount = @($steps | Where-Object { $_.status -eq 'skipped-runner' }).Count
$deferredCount = @($steps | Where-Object { $_.status -eq 'deferred' }).Count
$manualCount = @($steps | Where-Object { $_.status -eq 'manual' }).Count
$notImplementedCount = @($steps | Where-Object { $_.status -eq 'not-implemented' }).Count
$blockedCount = @($steps | Where-Object { $_.status -eq 'blocked' }).Count
$firstHour = @('link', 'snapshot', 'one-command', 'one-stop')
$firstHourPassed = @($steps | Where-Object { $_.name -in $firstHour -and $_.status -eq 'pass' }).Count -eq 4

if ($anyFail) {
    $verdict = 'fail'; $exitCode = 1
    $verdictNote = 'a step failed -- fix and re-run'
}
elseif ($DryRun) {
    # Council 58, condition 2: the dry-run verdict is `dry-run-partial`,
    # never `dry-run-pass` -- only the dashboard step really ran here.
    if ($anyAlert) { $verdict = 'dry-run-alert'; $exitCode = 3 }
    else { $verdict = 'dry-run-partial'; $exitCode = 0 }
    $verdictNote = "dry run -- executed $executedCount of 11 steps ($skippedCount skipped, $deferredCount deferred); live steps NOT proven, arrival readiness NOT established"
}
elseif ($anyNotImplemented -or -not $firstHourPassed) {
    # Council 58, condition 1 (general rule): no `not-implemented`
    # step may coexist with exit 0 in full mode.
    $verdict = 'incomplete'; $exitCode = 3
    $verdictNote = 'first-hour criteria or installer inputs missing -- complete them and re-run'
}
elseif ($anyAlert) {
    $verdict = 'pass-with-alert'; $exitCode = 3
    # Council 58, condition 5: the last line carries the prohibition.
    $verdictNote = 'NO execution or install before investigating the alert'
}
else {
    $verdict = 'pass'; $exitCode = 0
    # Council 58, condition 5: a full pass names what the script did
    # NOT verify.
    $verdictNote = 'manual steps NOT verified by this script: section-18-7, defender-sequence -- operator confirmation required'
}

$finished = UtcNowIso
$transcript = [ordered]@{
    mode               = $mode
    started_utc        = $started
    finished_utc       = $finished
    verdict            = $verdict
    verdict_note       = $verdictNote
    exit_code          = $exitCode
    executed           = $executedCount
    skipped            = $skippedCount
    deferred           = $deferredCount
    manual             = $manualCount
    not_implemented    = $notImplementedCount
    blocked            = $blockedCount
    dashboard_snapshot = $snapshotText
    steps              = $steps
}
$json = $transcript | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText($TranscriptPath, $json, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "verdict: $verdict (exit $exitCode) -- executed $executedCount of 11 ($skippedCount skipped, $deferredCount deferred) -- $verdictNote -- transcript: $TranscriptPath"
exit $exitCode
