#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Check an arrival-checklist transcript for structural validity (cycle 117).
.DESCRIPTION
    Council 58, ideas (a)+(b) merged: one independent checker that re-reads
    `arrival-checklist.json` after every run and verifies mechanically what
    must never silently break:

      - exactly 11 steps, in the spec order, each with a non-empty
        evidence string and a status from the allowed set;
      - the verdict/exit-code contract (exit 0 requires zero steps in
        fail/alert/not-implemented/blocked; exit 3 requires a matching
        alert/incomplete verdict; exit 1 requires verdict `fail` and at
        least one failed step);
      - the counts in the transcript add up to the steps actually there
        (executed = pass+alert+fail; dry-run mode executes exactly 2
        steps -- the dashboard and the orphan gate -- and skips 8,
        defers 1);
      - `verdict_note` is present (the prohibition/disclosure line the
        council required);
      - the dashboard snapshot is present whenever the dashboard step
        passed or alerted.

    This is the checker that would have caught the install-frozen gap
    (a `not-implemented` step coexisting with exit 0) in CI instead of
    waiting for a council to read the verdict code by hand.

    Exit 0 = transcript valid; exit 1 = one or more checks failed
    (each failure is printed with its reason).
.PARAMETER TranscriptPath
    Path to the arrival-checklist.json transcript to check.
#>
param(
    [Parameter(Mandatory = $true)][string]$TranscriptPath
)

$ErrorActionPreference = 'Stop'
$failures = @()

function Fail([string]$Message) {
    $script:failures += $Message
    Write-Host "FAIL: $Message"
}

if (-not (Test-Path $TranscriptPath)) {
    Fail "transcript not found: $TranscriptPath"
    Write-Host "verdict-check: $($failures.Count) failure(s)"
    exit 1
}

try {
    $t = Get-Content $TranscriptPath -Raw | ConvertFrom-Json
}
catch {
    Fail "transcript is not valid JSON: $($_.Exception.Message)"
    Write-Host "verdict-check: $($failures.Count) failure(s)"
    exit 1
}

$allowedStatuses = @('pass', 'alert', 'fail', 'skipped-runner', 'not-implemented', 'deferred', 'manual', 'blocked')
$expectedNames = @('restore-point', 'install-frozen', 'link', 'orphan-status-strict', 'snapshot', 'one-command', 'one-stop', 'perf-at-install', 'guardian-dashboard', 'section-18-7', 'defender-sequence')

# --- 1. Steps: count, order, status, evidence. ---
if ($null -eq $t.steps -or $t.steps.Count -ne 11) {
    Fail "expected exactly 11 steps, got $(@($t.steps).Count)"
}
else {
    for ($i = 0; $i -lt 11; $i++) {
        $step = $t.steps[$i]
        if ($step.name -ne $expectedNames[$i]) {
            Fail "step $($i + 1) is '$($step.name)', expected '$($expectedNames[$i])'"
        }
        if ($step.status -notin $allowedStatuses) {
            Fail "step '$($step.name)' has unknown status '$($step.status)'"
        }
        if ([string]::IsNullOrWhiteSpace($step.evidence)) {
            Fail "step '$($step.name)' has empty evidence"
        }
    }
}

# --- 2. Verdict / exit-code contract. ---
$badStatuses = @($t.steps | Where-Object { $_.status -in @('fail', 'alert', 'not-implemented', 'blocked') })
if ($t.exit_code -eq 0) {
    if ($t.verdict -notin @('pass', 'dry-run-partial')) {
        Fail "exit 0 with verdict '$($t.verdict)' (expected pass or dry-run-partial)"
    }
    if ($badStatuses.Count -gt 0) {
        Fail "exit 0 with $($badStatuses.Count) step(s) in fail/alert/not-implemented/blocked ($($badStatuses.name -join ', ')) -- a clean exit must have none"
    }
    if ($t.mode -eq 'dry-run' -and $t.verdict -ne 'dry-run-partial') {
        Fail "dry-run mode with exit 0 must say dry-run-partial, got '$($t.verdict)'"
    }
    if ($t.mode -eq 'full' -and $t.verdict -ne 'pass') {
        Fail "full mode with exit 0 must say pass, got '$($t.verdict)'"
    }
}
elseif ($t.exit_code -eq 3) {
    if ($t.verdict -notin @('dry-run-alert', 'pass-with-alert', 'incomplete')) {
        Fail "exit 3 with verdict '$($t.verdict)' (expected dry-run-alert, pass-with-alert or incomplete)"
    }
    if ($t.mode -eq 'dry-run' -and $t.verdict -ne 'dry-run-alert') {
        Fail "dry-run mode with exit 3 must say dry-run-alert, got '$($t.verdict)'"
    }
}
elseif ($t.exit_code -eq 1) {
    if ($t.verdict -ne 'fail') {
        Fail "exit 1 with verdict '$($t.verdict)' (expected fail)"
    }
    if ((@($t.steps | Where-Object { $_.status -eq 'fail' }).Count) -eq 0) {
        Fail "exit 1 with no failed step"
    }
}
else {
    Fail "unexpected exit_code '$($t.exit_code)' in a transcript (only 0, 1, 3 are written)"
}

# --- 3. Counts add up to the steps actually there. ---
$executed = @($t.steps | Where-Object { $_.status -in @('pass', 'alert', 'fail') }).Count
$skipped = @($t.steps | Where-Object { $_.status -eq 'skipped-runner' }).Count
$deferred = @($t.steps | Where-Object { $_.status -eq 'deferred' }).Count
$manual = @($t.steps | Where-Object { $_.status -eq 'manual' }).Count
$notImplemented = @($t.steps | Where-Object { $_.status -eq 'not-implemented' }).Count
$blocked = @($t.steps | Where-Object { $_.status -eq 'blocked' }).Count
if (($executed + $skipped + $deferred + $manual + $notImplemented + $blocked) -ne 11) {
    Fail "status counts do not add up to 11 (executed $executed + skipped $skipped + deferred $deferred + manual $manual + not-implemented $notImplemented + blocked $blocked)"
}
foreach ($pair in @(
    @('executed', $t.executed, $executed),
    @('skipped', $t.skipped, $skipped),
    @('deferred', $t.deferred, $deferred),
    @('manual', $t.manual, $manual),
    @('not_implemented', $t.not_implemented, $notImplemented),
    @('blocked', $t.blocked, $blocked)
)) {
    $field, $recorded, $actual = $pair
    if ($recorded -ne $actual) {
        Fail "transcript field '$field' says $recorded, steps say $actual"
    }
}

# --- 4. Dry-run coverage: exactly 2 steps executed (the dashboard
# and the orphan gate). ---
if ($t.mode -eq 'dry-run') {
    if ($executed -ne 2 -or $skipped -ne 8 -or $deferred -ne 1) {
        Fail "dry-run coverage wrong: executed $executed (expected 2), skipped $skipped (expected 8), deferred $deferred (expected 1)"
    }
    if ([string]::IsNullOrWhiteSpace($t.verdict_note) -or $t.verdict_note -notmatch 'NOT proven') {
        Fail "dry-run verdict_note must say the live steps are NOT proven"
    }
}

# --- 5. Verdict note present; snapshot present when the dashboard ran. ---
if ([string]::IsNullOrWhiteSpace($t.verdict_note)) {
    Fail "verdict_note is empty"
}
$dash = @($t.steps | Where-Object { $_.name -eq 'guardian-dashboard' })
if ($dash.Count -eq 1 -and $dash[0].status -in @('pass', 'alert') -and [string]::IsNullOrWhiteSpace($t.dashboard_snapshot)) {
    Fail "dashboard step is '$($dash[0].status)' but dashboard_snapshot is empty"
}

if ($failures.Count -eq 0) {
    Write-Host "verdict-check: OK -- $($t.mode) transcript, verdict '$($t.verdict)', exit $($t.exit_code), 11 steps, counts add up"
    exit 0
}
Write-Host "verdict-check: $($failures.Count) failure(s) in $TranscriptPath"
exit 1
