#!/usr/bin/env pwsh
# run-rehearsal.ps1 -- run the morning-rehearsal fixtures (cycle 141,
# council 79 idea A, approved directly).
#
# Runs `boot-scan --reconcile-orphans` on each fixture built by
# build-rehearsal.ps1 and prints PASS/FAIL per fixture with the
# expected vs actual outcome and exit code. The supervisor's
# arrival-day use: rebuild the pack, run this, and a FAIL names
# pack or binary drift -- rebuild, and do not trust the pack's
# expectations until it is green again (see README, "When a
# fixture FAILs"). A real reconcile failure is sorted by matching
# ITS output to the table in the README, not by a fixture FAIL.
# (Council 80, condition 4: the old header claimed a FAIL "names
# the real failure" -- it does not; fixtures are synthetic.)
#
# The claimed sort-time saving (~30-45 min of manual
# state-building down to ~5 min) is an ESTIMATE from council 79,
# unmeasured -- no real failure has occurred since the reconciler
# was built (council 80).
#
# Usage:
#   .\run-rehearsal.ps1 -Bin <path to boot-scan.exe> [-Root <dir>]
# Root defaults to $env:RUNNER_TEMP\rehearsal (or $env:TEMP when
# RUNNER_TEMP is unset). Throws on any FAIL; returns normally when
# all four PASS. NOTE: this script must never call `exit` -- in
# PowerShell `exit` ends the whole host session even when the
# script was invoked with `&`, so a CI step calling it would
# never run the lines after it (council 80, condition 2).
# (Same quoting note as build-rehearsal.ps1: -match patterns are
# single-quoted regexes, where \" escapes a quote.)

param(
    [Parameter(Mandatory = $true)][string]$Bin,
    [string]$Root = ""
)

$ErrorActionPreference = 'Stop'

if (-not $Root) {
    $base = $env:RUNNER_TEMP
    if (-not $base) { $base = $env:TEMP }
    $Root = Join-Path $base "rehearsal"
}
if (-not (Test-Path $Bin)) { throw "run-rehearsal: boot-scan binary not found at $Bin" }

$failures = 0

function Test-Fixture {
    param(
        [string]$Name,
        [string]$ExpectedOutcome,
        [int]$ExpectedCode,
        [string[]]$MustMatch,
        [string[]]$MustNotMatch,
        [string]$CountPattern = "",
        [int]$MinCount = 0
    )
    $dir = Join-Path $Root $Name
    if (-not (Test-Path $dir)) {
        Write-Host "${Name}: FAIL (expected $ExpectedOutcome/$ExpectedCode, dir $dir missing -- run build-rehearsal.ps1 first)"
        $script:failures++
        return
    }
    # stderr to a temp file, not `2>&1` -- same reason as in
    # build-rehearsal.ps1: merging native stderr into stdout
    # under `$ErrorActionPreference = 'Stop'` depends on
    # `PSNativeCommandErrorActionPreference` staying off.
    $errFile = Join-Path ([System.IO.Path]::GetTempPath()) ("rehearsal-err-{0}.txt" -f [System.Guid]::NewGuid())
    try {
        $out = & $Bin --data-dir $dir --reconcile-orphans 2> $errFile
        $code = $LASTEXITCODE
        $errText = if (Test-Path $errFile) { Get-Content $errFile -Raw } else { "" }
    } finally {
        if (Test-Path $errFile) { Remove-Item -Force $errFile }
    }
    $out = "$out`n$errText"
    # Stringify first: -match on an array returns matching lines
    # but does not populate $Matches -- the outcome must come from
    # one scalar string.
    $text = "$out"
    $gotOutcome = "?"
    if ($text -match '\"outcome\":\"([a-z_]+)\"') { $gotOutcome = $Matches[1] }
    $bad = @()
    if ($code -ne $ExpectedCode) { $bad += "exit $code, expected $ExpectedCode" }
    if ($gotOutcome -ne $ExpectedOutcome) { $bad += "outcome $gotOutcome, expected $ExpectedOutcome" }
    foreach ($p in $MustMatch) {
        if ($text -notmatch $p) { $bad += "missing '$p'" }
    }
    foreach ($p in $MustNotMatch) {
        if ($text -match $p) { $bad += "unexpected '$p'" }
    }
    # Council 80, condition 3: a single occurrence of a field is
    # not a per-contradiction check -- count it. A regression that
    # drops `next_step` from two of the three contradictions must
    # fail here, not pass on the one that remains.
    if ($MinCount -gt 0) {
        $n = ([regex]::Matches($text, $CountPattern)).Count
        if ($n -lt $MinCount) { $bad += "found $n occurrences of '$CountPattern', expected at least $MinCount" }
    }
    if ($bad.Count -eq 0) {
        Write-Host "${Name}: PASS (expected $ExpectedOutcome/$ExpectedCode, got $gotOutcome/$code)"
    } else {
        Write-Host "${Name}: FAIL (expected $ExpectedOutcome/$ExpectedCode, got $gotOutcome/$code -- $($bad -join '; '))"
        Write-Host "  output: $out"
        $script:failures++
    }
}

# t1: real delete decision -> clean, explained by the audit line.
Test-Fixture -Name "t1" -ExpectedOutcome "clean" -ExpectedCode 0 `
    -MustMatch @('\"explained_by\":\"audit_line\"', 'cannot be proven present') `
    -MustNotMatch @()
# t2: decision-line failure, sidecar survives -> sidecar-only
# evidence, exit 3 (never "clean": the log could not be read).
Test-Fixture -Name "t2" -ExpectedOutcome "sidecar_only" -ExpectedCode 3 `
    -MustMatch @('\"evidence\":\"sidecar_only\"', '\"explained_by\":\"sidecar\"') `
    -MustNotMatch @('\"outcome\":\"clean\"')
# t3: all three contradictions, each with its next step -- the
# count check (not a single occurrence) is the guard: a
# regression dropping `next_step` from two contradictions must
# fail (council 80, condition 3).
Test-Fixture -Name "t3" -ExpectedOutcome "contradictions" -ExpectedCode 3 `
    -MustMatch @('line_without_file', 'file_without_line', 'live_file_missing') `
    -MustNotMatch @() -CountPattern '\"next_step\":' -MinCount 3
# t4: fresh dir, no snapshot, no lines -> clean (no record means
# no expectation, not a contradiction).
Test-Fixture -Name "t4" -ExpectedOutcome "clean" -ExpectedCode 0 `
    -MustMatch @('cannot be proven present') `
    -MustNotMatch @()

if ($failures -eq 0) {
    Write-Host "rehearsal: 4/4 PASS"
} else {
    throw "rehearsal: $failures/4 FAIL"
}
