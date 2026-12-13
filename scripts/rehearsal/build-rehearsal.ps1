#!/usr/bin/env pwsh
# build-rehearsal.ps1 -- build the four morning-rehearsal fixtures
# (cycle 141, council 79 idea A, approved directly).
#
# Rebuilds the four live t1-t4 states from cycle 140 under <Root>
# from the recheck-consumer fixtures, using the REAL boot-scan
# binary wherever a state comes from a real command (t1/t2
# decisions, t3 keep + delete decisions). t3/t4 hand-placed parts
# are files only, exactly as in CI boot13. The fixtures are BUILT,
# never stored: stamps and fingerprints depend on the fixture
# bytes, and a stored copy would rot.
#
# Usage:
#   .\build-rehearsal.ps1 -Bin <path to boot-scan.exe> -Fixtures <fixtures dir> [-Root <dir>]
# Root defaults to $env:RUNNER_TEMP\rehearsal (or $env:TEMP when
# RUNNER_TEMP is unset, e.g. a local Windows dev run).
#
# Exit 0 when all four fixtures built; throws on the first failure.
# NOTE on quoting (cycle 140 lesson): inside double-quoted
# PowerShell strings the only correct escape for a quote is the
# backtick-quote (`"), never a backslash-quote. The -match
# patterns below are single-quoted REGEXES, where \" is the
# regex escape for a quote -- the two contexts differ, do not
# "fix" one to look like the other.

param(
    [Parameter(Mandatory = $true)][string]$Bin,
    [Parameter(Mandatory = $true)][string]$Fixtures,
    [string]$Root = ""
)

$ErrorActionPreference = 'Stop'

if (-not $Root) {
    $base = $env:RUNNER_TEMP
    if (-not $base) { $base = $env:TEMP }
    $Root = Join-Path $base "rehearsal"
}
if (-not (Test-Path $Bin)) { throw "build-rehearsal: boot-scan binary not found at $Bin" }
if (-not (Test-Path "$Fixtures\current-manifest.json")) { throw "build-rehearsal: fixture current-manifest.json not found under $Fixtures" }

$fp = (Get-FileHash "$Fixtures\current-manifest.json" -Algorithm SHA256).Hash

function Invoke-BootScan {
    # NEVER name the arguments parameter `$Args`: it is
    # PowerShell's automatic variable for UNBOUND arguments only,
    # and a parameter of that name does not shadow it -- `@Args`
    # then splats an empty array, so the binary runs in bare
    # scan mode (run 36 died exactly this way: t1 decision
    # exited 3 with scan JSON). The parameter is `$Arguments`.
    param([string]$Dir, [string[]]$Arguments, [int]$ExpectedCode, [string]$What)
    # stderr goes to a temp file, not `2>&1`: the decision error
    # (t2) is printed on stderr, and merging it into stdout
    # under `$ErrorActionPreference = 'Stop'` depends on
    # `PSNativeCommandErrorActionPreference` staying off -- a
    # file has no such dependency (council 80).
    $errFile = Join-Path ([System.IO.Path]::GetTempPath()) ("rehearsal-err-{0}.txt" -f [System.Guid]::NewGuid())
    try {
        $out = & $Bin --data-dir $Dir @Arguments 2> $errFile
        $code = $LASTEXITCODE
        $errText = if (Test-Path $errFile) { Get-Content $errFile -Raw } else { "" }
    } finally {
        if (Test-Path $errFile) { Remove-Item -Force $errFile }
    }
    $combined = "$out`n$errText"
    if ($code -ne $ExpectedCode) { throw "build-rehearsal: $What exited $code, expected $ExpectedCode (output: $combined)" }
    return $combined
}

# Fresh root: a stale fixture from an earlier run would teach the
# wrong state (an old sidecar, a leftover log).
if (Test-Path $Root) { Remove-Item -Recurse -Force $Root }
New-Item -ItemType Directory -Force -Path $Root | Out-Null

# t1: a real delete decision (line + sidecar + quarantine).
# Reconcile must read it clean, explained by the audit line.
New-Item -ItemType Directory -Force -Path "$Root\t1" | Out-Null
Copy-Item "$Fixtures\current-manifest.json" "$Root\t1\manifest.json"
Copy-Item "$Fixtures\current-manifest.json" "$Root\t1\manifest.target.json"
$out = Invoke-BootScan -Dir "$Root\t1" -Arguments @("--record-decision", "manifest.target.json", "--decision", "delete", "--reason", "t1 rehearsal: real delete decision", "--fingerprint", $fp) -ExpectedCode 0 -What "t1 decision"
if ($out -notmatch '\"outcome\":\"recorded\"') { throw "build-rehearsal: t1 decision printed '$out', expected outcome recorded" }
Write-Host "t1 built: real delete decision recorded"

# t2: the audit log is a directory, so the decision-line write
# fails. The move stands and the sidecar survives (cycle 140,
# council 79): the decision exits 3 and its error must name the
# live position in orphans/ and the exact replay command.
# Reconcile must then report sidecar_only, exit 3.
New-Item -ItemType Directory -Force -Path "$Root\t2" | Out-Null
Copy-Item "$Fixtures\current-manifest.json" "$Root\t2\manifest.json"
Copy-Item "$Fixtures\current-manifest.json" "$Root\t2\manifest.target.json"
New-Item -ItemType Directory -Force -Path "$Root\t2\recheck.log.jsonl" | Out-Null
$out = Invoke-BootScan -Dir "$Root\t2" -Arguments @("--record-decision", "manifest.target.json", "--decision", "delete", "--reason", "t2 rehearsal: decision-line failure", "--fingerprint", $fp) -ExpectedCode 3 -What "t2 decision"
if ($out -notmatch 'orphans/') { throw "build-rehearsal: t2 decision error printed '$out', expected it to name the live position in orphans/" }
if ($out -notmatch '--replay-decision-line') { throw "build-rehearsal: t2 decision error printed '$out', expected the replay command" }
Write-Host "t2 built: decision-line failure, move stands, sidecar survives"

# t3: all three contradictions in one dir.
# - keep decision on manifest.target.json, then the live file is
#   removed by hand -> live_file_missing (latest decision keep).
# - delete decision on manifest.pre-recover.json, then the
#   quarantined file itself is removed by hand (line + sidecar
#   still claim it) -> line_without_file.
# - a hand-placed stray quarantine, named by no line and no
#   sidecar -> file_without_line.
# The delete decision explains the pre-recover absence, so no
# fourth contradiction appears.
New-Item -ItemType Directory -Force -Path "$Root\t3\orphans" | Out-Null
Copy-Item "$Fixtures\current-manifest.json" "$Root\t3\manifest.json"
Copy-Item "$Fixtures\current-manifest.json" "$Root\t3\manifest.target.json"
Copy-Item "$Fixtures\current-manifest.json" "$Root\t3\manifest.pre-recover.json"
$out = Invoke-BootScan -Dir "$Root\t3" -Arguments @("--record-decision", "manifest.target.json", "--decision", "keep", "--reason", "t3 rehearsal: keep") -ExpectedCode 0 -What "t3 keep decision"
if ($out -notmatch '\"outcome\":\"recorded\"') { throw "build-rehearsal: t3 keep decision printed '$out', expected outcome recorded" }
$out = Invoke-BootScan -Dir "$Root\t3" -Arguments @("--record-decision", "manifest.pre-recover.json", "--decision", "delete", "--reason", "t3 rehearsal: delete", "--fingerprint", $fp) -ExpectedCode 0 -What "t3 delete decision"
if ($out -notmatch '\"outcome\":\"recorded\"') { throw "build-rehearsal: t3 delete decision printed '$out', expected outcome recorded" }
Remove-Item -Force "$Root\t3\manifest.target.json"
$q3 = Get-ChildItem "$Root\t3\orphans" -File -Filter *.orphan
if ($q3.Count -ne 1) { throw "build-rehearsal: t3 delete decision left $($q3.Count) quarantined files, expected 1" }
Remove-Item -Force $q3.FullName
Copy-Item "$Fixtures\current-manifest.json" "$Root\t3\orphans\stray.json.1700000000.orphan"
Write-Host "t3 built: three contradictions in one dir"

# t4: a fresh dir -- no snapshot, no lines. Reconcile must read it
# clean: no record means no expectation, not a contradiction.
New-Item -ItemType Directory -Force -Path "$Root\t4" | Out-Null
Write-Host "t4 built: fresh dir, no snapshot, no lines"

Write-Host "rehearsal fixtures built under $Root"
