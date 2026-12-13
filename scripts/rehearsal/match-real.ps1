#!/usr/bin/env pwsh
# match-real.ps1 -- match a real reconcile failure to a rehearsal
# row and print the literal work step (cycle 143, council 80
# idea B, approved directly).
#
# The morning-rehearsal pack (README.md) teaches the four rows
# t1-t4 on fixtures. A real failure is not a fixture: this script
# runs `boot-scan --reconcile-orphans` once on the REAL data dir,
# reads its JSON, names the row it matches, and prints the work
# step literally -- with the full replay command carrying
# `--data-dir <real dir>`, so the supervisor copies it verbatim
# and never replays onto the wrong dir (the --data-dir trap the
# README warns about). It never invents a step: a failure that
# matches no row prints NO ROW MATCHED with the raw output.
#
# Timing (council 80 idea C, executed here -- the idea hit its
# sunset after two untouched units, 141 and 142): every run
# appends one JSON line to timings.jsonl next to this script
# (ts, outcome, row, seconds, reconcile_exit) -- the measured
# sort time at each real use, turning the pack's time claim
# ("~30-45 min down to ~5 min", an unmeasured estimate from
# council 79) into measured numbers over time.
#
# Usage:
#   .\match-real.ps1 -Bin <path to boot-scan.exe> -DataDir <real data dir> [-TimingsLog <path>]
# TimingsLog defaults to timings.jsonl beside this script.
# Returns normally when a row matched (exit 0); throws when no
# row matched or on a usage error. All output goes through
# Write-Output (never Write-Host): the printed step is the
# script's product, and a caller -- CI above all -- must be able
# to capture it. Write-Host writes to the information stream,
# which a variable assignment never captures, so a guard
# asserting on the rows would examine an empty string
# (council 82, condition 2). NOTE: this script must never
# call `exit` -- in PowerShell `exit` ends the whole host session
# even when the script was invoked with `&`, so a CI step calling
# it would never run the lines after it (council 80, condition 2).
# (Same quoting note as run-rehearsal.ps1: -match patterns are
# single-quoted regexes, where \" escapes a quote.)

param(
    [Parameter(Mandatory = $true)][string]$Bin,
    [Parameter(Mandatory = $true)][string]$DataDir,
    [string]$TimingsLog = ""
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $Bin)) { throw "match-real: boot-scan binary not found at $Bin" }
if (-not (Test-Path $DataDir -PathType Container)) { throw "match-real: data dir not found at $DataDir" }
if (-not $TimingsLog) {
    $TimingsLog = Join-Path $PSScriptRoot "timings.jsonl"
}

# One reconcile run on the real dir, timed. stderr to a temp
# file, not `2>&1` -- merging native stderr into stdout under
# `$ErrorActionPreference = 'Stop'` depends on
# `PSNativeCommandErrorActionPreference` staying off (same
# reason as in run-rehearsal.ps1).
$errFile = Join-Path ([System.IO.Path]::GetTempPath()) ("match-real-err-{0}.txt" -f [System.Guid]::NewGuid())
$sw = [System.Diagnostics.Stopwatch]::StartNew()
try {
    $out = & $Bin --data-dir $DataDir --reconcile-orphans 2> $errFile
    $code = $LASTEXITCODE
    $errText = if (Test-Path $errFile) { Get-Content $errFile -Raw } else { "" }
} finally {
    $sw.Stop()
    if (Test-Path $errFile) { Remove-Item -Force $errFile }
}
$seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
$text = "$out`n$errText"

function Write-Timing {
    param([string]$Row, [string]$Outcome)
    $line = (@{
        ts = [DateTime]::UtcNow.ToString("o")
        outcome = $Outcome
        row = $Row
        seconds = $seconds
        reconcile_exit = $code
    } | ConvertTo-Json -Compress)
    try {
        Add-Content -Path $TimingsLog -Value $line -Encoding utf8
    } catch {
        # A measurement failure must never hide a matched row:
        # warn and continue (council 82, condition 4).
        Write-Warning "match-real: could not write timings log $TimingsLog -- continuing"
    }
}

function Write-ReplayCommand {
    param([string]$QuarantinePath)
    # The replay path is printed EXACTLY as the binary emitted
    # it -- `orphans/<name>.orphan` with a forward slash. The
    # binary requires the literal `orphans/` prefix and refuses
    # any backslash in the remainder (bootscan.rs,
    # replay_decision_line). A PowerShell-style backslash here
    # prints a command the binary refuses -- watchdog run 40
    # failed exactly that way (cycle 143). The command itself
    # always carries the full --data-dir, so a copy-paste from
    # the repo root can never replay onto the wrong dir.
    Write-Output "  & `"$Bin`" --data-dir `"$DataDir`" --replay-decision-line $QuarantinePath"
}

# Parse the reconcile JSON. Anything unparseable is a no-match:
# the script names what it saw, it never guesses a row.
$j = $null
$outcome = "?"
try {
    $j = $text | ConvertFrom-Json -ErrorAction Stop
    $outcome = $j.outcome
} catch {
    $j = $null
}

$row = "none"
if ($null -ne $j -and $outcome -eq 'clean') {
    $explainedByAudit = @($j.explained | Where-Object { $_.explained_by -eq 'audit_line' }).Count -gt 0 -or `
        @($j.orphans | Where-Object { $_.explained_by -eq 'audit_line' }).Count -gt 0
    if ($explainedByAudit -or $j.orphans.Count -gt 0 -or $j.explained.Count -gt 0) {
        # Clean with a record behind it: the real delete
        # decision, like t1. (A clean report with orphans
        # explained by a sidecar is the same shape -- a record
        # exists and nothing contradicts it.)
        $row = "t1"
    } else {
        # Clean with no record at all: the fresh dir, like t4.
        $row = "t4"
    }
} elseif ($null -ne $j -and $outcome -eq 'sidecar_only') {
    $row = "t2"
} elseif ($null -ne $j -and $outcome -eq 'contradictions') {
    $row = "t3"
}

Write-Timing -Row $row -Outcome $outcome

if ($row -eq "none") {
    Write-Output "match-real: NO ROW MATCHED (outcome $outcome, reconcile exit $code) -- sort this failure by hand, do not trust any fixture row for it"
    Write-Output "  raw output: $text"
    throw "match-real: no rehearsal row matched this failure"
}

Write-Output "match-real: row $row (outcome $outcome, reconcile exit $code, sorted in ${seconds}s)"

if ($row -eq "t1") {
    # Name what actually explains the state -- the row is a
    # training-row name, not a claim the decision was `delete`
    # (council 82, condition 3): a clean report may rest on a
    # sidecar `keep` as well as on an audit-line `delete`, and
    # the action ("no action") is the same either way.
    $bys = @(@($j.orphans | ForEach-Object { $_.explained_by }) + @($j.explained | ForEach-Object { $_.explained_by }) | Select-Object -Unique)
    Write-Output "  step: no action -- clean, a real record explains the state (explained_by: $($bys -join ', '); like t1)"
} elseif ($row -eq "t4") {
    Write-Output "  step: no action -- clean, no record at all (like t4). Note: clean means no record contradicts the observed state, not proof of presence"
} elseif ($row -eq "t2") {
    Write-Output "  step 1: the audit log could not be read (like t2) -- fix the log first, the reconcile cannot judge without it"
    $logPath = Join-Path $DataDir "recheck.log.jsonl"
    if (Test-Path $logPath -PathType Container) {
        Write-Output "  the log is a directory (it is itself the failure) -- remove it first; it holds no lines to lose:"
        Write-Output "  Remove-Item -Recurse -Force `"$logPath`""
    } else {
        Write-Output "  the log is not a directory -- restore it from backup; do not delete it: every keep decision lives only in the log"
    }
    Write-Output "  step 2: restore the decision line for each orphan that has a decision sidecar (full commands -- --data-dir included):"
    foreach ($o in $j.orphans) {
        $sidecar = Join-Path $DataDir ($o.quarantine_path + ".decision.json")
        if (Test-Path $sidecar) {
            # Read the decision first: replay refuses every
            # non-delete decision (bootscan.rs: only a delete
            # has a quarantine to replay), so a printed replay
            # command for a `keep` sidecar would fail in the
            # supervisor's hands (council 82, condition 1).
            $decision = $null
            $side = $null
            try { $side = Get-Content $sidecar -Raw | ConvertFrom-Json; $decision = $side.decision } catch { $decision = $null }
            if ($decision -eq 'delete') {
                Write-Output "  replay the decision line for $($o.name):"
                Write-ReplayCommand -QuarantinePath $o.quarantine_path
            } elseif ($decision -eq 'keep') {
                # No command can restore a keep line (verified
                # live, cycle 143): replay refuses every
                # non-delete decision, and re-record refuses
                # because the live file was moved to orphans/
                # -- the decision survives only in the sidecar.
                # After step 1 the reconcile is clean with the
                # orphan explained by the sidecar.
                Write-Output "  the decision on $($o.name) is keep -- no command can restore its line (replay refuses non-delete; re-record refuses because the live file was moved); the decision survives only in the sidecar -- do NOT delete it; after step 1, re-running the reconcile will be clean with the orphan explained by the sidecar"
            } else {
                # No readable decision -- and no command can
                # decide it either: the live file was moved to
                # orphans/, so --record-decision refuses too.
                # The supervisor must inspect the quarantine
                # file by hand and, if it must be kept, move it
                # back to the data-dir root, then record the
                # decision on the restored live file.
                Write-Output "  (orphan $($o.name) has a sidecar but no readable decision -- no replay command for it; inspect the quarantine file by hand and, if it must be kept, move it back to the data-dir root, then record the decision on the restored live file)"
            }
        } else {
            # Same: no sidecar, no command -- the live file is
            # gone, so --record-decision refuses. Manual
            # inspection first, restore then record.
            Write-Output "  (orphan $($o.name) has no decision sidecar -- no replay command for it; inspect the quarantine file by hand and, if it must be kept, move it back to the data-dir root, then record the decision on the restored live file)"
        }
    }
    Write-Output "  step 3: re-run the reconcile on the same dir:"
    Write-Output "  & `"$Bin`" --data-dir `"$DataDir`" --reconcile-orphans"
} elseif ($row -eq "t3") {
    Write-Output "  step: follow the next_step printed in each contradiction literally -- it is the named order of work:"
    foreach ($c in $j.contradictions) {
        Write-Output "  [$($c.kind)] $($c.file): $($c.next_step)"
        if ($c.kind -eq 'line_without_file' -and $null -ne $c.quarantine_path) {
            # The README's full replay command applies only
            # when the missing line was a `delete` decision.
            # The sidecar is the only witness to that -- read
            # it, never assume it.
            $sidecar = Join-Path $DataDir ($c.quarantine_path + ".decision.json")
            $decision = $null
            if (Test-Path $sidecar) {
                try { $decision = (Get-Content $sidecar -Raw | ConvertFrom-Json).decision } catch { $decision = $null }
            }
            if ($decision -eq 'delete') {
                Write-Output "  the missing line was a delete decision -- replay it (full command -- --data-dir included):"
                Write-ReplayCommand -QuarantinePath $c.quarantine_path
            } elseif ($null -ne $decision) {
                Write-Output "  (the missing line was a $decision decision, not delete -- no replay command; follow the next_step above)"
            } else {
                Write-Output "  (no decision sidecar for this quarantine path -- the decision is unknown; no replay command; follow the next_step above)"
            }
        }
    }
}

# The last native call inside this script was the reconcile
# itself, which legitimately exits 3 on a real failure -- reset
# so the runner's appended `exit $LASTEXITCODE` tail does not
# kill a CI step that called this script with `&` after it
# already printed a matched row (cycle 136 lesson).
$LASTEXITCODE = 0
