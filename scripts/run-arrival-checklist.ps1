#!/usr/bin/env pwsh
<#
.SYNOPSIS
    One-command arrival-day wrapper for the checklist (cycle 117).
.DESCRIPTION
    Council 58, idea (c): the arrival-day operator runs ONE command
    instead of a seven-parameter invocation under time pressure. All
    arrival-day parameters live in a single JSON params file; this
    wrapper validates it, prints the exact checklist command it is
    about to run, forwards everything, and exits with the checklist's
    own exit code.

    Params file fields (all optional except as noted -- the checklist
    itself decides what a missing field means):
      data_dir, dashboard_show, frozen_package, frozen_hash,
      heartbeat_path, snapshot_command, test_command, stop_command,
      games_account, held_test_file, transcript_path.

    Fail-fast checks before anything runs: the params file must exist
    and parse; a frozen_package that is named must exist on disk (a
    typo in the installer path must fail HERE, not halfway through
    the checklist); in full mode the data dir must exist.

    -DryRun passes through, so the wrapper itself is proven on the
    cloud runner in dry-run mode before arrival day.

    ARGUMENT FORWARDING (run 5 lesson): the checklist is invoked with
    HASHTABLE splatting (@{...}), never array splatting. An array
    splat binds positionally: '-DataDir' becomes the VALUE of DataDir,
    the data-dir path becomes DashboardShow, the switch is skipped,
    and '-DashboardShow' lands literally as TranscriptPath -- which is
    exactly how run 5 ran in full mode and wrote a transcript file
    literally named "-DashboardShow". Hashtable keys bind by
    parameter name, so this cannot shift.
.PARAMETER ParamsFile
    Path to the JSON params file for the run.
.PARAMETER DryRun
    Forward --DryRun to the checklist (runner verification).
.PARAMETER TranscriptPath
    Override the transcript path from the params file.
#>
param(
    [Parameter(Mandatory = $true)][string]$ParamsFile,
    [switch]$DryRun,
    [string]$TranscriptPath = ''
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $ParamsFile)) {
    Write-Host "params file not found: $ParamsFile"
    exit 2
}
try {
    $p = Get-Content $ParamsFile -Raw | ConvertFrom-Json
}
catch {
    Write-Host "params file is not valid JSON: $($_.Exception.Message)"
    exit 2
}

if ($p.frozen_package -and -not (Test-Path $p.frozen_package)) {
    Write-Host "frozen package not found: $($p.frozen_package) -- fix the params file, do not guess"
    exit 2
}
if (-not $DryRun -and $p.data_dir -and -not (Test-Path $p.data_dir)) {
    Write-Host "guardian data dir not found: $($p.data_dir)"
    exit 2
}

$checklist = Join-Path $PSScriptRoot 'arrival-checklist.ps1'
if (-not (Test-Path $checklist)) {
    Write-Host "arrival-checklist.ps1 not found next to this wrapper: $checklist"
    exit 2
}

# Hashtable splatting: keys bind by parameter NAME (see header note).
# Array splatting would bind positionally and shift every value by one.
$checkArgs = @{}
if ($p.data_dir) { $checkArgs['DataDir'] = $p.data_dir }
if ($p.dashboard_show) { $checkArgs['DashboardShow'] = $p.dashboard_show }
if ($p.boot_scan) { $checkArgs['BootScan'] = $p.boot_scan }
if ($DryRun) { $checkArgs['DryRun'] = $true }
$transcript = $TranscriptPath
if (-not $transcript) { $transcript = $p.transcript_path }
if ($transcript) { $checkArgs['TranscriptPath'] = $transcript }
if ($p.snapshot_command) { $checkArgs['SnapshotCommand'] = $p.snapshot_command }
if ($p.test_command) { $checkArgs['TestCommand'] = $p.test_command }
if ($p.stop_command) { $checkArgs['StopCommand'] = $p.stop_command }
if ($p.frozen_package) { $checkArgs['FrozenPackage'] = $p.frozen_package }
if ($p.frozen_hash) { $checkArgs['FrozenHash'] = $p.frozen_hash }
if ($p.heartbeat_path) { $checkArgs['HeartbeatPath'] = $p.heartbeat_path }
if ($p.games_account) { $checkArgs['GamesAccount'] = $p.games_account }
if ($p.held_test_file) { $checkArgs['HeldTestFile'] = $p.held_test_file }

Write-Host "run-arrival-checklist: params from $ParamsFile"
$shown = ($checkArgs.GetEnumerator() | Sort-Object Key | ForEach-Object { "-$($_.Key) $($_.Value)" }) -join ' '
Write-Host "running: pwsh -File $checklist $shown"
& $checklist @checkArgs
exit $LASTEXITCODE
