#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Seed a fake guardian data directory for the arrival dry-run (cycle 116).
.DESCRIPTION
    Writes manifest.json + counters.json + clock-watermark.json in exactly the
    format `dashboard-show` accepts, so the arrival checklist can be exercised
    on the cloud runner without a real agent install.

    The counters hash chain is computed exactly like `bimo-dashboard`:
    chain_hash = SHA256(chain_prev || canonical_json), where canonical_json
    is the fixed-order JSON without the two chain fields. The format was
    proven locally in cycle 116 (Python replication: clean fixture -> exit 0,
    tampered fixture -> exit 3 with "counters hash chain broken").

    -Tamper writes run_unchecked = 1 but keeps the chain hash computed for
    0, so the chain is stale by construction: `dashboard-show` must report
    ChainBroken and exit 3. That is the whole point of the tampered run:
    it proves the checklist script keeps going after exit 3 (spec §13).

    SAFETY (council 58, condition 3): test data must never be mistaken
    for real guardian data. The script REFUSES the real guardian data
    dir (%ProgramData%\BIMO Agent\guardian, or anything under it) unless
    -AllowRealDir is passed, and refuses to overwrite a dir whose
    manifest carries a signature other than the test signature unless
    -Force is passed. Every seeded dir also gets a TEST-DATA.txt marker.
.PARAMETER OutDir
    Directory to write the three files into (created if missing).
.PARAMETER Tamper
    Write a stale-chain counters file (run_unchecked bumped, hash not
    recomputed) instead of a valid one.
.PARAMETER AllowRealDir
    Explicit opt-in to seed the real guardian data dir. Never pass this
    on arrival day by accident.
.PARAMETER Force
    Explicit opt-in to overwrite a dir whose manifest signature is not
    the test signature.
#>
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [switch]$Tamper,
    [switch]$AllowRealDir,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

function Get-Sha256Hex([string]$Text) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
    }
    finally {
        $sha.Dispose()
    }
    return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $utf8)
}

$now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$fetched = [DateTimeOffset]::FromUnixTimeSeconds($now - 3600).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
$seedDate = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-dd')
$packageHash = Get-Sha256Hex 'bimo-pc-agent-test-package'

# --- Seed guard (council 58, condition 3) ---
$realDir = [System.IO.Path]::GetFullPath((Join-Path $env:ProgramData 'BIMO Agent\guardian'))
$outFull = [System.IO.Path]::GetFullPath($OutDir)
if (($outFull -eq $realDir -or $outFull.StartsWith("$realDir\", [System.StringComparison]::OrdinalIgnoreCase)) -and -not $AllowRealDir) {
    throw "refusing to seed the REAL guardian data dir ($outFull) -- test data must never live there; pass -AllowRealDir only if you truly mean it"
}
$existingManifest = Join-Path $OutDir 'manifest.json'
$existingCounters = Join-Path $OutDir 'counters.json'
if ((Test-Path $existingManifest) -or (Test-Path $existingCounters)) {
    $sig = ''
    if (Test-Path $existingManifest) {
        $sig = (Get-Content $existingManifest -Raw | ConvertFrom-Json).signature
    }
    if ($sig -ne 'test-signature-not-real' -and -not $Force) {
        throw "refusing to seed over existing guardian data in $OutDir (signature '$sig' is not the test signature) -- pass -Force only if you truly mean it"
    }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$manifest = @"
{
  "schema": 1,
  "version": "0.1.0-test",
  "fetched_at": "$fetched",
  "signed_at": "$fetched",
  "package_hash": "$packageHash",
  "seed_date": "$seedDate",
  "signature": "test-signature-not-real"
}
"@
Write-Utf8NoBom (Join-Path $OutDir 'manifest.json') $manifest

# Canonical JSON, fixed field order, no spaces -- byte-identical to
# Counters::canonical_json() in crates/bimo-dashboard/src/counters.rs.
$canonical = '{"schema":1,"run_unchecked":0,"known_bad_override":0,"unverified_release_current":0,"unverified_release_total":0,"hold_stuck_current":0,"hold_stuck_total":0,"updated_at":"' + $fetched + '"}'
$chainPrev = '0' * 64
$chainHash = Get-Sha256Hex ($chainPrev + $canonical)

$runUnchecked = 0
if ($Tamper) {
    # Bump the counter WITHOUT recomputing the chain: the stored hash is
    # now stale on purpose, so the reader reports ChainBroken.
    $runUnchecked = 1
}
$counters = @"
{
  "schema": 1,
  "run_unchecked": $runUnchecked,
  "known_bad_override": 0,
  "unverified_release_current": 0,
  "unverified_release_total": 0,
  "hold_stuck_current": 0,
  "hold_stuck_total": 0,
  "chain_prev": "$chainPrev",
  "chain_hash": "$chainHash",
  "updated_at": "$fetched"
}
"@
Write-Utf8NoBom (Join-Path $OutDir 'counters.json') $counters

$watermark = @"
{
  "schema": 1,
  "last_seen_unix": $now
}
"@
Write-Utf8NoBom (Join-Path $OutDir 'clock-watermark.json') $watermark

# Marker: this dir holds TEST data, never real guardian data.
Write-Utf8NoBom (Join-Path $OutDir 'TEST-DATA.txt') "TEST DATA -- seeded by seed-guardian-data.ps1 for the arrival dry run. Never real guardian data. signature: test-signature-not-real"

if ($Tamper) {
    Write-Host "seeded TAMPERED guardian data in $OutDir (run_unchecked=1, stale chain $chainHash)"
}
else {
    Write-Host "seeded CLEAN guardian data in $OutDir (chain $($chainHash.Substring(0, 12))...)"
}
