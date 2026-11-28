# Shared log-reading helpers for the hand thin-slice spike workflow.
#
# The eye appends to eye-events.jsonl while it runs; every read
# retries on a sharing violation instead of failing the step.
# Lines that are not JSON (a torn write mid-flush) are skipped —
# the writer flushes after every line (log.rs), so a torn line is
# transient, never the steady state.
#
# SHARING RULE (council fix, run 3 — read this before touching the
# open call): the eye holds the log open with WRITE access for the
# whole run (log.rs: LogWriter keeps the handle; closed only in
# close()). Windows sharing is checked BOTH ways: a new open must
# share every access the existing handle holds. .NET's
# File.ReadAllLines opens with FileShare.Read only, so Windows
# rejects it against the live writer (ERROR_SHARING_VIOLATION —
# run 3 failed F3 on exactly this). FileShare.ReadWrite accommodates
# the writer's access. A Rust reader (File::open, share
# Read|Write|Delete) succeeds for the same reason — the eye self-test
# reads its own log live on Windows CI (22/22). Never go back to
# ReadAllLines / Get-Content defaults for this file while the eye
# is alive.

# Read all lines of a file the eye may still be appending to.
# Returns @() after 5 failed attempts (transient lock / torn write),
# never throws — polling callers rely on that.
function Read-EyeLogLines {
  param([string]$Path)
  $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
  $sr = New-Object System.IO.StreamReader($fs)
  try {
    return @($sr.ReadToEnd() -split "`r?`n")
  } finally {
    $sr.Close()
  }
}

function Read-EyeLog {
  param([string]$Path)
  $tries = 0
  while ($true) {
    try {
      $lines = Read-EyeLogLines -Path $Path
      break
    } catch {
      $tries++
      if ($tries -ge 5) { return @() }
      Start-Sleep -Milliseconds 200
    }
  }
  $out = @()
  foreach ($line in $lines) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    try { $out += ($line | ConvertFrom-Json) } catch {}
  }
  return $out
}

# True if an event of $Type for exactly $ExactPath appears within
# $TimeoutSecs. Returns a bool (latency discarded).
function Wait-EyeEvent {
  param([string]$Path, [string]$Type, [string]$ExactPath, [int]$TimeoutSecs)
  $ms = Wait-EyeEventMs -Path $Path -Type $Type -ExactPath $ExactPath -TimeoutSecs $TimeoutSecs -Since $null
  return ($null -ne $ms)
}

# Milliseconds from call time until the event appears, or $null on
# timeout. $Since (a [DateTimeOffset], optional) ignores events
# older than that instant — used after a rename, so a pre-rename
# completion of the OLD name cannot satisfy the NEW name.
function Wait-EyeEventMs {
  param([string]$Path, [string]$Type, [string]$ExactPath, [int]$TimeoutSecs, $Since)
  $t0 = [DateTimeOffset]::UtcNow
  $deadline = (Get-Date).AddSeconds($TimeoutSecs)
  while ((Get-Date) -lt $deadline) {
    $events = Read-EyeLog -Path $Path
    $hit = @($events | Where-Object {
      $_.type -eq $Type -and $_.path -eq $ExactPath -and
      # Cycle 85 (council 38 cond. 1): cast, never Parse(), a
      # ConvertFrom-Json value — Parse() of a DateTime object
      # stringifies it without its fraction (run 20 proof).
      ($null -eq $Since -or ([DateTimeOffset]$_.ts -ge $Since))
    })
    if ($hit.Count -gt 0) { return [int]([DateTimeOffset]::UtcNow - $t0).TotalMilliseconds }
    Start-Sleep -Milliseconds 500
  }
  return $null
}

# ---------------------------------------------------------------------------
# Pulse-file helpers (council 15, cycle 58, measurement run 4).
#
# The diagnostic control and monitor write timestamped disk pulses
# every 500 ms while alive (diag-control-pulse.ps1, diag-monitor.ps1).
# A pulse file is appended one ISO-8601 line per pulse; a torn final
# line (process killed mid-flush) is expected, so readers take the
# last PARSEABLE line and never invent one. Reads use the same
# FileShare.ReadWrite open as Read-EyeLogLines: the writer appends
# with the file briefly held, and a default Get-Content open can hit
# a sharing violation mid-write.
# ---------------------------------------------------------------------------

# All parseable pulse timestamps in a file (oldest first). Returns @()
# when the file is missing or unreadable after 3 attempts — never
# throws, so a missing pulse file reads as "no pulses", not as a crash.
function Read-PulseTimes {
  param([string]$Path)
  $tries = 0
  while ($true) {
    try {
      if (-not (Test-Path $Path)) { return @() }
      $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
      $sr = New-Object System.IO.StreamReader($fs)
      try { $text = $sr.ReadToEnd() } finally { $sr.Close() }
      break
    } catch {
      $tries++
      if ($tries -ge 3) { return @() }
      Start-Sleep -Milliseconds 200
    }
  }
  $times = @()
  foreach ($line in ($text -split "`r?`n")) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $t = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($line.Trim(), [ref]$t)) { $times += $t }
  }
  return $times
}

# Last parseable pulse timestamp, or $null when there is none.
function Get-LastPulse {
  param([string]$Path)
  $times = Read-PulseTimes -Path $Path
  if ($times.Count -eq 0) { return $null }
  return $times[-1]
}

# Pulse statistics for the death-bound regularity check:
# @{ count; last_ts (ISO string or $null); max_gap_secs ($null unless
# at least 2 pulses) }. A max gap > 1 s while the process was alive
# breaks the regularity assumption the death bound rests on.
function Get-PulseStats {
  param([string]$Path)
  $stats = @{ count = 0; last_ts = $null; max_gap_secs = $null }
  $times = Read-PulseTimes -Path $Path
  $stats.count = $times.Count
  if ($times.Count -eq 0) { return $stats }
  $stats.last_ts = $times[-1].ToString("o")
  $maxGap = 0
  for ($i = 1; $i -lt $times.Count; $i++) {
    $gap = ($times[$i] - $times[$i-1]).TotalSeconds
    if ($gap -gt $maxGap) { $maxGap = $gap }
  }
  if ($times.Count -gt 1) { $stats.max_gap_secs = [Math]::Round($maxGap, 3) }
  return $stats
}

# ---------------------------------------------------------------------------
# Liveness snapshot (council 16, cycle 59, run (a)).
#
# One liveness read inside the LIVE step: log lines + last log ts,
# heartbeat age, eye alive (from the held Process object — no
# Get-Process-by-pid race inside the step), control alive the same
# way, last control pulse. Returns a hashtable with the same shape
# the run-4 D2/D4 snapshots wrote to diag-liveness-*.json, so D7
# verdict logic reads it identically. Never throws: on any read
# failure the affected field is $null and the snapshot still returns.
# ---------------------------------------------------------------------------
function Get-Liveness {
  param(
    [string]$At,
    [DateTimeOffset]$StepStart,
    $EyeProc,
    $ControlProc
  )
  $logPath = "$env:EYE_DATA\eye-events.jsonl"
  $lines = 0; $lastTs = $null
  try {
    $raw = Get-Content $logPath -ErrorAction SilentlyContinue
    $lines = @($raw).Count
    if ($lines -gt 0) { $lastTs = ($raw[-1] | ConvertFrom-Json -ErrorAction SilentlyContinue).ts }
  } catch {}
  $hbAge = $null
  $hb = "$env:EYE_DATA\heartbeat.json"
  try {
    if (Test-Path $hb) {
      $ts = (Get-Content $hb -Raw | ConvertFrom-Json).ts
      # Cycle 85: cast, never Parse(), a ConvertFrom-Json value.
      $hbAge = ([DateTimeOffset]::UtcNow - [DateTimeOffset]$ts).TotalSeconds
    }
  } catch {}
  $checkTs = [DateTimeOffset]::UtcNow
  $alive = $false
  if ($null -ne $EyeProc) { $alive = -not $EyeProc.HasExited }
  $controlAlive = $false
  if ($null -ne $ControlProc) { $controlAlive = -not $ControlProc.HasExited }
  $lastControlPulse = Get-LastPulse -Path "$env:DIAG_DIR\control-pulse.log"
  return @{
    at = $At; step_start_ts = $StepStart.ToString("o"); check_ts = $checkTs.ToString("o")
    log_lines = $lines; last_ts = $lastTs; heartbeat_age_secs = $hbAge
    process_alive = $alive; control_alive = $controlAlive
    last_control_pulse_ts = $(if ($null -ne $lastControlPulse) { $lastControlPulse.ToString("o") } else { $null })
  }
}

# F3/F4 (council fix, run 2): the LOUD readability probe. Unlike
# Read-EyeLog (a polling helper that silently returns @() while the
# file is still appearing), this throws when the log file is missing
# and otherwise reports counts, so a run can never again mistake an
# unreadable log for a quiet tree. Returns a hashtable:
# @{ exists; total_lines; json_lines; has_agent_start }.
function Test-EyeLogReadable {
  param([string]$Path)
  if (-not (Test-Path $Path)) {
    throw "eye log missing: $Path"
  }
  $total = 0; $json = 0; $hasStart = $false
  try {
    $lines = Read-EyeLogLines -Path $Path
  } catch {
    throw "eye log unreadable: $Path ($($_.Exception.Message))"
  }
  foreach ($line in $lines) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $total++
    try {
      $ev = ($line | ConvertFrom-Json)
      $json++
      if ($ev.type -eq "agent.start") { $hasStart = $true }
    } catch {}
  }
  return @{ exists = $true; total_lines = $total; json_lines = $json; has_agent_start = $hasStart }
}
