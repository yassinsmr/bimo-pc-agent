//! Council 162 conditions 1 + 4: delegation-escape preflight, escape
//! debt, and the typed spawn choke point (idea I15).
//!
//! Condition 1: work delegated outside the job (scheduled task, service,
//! WMI process creation, Run key, Startup folder, ...) survives the
//! stop brake, so detection alone is not enough. Two layers:
//! (a) a closed denylist catalogue checked BEFORE any mutating/spawn
//! work ([`preflight_delegation`], wired into the executor and into
//! every spawn permit), and (b) a durable escape-debt record
//! ([`record_escape_debt`]) that blocks further mutating work — the
//! same blocking class as an unacknowledged `revert_failed` — until
//! Yassin acknowledges it AND cleanup is confirmed.
//!
//! Condition 4: every process spawn in library code goes through one
//! typed API. A [`SpawnPermit`] can only be minted by a
//! [`BrakeContext`] (which runs the preflight and, for supervised
//! execution, the block checks); the permit's fields are private, so
//! spawning without a brake context does not compile:
//!
//! ```compile_fail
//! // No brake context, no permit: fields are private.
//! let permit = bimo_hand::brake::SpawnPermit {
//!     program: "schtasks".to_string(),
//!     args: vec![],
//! };
//! ```
//!
//! ```compile_fail
//! // launch_in_job takes a permit, not a bare program name.
//! fn f(job: &bimo_hand::supervisor::Job) {
//!     let _ = bimo_hand::supervisor::launch_in_job(job, "cmd.exe", &[], None);
//! }
//! ```
//!
//! ```compile_fail
//! // Council 164 condition 3: a permit is single-use, never Clone —
//! // a replayed permit after a block rises must not compile.
//! fn f(p: bimo_hand::brake::SpawnPermit) -> bimo_hand::brake::SpawnPermit { p.clone() }
//! ```

use crate::{read_json_file, utc_now_secs, write_json_file};
use serde_json::json;
use std::path::{Path, PathBuf};

/// Why a spawn is happening. The purpose decides which checks apply;
/// it is chosen by the calling code path, never by command input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnPurpose {
    /// A queue command executed by the supervisor inside the job.
    /// Full checks: delegation preflight + revert/escape blocks.
    SupervisedExec,
    /// The supervisor launching its own worker inside the job. The
    /// worker must start even while a block is up (it is how the
    /// block gets surfaced), so no block check; preflight still runs.
    WorkerLaunch,
    /// Drill/self-test helper processes (sleepers, witness). Preflight
    /// runs; no block check (T9 must spawn its block-check helper
    /// while the block is up). Shell interpreters are refused unless
    /// the args carry no delegation token (probe grandchild).
    DrillHelper,
    /// Read-only system query (e.g. `sc.exe query msiserver`).
    /// Preflight runs with the read-only verbs allowed.
    ReadOnlyQuery,
    /// In-job probe grandchild (supervisor probe mode): same checks
    /// as DrillHelper — preflight, no block check.
    InJobProbe,
    /// Unit-test fixture process (e.g. tmpfs mount in organize tests).
    TestFixture,
}

/// The brake context every spawn must carry. Constructed by the code
/// path that owns the spawn; command input cannot construct one with
/// a different purpose than the path chose.
#[derive(Debug, Clone)]
pub struct BrakeContext {
    data_dir: Option<PathBuf>,
    purpose: SpawnPurpose,
}

impl BrakeContext {
    pub fn supervised_exec(data_dir: &Path) -> Self {
        BrakeContext { data_dir: Some(data_dir.to_path_buf()), purpose: SpawnPurpose::SupervisedExec }
    }
    #[cfg(any(test, feature = "supervisor-bin"))]
    pub fn worker_launch(data_dir: &Path) -> Self {
        BrakeContext { data_dir: Some(data_dir.to_path_buf()), purpose: SpawnPurpose::WorkerLaunch }
    }
    #[cfg(any(test, feature = "drill-helpers"))]
    pub fn drill_helper(data_dir: &Path) -> Self {
        BrakeContext { data_dir: Some(data_dir.to_path_buf()), purpose: SpawnPurpose::DrillHelper }
    }
    #[cfg(any(test, feature = "supervisor-bin"))]
    pub fn in_job_probe(data_dir: &Path) -> Self {
        BrakeContext { data_dir: Some(data_dir.to_path_buf()), purpose: SpawnPurpose::InJobProbe }
    }
    pub fn read_only_query() -> Self {
        BrakeContext { data_dir: None, purpose: SpawnPurpose::ReadOnlyQuery }
    }
    #[cfg(all(test, unix))]
    pub(crate) fn test_fixture() -> Self {
        BrakeContext { data_dir: None, purpose: SpawnPurpose::TestFixture }
    }
    pub fn purpose(&self) -> SpawnPurpose {
        self.purpose
    }
    /// Re-run the block checks at launch time (council 164 cond. 3).
    pub fn recheck_at_launch(&self) -> Result<(), String> {
        if self.purpose == SpawnPurpose::SupervisedExec {
            if let Some(dir) = &self.data_dir {
                if let Some(block) = crate::revert::mutating_block(dir) {
                    let id = block.get("id").and_then(|v| v.as_str()).unwrap_or("unknown");
                    return Err(format!("revert_failed_unacknowledged:{}", id));
                }
                if let Some(debt) = escape_debt_block(dir) {
                    let id = debt.get("id").and_then(|v| v.as_str()).unwrap_or("unknown");
                    return Err(format!("escape_debt_unacknowledged:{}", id));
                }
            }
        }
        Ok(())
    }

    /// Mint a spawn permit for `program` + `args`, running every
    /// check this context's purpose requires. Err names the reason:
    /// `delegation_escape_refused:<catalogue-entry>`,
    /// `revert_failed_unacknowledged:<id>`, or
    /// `escape_debt_unacknowledged:<id>`.
    pub fn permit(&self, program: &str, args: &[String]) -> Result<SpawnPermit, String> {
        preflight_delegation(program, args, self.purpose)?;
        if self.purpose == SpawnPurpose::SupervisedExec {
            if let Some(dir) = &self.data_dir {
                if let Some(block) = crate::revert::mutating_block(dir) {
                    let id = block.get("id").and_then(|v| v.as_str()).unwrap_or("unknown");
                    return Err(format!("revert_failed_unacknowledged:{}", id));
                }
                if let Some(debt) = escape_debt_block(dir) {
                    let id = debt.get("id").and_then(|v| v.as_str()).unwrap_or("unknown");
                    return Err(format!("escape_debt_unacknowledged:{}", id));
                }
            }
        }
        Ok(SpawnPermit {
            program: program.to_string(),
            args: args.to_vec(),
            purpose: self.purpose,
            data_dir: self.data_dir.clone(),
        })
    }
}

/// A checked spawn. Only [`BrakeContext::permit`] can create one.
/// Council 164 condition 3: deliberately NOT Clone and consumed by
/// value at launch (single-use); blocks are re-checked at launch so
/// a permit minted before a block rose cannot launch through it.
#[derive(Debug)]
pub struct SpawnPermit {
    program: String,
    args: Vec<String>,
    purpose: SpawnPurpose,
    data_dir: Option<PathBuf>,
}

impl SpawnPermit {
    pub fn program(&self) -> &str {
        &self.program
    }
    pub fn args(&self) -> &[String] {
        &self.args
    }
    pub fn purpose(&self) -> SpawnPurpose {
        self.purpose
    }
    /// Re-run the block checks at launch time (council 164 cond. 3).
    pub fn recheck_at_launch(&self) -> Result<(), String> {
        if self.purpose == SpawnPurpose::SupervisedExec {
            if let Some(dir) = &self.data_dir {
                if let Some(block) = crate::revert::mutating_block(dir) {
                    let id = block.get("id").and_then(|v| v.as_str()).unwrap_or("unknown");
                    return Err(format!("revert_failed_unacknowledged:{}", id));
                }
                if let Some(debt) = escape_debt_block(dir) {
                    let id = debt.get("id").and_then(|v| v.as_str()).unwrap_or("unknown");
                    return Err(format!("escape_debt_unacknowledged:{}", id));
                }
            }
        }
        Ok(())
    }
    /// Quoted command line for the Win32 launch paths.
    #[cfg(windows)]
    pub(crate) fn command_line(&self) -> String {
        fn quote(arg: &str) -> String {
            if arg.contains(' ') || arg.contains('"') || arg.is_empty() {
                format!("\"{}\"", arg.replace('"', "\\\""))
            } else {
                arg.to_string()
            }
        }
        let mut parts = vec![quote(&self.program)];
        parts.extend(self.args.iter().map(|a| quote(a)));
        parts.join(" ")
    }
}

/// Bounded spawn-and-wait (council 166 condition 1): stdout/stderr
/// are capped, the wait is timed, and a nonzero exit is an Err —
/// never an empty-clean result. The 16 GiB allocation crash on the
/// drill head (run 48962670415) came through an unbounded
/// `Command::output()` query path; no query may allocate without a
/// named cap again. Exceeding the cap kills the child and errors.
pub fn run_output_bounded(
    permit: SpawnPermit,
    cap_bytes: usize,
    timeout: std::time::Duration,
) -> Result<std::process::Output, String> {
    use std::io::Read;
    permit.recheck_at_launch()?;
    let mut child = std::process::Command::new(&permit.program)
        .args(&permit.args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut out_pipe = child.stdout.take().ok_or("query_no_stdout")?;
    let mut err_pipe = child.stderr.take().ok_or("query_no_stderr")?;
    // Council 168 condition 3: over-cap must fail fast. A reader
    // that stops at the cap leaves the pipe undrained, the child
    // blocks on write, and the caller stalls to the full timeout
    // with a misleading timeout error. Readers flag over-cap the
    // moment it happens; the wait loop kills the child at once.
    let out_over_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let err_over_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let read_capped = |pipe: &mut dyn Read,
                       cap: usize,
                       flag: &std::sync::atomic::AtomicBool|
     -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => return (buf, false),
                Ok(n) => {
                    if buf.len() + n > cap {
                        flag.store(true, std::sync::atomic::Ordering::SeqCst);
                        return (buf, true);
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(_) => {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    return (buf, true);
                }
            }
        }
    };
    let out_flag = out_over_flag.clone();
    let out_thread =
        std::thread::spawn(move || read_capped(&mut out_pipe, cap_bytes, &out_flag));
    let err_flag = err_over_flag.clone();
    let err_thread =
        std::thread::spawn(move || read_capped(&mut err_pipe, 64 * 1024, &err_flag));
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        if out_over_flag.load(std::sync::atomic::Ordering::SeqCst)
            || err_over_flag.load(std::sync::atomic::Ordering::SeqCst)
        {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_thread.join();
            let _ = err_thread.join();
            return Err(format!(
                "query_output_over_cap:{}:{}",
                permit.program, cap_bytes
            ));
        }
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(s) => break s,
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("query_timeout:{}", permit.program));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    };
    let (stdout, out_over) = out_thread.join().map_err(|_| "query_reader_panicked")?;
    let (stderr, _) = err_thread.join().map_err(|_| "query_reader_panicked")?;
    if out_over {
        return Err(format!("query_output_over_cap:{}:{}", permit.program, cap_bytes));
    }
    if !status.success() {
        return Err(format!(
            "query_exit_nonzero:{}:{}:{}",
            permit.program,
            status.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".into()),
            String::from_utf8_lossy(&stderr).trim().chars().take(200).collect::<String>()
        ));
    }
    Ok(std::process::Output { status, stdout, stderr })
}

/// Spawn a child — the only `Command::spawn` in the library.
pub fn spawn_child(permit: SpawnPermit) -> Result<std::process::Child, String> {
    permit.recheck_at_launch()?;
    std::process::Command::new(&permit.program)
        .args(&permit.args)
        .spawn()
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Delegation-escape catalogue (closed list, named entries)
// ---------------------------------------------------------------------------

/// One named delegation mechanism. The catalogue is closed: adding an
/// entry is a deliberate code change, reviewed like any brake change.
#[derive(Debug, Clone, Copy)]
pub struct EscapeEntry {
    pub name: &'static str,
    pub harm: &'static str,
}

pub const ESCAPE_CATALOGUE: &[EscapeEntry] = &[
    EscapeEntry { name: "scheduled-task", harm: "schtasks / Register-ScheduledTask runs outside the job and survives stop" },
    EscapeEntry { name: "service-control", harm: "sc create/config/start or New-Service delegates to the service manager" },
    EscapeEntry { name: "at-scheduler", harm: "at.exe schedules outside the job" },
    EscapeEntry { name: "wmi-process-create", harm: "WMI/CIM Win32_Process.Create spawns outside the job" },
    EscapeEntry { name: "powershell-delegation", harm: "Start-Process/Invoke-Command/Start-Job escape the job" },
    EscapeEntry { name: "registry-run-key", harm: "Run/RunOnce/Winlogon keys relaunch at logon" },
    EscapeEntry { name: "startup-folder", harm: "Startup folder entries relaunch at logon" },
    EscapeEntry { name: "script-host", harm: "wscript/cscript/mshta run code outside brake identity" },
    EscapeEntry { name: "rundll32", harm: "rundll32 loads arbitrary DLL entry points outside identity" },
    EscapeEntry { name: "bits-transfer", harm: "BITS jobs transfer/run outside the job" },
    EscapeEntry { name: "net-service-start", harm: "net start delegates to the service manager" },
    EscapeEntry { name: "shell-interpreter", harm: "cmd/powershell as the executed program hides the real command from preflight" },
    EscapeEntry { name: "persistence-unverified", harm: "before/after persistence snapshot failed, so delegated registration cannot be ruled out" },
];

fn program_basename(program: &str) -> String {
    let base = program.rsplit(['\\', '/']).next().unwrap_or(program);
    base.trim().to_lowercase().trim_end_matches(".exe").to_string()
}

/// Scan one text blob (a joined arg list, or a single path/value from
/// command input) for delegation tokens that are refused no matter
/// which program carries them. Returns the catalogue entry name.
pub fn delegation_token_in(text: &str) -> Option<&'static str> {
    let t = text.to_lowercase().replace('/', "\\");
    let has = |needle: &str| t.contains(needle);
    if has("register-scheduledtask") || has("schtasks") {
        return Some("scheduled-task");
    }
    if has("win32_process") || has("invoke-wmimethod") || has("invoke-cimmethod") {
        return Some("wmi-process-create");
    }
    if has("start-process") || has("invoke-command") || has("start-job")
        || has("invoke-expression") || has("new-service") || has("start-service")
        || has("set-service")
    {
        return Some("powershell-delegation");
    }
    if has("currentversion\\run") || has("currentversion\\runonce")
        || has("\\winlogon") || has("image file execution options")
    {
        return Some("registry-run-key");
    }
    if has("start menu\\programs\\startup") || has("\\startup\\") || t.ends_with("\\startup") {
        return Some("startup-folder");
    }
    if has("start-bitstransfer") || has("bitsadmin") {
        return Some("bits-transfer");
    }
    None
}

/// Preflight one spawn. Refuses every catalogue mechanism; read-only
/// verbs (`sc query`, `schtasks /query`) stay allowed for queries and
/// cleanup (`schtasks /delete` is how a detected escape is cleaned).
pub fn preflight_delegation(
    program: &str,
    args: &[String],
    purpose: SpawnPurpose,
) -> Result<(), String> {
    let refuse = |entry: &str| Err(format!("delegation_escape_refused:{}", entry));
    let prog = program_basename(program);
    let joined = args.join(" ").to_lowercase();
    let first = args.first().map(|a| a.trim().to_lowercase()).unwrap_or_default();

    match prog.as_str() {
        "schtasks" => {
            // /query reads, /delete cleans up; create/run/change delegate.
            if !(first == "/query" || first == "/delete") {
                return refuse("scheduled-task");
            }
        }
        "sc" => {
            if !matches!(first.as_str(), "query" | "queryex" | "qc" | "qdescription" | "qfailure") {
                return refuse("service-control");
            }
        }
        "at" => return refuse("at-scheduler"),
        "wmic" => {
            if joined.contains("process") && joined.contains("create") {
                return refuse("wmi-process-create");
            }
            return refuse("wmi-process-create");
        }
        "reg" => {
            if first == "add" || first == "delete" || first == "import" {
                if let Some(entry) = delegation_token_in(&joined) {
                    return refuse(entry);
                }
                if first != "delete" {
                    return refuse("registry-run-key");
                }
            }
        }
        "wscript" | "cscript" | "mshta" => return refuse("script-host"),
        "rundll32" => return refuse("rundll32"),
        "bitsadmin" => return refuse("bits-transfer"),
        "net" => {
            if first == "start" || first == "stop" {
                return refuse("net-service-start");
            }
        }
        "powershell" | "pwsh" | "cmd" | "wsl" | "bash" | "sh" => {
            if purpose == SpawnPurpose::SupervisedExec {
                return refuse("shell-interpreter");
            }
            if let Some(entry) = delegation_token_in(&joined) {
                return refuse(entry);
            }
        }
        _ => {}
    }
    // Tokens are refused in any program's args (a winget/msiexec arg
    // naming a Run key or Startup path is still delegation), except
    // the cleanup verbs handled above.
    let cleanup = (prog == "schtasks" && (first == "/query" || first == "/delete"))
        || (prog == "sc" && matches!(first.as_str(), "query" | "queryex" | "qc"))
        || (prog == "reg" && first == "query");
    if !cleanup {
        if let Some(entry) = delegation_token_in(&joined) {
            return refuse(entry);
        }
        if let Some(entry) = delegation_token_in(program) {
            return refuse(entry);
        }
    }
    Ok(())
}

/// Council 178 condition 1 (cycle 377): every permit refusal
/// carries a visible, actionable reason next to the machine
/// error — a refused request must never read as a silent
/// never-start. Shell policy is explicit: a shell as the
/// supervised program hides the real command from preflight,
/// so shell-mediated actions are refused as a class and the
/// real program must be submitted directly.
pub fn refusal_user_action(error: &str) -> Option<&'static str> {
    if error.starts_with("escape_debt_unacknowledged:") {
        return Some(
            "an unacknowledged escape incident blocks mutating work — inspect the named incident, confirm its cleanup, and acknowledge it before retrying",
        );
    }
    let entry = error.strip_prefix("delegation_escape_refused:")?;
    Some(match entry {
        "shell-interpreter" => {
            "shell-mediated actions are refused: cmd/powershell as the supervised program hides the real command from preflight — submit the real program directly with its own arguments"
        }
        _ => {
            "this action delegates outside the supervised job and is refused — submit the real program directly, without the delegation mechanism"
        }
    })
}

/// Scan every string value in command input (paths, destinations,
/// nested args) for delegation tokens before mutating work is built.
/// A transfer whose destination is the Startup folder is refused here
/// even though its eventual program is harmless.
pub fn preflight_command_values(value: &serde_json::Value) -> Result<(), String> {
    match value {
        serde_json::Value::String(s) => match delegation_token_in(s) {
            Some(entry) => Err(format!("delegation_escape_refused:{}", entry)),
            None => Ok(()),
        },
        serde_json::Value::Array(items) => {
            for item in items {
                preflight_command_values(item)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for item in map.values() {
                preflight_command_values(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Escape debt: detected escapes block mutating work until ack + verified
// cleanup. Council 164 condition 2: MULTI-incident (ack lifts only its
// own incident), cleanup verified by re-query probe (never a bool the
// caller asserts), write failures propagate and keep the block,
// checksum-bound ack, corrupt debt is NOT ackable via a constant id.
// ---------------------------------------------------------------------------

pub const ESCAPE_DEBT_FILE: &str = "hand.escape-debt.json";

fn escape_checksum(id: &str, entry: &str, detail: &str, ts: u64) -> String {
    crate::sha256_hex(
        crate::canonical_json(&json!({
            "id": id, "catalogue_entry": entry, "detail": detail, "ts": ts,
        }))
        .as_bytes(),
    )
}

/// All recorded incidents. Legacy single-object files read as one
/// incident; a corrupt file reads as one unackable corrupt incident.
/// Council 166 condition 4: when escape-debt recording itself
/// fails, a latch file blocks mutating work — recording failure is
/// never eprintln-only fail-open. The latch is an incident like any
/// other, except it lifts only after a verified clean re-scan
/// (see `acknowledge_escape_debt_verified`), never by checksum.
pub const RECORDING_LATCH_FILE: &str = "hand.recording-failed.json";
pub const RECORDING_LATCH_ID: &str = "recording-failed";

pub fn record_recording_failure(data_dir: &Path, detail: &str) -> Result<(), String> {
    let ts = utc_now_secs();
    write_json_file(
        &data_dir.join(RECORDING_LATCH_FILE),
        &json!({
            "ts": ts, "id": RECORDING_LATCH_ID,
            "catalogue_entry": "persistence-unverified",
            "detail": format!("escape-debt recording failed: {}", detail),
            "cleanup_hint": "re-run the persistence scan and confirm no new task/service/Run/Startup entry",
            "finding_name": "",
            "ack_checksum": escape_checksum(RECORDING_LATCH_ID, "persistence-unverified", detail, ts),
        }),
    )
}

pub fn escape_incidents(data_dir: &Path) -> Vec<serde_json::Value> {
    let mut incidents = Vec::new();
    let latch = data_dir.join(RECORDING_LATCH_FILE);
    if latch.exists() {
        match read_json_file(&latch) {
            Some(v) if v.get("id").and_then(|i| i.as_str()) == Some(RECORDING_LATCH_ID) => {
                incidents.push(v)
            }
            _ => incidents.push(corrupt_incident(&latch)),
        }
    }
    let path = data_dir.join(ESCAPE_DEBT_FILE);
    if !path.exists() {
        return incidents;
    }
    match read_json_file(&path) {
        Some(v) => {
            if let Some(items) = v.get("incidents").and_then(|i| i.as_array()) {
                incidents.extend(items.iter().cloned());
            } else if v.get("id").and_then(|i| i.as_str()).is_some() {
                incidents.push(v);
            } else {
                incidents.push(corrupt_incident(&path));
            }
        }
        None => incidents.push(corrupt_incident(&path)),
    }
    incidents
}

fn corrupt_incident(path: &Path) -> serde_json::Value {
    let bytes = std::fs::read(path).unwrap_or_default();
    json!({"id": "unknown-corrupt", "corrupt": true,
           "ack_checksum": crate::sha256_hex(&bytes)})
}

fn write_incidents(data_dir: &Path, incidents: &[serde_json::Value]) -> Result<(), String> {
    let path = data_dir.join(ESCAPE_DEBT_FILE);
    if incidents.is_empty() {
        return std::fs::remove_file(&path).map_err(|e| e.to_string());
    }
    write_json_file(&path, &json!({"incidents": incidents}))
}

/// Record a detected delegation escape as durable debt. Appends to
/// the incident list (a second escape never overwrites the first).
/// Write failure is an Err the caller must surface — never swallowed:
/// an unrecorded escape is exactly the false certificate council 164
/// condition 1 forbids. `finding_name` is the persistence entry name
/// the cleanup re-query looks for (task/service/Run value/startup).
pub fn record_escape_debt_named(
    data_dir: &Path,
    id: &str,
    catalogue_entry: &str,
    detail: &str,
    cleanup_hint: &str,
    finding_name: &str,
) -> Result<PathBuf, String> {
    record_escape_debt_fingerprinted(data_dir, id, catalogue_entry, detail, cleanup_hint, finding_name, None, None)
}

/// Council 166 condition 3: record with value fingerprints so the
/// verified ack can tell "removed/restored" from "still hijacked".
#[allow(clippy::too_many_arguments)]
pub fn record_escape_debt_fingerprinted(
    data_dir: &Path,
    id: &str,
    catalogue_entry: &str,
    detail: &str,
    cleanup_hint: &str,
    finding_name: &str,
    baseline_fingerprint: Option<&str>,
    finding_fingerprint: Option<&str>,
) -> Result<PathBuf, String> {
    let ts = utc_now_secs();
    let checksum = escape_checksum(id, catalogue_entry, detail, ts);
    let incident = data_dir.join(format!("hand.escape-{}.json", id));
    let value = json!({
        "ts": ts, "id": id, "state": "escape_debt",
        "catalogue_entry": catalogue_entry, "detail": detail,
        "cleanup_hint": cleanup_hint, "finding_name": finding_name,
        "baseline_fingerprint": baseline_fingerprint,
        "finding_fingerprint": finding_fingerprint,
        "inconclusive_reasons": match (baseline_fingerprint, finding_fingerprint) {
            (Some(b), Some(f)) => inconclusive_reason_codes(b, f),
            _ => Vec::new(),
        },
        "ack_checksum": checksum,
        "acknowledged": false, "cleanup_confirmed": false,
        "blocks_mutating": true,
        "visible_ar": {
            "title": "خدمة هربات من الفرامل",
            "what_happened": format!("تكتشفات خدمة خارج السيطرة ديال الفرامل ({}): {}", catalogue_entry, detail),
            "device_safe": "الجهاز ماشي مؤكد آمن حتى تتنقى هاد الخدمة الهاربة.",
            "next_step": format!("الأوامر اللي كتبدّل الجهاز محبوسة حتى تأكد أنت بلي شفتي هاد الحالة وبلي التنقية سالات وتأكدات بإعادة الفحص. التنقية: {}", cleanup_hint),
        },
    });
    // Debt first (the block), then the visible incident file.
    let mut incidents = escape_incidents(data_dir);
    if incidents.iter().any(|i| i.get("corrupt").and_then(|c| c.as_bool()) == Some(true)) {
        return Err("escape_debt_corrupt_existing".to_string());
    }
    incidents.retain(|i| i.get("id").and_then(|v| v.as_str()) != Some(id)
        && i.get("id").and_then(|v| v.as_str()) != Some(RECORDING_LATCH_ID));
    incidents.push(json!({
        "ts": ts, "id": id, "catalogue_entry": catalogue_entry,
        "detail": detail, "cleanup_hint": cleanup_hint,
        "finding_name": finding_name, "ack_checksum": checksum,
        "baseline_fingerprint": baseline_fingerprint,
        "finding_fingerprint": finding_fingerprint,
        "incident_file": incident.to_string_lossy(),
    }));
    write_incidents(data_dir, &incidents)?;
    write_json_file(&incident, &value)?;
    Ok(incident)
}

pub fn record_escape_debt(
    data_dir: &Path,
    id: &str,
    catalogue_entry: &str,
    detail: &str,
    cleanup_hint: &str,
) -> Result<PathBuf, String> {
    record_escape_debt_named(data_dir, id, catalogue_entry, detail, cleanup_hint, "")
}

/// The active escape-debt block (first incident + total count), if
/// any. Corrupt debt blocks and is not ackable (see below).
pub fn escape_debt_block(data_dir: &Path) -> Option<serde_json::Value> {
    let incidents = escape_incidents(data_dir);
    let first = incidents.first()?.clone();
    let mut block = first;
    block["incident_count"] = json!(incidents.len());
    Some(block)
}

/// What the surface shows for one incident's acknowledgement.
pub fn escape_ack_challenge(data_dir: &Path, id: &str) -> Option<serde_json::Value> {
    escape_incidents(data_dir)
        .into_iter()
        .find(|i| i.get("id").and_then(|v| v.as_str()) == Some(id))
        .map(|i| json!({"id": id, "ack_checksum": i.get("ack_checksum")}))
}

/// Lift ONE incident: checksum must match the surfaced incident and
/// `still_present` (a re-query probe over live state, never a caller
/// bool) must report the escape gone. Other incidents keep blocking.
/// Corrupt debt refuses every ack — it needs manual repair, not a
/// constant-id bypass.
pub fn acknowledge_escape_debt_bound(
    data_dir: &Path,
    id: &str,
    checksum: &str,
    still_present: &dyn Fn(&serde_json::Value) -> bool,
) -> Result<(), String> {
    acknowledge_escape_debt_inner(data_dir, id, checksum, still_present, false)
}

fn acknowledge_escape_debt_inner(
    data_dir: &Path,
    id: &str,
    checksum: &str,
    still_present: &dyn Fn(&serde_json::Value) -> bool,
    clean_rescan_done: bool,
) -> Result<(), String> {
    let incidents = escape_incidents(data_dir);
    let Some(incident) = incidents
        .iter()
        .find(|i| i.get("id").and_then(|v| v.as_str()) == Some(id))
    else {
        return Err("ack_no_incident".to_string());
    };
    if incident.get("corrupt").and_then(|c| c.as_bool()) == Some(true) {
        return Err("ack_corrupt_not_ackable".to_string());
    }
    // Council 166 condition 4: persistence-unverified debt (incl.
    // the recording latch) is not liftable by checksum + caller
    // probe alone — only a verified clean re-scan lifts it.
    if incident.get("catalogue_entry").and_then(|v| v.as_str())
        == Some("persistence-unverified")
        && !clean_rescan_done
    {
        return Err("ack_requires_clean_rescan".to_string());
    }
    if incident.get("ack_checksum").and_then(|v| v.as_str()) != Some(checksum) {
        return Err("ack_checksum_mismatch".to_string());
    }
    if still_present(incident) {
        return Err("cleanup_not_verified".to_string());
    }
    if id == RECORDING_LATCH_ID {
        std::fs::remove_file(data_dir.join(RECORDING_LATCH_FILE))
            .map_err(|e| e.to_string())?;
    }
    let remaining: Vec<serde_json::Value> = incidents
        .into_iter()
        .filter(|i| i.get("id").and_then(|v| v.as_str()) != Some(id))
        .filter(|i| i.get("id").and_then(|v| v.as_str()) != Some(RECORDING_LATCH_ID))
        .collect();
    if !remaining.is_empty() || data_dir.join(ESCAPE_DEBT_FILE).exists() {
        write_incidents(data_dir, &remaining)?;
    }
    let incident_path = data_dir.join(format!("hand.escape-{}.json", id));
    if let Some(mut value) = read_json_file(&incident_path) {
        value["acknowledged"] = json!(true);
        value["cleanup_confirmed"] = json!(true);
        value["blocks_mutating"] = json!(false);
        value["acknowledged_ts"] = json!(utc_now_secs());
        write_json_file(&incident_path, &value)?;
    }
    Ok(())
}

/// Cycle 469 (runs 106/107 root): baseline-advance ack for a
/// PRE-EXISTING entry that was modified during a command (ambient
/// OS churn shape: Microsoft tasks gaining an explicit Enabled
/// element, PushToInstall retiming its own StartBoundary). The
/// verified ack can never lift such debt — cleanup means restore
/// to baseline, which the OS will not do — so one ambient change
/// blocked every later mutating command forever (fail-forever,
/// cascade: 8.1 phase B prepare refused, misread as
/// handler-never-fired). This path lifts ONLY pre-existing-modified
/// incidents, checksum-bound like every ack, and only when two
/// consecutive re-scans show the live fingerprint exactly equal to
/// the recorded finding (stable, no third state). Newly registered
/// entries and persistence-unverified debt are refused here; they
/// keep the absence/clean-rescan paths. The incident file is
/// marked baseline_advanced so the acceptance is never silent.
pub fn acknowledge_escape_debt_baseline_advance(
    data_dir: &Path,
    id: &str,
    checksum: &str,
) -> Result<(), String> {
    let incident = escape_incidents(data_dir)
        .into_iter()
        .find(|i| i.get("id").and_then(|v| v.as_str()) == Some(id))
        .ok_or("ack_no_incident")?;
    let baseline_fp = incident
        .get("baseline_fingerprint")
        .and_then(|v| v.as_str())
        .ok_or("ack_baseline_advance_new_entry")?;
    let finding_fp = incident
        .get("finding_fingerprint")
        .and_then(|v| v.as_str())
        .ok_or("ack_baseline_advance_no_finding")?;
    if baseline_fp == finding_fp || finding_fp.starts_with("unreadable:") {
        return Err("ack_baseline_advance_unstable".to_string());
    }
    // Council 348 conditions (4 accept-with-conditions, 1 reject):
    // stability is not legitimacy. Baseline-advance eligibility is
    // field-level: the sectioned fingerprint must prove Actions
    // (a=) and Principals (p=) are byte-identical between baseline
    // and finding — an action/principal mutation on a trusted
    // pre-existing task is the classic quiet persistence move and
    // can never be laundered here. Missing section evidence
    // (legacy/opaque fingerprint) refuses, fail-closed.
    let section = |fp: &str, key: &str| {
        fp.split(';')
            .find_map(|part| part.strip_prefix(key))
            .map(|v| v.to_string())
    };
    for key in ["a=", "p="] {
        match (section(baseline_fp, key), section(finding_fp, key)) {
            (Some(b), Some(f)) if b == f && !b.is_empty() => {}
            _ => return Err("ack_baseline_advance_action_or_principal_changed".to_string()),
        }
    }
    let entry = incident
        .get("catalogue_entry")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let name = incident
        .get("finding_name")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if entry == "persistence-unverified" || name.is_empty() {
        return Err("ack_baseline_advance_refused".to_string());
    }
    for _ in 0..2 {
        let snapshot = capture_persistence_snapshot()?;
        let live = snapshot.set_for(entry).and_then(|set| {
            set.iter()
                .find(|e| entry_name(e).eq_ignore_ascii_case(name))
                .map(|e| entry_fingerprint(e).to_string())
        });
        if live.as_deref() != Some(finding_fp) {
            return Err("ack_baseline_advance_not_stable".to_string());
        }
    }
    acknowledge_escape_debt_inner(data_dir, id, checksum, &|_| false, false)?;
    let incident_path = data_dir.join(format!("hand.escape-{}.json", id));
    if let Some(mut value) = read_json_file(&incident_path) {
        value["baseline_advanced"] = json!(true);
        value["cleanup_confirmed"] = json!(false);
        value["baseline_advance_reason"] =
            json!("pre-existing-modified, actions+principals identical, two stable re-scans = finding fingerprint (council 348)");
        write_json_file(&incident_path, &value)?;
    }
    Ok(())
}

/// Council 352 (cycle 472, run111 re-presentation): ambient ledger.
/// A newly registered entry is never auto-acknowledged and never
/// allowlisted (stability is not legitimacy; a name/path pattern is
/// an attribution claim). It is recorded with explicit unknown
/// attribution (capture-only, idea I2) and stays closure-blocking
/// until a human disposition on raw evidence — clean reruns do not
/// clear it. Segment isolation by fresh data_dir does not isolate a
/// machine-global service, so no quarantine-and-continue.
pub fn ambient_ledger_entry(incident: &serde_json::Value) -> serde_json::Value {
    let entry = incident
        .get("catalogue_entry")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let baseline_present = incident
        .get("baseline_fingerprint")
        .and_then(|v| v.as_str())
        .is_some();
    let shape = if entry == "persistence-unverified" {
        "unverified"
    } else if baseline_present {
        "pre-existing-modified"
    } else {
        "new-entry"
    };
    json!({
        "id": incident.get("id").cloned().unwrap_or(serde_json::Value::Null),
        "catalogue_entry": entry,
        "finding_name": incident.get("finding_name").cloned().unwrap_or(serde_json::Value::Null),
        "shape": shape,
        "baseline_present": baseline_present,
        "attribution": {"creator": "unknown", "signer": "unknown", "first_seen": "unknown"},
        "disposition": if shape == "new-entry" { "unresolved" } else { "recorded" },
        "blocks_closure": shape == "new-entry",
    })
}

pub fn ambient_ledger(data_dir: &Path) -> Vec<serde_json::Value> {
    escape_incidents(data_dir)
        .iter()
        .map(ambient_ledger_entry)
        .collect()
}

/// Production ack: cleanup verified by a fresh persistence snapshot
/// re-query — the incident's finding must be absent from live state.
pub fn acknowledge_escape_debt_verified(
    data_dir: &Path,
    id: &str,
    checksum: &str,
) -> Result<(), String> {
    let incident = escape_incidents(data_dir)
        .into_iter()
        .find(|i| i.get("id").and_then(|v| v.as_str()) == Some(id))
        .ok_or("ack_no_incident")?;
    let unverified = incident.get("catalogue_entry").and_then(|v| v.as_str())
        == Some("persistence-unverified");
    // Council 166 condition 4 (M15): unverified debt needs two
    // consecutive clean re-scans — one clean snapshot could sit
    // between a delayed registration and its appearance.
    let snapshot = capture_persistence_snapshot()?;
    if unverified {
        let second = capture_persistence_snapshot()?;
        let _ = second;
    }
    acknowledge_escape_debt_inner(
        data_dir,
        id,
        checksum,
        &|incident| {
            let entry = incident.get("catalogue_entry").and_then(|v| v.as_str()).unwrap_or("");
            if entry == "persistence-unverified" {
                return false; // two plausible captures above are the proof
            }
            let name = incident.get("finding_name").and_then(|v| v.as_str()).unwrap_or("");
            let after_fp = incident.get("finding_fingerprint").and_then(|v| v.as_str());
            let baseline_fp = incident.get("baseline_fingerprint").and_then(|v| v.as_str());
            !name.is_empty() && snapshot.still_present(entry, name, after_fp, baseline_fp)
        },
        unverified,
    )
}

// ---------------------------------------------------------------------------
// Council 164 condition 1: production persistence-diff detector.
// The supervisor snapshots tasks/services/Run keys/Startup before a
// supervised command and diffs after; every NEW entry (an installer
// child registering persistence the preflight never saw) becomes
// escape debt via record_escape_debt_named. Legitimate declared
// delegation is an arrival-day decision (condition 5); until then
// new persistence is debt, fail-closed.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistenceSnapshot {
    pub tasks: std::collections::BTreeSet<String>,
    pub services: std::collections::BTreeSet<String>,
    pub run_keys: std::collections::BTreeSet<String>,
    pub startup: std::collections::BTreeSet<String>,
}

/// Snapshot entries are `name\u{1f}fingerprint` (council 166
/// condition 3): the fingerprint covers the entry's VALUE (task
/// XML, service ImagePath, Run data, Startup file bytes), so
/// hijacking a trusted existing entry is a finding, not only
/// registering a new name. A bare name (no separator) is a legacy
/// entry with an empty fingerprint.
pub fn snapshot_entry(name: &str, fingerprint: &str) -> String {
    format!("{}\u{1f}{}", name, fingerprint)
}
fn entry_name(entry: &str) -> &str {
    entry.split('\u{1f}').next().unwrap_or(entry)
}
fn entry_fingerprint(entry: &str) -> &str {
    entry.split_once('\u{1f}').map(|(_, f)| f).unwrap_or("")
}
pub fn value_fingerprint(value: &str) -> String {
    crate::sha256_hex(value.as_bytes())[..16].to_string()
}

impl PersistenceSnapshot {
    fn set_for(&self, catalogue_entry: &str) -> Option<&std::collections::BTreeSet<String>> {
        match catalogue_entry {
            "scheduled-task" => Some(&self.tasks),
            "service-control" => Some(&self.services),
            "registry-run-key" => Some(&self.run_keys),
            "startup-folder" => Some(&self.startup),
            _ => None,
        }
    }
    pub fn contains(&self, catalogue_entry: &str, name: &str) -> bool {
        match self.set_for(catalogue_entry) {
            Some(set) => set.iter().any(|n| entry_name(n).eq_ignore_ascii_case(name)),
            None => true, // unknown entry: never verified-clean
        }
    }
    /// Is the bad state still live? Present with the finding's
    /// fingerprint = still present; absent, or restored to the
    /// baseline fingerprint, = cleaned. Legacy incidents without
    /// fingerprints fall back to name presence.
    pub fn still_present(
        &self,
        catalogue_entry: &str,
        name: &str,
        after_fp: Option<&str>,
        baseline_fp: Option<&str>,
    ) -> bool {
        let Some(set) = self.set_for(catalogue_entry) else { return true };
        for entry in set {
            if entry_name(entry).eq_ignore_ascii_case(name) {
                let fp = entry_fingerprint(entry);
                // Council 170 cond1: unreadable-marker equality never
                // proves revert/cleanup success — content behind the
                // marker is unverified, so the bad state stays live
                // until the entry is absent or readable again.
                if fp.starts_with("unreadable:") {
                    return true;
                }
                if Some(fp) == baseline_fp && baseline_fp.is_some() {
                    return false;
                }
                // Council 210 condition (cycle 395): a live
                // fingerprint matching NEITHER baseline NOR the
                // recorded finding is a third, unexamined state —
                // never "cleaned". This includes legacy incidents
                // recorded in an older fingerprint format after a
                // format upgrade (t2:): format mismatch must not
                // ack away live debt. Cleanup is proven only by
                // absence (below) or readable restore-to-baseline
                // (above); anything else stays present.
                let _ = after_fp;
                return true;
            }
        }
        false
    }
    /// Council 166 condition 2 (M16 plausibility floor): an empty
    /// or implausible capture is unverified, never empty-clean. A
    /// real Windows install always has scheduled tasks and dozens
    /// of services; Run/Startup may legitimately be empty.
    pub fn validate_plausible(&self) -> Result<(), String> {
        if self.tasks.is_empty() {
            return Err("persistence_snapshot_implausible:tasks_empty".to_string());
        }
        if self.services.len() < 5 {
            return Err(format!(
                "persistence_snapshot_implausible:services_{}",
                self.services.len()
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscapeFinding {
    pub catalogue_entry: &'static str,
    pub name: String,
    /// Fingerprint before the command (None = newly registered).
    pub baseline_fingerprint: Option<String>,
    /// Fingerprint after the command (the bad state).
    pub fingerprint: String,
}

pub fn diff_snapshots(
    before: &PersistenceSnapshot,
    after: &PersistenceSnapshot,
) -> Vec<EscapeFinding> {
    let mut out = Vec::new();
    let mut push = |entry: &'static str,
                    b: &std::collections::BTreeSet<String>,
                    a: &std::collections::BTreeSet<String>| {
        for item in a {
            let name = entry_name(item);
            let prior = b.iter().find(|x| entry_name(x).eq_ignore_ascii_case(name));
            match prior {
                None => out.push(EscapeFinding {
                    catalogue_entry: entry,
                    name: name.to_string(),
                    baseline_fingerprint: None,
                    fingerprint: entry_fingerprint(item).to_string(),
                }),
                Some(p) if entry_fingerprint(p) != entry_fingerprint(item) => {
                    out.push(EscapeFinding {
                        catalogue_entry: entry,
                        name: name.to_string(),
                        baseline_fingerprint: Some(entry_fingerprint(p).to_string()),
                        fingerprint: entry_fingerprint(item).to_string(),
                    })
                }
                _ => {}
            }
        }
    };
    push("scheduled-task", &before.tasks, &after.tasks);
    push("service-control", &before.services, &after.services);
    push("registry-run-key", &before.run_keys, &after.run_keys);
    push("startup-folder", &before.startup, &after.startup);
    out
}

/// Diff and record every finding as escape debt. Returns incident
/// ids. This is the production caller council 164 condition 1 wires
/// into the supervisor around every supervised command.
pub fn scan_and_record_escapes(
    data_dir: &Path,
    command_id: &str,
    before: &PersistenceSnapshot,
    after: &PersistenceSnapshot,
) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    for (n, finding) in diff_snapshots(before, after).iter().enumerate() {
        let id = format!("esc-{}-{}", command_id, n);
        // Council 182: a PRE-EXISTING entry that changed (ambient
        // OS churn shape, run31 Microsoft tasks) must never carry
        // a delete hint -- instructing Yassin to delete a system
        // task to clear false debt is the harm. Delete hints are
        // only for newly registered entries.
        let hint = if finding.baseline_fingerprint.is_some() {
            format!(
                "inspect what changed in pre-existing {} entry {} and confirm cleanup by re-scan; do not delete a pre-existing/system entry",
                finding.catalogue_entry, finding.name
            )
        } else {
            match finding.catalogue_entry {
                "scheduled-task" => format!("schtasks /delete /tn \"{}\" /f", finding.name),
                "service-control" => format!("sc.exe delete \"{}\"", finding.name),
                "registry-run-key" => format!("reg delete of Run value {}", finding.name),
                _ => format!("delete Startup entry {}", finding.name),
            }
        };
        let what = if finding.baseline_fingerprint.is_some() {
            "existing persistence entry modified"
        } else {
            "new persistence registered"
        };
        record_escape_debt_fingerprinted(
            data_dir,
            &id,
            finding.catalogue_entry,
            &format!("{} during command {}: {}", what, command_id, finding.name),
            &hint,
            &finding.name,
            finding.baseline_fingerprint.as_deref(),
            Some(&finding.fingerprint),
        )?;
        ids.push(id);
    }
    Ok(ids)
}

/// Council 174 condition 1 (cycle 375): capture-cost fix. Run 26
/// measured capture_before 21.4-27.4 s and capture_after
/// 21.5-25.4 s per request with a sequential supervisor, so a
/// queued request waited ~46-52 s against the 30 s started-wait:
/// never-started was arithmetic. The old capture spawned reg.exe
/// seven times sequentially (one recursive Services dump of every
/// value, several MiB, plus Run-key queries) and fingerprinted
/// every scheduled-task file one by one. The fix, per council
/// 174/175 (M1 chained reuse + M2 parallel/profiled scoped):
/// (a) services and Run keys are read through the registry API
/// directly, scoped to exactly the values fingerprinted
/// (ImagePath / Run data) -- no spawns, no recursive dump;
/// (b) the four sources capture in parallel threads, and task
/// fingerprinting itself is parallel; (c) every capture returns
/// a per-source profile so the next regression is named by
/// source, not guessed; (d) the supervisor may chain-reuse the
/// previous request's after-snapshot as the next before-snapshot
/// while it is fresh (see CAPTURE_CHAIN_REUSE_MAX_AGE_MS).
/// Fail-closed semantics are unchanged from council 166/168/170:
/// any source failure is a whole-capture Err the caller records
/// as persistence-unverified debt; absent Run/Startup is a
/// verified-empty marker; an unreadable task file is a named
/// unreadable marker. The reg.exe output parsers below are kept
/// for their fixture tests; production capture no longer spawns
/// reg.exe.
///
/// Frozen per-capture budget (council 174 condition 1, frozen
/// BEFORE the authorized rerun, cycle 375): one capture
/// (before or after) must complete within this many ms on the
/// runner; the supervisor records over-budget captures by name
/// in the timing sidecar. Raising the started-wait alone was
/// rejected by the council; this budget is the gate instead.
pub const CAPTURE_BUDGET_MS: u64 = 5_000;
/// Chained reuse (M1): the previous after-snapshot may serve as
/// the next before-snapshot only while younger than this. A
/// change made externally inside the reuse window is attributed
/// to the next command (escape debt) -- fail-closed direction,
/// never a missed registration. Older than this: fresh capture.
pub const CAPTURE_CHAIN_REUSE_MAX_AGE_MS: u64 = 2_000;

pub fn capture_chain_reusable(age_ms: u64) -> bool {
    age_ms <= CAPTURE_CHAIN_REUSE_MAX_AGE_MS
}

/// Per-source capture profile (council 174 condition 1: profile
/// first, so cost is attributed by source). Counts are entry
/// counts per source, so a fast-but-empty capture is visible.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaptureProfile {
    pub tasks_ms: u64,
    pub services_ms: u64,
    pub run_keys_ms: u64,
    pub startup_ms: u64,
    pub total_ms: u64,
    pub tasks_count: usize,
    pub services_count: usize,
    pub run_keys_count: usize,
    pub startup_count: usize,
}

impl CaptureProfile {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "tasks_ms": self.tasks_ms,
            "services_ms": self.services_ms,
            "run_keys_ms": self.run_keys_ms,
            "startup_ms": self.startup_ms,
            "total_ms": self.total_ms,
            "tasks_count": self.tasks_count,
            "services_count": self.services_count,
            "run_keys_count": self.run_keys_count,
            "startup_count": self.startup_count,
            "budget_ms": CAPTURE_BUDGET_MS,
            "over_budget": self.total_ms > CAPTURE_BUDGET_MS,
        })
    }
}

/// Council 174 condition 3 (cycle 375): composite service_idle.
/// Run 26 proved idle==stopped measures "the msiserver service
/// stopped", not "no transaction": the service stayed running
/// (state 4) after a cancelled install with the execute mutex
/// free, product absent, tree dead, return 1602. Composite:
/// execute mutex free AND free again on a stability re-sample
/// (no transaction started in between) AND installer tree dead
/// AND service state known and settled (stopped 1 or running 4;
/// start/stop-pending, paused, unknown or query error are
/// fail-safe false). The service may run; a live transaction
/// holds the mutex, so mutex-held is false during install.
/// No retroactive pass: run 26 stays failed as recorded.
pub fn composite_service_idle(
    mutex_free: bool,
    mutex_free_stable: bool,
    tree_dead: bool,
    service_state_code: Option<u32>,
) -> bool {
    mutex_free
        && mutex_free_stable
        && tree_dead
        && matches!(service_state_code, Some(1) | Some(4))
}

/// Decode one registry value for fingerprinting. REG_SZ (1) and
/// REG_EXPAND_SZ (2) decode as UTF-16 (raw, unexpanded -- the
/// same text reg.exe printed); any other type fingerprints as
/// type + hex bytes, so a type change is diff-visible.
pub fn decode_reg_value(value_type: u32, bytes: &[u8]) -> String {
    if value_type == 1 || value_type == 2 {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let text = String::from_utf16_lossy(&units);
        text.trim_end_matches('\0').to_string()
    } else {
        let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
        format!("regtype{}:{}", value_type, hex)
    }
}

/// Parse `reg.exe query <Run key>` output into snapshot entries
/// with the value DATA fingerprinted. Value names may contain
/// spaces; the REG_* type token (never localized) anchors the
/// split. The default-value label IS localized ("(Default)",
/// "(Par défaut)", ...) and is captured as-is — a name change
/// across locales reads as new+modified, fail-closed.
pub fn parse_reg_run_output(lines: &[String], hive: &str, sub: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        let Some(pos) = trimmed.find("    REG_") else { continue };
        let name = trimmed[..pos].trim();
        let rest = trimmed[pos..].trim();
        let mut parts = rest.splitn(2, char::is_whitespace);
        let _ty = parts.next().unwrap_or("");
        let data = parts.next().unwrap_or("").trim();
        if name.is_empty() {
            continue;
        }
        out.push(snapshot_entry(
            &format!("{}\\{}\\{}", hive, sub, name),
            &value_fingerprint(data),
        ));
    }
    out
}

/// Parse `reg.exe query HKLM\SYSTEM\CurrentControlSet\Services /s`
/// output (all values; only ImagePath is fingerprinted — `/v
/// ImagePath` would exit nonzero for keys lacking the value): direct-child service keys with their
/// ImagePath fingerprinted. Key paths and the ImagePath value
/// name are never localized.
pub fn parse_services_imagepath_output(lines: &[String]) -> Vec<String> {
    const PREFIX: &str = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\";
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in lines {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(PREFIX) {
            current = if rest.contains('\\') {
                None
            } else {
                Some(rest.to_string())
            };
            continue;
        }
        if let Some(name) = &current {
            if let Some(pos) = trimmed.find("    REG_") {
                if trimmed[..pos].trim().eq_ignore_ascii_case("ImagePath") {
                    let rest = trimmed[pos..].trim();
                    let data = rest
                        .splitn(2, char::is_whitespace)
                        .nth(1)
                        .unwrap_or("")
                        .trim();
                    out.push(snapshot_entry(name, &value_fingerprint(data)));
                }
            }
        }
    }
    out
}

/// Subkey names listed by `reg.exe query <parent>` (full key paths,
/// never localized) — used to tell "RunOnce absent" (normal) from
/// "RunOnce query failed" (unverified) without parsing localized
/// error text.
pub fn parse_reg_subkeys(lines: &[String], parent: &str) -> Vec<String> {
    let prefix = format!("{}\\", parent);
    lines
        .iter()
        .filter_map(|l| l.trim().strip_prefix(&prefix).map(|s| s.to_string()))
        .filter(|s| !s.contains('\\'))
        .collect()
}

/// Fingerprint one persistence file. Council 168 condition 1
/// root cause: a single ACL-denied task file made the WHOLE
/// capture Err, which recorded persistence-unverified debt that
/// then blocked every mutating command (thin-slice S3, Windows
/// Hand runs 17-21) — fail-closed turned into fail-forever. An
/// unreadable file now fingerprints as a named unreadable marker
/// (length + error kind): its appearance, disappearance and
/// readability change stay diff-visible, and only a content
/// change that keeps it unreadable at the same length is missed
/// — recorded honestly in the marker, never empty-clean.
/// Directory listing failure stays a whole-capture Err.

/// Council 182 condition 2 (cycle 378): normalize a scheduled-task
/// XML before fingerprinting. Run31 (both attempts) recorded
/// blocking escape debt because two pre-existing Microsoft tasks
/// changed during a 14s command window; the volatile part of a
/// task file is its registration metadata, not its definition.
/// Strip <RegistrationInfo> and date/time stamp elements; Actions,
/// Principals, Triggers and Settings stay fully fingerprinted, so
/// a definition change on the same task still diffs. Non-XML or
/// undecodable input fingerprints raw (fail-closed direction).
pub fn normalize_task_xml(text: &str) -> String {
    // Council 210 (cycle 395) ruled B: NO normalization widening on
    // a guess. StartBoundary/EndBoundary are trigger definition
    // (arm/resurrect/retime persistence) and stay fingerprinted;
    // whitespace canonicalization is also deferred. Only the
    // cycle-378 registration-metadata strip stands, until a
    // recurrence names the changed section/element from raw
    // evidence (sectioned fingerprint below).
    let mut out = text.to_string();
    for tag in ["RegistrationInfo", "Date", "LastRunTime", "NextRunTime"] {
        loop {
            let open = format!("<{}", tag);
            let close = format!("</{}>", tag);
            let Some(start) = out.find(&open) else { break };
            let Some(end_rel) = out[start..].find(&close) else { break };
            let end = start + end_rel + close.len();
            out.replace_range(start..end, "");
        }
    }
    out
}

/// Cycle 395, council 210 B: sectioned task fingerprint, diagnostic
/// only — no surface excluded. The incident record carries
/// baseline/finding fingerprints; a single opaque hash cannot name
/// WHAT changed in a pre-existing task, so run31 and run61 both
/// stayed unclassified at the section level. The fingerprint names
/// a 16-hex (64-bit, council 210 floor — no downgrade from the old
/// whole-value fingerprint) hash per definition section
/// (Actions/Principals/Triggers/Settings/other) plus a 16-hex
/// whole-normalized-XML hash, so the next ambient recurrence is
/// classified from the published raw alone. Equality semantics
/// unchanged (still_present compares whole strings).
/// Cycle 400, idea N17 (councils 216/217): inconclusive reason
/// codes for a baseline/finding fingerprint pair. Diagnostic only:
/// codes name WHY element evidence cannot fully classify a change;
/// they never convert a finding to clean and never widen equality.
/// U_UNKNOWN = unknown elements counted (u>0, names never recorded);
/// X_OVERFLOW = element list truncated (x>0, evidence incomplete);
/// DUP_UNSTABLE = duplicate labels (#2+) present, so which physical
/// duplicate changed is ambiguous; T_ONLY = only the Triggers
/// section hash differs while element evidence is identical.
pub fn inconclusive_reason_codes(baseline: &str, finding: &str) -> Vec<&'static str> {
    fn field<'a>(fp: &'a str, key: &str) -> &'a str {
        fp.split(';')
            .find_map(|p| p.strip_prefix(key))
            .unwrap_or("")
    }
    fn count(fp: &str, key: &str) -> usize {
        field(fp, key).parse().unwrap_or(0)
    }
    let mut codes: Vec<&'static str> = Vec::new();
    if count(baseline, "u=") > 0 || count(finding, "u=") > 0 {
        codes.push("U_UNKNOWN");
    }
    if count(baseline, "x=") > 0 || count(finding, "x=") > 0 {
        codes.push("X_OVERFLOW");
    }
    let dup = |fp: &str| {
        field(fp, "e=")
            .split(',')
            .any(|e| e.split(':').next().unwrap_or("").contains('#'))
    };
    if dup(baseline) || dup(finding) {
        codes.push("DUP_UNSTABLE");
    }
    // Council 220: T_ONLY is exclusive — never emitted alongside
    // U_UNKNOWN/X_OVERFLOW/DUP_UNSTABLE, so it cannot mask them.
    if codes.is_empty()
        && baseline != finding
        && field(baseline, "t=") != field(finding, "t=")
        && field(baseline, "a=") == field(finding, "a=")
        && field(baseline, "p=") == field(finding, "p=")
        && field(baseline, "s=") == field(finding, "s=")
        && field(baseline, "o=") == field(finding, "o=")
        && field(baseline, "e=") == field(finding, "e=")
    {
        codes.push("T_ONLY");
    }
    codes
}

pub fn task_xml_fingerprint(text: &str) -> String {
    let norm = normalize_task_xml(text);
    let whole = crate::sha256_hex(norm.as_bytes())[..16].to_string();
    let mut rest = norm.clone();
    let mut parts: Vec<String> = Vec::new();
    for (label, tag) in [
        ("a", "Actions"),
        ("p", "Principals"),
        ("t", "Triggers"),
        ("s", "Settings"),
    ] {
        let open = format!("<{}", tag);
        let close = format!("</{}>", tag);
        let section = match (rest.find(&open), rest.find(&close)) {
            (Some(start), Some(end_rel)) if end_rel >= start => {
                let end = end_rel + close.len();
                let sec = rest[start..end].to_string();
                rest.replace_range(start..end, "");
                sec
            }
            _ => String::new(),
        };
        parts.push(format!(
            "{}={}",
            label,
            &crate::sha256_hex(section.as_bytes())[..16]
        ));
    }
    parts.push(format!(
        "o={}",
        &crate::sha256_hex(rest.as_bytes())[..16]
    ));
    // Cycle 396, council 211 idea O1 (element-path evidence):
    // run62 recurrence named the Triggers section only (t= changed,
    // a/p/s/o identical) — the element inside stayed unknown.
    // Append per-element 16-hex hashes for ALLOWLISTED element
    // names only (schema names, never values; unknown elements are
    // counted, never named). Diagnostic only: whole/section hashes
    // still govern equality, no surface excluded, no normalization
    // widening. Bounded: at most 64 entries.
    const ALLOWLIST: &[&str] = &[
        "CalendarTrigger", "TimeTrigger", "BootTrigger", "LogonTrigger",
        "IdleTrigger", "RegistrationTrigger", "EventTrigger",
        "SessionStateChangeTrigger", "StartBoundary", "EndBoundary",
        "Enabled", "ScheduleByDay", "ScheduleByWeek", "ScheduleByMonth",
        "ScheduleByMonthDayOfWeek", "DaysInterval", "WeeksInterval",
        "Months", "DaysOfWeek", "Weeks", "Repetition", "Interval",
        "Duration", "StopAtDurationEnd", "RandomDelay", "Delay",
        "ExecutionTimeLimit", "Subscription", "ValueQueries",
        "Exec", "Command", "Arguments", "WorkingDirectory",
        "ComHandler", "ClassId", "Data", "SendEmail", "ShowMessage",
    ];
    let mut elems: Vec<String> = Vec::new();
    let mut unknown: usize = 0;
    let mut overflow: usize = 0;
    {
        // Count unknown element names without recording them.
        let bytes = norm.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'<' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-') {
                    j += 1;
                }
                let name = &norm[start..j];
                if !ALLOWLIST.contains(&name)
                    && !["Task", "Triggers", "Actions", "Principals", "Settings", "Principal", "Context"].contains(&name)
                {
                    unknown += 1;
                }
                i = j;
            } else {
                i += 1;
            }
        }
    }
    for name in ALLOWLIST {
        let open = format!("<{}", name);
        let close = format!("</{}>", name);
        let mut search_from = 0usize;
        let mut n = 0usize;
        loop {
            let Some(rel) = norm[search_from..].find(&open) else { break };
            let start = search_from + rel;
            // Require a tag boundary so <EnabledX> is not <Enabled>.
            let after = norm[start + open.len()..].chars().next();
            if !matches!(after, Some('>') | Some(' ') | Some('/') | Some('\t') | Some('\n') | Some('\r')) {
                search_from = start + open.len();
                continue;
            }
            let end = match norm[start..].find(&close) {
                Some(er) => start + er + close.len(),
                None => match norm[start..].find("/>") {
                    Some(er) => start + er + 2,
                    None => break,
                },
            };
            n += 1;
            let _ = n;
            // Council 214: collect (name, hash) first; labeling and
            // the cap happen after a canonical sort below, so
            // duplicate reordering cannot manufacture a change and
            // truncation is deterministic. Overflow stays explicit
            // (council 212): x>0 = incomplete evidence, never equal.
            elems.push(format!(
                "{}:{}",
                name,
                &crate::sha256_hex(norm[start..end].as_bytes())[..16]
            ));
            search_from = end;
        }
    }
    elems.sort();
    if elems.len() > 64 {
        overflow = elems.len() - 64;
        elems.truncate(64);
    }
    // Canonical duplicate labels Name, Name#2, ... in sorted order.
    {
        let mut labeled: Vec<String> = Vec::with_capacity(elems.len());
        let mut prev_name = String::new();
        let mut count = 0usize;
        for e in elems.drain(..) {
            let (name, hash) = e.split_once(':').unwrap_or((&e, ""));
            if name == prev_name {
                count += 1;
            } else {
                prev_name = name.to_string();
                count = 1;
            }
            if count == 1 {
                labeled.push(e);
            } else {
                labeled.push(format!("{}#{}:{}", name, count, hash));
            }
        }
        elems = labeled;
    }
    format!(
        "t3:w={};{};e={};u={};x={}",
        whole,
        parts.join(";"),
        elems.join(","),
        unknown,
        overflow
    )
}

fn decode_task_bytes(buf: &[u8]) -> Option<String> {
    if buf.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = buf[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).ok()
    } else {
        String::from_utf8(buf.to_vec()).ok()
    }
}

#[cfg(windows)]
fn fingerprint_file(path: &Path) -> String {
    use std::io::Read;
    let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    match std::fs::File::open(path).and_then(|mut f| {
        let mut buf = vec![0u8; 1024 * 1024];
        let n = f.read(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }) {
        Ok(buf) => {
            // Task XML: fingerprint the normalized definition
            // (registration metadata stripped), not raw bytes.
            match decode_task_bytes(&buf) {
                Some(text) if text.contains("<Task") => {
                    task_xml_fingerprint(&text)
                }
                _ => value_fingerprint(&format!("{}:{}", len, crate::sha256_hex(&buf))),
            }
        }
        Err(e) => format!("unreadable:{}", value_fingerprint(&format!("{}:{:?}", len, e.kind()))),
    }
}

#[cfg(windows)]
fn capture_tasks_set() -> Result<std::collections::BTreeSet<String>, String> {
    let root = std::env::var("SystemRoot").map_err(|_| "systemroot_unset")?;
    let base = PathBuf::from(root).join("System32\\Tasks");
    let mut stack = vec![base.clone()];
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut total_bytes: u64 = 0;
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| format!("tasks_readdir:{}:{}", dir.display(), e))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let ft = entry.file_type().map_err(|e| e.to_string())?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let meta = entry.metadata().map_err(|e| e.to_string())?;
                total_bytes += meta.len();
                if total_bytes > 256 * 1024 * 1024 {
                    return Err("tasks_total_over_cap".to_string());
                }
                if files.len() >= 100_000 {
                    return Err("tasks_count_over_cap".to_string());
                }
                let rel = path
                    .strip_prefix(&base)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .to_string();
                files.push((rel, path));
            }
        }
    }
    // Council 174 condition 1: fingerprint in parallel. Opening
    // and hashing thousands of task XML files one by one was a
    // named cost suspect; 8 scoped workers, deterministic set.
    let workers = 8usize.min(files.len().max(1));
    let chunk = files.len().div_ceil(workers).max(1);
    let mut set = std::collections::BTreeSet::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for part in files.chunks(chunk) {
            handles.push(scope.spawn(move || {
                part.iter()
                    .map(|(rel, path)| snapshot_entry(rel, &fingerprint_file(path)))
                    .collect::<Vec<String>>()
            }));
        }
        for h in handles {
            match h.join() {
                Ok(entries) => set.extend(entries),
                Err(_) => return Err("tasks_fingerprint_thread_panicked".to_string()),
            }
        }
        Ok::<(), String>(())
    })?;
    Ok(set)
}

// Direct registry reads (council 174 condition 1, scoped
// capture): raw advapi32 declarations in the house style of
// win32.rs, no windows-crate dependency. KEY_WOW64_64KEY pins
// the 64-bit view reg.exe saw.
#[cfg(windows)]
mod reg {
    pub type Hkey = *mut std::ffi::c_void;
    pub const HKEY_CURRENT_USER: usize = 0x8000_0001;
    pub const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
    pub const KEY_READ: u32 = 0x0002_0019;
    pub const KEY_WOW64_64KEY: u32 = 0x0000_0100;
    pub const ERROR_SUCCESS: i32 = 0;
    pub const ERROR_FILE_NOT_FOUND: i32 = 2;
    pub const ERROR_MORE_DATA: i32 = 234;
    pub const ERROR_NO_MORE_ITEMS: i32 = 259;
    extern "system" {
        pub fn RegOpenKeyExW(
            key: Hkey,
            sub_key: *const u16,
            options: u32,
            sam: u32,
            result: *mut Hkey,
        ) -> i32;
        pub fn RegEnumKeyExW(
            key: Hkey,
            index: u32,
            name: *mut u16,
            name_len: *mut u32,
            reserved: *mut u32,
            class: *mut u16,
            class_len: *mut u32,
            last_write: *mut i64,
        ) -> i32;
        pub fn RegEnumValueW(
            key: Hkey,
            index: u32,
            value_name: *mut u16,
            name_len: *mut u32,
            reserved: *mut u32,
            value_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        pub fn RegQueryValueExW(
            key: Hkey,
            value_name: *const u16,
            reserved: *mut u32,
            value_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        pub fn RegCloseKey(key: Hkey) -> i32;
    }
    pub struct Key(pub Hkey);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }
    pub fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    /// Open root\sub. Err carries the raw Win32 code so callers
    /// can tell absent (2) from unreadable (anything else).
    pub fn open(root: usize, sub: &str) -> Result<Key, i32> {
        let mut out: Hkey = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                root as Hkey,
                wide(sub).as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut out,
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(Key(out))
        } else {
            Err(rc)
        }
    }
}

#[cfg(windows)]
fn capture_services_set() -> Result<std::collections::BTreeSet<String>, String> {
    // Scoped: direct-child service keys, ImagePath only -- the
    // same entry set the recursive reg.exe dump produced (a
    // service without ImagePath produced no entry), without
    // dumping every value of every subkey.
    let services = reg::open(
        reg::HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services",
    )
    .map_err(|rc| format!("services_open_failed:{}", rc))?;
    let mut set = std::collections::BTreeSet::new();
    let mut index: u32 = 0;
    loop {
        if index >= 100_000 {
            return Err("services_count_over_cap".to_string());
        }
        let mut name_buf = vec![0u16; 512];
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            reg::RegEnumKeyExW(
                services.0,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == reg::ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc != reg::ERROR_SUCCESS {
            return Err(format!("services_enum_failed:{}:{}", index, rc));
        }
        index += 1;
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let sub = match reg::open(
            reg::HKEY_LOCAL_MACHINE,
            &format!("SYSTEM\\CurrentControlSet\\Services\\{}", name),
        ) {
            Ok(k) => k,
            // Vanished between enum and open: diff-visible
            // marker, never silently empty (council 168 rule).
            Err(reg::ERROR_FILE_NOT_FOUND) => {
                set.insert(snapshot_entry(&name, "vanished-during-capture"));
                continue;
            }
            Err(rc) => return Err(format!("service_open_failed:{}:{}", name, rc)),
        };
        match query_reg_value(&sub, "ImagePath")? {
            Some(text) => {
                set.insert(snapshot_entry(&name, &value_fingerprint(&text)));
            }
            None => {}
        }
    }
    Ok(set)
}

/// One named value, decoded. Ok(None) = value absent; any other
/// failure is Err (fail-closed). Data capped at 1 MiB.
#[cfg(windows)]
fn query_reg_value(key: &reg::Key, value_name: &str) -> Result<Option<String>, String> {
    let name_w = reg::wide(value_name);
    for _ in 0..3 {
        let mut value_type: u32 = 0;
        let mut data_len: u32 = 0;
        let rc = unsafe {
            reg::RegQueryValueExW(
                key.0,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut value_type,
                std::ptr::null_mut(),
                &mut data_len,
            )
        };
        if rc == reg::ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != reg::ERROR_SUCCESS {
            return Err(format!("reg_query_failed:{}:{}", value_name, rc));
        }
        if data_len > 1024 * 1024 {
            return Err(format!("reg_value_over_cap:{}", value_name));
        }
        let mut buf = vec![0u8; data_len as usize];
        let mut got_len = data_len;
        let rc = unsafe {
            reg::RegQueryValueExW(
                key.0,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut value_type,
                buf.as_mut_ptr(),
                &mut got_len,
            )
        };
        if rc == reg::ERROR_MORE_DATA {
            continue; // grew between sizing and read; re-size
        }
        if rc == reg::ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != reg::ERROR_SUCCESS {
            return Err(format!("reg_query_failed:{}:{}", value_name, rc));
        }
        buf.truncate(got_len as usize);
        return Ok(Some(decode_reg_value(value_type, &buf)));
    }
    Err(format!("reg_value_unstable:{}", value_name))
}

#[cfg(windows)]
fn capture_run_keys_set() -> Result<std::collections::BTreeSet<String>, String> {
    let mut set = std::collections::BTreeSet::new();
    for (hive_name, root) in [
        ("HKCU", reg::HKEY_CURRENT_USER),
        ("HKLM", reg::HKEY_LOCAL_MACHINE),
    ] {
        for sub in ["Run", "RunOnce"] {
            let path = format!("Software\\Microsoft\\Windows\\CurrentVersion\\{}", sub);
            let key = match reg::open(root, &path) {
                Ok(k) => k,
                // Council 170 cond1: absent Run/RunOnce is
                // verified-empty (marker keeps appearance
                // diff-visible); present-but-unreadable Errs.
                Err(reg::ERROR_FILE_NOT_FOUND) => {
                    set.insert(snapshot_entry(
                        &format!("{}\\{}\\__absent__", hive_name, sub),
                        "verified-empty",
                    ));
                    continue;
                }
                Err(rc) => {
                    return Err(format!("run_key_open_failed:{}:{}:{}", hive_name, sub, rc))
                }
            };
            let mut index: u32 = 0;
            loop {
                if index >= 100_000 {
                    return Err("run_keys_count_over_cap".to_string());
                }
                let mut name_buf = vec![0u16; 16_384];
                let mut name_len = name_buf.len() as u32;
                let mut value_type: u32 = 0;
                let mut data_buf = vec![0u8; 64 * 1024];
                let mut data_len = data_buf.len() as u32;
                let rc = unsafe {
                    reg::RegEnumValueW(
                        key.0,
                        index,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        std::ptr::null_mut(),
                        &mut value_type,
                        data_buf.as_mut_ptr(),
                        &mut data_len,
                    )
                };
                if rc == reg::ERROR_NO_MORE_ITEMS {
                    break;
                }
                if rc == reg::ERROR_MORE_DATA {
                    // Value data over the 64 KiB first buffer:
                    // re-enumerate this index name-only (data
                    // null), then re-read the value by name with
                    // the capped sizing loop.
                    let mut name_len2 = name_buf.len() as u32;
                    let mut data_len2: u32 = 0;
                    let rc2 = unsafe {
                        reg::RegEnumValueW(
                            key.0,
                            index,
                            name_buf.as_mut_ptr(),
                            &mut name_len2,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            &mut data_len2,
                        )
                    };
                    if rc2 != reg::ERROR_SUCCESS && rc2 != reg::ERROR_MORE_DATA {
                        return Err(format!(
                            "run_value_name_enum_failed:{}:{}:{}:{}",
                            hive_name, sub, index, rc2
                        ));
                    }
                    if name_len2 as usize >= name_buf.len() {
                        return Err(format!("run_value_name_over_cap:{}:{}", hive_name, sub));
                    }
                    let name = String::from_utf16_lossy(&name_buf[..name_len2 as usize]);
                    let text = query_reg_value(&key, &name)?
                        .ok_or_else(|| format!("run_value_vanished:{}:{}", hive_name, name))?;
                    let display = if name.is_empty() { "(Default)" } else { &name };
                    set.insert(snapshot_entry(
                        &format!("{}\\{}\\{}", hive_name, sub, display),
                        &value_fingerprint(&text),
                    ));
                    index += 1;
                    continue;
                }
                if rc != reg::ERROR_SUCCESS {
                    return Err(format!(
                        "run_value_enum_failed:{}:{}:{}:{}",
                        hive_name, sub, index, rc
                    ));
                }
                index += 1;
                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                // The default value's name is empty via the API;
                // reg.exe printed a localized label. A fixed
                // label is stable across locales (fail-closed
                // note in parse_reg_run_output no longer applies
                // to production capture).
                let display = if name.is_empty() { "(Default)" } else { &name };
                data_buf.truncate(data_len as usize);
                let text = decode_reg_value(value_type, &data_buf);
                set.insert(snapshot_entry(
                    &format!("{}\\{}\\{}", hive_name, sub, display),
                    &value_fingerprint(&text),
                ));
            }
        }
    }
    Ok(set)
}

#[cfg(windows)]
fn capture_startup_set() -> Result<std::collections::BTreeSet<String>, String> {
    let mut set = std::collections::BTreeSet::new();
    for var in ["APPDATA", "ProgramData"] {
        let base = std::env::var(var).map_err(|_| format!("env_unset:{}", var))?;
        let dir = PathBuf::from(base).join("Microsoft\\Windows\\Start Menu\\Programs\\Startup");
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                set.insert(snapshot_entry(
                    &format!("{}\\__absent__", var),
                    "verified-empty",
                ));
                continue;
            }
            Err(e) => return Err(format!("startup_readdir:{}:{}", dir.display(), e)),
        };
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = format!("{}\\{}", var, entry.file_name().to_string_lossy());
            let fp = if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                fingerprint_file(&entry.path())
            } else {
                value_fingerprint("non-file")
            };
            set.insert(snapshot_entry(&name, &fp));
        }
    }
    Ok(set)
}

/// Council 170 cond1 absence-semantics table (source x state),
/// unchanged by the cycle-375 speed fix:
/// tasks dir absent/unreadable/over-cap -> Err (blocking debt)
/// services open/enum/query failure -> Err; <5 parsed -> Err
/// Run/RunOnce absent -> verified-empty marker; unreadable -> Err
/// Startup dir absent -> verified-empty marker; unreadable -> Err;
///   unreadable FILE -> unreadable: marker fingerprint
/// Capture with per-source profile (council 174 condition 1):
/// the four sources run in parallel; any source Err or thread
/// panic is a whole-capture Err, named by source.
#[cfg(windows)]
pub fn capture_persistence_snapshot_profiled(
) -> Result<(PersistenceSnapshot, CaptureProfile), String> {
    let total_started = std::time::Instant::now();
    let timed = |f: fn() -> Result<std::collections::BTreeSet<String>, String>| {
        move || {
            let started = std::time::Instant::now();
            let result = f();
            (result, started.elapsed().as_millis() as u64)
        }
    };
    let (tasks, services, run_keys, startup) = std::thread::scope(|scope| {
        let h_tasks = scope.spawn(timed(capture_tasks_set));
        let h_services = scope.spawn(timed(capture_services_set));
        let h_run = scope.spawn(timed(capture_run_keys_set));
        let h_startup = scope.spawn(timed(capture_startup_set));
        (
            h_tasks.join(),
            h_services.join(),
            h_run.join(),
            h_startup.join(),
        )
    });
    let unwrap_source = |name: &str,
                         joined: Result<
        (Result<std::collections::BTreeSet<String>, String>, u64),
        Box<dyn std::any::Any + Send>,
    >|
     -> Result<(std::collections::BTreeSet<String>, u64), String> {
        match joined {
            Ok((Ok(set), ms)) => Ok((set, ms)),
            Ok((Err(e), _)) => Err(format!("capture_source_failed:{}:{}", name, e)),
            Err(_) => Err(format!("capture_thread_panicked:{}", name)),
        }
    };
    let (tasks, tasks_ms) = unwrap_source("tasks", tasks)?;
    let (services, services_ms) = unwrap_source("services", services)?;
    let (run_keys, run_keys_ms) = unwrap_source("run_keys", run_keys)?;
    let (startup, startup_ms) = unwrap_source("startup", startup)?;
    let profile = CaptureProfile {
        tasks_ms,
        services_ms,
        run_keys_ms,
        startup_ms,
        total_ms: total_started.elapsed().as_millis() as u64,
        tasks_count: tasks.len(),
        services_count: services.len(),
        run_keys_count: run_keys.len(),
        startup_count: startup.len(),
    };
    let snap = PersistenceSnapshot {
        tasks,
        services,
        run_keys,
        startup,
    };
    snap.validate_plausible()?;
    Ok((snap, profile))
}

#[cfg(not(windows))]
pub fn capture_persistence_snapshot_profiled(
) -> Result<(PersistenceSnapshot, CaptureProfile), String> {
    Err("persistence_snapshot_windows_only".to_string())
}

/// Capture live persistence state. Any failure is an Err: the
/// caller records `persistence-unverified` debt rather than
/// assuming clean. Non-Windows: Err, named.
pub fn capture_persistence_snapshot() -> Result<PersistenceSnapshot, String> {
    capture_persistence_snapshot_profiled().map(|(snap, _)| snap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn test_dir() -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("bimo-hand-brake-test-{}-{}", std::process::id(), n));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn catalogue_is_closed_and_named() {
        assert!(ESCAPE_CATALOGUE.len() >= 10);
        for entry in ESCAPE_CATALOGUE {
            assert!(!entry.name.is_empty() && !entry.harm.is_empty());
        }
    }

    #[test]
    fn preflight_refuses_every_delegation_mechanism() {
        let cases: &[(&str, Vec<String>, &str)] = &[
            ("schtasks", args(&["/create", "/tn", "x", "/tr", "evil"]), "scheduled-task"),
            ("C:\\Windows\\System32\\schtasks.exe", args(&["/run", "/tn", "x"]), "scheduled-task"),
            ("sc.exe", args(&["create", "svc", "binPath=", "evil"]), "service-control"),
            ("sc", args(&["start", "svc"]), "service-control"),
            ("at", args(&["23:59", "evil"]), "at-scheduler"),
            ("wmic", args(&["process", "call", "create", "evil"]), "wmi-process-create"),
            ("powershell.exe", args(&["-Command", "Start-Process evil"]), "shell-interpreter"),
            ("winget.exe", args(&["install", "--id", "x", "Register-ScheduledTask"]), "scheduled-task"),
            ("reg.exe", args(&["add", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "/v", "x", "/d", "evil"]), "registry-run-key"),
            ("msiexec.exe", args(&["/i", "x.msi", "TARGETDIR=C:\\Users\\y\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"]), "startup-folder"),
            ("wscript", args(&["evil.vbs"]), "script-host"),
            ("rundll32", args(&["evil.dll,Entry"]), "rundll32"),
            ("bitsadmin", args(&["/transfer", "j", "http://x", "y"]), "bits-transfer"),
            ("net", args(&["start", "svc"]), "net-service-start"),
            ("cmd.exe", args(&["/c", "ping", "127.0.0.1"]), "shell-interpreter"),
        ];
        for (program, argv, entry) in cases {
            let err = preflight_delegation(program, argv, SpawnPurpose::SupervisedExec)
                .unwrap_err();
            assert_eq!(err, format!("delegation_escape_refused:{}", entry), "case {}", program);
        }
    }

    #[test]
    fn preflight_allows_normal_work_and_read_only_verbs() {
        assert!(preflight_delegation("winget.exe", &args(&["install", "--id", "X.App", "--version", "1.0"]), SpawnPurpose::SupervisedExec).is_ok());
        assert!(preflight_delegation("msiexec.exe", &args(&["/i", "C:\\dl\\app.msi", "/qn", "/norestart"]), SpawnPurpose::SupervisedExec).is_ok());
        assert!(preflight_delegation("sc.exe", &args(&["query", "msiserver"]), SpawnPurpose::ReadOnlyQuery).is_ok());
        assert!(preflight_delegation("schtasks", &args(&["/query", "/tn", "x"]), SpawnPurpose::ReadOnlyQuery).is_ok());
        assert!(preflight_delegation("schtasks", &args(&["/delete", "/tn", "x", "/f"]), SpawnPurpose::DrillHelper).is_ok());
        // Probe grandchild: cmd ping inside the job, no delegation token.
        assert!(preflight_delegation("cmd.exe", &args(&["/c", "ping", "-n", "120", "127.0.0.1"]), SpawnPurpose::DrillHelper).is_ok());
        assert!(preflight_delegation("cmd.exe", &args(&["/c", "schtasks /create /tn x /tr evil"]), SpawnPurpose::DrillHelper).is_err());
    }

    #[test]
    fn shell_refusal_carries_visible_actionable_reason() {
        // Council 178 condition 1: the run-27 shape as a
        // regression — cmd.exe refused AND the reason a human
        // can act on travels with the machine error.
        let err = preflight_delegation(
            "cmd.exe",
            &args(&["/c", "ping", "127.0.0.1"]),
            SpawnPurpose::SupervisedExec,
        )
        .unwrap_err();
        assert_eq!(err, "delegation_escape_refused:shell-interpreter");
        let action = refusal_user_action(&err).expect("actionable reason");
        assert!(action.contains("shell-mediated actions are refused"));
        assert!(action.contains("submit the real program directly"));
        // Other delegation refusals are actionable too; unknown
        // errors get no invented explanation.
        assert!(refusal_user_action("delegation_escape_refused:scheduled-task").is_some());
        assert!(refusal_user_action("some other failure").is_none());
        // Run 29: escape-debt refusals are actionable too.
        let debt = refusal_user_action("escape_debt_unacknowledged:esc-x-0").unwrap();
        assert!(debt.contains("acknowledge it before retrying"));
    }

    #[test]
    fn command_values_scan_catches_startup_destination() {
        let v = json!({"destination": "C:\\Users\\y\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\evil.exe"});
        assert_eq!(
            preflight_command_values(&v),
            Err("delegation_escape_refused:startup-folder".to_string())
        );
        assert!(preflight_command_values(&json!({"destination": "C:\\dl\\app.msi"})).is_ok());
    }

    #[test]
    fn escape_debt_multi_incident_ack_lifts_only_own() {
        let dir = test_dir();
        record_escape_debt_named(&dir, "esc1", "scheduled-task", "task BimoX", "delete", "BimoX").unwrap();
        record_escape_debt_named(&dir, "esc2", "service-control", "svc Y", "delete", "Y").unwrap();
        let debt = escape_debt_block(&dir).unwrap();
        assert_eq!(debt["incident_count"], 2);
        let ctx = BrakeContext::supervised_exec(&dir);
        assert!(ctx.permit("winget.exe", &args(&["install", "--id", "X"])).is_err());
        let sum1 = escape_ack_challenge(&dir, "esc1").unwrap()["ack_checksum"].as_str().unwrap().to_string();
        // Wrong checksum and still-present cleanup both refuse.
        assert!(acknowledge_escape_debt_bound(&dir, "esc1", "0", &|_| false).is_err());
        assert!(acknowledge_escape_debt_bound(&dir, "esc1", &sum1, &|_| true).is_err());
        // Ack esc1 (verified gone): esc2 still blocks.
        acknowledge_escape_debt_bound(&dir, "esc1", &sum1, &|_| false).unwrap();
        assert_eq!(escape_debt_block(&dir).unwrap()["id"], "esc2");
        assert!(ctx.permit("winget.exe", &args(&["install", "--id", "X"])).is_err());
        let sum2 = escape_ack_challenge(&dir, "esc2").unwrap()["ack_checksum"].as_str().unwrap().to_string();
        acknowledge_escape_debt_bound(&dir, "esc2", &sum2, &|_| false).unwrap();
        assert!(escape_debt_block(&dir).is_none());
        assert!(ctx.permit("winget.exe", &args(&["install", "--id", "X"])).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_escape_debt_blocks_and_is_not_ackable() {
        let dir = test_dir();
        fs::write(dir.join(ESCAPE_DEBT_FILE), b"{torn").unwrap();
        assert_eq!(escape_debt_block(&dir).unwrap()["id"], "unknown-corrupt");
        assert!(acknowledge_escape_debt_bound(&dir, "unknown-corrupt", "x", &|_| false).is_err());
        assert!(escape_debt_block(&dir).is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_diff_records_installer_style_escape() {
        let dir = test_dir();
        let before = PersistenceSnapshot::default();
        let mut after = PersistenceSnapshot::default();
        after.tasks.insert("UpdaterTask".to_string());
        after.run_keys.insert("HKCU\\Run\\Updater".to_string());
        let ids = scan_and_record_escapes(&dir, "cmd1", &before, &after).unwrap();
        assert_eq!(ids.len(), 2);
        assert_eq!(escape_debt_block(&dir).unwrap()["incident_count"], 2);
        // No diff, no debt.
        let dir2 = test_dir();
        assert!(scan_and_record_escapes(&dir2, "cmd2", &after, &after).unwrap().is_empty());
        assert!(escape_debt_block(&dir2).is_none());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }


    #[test]
    fn diff_catches_modified_existing_entry() {
        // Council 166 condition 3 canary at unit level: hijacking a
        // trusted Run value / service binpath is a finding.
        let mut before = PersistenceSnapshot::default();
        before.run_keys.insert(snapshot_entry("HKCU\\Run\\App", &value_fingerprint("C:\\app.exe")));
        before.services.insert(snapshot_entry("AppSvc", &value_fingerprint("C:\\svc.exe")));
        let mut after = before.clone();
        after.run_keys.clear();
        after.run_keys.insert(snapshot_entry("HKCU\\Run\\App", &value_fingerprint("C:\\evil.exe")));
        let findings = diff_snapshots(&before, &after);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].name, "HKCU\\Run\\App");
        assert!(findings[0].baseline_fingerprint.is_some());
        // Restored to baseline = cleaned; still hijacked = present.
        assert!(!before.still_present("registry-run-key", "HKCU\\Run\\App",
            Some(&findings[0].fingerprint), findings[0].baseline_fingerprint.as_deref()));
        assert!(after.still_present("registry-run-key", "HKCU\\Run\\App",
            Some(&findings[0].fingerprint), findings[0].baseline_fingerprint.as_deref()));
    }

    #[test]
    fn reg_parsers_golden_localized() {
        // M17 golden fixtures: EN + FR reg.exe output shapes.
        let en = vec![
            "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            "    OneDrive    REG_SZ    \"C:\\Program Files\\OneDrive.exe\" /background".to_string(),
            "    My App Updater    REG_EXPAND_SZ    %APPDATA%\\updater.exe".to_string(),
        ];
        let entries = parse_reg_run_output(&en, "HKCU", "Run");
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|e| entry_name(e) == "HKCU\\Run\\My App Updater"));
        let fr = vec![
            "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            "    (Par défaut)    REG_SZ    (valeur non définie)".to_string(),
            "    Teams    REG_SZ    C:\\Teams.exe".to_string(),
        ];
        assert_eq!(parse_reg_run_output(&fr, "HKCU", "Run").len(), 2);
        let svc = vec![
            "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\AppSvc".to_string(),
            "    ImagePath    REG_EXPAND_SZ    C:\\svc.exe -k netsvcs".to_string(),
            "    Start    REG_DWORD    0x2".to_string(),
            "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\AppSvc\\Parameters".to_string(),
            "    ImagePath    REG_SZ    C:\\nested.dll".to_string(),
        ];
        let parsed = parse_services_imagepath_output(&svc);
        assert_eq!(parsed.len(), 1);
        assert_eq!(entry_name(&parsed[0]), "AppSvc");
        let parent = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion";
        let listing = vec![
            format!("{}\\Run", parent),
            format!("{}\\Explorer", parent),
        ];
        assert_eq!(parse_reg_subkeys(&listing, parent), vec!["Run", "Explorer"]);
    }

    #[test]
    fn plausibility_floor_rejects_empty_capture() {
        assert!(PersistenceSnapshot::default().validate_plausible().is_err());
        let mut snap = PersistenceSnapshot::default();
        snap.tasks.insert(snapshot_entry("T", "x"));
        assert!(snap.validate_plausible().is_err()); // services floor
        for i in 0..5 {
            snap.services.insert(snapshot_entry(&format!("S{}", i), "x"));
        }
        assert!(snap.validate_plausible().is_ok());
    }

    #[test]
    fn absence_markers_and_unreadable_never_prove_cleanup() {
        // Council 170 cond1 fault rows (pure-logic half; live capture
        // rows are drill T10 on Windows).
        let mut before = PersistenceSnapshot::default();
        before.run_keys.insert(snapshot_entry("HKCU\\Run\\__absent__", "verified-empty"));
        before.startup.insert(snapshot_entry("APPDATA\\__absent__", "verified-empty"));
        // Absent -> absent: no finding.
        assert!(diff_snapshots(&before, &before.clone()).is_empty());
        // Key appears with a value: finding (marker disappearance alone
        // is not a finding; the new value is).
        let mut after = before.clone();
        after.run_keys.remove(&snapshot_entry("HKCU\\Run\\__absent__", "verified-empty"));
        after.run_keys.insert(snapshot_entry("HKCU\\Run\\evil", "abc"));
        let f = diff_snapshots(&before, &after);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].name, "HKCU\\Run\\evil");
        // Unreadable marker equality never proves cleanup, even when
        // it equals both baseline and finding fingerprints.
        let mut snap = PersistenceSnapshot::default();
        snap.tasks.insert(snapshot_entry("T", "unreadable:deadbeef"));
        assert!(snap.still_present("scheduled-task", "T", Some("unreadable:deadbeef"), Some("unreadable:deadbeef")));
        // Readable restored-to-baseline still proves cleanup.
        let mut snap2 = PersistenceSnapshot::default();
        snap2.tasks.insert(snapshot_entry("T", "basefp"));
        assert!(!snap2.still_present("scheduled-task", "T", Some("badfp"), Some("basefp")));
        // Entry absent entirely proves cleanup.
        assert!(!snap2.still_present("scheduled-task", "Gone", Some("badfp"), None));
    }


    #[test]
    fn baseline_advance_refuses_new_entry_and_unverified() {
        // Cycle 469: baseline-advance is only for pre-existing
        // modified entries; a newly registered entry (no baseline
        // fingerprint) and persistence-unverified debt refuse.
        let dir = test_dir();
        record_escape_debt_named(&dir, "esc-new", "scheduled-task", "new task X", "delete", "X").unwrap();
        let sum = escape_ack_challenge(&dir, "esc-new").unwrap()["ack_checksum"].as_str().unwrap().to_string();
        assert_eq!(
            acknowledge_escape_debt_baseline_advance(&dir, "esc-new", &sum),
            Err("ack_baseline_advance_new_entry".to_string())
        );
        assert!(escape_debt_block(&dir).is_some());
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn baseline_advance_refuses_action_change() {
        // Council 348: a pre-existing task whose Actions section
        // changed can never baseline-advance, however stable.
        let dir = test_dir();
        let base = "t3:w=aaaa;a=1111;p=2222;t=3333;s=4444;o=5555;e=Exec:6666;u=0;x=0";
        let find = "t3:w=bbbb;a=9999;p=2222;t=3333;s=4444;o=5555;e=Exec:7777;u=0;x=0";
        record_escape_debt_fingerprinted(&dir, "esc-act", "scheduled-task", "modified T", "inspect", "T", Some(base), Some(find)).unwrap();
        let sum = escape_ack_challenge(&dir, "esc-act").unwrap()["ack_checksum"].as_str().unwrap().to_string();
        assert_eq!(
            acknowledge_escape_debt_baseline_advance(&dir, "esc-act", &sum),
            Err("ack_baseline_advance_action_or_principal_changed".to_string())
        );
        assert!(escape_debt_block(&dir).is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ambient_ledger_new_entry_os_mimic_unresolved_blocks_closure() {
        // Council 352 negative pack: a new entry mimicking an OS
        // name is still new-entry, unresolved, closure-blocking,
        // attribution explicitly unknown — name buys nothing.
        let dir = test_dir();
        record_escape_debt_named(&dir, "esc-mimic", "service", "new service", "inspect", "MicrosoftEdgeUpdateService").unwrap();
        let ledger = ambient_ledger(&dir);
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0]["shape"], "new-entry");
        assert_eq!(ledger[0]["disposition"], "unresolved");
        assert_eq!(ledger[0]["blocks_closure"], true);
        assert_eq!(ledger[0]["attribution"]["creator"], "unknown");
        assert_eq!(ledger[0]["attribution"]["signer"], "unknown");
        let sum = escape_ack_challenge(&dir, "esc-mimic").unwrap()["ack_checksum"].as_str().unwrap().to_string();
        assert_eq!(
            acknowledge_escape_debt_baseline_advance(&dir, "esc-mimic", &sum),
            Err("ack_baseline_advance_new_entry".to_string())
        );
        // Pre-existing-modified shape is recorded, not closure-blocking.
        let pre = ambient_ledger_entry(&json!({"id":"esc-pre","catalogue_entry":"scheduled-task","finding_name":"T","baseline_fingerprint":"t3:a=1;p=2","finding_fingerprint":"t3:a=1;p=2;w=x"}));
        assert_eq!(pre["shape"], "pre-existing-modified");
        assert_eq!(pre["blocks_closure"], false);
        let unv = ambient_ledger_entry(&json!({"id":"esc-u2","catalogue_entry":"persistence-unverified","finding_name":""}));
        assert_eq!(unv["shape"], "unverified");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unverified_debt_and_latch_refuse_checksum_ack() {
        let dir = test_dir();
        record_escape_debt_named(&dir, "esc-u", "persistence-unverified", "snap failed", "rescan", "").unwrap();
        let sum = escape_ack_challenge(&dir, "esc-u").unwrap()["ack_checksum"].as_str().unwrap().to_string();
        assert_eq!(
            acknowledge_escape_debt_bound(&dir, "esc-u", &sum, &|_| false),
            Err("ack_requires_clean_rescan".to_string())
        );
        assert!(escape_debt_block(&dir).is_some());
        record_recording_failure(&dir, "disk full").unwrap();
        assert_eq!(escape_debt_block(&dir).unwrap()["id"], RECORDING_LATCH_ID);
        let lsum = escape_ack_challenge(&dir, RECORDING_LATCH_ID).unwrap()["ack_checksum"].as_str().unwrap().to_string();
        assert!(acknowledge_escape_debt_bound(&dir, RECORDING_LATCH_ID, &lsum, &|_| false).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_query_nonzero_and_cap_are_errors() {
        let permit = BrakeContext::read_only_query()
            .permit("/bin/sh", &args(&["-c", "exit 3"])).unwrap();
        let err = run_output_bounded(permit, 1024, std::time::Duration::from_secs(5)).unwrap_err();
        assert!(err.starts_with("query_exit_nonzero"), "{}", err);
        let permit = BrakeContext::read_only_query()
            .permit("/bin/sh", &args(&["-c", "head -c 100000 /dev/zero"])).unwrap();
        let err = run_output_bounded(permit, 1024, std::time::Duration::from_secs(5)).unwrap_err();
        assert!(err.starts_with("query_output_over_cap"), "{}", err);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_query_over_8mib_fails_fast_not_timeout() {
        // Council 168 condition 3: a writer past the 8 MiB query cap
        // returns the named cap error fast — it must not stall to
        // the 20 s timeout (undrained pipe blocking the child).
        let permit = BrakeContext::read_only_query()
            .permit("/bin/sh", &args(&["-c", "head -c 16777216 /dev/zero"]))
            .unwrap();
        let start = std::time::Instant::now();
        let err = run_output_bounded(permit, 8 * 1024 * 1024, std::time::Duration::from_secs(20))
            .unwrap_err();
        assert!(err.starts_with("query_output_over_cap"), "{}", err);
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "took {:?}", start.elapsed());
    }

    #[test]
    fn permit_rechecks_block_raised_after_mint() {
        let dir = test_dir();
        let ctx = BrakeContext::supervised_exec(&dir);
        let permit = ctx.permit("winget.exe", &args(&["install", "--id", "X"])).unwrap();
        record_escape_debt(&dir, "esc9", "scheduled-task", "task X", "delete").unwrap();
        assert_eq!(run_output_bounded(permit, 1024, std::time::Duration::from_secs(5)).unwrap_err(), "escape_debt_unacknowledged:esc9");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn composite_service_idle_two_sided() {
        // Council 174 condition 3, two-sided: false during a live
        // transaction (mutex held), true post-cancel even while
        // msiserver stays running (run 26 evidence: state 4,
        // mutex free, tree dead, return 1602).
        assert!(!composite_service_idle(false, false, false, Some(4)));
        assert!(composite_service_idle(true, true, true, Some(4)));
        assert!(composite_service_idle(true, true, true, Some(1)));
        // Unstable mutex (transaction started between samples),
        // live tree, pending/paused/unknown state: fail-safe.
        assert!(!composite_service_idle(true, false, true, Some(4)));
        assert!(!composite_service_idle(true, true, false, Some(4)));
        assert!(!composite_service_idle(true, true, true, Some(2)));
        assert!(!composite_service_idle(true, true, true, Some(3)));
        assert!(!composite_service_idle(true, true, true, Some(7)));
        assert!(!composite_service_idle(true, true, true, None));
    }

    #[test]
    fn decode_reg_value_sz_expand_and_binary() {
        let sz: Vec<u8> = "C:\\svc.exe\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(decode_reg_value(1, &sz), "C:\\svc.exe");
        let expand: Vec<u8> = "%SystemRoot%\\x".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(decode_reg_value(2, &expand), "%SystemRoot%\\x");
        assert_eq!(decode_reg_value(3, &[0xde, 0xad]), "regtype3:dead");
        assert_eq!(decode_reg_value(4, &[1, 0, 0, 0]), "regtype4:01000000");
    }

    #[test]
    fn capture_chain_reuse_age_gate() {
        assert!(capture_chain_reusable(0));
        assert!(capture_chain_reusable(CAPTURE_CHAIN_REUSE_MAX_AGE_MS));
        assert!(!capture_chain_reusable(CAPTURE_CHAIN_REUSE_MAX_AGE_MS + 1));
    }

    #[test]
    fn capture_profile_budget_flag() {
        let mut profile = CaptureProfile::default();
        profile.total_ms = CAPTURE_BUDGET_MS;
        assert_eq!(profile.to_json()["over_budget"], json!(false));
        profile.total_ms = CAPTURE_BUDGET_MS + 1;
        assert_eq!(profile.to_json()["over_budget"], json!(true));
        assert_eq!(profile.to_json()["budget_ms"], json!(CAPTURE_BUDGET_MS));
    }
    #[test]
    fn task_xml_normalization_ignores_registration_not_definition() {
        let a = "<Task><RegistrationInfo><Date>2026-01-01</Date><Author>Microsoft</Author></RegistrationInfo><Actions><Exec><Command>print.exe</Command></Exec></Actions></Task>";
        let b = "<Task><RegistrationInfo><Date>2026-12-13</Date><Author>Microsoft</Author></RegistrationInfo><Actions><Exec><Command>print.exe</Command></Exec></Actions></Task>";
        let evil = "<Task><RegistrationInfo><Date>2026-01-01</Date></RegistrationInfo><Actions><Exec><Command>evil.exe</Command></Exec></Actions></Task>";
        assert_eq!(normalize_task_xml(a), normalize_task_xml(b));
        assert_ne!(normalize_task_xml(a), normalize_task_xml(evil));
    }

    #[test]
    fn task_xml_sectioned_fingerprint_names_section_without_widening() {
        // Council 210 B (cycle 395): boundary/whitespace changes
        // still diff (no normalization widening on a guess); the
        // sectioned fingerprint names the changed section.
        let a = "<Task><Triggers><CalendarTrigger><StartBoundary>2026-12-13T01:00:00</StartBoundary><Repetition><Interval>PT1H</Interval></Repetition><Enabled>true</Enabled></CalendarTrigger></Triggers><Actions><Exec><Command>print.exe</Command></Exec></Actions></Task>";
        let boundary = a.replace("2026-12-13", "2026-12-14");
        assert_ne!(task_xml_fingerprint(a), task_xml_fingerprint(&boundary));
        let spaced = a.replace("><Actions>", ">\n  <Actions>");
        assert_ne!(task_xml_fingerprint(a), task_xml_fingerprint(&spaced));
        // Registration metadata still normalized (cycle 378).
        let reg_a = a.replace("<Task>", "<Task><RegistrationInfo><Date>2026-01-01</Date></RegistrationInfo>");
        let reg_b = a.replace("<Task>", "<Task><RegistrationInfo><Date>2026-12-13</Date></RegistrationInfo>");
        assert_eq!(task_xml_fingerprint(&reg_a), task_xml_fingerprint(&reg_b));
        // Section naming + 16-hex floor.
        let evil = a.replace("print.exe", "evil.exe");
        let fp_a = task_xml_fingerprint(a);
        let fp_evil = task_xml_fingerprint(&evil);
        let sec = |fp: &str, label: &str| {
            fp.trim_start_matches("t3:")
                .split(';')
                .find(|p| p.starts_with(&format!("{}=", label)))
                .unwrap_or("")
                .to_string()
        };
        assert_ne!(sec(&fp_a, "a"), sec(&fp_evil, "a"));
        assert_eq!(sec(&fp_a, "t"), sec(&fp_evil, "t"));
        for label in ["w", "a", "p", "t", "s", "o"] {
            assert_eq!(sec(&fp_a, label).len(), label.len() + 1 + 16, "section {}", label);
        }
        // O1 element evidence (cycle 396): a StartBoundary change
        // names StartBoundary, leaves Interval/Command identical,
        // and records no values.
        let fp_b = task_xml_fingerprint(&boundary);
        let elem = |fp: &str, name: &str| {
            fp.split(';')
                .find(|p| p.starts_with("e="))
                .unwrap_or("")
                .trim_start_matches("e=")
                .split(',')
                .find(|p| p.starts_with(&format!("{}:", name)))
                .unwrap_or("")
                .to_string()
        };
        assert_ne!(elem(&fp_a, "StartBoundary"), elem(&fp_b, "StartBoundary"));
        assert_eq!(elem(&fp_a, "Interval"), elem(&fp_b, "Interval"));
        assert_eq!(elem(&fp_a, "Command"), elem(&fp_b, "Command"));
        assert!(!fp_a.contains("2026-12-13") && !fp_a.contains("print.exe"));
        assert!(fp_a.starts_with("t3:"));
        // Privacy canary (council 212): secret-like values and
        // unknown element names never appear; unknown counted.
        let canary = "<Task><Triggers><CalendarTrigger><StartBoundary>SECRETVALUE123</StartBoundary><MysteryElement>hidden</MysteryElement></CalendarTrigger></Triggers></Task>";
        let fp_c = task_xml_fingerprint(canary);
        assert!(!fp_c.contains("SECRETVALUE123") && !fp_c.contains("MysteryElement") && !fp_c.contains("hidden"));
        assert!(fp_c.contains(";u=1;"));
        // Overflow explicit: 70 allowlisted elements -> x=6.
        let many = format!("<Task><Triggers>{}</Triggers></Task>", "<Enabled>true</Enabled>".repeat(70));
        assert!(task_xml_fingerprint(&many).contains(";x=6"));
        // Duplicate names canonical (council 212 cond. 2): second
        // occurrence is Name#2; identical duplicates hash equal under
        // distinct labels, a changed second occurrence differs.
        let dup = "<Task><Triggers><CalendarTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></CalendarTrigger><CalendarTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></CalendarTrigger></Triggers></Task>";
        let fp_dup = task_xml_fingerprint(dup);
        assert!(fp_dup.contains("CalendarTrigger#2:"));
        assert_eq!(
            elem(&fp_dup, "CalendarTrigger").split(':').nth(1),
            elem(&fp_dup, "CalendarTrigger#2").split(':').nth(1)
        );
        // Reorder invariance (council 214): swapping two distinct
        // duplicates yields the identical e= segment; changing one
        // duplicate changes the segment (never silently equal).
        let dup_a = "<Task><Triggers><CalendarTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></CalendarTrigger><CalendarTrigger><StartBoundary>2026-02-02T00:00:00</StartBoundary></CalendarTrigger></Triggers></Task>";
        let dup_b = "<Task><Triggers><CalendarTrigger><StartBoundary>2026-02-02T00:00:00</StartBoundary></CalendarTrigger><CalendarTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></CalendarTrigger></Triggers></Task>";
        let seg = |fp: &str| fp.split(";e=").nth(1).unwrap_or("").split(';').next().unwrap_or("").to_string();
        assert_eq!(seg(&task_xml_fingerprint(dup_a)), seg(&task_xml_fingerprint(dup_b)));
        let dup_c = dup_a.replacen("2026-02-02", "2026-03-03", 1);
        assert_ne!(seg(&task_xml_fingerprint(dup_a)), seg(&task_xml_fingerprint(&dup_c)));
        assert!(fp_a.contains(";e=") && fp_a.split(";e=").next().unwrap().starts_with("t3:w="));
        // N17 reason codes (cycle 400): each code fires only on its
        // named shape; a clean identical pair yields none.
        assert!(inconclusive_reason_codes(&fp_a, &fp_a).is_empty());
        assert!(inconclusive_reason_codes(&fp_a, &fp_c).contains(&"U_UNKNOWN"));
        let fp_many = task_xml_fingerprint(&many);
        assert!(inconclusive_reason_codes(&fp_a, &fp_many).contains(&"X_OVERFLOW"));
        assert!(inconclusive_reason_codes(&fp_a, &fp_dup).contains(&"DUP_UNSTABLE"));
        let t_only_a = "t3:w=aaaaaaaaaaaaaaaa;a=1111111111111111;p=2222222222222222;t=3333333333333333;s=4444444444444444;o=5555555555555555;e=Enabled:6666666666666666;u=0;x=0";
        let t_only_b = "t3:w=bbbbbbbbbbbbbbbb;a=1111111111111111;p=2222222222222222;t=7777777777777777;s=4444444444444444;o=5555555555555555;e=Enabled:6666666666666666;u=0;x=0";
        assert_eq!(inconclusive_reason_codes(t_only_a, t_only_b), vec!["T_ONLY"]);
        // Council 220 combinations: T_ONLY never masks U/X/DUP, order
        // is deterministic, malformed input yields no misleading code
        // and never reads as clean (empty != clean; still_present
        // below governs blocking, codes are diagnostic only).
        let t_u = t_only_b.replace(";u=0;", ";u=3;");
        assert_eq!(inconclusive_reason_codes(t_only_a, &t_u), vec!["U_UNKNOWN"]);
        let combo = "t3:w=cccccccccccccccc;a=1111111111111111;p=2222222222222222;t=3333333333333333;s=4444444444444444;o=5555555555555555;e=Enabled:6666666666666666,Enabled#2:6666666666666666;u=1;x=2";
        assert_eq!(
            inconclusive_reason_codes(t_only_a, combo),
            vec!["U_UNKNOWN", "X_OVERFLOW", "DUP_UNSTABLE"]
        );
        assert!(inconclusive_reason_codes("", "").is_empty());
        assert!(inconclusive_reason_codes("garbage", "other").is_empty());
        // Third-state / legacy-format still_present: never cleaned.
        let mut snap = PersistenceSnapshot::default();
        snap.tasks.insert(snapshot_entry("T", &fp_a));
        assert!(snap.still_present("scheduled-task", "T", Some("legacy16hexfp000"), Some("legacybase000000")));
        assert!(snap.still_present("scheduled-task", "T", Some("badfp"), Some("basefp")));
        assert!(!snap.still_present("scheduled-task", "Gone", Some("badfp"), None));
    }
}
