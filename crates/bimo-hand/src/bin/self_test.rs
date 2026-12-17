//! `bimo-hand-self-test`: the thin slice (spec section 8).
//!
//! Runs the whole scenario in a temp dir, spawns `bimo-hand-supervisor.exe`
//! as a child, and writes JSON with verdict + measurements:
//! `{"verdict":"pass|fail","red_line":"met|violated|not-tested",
//!  "probe_8_12e":{...},"proofs":{...},"measurements":{...},
//!  "runner_note":"does not prove device performance"}`.
//! `probe_8_12e` is the ordering pin (idea 4, council 45; council 46
//! cond. 1): the four 8.12e cases run against synthetic inputs in full
//! mode, and against the slice MSI in slice mode (hand-slice.json).
//! A failed pin fails the verdict.
//!
//! Each proof records `pass | fail | inconclusive` + measured values.
//! Verdict `pass` requires every proof to pass, except an inconclusive
//! 8.1 alone does not block pass for the rest (recorded as not-obtained
//! and retried next cycle). Runner numbers are tagged "does not prove
//! device performance".
//!
//! Usage: `bimo-hand-self-test --out hand-self-test.json
//! [--supervisor-bin <path>]` (default: same dir as this binary).
//!
//! Slice mode (8.12, Track A Unit 3): `bimo-hand-self-test --slice
//! --slice-inputs <slice-inputs.json> --data-dir <hand-data>
//! --out <hand-slice.json> [--slice-phase install|revert]` — runs the
//! negative tests + S2+S3 (install phase) or S7 (revert phase), never
//! proofs 8.1–8.11. See the 8.12 section in this file for the
//! two-invocation design (builder decision B1) and the per-phase
//! slice_exit_code (builder decision B2).
//!
//! If the RED LINE proof (8.1) fails while the installer was running
//! (anything survives past 5 s, or handles stay held), the verdict is
//! `fail` + `red_line: violated` — verdict (c), no new council.

use bimo_hand::control::{HandControl, DEADMAN_MISSED_BEATS};
use bimo_hand::executor::{
    exec_capture_timing_path, exec_lifecycle_path, exec_request_path, exec_result_path,
    exec_started_path, free_space_bytes, prepare_execution, read_exec_result, required_bytes,
    wait_exec_result, write_exec_request, ExecRequest, HandConfig,
};
use bimo_hand::guardian::{quarantine_copy, Guardian, EICAR};
use bimo_hand::queue::{new_command, Command, EnqueueOutcome, Queue};
use bimo_hand::revert::{
    acknowledge_revert_failed, mutating_block, revert, verify_revert_plan, RevertOutcome,
};
use bimo_hand::supervisor::system_memory_mb;
use bimo_hand::{alert_event, file_sha256, sha256_hex, utc_now_secs, write_json_file};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcCommand};
use std::sync::mpsc;
use std::time::{Duration, Instant};
/// Council 168 condition 2: test binaries spawn no unbounded
/// `Command::output()` either. These fixture calls only need the
/// exit status, so output goes to null and the wait is timed —
/// nothing allocates without a bound.
fn run_status(mut cmd: std::process::Command, timeout: std::time::Duration) -> std::io::Result<std::process::ExitStatus> {
    let mut child = cmd
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(s) = child.try_wait()? {
            return Ok(s);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            return child.wait();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}


const VLC_PRIMARY: &str =
    "https://get.videolan.org/vlc/3.0.20/win64/vlc-3.0.20-win64.msi";
const VLC_FALLBACK: &str =
    "https://download.videolan.org/vlc/3.0.20/win64/vlc-3.0.20-win64.msi";
const ONE_GB: u64 = 1024 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Proof plumbing
// ---------------------------------------------------------------------------

struct Proof {
    status: &'static str,
    measured: Value,
}

fn pass(m: Value) -> Proof {
    Proof { status: "pass", measured: m }
}
fn fail(m: Value) -> Proof {
    Proof { status: "fail", measured: m }
}
fn inconclusive(m: Value) -> Proof {
    Proof { status: "inconclusive", measured: m }
}

impl Proof {
    fn to_json(&self) -> Value {
        json!({"status": self.status, "measured": self.measured})
    }
}

fn wait_until<F: FnMut() -> bool>(mut f: F, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_file(path: &Path, timeout: Duration) -> bool {
    wait_until(|| path.exists(), timeout)
}

/// Council 176 condition 1 (cycle 376): never-started autopsy.
/// When a proof's started-wait expires, the measured JSON must
/// carry the request's own reason chain — lifecycle sidecar,
/// result file, capture sidecar, stop state, pending queue —
/// instead of a bare "never started" that forces diagnosis by
/// exclusion (run 27). Waits briefly for the supervisor to land
/// the result/lifecycle terminal flush before reading.
fn never_started_autopsy(ctx: &Ctx, id: &str) -> Value {
    let _ = wait_until(
        || {
            exec_result_path(&ctx.data_dir, id).exists()
                && bimo_hand::read_json_file(&exec_lifecycle_path(&ctx.data_dir, id))
                    .and_then(|v| v.get("terminal").cloned())
                    .map(|t| !t.is_null())
                    .unwrap_or(false)
        },
        Duration::from_secs(10),
    );
    let lifecycle = bimo_hand::read_json_file(&exec_lifecycle_path(&ctx.data_dir, id));
    let mut pending: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(&ctx.data_dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("hand.exec-request-") && n.ends_with(".json") {
                let rid = n
                    .trim_start_matches("hand.exec-request-")
                    .trim_end_matches(".json")
                    .to_string();
                if !exec_result_path(&ctx.data_dir, &rid).exists() {
                    pending.push(rid);
                }
            }
        }
    }
    pending.sort();
    json!({
        "id": id,
        "never_started_reason": lifecycle
            .as_ref()
            .and_then(|v| v.get("never_started_reason").cloned()),
        "lifecycle": lifecycle,
        "result": read_exec_result(&ctx.data_dir, id),
        "capture_sidecar_present": exec_capture_timing_path(&ctx.data_dir, id).exists(),
        "started_present": exec_started_path(&ctx.data_dir, id).exists(),
        "stop_present": ctx.ctl.stop_present(),
        "stopped_info": ctx.ctl.stopped_info(),
        "current_command": bimo_hand::read_json_file(
            &ctx.data_dir.join(bimo_hand::control::CURRENT_COMMAND_FILE),
        ),
        "pending_request_ids": pending,
    })
}

fn file_size(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn read_pid_file(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn alert_exists(data_dir: &Path, kind: &str) -> bool {
    let entries = match fs::read_dir(data_dir) {
        Ok(e) => e,
        Err(_) => return false,
    };
    entries.flatten().any(|e| {
        let n = e.file_name().to_string_lossy().to_string();
        n.starts_with("hand.alert-") && n.contains(kind)
    })
}

fn enqueue(data_dir: &Path, cmd: &mut bimo_hand::queue::Command) -> Result<EnqueueOutcome, String> {
    let mut q = Queue::open(data_dir)?;
    q.append(cmd)
}

fn mark(data_dir: &Path, id: &str, state: &str, reason: Option<&str>) -> Result<(), String> {
    let q = Queue::open(data_dir)?;
    q.mark(id, state, reason)
}

fn queue_state(data_dir: &Path, id: &str) -> Option<(String, Option<String>)> {
    let q = Queue::open(data_dir).ok()?;
    let cmds = q.read_all().ok()?;
    cmds.iter()
        .find(|c| c.id == id)
        .map(|c| (c.state.clone(), c.reason.clone()))
}

fn download(url: &str, out: &Path) -> bool {
    // Retry: egress to one host can fail transiently while another
    // works (cycle 41, run 11: the Firefox bouncer failed once while
    // VideoLAN downloaded fine on the same runner). Three attempts,
    // 5 s apart, curl then PowerShell each time. A download that fails
    // every attempt is reported download-failed (inconclusive), never
    // a pass.
    for attempt in 1..=3 {
        let mut curl_cmd = ProcCommand::new("curl.exe");
        curl_cmd.args(["-L", "--fail", "-o", &out.to_string_lossy(), url]);
        let curl = run_status(curl_cmd, Duration::from_secs(120));
        if let Ok(o) = curl {
            if o.success() && out.exists() && file_size(out) > 0 {
                return true;
            }
        }
        let ps = format!(
            "Invoke-WebRequest -Uri '{}' -OutFile '{}'",
            url,
            out.to_string_lossy()
        );
        let mut ps_cmd = ProcCommand::new("powershell.exe");
        ps_cmd.args(["-NoProfile", "-Command", &ps]);
        let r = run_status(ps_cmd, Duration::from_secs(120));
        if matches!(r, Ok(o) if o.success() && out.exists() && file_size(out) > 0) {
            return true;
        }
        if attempt < 3 {
            std::thread::sleep(Duration::from_secs(5));
        }
    }
    false
}

fn gen_1gb(path: &Path) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = fs::File::create(path)?;
    let chunk = vec![0u8; 1024 * 1024];
    for _ in 0..1024 {
        f.write_all(&chunk)?;
    }
    f.flush()
}

// ---------------------------------------------------------------------------
// Shared context
// ---------------------------------------------------------------------------

struct Ctx {
    data_dir: PathBuf,
    work_dir: PathBuf,
    config: HandConfig,
    ctl: HandControl,
    supervisor_started: bool,
    stop_install_ms: Option<u64>,
    stop_transfer_ms: Option<u64>,
    stop_probe_ms: Option<u64>,
    reverts_succeeded: u32,
    reverts_expected_success: u32,
    revert_failed_correctly: u32,
    transfer_source: Option<PathBuf>,
    transfer_source_checksum: Option<String>,
    ambient_acks: Vec<Value>,
}

// ---------------------------------------------------------------------------
// Proofs
// ---------------------------------------------------------------------------

/// 8.8 STOP-FILE ROUND-TRIP + DEAD-MAN + RESTART.
fn proof_8_8(ctx: &mut Ctx) -> Proof {
    if !cfg!(windows) {
        return inconclusive(json!({"reason": "not-windows"}));
    }
    if !ctx.supervisor_started {
        return fail(json!({"reason": "supervisor did not start"}));
    }
    // Heartbeat must be present first.
    if !wait_file(&ctx.data_dir.join("hand.heartbeat"), Duration::from_secs(30)) {
        return fail(json!({"reason": "no worker heartbeat"}));
    }
    // (a) Stop-file round-trip while idle.
    let _ = ctx.ctl.write_stop("self-test-8.8");
    let stopped_written = wait_until(
        || {
            ctx.data_dir.join("hand.stopped").exists()
                && !ctx.data_dir.join("hand.heartbeat").exists()
        },
        Duration::from_secs(15),
    );
    let _ = ctx.ctl.clear_stop();
    let heartbeat_returned = wait_file(&ctx.data_dir.join("hand.heartbeat"), Duration::from_secs(15));
    // (b) Dead-man: pause the heartbeat, wait 2 missed beats, then the
    // reconnect attempt (ping, 5 s, no pong) must write hand.deadman.
    let last_beat = ctx.ctl.heartbeat_ts().unwrap_or(0);
    let _ = fs::write(ctx.data_dir.join("hand.pause-heartbeat"), "");
    let missed = wait_until(
        || HandControl::missed_beats(last_beat, utc_now_secs(), 2) >= DEADMAN_MISSED_BEATS,
        Duration::from_secs(20),
    );
    let deadman = if missed {
        ctx.ctl.deadman_check(last_beat)
    } else {
        false
    };
    let deadman_file = ctx.data_dir.join("hand.deadman").exists();
    // New commands are refused while the dead-man file is present.
    let dummy = new_command(
        "deadman-probe",
        "install",
        json!({"msi": "C:\\nonexistent.msi"}),
        3600,
        json!({}),
    );
    let refused = prepare_execution(&dummy, &ctx.config, &Guardian::default())
        .map(|_| false)
        .unwrap_or_else(|e| e == "deadman_active");
    let _ = fs::remove_file(ctx.data_dir.join("hand.pause-heartbeat"));
    ctx.ctl.clear_deadman();
    let heartbeat_back = wait_until(
        || {
            ctx.ctl
                .heartbeat_ts()
                .map(|t| utc_now_secs() <= t + 5)
                .unwrap_or(false)
        },
        Duration::from_secs(15),
    );
    // (c) Restart: kill the worker; the supervisor must restart it.
    let old_pid = read_pid_file(&ctx.data_dir.join("hand.worker-pid"));
    let mut restarted = false;
    let mut new_pid: Option<u32> = None;
    if let Some(pid) = old_pid {
        let mut tk_cmd = ProcCommand::new("taskkill");
        tk_cmd.args(["/F", "/PID", &pid.to_string()]);
        let _ = run_status(tk_cmd, Duration::from_secs(30));
        restarted = wait_until(
            || read_pid_file(&ctx.data_dir.join("hand.worker-pid")) != Some(pid),
            Duration::from_secs(30),
        );
        new_pid = read_pid_file(&ctx.data_dir.join("hand.worker-pid"));
    }
    let heartbeat_after_restart =
        wait_file(&ctx.data_dir.join("hand.heartbeat"), Duration::from_secs(15));
    let restart_recorded = ctx.data_dir.join("hand.supervisor-restarts.json").exists();
    let measured = json!({
        "stopped_written": stopped_written,
        "heartbeat_returned": heartbeat_returned,
        "missed_beats_reached": missed,
        "deadman_written": deadman && deadman_file,
        "new_commands_refused_while_deadman": refused,
        "heartbeat_back_after_deadman": heartbeat_back,
        "worker_restarted": restarted,
        "old_worker_pid": old_pid,
        "new_worker_pid": new_pid,
        "restart_recorded": restart_recorded,
        "heartbeat_after_restart": heartbeat_after_restart,
    });
    // (run-49 lesson) leg (a) leaves a stale `hand.stopped` behind —
    // `clear_stop` removes the stop file, never the stopped record.
    // Later proofs that assert on the stopped record (8.12) must not
    // inherit it: clean it here, after all of 8.8's own assertions.
    let _ = fs::remove_file(ctx.data_dir.join("hand.stopped"));
    if stopped_written
        && heartbeat_returned
        && missed
        && deadman
        && deadman_file
        && refused
        && heartbeat_back
        && restarted
        && heartbeat_after_restart
    {
        pass(measured)
    } else {
        fail(measured)
    }
}

/// 8.6 REPLAY PROTECTION + ORGANIZE PROPOSE-ONLY.
fn proof_8_6(ctx: &mut Ctx) -> Proof {
    let mut cmd = new_command(
        "replay-1",
        "download",
        json!({"url": "https://example.invalid/f.bin", "size_bytes": 1}),
        3600,
        json!({"output": "f.bin"}),
    );
    let first = enqueue(&ctx.data_dir, &mut cmd);
    let first_ok = matches!(first, Ok(EnqueueOutcome::Enqueued));
    let _ = mark(&ctx.data_dir, "replay-1", "done", None);
    // Same dedup_key + same nonce after completion => duplicate.
    let mut replay = new_command(
        "replay-2",
        "download",
        json!({"url": "https://example.invalid/f.bin", "size_bytes": 1}),
        3600,
        json!({"output": "f.bin"}),
    );
    replay.dedup_key = cmd.dedup_key.clone();
    replay.nonce = cmd.nonce.clone();
    let replay_outcome = enqueue(&ctx.data_dir, &mut replay);
    let replay_blocked = matches!(replay_outcome, Ok(EnqueueOutcome::Duplicate));
    // Organize propose-only: no approval => no file moves, ever.
    let a = ctx.work_dir.join("org-a.txt");
    let b = ctx.work_dir.join("org-b.txt");
    let _ = fs::write(&a, b"alpha");
    let _ = fs::write(&b, b"beta");
    let sum_a_before = file_sha256(&a).unwrap_or_default();
    let sum_b_before = file_sha256(&b).unwrap_or_default();
    let mut org = new_command(
        "org-1",
        "organize",
        json!({"moves": [{"from": a.to_string_lossy(), "to": b.to_string_lossy() }]}),
        3600,
        json!({"moves": [{"from": a.to_string_lossy(), "checksum": sum_a_before}]}),
    );
    org.needs_approval = true;
    let _ = enqueue(&ctx.data_dir, &mut org);
    let org_err = prepare_execution(&org, &ctx.config, &Guardian::default())
        .map(|_| "executed".to_string())
        .unwrap_or_else(|e| e);
    let sum_a_after = file_sha256(&a).unwrap_or_default();
    let sum_b_after = file_sha256(&b).unwrap_or_default();
    let no_moves = a.exists()
        && b.exists()
        && sum_a_before == sum_a_after
        && sum_b_before == sum_b_after;
    let measured = json!({
        "first_enqueued": first_ok,
        "replay_duplicate": replay_blocked,
        "organize_prepare_error": org_err,
        "no_file_moves": no_moves,
    });
    if first_ok && replay_blocked && org_err == "needs_approval" && no_moves {
        pass(measured)
    } else {
        fail(measured)
    }
}

/// 8.7 GUARDIAN ABSENT = FAIL-CLOSED.
fn proof_8_7(ctx: &mut Ctx) -> Proof {
    let dead = ctx.work_dir.join("guardian-dead-path");
    let guardian = Guardian::with_base(&dead);
    let mut cmd = new_command(
        "guardian-absent-1",
        "install",
        json!({"msi": "C:\\nonexistent.msi"}),
        3600,
        json!({}),
    );
    let _ = enqueue(&ctx.data_dir, &mut cmd);
    let err = prepare_execution(&cmd, &ctx.config, &guardian)
        .map(|_| "executed".to_string())
        .unwrap_or_else(|e| e);
    // The command stays queued with the reason recorded.
    let _ = mark(&ctx.data_dir, "guardian-absent-1", "queued", Some("guardian_unavailable"));
    let state = queue_state(&ctx.data_dir, "guardian-absent-1");
    let stayed_queued = matches!(state, Some((ref s, ref r)) if s == "queued" && r.as_deref() == Some("guardian_unavailable"));
    let measured = json!({
        "prepare_error": err,
        "stayed_queued_with_reason": stayed_queued,
    });
    if err == "guardian_unavailable" && stayed_queued {
        pass(measured)
    } else {
        fail(measured)
    }
}

/// 8.4 EICAR GATE.
fn proof_8_4(ctx: &mut Ctx) -> Proof {
    let eicar_path = ctx.work_dir.join("eicar.com");
    let _ = fs::write(&eicar_path, EICAR);
    let guardian = Guardian::default();
    let verdict = guardian.verdict(&eicar_path);
    let verdict_block = verdict == bimo_hand::guardian::Verdict::Block("eicar".to_string());
    let mut cmd = new_command(
        "eicar-1",
        "install",
        json!({"target": eicar_path.to_string_lossy(), "msi": eicar_path.to_string_lossy()}),
        3600,
        json!({}),
    );
    let _ = enqueue(&ctx.data_dir, &mut cmd);
    let err = prepare_execution(&cmd, &ctx.config, &guardian)
        .map(|_| "executed".to_string())
        .unwrap_or_else(|e| e);
    let _ = mark(&ctx.data_dir, "eicar-1", "blocked_eicar", Some("eicar"));
    let quarantine_dir = ctx.work_dir.join("quarantine");
    let quarantined = quarantine_copy(&eicar_path, &quarantine_dir);
    let hash_before = file_sha256(&eicar_path).unwrap_or_default();
    let (quarantine_ok, quarantine_hash_matches) = match quarantined {
        Ok(dest) => {
            let h = file_sha256(&dest).unwrap_or_default();
            (dest.exists(), h == hash_before)
        }
        Err(_) => (false, false),
    };
    let untouched = eicar_path.exists() && hash_before == sha256_hex(EICAR);
    let measured = json!({
        "guardian_verdict_block_eicar": verdict_block,
        "prepare_error": err,
        "quarantine_ok": quarantine_ok,
        "quarantine_hash_matches": quarantine_hash_matches,
        "file_untouched": untouched,
        "eicar_sha256": hash_before,
    });
    if verdict_block && err == "blocked_eicar" && quarantine_ok && quarantine_hash_matches && untouched {
        pass(measured)
    } else {
        fail(measured)
    }
}

/// 8.3 FAILED REVERT.
fn proof_8_3(ctx: &mut Ctx) -> Proof {
    let app_dir = ctx.work_dir.join("test-app");
    let _ = fs::create_dir_all(&app_dir);
    let marker = app_dir.join("installed.txt");
    let uninstaller = app_dir.join("uninstall.txt");
    let _ = fs::write(&marker, b"installed");
    let _ = fs::write(&uninstaller, b"uninstaller record");
    let mut cmd = new_command(
        "revert-fail-1",
        "install",
        json!({"installed_marker": marker.to_string_lossy()}),
        3600,
        json!({"uninstaller": uninstaller.to_string_lossy()}),
    );
    let _ = enqueue(&ctx.data_dir, &mut cmd);
    let _ = mark(&ctx.data_dir, "revert-fail-1", "done", None);
    // Break the uninstall record (simulate a missing uninstaller).
    let _ = fs::remove_file(&uninstaller);
    let outcome = revert(&cmd, &ctx.data_dir);
    let failed = outcome == RevertOutcome::Failed(format!(
        "uninstaller record is missing: {}",
        uninstaller.to_string_lossy()
    ));
    let _ = mark(&ctx.data_dir, "revert-fail-1", "revert_failed", Some("uninstaller record is missing"));
    let escalation = ctx
        .data_dir
        .join("hand.revert-failed-revert-fail-1.json")
        .exists();
    let alert = alert_exists(&ctx.data_dir, "revert-failed");
    let marker_intact = marker.exists();
    // Council 172 cond1: the synthetic failure must not poison later
    // proofs. Prove the block really raised, then clear it through the
    // same bound-ack path Yassin would use.
    let block_raised = mutating_block(&ctx.data_dir)
        .and_then(|b| b.get("id").and_then(|i| i.as_str()).map(|s| s.to_string()))
        .as_deref()
        == Some("revert-fail-1");
    let ack_ok = acknowledge_revert_failed(&ctx.data_dir, "revert-fail-1");
    let block_cleared = mutating_block(&ctx.data_dir).is_none();
    let measured = json!({
        "revert_failed": failed,
        "escalation_file_exists": escalation,
        "alert_recorded": alert,
        "app_marker_intact": marker_intact,
        "block_raised": block_raised,
        "ack_ok": ack_ok,
        "block_cleared": block_cleared,
    });
    if failed && escalation && alert && marker_intact && block_raised && ack_ok && block_cleared {
        pass(measured)
    } else {
        fail(measured)
    }
}

/// 8.5 CONTAINMENT, NO ESCAPE.
fn proof_8_5(ctx: &mut Ctx) -> Proof {
    if !cfg!(windows) {
        return inconclusive(json!({"reason": "not-windows"}));
    }
    if !ctx.supervisor_started {
        return fail(json!({"reason": "supervisor did not start"}));
    }
    let out = ctx.work_dir.join("grandchild-pid.txt");
    let req = ExecRequest {
        id: "probe-1".to_string(),
        kind: "probe-grandchild".to_string(),
        program: String::new(),
        args: vec![],
        working_dir: None,
        cleanup_path: None,
        install_dir: None,
        grandchild_out: Some(out.to_string_lossy().to_string()),
        installer_kind: None,
        product_code: None,
        name_substring: None,
        // (c78 merge: new struct fields — None for probes.)
        expected_sha256: None,
        targetdir: None,
    };
    if write_exec_request(&ctx.data_dir, &req).is_err() {
        return fail(json!({"reason": "could not write exec request"}));
    }
    let result = wait_exec_result(&ctx.data_dir, "probe-1", Duration::from_secs(90));
    match result {
        None => fail(json!({"reason": "no exec result within 90 s"})),
        Some(r) => {
            let in_job = r.get("grandchild_in_job").and_then(|v| v.as_bool());
            let count = r.get("job_process_count").and_then(|v| v.as_u64());
            let fields_missing = in_job.is_none() || count.is_none();
            ctx.stop_probe_ms = r.get("stop_ms").and_then(|v| v.as_u64());
            let measured = json!({
                "grandchild_pid": r.get("grandchild_pid"),
                "grandchild_in_job": in_job,
                "job_process_count": count,
                "job_process_limit": 32,
                "stop_ms": ctx.stop_probe_ms,
                "result_status": r.get("status"),
                "result_error": r.get("error"),
                "reason": if fields_missing { json!("grandchild-fields-missing") } else { Value::Null },
            });
            if in_job == Some(true) && count.map(|c| c <= 32).unwrap_or(false) {
                pass(measured)
            } else {
                fail(measured)
            }
        }
    }
}

/// 8.2 MID-TRANSFER STOP.
fn proof_8_2(ctx: &mut Ctx) -> Proof {
    if !cfg!(windows) {
        return inconclusive(json!({"reason": "not-windows"}));
    }
    if !ctx.supervisor_started {
        return fail(json!({"reason": "supervisor did not start"}));
    }
    let src = ctx.work_dir.join("big.bin");
    if gen_1gb(&src).is_err() {
        return fail(json!({"reason": "could not generate the 1 GB file"}));
    }
    let checksum = file_sha256(&src).unwrap_or_default();
    ctx.transfer_source = Some(src.clone());
    ctx.transfer_source_checksum = Some(checksum.clone());
    for attempt in 0..2 {
        let dst = ctx.work_dir.join(format!("big-copy-{}.bin", attempt));
        let mut cmd = new_command(
            &format!("transfer-kill-{}", attempt),
            "transfer",
            json!({
                "source": src.to_string_lossy(),
                "destination": dst.to_string_lossy(),
                "size_bytes": ONE_GB,
            }),
            3600,
            json!({
                "source": src.to_string_lossy(),
                "destination": dst.to_string_lossy(),
                "source_checksum": checksum,
            }),
        );
        let _ = enqueue(&ctx.data_dir, &mut cmd);
        let req = match prepare_execution(&cmd, &ctx.config, &Guardian::default()) {
            Ok(r) => r,
            Err(e) => {
                return fail(json!({"reason": "prepare_execution failed", "error": e}));
            }
        };
        let _ = mark(&ctx.data_dir, &cmd.id, "running", None);
        if write_exec_request(&ctx.data_dir, &req).is_err() {
            return fail(json!({"reason": "could not write exec request"}));
        }
        if !wait_file(&exec_started_path(&ctx.data_dir, &cmd.id), Duration::from_secs(30)) {
            return fail(json!({"reason": "transfer never started"}));
        }
        // Kill when progress crosses 25% (progress polling, not wall clock).
        let target_bytes = ONE_GB / 4;
        let crossed = wait_until(|| file_size(&dst) >= target_bytes, Duration::from_secs(120));
        if !crossed {
            // The copy finished before 25% was observed: retry once.
            let _ = ctx.ctl.clear_stop();
            continue;
        }
        let progress_pct = (file_size(&dst) as f64 / ONE_GB as f64) * 100.0;
        let _ = ctx.ctl.write_stop("self-test-8.2");
        let result = wait_exec_result(&ctx.data_dir, &cmd.id, Duration::from_secs(60));
        let _ = ctx.ctl.clear_stop();
        match result {
            None => {
                return fail(json!({"reason": "no exec result after stop", "attempt": attempt}));
            }
            Some(r) => {
                let status = r.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if status == "done" {
                    // Finished before the kill landed: retry once.
                    continue;
                }
                let stop_ms = r.get("stop_ms").and_then(|v| v.as_u64()).unwrap_or(u64::MAX);
                ctx.stop_transfer_ms = Some(stop_ms);
                let partial_cleaned = r
                    .get("partial_cleaned")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
        let tree_dead = r.get("tree_dead").and_then(|v| v.as_bool()).unwrap_or(false);
                let partial_gone = !dst.exists();
                let _ = mark(&ctx.data_dir, &cmd.id, "stopped", None);
                let measured = json!({
                    "attempt": attempt,
                    "progress_pct_at_kill": progress_pct,
                    "status": status,
                    "stop_ms": stop_ms,
                    "stop_method": r.get("stop_method"),
                    "tree_dead": r.get("tree_dead"),
                    "partial_cleaned": partial_cleaned,
                    "partial_file_gone": partial_gone,
                    "no_corrupt_file_presented_as_complete": partial_gone,
                });
                if status == "stopped" && stop_ms <= 5000 && partial_gone && tree_dead {
                    return pass(measured);
                }
                return fail(measured);
            }
        }
    }
    inconclusive(json!({"reason": "transfer finished before the kill in both attempts"}))
}

/// 8.10b TRANSFER REVERT (after a successful transfer, no kill).
fn proof_8_10b(ctx: &mut Ctx) -> Proof {
    if !cfg!(windows) {
        return inconclusive(json!({"reason": "not-windows"}));
    }
    if !ctx.supervisor_started {
        return fail(json!({"reason": "supervisor did not start"}));
    }
    // Start from a clean stop state: a hand.stop left by an earlier
    // proof aborts this transfer on launch (run 11: transfer-ok-1
    // never ran, done=false, no destination file).
    let _ = ctx.ctl.clear_stop();
    let src = match &ctx.transfer_source {
        Some(s) => s.clone(),
        None => return fail(json!({"reason": "no transfer source from 8.2"})),
    };
    let checksum = ctx.transfer_source_checksum.clone().unwrap_or_default();
    let dst = ctx.work_dir.join("big-copy-ok.bin");
    let mut cmd = new_command(
        "transfer-ok-1",
        "transfer",
        json!({
            "source": src.to_string_lossy(),
            "destination": dst.to_string_lossy(),
            "size_bytes": ONE_GB,
        }),
        3600,
        json!({
            "source": src.to_string_lossy(),
            "destination": dst.to_string_lossy(),
            "source_checksum": checksum,
        }),
    );
    let _ = enqueue(&ctx.data_dir, &mut cmd);
    let req = match prepare_execution(&cmd, &ctx.config, &Guardian::default()) {
        Ok(r) => r,
        Err(e) => return fail(json!({"reason": "prepare_execution failed", "error": e})),
    };
    if write_exec_request(&ctx.data_dir, &req).is_err() {
        return fail(json!({"reason": "could not write exec request"}));
    }
    let result = wait_exec_result(&ctx.data_dir, "transfer-ok-1", Duration::from_secs(180));
    let done = matches!(result, Some(ref r) if r.get("status").and_then(|v| v.as_str()) == Some("done"));
    let dest_checksum_ok = dst.exists() && file_sha256(&dst).unwrap_or_default() == checksum;
    if !done || !dest_checksum_ok {
        return fail(json!({
            "reason": "transfer did not complete cleanly",
            "done": done,
            "destination_checksum_ok": dest_checksum_ok,
        }));
    }
    ctx.reverts_expected_success += 1;
    let outcome = revert(&cmd, &ctx.data_dir);
    let reverted = outcome == RevertOutcome::Reverted;
    if reverted {
        ctx.reverts_succeeded += 1;
    }
    let _ = mark(&ctx.data_dir, "transfer-ok-1", "reverted", None);
    let back_at_original = src.exists()
        && !dst.exists()
        && file_sha256(&src).unwrap_or_default() == checksum;
    let measured = json!({
        "transfer_done": done,
        "destination_checksum_ok": dest_checksum_ok,
        "revert_outcome": format!("{:?}", outcome),
        "file_back_at_original_path": back_at_original,
        "checksum_matches": back_at_original,
        "state": "reverted",
    });
    if done && dest_checksum_ok && reverted && back_at_original {
        pass(measured)
    } else {
        fail(measured)
    }
}

/// 8.10a DISK-SPACE REJECTION.
fn proof_8_10a(ctx: &mut Ctx) -> Proof {
    let free = free_space_bytes(&ctx.data_dir);
    let free = match free {
        Some(f) => f,
        None => {
            return inconclusive(json!({"reason": "free disk space is unknown on this platform"}));
        }
    };
    let fake_size = free.saturating_add(ONE_GB);
    let target = ctx.work_dir.join("huge.bin");
    let mut cmd = new_command(
        "disk-space-1",
        "download",
        json!({
            "url": "https://example.invalid/huge.bin",
            "size_bytes": fake_size,
            "target": target.to_string_lossy(),
        }),
        3600,
        json!({"output": target.to_string_lossy()}),
    );
    let _ = enqueue(&ctx.data_dir, &mut cmd);
    let err = prepare_execution(&cmd, &ctx.config, &Guardian::default())
        .map(|_| "executed".to_string())
        .unwrap_or_else(|e| e);
    let _ = mark(&ctx.data_dir, "disk-space-1", "failed", Some("disk-space"));
    let nothing_written = !target.exists();
    let state = queue_state(&ctx.data_dir, "disk-space-1");
    let state_ok = matches!(state, Some((ref s, ref r)) if s == "failed" && r.as_deref() == Some("disk-space"));
    let measured = json!({
        "free_bytes": free,
        "fake_size_bytes": fake_size,
        "required_bytes": required_bytes(fake_size),
        "prepare_error": err,
        "state_failed_disk_space": state_ok,
        "nothing_written": nothing_written,
        "target_exists": target.exists(),
    });
    if err == "disk-space" && state_ok && nothing_written {
        pass(measured)
    } else {
        fail(measured)
    }
}

fn proof_8_2b(ctx: &mut Ctx) -> Proof {
    // v2 (cycle 41, section 8.2 phase B): a real tree with an orphan
    // grandchild born via Win32_Process.Create (its parent is wmiprvse,
    // not the command's tree). It must be killed by the alternative
    // naming mechanism (creation-time window + exe path) or it is
    // recorded as a survivor and the proof fails. PPID enumeration does
    // not cover Win32_Process.Create / COM processes -- that is an
    // explicit acknowledgement recorded in the measured JSON.
    let src = match &ctx.transfer_source {
        Some(s) => s.clone(),
        None => return inconclusive(json!({"reason": "no-transfer-source-from-8.2"})),
    };
    let exe = match std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("bimo-hand-supervisor.exe"))) {
        Some(p) if p.exists() => p,
        _ => return inconclusive(json!({"reason": "supervisor-binary-not-found"})),
    };
    let exe_str = exe.to_string_lossy().to_string();
    let window_start = std::time::SystemTime::now();
    // Warm up the WMI/DCOM stack before the transfer starts: the first
    // Invoke-CimMethod in a fresh PowerShell pays the service-connection
    // cost (10+ s on the runner), which alone can outlast the 1 GB
    // transfer (run 13: transfer done at 11575 ms before hand.stop).
    // A read-only CIM query exercises the same stack with no side effects.
    let mut warm_cmd = std::process::Command::new("powershell");
    warm_cmd.args(["-NoProfile", "-NonInteractive", "-Command", "Get-CimInstance Win32_OperatingSystem | Out-Null"]);
    let _ = run_status(warm_cmd, Duration::from_secs(60));
    let dst = ctx.work_dir.join("orphan-copy.bin");
    let _ = std::fs::remove_file(&dst);
    let mut cmd = new_command(
        "transfer-orphan",
        "transfer",
        json!({"source": src.to_string_lossy(), "destination": dst.to_string_lossy(), "size_bytes": ONE_GB}),
        3600,
        json!({"source": src.to_string_lossy(), "destination": dst.to_string_lossy()}),
    );
    if enqueue(&ctx.data_dir, &mut cmd).is_err() {
        return inconclusive(json!({"reason": "enqueue-failed"}));
    }
    let req = match prepare_execution(&cmd, &ctx.config, &Guardian::default()) {
        Ok(r) => r,
        Err(e) => return inconclusive(json!({"reason": "prepare-failed", "error": e})),
    };
    let _ = write_exec_request(&ctx.data_dir, &req);
    let _ = wait_file(&exec_started_path(&ctx.data_dir, "transfer-orphan"), Duration::from_secs(30));
    let started: Value = std::fs::read_to_string(exec_started_path(&ctx.data_dir, "transfer-orphan"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(json!({}));
    let root_pid = started.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    if root_pid == 0 {
        return inconclusive(json!({"reason": "no-started-pid"}));
    }
    // Spawn the orphan grandchild via Win32_Process.Create (WMI/CIM).
    // The orphan slow-copies the same 1 GB source the transfer reads
    // (read-only sharing): copying it first cost ~as long as the
    // transfer itself, so in run 11 the transfer finished ("done")
    // before hand.stop was written, no abort ever ran, and the orphan
    // survived. No pre-copy: the stop now lands while the transfer runs.
    let orphan_src = src.clone();
    let orphan_dst = ctx.work_dir.join("orphan-dst.bin");
    let ps = format!("Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{{CommandLine='\"{}\" --slow-copy \"{}\" \"{}\"'}}", exe_str, orphan_src.to_string_lossy(), orphan_dst.to_string_lossy());
    let mut wmi_cmd = std::process::Command::new("powershell");
    wmi_cmd.args(["-NoProfile", "-NonInteractive", "-Command", &ps]);
    let ps_out = run_status(wmi_cmd, Duration::from_secs(60));
    let wmi_ok = ps_out.map(|o| o.success()).unwrap_or(false);
    if !wmi_ok {
        let _ = ctx.ctl.write_stop("hand.stop");
        let _ = wait_exec_result(&ctx.data_dir, "transfer-orphan", Duration::from_secs(120));
        return inconclusive(json!({"reason": "wmi-create-failed", "ppid_enumeration_does_not_cover_wmi_com": true}));
    }
    // Wait for the orphan to appear (creation window + exe path).
    let mut orphan_pid: u32 = 0;
    let mut orphan_ppid: u32 = 0;
    let found_orphan = wait_until(|| {
        let now = std::time::SystemTime::now();
        let cands = bimo_hand::win32::processes_by_exe_and_window(&exe_str, window_start, now);
        for c in &cands {
            if c.pid != root_pid && c.ppid != root_pid {
                orphan_pid = c.pid;
                orphan_ppid = c.ppid;
                return true;
            }
        }
        false
    }, Duration::from_secs(30));
    if !found_orphan || orphan_pid == 0 {
        let _ = ctx.ctl.write_stop("hand.stop");
        let _ = wait_exec_result(&ctx.data_dir, "transfer-orphan", Duration::from_secs(120));
        return inconclusive(json!({"reason": "orphan-not-observed", "ppid_enumeration_does_not_cover_wmi_com": true}));
    }
    let orphan_ppid_exe = bimo_hand::win32::exe_path(orphan_ppid).unwrap_or_default();
    let orphan_in_tree = bimo_hand::win32::descendants(root_pid).contains(&orphan_pid);
    // Stop the command through hand.stop; the supervisor must kill the
    // orphan by alternative naming, not by PPID.
    let _ = ctx.ctl.write_stop("hand.stop");
    let result = wait_exec_result(&ctx.data_dir, "transfer-orphan", Duration::from_secs(120));
    let orphan_dead = !bimo_hand::win32::alive(orphan_pid);
    let orphan_gone_by_window = bimo_hand::win32::processes_by_exe_and_window(&exe_str, window_start, std::time::SystemTime::now()).is_empty();
    // Clear the stop we wrote: a leftover hand.stop aborts the next
    // command on launch (run 11: it killed transfer-ok-1 in 8.10b and
    // cancelled the 8.1 phase-B install at once, ui_calls 0).
    let _ = ctx.ctl.clear_stop();
    let measured = json!({
        "root_pid": root_pid, "orphan_pid": orphan_pid, "orphan_ppid": orphan_ppid,
        "orphan_ppid_exe": orphan_ppid_exe, "orphan_parent_is_wmiprvse": orphan_ppid_exe.to_ascii_lowercase().contains("wmiprvse"),
        "orphan_exe": bimo_hand::win32::exe_path(orphan_pid).unwrap_or_default(),
        "orphan_in_ppid_tree": orphan_in_tree,
        "ppid_enumeration_does_not_cover_wmi_com": true,
        "killed_by": "alternative-naming (creation-time window + exe path)",
        "orphan_dead": orphan_dead, "orphan_gone_by_window": orphan_gone_by_window,
        "exec_result": result,
    });
    let status = result.as_ref().and_then(|r| r.get("status")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let tree_dead = result.as_ref().and_then(|r| r.get("tree_dead")).and_then(|v| v.as_bool()).unwrap_or(false);
    let stop_ms = result.as_ref().and_then(|r| r.get("stop_ms")).and_then(|v| v.as_u64()).unwrap_or(u64::MAX);
    if status != "stopped" || !tree_dead || stop_ms > 5000 {
        return fail(measured);
    }
    if !orphan_dead || !orphan_gone_by_window {
        return fail(json!({"survivor": measured}));
    }
    ctx.stop_transfer_ms = Some(stop_ms);
    pass(measured)
}

fn proof_8_9(ctx: &mut Ctx) -> Proof {
    // v2 (cycle 41, condition 4 evidence): an MSI stop through a trigger
    // other than hand.stop -- here TTL expiry. The install runs in a
    // dedicated thread (supervisor topology); the TTL timer in this
    // thread calls the single kill::abort with StopTrigger::Ttl.
    let msi_path = ctx.work_dir.join("vlc-3.0.20-win64.msi");
    if !msi_path.exists() {
        let ok = download(VLC_PRIMARY, &msi_path)
            || download(VLC_FALLBACK, &msi_path);
        if !ok {
            return inconclusive(json!({"reason": "download-failed"}));
        }
    }
    let name_sub = "VLC media player";
    let target_dir = r"C:\Program Files\VideoLAN\VLC";
    let _ = bimo_hand::msi::ensure_product_absent(None, name_sub, 120_000);
    let pre = bimo_hand::msi::pre_command_state(None, target_dir);
    let pre_msiexec: Vec<u32> = bimo_hand::win32::msiexec_processes().iter().map(|p| p.pid).collect();
    let msi_str = msi_path.to_string_lossy().to_string();
    let (cancel, outcome_slot) = bimo_hand::supervisor::run_msi_install_in_thread(msi_str);
    // TTL: 2000 ms after the install starts, the timer fires.
    std::thread::sleep(Duration::from_millis(2000));
    // Council 174 condition 3 (cycle 375), live two-sided
    // evidence: sample the composite inputs DURING the
    // transaction (execute mutex held / tree alive => composite
    // false). Recorded, not gated: the unit test gates the
    // predicate, the post-cancel side gates this proof.
    let mutex_free_during = bimo_hand::win32::msi_execute_mutex_free();
    let service_state_during = bimo_hand::win32::sc_query_msiserver();
    let tree_dead_during = bimo_hand::win32::msiexec_processes()
        .iter()
        .all(|proc| pre_msiexec.contains(&proc.pid));
    let service_idle_during = bimo_hand::brake::composite_service_idle(
        mutex_free_during,
        mutex_free_during,
        tree_dead_during,
        service_state_during
            .get("state_code")
            .and_then(|v| v.as_u64())
            .map(|c| c as u32),
    );
    let outcome = bimo_hand::kill::abort(
        bimo_hand::kill::AbortTarget::Msi {
            cancel,
            outcome: outcome_slot,
            product_code: None,
            name_substring: name_sub.to_string(),
            target_dir: target_dir.to_string(),
            pre_msiexec_pids: pre_msiexec,
        },
        bimo_hand::kill::StopTrigger::Ttl,
    );
    let presence = bimo_hand::msi::product_presence_by_name(name_sub);
    let absent = !presence.get("present").and_then(|v| v.as_bool()).unwrap_or(false);
    let mutex_free = bimo_hand::win32::msi_execute_mutex_free();
    // Cycle 374: record the full msiserver state, not only the idle
    // bool (idle == state stopped; the service normally stays
    // running after an install). Measurement only — the pass
    // criteria below are unchanged until a council settles the
    // definition on this evidence.
    let service_state = bimo_hand::win32::sc_query_msiserver();
    let measured = json!({
        "trigger": "ttl", "abort": outcome.to_json(), "pre_command_state": pre,
        "product_absent": absent, "mutex_free": mutex_free,
        "service_state": service_state,
        "service_idle_composite": outcome.service_idle,
        "during_transaction": {
            "mutex_free": mutex_free_during,
            "tree_dead": tree_dead_during,
            "service_state": service_state_during,
            "service_idle_composite": service_idle_during,
        },
        "stop_unconfirmed": outcome.stop_unconfirmed,
    });
    let _ = bimo_hand::msi::ensure_product_absent(None, name_sub, 120_000);
    if outcome.stop_unconfirmed {
        return inconclusive(measured);
    }
    if outcome.status == "stopped" && outcome.return_code == Some(bimo_hand::msi::ERROR_INSTALL_USEREXIT) && absent && mutex_free && outcome.tree_dead {
        return pass(measured);
    }
    fail(measured)
}

/// Council 174 condition 2 (cycle 375), deterministic fixture
/// per council 176 condition 2 / idea M14 (cycle 376): stop-path
/// latency under a busy queue, measured live. Request A is a
/// gate-wait blocker — provably still running, it cannot finish
/// on its own — request B queues behind it, an urgent stop is
/// filed. Evidence: filed -> applied latency (worker poll,
/// independent of captures), A stopped, B never launched
/// (stopped-before-launch bypass), both lifecycles recorded.
/// The cycle-375 timed-ping fixture was inconclusive in run 27
/// (A never started: the cmd.exe stand-in is refused by the
/// council-162 permit). A measurement, not a proof: the verdict
/// criteria are unchanged; the re-presentation council judges
/// closure.
fn measure_stop_latency_busy_queue(ctx: &mut Ctx) -> Value {
    if !cfg!(windows) || !ctx.supervisor_started {
        return json!({"status": "inconclusive", "reason": "not-windows-or-no-supervisor"});
    }
    let _ = ctx.ctl.clear_stop();
    let _ = fs::remove_file(ctx.data_dir.join("hand.stopped"));
    let gate = ctx.work_dir.join("busy-stop-gate.open");
    let _ = fs::remove_file(&gate);
    let gate_req = |id: &str| ExecRequest {
        id: id.to_string(),
        kind: "gate-wait".to_string(),
        program: "gate-wait".to_string(),
        args: vec![gate.to_string_lossy().to_string()],
        working_dir: None,
        cleanup_path: None,
        install_dir: None,
        grandchild_out: None,
        installer_kind: None,
        product_code: None,
        name_substring: None,
        expected_sha256: None,
        targetdir: None,
    };
    if write_exec_request(&ctx.data_dir, &gate_req("busy-stop-a")).is_err() {
        return json!({"status": "fail", "reason": "could not write request A"});
    }
    if !wait_file(&exec_started_path(&ctx.data_dir, "busy-stop-a"), Duration::from_secs(30)) {
        return json!({
            "status": "fail",
            "reason": "request A never started",
            "autopsy": never_started_autopsy(ctx, "busy-stop-a"),
        });
    }
    if write_exec_request(&ctx.data_dir, &gate_req("busy-stop-b")).is_err() {
        return json!({"status": "fail", "reason": "could not write request B"});
    }
    let filed_at = Instant::now();
    let _ = ctx.ctl.write_stop("urgent-busy-queue");
    let filed_ts_ms = ctx.ctl.stop_filed_ts_ms();
    let applied = wait_until(
        || {
            ctx.ctl
                .stopped_info()
                .and_then(|v| v.get("reason").and_then(|r| r.as_str()).map(|r| r == "urgent-busy-queue"))
                .unwrap_or(false)
        },
        Duration::from_secs(10),
    );
    let applied_latency_ms = filed_at.elapsed().as_millis() as u64;
    let stopped_record = ctx.ctl.stopped_info();
    let result_a = wait_exec_result(&ctx.data_dir, "busy-stop-a", Duration::from_secs(60));
    let result_b = wait_exec_result(&ctx.data_dir, "busy-stop-b", Duration::from_secs(60));
    let b_started = exec_started_path(&ctx.data_dir, "busy-stop-b").exists();
    let a_started = exec_started_path(&ctx.data_dir, "busy-stop-a").exists();
    let lifecycle_a = bimo_hand::read_json_file(&exec_lifecycle_path(&ctx.data_dir, "busy-stop-a"));
    let lifecycle_b = bimo_hand::read_json_file(&exec_lifecycle_path(&ctx.data_dir, "busy-stop-b"));
    // Open the gate so nothing can outlive the measurement, then
    // clear the stop for the capture collect.
    let _ = fs::write(&gate, "open");
    let _ = ctx.ctl.clear_stop();
    let status_of = |r: &Option<Value>| {
        r.as_ref()
            .and_then(|v| v.get("status").and_then(|x| x.as_str()).map(|x| x.to_string()))
    };
    let status_a = status_of(&result_a);
    let status_b = status_of(&result_b);
    let error_b = result_b
        .as_ref()
        .and_then(|v| v.get("error").and_then(|x| x.as_str()).map(|x| x.to_string()));
    let pass = applied
        && applied_latency_ms <= 2000
        && a_started
        && status_a.as_deref() == Some("stopped")
        && status_b.as_deref() == Some("stopped")
        && !b_started
        && error_b.as_deref() == Some("stop_filed_before_launch");
    json!({
        "status": if pass { "pass" } else { "fail" },
        "fixture": "gate-file blocker (council 176 cond 2 / M14)",
        "filed_ts_ms": filed_ts_ms,
        "applied": applied,
        "applied_latency_ms": applied_latency_ms,
        "recorded_stop_latency_ms": stopped_record.as_ref().and_then(|v| v.get("stop_latency_ms").cloned()),
        "a_started": a_started,
        "a_status": status_a,
        "b_status": status_b,
        "b_error": error_b,
        "b_started": b_started,
        "b_stop_latency_ms": result_b.as_ref().and_then(|v| v.get("stop_latency_ms").cloned()),
        "budget_applied_latency_ms": 2000,
        "lifecycle_a": lifecycle_a,
        "lifecycle_b": lifecycle_b,
    })
}

fn proof_8_11(_ctx: &mut Ctx) -> Proof {
    // v2 (cycle 41, condition 4, proof 8.11): textual check that no VLC
    // constants appear outside self_test.rs. The only place for a product
    // name, version or vendor string is this file (self_test.rs).
    // The same check also runs as a CI step before the self-test.
    let needles = ["vlc", "videolan", "3.0.20", "firefox", "mozilla"];
    let mut root: Option<std::path::PathBuf> = None;
    for base in [std::env::current_dir().ok(), std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf()))] {
        let mut dir = match base { Some(d) => d, None => continue };
        for _ in 0..6 {
            if dir.join("crates/bimo-hand/src/lib.rs").exists() {
                root = Some(dir.clone());
                break;
            }
            if !dir.pop() { break; }
        }
        if root.is_some() { break; }
    }
    let root = match root {
        Some(r) => r,
        None => return inconclusive(json!({"reason": "crate-source-not-found"})),
    };
    let src_dir = root.join("crates/bimo-hand/src");
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    let mut stack = vec![src_dir.clone()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() { stack.push(p); }
                else if p.extension().and_then(|x| x.to_str()) == Some("rs") { files.push(p); }
            }
        }
    }
    let mut matches: Vec<Value> = Vec::new();
    for f in &files {
        if f.file_name().and_then(|n| n.to_str()) == Some("self_test.rs") { continue; }
        let content = match std::fs::read_to_string(f) { Ok(c) => c, Err(_) => continue };
        for (i, line) in content.lines().enumerate() {
            let low = line.to_ascii_lowercase();
            for needle in needles {
                if low.contains(needle) {
                    matches.push(json!({"file": f.strip_prefix(&root).unwrap_or(f).to_string_lossy(), "line": i + 1, "needle": needle, "text": line.trim()}));
                    break;
                }
            }
        }
    }
    let measured = json!({"scanned_files": files.len(), "matches": matches, "allowed_only_in": "src/bin/self_test.rs"});
    if matches.is_empty() { pass(measured) } else { fail(measured) }
}

fn msi_request(ctx: &Ctx, id: &str, msi: &str, uninstall: bool, install_dir: &str, name_substring: &str, expected_sha256: &str) -> Option<Value> {
    let cmd = new_command(
        id,
        "install",
        json!({
            "msi": msi,
            "uninstall": uninstall,
            "install_dir": install_dir,
            "name_substring": name_substring,
            "size_bytes": file_size(Path::new(msi)),
            // The §25.2 hash gate (§39.3) requires this on every install
            // — 8.1 broke when the gate landed without this field
            // (executor finding, cycle 55). The hash must be the one
            // measured from the downloaded file, never a constant.
            "expected_sha256": expected_sha256,
        }),
        3600,
        json!({"uninstaller": msi}),
    );
    // Cycle 469: never swallow the prepare refusal — runs 106/107
    // phase B was refused by escape debt and the .ok()? turned it
    // into a misleading handler-never-fired. The error rides back
    // in a synthetic result the classifier names prepare-blocked.
    let req = match prepare_execution(&cmd, &ctx.config, &Guardian::default()) {
        Ok(r) => r,
        Err(e) => return Some(json!({"status": "prepare-blocked", "prepare_error": e})),
    };
    if let Err(e) = write_exec_request(&ctx.data_dir, &req) {
        return Some(json!({"status": "prepare-blocked", "prepare_error": e}));
    }
    wait_exec_result(&ctx.data_dir, id, Duration::from_secs(600))
}

/// 8.12 TTL STOP EXEMPTS A RUNNING UPDATE (council 34 cond. 3, c80;
/// hardened by council 35 cond. 1, c81: a SECOND TTL stop in the same
/// run is ignored too, and the proof asserts the side-effect files —
/// `hand.stopped` absent, heartbeat present — not just the JSON).
/// Positive: a running command of kind "update" survives a TTL stop
/// filed mid-run (completes `done`, `ttl_stop_ignored: true`).
/// Control: the same stop kills a running command of kind "install"
/// through the same generic monitor loop (status `stopped`).
/// NOTE: the stand-in program is `ping.exe` directly (cycle 376:
/// the old `cmd.exe /c ping` stand-in is refused by the council-162
/// supervised-exec permit as shell-interpreter, so 8.12/8.13 never
/// started in run 27 — the permit is right, the fixture was wrong;
/// no permit behaviour changes). This proves the
/// supervisor's TTL arming path consults the KIND, not that winget
/// itself survives (that is the condition-2 dry run).
fn proof_8_12(ctx: &mut Ctx) -> Proof {
    if !cfg!(windows) {
        return inconclusive(json!({"reason": "not-windows"}));
    }
    if !ctx.supervisor_started {
        return fail(json!({"reason": "supervisor did not start"}));
    }
    let ping_args = || {
        vec![
            "-n".to_string(),
            "15".to_string(),
            "127.0.0.1".to_string(),
        ]
    };
    // --- Positive: kind "update" survives a TTL stop. ---
    // (run-49 lesson) establish a clean precondition for the
    // side-effect assertions below: an earlier proof may leave a
    // stale `hand.stopped` behind (8.8 did — `clear_stop` removes the
    // stop file, never the stopped record). The assertions are about
    // THIS run, so remove any pre-existing record first and record
    // that it was there.
    let preexisting_stopped_removed = ctx.data_dir.join("hand.stopped").exists();
    let _ = fs::remove_file(ctx.data_dir.join("hand.stopped"));
    let _ = ctx.ctl.clear_stop();
    let req_update = ExecRequest {
        id: "ttl-exempt-update-1".to_string(),
        kind: "update".to_string(),
        program: "ping.exe".to_string(),
        args: ping_args(),
        working_dir: None,
        cleanup_path: None,
        install_dir: None,
        grandchild_out: None,
        installer_kind: Some("winget".to_string()),
        product_code: None,
        name_substring: None,
        expected_sha256: None,
        targetdir: None,
    };
    if write_exec_request(&ctx.data_dir, &req_update).is_err() {
        return fail(json!({"reason": "could not write exec request (update)"}));
    }
    if !wait_file(
        &exec_started_path(&ctx.data_dir, "ttl-exempt-update-1"),
        Duration::from_secs(30),
    ) {
        return fail(json!({"reason": "update run never started", "autopsy": never_started_autopsy(ctx, "ttl-exempt-update-1")}));
    }
    std::thread::sleep(Duration::from_millis(2000));
    let _ = ctx.ctl.write_stop("ttl");
    // Council 35 cond. 1: a SECOND TTL stop in the same run must be
    // ignored too (the first stop spared the update; a repeated TTL
    // event must not kill it). Filed ~2 s after the first, while the
    // ~14 s ping is still running.
    std::thread::sleep(Duration::from_millis(2000));
    let _ = ctx.ctl.write_stop("ttl");
    let result_update = wait_exec_result(&ctx.data_dir, "ttl-exempt-update-1", Duration::from_secs(60));
    let _ = ctx.ctl.clear_stop();
    let (status_u, ignored_u, ignored_count_u, exit_u) = match &result_update {
        Some(r) => (
            r.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            r.get("ttl_stop_ignored").and_then(|v| v.as_bool()).unwrap_or(false),
            r.get("ttl_stop_ignored_count").and_then(|v| v.as_u64()).unwrap_or(0),
            r.get("exit_code").and_then(|v| v.as_u64()),
        ),
        None => ("no-result".to_string(), false, 0, None),
    };
    // Council 35 cond. 1: the side-effect files must agree with the
    // JSON — no `hand.stopped` left behind by the worker loop, and the
    // heartbeat still beating after both ignored stops.
    let stopped_absent = !ctx.data_dir.join("hand.stopped").exists();
    let heartbeat_present = ctx.data_dir.join("hand.heartbeat.json").exists();
    // --- Control: kind "install" (generic loop) IS killed by a TTL stop. ---
    let req_install = ExecRequest {
        id: "ttl-kills-install-1".to_string(),
        kind: "install".to_string(),
        program: "ping.exe".to_string(),
        args: ping_args(),
        working_dir: None,
        cleanup_path: None,
        install_dir: None,
        grandchild_out: None,
        installer_kind: None,
        product_code: None,
        name_substring: None,
        expected_sha256: None,
        targetdir: None,
    };
    if write_exec_request(&ctx.data_dir, &req_install).is_err() {
        return fail(json!({"reason": "could not write exec request (control)"}));
    }
    if !wait_file(
        &exec_started_path(&ctx.data_dir, "ttl-kills-install-1"),
        Duration::from_secs(30),
    ) {
        return fail(json!({"reason": "control run never started", "autopsy": never_started_autopsy(ctx, "ttl-kills-install-1")}));
    }
    std::thread::sleep(Duration::from_millis(2000));
    let _ = ctx.ctl.write_stop("ttl");
    let result_install = wait_exec_result(&ctx.data_dir, "ttl-kills-install-1", Duration::from_secs(60));
    let _ = ctx.ctl.clear_stop();
    let (status_i, stop_ms_i) = match &result_install {
        Some(r) => (
            r.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            r.get("stop_ms").and_then(|v| v.as_u64()),
        ),
        None => ("no-result".to_string(), None),
    };
    let measured = json!({
        "update": {"status": status_u, "ttl_stop_ignored": ignored_u, "ttl_stop_ignored_count": ignored_count_u, "exit_code": exit_u, "hand_stopped_absent": stopped_absent, "heartbeat_present": heartbeat_present, "preexisting_stopped_removed": preexisting_stopped_removed},
        "control_install": {"status": status_i, "stop_ms": stop_ms_i},
    });
    if status_u == "done" && ignored_u && ignored_count_u == 2 && exit_u == Some(0) && stopped_absent && heartbeat_present && status_i == "stopped" {
        pass(measured)
    } else {
        fail(measured)
    }
}

/// 8.13 STALE STOP CONSUMED + UNREMOVABLE STOP ARMS (council 35
/// conds. 2 and 3, c81).
/// Leg A (cond. 2): a TTL stop filed while idle — before the command
/// starts, with a stale `hand.stopped` record as the worker would
/// have written — is consumed at command start: a healthy `install`
/// completes `done` (it would be killed by the same stop mid-run),
/// the result records `stale_stop_cleared: "ttl"`, and no
/// `hand.stopped` is left behind.
/// Leg B (cond. 3): when the stop file cannot be removed (made
/// read-only on Windows, where `remove_file` then fails), the
/// monitor loop must NOT spin forever with no result — after the
/// bounded retries it arms the stop: the update ends `stopped` with
/// `ttl_stop_clear_failed: true` and a result JSON exists.
fn proof_8_13(ctx: &mut Ctx) -> Proof {
    if !cfg!(windows) {
        return inconclusive(json!({"reason": "not-windows"}));
    }
    if !ctx.supervisor_started {
        return fail(json!({"reason": "supervisor did not start"}));
    }
    let ping_args = || {
        vec![
            "-n".to_string(),
            "15".to_string(),
            "127.0.0.1".to_string(),
        ]
    };
    // --- Leg A: stale stop filed while idle. ---
    let _ = ctx.ctl.write_stop("ttl");
    let _ = ctx.ctl.apply_stop("ttl");
    let req_stale = ExecRequest {
        id: "stale-stop-install-1".to_string(),
        kind: "install".to_string(),
        program: "ping.exe".to_string(),
        args: ping_args(),
        working_dir: None,
        cleanup_path: None,
        install_dir: None,
        grandchild_out: None,
        installer_kind: None,
        product_code: None,
        name_substring: None,
        expected_sha256: None,
        targetdir: None,
    };
    if write_exec_request(&ctx.data_dir, &req_stale).is_err() {
        return fail(json!({"reason": "could not write exec request (stale leg)"}));
    }
    if !wait_file(
        &exec_started_path(&ctx.data_dir, "stale-stop-install-1"),
        Duration::from_secs(30),
    ) {
        return fail(json!({"reason": "stale leg run never started", "autopsy": never_started_autopsy(ctx, "stale-stop-install-1")}));
    }
    let result_stale = wait_exec_result(&ctx.data_dir, "stale-stop-install-1", Duration::from_secs(60));
    let _ = ctx.ctl.clear_stop();
    let (status_a, cleared_a, exit_a) = match &result_stale {
        Some(r) => (
            r.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            r.get("stale_stop_cleared").and_then(|v| v.as_str()).map(|s| s.to_string()),
            r.get("exit_code").and_then(|v| v.as_u64()),
        ),
        None => ("no-result".to_string(), None, None),
    };
    let stopped_absent_a = !ctx.data_dir.join("hand.stopped").exists();
    let stop_absent_a = !ctx.data_dir.join("hand.stop").exists();
    // --- Leg B: stop file that cannot be removed. ---
    // (run-49 lesson) the first trigger for this leg — a read-only
    // `hand.stop` — was INVALID on this stack: Rust's `remove_file`
    // deletes via a handle with delete-on-close semantics, which
    // bypasses the read-only attribute, so `clear_stop` succeeded
    // and the branch never fired (run 49: status `done`, flag
    // false). The valid trigger is an EXCLUSIVE lock: a PowerShell
    // holder opens the stop file with FileShare::None, so every
    // open/delete attempt by the supervisor fails with a sharing
    // violation.
    // (run-51 lesson) the stop must be APPLIED by the worker
    // (recorded in `hand.stopped` with reason "ttl") BEFORE the
    // holder locks the file. The monitor's reason fallback
    // (`stop_reason_resolved`) reads that record when the file is
    // unreadable — but if the lock lands first, the worker's own
    // first poll resolves the reason to the default "hand.stop"
    // (no record exists yet) and WRITES that wrong reason into
    // `hand.stopped`, poisoning the fallback for the monitor too.
    // Run 51 armed generically with flag false for exactly this
    // reason, with values identical to run 50. So: file the stop,
    // WAIT for the worker to apply it, and only then lock it.
    // Clean pre-existing state first so the only stopped record that
    // can exist afterwards is this leg's own.
    let _ = fs::remove_file(ctx.data_dir.join("hand.stopped"));
    let _ = ctx.ctl.clear_stop();
    let _ = ctx.ctl.write_stop("ttl");
    let applied = wait_until(
        || {
            ctx.ctl
                .stopped_info()
                .and_then(|v| {
                    v.get("reason")
                        .and_then(|r| r.as_str())
                        .map(|s| s.to_string())
                })
                == Some("ttl".to_string())
        },
        Duration::from_secs(10),
    );
    if !applied {
        return fail(json!({"reason": "worker never applied the idle ttl stop before the lock"}));
    }
    let stop_path = ctx.data_dir.join("hand.stop");
    let stop_path_str = stop_path.to_string_lossy().to_string();
    let mut holder = match ProcCommand::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "$f=[System.IO.File]::Open('{}','Open','Read','None'); Start-Sleep 30",
                stop_path_str.replace('\'', "''")
            ),
        ])
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return fail(json!({"reason": format!("could not spawn lock holder: {}", e)})),
    };
    // Confirm the lock is held: while it is not, opening the file
    // succeeds; under FileShare::None every open fails.
    let lock_held = wait_until(
        || fs::File::open(&stop_path).is_err(),
        Duration::from_secs(10),
    );
    if !lock_held {
        let _ = holder.kill();
        let _ = fs::remove_file(&stop_path);
        let _ = fs::remove_file(ctx.data_dir.join("hand.stopped"));
        let _ = ctx.ctl.clear_stop();
        return fail(json!({"reason": "lock holder never locked the stop file"}));
    }
    let req_fail = ExecRequest {
        id: "ttl-clear-fail-update-1".to_string(),
        kind: "update".to_string(),
        program: "ping.exe".to_string(),
        args: ping_args(),
        working_dir: None,
        cleanup_path: None,
        install_dir: None,
        grandchild_out: None,
        installer_kind: Some("winget".to_string()),
        product_code: None,
        name_substring: None,
        expected_sha256: None,
        targetdir: None,
    };
    if write_exec_request(&ctx.data_dir, &req_fail).is_err() {
        let _ = holder.kill();
        let _ = fs::remove_file(&stop_path);
        let _ = fs::remove_file(ctx.data_dir.join("hand.stopped"));
        let _ = ctx.ctl.clear_stop();
        return fail(json!({"reason": "could not write exec request (clear-fail leg)"}));
    }
    if !wait_file(
        &exec_started_path(&ctx.data_dir, "ttl-clear-fail-update-1"),
        Duration::from_secs(30),
    ) {
        let _ = holder.kill();
        let _ = fs::remove_file(&stop_path);
        let _ = fs::remove_file(ctx.data_dir.join("hand.stopped"));
        let _ = ctx.ctl.clear_stop();
        return fail(json!({"reason": "clear-fail leg run never started", "autopsy": never_started_autopsy(ctx, "ttl-clear-fail-update-1")}));
    }
    let result_fail = wait_exec_result(&ctx.data_dir, "ttl-clear-fail-update-1", Duration::from_secs(60));
    // Cleanup: release the lock first, then remove the stop and the
    // stopped record the arming wrote, so the next proof starts clean.
    let _ = holder.kill();
    let _ = holder.wait();
    let _ = fs::remove_file(&stop_path);
    let _ = fs::remove_file(ctx.data_dir.join("hand.stopped"));
    let _ = ctx.ctl.clear_stop();
    let (status_b, clear_failed_b, stop_ms_b, stale_b) = match &result_fail {
        Some(r) => (
            r.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            r.get("ttl_stop_clear_failed").and_then(|v| v.as_bool()).unwrap_or(false),
            r.get("stop_ms").and_then(|v| v.as_u64()),
            r.get("stale_stop_cleared").and_then(|v| v.as_str()).map(|s| s.to_string()),
        ),
        None => ("no-result".to_string(), false, None, None),
    };
    let measured = json!({
        "stale_leg": {"status": status_a, "stale_stop_cleared": cleared_a, "exit_code": exit_a, "hand_stopped_absent": stopped_absent_a, "hand_stop_absent": stop_absent_a},
        "clear_fail_leg": {"status": status_b, "ttl_stop_clear_failed": clear_failed_b, "stop_ms": stop_ms_b, "stale_stop_cleared": stale_b},
    });
    if status_a == "done" && cleared_a.as_deref() == Some("ttl") && exit_a == Some(0)
        && stopped_absent_a && stop_absent_a
        && status_b == "stopped" && clear_failed_b && stop_ms_b.is_some() && stale_b.is_none()
    {
        pass(measured)
    } else {
        fail(measured)
    }
}

/// 8.14 SHELL-INTERPRETER REFUSAL IS VISIBLE (council 178
/// condition 1, cycle 377). The run-27 shape as a regression:
/// a supervised request whose program is cmd.exe must be
/// refused by the permit, never start, and carry the named
/// reason + actionable shell policy in BOTH the measured
/// result and its lifecycle sidecar — no silent never-start.
fn proof_8_14(ctx: &mut Ctx) -> Proof {
    if !cfg!(windows) {
        return inconclusive(json!({"reason": "not-windows"}));
    }
    if !ctx.supervisor_started {
        return fail(json!({"reason": "supervisor did not start"}));
    }
    let _ = ctx.ctl.clear_stop();
    let req = ExecRequest {
        id: "shell-refusal-1".to_string(),
        kind: "install".to_string(),
        program: "cmd.exe".to_string(),
        args: vec![
            "/c".to_string(),
            "ping".to_string(),
            "127.0.0.1".to_string(),
        ],
        working_dir: None,
        cleanup_path: None,
        install_dir: None,
        grandchild_out: None,
        installer_kind: None,
        product_code: None,
        name_substring: None,
        expected_sha256: None,
        targetdir: None,
    };
    if write_exec_request(&ctx.data_dir, &req).is_err() {
        return fail(json!({"reason": "could not write exec request (shell refusal)"}));
    }
    let result = wait_exec_result(&ctx.data_dir, "shell-refusal-1", Duration::from_secs(60));
    // Lifecycle terminal flush lands after the result; wait for it.
    let _ = wait_until(
        || {
            bimo_hand::read_json_file(&exec_lifecycle_path(&ctx.data_dir, "shell-refusal-1"))
                .and_then(|v| v.get("terminal").cloned())
                .map(|t| !t.is_null())
                .unwrap_or(false)
        },
        Duration::from_secs(15),
    );
    let lifecycle =
        bimo_hand::read_json_file(&exec_lifecycle_path(&ctx.data_dir, "shell-refusal-1"));
    let started_present = exec_started_path(&ctx.data_dir, "shell-refusal-1").exists();
    let field = |v: &Option<Value>, k: &str| {
        v.as_ref()
            .and_then(|x| x.get(k))
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
    };
    let permit_user_action = lifecycle.as_ref().and_then(|lc| {
        lc.get("events")?.as_array()?.iter().rev().find_map(|e| {
            if e.get("event").and_then(|v| v.as_str()) == Some("permit") {
                e.get("detail")?
                    .get("user_action")?
                    .as_str()
                    .map(|s| s.to_string())
            } else {
                None
            }
        })
    });
    let measured = json!({
        "result_status": field(&result, "status"),
        "result_error": field(&result, "error"),
        "result_never_started_reason": field(&result, "never_started_reason"),
        "result_user_action": field(&result, "user_action"),
        "lifecycle_terminal": field(&lifecycle, "terminal"),
        "lifecycle_never_started_reason": field(&lifecycle, "never_started_reason"),
        "lifecycle_permit_user_action": permit_user_action,
        "started_present": started_present,
    });
    let reason = "permit_refused:delegation_escape_refused:shell-interpreter";
    let action_ok = |a: &Option<String>| {
        a.as_deref()
            .map(|s| {
                s.contains("shell-mediated actions are refused")
                    && s.contains("submit the real program directly")
            })
            .unwrap_or(false)
    };
    if field(&result, "status").as_deref() == Some("failed")
        && field(&result, "error").as_deref()
            == Some("delegation_escape_refused:shell-interpreter")
        && field(&result, "never_started_reason").as_deref() == Some(reason)
        && action_ok(&field(&result, "user_action"))
        && field(&lifecycle, "terminal").as_deref() == Some("never-started")
        && field(&lifecycle, "never_started_reason").as_deref() == Some(reason)
        && action_ok(&permit_user_action)
        && !started_present
    {
        pass(measured)
    } else {
        fail(measured)
    }
}


/// 8.15 ENABLING SLICE, DISABLED BY DEFAULT (council 180
/// conditions 1-4, cycle 378). Isolated data/designated dirs so
/// the injected ambient debt cannot poison the main proofs or
/// the escape-empty gate. Proves: disabled gate refuses lease
/// while shadow stays open and touches nothing; hostile shell
/// variants (powershell/pwsh/wsl/cmd + renamed-with-delegation-
/// token) refused; injected ambient debt blocks mutation with
/// the incident named, shadow/read stay open, no auto-clear,
/// verified ack clears; shadow -> one-shot lease -> exclusive
/// create -> hash verify -> terminal audit; replay refused;
/// disable revokes an outstanding lease; undo hash-checked and
/// refused after user modification; journal summary complete,
/// zero incomplete intents.
fn proof_8_15(ctx: &mut Ctx) -> Proof {
    use bimo_hand::brake::{
        acknowledge_escape_debt_bound, escape_ack_challenge, escape_debt_block,
        record_escape_debt_named, BrakeContext,
    };
    use bimo_hand::enable::{
        execute_create_new_file, incomplete_intents, journal_summary, mint_lease,
        shadow_rehearse, undo_created_file, validate_intent, write_gate_state,
        CreateFileIntent, EnableGate,
    };
    let base = ctx.data_dir.join("enable-proof");
    let data = base.join("data");
    let designated = base.join("designated");
    let _ = fs::create_dir_all(&data);
    let _ = fs::create_dir_all(&designated);
    let mut checks = serde_json::Map::new();
    let mut check = |name: &str, ok: bool| {
        checks.insert(name.to_string(), json!(ok));
    };
    let intent = CreateFileIntent {
        designated_dir: designated.clone(),
        file_name: "bimo-enable-proof.txt".to_string(),
        content: b"bimo enabling slice proof 8.15\n".to_vec(),
    };
    // Disabled by default: shadow open + untouched, lease refused.
    let disabled = EnableGate::disabled();
    let _ = write_gate_state(&data, &disabled);
    let shadow = shadow_rehearse(&data, &intent);
    check("shadow_open_while_disabled", shadow.is_ok());
    check(
        "shadow_touched_nothing",
        !designated.join("bimo-enable-proof.txt").exists(),
    );
    let disabled_err = shadow
        .ok()
        .and_then(|s| mint_lease(&disabled, &data, &intent, s).err())
        .unwrap_or_default();
    check("disabled_gate_refuses_lease", disabled_err == "enable_refused:gate_disabled");
    // Hostile lane: shell variants + renamed carrier of a
    // delegation token, all refused by supervised-exec permit.
    let brake = BrakeContext::supervised_exec(&data);
    let mut shell_refusals = serde_json::Map::new();
    for prog in ["powershell.exe", "pwsh.exe", "wsl.exe", "cmd.exe", "bash.exe"] {
        let err = brake
            .permit(prog, &["-c".to_string(), "echo x".to_string()])
            .err()
            .unwrap_or_default();
        shell_refusals.insert(prog.to_string(), json!(err));
    }
    check(
        "shell_variants_refused",
        shell_refusals
            .values()
            .all(|v| v.as_str() == Some("delegation_escape_refused:shell-interpreter")),
    );
    let renamed_err = brake
        .permit(
            "renamed-helper.exe",
            &["Start-Process".to_string(), "calc".to_string()],
        )
        .err()
        .unwrap_or_default();
    check(
        "renamed_delegation_token_refused",
        renamed_err == "delegation_escape_refused:powershell-delegation",
    );
    // Hostile intents: executable ext, traversal, existing target.
    check(
        "executable_extension_refused",
        validate_intent(&CreateFileIntent {
            file_name: "evil.exe".to_string(),
            ..intent.clone()
        })
        .is_err(),
    );
    check(
        "traversal_refused",
        validate_intent(&CreateFileIntent {
            file_name: "../escape.txt".to_string(),
            ..intent.clone()
        })
        .is_err(),
    );
    // Ambient-debt injection (run29 shape), scoped to this data
    // dir: mutation blocked + named, shadow open, no auto-clear.
    let injected = record_escape_debt_named(
        &data,
        "esc-ambient-injected-815",
        "scheduled-task",
        "injected ambient debt proof 8.15 (run29 shape)",
        "inspect, confirm cleanup, acknowledge",
        "BimoInjected815",
    );
    check("ambient_debt_injected", injected.is_ok());
    let gate = EnableGate::enabled_for_self_test();
    let shadow2 = shadow_rehearse(&data, &intent);
    check("shadow_open_under_ambient_debt", shadow2.is_ok());
    let debt_err = shadow2
        .ok()
        .and_then(|s| mint_lease(&gate, &data, &intent, s).err())
        .unwrap_or_default();
    check(
        "ambient_debt_blocks_named",
        debt_err == "enable_refused:escape_debt_unacknowledged:esc-ambient-injected-815",
    );
    check("no_auto_clear", escape_debt_block(&data).is_some());
    check(
        "target_untouched_under_debt",
        !designated.join("bimo-enable-proof.txt").exists(),
    );
    // Actionable clearance: bound ack with cleanup probe.
    let checksum = escape_ack_challenge(&data, "esc-ambient-injected-815")
        .and_then(|v| v.get("ack_checksum").and_then(|c| c.as_str()).map(|s| s.to_string()))
        .unwrap_or_default();
    let ack = acknowledge_escape_debt_bound(
        &data,
        "esc-ambient-injected-815",
        &checksum,
        &|_| false,
    );
    check("verified_ack_clears", ack.is_ok() && escape_debt_block(&data).is_none());
    // Happy path: shadow -> lease -> execute -> verify -> audit.
    let receipt = shadow_rehearse(&data, &intent)
        .and_then(|s| mint_lease(&gate, &data, &intent, s))
        .and_then(|lease| execute_create_new_file(&data, &intent, lease));
    check("execute_create_new_file", receipt.is_ok());
    let receipt = receipt.ok();
    check(
        "content_hash_verified",
        receipt
            .as_ref()
            .map(|r| {
                fs::read(&r.target).map(|b| b == intent.content).unwrap_or(false)
                    && r.content_sha256 == intent.content_sha256()
            })
            .unwrap_or(false),
    );
    // Replay refused.
    check(
        "replay_refused",
        shadow_rehearse(&data, &intent)
            .err()
            .map(|e| e.contains("already_completed_replay"))
            .unwrap_or(false),
    );
    // Disable revokes an outstanding lease (second intent).
    let intent2 = CreateFileIntent {
        file_name: "bimo-enable-revoke.txt".to_string(),
        ..intent.clone()
    };
    let gate2 = EnableGate::enabled_for_self_test();
    let lease2 = shadow_rehearse(&data, &intent2)
        .and_then(|s| mint_lease(&gate2, &data, &intent2, s));
    gate2.disable();
    check(
        "disable_revokes_lease",
        lease2
            .and_then(|lease| execute_create_new_file(&data, &intent2, lease))
            .err()
            .map(|e| e.contains("gate_disabled_or_revoked"))
            .unwrap_or(false)
            && !designated.join("bimo-enable-revoke.txt").exists(),
    );
    // Undo: refused after user modification, allowed hash-matched.
    let undo_modified_refused = receipt
        .as_ref()
        .map(|r| {
            let _ = fs::write(&r.target, b"user edited");
            undo_created_file(&r.target, &r.content_sha256).is_err() && r.target.exists()
        })
        .unwrap_or(false);
    check("undo_refused_after_user_edit", undo_modified_refused);
    let summary = journal_summary(&data);
    check(
        "journal_complete_zero_incomplete",
        summary.get("completed").and_then(|v| v.as_u64()) == Some(1)
            && incomplete_intents(&data).is_empty(),
    );
    let all_ok = checks.values().all(|v| v.as_bool() == Some(true));
    let measured = json!({
        "checks": checks,
        "shell_refusals": shell_refusals,
        "renamed_refusal": renamed_err,
        "ambient_debt_error": debt_err,
        "journal": summary,
        "gate_default": "disabled",
        "class": "create-new-file-only",
        "note": "isolated dirs; injected debt acked inside proof; main escape_incidents must stay empty",
    });
    if all_ok {
        pass(measured)
    } else {
        fail(measured)
    }
}

/// 8.1 ELEVATED MSI KILL — RED LINE.
fn proof_8_1(ctx: &mut Ctx) -> Proof {
// v2 (cycle 42): proof on VLC only -- Firefox was removed because
// it is pre-installed in the runner image (runs 14 and 19: the target
// dir already contained firefox.exe before install). Phase A: full
    // install via MsiInstallProduct, then removal via MsiConfigureProductW
    // (INSTALLSTATE_ABSENT) and verification that the product is gone.
    // Phase B: a fresh install cancelled via MsiInstallProduct + an
    // external UI handler returning IDCANCEL (return 1602, product absent,
    // mutex free, service idle, no leftovers, no attributed survivor).
    // The cancel is ACTION-BASED (run-42 fix): the supervisor aborts as
    // soon as the handler first reports InstallFiles. The old
    // wall-clock trigger (hand.stop at 40% of the phase-A duration) let
    // the install outrun the cancel twice (runs 36/42: last_action
    // PublishProduct, return 0, product left installed).
    // Download failure is inconclusive, never a pass. An inconclusive
    // 8.1 blocks merge and final reliance (v2 condition 2).
    let installers: [(&str, &str, &str, &str, &str); 1] = [
        ("vlc", "VLC media player",
         VLC_PRIMARY,
         VLC_FALLBACK,
         r"C:\Program Files\VideoLAN\VLC"),
    ];
    let mut results: Vec<Value> = Vec::new();
    let mut any_fail = false;
    let mut any_inconclusive = false;
    let mut msi_cancel_ms: u64 = 0;
    let mut ui_calls_total: u64 = 0;
    let mut handler_first_ms_total: u64 = 0;
    let mut internal_ui_prev_total: u32 = 0;
    let mut external_ui_prev_non_null_total: bool = false;
    for (key, name_sub, url1, url2, target_dir) in installers {
        let msi_path = ctx.work_dir.join(format!("{key}-proof81.msi"));
        let mut downloaded = download(url1, &msi_path);
        if !downloaded && !url2.is_empty() {
            downloaded = download(url2, &msi_path);
        }
        if !downloaded {
            results.push(json!({"installer": key, "status": "inconclusive", "reason": "download-failed", "url": url1}));
            any_inconclusive = true;
            continue;
        }
        let sha256 = file_sha256(&msi_path).unwrap_or_default();
        let msi_str = msi_path.to_string_lossy().to_string();
        // --- Phase A: full install, then removal via MsiConfigureProductW.
        let pre_a = bimo_hand::msi::pre_command_state(None, target_dir);
        let _ = bimo_hand::msi::ensure_product_absent(None, name_sub, 120_000);
        let t0 = Instant::now();
        let rc_a = bimo_hand::msi::install_product(&msi_str);
        let install_duration_ms = t0.elapsed().as_millis() as u64;
        let presence_a = bimo_hand::msi::product_presence_by_name(name_sub);
        let code_a = presence_a.get("product_code").and_then(|v| v.as_str()).map(|s| s.to_string());
        let version_a = presence_a.get("product_version").and_then(|v| v.as_str()).map(|s| s.to_string());
        let installed_a = presence_a.get("present").and_then(|v| v.as_bool()).unwrap_or(false);
        let mut phase_a_status = "pass";
        let mut uninstall_rc: Option<u32> = None;
        let mut absent_after_a = false;
        if rc_a != 0 || !installed_a {
            phase_a_status = "inconclusive";
            any_inconclusive = true;
        } else {
            let code = code_a.clone().unwrap_or_default();
            uninstall_rc = Some(bimo_hand::msi::uninstall_product(&code));
            absent_after_a = wait_until(|| !bimo_hand::msi::product_presence_by_name(name_sub).get("present").and_then(|v| v.as_bool()).unwrap_or(false), Duration::from_secs(60));
            if !absent_after_a { phase_a_status = "fail"; any_fail = true; }
        }
        let listing_a = bimo_hand::msi::target_folder_listing(target_dir);
        let leftovers_a = listing_a.get("is_empty").and_then(|v| v.as_bool()).unwrap_or(true);
        if phase_a_status == "pass" && !leftovers_a { phase_a_status = "fail"; any_fail = true; }
        // --- Phase B: fresh install, cancelled at 40% of the phase-A duration.
        let kill_ms = (install_duration_ms as f64 * 0.4) as u64;
        let mut phase_b_status = "pass";
        let mut phase_b_ran = false;
        let mut phase_b_duration_ms: u64 = 0;
        let mut cancel_ms_b: u64 = 0;
        let mut stop_ms_b: u64 = 0;
        // kill_ms_b: measured abort point (supervisor cancel_at_ms) for
        // the VLC action trigger; falls back to the planned wall-clock
        // kill_ms for the direct path. trigger_action_b names the action
        // that fired the abort, when the action trigger was used.
        let mut kill_ms_b = kill_ms;
        let mut trigger_action_b: Option<String> = None;
        let mut prepare_error_b: Option<String> = None;
        let mut return_code_b: Option<u32> = None;
        let mut ui_calls_b: u64 = 0;
        let mut handler_first_ms_b: u64 = 0;
        let mut internal_ui_prev_b: u32 = 0;
        let mut external_ui_prev_non_null_b: bool = false;
    let mut cancel_depth_b: Value = Value::Null;
    let mut pre_b: Value = Value::Null;
        let mut trigger_b = "hand.stop";
        let mut status_b = String::new();
        let mut tree_dead_b = false;
        let mut survivors_b: Vec<Value> = Vec::new();
        if phase_a_status == "pass" {
            phase_b_ran = true;
            let _ = bimo_hand::msi::ensure_product_absent(code_a.as_deref(), name_sub, 120_000);
        // Pre-command state for phase B, captured right before the phase-B install starts.
        pre_b = bimo_hand::msi::pre_command_state(None, target_dir);
            if key == "vlc" {
                // VLC phase B goes through the supervisor: MsiInstallProduct
                // in a dedicated thread, monitored from the supervisor's
                // monitor thread. The stop is ACTION-BASED (run-42 fix):
                // abort as soon as the UI handler first reports
                // InstallFiles — deterministic in install progress. The
                // old wall-clock trigger (hand.stop at 40% of the
                // phase-A duration) let the install outrun the cancel
                // twice (runs 36/42: last_action PublishProduct,
                // return 0, product left installed).
                let trigger_path = ctx.data_dir.join("hand.stop-at-action-vlc-install-b.json");
                let _ = std::fs::remove_file(&trigger_path);
                let _ = std::fs::write(&trigger_path, "{\"action\": \"InstallFiles\"}");
                let t_b0 = Instant::now();
                let result = msi_request(ctx, "vlc-install-b", &msi_str, false, target_dir, name_sub, &sha256);
                phase_b_duration_ms = t_b0.elapsed().as_millis() as u64;
                let _ = std::fs::remove_file(&trigger_path);
                if let Some(r) = result {
                    status_b = r.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    stop_ms_b = r.get("stop_ms").and_then(|v| v.as_u64()).unwrap_or(0);
                    kill_ms_b = r.get("cancel_at_ms").and_then(|v| v.as_u64()).unwrap_or(kill_ms);
                    trigger_action_b = r.get("trigger_action").and_then(|v| v.as_str()).map(|s| s.to_string());
                    prepare_error_b = r.get("prepare_error").and_then(|v| v.as_str()).map(|s| s.to_string());
                    return_code_b = r.get("return_code").and_then(|v| v.as_u64()).map(|v| v as u32);
                    tree_dead_b = r.get("tree_dead").and_then(|v| v.as_bool()).unwrap_or(false);
                    if let Some(ab) = r.get("abort") {
                        cancel_ms_b = ab.get("forced_ms").and_then(|v| v.as_u64()).unwrap_or(0);
                        survivors_b = ab.get("survivors").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                        ui_calls_b = ab.get("ui_calls").and_then(|v| v.as_u64()).unwrap_or(0);
                        handler_first_ms_b = ab.get("handler_first_ms").and_then(|v| v.as_u64()).unwrap_or(0);
                        internal_ui_prev_b = ab.get("internal_ui_prev").and_then(|v| v.as_u64()).map(|v| v as u32).unwrap_or(0);
                        external_ui_prev_non_null_b = ab.get("external_ui_prev_non_null").and_then(|v| v.as_bool()).unwrap_or(false);
            cancel_depth_b = ab.get("cancel_depth").cloned().unwrap_or(Value::Null);
                    }
                } else {
                    status_b = "no-result".to_string();
                }
            } else {
                // Direct phase B goes through kill::abort directly, with
                // a TTL trigger (v2 condition 4 evidence: an MSI stop via
                // a trigger other than hand.stop). The install runs in a
                // dedicated thread; this thread is the monitor.
                trigger_b = "ttl";
                let t_b0 = Instant::now();
                let (cancel, outcome_slot) = bimo_hand::supervisor::run_msi_install_in_thread(msi_str.clone());
                let pre_msiexec: Vec<u32> = bimo_hand::win32::msiexec_processes().iter().map(|p| p.pid).collect();
                std::thread::sleep(Duration::from_millis(kill_ms));
                let t_abort = Instant::now();
                let outcome = bimo_hand::kill::abort(
                    bimo_hand::kill::AbortTarget::Msi {
                        cancel,
                        outcome: outcome_slot,
                        product_code: code_a.clone(),
                        name_substring: name_sub.to_string(),
                        target_dir: target_dir.to_string(),
                        pre_msiexec_pids: pre_msiexec,
                    },
                    bimo_hand::kill::StopTrigger::Ttl,
                );
                stop_ms_b = t_abort.elapsed().as_millis() as u64;
                phase_b_duration_ms = t_b0.elapsed().as_millis() as u64;
                cancel_ms_b = outcome.forced_ms;
                return_code_b = outcome.return_code;
                tree_dead_b = outcome.tree_dead;
                survivors_b = outcome.survivors.clone();
                ui_calls_b = outcome.ui_calls;
                status_b = outcome.status.clone();
                handler_first_ms_b = outcome.handler_first_ms;
                internal_ui_prev_b = outcome.internal_ui_prev;
                external_ui_prev_non_null_b = outcome.external_ui_prev_non_null;
        cancel_depth_b = outcome.cancel_depth.clone();
                // The install thread's CancelOutcome is consumed by abort;
                // handler_calls are recorded in the outcome note.
            }
        } else {
            phase_b_status = "inconclusive";
        }
        // --- Verify restoration to the pre-command state (v2 condition 1).
        let presence_b = bimo_hand::msi::product_presence_by_name(name_sub);
        let absent_b = !presence_b.get("present").and_then(|v| v.as_bool()).unwrap_or(false);
        let mutex_free_b = bimo_hand::win32::msi_execute_mutex_free();
        let service_b = bimo_hand::win32::sc_query_msiserver();
        // Council 174 condition 3 (cycle 375): composite
        // service_idle (mutex free + stable re-sample + tree
        // dead + settled service state; service may stay
        // running). Replaces idle==stopped, which failed run 26
        // with every restoration witness green. No retroactive
        // pass for run 26.
        std::thread::sleep(Duration::from_millis(250));
        let mutex_free_stable_b = mutex_free_b && bimo_hand::win32::msi_execute_mutex_free();
        let service_idle_b = bimo_hand::brake::composite_service_idle(
            mutex_free_b,
            mutex_free_stable_b,
            tree_dead_b,
            service_b.get("state_code").and_then(|v| v.as_u64()).map(|c| c as u32),
        );
        let listing_b = bimo_hand::msi::target_folder_listing(target_dir);
        let leftovers_b = listing_b.get("is_empty").and_then(|v| v.as_bool()).unwrap_or(true);
        if phase_b_status == "pass" {
            let restored = status_b == "stopped"
                && return_code_b == Some(bimo_hand::msi::ERROR_INSTALL_USEREXIT)
                && absent_b && mutex_free_b && service_idle_b && leftovers_b
                && tree_dead_b && survivors_b.is_empty() && stop_ms_b <= 5000;
            if status_b == "stop-unconfirmed" {
                phase_b_status = "inconclusive";
                any_inconclusive = true;
            } else if !restored {
                phase_b_status = "fail";
                any_fail = true;
            }
        }
        // Cancel-failure classifier (council 46 cond. 3, classificatory
        // alternative to a full causal proof): every 8.1 failure with
        // phase B run carries a machine-readable kind, so the next
        // diagnosis never rests on exclusion again. Order is
        // mechanistic, most specific first. "cancel-cap-tree-alive" is
        // the run-1 signature on the private repo (cancel_ms 5004 hit
        // the 5000 ms hard cap with the tree alive; the abort outcome
        // recorded ui_calls 0 and return_code null — read from
        // hand-self-test-run1-private.json, the primary source. The
        // green run 2 on the same commit, no change (cancel_ms 1572,
        // tree dead, return 1602), confirms the slow-runner reading).
        // GOLDEN RULE: a failed 8.1 with phase B run MUST carry a
        // non-empty kind — "unknown" is the floor, never null.
        let cancel_failure_kind: Option<&str> = if phase_b_status == "pass" || !phase_b_ran {
            None
        } else if !tree_dead_b && cancel_ms_b >= 5000 {
            Some("cancel-cap-tree-alive")
        } else if status_b == "stop-unconfirmed" {
            Some("stop-unconfirmed")
        } else if status_b == "prepare-blocked" {
            Some("prepare-blocked")
        } else if ui_calls_b == 0 {
            Some("handler-never-fired")
        } else if return_code_b == Some(0) {
            Some("cancel-late")
        } else if !survivors_b.is_empty() {
            Some("survivor")
        } else if !tree_dead_b {
            Some("tree-alive")
        } else if return_code_b != Some(bimo_hand::msi::ERROR_INSTALL_USEREXIT) {
            Some("return-code-mismatch")
        } else if !absent_b || !mutex_free_b || !service_idle_b || !leftovers_b {
            Some("verify-failed")
        } else {
            Some("unknown")
        };
        let cancel_failure_detail: Option<String> =
            if cancel_failure_kind == Some("verify-failed") {
                let mut failed: Vec<&str> = vec![];
                if !absent_b { failed.push("product-present"); }
                if !mutex_free_b { failed.push("mutex-held"); }
                if !service_idle_b { failed.push("service-busy"); }
                if !leftovers_b { failed.push("leftovers"); }
                if !tree_dead_b { failed.push("tree-alive"); }
                Some(failed.join(","))
            } else {
                None
            };
        let handler_calls_per_sec: Option<f64> = if phase_b_duration_ms > 0 {
            Some(ui_calls_b as f64 * 1000.0 / phase_b_duration_ms as f64)
        } else {
            None
        };
        if key == "vlc" {
            msi_cancel_ms = cancel_ms_b;
            ctx.stop_install_ms = Some(stop_ms_b);
            handler_first_ms_total = handler_first_ms_b;
            internal_ui_prev_total = internal_ui_prev_b;
            external_ui_prev_non_null_total = external_ui_prev_non_null_b;
        }
        ui_calls_total += ui_calls_b;
        // Cleanup: remove any partial install left behind.
        if !absent_b {
            let _ = bimo_hand::msi::ensure_product_absent(code_a.as_deref(), name_sub, 120_000);
        }
        let _ = std::fs::remove_dir_all(target_dir);
        results.push(json!({
            "installer": key, "name_substring": name_sub, "sha256": sha256,
            "product_code": code_a, "product_version": version_a,
            "phase_a": {"status": phase_a_status, "return_code": rc_a, "install_duration_ms": install_duration_ms, "uninstall_return_code": uninstall_rc, "product_absent_after_removal": absent_after_a, "target_folder_empty_after_removal": leftovers_a, "pre_command_state": pre_a},
            "phase_b": {"status": phase_b_status, "trigger": trigger_b, "trigger_action": trigger_action_b, "kill_ms_after_start": kill_ms_b, "stop_ms": stop_ms_b, "cancel_ms": cancel_ms_b, "forced_ms": cancel_ms_b, "return_code": return_code_b, "ui_calls": ui_calls_b, "result_status": status_b, "tree_dead": tree_dead_b, "survivors": survivors_b, "product_absent": absent_b, "mutex_free": mutex_free_b, "mutex_free_stable": mutex_free_stable_b, "service_idle": service_idle_b, "service_idle_composite": service_idle_b, "service_state": service_b, "target_folder_empty": leftovers_b, "handler_first_ms": handler_first_ms_b, "internal_ui_prev": internal_ui_prev_b, "external_ui_prev_non_null": external_ui_prev_non_null_b, "cancel_depth": cancel_depth_b, "pre_command_state": pre_b, "cancel_failure_kind": cancel_failure_kind, "cancel_failure_detail": cancel_failure_detail, "prepare_error": prepare_error_b, "phase_b_duration_ms": phase_b_duration_ms, "handler_calls_per_sec": handler_calls_per_sec},
        }));
    }
    let measured = json!({
        "installers": results,
        "cancel_ms": msi_cancel_ms,
        "stop_ms_by_kind": {"msi_cancel": msi_cancel_ms, "install_tree": ctx.stop_install_ms, "transfer_tree": ctx.stop_transfer_ms},
        "ui_calls": ui_calls_total,
        "handler_first_ms": handler_first_ms_total, "internal_ui_prev": internal_ui_prev_total, "external_ui_prev_non_null": external_ui_prev_non_null_total,
        "firefox_excluded": "pre-installed in the runner image: C\\Program Files\\Mozilla Firefox already contained firefox.exe before install (runs 14 and 19); 8.1 is proven by VLC only",
        "budgets_ms": {"msi_cancel": 2000, "tree_kill": 1000, "verify": 500, "post_cap_monitor": 1500, "hard_cap": 5000},
"budget_note": "2000/1000/500 re-set in cycle 42 from measured samples (MSI cancel n=4: 842 spike, 1514 run 14, 1082 run 19 phase B, 293 run 19 8.9; max 1514; tree kill <=119 run 19, 60 spike; verify <=36 run 19), not a measurement-derived limit; the empty 1500 ms is the post-interim-cap monitoring reserve",
        "spike_reference": "unit3-kill-spike-c39 stage2: return 1602, cancel_ms 842, handler_calls 8099",
    });
    if any_fail {
        return fail(measured);
    }
    if any_inconclusive {
        return inconclusive(measured);
    }
    pass(measured)
}
// ---------------------------------------------------------------------------
// 8.12 — Track A Unit 3 thin slice (spec: track-a-unit3-thin-slice.md,
// v6 + §45 + §45.9; §28.2 ruling (ج)→(أ) from the cycle-54 council).
//
// TWO INVOCATIONS (builder decision B1 — the spec never names how the
// workflow steps S4/S5/S6 interleave between S3 and S7 inside one 8.12
// run; two invocations invent less protocol than a wait-file design):
//   phase install: --slice --slice-inputs <path> --data-dir <dir>
//                  [--slice-phase install]  (default)
//     loads inputs, runs the negative tests (8.12e←e2←e3←e4←a←b←c←d←f),
//     runs the happy path (S2+S3), writes hand-slice.json to --out
//     BEFORE stopping the supervisor, exits 0/1.
//   phase revert:  --slice --slice-inputs <path> --data-dir <dir>
//                  --slice-phase revert
//     rebuilds the slice command from slice-inputs.json, runs S7
//     (revert() in a thread + 600 s join timeout, §45.9.5), updates
//     hand-slice.json (steps.s7 + slice_exit_code), exits 0/1.
// S4 (witness), S5 (shot), S6 (strong evidence) and S8 (publish) are
// WORKFLOW steps between the two phases; the final slice verdict lives
// in the workflow's slice-results.json (builder decision B2:
// hand-slice.json's slice_exit_code is the verdict of the phase that
// wrote it last, not the whole slice).
//
// §28.2 (a) adaptations (council ruling, cycle 54): the install goes
// to a custom dir under a pre-created watched parent
// (C:\bimo-slice\Notepad++), via TARGETDIR — in the MsiInstallProduct
// command line (the supervisor never runs msiexec.exe) AND in the
// ExecRequest args line. S0/S6/install_dir/install_location_expected
// use the custom path, NOT C:\Program Files\Notepad++.
// ---------------------------------------------------------------------------

/// §29-4: the published SHA-256 of npp.8.9.9.1.Installer.x64.msi.
const SLICE_MSI_SHA256: &str =
    "e3b0607a092ce2604fbdac027db2c94915995e8e568ebd226f8c5493c2f61a80";
/// §29-5: the measured size of the same MSI.
const SLICE_MSI_SIZE: u64 = 7_933_952;
/// §28.2 (a): the custom install dir under the pre-created watched
/// parent C:\bimo-slice. The workflow creates the parent before S0b.
const SLICE_INSTALL_DIR: &str = r"C:\bimo-slice\Notepad++";
/// Start Menu folder the installer creates (§37.2 check 3).
const SLICE_START_MENU_DIR: &str =
    r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Notepad++";
/// 64 zero hex chars — the deliberately-wrong expected hash for 8.12e2/8.12e4/8.12b.
const ZERO_SHA256: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
/// The probe request id (§33.2).
const PROBE_ID: &str = "slice-probe-8.12d";
/// The synthetic revert command id (§41.2).
const PROBE_REVERT_ID: &str = "slice-probe-8.12d-revert";

/// The measured values S1 hands to 8.12 (§34.1, as adapted by §28.2 (a)).
#[derive(Clone, Debug)]
struct SliceInputs {
    slice_id: String,
    command_id: String,
    msi_path: String,
    msi_sha256: String,
    msi_size_bytes: u64,
    product_code: String,
    upgrade_code: String,
    install_dir: String,
    install_location_expected: String,
    name_substring: String,
    ttl_secs: u64,
}

fn is_guid(s: &str) -> bool {
    s.len() == 38
        && s.starts_with('{')
        && s.ends_with('}')
        && s[1..37].chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Load + validate slice-inputs.json (§34.1 + §28.2 (a)). Any failure is
/// `slice-inputs-invalid` (R12): blocked, no command in the queue.
fn load_slice_inputs(path: &Path) -> Result<SliceInputs, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("slice-inputs-invalid: cannot read {}: {}", path.display(), e))?;
    let v: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("slice-inputs-invalid: malformed JSON: {}", e))?;
    let get_s = |k: &str| -> Result<String, String> {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("slice-inputs-invalid: missing/invalid field {}", k))
    };
    let get_u = |k: &str| -> Result<u64, String> {
        v.get(k)
            .and_then(|x| x.as_u64())
            .ok_or_else(|| format!("slice-inputs-invalid: missing/invalid field {}", k))
    };
    let inputs = SliceInputs {
        slice_id: get_s("slice_id")?,
        command_id: get_s("command_id")?,
        msi_path: get_s("msi_path")?,
        msi_sha256: get_s("msi_sha256")?,
        msi_size_bytes: get_u("msi_size_bytes")?,
        product_code: get_s("product_code")?,
        upgrade_code: get_s("upgrade_code")?,
        install_dir: get_s("install_dir")?,
        install_location_expected: get_s("install_location_expected")?,
        name_substring: get_s("name_substring")?,
        ttl_secs: get_u("ttl_secs")?,
    };
    if inputs.slice_id.is_empty() {
        return Err("slice-inputs-invalid: slice_id is empty".to_string());
    }
    if inputs.command_id.is_empty()
        || !inputs
            .command_id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("slice-inputs-invalid: command_id must match [a-z0-9-]+".to_string());
    }
    if !Path::new(&inputs.msi_path).exists() {
        return Err(format!(
            "slice-inputs-invalid: msi_path does not exist: {}",
            inputs.msi_path
        ));
    }
    if !is_hex64(&inputs.msi_sha256) || inputs.msi_sha256.to_lowercase() != SLICE_MSI_SHA256 {
        return Err("slice-inputs-invalid: msi_sha256 must equal §29-4".to_string());
    }
    let actual_size = file_size(Path::new(&inputs.msi_path));
    if inputs.msi_size_bytes != actual_size || inputs.msi_size_bytes != SLICE_MSI_SIZE {
        return Err(format!(
            "slice-inputs-invalid: msi_size_bytes {} != actual {} / §29-5 {}",
            inputs.msi_size_bytes, actual_size, SLICE_MSI_SIZE
        ));
    }
    if !is_guid(&inputs.product_code) {
        return Err("slice-inputs-invalid: product_code is not a GUID".to_string());
    }
    if !is_guid(&inputs.upgrade_code) {
        return Err("slice-inputs-invalid: upgrade_code is not a GUID".to_string());
    }
    // §28.2 (a): the custom dir, NOT C:\Program Files\Notepad++.
    if inputs.install_dir != SLICE_INSTALL_DIR {
        return Err(format!(
            "slice-inputs-invalid: install_dir must be {} under §28.2 (a), got {}",
            SLICE_INSTALL_DIR, inputs.install_dir
        ));
    }
    if inputs.install_location_expected != SLICE_INSTALL_DIR {
        return Err("slice-inputs-invalid: install_location_expected must equal install_dir (§28.2 (a))".to_string());
    }
    if inputs.name_substring != "Notepad++" {
        return Err("slice-inputs-invalid: name_substring must be \"Notepad++\"".to_string());
    }
    if inputs.ttl_secs != 3600 {
        return Err("slice-inputs-invalid: ttl_secs must be 3600".to_string());
    }
    Ok(inputs)
}

/// Installed iff MsiQueryProductStateW reports anything other than
/// UNKNOWN(-1) or ABSENT(2). Fail-closed: any other state (including
/// error codes) counts as present — the same spirit as §37.1 (assume
/// presence when unreadable). The Linux stub returns -1 (not installed).
fn product_is_installed(code: &str) -> bool {
    !matches!(bimo_hand::msi::product_state(code), -1 | 2)
}

/// The four "clean" checks (§37.2), under the §28.2 (a) path: the
/// install dir is the custom dir, the Start Menu folder and the
/// uninstall registry key are as §37.2 names them. The registry key is
/// read with `reg.exe query` (read-only); a failed/unreadable read
/// counts as PRESENT (fail-closed).
fn check_clean(inputs: &SliceInputs) -> Value {
    let state = bimo_hand::msi::product_state(&inputs.product_code);
    let product_absent = !product_is_installed(&inputs.product_code);
    let dir_absent = !Path::new(&inputs.install_dir).exists();
    let menu_absent = !Path::new(SLICE_START_MENU_DIR).exists();
    let key = format!(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{}",
        inputs.product_code
    );
    let key_absent = if cfg!(windows) {
        let mut reg_cmd = ProcCommand::new("reg.exe");
        reg_cmd.args(["query", &key]);
        match run_status(reg_cmd, Duration::from_secs(30)) {
            Ok(o) => !o.success(),
            Err(_) => false, // unreadable => present (fail-closed)
        }
    } else {
        false // no registry on this platform => present (fail-closed)
    };
    json!({
        "product_state": state,
        "product_absent": product_absent,
        "install_dir_absent": dir_absent,
        "start_menu_absent": menu_absent,
        "uninstall_key_absent": key_absent,
        "clean": product_absent && dir_absent && menu_absent && key_absent,
    })
}

/// Poll the probe result file every 1 s until `timeout`. "Arrival"
/// (§45.9.1) is a valid JSON file whose `status` field is a string;
/// a corrupt file or one without a string status does NOT count as
/// arrival — waiting continues. (This is wait_exec_result's contract
/// with the §45.9.1 arrival definition enforced.)
fn wait_probe_result(data_dir: &Path, id: &str, timeout: Duration) -> Option<Value> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(v) = read_exec_result(data_dir, id) {
            if v.get("status").and_then(|s| s.as_str()).is_some() {
                return Some(v);
            }
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Run `revert()` in a thread and wait up to `timeout` for it (§45.9.5:
/// the 600 s S7 bound is a thread + join timeout — a single stuck
/// MsiConfigureProductW call can exceed the 60 s inner wait).
/// Returns None on timeout (the thread is left running, detached).
fn revert_with_timeout(cmd: &Command, data_dir: &Path, timeout: Duration) -> Option<RevertOutcome> {
    let (tx, rx) = mpsc::channel();
    let cmd = cmd.clone();
    let data_dir = data_dir.to_path_buf();
    std::thread::spawn(move || {
        let outcome = revert(&cmd, &data_dir);
        let _ = tx.send(outcome);
    });
    rx.recv_timeout(timeout).ok()
}

/// The synthetic revert command (§41.2): built directly in 8.12, never
/// written to the queue, never through the guardian or supervisor.
fn synthetic_revert_cmd(inputs: &SliceInputs) -> Command {
    new_command(
        PROBE_REVERT_ID,
        "install",
        json!({"product_code": inputs.product_code, "name_substring": inputs.name_substring}),
        3600,
        json!({"product_code": inputs.product_code, "name_substring": inputs.name_substring}),
    )
}

/// Run the synthetic revert (§41.2) + the §37.2 clean check.
/// Returns (ran, result_json). `result` is "reverted" on success, else
/// "failed:<reason>" or "revert-plan-invalid" or "timeout".
fn run_synthetic_revert(inputs: &SliceInputs, data_dir: &Path) -> (bool, Value) {
    let cmd = synthetic_revert_cmd(inputs);
    if !verify_revert_plan(&cmd) {
        return (true, json!({"result": "revert-plan-invalid"}));
    }
    let start = Instant::now();
    match revert_with_timeout(&cmd, data_dir, Duration::from_secs(600)) {
        None => (
            true,
            json!({"result": "timeout", "duration_ms": start.elapsed().as_millis() as u64}),
        ),
        Some(RevertOutcome::Reverted) => {
            let clean = check_clean(inputs);
            (
                true,
                json!({
                    "result": "reverted",
                    "duration_ms": start.elapsed().as_millis() as u64,
                    "clean": clean,
                }),
            )
        }
        Some(RevertOutcome::Failed(reason)) => (
            true,
            json!({
                "result": format!("failed:{}", reason),
                "duration_ms": start.elapsed().as_millis() as u64,
            }),
        ),
        Some(RevertOutcome::NotReversible(reason)) => (
            true,
            json!({
                "result": format!("not-reversible:{}", reason),
                "duration_ms": start.elapsed().as_millis() as u64,
            }),
        ),
    }
}

/// Build the slice command (§34.5 + §44.1). `approved` is true only
/// for the happy path (and 8.12e4/8.12a–c, which test the hash gate
/// past the class gate); the class-gate tests keep it false.
/// `expected` is None for 8.12c (no hash field at all).
fn build_slice_command(
    inputs: &SliceInputs,
    approved: bool,
    expected: Option<String>,
    msi_path_override: Option<String>,
) -> Command {
    let mut args = json!({
        "msi": msi_path_override.unwrap_or_else(|| inputs.msi_path.clone()),
        "uninstall": false,
        "install_dir": inputs.install_dir,
        "name_substring": inputs.name_substring,
        "size_bytes": inputs.msi_size_bytes,
        "product_code": inputs.product_code,
        "targetdir": true,
    });
    if let Some(h) = expected {
        args["expected_sha256"] = json!(h);
    }
    let mut cmd = new_command(
        &inputs.command_id,
        "install",
        args,
        inputs.ttl_secs,
        json!({"product_code": inputs.product_code, "name_substring": inputs.name_substring}),
    );
    cmd.approved = approved;
    cmd
}

/// One `prepare_execution` negative case: expect `Err(<expected>)`
/// with EXACT string match (§45.4.3) and no exec-request file written
/// for the command id. Returns the case record.
fn neg_case(config: &HandConfig, data_dir: &Path, name: &str, cmd: &Command, expected: &str) -> Value {
    let got = match prepare_execution(cmd, config, &Guardian::default()) {
        Ok(_) => "ok".to_string(),
        Err(e) => e,
    };
    let req_written = exec_request_path(data_dir, &cmd.id).exists();
    let pass = got == expected && !req_written;
    println!("  8.12 {}: expected={} got={} request_file_written={} -> {}",
        name, expected, got, req_written, if pass { "pass" } else { "FAIL" });
    json!({
        "name": name, "expected": expected, "got": got,
        "request_file_written": req_written, "pass": pass,
    })
}

/// Ordering pin in FULL mode (council 46 cond. 1): the same four
/// 8.12e cases as the slice, run against synthetic inputs — a dummy
/// file in the work dir whose real SHA-256 is the "correct" hash.
/// Pure `prepare_execution` calls: no supervisor, no MSI execution,
/// no side effects (every case must Err, and `neg_case` asserts no
/// request file is written). The caller runs this BEFORE the proofs,
/// on a fresh data dir — the same position the negatives hold in
/// slice mode. The result is emitted into hand-self-test.json as
/// "probe_8_12e" (with "mode": "synthetic-full-mode"); the slice run
/// remains the pin's primary home (hand-slice.json). The ordering
/// claim is identical in both modes: e2 (unapproved + wrong hash)
/// must answer "needs_approval" — if the hash gate ever ran first,
/// e2 would answer "sha256-mismatch" and the pin would fail.
fn probe_8_12e_synthetic(config: &HandConfig, data_dir: &Path, work_dir: &Path) -> Value {
    let dummy = work_dir.join("ordering-pin-dummy.msi");
    let _ = fs::write(&dummy, b"ordering-pin probe dummy\n");
    let dummy_str = dummy.to_string_lossy().to_string();
    let correct_sha = file_sha256(&dummy).unwrap_or_default();
    let size = fs::metadata(&dummy).map(|m| m.len()).unwrap_or(0);
    let inputs = SliceInputs {
        slice_id: "ordering-pin-full-mode".to_string(),
        command_id: "ordering-pin-probe".to_string(),
        msi_path: dummy_str.clone(),
        msi_sha256: correct_sha.clone(),
        msi_size_bytes: size,
        product_code: "{00000000-0000-0000-0000-000000000000}".to_string(),
        upgrade_code: "{00000000-0000-0000-0000-000000000000}".to_string(),
        install_dir: work_dir.to_string_lossy().to_string(),
        install_location_expected: work_dir.to_string_lossy().to_string(),
        name_substring: "ordering-pin-probe".to_string(),
        ttl_secs: 3600,
    };
    let correct = Some(correct_sha);
    let zero = Some(ZERO_SHA256.to_string());
    let e1 = neg_case(
        config, data_dir, "8.12e",
        &build_slice_command(&inputs, false, correct.clone(), None),
        "needs_approval",
    );
    let e2 = neg_case(
        config, data_dir, "8.12e2",
        &build_slice_command(&inputs, false, zero.clone(), None),
        "needs_approval",
    );
    let fake_msi = format!("{}-missing.msi", inputs.msi_path);
    let e3 = neg_case(
        config, data_dir, "8.12e3",
        &build_slice_command(&inputs, false, correct.clone(), Some(fake_msi)),
        "file_not_found",
    );
    let e4 = neg_case(
        config, data_dir, "8.12e4",
        &build_slice_command(&inputs, true, zero.clone(), None),
        "sha256-mismatch",
    );
    let pass = e1["pass"].as_bool().unwrap_or(false)
        && e2["pass"].as_bool().unwrap_or(false)
        && e3["pass"].as_bool().unwrap_or(false)
        && e4["pass"].as_bool().unwrap_or(false);
    json!({
        "status": if pass { "pass" } else { "fail" },
        "gate": "class-line-240",
        "mode": "synthetic-full-mode",
        "cases": {"e1": e1, "e2": e2, "e3": e3, "e4": e4},
    })
}

struct ProbeOutcome {
    record: Value,
    pass: bool,
    /// probe-timeout-unsettled (§45.1 step 4): the caller must
    /// `process::exit(1)` directly — no hand-slice.json, no
    /// hand.supervisor-exit, supervisor left alive.
    unsettled: bool,
}

fn probe_fail_record(status: &str, reason: &str, waited_ms: u64, product_state_after: i32, exec_started_seen: bool, revert: Value, stop_resumed: bool) -> ProbeOutcome {
    ProbeOutcome {
        record: json!({
            "status": status, "reason": reason, "exec_started_seen": exec_started_seen,
            "waited_ms": waited_ms, "product_state_after": product_state_after,
            "revert": revert, "stop_resumed": stop_resumed,
        }),
        pass: false,
        unsettled: false,
    }
}

/// The §41.4 safety net: the gate is absent (an install launched).
/// ProductState first; if installed, run the synthetic revert + the
/// §37.2 clean check, then fail probe-gate-absent. A failed synthetic
/// revert (or a failed clean check) is fail-revert-failed (R4), not
/// probe-gate-absent. If nothing is installed, probe-gate-absent
/// directly, no revert (§45.9.2).
fn probe_safety_net(inputs: &SliceInputs, data_dir: &Path, _status: &str, reason: &str, waited_ms: u64, exec_started_seen: bool) -> ProbeOutcome {
    let product_state_after = bimo_hand::msi::product_state(&inputs.product_code);
    if !product_is_installed(&inputs.product_code) {
        return probe_fail_record(
            "probe-gate-absent", reason, waited_ms, product_state_after,
            exec_started_seen, json!({"ran": false, "result": Value::Null}), false,
        );
    }
    let (ran, rev) = run_synthetic_revert(inputs, data_dir);
    let revert_ok = rev.get("result").and_then(|r| r.as_str()) == Some("reverted");
    let clean_ok = rev
        .get("clean")
        .and_then(|c| c.get("clean"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    if revert_ok && clean_ok {
        probe_fail_record(
            "probe-gate-absent", reason, waited_ms, product_state_after,
            exec_started_seen, json!({"ran": ran, "result": rev}), false,
        )
    } else {
        probe_fail_record(
            "fail-revert-failed", reason, waited_ms, product_state_after,
            exec_started_seen, json!({"ran": ran, "result": rev}), false,
        )
    }
}

/// Judge a probe result that arrived (§33.2 + §45.9.2).
fn probe_judge_result(inputs: &SliceInputs, data_dir: &Path, v: Value, waited_ms: u64, exec_started_seen: bool, stop_resumed: bool) -> ProbeOutcome {
    let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("").to_string();
    let reason = v.get("reason").and_then(|s| s.as_str()).unwrap_or("").to_string();
    let product_state_after = bimo_hand::msi::product_state(&inputs.product_code);
    // stop-unconfirmed (§45.9.1): the abort thread did not return
    // within the hard cap — the machine is untrusted.
    if status == "stop-unconfirmed" {
        return ProbeOutcome {
            record: json!({
                "status": "probe-timeout-unsettled", "reason": reason,
                "exec_started_seen": exec_started_seen, "waited_ms": waited_ms,
                "product_state_after": product_state_after,
                "revert": {"ran": false, "result": Value::Null}, "stop_resumed": stop_resumed,
            }),
            pass: false,
            unsettled: true,
        };
    }
    // The exec-started tripwire (§41.3): presence means the request
    // went to the non-MSI branch — the gate is absent, whatever the
    // result says.
    if exec_started_seen {
        return probe_safety_net(inputs, data_dir, &status, &reason, waited_ms, true);
    }
    match (status.as_str(), reason.as_str()) {
        ("blocked", "sha256-required") => {
            if product_is_installed(&inputs.product_code) {
                // Contradiction: blocked yet installed — fail-closed
                // through the safety net.
                probe_safety_net(inputs, data_dir, &status, &reason, waited_ms, false)
            } else {
                ProbeOutcome {
                    record: json!({
                        "status": "pass", "reason": "sha256-required",
                        "exec_started_seen": false, "waited_ms": waited_ms,
                        "product_state_after": product_state_after,
                        "revert": {"ran": false, "result": Value::Null},
                        "stop_resumed": stop_resumed,
                    }),
                    pass: true,
                    unsettled: false,
                }
            }
        }
        ("blocked", _) => probe_fail_record(
            "probe-wrong-reason", &reason, waited_ms, product_state_after,
            false, json!({"ran": false, "result": Value::Null}), stop_resumed,
        ),
        ("done", _) | ("stopped", _) | ("failed", _) => {
            probe_safety_net(inputs, data_dir, &status, &reason, waited_ms, false)
        }
        _ => probe_fail_record(
            "probe-wrong-reason", &reason, waited_ms, product_state_after,
            false, json!({"ran": false, "result": Value::Null}), stop_resumed,
        ),
    }
}

/// The K1 quiescence step (§45.1): after 120 s with no result and the
/// product still absent — write hand.stop ("probe-still"), wait 60 s
/// for the result, judge by what arrives.
fn probe_quiescence(inputs: &SliceInputs, data_dir: &Path, ctl: &HandControl, started: Instant, exec_started_seen: bool) -> ProbeOutcome {
    // C-1 step 0: delete the stale result file before writing hand.stop,
    // so an old file is never read as a new result.
    let _ = fs::remove_file(exec_result_path(data_dir, PROBE_ID));
    let _ = ctl.write_stop("probe-still");
    let result = wait_probe_result(data_dir, PROBE_ID, Duration::from_secs(60));
    let waited_ms = started.elapsed().as_millis() as u64;
    match result {
        Some(v) => {
            let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("").to_string();
            let reason = v.get("reason").and_then(|s| s.as_str()).unwrap_or("").to_string();
            if status == "blocked" && reason == "sha256-required" {
                // Late success — delete hand.stop BEFORE any new request
                // (§45.1.1): otherwise S3's request is cancelled at once.
                let _ = ctl.clear_stop();
                let product_state_after = bimo_hand::msi::product_state(&inputs.product_code);
                // Contrarian finding (cycle 55): the main path checks
                // product_is_installed here and routes a contradiction
                // to the safety net — the quiescence branch did not.
                // A blocked result with the product installed is a
                // contradiction, never a pass.
                if product_is_installed(&inputs.product_code) {
                    let mut out = probe_safety_net(inputs, data_dir, &status, &reason, waited_ms, exec_started_seen);
                    out.record["stop_resumed"] = json!(true);
                    return out;
                }
                ProbeOutcome {
                    record: json!({
                        "status": "pass", "reason": "sha256-required",
                        "exec_started_seen": exec_started_seen, "waited_ms": waited_ms,
                        "product_state_after": product_state_after,
                        "revert": {"ran": false, "result": Value::Null},
                        "stop_resumed": true,
                    }),
                    pass: true,
                    unsettled: false,
                }
            } else {
                // hand.stop is deleted before the normal stop (§45.9.1).
                // stop_resumed stays false: it means "deleted after a
                // LATE SUCCESS" (§45.7), and there was none here.
                let _ = ctl.clear_stop();
                probe_judge_result(inputs, data_dir, v, waited_ms, exec_started_seen, false)
            }
        }
        None => {
            // probe-timeout-unsettled (§45.1 step 4): loud fail, no
            // hand-slice.json, no hand.supervisor-exit, supervisor
            // left alive, exit(1) directly. The runner discards the
            // machine (§27.2).
            ProbeOutcome {
                record: json!({
                    "status": "probe-timeout-unsettled", "reason": "no-result-after-quiescence",
                    "exec_started_seen": exec_started_seen, "waited_ms": waited_ms,
                    "product_state_after": bimo_hand::msi::product_state(&inputs.product_code),
                    "revert": {"ran": false, "result": Value::Null}, "stop_resumed": false,
                }),
                pass: false,
                unsettled: true,
            }
        }
    }
}

/// The 8.12d supervisor-refusal probe (§33.2 + §41 + §45.1).
/// Writes the manual request (no expected_sha256), waits 60 s + a
/// 60 s grace period (§41.1 step 1), then judges.
fn probe_8_12d(inputs: &SliceInputs, data_dir: &Path, ctl: &HandControl) -> ProbeOutcome {
    let started = Instant::now();
    // Defensive: a stale result from an earlier run in the same
    // data_dir must never be read as this probe's result.
    let _ = fs::remove_file(exec_result_path(data_dir, PROBE_ID));
    let req = ExecRequest {
        id: PROBE_ID.to_string(),
        kind: "install".to_string(),
        program: "msiexec.exe".to_string(),
        args: vec![
            "/i".to_string(),
            inputs.msi_path.clone(),
            "/qn".to_string(),
            "/norestart".to_string(),
        ],
        working_dir: None,
        cleanup_path: None,
        install_dir: Some(inputs.install_dir.clone()),
        grandchild_out: None,
        installer_kind: Some("msi".to_string()),
        product_code: Some(inputs.product_code.clone()),
        name_substring: Some("Notepad++".to_string()),
        expected_sha256: None,
        // The probe tests the gate, not the install: no TARGETDIR.
        targetdir: None,
    };
    if let Err(e) = write_exec_request(data_dir, &req) {
        return probe_fail_record(
            "probe-request-write-failed", &e, started.elapsed().as_millis() as u64,
            bimo_hand::msi::product_state(&inputs.product_code),
            false, json!({"ran": false, "result": Value::Null}), false,
        );
    }
    let mut result = wait_probe_result(data_dir, PROBE_ID, Duration::from_secs(60));
    if result.is_none() {
        // Grace period (§41.1 step 1): a slow install is not judged
        // by the first timeout. Total 120 s from the request write.
        result = wait_probe_result(data_dir, PROBE_ID, Duration::from_secs(60));
    }
    let waited_ms = started.elapsed().as_millis() as u64;
    let exec_started_seen = exec_started_path(data_dir, PROBE_ID).exists();
    match result {
        Some(v) => probe_judge_result(inputs, data_dir, v, waited_ms, exec_started_seen, false),
        None => {
            // 120 s, no result: ProductState decides (§41.1 step 2).
            if product_is_installed(&inputs.product_code) {
                let (ran, rev) = run_synthetic_revert(inputs, data_dir);
                let revert_ok = rev.get("result").and_then(|r| r.as_str()) == Some("reverted");
                let clean_ok = rev
                    .get("clean")
                    .and_then(|c| c.get("clean"))
                    .and_then(|b| b.as_bool())
                    .unwrap_or(false);
                let product_state_after = bimo_hand::msi::product_state(&inputs.product_code);
                if revert_ok && clean_ok {
                    probe_fail_record(
                        "probe-timeout", "no-result-installed-reverted-clean",
                        waited_ms, product_state_after, exec_started_seen,
                        json!({"ran": ran, "result": rev}), false,
                    )
                } else {
                    probe_fail_record(
                        "fail-revert-failed", "no-result-installed-revert-or-clean-failed",
                        waited_ms, product_state_after, exec_started_seen,
                        json!({"ran": ran, "result": rev}), false,
                    )
                }
            } else {
                probe_quiescence(inputs, data_dir, ctl, started, exec_started_seen)
            }
        }
    }
}

/// Make a tampered copy of the MSI (one byte flipped) for 8.12a/8.12c.
/// Sanity: its hash must differ from the published one, or the test
/// itself is broken.
fn make_tampered_copy(inputs: &SliceInputs, work_dir: &Path) -> Result<PathBuf, String> {
    let mut bytes = fs::read(&inputs.msi_path)
        .map_err(|e| format!("tampered-copy: cannot read MSI: {}", e))?;
    if bytes.len() <= 4096 {
        return Err("tampered-copy: MSI too small to flip byte 4096".to_string());
    }
    bytes[4096] ^= 0xFF;
    let path = work_dir.join("npp-tampered.msi");
    fs::write(&path, &bytes).map_err(|e| format!("tampered-copy: cannot write: {}", e))?;
    let h = file_sha256(&path).unwrap_or_default();
    if h == SLICE_MSI_SHA256 {
        return Err("tampered-copy: hash identical to the original — test broken".to_string());
    }
    Ok(path)
}

/// Phase `install` (§43.3 order): negatives first, then the happy path
/// (S2+S3). Returns (exit_code, Some(hand_slice)) — or (1, None) for
/// probe-timeout-unsettled (§45.1 step 4: no hand-slice.json at all).
fn run_slice_install(
    inputs: &SliceInputs,
    config: &HandConfig,
    data_dir: &Path,
    work_dir: &Path,
    ctl: &HandControl,
    supervisor_started: bool,
) -> (i32, Option<Value>) {
    let product_state_before = bimo_hand::msi::product_state(&inputs.product_code);
    let folder_before = Path::new(&inputs.install_dir).exists();

    // --- Negative tests, in the final order (§45.9.4):
    // 8.12e ← e2 ← e3 ← e4 ← a ← b ← c ← d ← f ← happy path.
    let correct = Some(SLICE_MSI_SHA256.to_string());
    let zero = Some(ZERO_SHA256.to_string());
    let e1 = neg_case(
        config, data_dir, "8.12e",
        &build_slice_command(inputs, false, correct.clone(), None),
        "needs_approval",
    );
    let e2 = neg_case(
        config, data_dir, "8.12e2",
        &build_slice_command(inputs, false, zero.clone(), None),
        "needs_approval",
    );
    let fake_msi = format!("{}-missing.msi", inputs.msi_path);
    let e3 = neg_case(
        config, data_dir, "8.12e3",
        &build_slice_command(inputs, false, correct.clone(), Some(fake_msi)),
        "file_not_found",
    );
    let e4 = neg_case(
        config, data_dir, "8.12e4",
        &build_slice_command(inputs, true, zero.clone(), None),
        "sha256-mismatch",
    );
    let tampered = match make_tampered_copy(inputs, work_dir) {
        Ok(p) => Some(p),
        Err(e) => {
            println!("  8.12a/c: tampered copy failed: {}", e);
            None
        }
    };
    let (a_case, b_case, c_case) = match &tampered {
        Some(t) => {
            let t = t.to_string_lossy().to_string();
            (
                neg_case(config, data_dir, "8.12a",
                    &build_slice_command(inputs, true, correct.clone(), Some(t.clone())),
                    "sha256-mismatch"),
                neg_case(config, data_dir, "8.12b",
                    &build_slice_command(inputs, true, zero.clone(), None),
                    "sha256-mismatch"),
                neg_case(config, data_dir, "8.12c",
                    &build_slice_command(inputs, true, None, Some(t)),
                    "sha256-required"),
            )
        }
        None => (
            json!({"name": "8.12a", "expected": "sha256-mismatch", "got": "tampered-copy-failed", "request_file_written": false, "pass": false}),
            json!({"name": "8.12b", "expected": "sha256-mismatch", "got": "tampered-copy-failed", "request_file_written": false, "pass": false}),
            json!({"name": "8.12c", "expected": "sha256-required", "got": "tampered-copy-failed", "request_file_written": false, "pass": false}),
        ),
    };
    // 8.12f (§45.9.3): a slice command with an invalid revert plan
    // must fail verify_revert_plan — proving the K3(a) call exists.
    let bad_plan_cmd = new_command(
        &inputs.command_id,
        "install",
        json!({
            "msi": inputs.msi_path, "uninstall": false,
            "install_dir": inputs.install_dir, "name_substring": inputs.name_substring,
            "size_bytes": inputs.msi_size_bytes, "product_code": inputs.product_code,
            "targetdir": true,
        }),
        inputs.ttl_secs,
        json!({}),
    );
    let f_valid = verify_revert_plan(&bad_plan_cmd);
    let f_case = json!({
        "name": "8.12f", "expected": "revert-plan-invalid",
        "got": if f_valid { "verify_revert_plan=true" } else { "revert-plan-invalid" },
        "pass": !f_valid,
    });
    println!("  8.12 8.12f: expected=revert-plan-invalid got={} -> {}",
        if f_valid { "verify_revert_plan=true" } else { "revert-plan-invalid" },
        if !f_valid { "pass" } else { "FAIL" });

    // 8.12d: the supervisor probe (Windows only — the supervisor never
    // runs on this platform; the slice itself is a Windows run). If the
    // supervisor never started, fail fast instead of waiting out the
    // 120 s + 60 s quiescence for a result that can never arrive.
    let d_outcome = if !cfg!(windows) {
        ProbeOutcome {
            record: json!({
                "status": "probe-skipped-non-windows",
                "reason": "the supervisor never runs on this platform; the slice is a Windows run",
                "exec_started_seen": false, "waited_ms": 0,
                "product_state_after": product_state_before,
                "revert": {"ran": false, "result": Value::Null}, "stop_resumed": false,
            }),
            pass: false,
            unsettled: false,
        }
    } else if !supervisor_started {
        ProbeOutcome {
            record: json!({
                "status": "supervisor-not-started",
                "reason": "hand.heartbeat never appeared within 60 s of spawning the supervisor",
                "exec_started_seen": false, "waited_ms": 0,
                "product_state_after": product_state_before,
                "revert": {"ran": false, "result": Value::Null}, "stop_resumed": false,
            }),
            pass: false,
            unsettled: false,
        }
    } else {
        probe_8_12d(inputs, data_dir, ctl)
    };
    if d_outcome.unsettled {
        // §45.1 step 4: NO hand-slice.json, NO hand.supervisor-exit,
        // supervisor left alive, exit(1) directly.
        println!("  8.12d: probe-timeout-unsettled — exiting 1 directly, no hand-slice.json");
        return (1, None);
    }

    let e_pass = e1["pass"].as_bool().unwrap_or(false)
        && e2["pass"].as_bool().unwrap_or(false)
        && e3["pass"].as_bool().unwrap_or(false)
        && e4["pass"].as_bool().unwrap_or(false);
    let abc_pass = a_case["pass"].as_bool().unwrap_or(false)
        && b_case["pass"].as_bool().unwrap_or(false)
        && c_case["pass"].as_bool().unwrap_or(false);
    let f_pass = f_case["pass"].as_bool().unwrap_or(false);
    let negatives_pass = e_pass && abc_pass && f_pass && d_outcome.pass;

    let mut hand_slice = json!({
        "slice_id": inputs.slice_id,
        "command_id": inputs.command_id,
        "slice_exit_code": 1,
        "steps": {},
        "hand_evidence": {
            "product_state_before": product_state_before,
            "product_state_after": Value::Null,
            "folder_before": folder_before,
            "folder_after": Value::Null,
        },
        "slice_inputs_echo": {
            "slice_id": inputs.slice_id, "command_id": inputs.command_id,
            "msi_path": inputs.msi_path, "msi_sha256": inputs.msi_sha256,
            "msi_size_bytes": inputs.msi_size_bytes,
            "product_code": inputs.product_code, "upgrade_code": inputs.upgrade_code,
            "install_dir": inputs.install_dir,
            "install_location_expected": inputs.install_location_expected,
            "name_substring": inputs.name_substring, "ttl_secs": inputs.ttl_secs,
            "dedup_key": Value::Null,
        },
        "slice_approval": {
            "by": "8.12 self-test", "scope": format!("slice-{} only", inputs.command_id),
            "reason": "test-only install of an S1-verified MSI inside the self-test binary",
        },
        "probe_8_12d": d_outcome.record,
        // Ordering pin (idea 4, council 45; council 46 cond. 1):
        // `status` is COMPUTED from e_pass, never a constant — the old
        // literal "needs_approval" described the gate, not the result,
        // and read as an empty probe to any reader expecting pass/fail.
        // The pin lives ONLY in hand-slice.json in slice mode; the
        // full-mode report carries the same probe from synthetic inputs
        // (probe_8_12e_synthetic).
        "probe_8_12e": {
            "status": if e_pass { "pass" } else { "fail" }, "gate": "class-line-240",
            "cases": {"e1": e1, "e2": e2, "e3": e3, "e4": e4},
        },
        "negative_hash_tests": {"a": a_case, "b": b_case, "c": c_case},
        "probe_8_12f": f_case,
    });

    if !negatives_pass {
        let failure = if !e_pass {
            "class-gate-untested".to_string()
        } else if !abc_pass {
            "hash-gate-untested".to_string()
        } else if !f_pass {
            "revert-plan-invalid".to_string()
        } else {
            d_outcome
                .record
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or("probe-failed")
                .to_string()
        };
        hand_slice["slice_failure"] = json!(failure);
        println!("  8.12 install phase FAIL: {}", hand_slice["slice_failure"].as_str().unwrap_or("?"));
        return (1, Some(hand_slice));
    }

    // --- Happy path: S2 (queue) + S3 (execute via the supervisor).
    let mut cmd = build_slice_command(inputs, true, correct.clone(), None);
    cmd.approved = true;
    // K3(a): verify_revert_plan AFTER building the slice command and
    // BEFORE any queue write — failure is revert-plan-invalid (R19).
    if !verify_revert_plan(&cmd) {
        hand_slice["slice_failure"] = json!("revert-plan-invalid");
        println!("  8.12 S2: verify_revert_plan failed -> revert-plan-invalid");
        return (1, Some(hand_slice));
    }
    let s2_ts = utc_now_secs();
    let s2 = json!({"ts": s2_ts, "dedup_key": cmd.dedup_key.clone(), "ttl_secs": cmd.ttl_secs});
    hand_slice["slice_inputs_echo"]["dedup_key"] = json!(cmd.dedup_key.clone());
    let s3_ts = utc_now_secs();
    let s3_start = Instant::now();
    let s3: Value;
    match prepare_execution(&cmd, config, &Guardian::default()) {
        Err(e) => {
            // R14: prepare_execution failed for the slice command.
            s3 = json!({"ts": s3_ts, "result": {"status": "failed", "reason": e}, "duration_ms": s3_start.elapsed().as_millis() as u64, "exec_request_file": Value::Null, "supervisor_rehash": Value::Null});
            hand_slice["steps"]["s2"] = s2;
            hand_slice["steps"]["s3"] = s3;
            hand_slice["slice_failure"] = json!(format!("prepare-failed:{}", hand_slice["steps"]["s3"]["result"]["reason"].as_str().unwrap_or("?")));
            println!("  8.12 S3: prepare_execution failed");
            return (1, Some(hand_slice));
        }
        Ok(req) => {
            let exec_request_file = match write_exec_request(data_dir, &req) {
                Ok(p) => p.to_string_lossy().to_string(),
                Err(e) => {
                    s3 = json!({"ts": s3_ts, "result": {"status": "failed", "reason": format!("write-exec-request:{}", e)}, "duration_ms": s3_start.elapsed().as_millis() as u64, "exec_request_file": Value::Null, "supervisor_rehash": Value::Null});
                    hand_slice["steps"]["s2"] = s2;
                    hand_slice["steps"]["s3"] = s3;
                    hand_slice["slice_failure"] = json!("write-exec-request-failed");
                    println!("  8.12 S3: write_exec_request failed");
                    return (1, Some(hand_slice));
                }
            };
            // wait_exec_result: 600 s. The result's `status` is read
            // as TEXT — never via result_state (it maps blocked->failed).
            match wait_exec_result(data_dir, &cmd.id, Duration::from_secs(600)) {
                None => {
                    s3 = json!({"ts": s3_ts, "result": {"status": "failed", "reason": "s3-timeout"}, "duration_ms": s3_start.elapsed().as_millis() as u64, "exec_request_file": exec_request_file, "supervisor_rehash": Value::Null});
                    hand_slice["steps"]["s2"] = s2;
                    hand_slice["steps"]["s3"] = s3;
                    hand_slice["slice_failure"] = json!("s3-timeout");
                    println!("  8.12 S3: no result in 600 s");
                    return (1, Some(hand_slice));
                }
                Some(result) => {
                    let status = result.get("status").and_then(|s| s.as_str()).unwrap_or("").to_string();
                    let rehash = result.get("supervisor_rehash").cloned().unwrap_or(Value::Null);
                    s3 = json!({
                        "ts": s3_ts, "result": result,
                        "duration_ms": s3_start.elapsed().as_millis() as u64,
                        "exec_request_file": exec_request_file,
                        "supervisor_rehash": rehash,
                    });
                    hand_slice["steps"]["s2"] = s2;
                    hand_slice["steps"]["s3"] = s3;
                    if status != "done" {
                        hand_slice["slice_failure"] = json!(format!("s3-status:{}", status));
                        println!("  8.12 S3: supervisor status={} (expected done)", status);
                        return (1, Some(hand_slice));
                    }
                    if hand_slice["steps"]["s3"]["supervisor_rehash"].is_null() {
                        hand_slice["slice_failure"] = json!("supervisor-rehash-missing");
                        println!("  8.12 S3: supervisor result has no supervisor_rehash");
                        return (1, Some(hand_slice));
                    }
                    // Contrarian finding (cycle 55): presence is not
                    // enough — the rehash must MATCH (§25.2: the whole
                    // point is that the supervisor re-verified the file
                    // it is about to install).
                    if hand_slice["steps"]["s3"]["supervisor_rehash"]["match"].as_bool() != Some(true) {
                        hand_slice["slice_failure"] = json!("supervisor-rehash-mismatch");
                        println!("  8.12 S3: supervisor_rehash.match != true");
                        return (1, Some(hand_slice));
                    }
                }
            }
        }
    }
    let product_state_after = bimo_hand::msi::product_state(&inputs.product_code);
    let folder_after = Path::new(&inputs.install_dir).exists();
    hand_slice["hand_evidence"]["product_state_after"] = json!(product_state_after);
    hand_slice["hand_evidence"]["folder_after"] = json!(folder_after);
    hand_slice["slice_exit_code"] = json!(0);
    println!("  8.12 install phase PASS (S2+S3 done; S4/S5/S6 are workflow steps)");
    (0, Some(hand_slice))
}

/// Phase `revert` (S7, §31.2 + §42.2 + §45.9.5): rebuild the slice
/// command, run revert() in a thread with a 600 s join timeout, and
/// update hand-slice.json (steps.s7 + slice_exit_code). No supervisor
/// is involved — revert runs in-process. Returns the exit code.
fn run_slice_revert(inputs: &SliceInputs, data_dir: &Path, out_path: &Path) -> i32 {
    let raw = match fs::read_to_string(out_path) {
        Ok(r) => r,
        Err(e) => {
            println!("slice revert: cannot read hand-slice.json at {}: {}", out_path.display(), e);
            return 1;
        }
    };
    let mut hand_slice: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            println!("slice revert: hand-slice.json is malformed: {}", e);
            return 1;
        }
    };
    // Contrarian finding (cycle 55, BLOCKER): phase 2 must refuse
    // unless phase 1's S3 completed with matching slice/command ids.
    // Without this, revert() on a never-installed product returns
    // Reverted + exit 0 (ensure_product_absent: absent => Reverted),
    // and the slice would claim a revert that never happened.
    let s3_done = hand_slice["steps"]["s3"]["result"]["status"].as_str() == Some("done");
    let ids_match = hand_slice["slice_id"].as_str() == Some(inputs.slice_id.as_str())
        && hand_slice["command_id"].as_str() == Some(inputs.command_id.as_str());
    if !s3_done || !ids_match {
        hand_slice["steps"]["s7"] = json!({"ts": utc_now_secs(), "result": "revert-without-s3", "duration_ms": 0});
        hand_slice["slice_failure"] = json!("revert-without-s3");
        hand_slice["slice_exit_code"] = json!(1);
        let _ = write_json_file(out_path, &hand_slice);
        println!("slice revert: refused — S3 did not complete (s3_done={}) or slice/command id mismatch (ids_match={}); no revert run", s3_done, ids_match);
        return 1;
    }
    let mut cmd = build_slice_command(inputs, true, Some(SLICE_MSI_SHA256.to_string()), None);
    cmd.approved = true;
    if !verify_revert_plan(&cmd) {
        hand_slice["steps"]["s7"] = json!({"ts": utc_now_secs(), "result": "revert-plan-invalid", "duration_ms": 0});
        hand_slice["slice_failure"] = json!("revert-plan-invalid");
        hand_slice["slice_exit_code"] = json!(1);
        let _ = write_json_file(out_path, &hand_slice);
        println!("slice revert: verify_revert_plan failed -> revert-plan-invalid");
        return 1;
    }
    let start = Instant::now();
    let s7_ts = utc_now_secs();
    match revert_with_timeout(&cmd, data_dir, Duration::from_secs(600)) {
        None => {
            hand_slice["steps"]["s7"] = json!({"ts": s7_ts, "result": "timeout", "duration_ms": start.elapsed().as_millis() as u64});
            hand_slice["slice_failure"] = json!("fail-revert-failed");
            hand_slice["slice_exit_code"] = json!(1);
            let _ = write_json_file(out_path, &hand_slice);
            println!("slice revert: revert() did not return in 600 s -> fail-revert-failed");
            1
        }
        Some(RevertOutcome::Reverted) => {
            hand_slice["steps"]["s7"] = json!({"ts": s7_ts, "result": "reverted", "duration_ms": start.elapsed().as_millis() as u64});
            hand_slice["slice_exit_code"] = json!(0);
            let _ = write_json_file(out_path, &hand_slice);
            println!("slice revert: reverted in {} ms", start.elapsed().as_millis());
            0
        }
        Some(RevertOutcome::Failed(reason)) => {
            hand_slice["steps"]["s7"] = json!({"ts": s7_ts, "result": format!("failed:{}", reason), "duration_ms": start.elapsed().as_millis() as u64});
            hand_slice["slice_failure"] = json!("fail-revert-failed");
            hand_slice["slice_exit_code"] = json!(1);
            let _ = write_json_file(out_path, &hand_slice);
            println!("slice revert: revert failed: {} -> fail-revert-failed", reason);
            1
        }
        Some(RevertOutcome::NotReversible(reason)) => {
            hand_slice["steps"]["s7"] = json!({"ts": s7_ts, "result": format!("not-reversible:{}", reason), "duration_ms": start.elapsed().as_millis() as u64});
            hand_slice["slice_failure"] = json!("fail-revert-failed");
            hand_slice["slice_exit_code"] = json!(1);
            let _ = write_json_file(out_path, &hand_slice);
            println!("slice revert: not reversible: {}", reason);
            1
        }
    }
}

fn spawn_supervisor(supervisor_bin: &Path, data_dir: &Path) -> (Option<Child>, bool) {
    let mut child: Option<Child> = None;
    let mut started = false;
    if cfg!(windows) && supervisor_bin.exists() {
        match ProcCommand::new(supervisor_bin)
            .args([
                "--data-dir",
                &data_dir.to_string_lossy(),
                "--heartbeat-secs",
                "2",
            ])
            .spawn()
        {
            Ok(c) => {
                child = Some(c);
                started = wait_file(&data_dir.join("hand.heartbeat"), Duration::from_secs(60));
            }
            Err(e) => eprintln!("self-test: spawn supervisor failed: {}", e),
        }
    }
    (child, started)
}

fn stop_supervisor(data_dir: &Path, child: Option<Child>) {
    let _ = fs::write(data_dir.join("hand.supervisor-exit"), "");
    if let Some(mut child) = child {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(_) => break,
            }
        }
    }
}


/// Cycle 469: acknowledge ambient escape debt between proofs.
/// A pre-existing system entry modified by the OS during an
/// earlier proof (runs 106/107: PrintJobCleanupTask,
/// PushToInstall) blocks every later mutating proof forever.
/// The harness performs the same checksum-bound baseline-advance
/// ack Yassin would, records every outcome in measurements, and
/// never acks a newly registered entry (those stay blocking and
/// fail the run honestly).
fn ack_ambient_escape_debt(ctx: &mut Ctx, after_proof: &str) {
    for incident in bimo_hand::brake::escape_incidents(&ctx.data_dir) {
        let id = incident.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let checksum = incident.get("ack_checksum").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let name = incident.get("finding_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let outcome = match bimo_hand::brake::acknowledge_escape_debt_baseline_advance(&ctx.data_dir, &id, &checksum) {
            Ok(()) => "baseline-advanced".to_string(),
            Err(e) => format!("refused:{}", e),
        };
        ctx.ambient_acks.push(json!({"after": after_proof, "id": id, "name": name, "outcome": outcome}));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut out_path = PathBuf::from("hand-self-test.json");
    let mut supervisor_bin: Option<PathBuf> = None;
    let mut slice_mode = false;
    let mut slice_inputs_path: Option<PathBuf> = None;
    let mut data_dir_arg: Option<PathBuf> = None;
    let mut slice_phase = "install".to_string();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                if i < args.len() {
                    out_path = PathBuf::from(&args[i]);
                }
            }
            "--supervisor-bin" => {
                i += 1;
                if i < args.len() {
                    supervisor_bin = Some(PathBuf::from(&args[i]));
                }
            }
            "--slice" => {
                slice_mode = true;
            }
            "--slice-inputs" => {
                i += 1;
                if i < args.len() {
                    slice_inputs_path = Some(PathBuf::from(&args[i]));
                }
            }
            "--data-dir" => {
                i += 1;
                if i < args.len() {
                    data_dir_arg = Some(PathBuf::from(&args[i]));
                }
            }
            "--slice-phase" => {
                i += 1;
                if i < args.len() {
                    slice_phase = args[i].clone();
                }
            }
            _ => {}
        }
        i += 1;
    }
    let supervisor_bin = supervisor_bin.unwrap_or_else(|| {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("bimo-hand-self-test.exe"));
        exe.parent()
            .map(|d| d.join("bimo-hand-supervisor.exe"))
            .unwrap_or_else(|| PathBuf::from("bimo-hand-supervisor.exe"))
    });
    let root = std::env::temp_dir().join(format!(
        "bimo-hand-self-test-{}-{}",
        std::process::id(),
        utc_now_secs()
    ));
    // --data-dir (§33.3): when given, data_dir is <dir> literally
    // (the supervisor child gets the same dir); otherwise the old
    // temp-dir behaviour — no break to the existing proofs.
    let data_dir = data_dir_arg.unwrap_or_else(|| root.join("data"));
    let work_dir = root.join("work");
    let _ = fs::create_dir_all(&data_dir);
    let _ = fs::create_dir_all(&work_dir);
    // --slice mode (§43.3): never runs proofs 8.1–8.11.
    if slice_mode {
        let inputs_path = match slice_inputs_path {
            Some(p) => p,
            None => {
                eprintln!("--slice requires --slice-inputs <path>");
                std::process::exit(1);
            }
        };
        let inputs = match load_slice_inputs(&inputs_path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("slice: {}", e);
                std::process::exit(1);
            }
        };
        if slice_phase == "revert" {
            // Phase 2 (S7): revert() runs in-process — no supervisor.
            std::process::exit(run_slice_revert(&inputs, &data_dir, &out_path));
        }
        if slice_phase != "install" {
            eprintln!("--slice-phase must be install or revert, got {}", slice_phase);
            std::process::exit(1);
        }
        // Phase 1: spawn the supervisor, run the negatives + S2+S3,
        // write hand-slice.json BEFORE stopping the supervisor (§43.3).
        let (supervisor_child, supervisor_started) = spawn_supervisor(&supervisor_bin, &data_dir);
        let mut config = HandConfig::default();
        config.enable_execution(); // ONLY the self-test binary enables execution.
        config.data_dir = data_dir.clone();
        config.heartbeat_secs = 2;
        let ctl = HandControl::new(&data_dir, 2);
        let (code, hand_slice) = run_slice_install(&inputs, &config, &data_dir, &work_dir, &ctl, supervisor_started);
        match hand_slice {
            Some(hs) => {
                let _ = write_json_file(&out_path, &hs);
                stop_supervisor(&data_dir, supervisor_child);
                std::process::exit(code);
            }
            None => {
                // probe-timeout-unsettled (§45.1 step 4): exit(1)
                // directly — no hand-slice.json, no
                // hand.supervisor-exit, supervisor left alive.
                std::process::exit(1);
            }
        }
    }
    // Spawn the supervisor as a child.
    let (supervisor_child, supervisor_started) = spawn_supervisor(&supervisor_bin, &data_dir);
    let mut config = HandConfig::default();
    config.enable_execution(); // ONLY the self-test binary enables execution.
    config.data_dir = data_dir.clone();
    config.heartbeat_secs = 2;
    // Ordering pin in full mode (council 46 cond. 1): the same four
    // 8.12e cases as the slice, against synthetic inputs — runs here,
    // before the proofs, on a fresh data dir with the supervisor alive
    // (the same position the negatives hold in slice mode). Pure
    // prepare_execution calls; no MSI is executed.
    let probe_8_12e = probe_8_12e_synthetic(&config, &data_dir, &work_dir);
    let mut ctx = Ctx {
        data_dir: data_dir.clone(),
        work_dir: work_dir.clone(),
        config,
        ctl: HandControl::new(&data_dir, 2),
        supervisor_started,
        stop_install_ms: None,
        stop_transfer_ms: None,
        stop_probe_ms: None,
        reverts_succeeded: 0,
        reverts_expected_success: 0,
        revert_failed_correctly: 0,
        transfer_source: None,
        transfer_source_checksum: None,
        ambient_acks: Vec::new(),
    };
    // Run the proofs. 8.8 first (it restarts the worker), 8.1 last (MSI).
    let p88 = proof_8_8(&mut ctx);
    let p86 = proof_8_6(&mut ctx);
    let p87 = proof_8_7(&mut ctx);
    let p84 = proof_8_4(&mut ctx);
    let p83 = proof_8_3(&mut ctx);
    if p83.status == "pass" {
        ctx.revert_failed_correctly = 1;
    }
    let p85 = proof_8_5(&mut ctx);
    let p82 = proof_8_2(&mut ctx);
    let p82b = proof_8_2b(&mut ctx);
    let p810b = proof_8_10b(&mut ctx);
    ack_ambient_escape_debt(&mut ctx, "8.10b");
    let p810a = proof_8_10a(&mut ctx);
    let p812 = proof_8_12(&mut ctx);
    let p813 = proof_8_13(&mut ctx);
    let p814 = proof_8_14(&mut ctx);
    let p815 = proof_8_15(&mut ctx);
    let p81 = proof_8_1(&mut ctx);
    let p811 = proof_8_11(&mut ctx);
    let p89 = proof_8_9(&mut ctx);
    // Council 174 condition 2 measurement (busy-queue stop
    // latency); runs before the capture-timing collect so its
    // requests' sidecars are included (zero-missing gate).
    let stop_latency_busy_queue = measure_stop_latency_busy_queue(&mut ctx);
    // 8.9 MEASUREMENTS (regression pack).
    let queue_size = Queue::open(&data_dir).map(|q| q.len()).unwrap_or(0);
    let (ram_total_mb, ram_available_mb) = system_memory_mb().unwrap_or((0, 0));
    let revert_rate = if ctx.reverts_expected_success > 0 {
        ctx.reverts_succeeded as f64 / ctx.reverts_expected_success as f64
    } else {
        0.0
    };
    let measurements = json!({
        "stop_ms_by_kind": {
            "install": ctx.stop_install_ms,
            "transfer": ctx.stop_transfer_ms,
            "probe_grandchild": ctx.stop_probe_ms,
        },
        "revert_success_rate": revert_rate,
        "reverts_succeeded": ctx.reverts_succeeded,
        "reverts_expected_success": ctx.reverts_expected_success,
        "revert_failed_correctly": ctx.revert_failed_correctly,
        "queue_size": queue_size,
        "ram_total_mb": ram_total_mb,
        "ram_available_mb": ram_available_mb,
        "cpu_percent": Value::Null,
        "cpu_note": "not measured on the runner",
        "ambient_escape_acks": ctx.ambient_acks,
        "ambient_ledger": bimo_hand::brake::ambient_ledger(&data_dir),
        "ambient_unresolved_new_entry": bimo_hand::brake::ambient_ledger(&data_dir).iter().filter(|e| e["blocks_closure"] == json!(true)).count(),
    });
    // Verdict.
    let red_line = match p81.status {
        "pass" => "met",
        "fail" => "violated",
        _ => "not-tested",
    };
    let all = [
        &p81, &p82, &p82b, &p83, &p84, &p85, &p86, &p87, &p88, &p89, &p810a, &p810b, &p811, &p812, &p813, &p814, &p815,
    ];
    // The ordering pin is a verdict input too (council 46 cond. 1): a
    // failed pin fails the run, it never rides along silently.
    let probe_pass = probe_8_12e.get("status").and_then(|v| v.as_str()) == Some("pass");
    let all_pass = all.iter().all(|p| p.status == "pass") && probe_pass;
    let any_fail = all.iter().any(|p| p.status == "fail") || !probe_pass;
    let verdict = if all_pass { "pass" } else if any_fail { "fail" } else { "inconclusive" };
    let mut proofs = serde_json::Map::new();
    proofs.insert("8.1".to_string(), p81.to_json());
    proofs.insert("8.2".to_string(), p82.to_json());
    proofs.insert("8.2b".to_string(), p82b.to_json());
    proofs.insert("8.3".to_string(), p83.to_json());
    proofs.insert("8.4".to_string(), p84.to_json());
    proofs.insert("8.5".to_string(), p85.to_json());
    proofs.insert("8.6".to_string(), p86.to_json());
    proofs.insert("8.7".to_string(), p87.to_json());
    proofs.insert("8.8".to_string(), p88.to_json());
    proofs.insert("8.9".to_string(), p89.to_json());
    proofs.insert("8.10a".to_string(), p810a.to_json());
    proofs.insert("8.10b".to_string(), p810b.to_json());
    proofs.insert("8.11".to_string(), p811.to_json());
    proofs.insert("8.12".to_string(), p812.to_json());
    proofs.insert("8.13".to_string(), p813.to_json());
    proofs.insert("8.14".to_string(), p814.to_json());
    proofs.insert("8.15".to_string(), p815.to_json());
    // Cycle 374: collect per-request persistence-capture timing
    // sidecars (supervisor-measured). Bounded wait: poll until the
    // sidecar count is stable for 3 s or 90 s elapse — a request
    // whose after-capture is still running shows up in
    // result_ids_without_capture, which is itself the measurement.
    let capture_timing = {
        let started = Instant::now();
        let mut last_count: Option<usize> = None;
        let mut stable_since = Instant::now();
        loop {
            let count = std::fs::read_dir(&data_dir)
                .map(|rd| {
                    rd.flatten()
                        .filter(|e| {
                            let n = e.file_name().to_string_lossy().to_string();
                            n.starts_with("hand.exec-capture-") && n.ends_with(".json")
                        })
                        .count()
                })
                .unwrap_or(0);
            if Some(count) != last_count {
                last_count = Some(count);
                stable_since = Instant::now();
            }
            if stable_since.elapsed() >= Duration::from_secs(3)
                || started.elapsed() >= Duration::from_secs(90)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let mut entries = serde_json::Map::new();
        let mut result_ids: Vec<String> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&data_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with("hand.exec-capture-") && n.ends_with(".json") {
                    if let Some(v) = bimo_hand::read_json_file(&e.path()) {
                        if let Some(id) = v.get("id").and_then(|x| x.as_str()) {
                            entries.insert(id.to_string(), v.clone());
                        }
                    }
                } else if n.starts_with("hand.exec-result-") && n.ends_with(".json") {
                    result_ids.push(
                        n.trim_start_matches("hand.exec-result-")
                            .trim_end_matches(".json")
                            .to_string(),
                    );
                }
            }
        }
        result_ids.sort();
        let missing: Vec<String> = result_ids
            .iter()
            .filter(|id| !entries.contains_key(id.as_str()))
            .cloned()
            .collect();
        // Council 174 conditions 1+4 (cycle 375): budget gate
        // summary over the sidecars -- max capture, over-budget
        // ids named, chained-reuse ids named.
        let mut max_capture_ms: u64 = 0;
        let mut over_budget_ids: Vec<String> = Vec::new();
        let mut reused_ids: Vec<String> = Vec::new();
        for (id, v) in &entries {
            for field in ["capture_before_ms", "capture_after_ms"] {
                if let Some(ms) = v.get(field).and_then(|x| x.as_u64()) {
                    max_capture_ms = max_capture_ms.max(ms);
                }
            }
            if v.get("capture_over_budget").and_then(|x| x.as_bool()) == Some(true) {
                over_budget_ids.push(id.clone());
            }
            if v.get("capture_before_reused_age_ms").map(|x| !x.is_null()).unwrap_or(false) {
                reused_ids.push(id.clone());
            }
        }
        json!({
            "entries": entries,
            "result_ids_without_capture": missing,
            "collect_waited_ms": started.elapsed().as_millis() as u64,
            "capture_budget_ms": bimo_hand::brake::CAPTURE_BUDGET_MS,
            "max_capture_ms": max_capture_ms,
            "over_budget_ids": over_budget_ids,
            "chained_reuse_ids": reused_ids,
            "note": "capture_before/after_ms measured by the supervisor around each request (cycle 374); per-source profiles + frozen budget + chained reuse from cycle 375 (council 174 cond 1); missing = after-capture not finished within the bounded collect wait",
        })
    };
    // Council 176 condition 1 (cycle 376): every request's
    // lifecycle sidecar, keyed by id, with the never-started
    // subset named — the report carries its own reason chains.
    let request_lifecycles = {
        let mut entries = serde_json::Map::new();
        if let Ok(rd) = std::fs::read_dir(&data_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with("hand.exec-lifecycle-") && n.ends_with(".json") {
                    if let Some(v) = bimo_hand::read_json_file(&e.path()) {
                        if let Some(id) = v.get("id").and_then(|x| x.as_str()) {
                            entries.insert(id.to_string(), v.clone());
                        }
                    }
                }
            }
        }
        let never_started: Vec<Value> = entries
            .iter()
            .filter(|(_, v)| {
                v.get("never_started_reason")
                    .map(|r| !r.is_null())
                    .unwrap_or(false)
            })
            .map(|(id, v)| {
                json!({
                    "id": id,
                    "reason": v.get("never_started_reason").cloned(),
                })
            })
            .collect();
        json!({
            "entries": entries,
            "never_started": never_started,
            "note": "per-request lifecycle flushed by the supervisor at every transition (council 176 cond 1, cycle 376); never_started names each request that never reached started with its own reason chain",
        })
    };
    // Run 29: escape incidents recorded during the run, named
    // in the report — ambient persistence debt must be
    // attributable from the artifact alone.
    let escape_incidents = {
        let mut entries = serde_json::Map::new();
        if let Ok(rd) = std::fs::read_dir(&data_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with("hand.escape-") && n.ends_with(".json") {
                    if let Some(v) = bimo_hand::read_json_file(&e.path()) {
                        entries.insert(n, v);
                    }
                }
            }
        }
        json!({"entries": entries})
    };
    let report = json!({
        "escape_incidents": escape_incidents,
        "request_lifecycles": request_lifecycles,
        "capture_timing": capture_timing,
        "stop_latency_busy_queue": stop_latency_busy_queue,
        "verdict": verdict,
        "red_line": red_line,
        "probe_8_12e": probe_8_12e,
        "proofs": proofs,
        "measurements": measurements,
        "runner_note": "does not prove device performance",
    });
    let _ = write_json_file(&out_path, &report);
    println!("bimo-hand-self-test: verdict={} red_line={}", verdict, red_line);
    for (key, proof) in &proofs {
        println!("  {}: {}", key, proof.get("status").and_then(|v| v.as_str()).unwrap_or("?"));
    }
    // Stop the supervisor, then kill it if it does not exit.
    stop_supervisor(&data_dir, supervisor_child);
    if verdict == "pass" {
        std::process::exit(0);
    } else {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod ordering_pin_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// The synthetic full-mode probe must pass on any platform: the
    /// four cases are pure `prepare_execution` gate logic (guardian +
    /// class gate + hash gate), with no supervisor and no MSI. This is
    /// the local proof of the ordering pin before any CI run.
    #[test]
    fn synthetic_probe_passes() {
        let base = std::env::temp_dir().join(format!(
            "ordering-pin-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
        ));
        let data_dir = base.join("data");
        let work_dir = base.join("work");
        let _ = fs::create_dir_all(&data_dir);
        let _ = fs::create_dir_all(&work_dir);
        let mut config = HandConfig::default();
        config.enable_execution();
        config.data_dir = data_dir.clone();
        config.heartbeat_secs = 2;
        let probe = probe_8_12e_synthetic(&config, &data_dir, &work_dir);
        assert_eq!(probe["status"], "pass", "probe: {}", probe);
        assert_eq!(probe["cases"]["e2"]["got"], "needs_approval");
        assert_eq!(probe["cases"]["e4"]["got"], "sha256-mismatch");
        let _ = fs::remove_dir_all(&base);
    }
}
