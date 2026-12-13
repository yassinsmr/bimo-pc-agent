//! `bimo-hand-supervisor`: the elevated supervisor binary.
//!
//! Modes:
//! - default (supervisor): create the job, launch the worker (`--worker`)
//!   inside it, launch command children inside it, watch exec requests,
//!   restart the worker (max 3 unexpected restarts in 10 min), and stop
//!   commands in two levels (cooperative, then forced).
//! - `--worker`: the hand worker — heartbeat, stop file, ping/pong,
//!   supervisor-heartbeat watch. It never launches processes itself.
//! - `--slow-copy <src> <dst>`: a throttled transfer helper (proof 8.2):
//!   copies in 4 MiB chunks, pauses while the game-mode flag is raised,
//!   and exits at once when `hand.stop` appears.
//! - `--probe-grandchild <out>`: spawns a grandchild and writes its pid
//!   (proof 8.5: the grandchild must be in the job).
//!
//! A worker death caused by the supervisor's own `TerminateJobObject`
//! during a stop is EXPECTED (the supervisor knows it killed the job),
//! so it restarts the worker without counting against the 3-in-10-min
//! cap. Only UNEXPECTED worker exits count toward the cap.

use bimo_hand::control::HandControl;
use bimo_hand::executor::{
    exec_capture_timing_path, exec_lifecycle_path, exec_request_path, exec_result_path,
    exec_started_path, ExecRequest,
};
use bimo_hand::kill;
use bimo_hand::supervisor as sup;
use bimo_hand::{alert_event, read_json_file, utc_now_ms, utc_now_secs, write_json_file};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

const MAX_RESTARTS: usize = 3;
const RESTART_WINDOW_SECS: u64 = 10 * 60;

fn main() {
    let _ = bimo_hand::win32::enable_debug_privilege();
    let args: Vec<String> = std::env::args().collect();
    let mut data_dir = PathBuf::from(".");
    let mut heartbeat_secs: u64 = 30;
    let mut worker = false;
    let mut slow_copy: Option<(String, String)> = None;
    let mut probe_grandchild: Option<String> = None;
    let mut gate_wait: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => {
                i += 1;
                if i < args.len() {
                    data_dir = PathBuf::from(&args[i]);
                }
            }
            "--heartbeat-secs" => {
                i += 1;
                if i < args.len() {
                    heartbeat_secs = args[i].parse().unwrap_or(30);
                }
            }
            "--worker" => worker = true,
            "--slow-copy" => {
                if i + 2 < args.len() {
                    slow_copy = Some((args[i + 1].clone(), args[i + 2].clone()));
                    i += 2;
                }
            }
            "--probe-grandchild" => {
                i += 1;
                if i < args.len() {
                    probe_grandchild = Some(args[i].clone());
                }
            }
            "--gate-wait" => {
                i += 1;
                if i < args.len() {
                    gate_wait = Some(args[i].clone());
                }
            }
            "--help" | "-h" => {
                println!("bimo-hand-supervisor [--data-dir <dir>] [--heartbeat-secs <n>] [--worker]");
                println!("  --slow-copy <src> <dst>      throttled transfer helper (test)");
                println!("  --probe-grandchild <out>     spawn a grandchild, write its pid (test)");
                println!("  --gate-wait <gate-file>      block until the gate file appears (test)");
                return;
            }
            _ => {}
        }
        i += 1;
    }
    if let Some((src, dst)) = slow_copy {
        std::process::exit(run_slow_copy(&data_dir, &src, &dst));
    }
    if let Some(out) = probe_grandchild {
        std::process::exit(run_probe_grandchild(&data_dir, &out));
    }
    if let Some(gate) = gate_wait {
        std::process::exit(run_gate_wait(&data_dir, &gate));
    }
    if worker {
        run_worker(&data_dir, heartbeat_secs);
        return;
    }
    std::process::exit(run_supervisor(&data_dir, heartbeat_secs));
}

// ---------------------------------------------------------------------------
// Test helpers (run inside the job)
// ---------------------------------------------------------------------------

/// Throttled copy: 4 MiB chunks, ~40 ms per chunk, pauses while the
/// game-mode flag (`hand.game-mode`) is raised, exits at once (code 3)
/// when `hand.stop` appears. The partial destination is left for the
/// supervisor to clean up (proof 8.2: `partial-cleaned`).
fn run_slow_copy(data_dir: &Path, src: &str, dst: &str) -> i32 {
    use std::io::{Read, Write};
    let mut input = match fs::File::open(src) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("slow-copy: open {}: {}", src, e);
            return 1;
        }
    };
    let mut output = match fs::File::create(dst) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("slow-copy: create {}: {}", dst, e);
            return 1;
        }
    };
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        // Cooperative stop: the stop file is the stop signal.
        if data_dir.join("hand.stop").exists() {
            return 3;
        }
        // Throttle while game mode is on (checked every chunk).
        while data_dir.join("hand.game-mode").exists() {
            std::thread::sleep(Duration::from_millis(200));
            if data_dir.join("hand.stop").exists() {
                return 3;
            }
        }
        match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if output.write_all(&buf[..n]).is_err() {
                    return 1;
                }
            }
            Err(_) => return 1,
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let _ = output.flush();
    0
}

/// Council 176 condition 2 / idea M14 (cycle 376): deterministic
/// busy-queue blocker. Blocks until the gate file appears
/// (exit 0), `hand.stop` appears (exit 3, cooperative), or a
/// bounded 180 s timeout (exit 4) so a forgotten gate can never
/// wedge the supervisor queue forever. Unlike a timed `ping`,
/// request A is provably still running when B queues behind it:
/// it cannot finish on its own before the gate is opened.
fn run_gate_wait(data_dir: &Path, gate: &str) -> i32 {
    let started = Instant::now();
    loop {
        if Path::new(gate).exists() {
            return 0;
        }
        if data_dir.join("hand.stop").exists() {
            return 3;
        }
        if started.elapsed() >= Duration::from_secs(180) {
            return 4;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Spawn a grandchild (a `ping` that sleeps) and write its pid to `out`.
/// The grandchild is a child of this process, so — as a member of the job
/// — it is in the job too (proof 8.5: no escape).
fn run_probe_grandchild(data_dir: &Path, out: &str) -> i32 {
    // Council 162 condition 4: spawn through the typed choke point.
    let probe_args: Vec<String> = ["/c", "ping", "-n", "120", "127.0.0.1"]
        .iter().map(|a| a.to_string()).collect();
    let permit = match bimo_hand::brake::BrakeContext::in_job_probe(data_dir)
        .permit("cmd.exe", &probe_args)
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("probe-grandchild: preflight refused: {}", e);
            return 1;
        }
    };
    let mut child = match bimo_hand::brake::spawn_child(permit) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("probe-grandchild: spawn failed: {}", e);
            return 1;
        }
    };
    let pid = child.id();
    if fs::write(out, pid.to_string()).is_err() {
        return 1;
    }
    loop {
        if data_dir.join("hand.stop").exists() {
            let _ = child.kill();
            return 3;
        }
        match child.try_wait() {
            Ok(Some(_)) => return 0,
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => return 1,
        }
    }
}

// ---------------------------------------------------------------------------
// Worker mode
// ---------------------------------------------------------------------------

fn run_worker(data_dir: &Path, heartbeat_secs: u64) {
    let ctl = HandControl::new(data_dir, heartbeat_secs);
    let _ = fs::create_dir_all(data_dir);
    let _ = fs::write(
        data_dir.join("hand.worker-pid"),
        std::process::id().to_string(),
    );
    let _ = write_json_file(
        &data_dir.join("hand.worker-pid.json"),
        &json!({"pid": std::process::id(), "ts": utc_now_secs()}),
    );
    let mut stale_warned = false;
    // One beat per heartbeat interval (production 30 s, test 2 s); the
    // control loop itself still polls every 250 ms.
    let mut last_beat = Instant::now() - Duration::from_secs(heartbeat_secs + 1);
    loop {
        if data_dir.join("hand.worker-exit").exists()
            || data_dir.join("hand.supervisor-exit").exists()
        {
            break;
        }
        // Ping/pong: answer a reconnect attempt unless paused.
        if data_dir.join("hand.ping").exists()
            && !data_dir.join("hand.pause-heartbeat").exists()
        {
            let _ = write_json_file(
                &data_dir.join("hand.pong"),
                &json!({"ts": utc_now_secs()}),
            );
            let _ = fs::remove_file(data_dir.join("hand.ping"));
        }
        if ctl.stop_present() {
            // (run-50 lesson) resolve via `stop_reason_resolved`:
            // a plain read defaults an UNREADABLE stop to generic,
            // which would arm it — the worker must not overwrite a
            // `ttl` record the monitor still needs, nor apply a TTL
            // stop the monitor would ignore.
            let reason = ctl.stop_reason_resolved();
            // Council 35 cond. 1 (single arming authority, c81): the
            // worker consults the same TTL exemption the monitor loop
            // consults, keyed on the running command's kind published
            // by the supervisor in `hand.current-command.json`. A TTL
            // stop for an exempt kind is NEVER applied here — the
            // monitor loop consumes it. No current command (idle) or
            // an unreadable record => apply as before (fail-closed
            // toward stopping; the monitor loop's defence-in-depth
            // cleanup covers the exempt case).
            if reason == "ttl" {
                if let Some(kind) = ctl.current_command_kind() {
                    if bimo_hand::update::ttl_kill_exempt(&kind) {
                        std::thread::sleep(Duration::from_millis(250));
                        continue;
                    }
                }
            }
            let _ = ctl.apply_stop(&reason);
        } else if last_beat.elapsed() >= Duration::from_secs(heartbeat_secs) {
            if ctl.write_heartbeat().unwrap_or(false) {
                last_beat = Instant::now();
            }
        }
        // Mutual monitoring: warn when the supervisor heartbeat goes
        // stale past 2 beats (once per stale episode).
        if ctl.supervisor_heartbeat_stale() {
            if !stale_warned {
                ctl.record_supervisor_stale();
                stale_warned = true;
            }
        } else {
            stale_warned = false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

// ---------------------------------------------------------------------------
// Supervisor mode
// ---------------------------------------------------------------------------

fn launch_worker(job: &sup::Job, data_dir: &Path, heartbeat_secs: u64) -> Result<u32, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let permit = bimo_hand::brake::BrakeContext::worker_launch(data_dir).permit(
        &exe.to_string_lossy(),
        &[
            "--worker".to_string(),
            "--data-dir".to_string(),
            data_dir.to_string_lossy().to_string(),
            "--heartbeat-secs".to_string(),
            heartbeat_secs.to_string(),
        ],
    )?;
    let launched = sup::launch_in_job(job, permit, None)?;
    Ok(launched.pid)
}

fn run_supervisor(data_dir: &Path, heartbeat_secs: u64) -> i32 {
    let ctl = HandControl::new(data_dir, heartbeat_secs);
    if let Err(e) = fs::create_dir_all(data_dir) {
        eprintln!("supervisor: create data dir: {}", e);
        return 1;
    }
    let job = match sup::create_job() {
        Ok(j) => j,
        Err(e) => {
            eprintln!("supervisor: {}", e);
            return 1;
        }
    };
    let supervisor_elevated = sup::is_elevated();
    let mut worker_pid = match launch_worker(&job, data_dir, heartbeat_secs) {
        Ok(pid) => pid,
        Err(e) => {
            eprintln!("supervisor: launch worker: {}", e);
            return 1;
        }
    };
    // Council 174 condition 1 / idea M1 (cycle 375): chained
    // capture reuse -- previous after-snapshot + its instant.
    #[cfg(windows)]
    let mut capture_chain: Option<(Instant, bimo_hand::brake::PersistenceSnapshot)> = None;
    #[cfg(not(windows))]
    let mut capture_chain: () = ();
    let mut restarts: Vec<u64> = Vec::new();
    let mut expected_worker_restart = false;
    let mut last_sup_hb = Instant::now() - Duration::from_secs(heartbeat_secs + 1);
    loop {
        if data_dir.join("hand.supervisor-exit").exists() {
            break;
        }
        // Supervisor heartbeat (mutual monitoring).
        if last_sup_hb.elapsed() >= Duration::from_secs(heartbeat_secs) {
            let _ = ctl.write_supervisor_heartbeat();
            last_sup_hb = Instant::now();
        }
        // Worker watch: restart on unexpected exit (max 3 in 10 min).
        if !sup::process_alive(worker_pid) {
            let now = utc_now_secs();
            if expected_worker_restart {
                // The supervisor itself killed the job during a stop:
                // expected, not counted against the cap.
                expected_worker_restart = false;
                match launch_worker(&job, data_dir, heartbeat_secs) {
                    Ok(pid) => worker_pid = pid,
                    Err(e) => {
                        eprintln!("supervisor: relaunch worker: {}", e);
                        return 1;
                    }
                }
            } else {
                restarts.retain(|t| now < t.saturating_add(RESTART_WINDOW_SECS));
                if restarts.len() >= MAX_RESTARTS {
                    let _ = write_json_file(
                        &data_dir.join("hand.supervisor-gave-up"),
                        &json!({"ts": now, "restarts": restarts.len()}),
                    );
                    let _ = alert_event(
                        data_dir,
                        "supervisor-gave-up",
                        json!({"restarts": restarts.len()}),
                    );
                    eprintln!("supervisor: gave up after {} restarts", restarts.len());
                    return 1;
                }
                restarts.push(now);
                let _ = write_json_file(
                    &data_dir.join("hand.supervisor-restarts.json"),
                    &json!({"count": restarts.len(), "last_ts": now}),
                );
                match launch_worker(&job, data_dir, heartbeat_secs) {
                    Ok(pid) => worker_pid = pid,
                    Err(e) => {
                        eprintln!("supervisor: relaunch worker: {}", e);
                        return 1;
                    }
                }
            }
        }
        // One exec request at a time.
        if let Some(req) = next_request(data_dir) {
            let stop_expected =
                handle_request(&job, data_dir, &req, supervisor_elevated, &mut capture_chain);
            if stop_expected {
                expected_worker_restart = true;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    0
}

/// The next pending exec request (no result and not started yet).
fn next_request(data_dir: &Path) -> Option<ExecRequest> {
    let entries = fs::read_dir(data_dir).ok()?;
    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("hand.exec-request-") && n.ends_with(".json"))
        .collect();
    names.sort();
    for name in names {
        let id = name
            .trim_start_matches("hand.exec-request-")
            .trim_end_matches(".json");
        if exec_result_path(data_dir, id).exists() || exec_started_path(data_dir, id).exists() {
            continue;
        }
        let value = read_json_file(&exec_request_path(data_dir, id))?;
        if let Ok(req) = serde_json::from_value::<ExecRequest>(value) {
            return Some(req);
        }
    }
    None
}

/// Launch one request in the job and monitor it. Returns true when a stop
/// was initiated (the worker may die with the job — expected restart).
/// Map a stop reason string (from hand.stop) to the unified trigger.
fn trigger_from_reason(reason: &str) -> kill::StopTrigger {
    match reason {
        "ttl" => kill::StopTrigger::Ttl,
        "dead-man" => kill::StopTrigger::DeadMan,
        "guardian" => kill::StopTrigger::Guardian,
        _ => kill::StopTrigger::HandStop,
    }
}

/// Action-trigger file for one MSI request (8.1 phase B, run-42 fix):
/// `hand.stop-at-action-<id>.json` containing `{"action": "<name>"}`.
/// The monitor thread aborts the install as soon as the external UI
/// handler first reports that action — deterministic in install
/// progress, not in wall-clock time. Written by the self-test only;
/// consumed (deleted) when it fires, and deleted on normal completion
/// so a stale file can never abort a later request.
fn action_trigger_path(data_dir: &Path, id: &str) -> PathBuf {
    data_dir.join(format!("hand.stop-at-action-{}.json", id))
}

fn read_action_trigger(data_dir: &Path, id: &str) -> Option<String> {
    let v = read_json_file(&action_trigger_path(data_dir, id))?;
    v.get("action").and_then(|a| a.as_str()).map(|s| s.to_string())
}

/// v2 (cycle 41, condition 5): MSI install handling. MsiInstallProduct
/// runs in a dedicated thread inside the supervisor; this function is the
/// monitor thread: it watches hand.stop while the install thread is
/// blocked, and stops the install through kill::abort only. It never
/// launches msiexec.exe as a process to kill it, never kills msiexec.exe,
/// and never runs `net stop msiserver`.
fn handle_msi_request(req: &ExecRequest, ctl: &HandControl, data_dir: &Path, started_at: Instant, stale_stop: Option<&str>) -> bool {
    let msi_path = req.args.iter().find(|a| a.to_ascii_lowercase().ends_with(".msi")).cloned().unwrap_or_default();
    let name_substring = req.name_substring.clone().unwrap_or_default();
    let target_dir = req.install_dir.clone().unwrap_or_default();
    let result_path = exec_result_path(data_dir, &req.id);
    // Rehash gate (§25.2, §33.2, §43.3): BEFORE the install thread is
    // launched — this is what closes the IPC jump (hash -> request file
    // -> supervisor -> launch). Absent field => blocked/sha256-required;
    // unreadable file => blocked/sha256-unreadable; mismatch =>
    // blocked/sha256-mismatch. match := (computed == expected);
    // computed null => match false (§45 K5(b/c)). No launch on any
    // blocked outcome.
    let (rehash_computed, rehash_match) = match &req.expected_sha256 {
        None => {
            let _ = write_json_file(&result_path, &json!({
                "id": req.id, "status": "blocked", "reason": "sha256-required",
                "supervisor_rehash": {"computed_sha256": Value::Null, "match": false},
                "duration_ms": started_at.elapsed().as_millis() as u64,
            }));
            return false;
        }
        Some(expected) => {
            match bimo_hand::file_sha256(Path::new(&msi_path)) {
                Err(_) => {
                    let _ = write_json_file(&result_path, &json!({
                        "id": req.id, "status": "blocked", "reason": "sha256-unreadable",
                        "supervisor_rehash": {"computed_sha256": Value::Null, "match": false},
                        "duration_ms": started_at.elapsed().as_millis() as u64,
                    }));
                    return false;
                }
                Ok(computed) => {
                    let m = computed == expected.trim().to_lowercase();
                    if !m {
                        let _ = write_json_file(&result_path, &json!({
                            "id": req.id, "status": "blocked", "reason": "sha256-mismatch",
                            "supervisor_rehash": {"computed_sha256": computed, "match": false},
                            "duration_ms": started_at.elapsed().as_millis() as u64,
                        }));
                        return false;
                    }
                    (computed, true)
                }
            }
        }
    };
    let rehash_json = json!({"computed_sha256": rehash_computed, "match": rehash_match});
    // TARGETDIR (§28.2 (a)): the MSI path never runs msiexec.exe, so
    // the property travels in the MsiInstallProduct command line, not
    // in ExecRequest.args (those are documentation on this path).
    // Cycle 65, council 22 E2: INSTALLFOLDER travels in the same
    // command line. Diagnostic run 7 proved TARGETDIR reaches the
    // MSI log yet does NOT redirect this MSI (INSTALLFOLDER is rooted
    // in ProgramFiles64Folder, so the resolver ignores TARGETDIR);
    // for the slice td is C:\bimo-slice\Notepad++, so the literal
    // line is INSTALLFOLDER=C:\bimo-slice\Notepad++. TARGETDIR stays
    // exactly as before.
    let cmdline = match &req.targetdir {
        Some(td) => format!("REBOOT=ReallySuppress TARGETDIR={} INSTALLFOLDER={}", td, td),
        None => "REBOOT=ReallySuppress".to_string(),
    };
    let pre_state = bimo_hand::msi::pre_command_state(req.product_code.as_deref(), &target_dir);
    let pre_msiexec: Vec<u32> = bimo_hand::win32::msiexec_processes().iter().map(|p| p.pid).collect();
    // Cycle 64, council 21 D1(3) — capture-only MSI verbose log.
    // MsiEnableLog enables logging for THIS process's installs WITHOUT
    // changing the MsiInstallProduct invocation or its command line
    // (TARGETDIR travels unchanged). The log lands in the hand data
    // dir so the workflow's diagnostic step can copy it into the
    // artifact before S7. rc 0 = logging enabled.
    let msi_log_path = data_dir.join("msi-install.log");
    let msi_log_enable_rc = bimo_hand::msi::enable_install_log(&msi_log_path);
    let (cancel, outcome_slot) = sup::run_msi_install_in_thread_cmdline(msi_path.clone(), cmdline);
    loop {
        // Action-based cancel (8.1 phase B, run-42 fix): abort as soon
        // as the UI handler first reports the requested action. The
        // wall-clock trigger (hand.stop at 40% of the phase-A duration)
        // let the install outrun the cancel twice (runs 36/42:
        // last_action PublishProduct, return 0, product left
        // installed) — the trigger must be in install progress, not in
        // elapsed time. The monitor polls every 50 ms, so the abort
        // lands early inside the file-copy phase.
        let action_trigger = read_action_trigger(data_dir, &req.id);
        let action_fired = match &action_trigger {
            Some(a) => bimo_hand::msi::last_action().as_deref() == Some(a.as_str()),
            None => false,
        };
        if ctl.stop_present() || action_fired {
            if action_fired {
                let _ = fs::remove_file(action_trigger_path(data_dir, &req.id));
            }
            // (run-50 lesson) same resolution as the generic loop:
            // an unreadable stop file must not default to a generic
            // reason when the last applied record says otherwise.
            let reason = ctl.stop_reason_resolved();
            let _ = ctl.apply_stop(&reason);
            let outcome = kill::abort(
                kill::AbortTarget::Msi {
                    cancel: std::sync::Arc::clone(&cancel),
                    outcome: std::sync::Arc::clone(&outcome_slot),
                    product_code: req.product_code.clone(),
                    name_substring: name_substring.clone(),
                    target_dir: target_dir.clone(),
                    pre_msiexec_pids: pre_msiexec.clone(),
                },
                trigger_from_reason(&reason),
            );
            let _ = write_json_file(&result_path, &json!({
                "id": req.id, "status": outcome.status, "stop_ms": outcome.stop_ms,
                "stop_method": "msi-cancel", "tree_dead": outcome.tree_dead,
                "remaining_pids": outcome.remaining_pids, "handles_released": outcome.handles_released,
                "return_code": outcome.return_code, "forced_ms": outcome.forced_ms,
                "abort": outcome.to_json(), "pre_command_state": pre_state,
                "supervisor_rehash": rehash_json,
                "stale_stop_cleared": stale_stop,
                // (cycle 100 trial-merge: BOTH fields kept --
                // supervisor_rehash is required by the branch S3
                // check (self_test.rs), stale_stop_cleared by
                // main's stale-stop test; the executor hash gate
                // stays the enforcement point, the rehash its
                // defence-in-depth layer.)
                "trigger_action": action_trigger,
                "cancel_at_ms": started_at.elapsed().as_millis() as u64,
                "duration_ms": started_at.elapsed().as_millis() as u64,
            }));
            return false;
        }
        let last_beat = ctl.heartbeat_ts().unwrap_or_else(utc_now_secs);
        if ctl.deadman_check(last_beat) {
            let _ = ctl.apply_stop("dead-man");
            let outcome = kill::abort(
                kill::AbortTarget::Msi {
                    cancel: std::sync::Arc::clone(&cancel),
                    outcome: std::sync::Arc::clone(&outcome_slot),
                    product_code: req.product_code.clone(),
                    name_substring: name_substring.clone(),
                    target_dir: target_dir.clone(),
                    pre_msiexec_pids: pre_msiexec.clone(),
                },
                kill::StopTrigger::DeadMan,
            );
            let _ = write_json_file(&result_path, &json!({
                "id": req.id, "status": outcome.status, "stop_ms": outcome.stop_ms,
                "stop_method": "msi-cancel", "tree_dead": outcome.tree_dead,
                "remaining_pids": outcome.remaining_pids, "handles_released": outcome.handles_released,
                "return_code": outcome.return_code, "forced_ms": outcome.forced_ms,
                "abort": outcome.to_json(), "pre_command_state": pre_state,
                "supervisor_rehash": rehash_json,
                "stale_stop_cleared": stale_stop,
                "duration_ms": started_at.elapsed().as_millis() as u64,
            }));
            return false;
        }
        let mut done: Option<bimo_hand::msi::CancelOutcome> = None;
        if let Ok(slot) = outcome_slot.lock() {
            if let Some(o) = slot.as_ref() {
                    done = Some(bimo_hand::msi::CancelOutcome { return_code: o.return_code, cancel_ms: o.cancel_ms, total_ms: o.total_ms, handler_calls: o.handler_calls, handler_first_ms: o.handler_first_ms, internal_ui_prev: o.internal_ui_prev, external_ui_prev_non_null: o.external_ui_prev_non_null, cancelled: o.cancelled });
            }
        }
        if let Some(o) = done {
            // Normal completion without a trigger fire: drop any
            // action-trigger file so it can never abort a later request.
            let _ = fs::remove_file(action_trigger_path(data_dir, &req.id));
            let status = if o.return_code == 0 { "done" } else { "failed" };
            let _ = write_json_file(&result_path, &json!({
                "id": req.id, "status": status, "return_code": o.return_code,
                "cancel_ms": o.cancel_ms, "handler_calls": o.handler_calls,
                "msi_log_enable_rc": msi_log_enable_rc,
                "pre_command_state": pre_state,
                "supervisor_rehash": rehash_json,
                "stale_stop_cleared": stale_stop,
                "duration_ms": started_at.elapsed().as_millis() as u64,
            }));
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Council 35 cond. 2 (c81; honesty fix, run-49 lesson): consume a
/// stop filed before this command started. A stop present at command
/// start is stale by definition — the command it could have armed
/// against is not this one — so it is cleared (with a matching
/// `hand.stopped` record, so the on-disk state cannot contradict the
/// fresh run) and its reason is returned for the result JSON. A stop
/// filed AFTER the command starts is never touched here; the monitor
/// loop arms it normally. When the stop file CANNOT be removed (e.g.
/// locked by another process), nothing is claimed: returns `None`
/// and leaves both files for the monitor loop, which retries the
/// bounded consumption and arms the stop instead of reporting a
/// clearance that never happened.
fn consume_stale_stop(ctl: &HandControl, request_enqueued_ts_ms: Option<u64>) -> Option<String> {
    if !ctl.stop_present() {
        return None;
    }
    // Council 174 condition 2 (cycle 375): a stop filed after
    // this request was enqueued (queued behind a busy
    // supervisor / in capture) is urgent for this request, not
    // stale -- leave it for the pre-launch bypass in
    // handle_request. Council 35 stale consumption is kept for
    // stops filed before enqueue (8.13 leg A).
    if !bimo_hand::control::stop_is_stale_for_request(
        ctl.stop_filed_ts_ms(),
        request_enqueued_ts_ms,
    ) {
        return None;
    }
    let reason = ctl.stop_reason().unwrap_or_else(|| "hand.stop".to_string());
    if ctl.clear_stop().is_err() {
        return None;
    }
    let _ = ctl.clear_stopped_if_reason(&reason);
    Some(reason)
}

/// Council 35 cond. 3 (c81): bounded consumption of an ignored TTL
/// stop. `failures` counts consecutive failed `clear_stop` attempts
/// for the current stop file.
const TTL_CLEAR_MAX_RETRIES: u32 = 3;

enum IgnoredStopOutcome {
    /// The stop file was consumed; the run survives.
    Consumed,
    /// Consumption failed this poll; retry on the next poll.
    Retry,
    /// Consumption failed `TTL_CLEAR_MAX_RETRIES` times; arm the stop
    /// instead of spinning the monitor loop forever with no result.
    Arm,
}

fn consume_ignored_ttl_stop(ctl: &HandControl, failures: &mut u32) -> IgnoredStopOutcome {
    match ctl.clear_stop() {
        Ok(()) => {
            *failures = 0;
            IgnoredStopOutcome::Consumed
        }
        Err(_) => {
            *failures += 1;
            if *failures >= TTL_CLEAR_MAX_RETRIES {
                IgnoredStopOutcome::Arm
            } else {
                IgnoredStopOutcome::Retry
            }
        }
    }
}

static RECORDING_LATCH: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether a worker death after this request is EXPECTED (the
/// supervisor's own job termination killed it) and must not count
/// against the restart cap. Every `kill::abort` command path runs
/// TerminateJobObject first, and the worker lives in that same job,
/// so any abort outcome means the worker may be dead by our hand.
/// The old check compared the abort STATUS vocabulary
/// ("stopped"/"failed"/"stop-unconfirmed") against the legacy
/// StopOutcome method word "forced" — never equal — so every stop
/// counted as an unexpected worker death; after 8.8+8.5+8.2 the
/// cap was full and the 8.2b death made the supervisor give up and
/// exit, leaving 8.10b/8.12/8.13/8.1 never started (run 24).
fn stop_expected_after_abort(abort_status: &str) -> bool {
    matches!(abort_status, "stopped" | "failed" | "stop-unconfirmed")
}

#[cfg(windows)]
type CaptureChain = Option<(Instant, bimo_hand::brake::PersistenceSnapshot)>;
#[cfg(not(windows))]
type CaptureChain = ();

/// Council 176 condition 1 (cycle 376): per-request lifecycle
/// record. Every transition is appended with a wall-clock and a
/// pickup-relative timestamp and flushed to
/// `hand.exec-lifecycle-<id>.json`, so the reason chain survives
/// even if the supervisor dies mid-request. Diagnostic only —
/// no capture/stop/permit/launch decision reads it.
///
/// Council 178 condition 2 (cycle 377): the flush must never
/// block the stop it explains. Snapshots go through a bounded
/// channel to one writer thread; `event` is a non-blocking
/// try-send (a dropped snapshot is superseded by the next full
/// snapshot, and the drop is counted), and the terminal flush
/// waits at most `LIFECYCLE_TERMINAL_WAIT` for its ack. Slow,
/// full or unwritable storage therefore delays diagnostics,
/// never the urgent-stop path, and the result file is already
/// written before the terminal flush is attempted.
const LIFECYCLE_CHANNEL_CAP: usize = 128;
const LIFECYCLE_TERMINAL_WAIT: Duration = Duration::from_millis(500);

#[derive(Default)]
struct LifecycleStats {
    dropped_snapshots: std::sync::atomic::AtomicU64,
    write_failures: std::sync::atomic::AtomicU64,
}

struct LifecycleMsg {
    path: PathBuf,
    snapshot: Value,
    stats: std::sync::Arc<LifecycleStats>,
    ack: Option<std::sync::mpsc::SyncSender<Result<(), String>>>,
}

/// Writer loop: coalesces queued snapshots per path (only the
/// newest matters — each snapshot carries the full event list),
/// writes, then acks every waiter for that path with the
/// outcome. A blocked sink blocks only this thread.
fn lifecycle_writer_loop(
    rx: std::sync::mpsc::Receiver<LifecycleMsg>,
    sink: impl Fn(&Path, &Value) -> Result<(), String>,
) {
    while let Ok(first) = rx.recv() {
        let mut pending = vec![first];
        while let Ok(msg) = rx.try_recv() {
            pending.push(msg);
        }
        // Newest snapshot per path wins; acks all resolve with
        // that write's outcome.
        let mut paths: Vec<PathBuf> = Vec::new();
        for msg in &pending {
            if !paths.contains(&msg.path) {
                paths.push(msg.path.clone());
            }
        }
        for path in paths {
            let newest = pending.iter().rev().find(|m| m.path == path).unwrap();
            let outcome = sink(&path, &newest.snapshot);
            if outcome.is_err() {
                newest
                    .stats
                    .write_failures
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            for msg in pending.iter().filter(|m| m.path == path) {
                if let Some(ack) = &msg.ack {
                    let _ = ack.try_send(outcome.clone());
                }
            }
        }
    }
}

fn lifecycle_sender() -> std::sync::mpsc::SyncSender<LifecycleMsg> {
    static SENDER: std::sync::OnceLock<std::sync::mpsc::SyncSender<LifecycleMsg>> =
        std::sync::OnceLock::new();
    SENDER
        .get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::sync_channel(LIFECYCLE_CHANNEL_CAP);
            std::thread::spawn(move || {
                lifecycle_writer_loop(rx, |path, snapshot| write_json_file(path, snapshot))
            });
            tx
        })
        .clone()
}

struct Lifecycle {
    id: String,
    kind: String,
    picked_up: Instant,
    events: Vec<Value>,
    tx: std::sync::mpsc::SyncSender<LifecycleMsg>,
    stats: std::sync::Arc<LifecycleStats>,
}

impl Lifecycle {
    fn new(req: &ExecRequest) -> Self {
        Lifecycle {
            id: req.id.clone(),
            kind: req.kind.clone(),
            picked_up: Instant::now(),
            events: Vec::new(),
            tx: lifecycle_sender(),
            stats: std::sync::Arc::new(LifecycleStats::default()),
        }
    }

    #[cfg(test)]
    fn with_sender(
        id: &str,
        kind: &str,
        tx: std::sync::mpsc::SyncSender<LifecycleMsg>,
    ) -> Self {
        Lifecycle {
            id: id.to_string(),
            kind: kind.to_string(),
            picked_up: Instant::now(),
            events: Vec::new(),
            tx,
            stats: std::sync::Arc::new(LifecycleStats::default()),
        }
    }

    fn snapshot(&self, terminal: Option<&str>) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind,
            "events": self.events,
            "terminal": terminal,
            "never_started_reason": never_started_reason(&self.events),
            "lifecycle_dropped_snapshots": self.stats.dropped_snapshots.load(std::sync::atomic::Ordering::SeqCst),
            "lifecycle_write_failures": self.stats.write_failures.load(std::sync::atomic::Ordering::SeqCst),
        })
    }

    fn event(&mut self, data_dir: &Path, name: &str, detail: Value) {
        self.events.push(json!({
            "event": name,
            "ts_ms": utc_now_ms(),
            "since_pickup_ms": self.picked_up.elapsed().as_millis() as u64,
            "detail": detail,
        }));
        self.flush(data_dir, None);
    }

    /// Non-terminal: non-blocking try-send, drop counted.
    /// Terminal: bounded wait for the writer ack — storage
    /// trouble surfaces as a named error, never a hang.
    fn flush(&self, data_dir: &Path, terminal: Option<&str>) -> Result<(), String> {
        let path = exec_lifecycle_path(data_dir, &self.id);
        let snapshot = self.snapshot(terminal);
        match terminal {
            None => {
                let msg = LifecycleMsg {
                    path,
                    snapshot,
                    stats: self.stats.clone(),
                    ack: None,
                };
                if self.tx.try_send(msg).is_err() {
                    self.stats
                        .dropped_snapshots
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                Ok(())
            }
            Some(_) => {
                let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
                let mut msg = LifecycleMsg {
                    path,
                    snapshot,
                    stats: self.stats.clone(),
                    ack: Some(ack_tx),
                };
                let deadline = Instant::now() + LIFECYCLE_TERMINAL_WAIT;
                loop {
                    match self.tx.try_send(msg) {
                        Ok(()) => break,
                        Err(std::sync::mpsc::TrySendError::Full(returned)) => {
                            msg = returned;
                            if Instant::now() >= deadline {
                                self.stats
                                    .dropped_snapshots
                                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                return Err(
                                    "lifecycle_terminal_flush_timeout:channel-full"
                                        .to_string(),
                                );
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                            return Err(
                                "lifecycle_terminal_flush_failed:writer-gone".to_string()
                            );
                        }
                    }
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                match ack_rx.recv_timeout(remaining) {
                    Ok(outcome) => outcome
                        .map_err(|e| format!("lifecycle_terminal_write_failed:{}", e)),
                    Err(_) => Err(
                        "lifecycle_terminal_flush_timeout:storage-slow".to_string()
                    ),
                }
            }
        }
    }
}

/// The named reason a request never reached `started`, derived
/// from its own lifecycle events — never by exclusion. `None`
/// once a `started` event exists. The floor is
/// `no-terminal-event-recorded` (supervisor died or is still
/// inside the request), which is itself distinguishable from
/// every refusal.
fn never_started_reason(events: &[Value]) -> Option<String> {
    let mut reason: Option<String> = None;
    for e in events {
        let name = e.get("event").and_then(|v| v.as_str()).unwrap_or("");
        let detail = e.get("detail");
        let field = |k: &str| {
            detail
                .and_then(|d| d.get(k))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        };
        match name {
            "started" => return None,
            "recording_latch" => reason = Some("recording_failed_latch".to_string()),
            "stop_bypass" => {
                if let Some(r) = field("reason") {
                    reason = Some(format!("stop_filed_before_launch:{}", r));
                }
            }
            "permit" => {
                if let Some(err) = field("error") {
                    reason = Some(format!("permit_refused:{}", err));
                }
            }
            "launch" => {
                if let Some(err) = field("error") {
                    reason = Some(format!("launch_failed:{}", err));
                }
            }
            _ => {}
        }
    }
    Some(reason.unwrap_or_else(|| "no-terminal-event-recorded".to_string()))
}

fn handle_request(
    job: &sup::Job,
    data_dir: &Path,
    req: &ExecRequest,
    supervisor_elevated: bool,
    capture_chain: &mut CaptureChain,
) -> bool {
    let ctl = HandControl::new(data_dir, 30);
    let mut lifecycle = Lifecycle::new(req);
    if RECORDING_LATCH.load(std::sync::atomic::Ordering::SeqCst) {
        lifecycle.event(data_dir, "recording_latch", json!({}));
        let _ = write_json_file(
            &exec_result_path(data_dir, &req.id),
            &json!({"status": "failed", "error": "recording_failed_latch"}),
        );
        if let Err(e) = lifecycle.flush(data_dir, Some("never-started")) {
            eprintln!("supervisor: {} for {}", e, req.id);
        }
        return false;
    }
    // Council 35 cond. 2: consume a stale stop before launch.
    // Request enqueue instant = request file mtime (council 174
    // condition 2 distinguishes stale from urgent by it).
    let request_enqueued_ts_ms = fs::metadata(exec_request_path(data_dir, &req.id))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64);
    lifecycle.event(
        data_dir,
        "picked_up",
        json!({
            "enqueued_ts_ms": request_enqueued_ts_ms,
            "queue_wait_ms": request_enqueued_ts_ms.map(|t| utc_now_ms().saturating_sub(t)),
            "program": req.program,
            "stop_present": ctl.stop_present(),
            "stop_filed_ts_ms": ctl.stop_filed_ts_ms(),
        }),
    );
    let stale_stop = consume_stale_stop(&ctl, request_enqueued_ts_ms);
    lifecycle.event(
        data_dir,
        "stale_stop_decision",
        json!({
            "cleared": stale_stop,
            "stop_present_after": ctl.stop_present(),
            "stop_filed_ts_ms": ctl.stop_filed_ts_ms(),
        }),
    );
    // Council 35 cond. 1: publish the running command's kind so the
    // worker loop consults the same TTL exemption as the monitor loop.
    let _ = write_json_file(
        &data_dir.join(bimo_hand::control::CURRENT_COMMAND_FILE),
        &json!({"id": req.id, "kind": req.kind, "started_ts": utc_now_secs()}),
    );
    // Council 164 condition 1: production persistence-diff detector.
    // Snapshot tasks/services/Run/Startup before the command, diff
    // after; new persistence (installer-child delegation preflight
    // never saw) becomes escape debt blocking further mutating work.
    // Snapshot failure records persistence-unverified debt, never a
    // silent assume-clean. Windows-only surface; elsewhere no-op.
    // Cycle 374: measure the capture cost itself. Run 25 left 8.2 /
    // 8.12 / 8.13 never-started while long-wait proofs ran — the
    // hypothesis is before+after capture time exceeding the 30 s
    // started-wait. Measurement only: no threshold changes here.
    // Council 174 condition 1 (cycle 375): profiled parallel
    // capture + chained reuse. A fresh previous after-snapshot
    // serves as this before-snapshot (age recorded, reuse
    // named in the sidecar); otherwise capture fresh.
    #[cfg(windows)]
    let (persistence_before, capture_before_ms, capture_before_profile, capture_before_reused) = {
        let reuse = match capture_chain.take() {
            Some((taken_at, snap))
                if bimo_hand::brake::capture_chain_reusable(
                    taken_at.elapsed().as_millis() as u64,
                ) =>
            {
                Some((snap, taken_at.elapsed().as_millis() as u64))
            }
            _ => None,
        };
        match reuse {
            Some((snap, age_ms)) => (Ok(snap), 0u64, None, Some(age_ms)),
            None => {
                let started = Instant::now();
                match bimo_hand::brake::capture_persistence_snapshot_profiled() {
                    Ok((snap, profile)) => (
                        Ok(snap),
                        started.elapsed().as_millis() as u64,
                        Some(profile),
                        None,
                    ),
                    Err(e) => (Err(e), started.elapsed().as_millis() as u64, None, None),
                }
            }
        }
    };
    #[cfg(windows)]
    lifecycle.event(
        data_dir,
        "capture_before",
        json!({
            "ms": capture_before_ms,
            "reused_age_ms": capture_before_reused,
            "error": persistence_before.as_ref().err().map(|e| e.to_string()),
        }),
    );
    #[cfg(not(windows))]
    lifecycle.event(data_dir, "capture_before", json!({"skipped": "not-windows"}));
    // Council 174 condition 2 (cycle 375): urgent-stop bypass.
    // A stop filed after this request was enqueued -- while it
    // queued or sat in capture_before -- refuses the launch
    // here instead of waiting behind captures and launching
    // anyway. TTL stops for exempt kinds keep the council-35
    // monitor-loop consumption. The worker already armed
    // hand.stopped in its own process (250 ms poll, independent
    // of captures); latency is recorded there and copied here.
    let stop_bypass_reason: Option<String> = if ctl.stop_present()
        && !bimo_hand::control::stop_is_stale_for_request(
            ctl.stop_filed_ts_ms(),
            request_enqueued_ts_ms,
        ) {
        let reason = ctl.stop_reason_resolved();
        if reason == "ttl" && bimo_hand::update::ttl_kill_exempt(&req.kind) {
            None
        } else {
            Some(reason)
        }
    } else {
        None
    };
    lifecycle.event(
        data_dir,
        "stop_bypass_decision",
        json!({
            "bypass": stop_bypass_reason.is_some(),
            "stop_present": ctl.stop_present(),
            "stop_filed_ts_ms": ctl.stop_filed_ts_ms(),
            "enqueued_ts_ms": request_enqueued_ts_ms,
        }),
    );
    if let Some(reason) = &stop_bypass_reason {
        lifecycle.event(data_dir, "stop_bypass", json!({"reason": reason}));
    }
    let result = if let Some(reason) = &stop_bypass_reason {
        let already_applied = ctl
            .stopped_info()
            .and_then(|v| v.get("reason").and_then(|r| r.as_str()).map(|r| r == reason))
            .unwrap_or(false);
        if !already_applied {
            let _ = ctl.apply_stop(reason);
        }
        let stopped = ctl.stopped_info();
        let _ = write_json_file(
            &exec_result_path(data_dir, &req.id),
            &json!({
                "id": req.id,
                "status": "stopped",
                "error": "stop_filed_before_launch",
                "stop_reason": reason,
                "stop_latency_ms": stopped.as_ref().and_then(|v| v.get("stop_latency_ms").cloned()),
                "supervisor_elevated": supervisor_elevated,
                "stale_stop_cleared": stale_stop,
            }),
        );
        true
    } else {
        handle_request_inner(
            job,
            data_dir,
            req,
            supervisor_elevated,
            stale_stop.as_deref(),
            &mut lifecycle,
        )
    };
    // Council 176 condition 1: name the result the inner path
    // actually wrote (status + error), whatever it was.
    let observed = read_json_file(&exec_result_path(data_dir, &req.id));
    lifecycle.event(
        data_dir,
        "result_observed",
        json!({
            "present": observed.is_some(),
            "status": observed.as_ref().and_then(|v| v.get("status").cloned()),
            "error": observed.as_ref().and_then(|v| v.get("error").cloned()),
            "stop_expected": result,
        }),
    );
    #[cfg(not(windows))]
    let _ = capture_chain;
    #[cfg(windows)]
    {
        let capture_after_started = Instant::now();
        let (persistence_after, capture_after_profile) =
            match bimo_hand::brake::capture_persistence_snapshot_profiled() {
                Ok((snap, profile)) => (Ok(snap), Some(profile)),
                Err(e) => (Err(e), None),
            };
        let capture_after_ms = capture_after_started.elapsed().as_millis() as u64;
        lifecycle.event(
            data_dir,
            "capture_after",
            json!({
                "ms": capture_after_ms,
                "error": persistence_after.as_ref().err().map(|e| e.to_string()),
            }),
        );
        // Chain: a successful after-snapshot is the next
        // request's before-snapshot while fresh (M1).
        if let Ok(snap) = &persistence_after {
            *capture_chain = Some((Instant::now(), snap.clone()));
        }
        let scan = match (persistence_before, persistence_after) {
            (Ok(before), Ok(after)) => {
                bimo_hand::brake::scan_and_record_escapes(data_dir, &req.id, &before, &after)
            }
            (Err(e), _) | (_, Err(e)) => bimo_hand::brake::record_escape_debt_named(
                data_dir,
                &format!("esc-{}-unverified", req.id),
                "persistence-unverified",
                &format!("persistence snapshot failed around command {}: {}", req.id, e),
                "re-run the persistence scan and confirm no new task/service/Run/Startup entry",
                "",
            )
            .map(|_| vec![format!("esc-{}-unverified", req.id)]),
        };
        lifecycle.event(
            data_dir,
            "persistence_scan",
            json!({
                "error": scan.as_ref().err().map(|e| e.to_string()),
                // Run 29: name the recorded incidents in the
                // lifecycle itself — a debt that poisons later
                // proofs must identify its finding, not just id.
                "recorded_incident_ids": scan.as_ref().ok().cloned(),
                "incidents": scan.as_ref().ok().map(|ids| {
                    ids.iter().filter_map(|id| {
                        bimo_hand::read_json_file(
                            &data_dir.join(format!("hand.escape-{}.json", id)),
                        )
                    }).collect::<Vec<_>>()
                }),
            }),
        );
        if let Err(e) = scan {
            // Council 166 condition 4: recording failure blocks
            // mutating work via the latch file; if even the latch
            // cannot be written, an in-memory latch refuses every
            // further request this supervisor lifetime. Never
            // eprintln-only fail-open.
            eprintln!("supervisor: escape-debt recording failed for {}: {}", req.id, e);
            if let Err(e2) = bimo_hand::brake::record_recording_failure(data_dir, &e) {
                eprintln!("supervisor: recording latch failed too: {}", e2);
                RECORDING_LATCH.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        // Cycle 374: publish capture timing — merged into the result
        // JSON and as an authoritative sidecar (a polling reader can
        // read the result before this merge lands).
        let capture_timing = json!({
            "id": req.id,
            "capture_before_ms": capture_before_ms,
            "capture_after_ms": capture_after_ms,
            "capture_before_reused_age_ms": capture_before_reused,
            "capture_before_profile": capture_before_profile.as_ref().map(|p| p.to_json()),
            "capture_after_profile": capture_after_profile.as_ref().map(|p| p.to_json()),
            "capture_budget_ms": bimo_hand::brake::CAPTURE_BUDGET_MS,
            "capture_over_budget": capture_before_ms > bimo_hand::brake::CAPTURE_BUDGET_MS
                || capture_after_ms > bimo_hand::brake::CAPTURE_BUDGET_MS,
        });
        let _ = write_json_file(&exec_capture_timing_path(data_dir, &req.id), &capture_timing);
        if let Some(mut v) = read_json_file(&exec_result_path(data_dir, &req.id)) {
            if let Some(obj) = v.as_object_mut() {
                obj.insert("capture_before_ms".to_string(), json!(capture_before_ms));
                obj.insert("capture_after_ms".to_string(), json!(capture_after_ms));
                obj.insert(
                    "capture_over_budget".to_string(),
                    capture_timing["capture_over_budget"].clone(),
                );
                let _ = write_json_file(&exec_result_path(data_dir, &req.id), &v);
            }
        }
    }
    let terminal = if never_started_reason(&lifecycle.events).is_none() {
        "started"
    } else {
        "never-started"
    };
    if let Err(e) = lifecycle.flush(data_dir, Some(terminal)) {
        // Council 178 condition 2: terminal diagnostics failed
        // or timed out — named, bounded, result already safe.
        eprintln!("supervisor: {} for {}", e, req.id);
    }
    let _ = fs::remove_file(data_dir.join(bimo_hand::control::CURRENT_COMMAND_FILE));
    result
}

fn handle_request_inner(
    job: &sup::Job,
    data_dir: &Path,
    req: &ExecRequest,
    supervisor_elevated: bool,
    stale_stop: Option<&str>,
    lifecycle: &mut Lifecycle,
) -> bool {
    let ctl = HandControl::new(data_dir, 30);
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("bimo-hand-supervisor.exe"));
    let (program, args): (String, Vec<String>) = match req.kind.as_str() {
        "transfer" => (
            exe.to_string_lossy().to_string(),
            vec![
                "--slow-copy".to_string(),
                req.args.first().cloned().unwrap_or_default(),
                req.args.get(1).cloned().unwrap_or_default(),
                "--data-dir".to_string(),
                data_dir.to_string_lossy().to_string(),
            ],
        ),
        "probe-grandchild" => (
            exe.to_string_lossy().to_string(),
            vec![
                "--probe-grandchild".to_string(),
                req.grandchild_out.clone().unwrap_or_default(),
                "--data-dir".to_string(),
                data_dir.to_string_lossy().to_string(),
            ],
        ),
        // Council 176 condition 2 (cycle 376): deterministic
        // busy-queue blocker; args[0] is the gate file path.
        "gate-wait" => (
            exe.to_string_lossy().to_string(),
            vec![
                "--gate-wait".to_string(),
                req.args.first().cloned().unwrap_or_default(),
                "--data-dir".to_string(),
                data_dir.to_string_lossy().to_string(),
            ],
        ),
        _ => (req.program.clone(), req.args.clone()),
    };
    let started_at = Instant::now();
    // Council 34 cond. 3 (c80): the TTL exemption (`ttl_kill_exempt`)
    // is consulted only in the generic monitor loop below — this
    // dispatch guarantees MSI requests are kind "install" (never
    // exempt), so no check is needed in `handle_msi_request`.
    if req.kind == "install" && req.installer_kind.as_deref() == Some("msi") {
        // Council 162 conditions 1+4: the in-process MSI path gets
        // the same brake check as a launch (preflight + blocks).
        if let Err(e) = bimo_hand::brake::BrakeContext::supervised_exec(data_dir)
            .permit(&program, &args)
        {
            // Council 178 condition 1: refusal reason visible
            // and actionable in lifecycle + measured result.
            let user_action = bimo_hand::brake::refusal_user_action(&e);
            lifecycle.event(
                data_dir,
                "permit",
                json!({"program": program, "path": "msi", "error": e, "user_action": user_action}),
            );
            let _ = write_json_file(
                &exec_result_path(data_dir, &req.id),
                &json!({"status": "failed", "error": e, "never_started_reason": format!("permit_refused:{}", e), "user_action": user_action, "supervisor_elevated": supervisor_elevated, "stale_stop_cleared": stale_stop}),
            );
            return false;
        }
        lifecycle.event(
            data_dir,
            "permit",
            json!({"program": program, "path": "msi", "error": Value::Null}),
        );
        // The MSI path launches msiexec in-process; the started
        // marker for lifecycle purposes is the dispatch itself.
        lifecycle.event(data_dir, "started", json!({"path": "msi"}));
        return handle_msi_request(req, &ctl, data_dir, started_at, stale_stop);
    }
    // Council 162 conditions 1+4: the supervisor re-runs the brake
    // checks at launch (delegation preflight + blocks) through the
    // typed permit — a request file alone never launches anything.
    let permit = match bimo_hand::brake::BrakeContext::supervised_exec(data_dir)
        .permit(&program, &args)
    {
        Ok(p) => {
            lifecycle.event(
                data_dir,
                "permit",
                json!({"program": program, "error": Value::Null}),
            );
            p
        }
        Err(e) => {
            // Council 178 condition 1: refusal reason visible
            // and actionable in lifecycle + measured result —
            // never a silent never-start (run 27).
            let user_action = bimo_hand::brake::refusal_user_action(&e);
            lifecycle.event(
                data_dir,
                "permit",
                json!({"program": program, "error": e, "user_action": user_action}),
            );
            let _ = write_json_file(
                &exec_result_path(data_dir, &req.id),
                &json!({"status": "failed", "error": e, "never_started_reason": format!("permit_refused:{}", e), "user_action": user_action, "supervisor_elevated": supervisor_elevated, "stale_stop_cleared": stale_stop}),
            );
            return false;
        }
    };
    let launched = match sup::launch_in_job(job, permit, req.working_dir.as_deref()) {
        Ok(l) => {
            lifecycle.event(
                data_dir,
                "launch",
                json!({"pid": l.pid, "error": Value::Null}),
            );
            l
        }
        Err(e) => {
            lifecycle.event(data_dir, "launch", json!({"error": e}));
            let _ = write_json_file(
                &exec_result_path(data_dir, &req.id),
                &json!({"status": "failed", "error": e, "supervisor_elevated": supervisor_elevated, "stale_stop_cleared": stale_stop}),
            );
            return false;
        }
    };
    let pid = launched.pid;
    let installer_elevated = sup::is_process_elevated(pid);
    // Orphan identity, captured while the root is alive (8.2b): the
    // --slow-copy root exits ~40 ms after hand.stop, before the 100 ms poll.
    let root_exe_path = bimo_hand::win32::exe_path(pid).unwrap_or_default();
    let root_window_start = bimo_hand::win32::process_creation_time(pid).unwrap_or(SystemTime::UNIX_EPOCH);
    let _ = write_json_file(
        &exec_started_path(data_dir, &req.id),
        &json!({
            "pid": pid,
            "started_ts_ms": utc_now_ms(),
            "supervisor_elevated": supervisor_elevated,
            "installer_elevated": installer_elevated,
        }),
    );
    lifecycle.event(data_dir, "started", json!({"pid": pid}));
    let mut stop_initiated = false;
    // Council 34 cond. 3 (TTL dead letter, wired c80; hardened c81):
    // counts TTL stops this run survived because its kind is exempt.
    let mut ttl_stop_ignored = false;
    let mut ttl_stop_ignored_count: u32 = 0;
    // Council 35 cond. 3: consecutive failed `clear_stop` attempts
    // for the current stop; at TTL_CLEAR_MAX_RETRIES the stop is
    // armed instead of ignored.
    let mut ttl_clear_failures: u32 = 0;
    let mut ttl_stop_clear_failed = false;
    let mut grandchild_checked = false;
    loop {
        // Probe 8.5: once the grandchild pid file exists, verify the
        // grandchild is in the job, then stop the probe.
        if req.kind == "probe-grandchild" && !grandchild_checked {
            if let Some(out) = &req.grandchild_out {
                if let Ok(text) = fs::read_to_string(out) {
                    if let Ok(gpid) = text.trim().parse::<u32>() {
                        grandchild_checked = true;
                        let in_job = sup::is_process_in_job(gpid, job);
                        let count = sup::job_process_count(job);
                        let _ = job;
            let abort_outcome = kill::abort(
                kill::AbortTarget::Command {
                    root_pid: pid,
exe_path: root_exe_path.clone(),
                    window_start: root_window_start,
                    install_dir: None,
                    job_handle: Some(sup::job_raw_handle(job)),
                },
                kill::StopTrigger::HandStop,
            );
            let outcome = sup::StopOutcome {
                method: abort_outcome.status,
                stop_ms: abort_outcome.stop_ms,
                tree_dead: abort_outcome.tree_dead,
                remaining_pids: abort_outcome.remaining_pids,
                handles_released: abort_outcome.handles_released,
            };
                        let _ = write_json_file(
                            &exec_result_path(data_dir, &req.id),
                            &json!({
                                "status": "done",
                                "grandchild_pid": gpid,
                                "grandchild_in_job": in_job,
                                "job_process_count": count,
                                "job_process_limit": sup::MAX_JOB_PROCESSES,
                                "stop_ms": outcome.stop_ms,
                                "stop_method": outcome.method,
                                "tree_dead": outcome.tree_dead,
                                "supervisor_elevated": supervisor_elevated,
                                "installer_elevated": installer_elevated,
                                "stale_stop_cleared": stale_stop,
                                "duration_ms": started_at.elapsed().as_millis() as u64,
                            }),
                        );
                        return stop_expected_after_abort(&outcome.method);
                    }
                }
            }
        }
        if ctl.stop_present() {
            // (run-50 lesson) resolve via `stop_reason_resolved`:
            // the exemption is gated on the reason, and a stop file
            // unreadable (locked) used to default to a generic stop
            // — arming an exempt update instead of entering the TTL
            // branch. The fallback reads the last applied record.
            let reason = ctl.stop_reason_resolved();
            // Council 34 cond. 3 (TTL dead letter, wired c80; single
            // arming authority c81): a TTL stop never kills a running
            // `update` — this arming path consults
            // `update::ttl_kill_exempt(req.kind)` before arming. The
            // worker loop consults the same rule against the published
            // current-command kind, so it never writes `hand.stopped`
            // for an ignored stop; the removal below is defence in
            // depth for a stop the worker applied before the rule was
            // consulted. The spent TTL stop is consumed so it cannot
            // kill the next command, and the ignore is recorded in
            // the result JSON (`ttl_stop_ignored` + count). Any other
            // reason, or a non-exempt kind, arms the stop exactly as
            // before. Council 35 cond. 3: when the stop file cannot be
            // removed, retries are bounded — after TTL_CLEAR_MAX_RETRIES
            // the stop is armed instead of ignored, and the arming is
            // recorded (`ttl_stop_clear_failed`).
            if reason == "ttl" && bimo_hand::update::ttl_kill_exempt(&req.kind) {
                match consume_ignored_ttl_stop(&ctl, &mut ttl_clear_failures) {
                    IgnoredStopOutcome::Consumed => {
                        ttl_stop_ignored = true;
                        ttl_stop_ignored_count += 1;
                        let _ = ctl.clear_stopped_if_reason("ttl");
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    IgnoredStopOutcome::Retry => {
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    IgnoredStopOutcome::Arm => {
                        ttl_stop_clear_failed = true;
                    }
                }
            }
            stop_initiated = true;
            let _ = ctl.apply_stop(&reason);
            let install_dir = req.install_dir.as_deref().map(Path::new);
            let _ = job;
            let abort_outcome = kill::abort(
                kill::AbortTarget::Command {
                    root_pid: pid,
                    exe_path: root_exe_path.clone(),
                    window_start: root_window_start,
                    install_dir: install_dir.map(|d| d.to_string_lossy().to_string()),
                    job_handle: Some(sup::job_raw_handle(job)),
                },
                trigger_from_reason(&reason),
            );
            let abort_json = abort_outcome.to_json();
            let outcome = sup::StopOutcome {
                method: abort_outcome.status,
                stop_ms: abort_outcome.stop_ms,
                tree_dead: abort_outcome.tree_dead,
                remaining_pids: abort_outcome.remaining_pids,
                handles_released: abort_outcome.handles_released,
            };
            let mut partial_cleaned = false;
            if let Some(cleanup) = &req.cleanup_path {
                let p = Path::new(cleanup);
                if p.exists() {
                    let _ = fs::remove_file(p);
                    partial_cleaned = true;
                }
            }
            let _ = write_json_file(
                &exec_result_path(data_dir, &req.id),
                &json!({
                    "status": "stopped",
                    "stop_ms": outcome.stop_ms,
                    "stop_method": outcome.method,
                    "tree_dead": outcome.tree_dead,
                    "remaining_pids": outcome.remaining_pids,
                    "handles_released": outcome.handles_released,
                    "partial_cleaned": partial_cleaned,
                    "ttl_stop_clear_failed": ttl_stop_clear_failed,
                    "stale_stop_cleared": stale_stop,
"abort": abort_json,
                    "supervisor_elevated": supervisor_elevated,
                    "installer_elevated": installer_elevated,
                    "duration_ms": started_at.elapsed().as_millis() as u64,
                }),
            );
            return stop_expected_after_abort(&outcome.method);
        }
        if let Some(code) = sup::process_exit_code(pid) {
            let install_dir = req.install_dir.as_deref().map(Path::new);
            let handles_released = install_dir.map(bimo_hand::try_rename_dir).unwrap_or(true);
            let _ = write_json_file(
                &exec_result_path(data_dir, &req.id),
                &json!({
                    "status": if code == 0 { "done" } else { "failed" },
                    "exit_code": code,
                    "handles_released": handles_released,
                    // Council 34 cond. 3 (c80; hardened c81): true when
                    // a TTL stop was filed mid-run and ignored because
                    // this kind is exempt — the observable proof the
                    // arming path consulted `ttl_kill_exempt`. The
                    // count is the number of TTL stops ignored this
                    // run (council 35 cond. 1 wants a second stop in
                    // the same run proved too).
                    "ttl_stop_ignored": ttl_stop_ignored,
                    "ttl_stop_ignored_count": ttl_stop_ignored_count,
                    "stale_stop_cleared": stale_stop,
                    "supervisor_elevated": supervisor_elevated,
                    "installer_elevated": installer_elevated,
                    "duration_ms": started_at.elapsed().as_millis() as u64,
                }),
            );
            return false;
        }
        if data_dir.join("hand.supervisor-exit").exists() {
            return stop_initiated;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn test_dir() -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "bimo-hand-sup-test-{}-{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn abort_statuses_mark_worker_death_expected() {
        // Run-24 root: abort status words are not the legacy
        // "forced" method word; all three must mark the worker
        // death expected or the restart cap kills the supervisor.
        assert!(stop_expected_after_abort("stopped"));
        assert!(stop_expected_after_abort("failed"));
        assert!(stop_expected_after_abort("stop-unconfirmed"));
        assert!(!stop_expected_after_abort("done"));
        assert!(!stop_expected_after_abort(""));
    }

    #[test]
    fn never_started_reason_names_the_refusal() {
        // Council 176 condition 1: the run-27 shape — picked up,
        // captured, then the supervised-exec permit refuses the
        // shell stand-in. The chain must name it, not exclude.
        let events = vec![
            json!({"event": "picked_up", "detail": {}}),
            json!({"event": "capture_before", "detail": {"ms": 94}}),
            json!({"event": "permit", "detail": {"program": "cmd.exe", "error": "delegation_escape_refused:shell-interpreter"}}),
        ];
        assert_eq!(
            never_started_reason(&events).as_deref(),
            Some("permit_refused:delegation_escape_refused:shell-interpreter")
        );
        // Started clears the reason entirely.
        let mut started = events.clone();
        started.push(json!({"event": "started", "detail": {"pid": 1}}));
        assert_eq!(never_started_reason(&started), None);
        // Stop bypass and launch failure name themselves.
        assert_eq!(
            never_started_reason(&[json!({"event": "stop_bypass", "detail": {"reason": "urgent"}})])
                .as_deref(),
            Some("stop_filed_before_launch:urgent")
        );
        assert_eq!(
            never_started_reason(&[json!({"event": "launch", "detail": {"error": "access denied"}})])
                .as_deref(),
            Some("launch_failed:access denied")
        );
        // No terminal event is its own named state.
        assert_eq!(
            never_started_reason(&[json!({"event": "picked_up", "detail": {}})]).as_deref(),
            Some("no-terminal-event-recorded")
        );
    }

    #[test]
    fn lifecycle_blocked_storage_never_blocks_events_or_terminal() {
        // Council 178 condition 2 fault injection: a sink that
        // blocks forever (slow/full storage). Events must stay
        // non-blocking — the urgent-stop path files its events
        // through here — and the terminal flush must return a
        // named timeout inside its budget, never hang.
        let dir = test_dir();
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        std::thread::spawn(move || {
            lifecycle_writer_loop(rx, |_, _| {
                std::thread::sleep(Duration::from_secs(30));
                Ok(())
            })
        });
        let mut lc = Lifecycle::with_sender("fault-blocked", "install", tx);
        let started = Instant::now();
        for i in 0..200 {
            lc.event(&dir, "picked_up", json!({"i": i}));
        }
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "events blocked on storage: {:?}",
            started.elapsed()
        );
        assert!(
            lc.stats.dropped_snapshots.load(Ordering::SeqCst) > 0,
            "dropped snapshots must be counted, not silent"
        );
        let started = Instant::now();
        let err = lc.flush(&dir, Some("never-started")).unwrap_err();
        assert!(err.starts_with("lifecycle_terminal_flush_timeout"), "{}", err);
        assert!(
            started.elapsed() < LIFECYCLE_TERMINAL_WAIT + Duration::from_millis(500),
            "terminal flush over budget: {:?}",
            started.elapsed()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lifecycle_unwritable_storage_named_and_counted() {
        // Council 178 condition 2 fault injection: every write
        // fails (unwritable/full). Terminal reporting returns
        // the named failure promptly and the failure is counted
        // in the next snapshot instead of vanishing.
        let dir = test_dir();
        let (tx, rx) = std::sync::mpsc::sync_channel(LIFECYCLE_CHANNEL_CAP);
        std::thread::spawn(move || {
            lifecycle_writer_loop(rx, |_, _| Err("disk full".to_string()))
        });
        let mut lc = Lifecycle::with_sender("fault-unwritable", "install", tx);
        lc.event(&dir, "picked_up", json!({}));
        let err = lc.flush(&dir, Some("never-started")).unwrap_err();
        assert!(err.starts_with("lifecycle_terminal_write_failed"), "{}", err);
        assert!(err.contains("disk full"), "{}", err);
        assert_eq!(lc.stats.write_failures.load(Ordering::SeqCst), 1);
        let snap = lc.snapshot(Some("never-started"));
        assert_eq!(snap["lifecycle_write_failures"], 1);
        assert_eq!(snap["terminal"], "never-started");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ignored_ttl_stop_consumed_and_counter_reset() {
        let dir = test_dir();
        let ctl = HandControl::new(&dir, 2);
        ctl.write_stop("ttl").unwrap();
        let mut failures = 0u32;
        assert!(matches!(
            consume_ignored_ttl_stop(&ctl, &mut failures),
            IgnoredStopOutcome::Consumed
        ));
        assert_eq!(failures, 0);
        assert!(!ctl.stop_present());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ignored_ttl_stop_arms_after_bounded_retries() {
        let dir = test_dir();
        let ctl = HandControl::new(&dir, 2);
        // A directory in place of the stop file makes every
        // `clear_stop` fail (remove_file on a directory errors).
        fs::create_dir_all(dir.join("hand.stop")).unwrap();
        let mut failures = 0u32;
        assert!(matches!(
            consume_ignored_ttl_stop(&ctl, &mut failures),
            IgnoredStopOutcome::Retry
        ));
        assert_eq!(failures, 1);
        assert!(matches!(
            consume_ignored_ttl_stop(&ctl, &mut failures),
            IgnoredStopOutcome::Retry
        ));
        assert_eq!(failures, 2);
        assert!(matches!(
            consume_ignored_ttl_stop(&ctl, &mut failures),
            IgnoredStopOutcome::Arm
        ));
        assert_eq!(failures, TTL_CLEAR_MAX_RETRIES);
        // A later success resets the counter.
        fs::remove_dir_all(dir.join("hand.stop")).unwrap();
        ctl.write_stop("ttl").unwrap();
        assert!(matches!(
            consume_ignored_ttl_stop(&ctl, &mut failures),
            IgnoredStopOutcome::Consumed
        ));
        assert_eq!(failures, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_stop_consumed_with_matching_stopped_record() {
        let dir = test_dir();
        let ctl = HandControl::new(&dir, 2);
        ctl.write_stop("ttl").unwrap();
        ctl.apply_stop("ttl").unwrap();
        // Filed before enqueue (enqueued = far future): stale.
        assert_eq!(consume_stale_stop(&ctl, Some(u64::MAX)).as_deref(), Some("ttl"));
        assert!(!ctl.stop_present());
        assert!(ctl.stopped_info().is_none());
        // Nothing present: None.
        assert_eq!(consume_stale_stop(&ctl, Some(u64::MAX)), None);
        // Council 174 condition 2: filed AFTER enqueue (urgent
        // while queued) is never consumed as stale.
        ctl.write_stop("urgent").unwrap();
        assert_eq!(consume_stale_stop(&ctl, Some(0)), None);
        assert!(ctl.stop_present());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_stop_not_claimed_when_clear_fails() {
        let dir = test_dir();
        let ctl = HandControl::new(&dir, 2);
        // A directory in place of the stop file makes `clear_stop`
        // fail — the stale stop must NOT be reported as consumed.
        ctl.write_stop("ttl").unwrap();
        fs::remove_file(dir.join("hand.stop")).unwrap();
        fs::create_dir_all(dir.join("hand.stop")).unwrap();
        ctl.apply_stop("ttl").unwrap();
        assert_eq!(consume_stale_stop(&ctl, Some(u64::MAX)), None);
        // Both files are left for the monitor loop.
        assert!(dir.join("hand.stop").exists());
        assert!(ctl.stopped_info().is_some());
        let _ = fs::remove_dir_all(&dir);
    }
}
