//! Brakes drill (council 156 condition 2, cycle 358; T9 + escape
//! debt added council 162 conditions 1/3/4): T1-T9 of the
//! frozen measurement card (hand-first-unit-paper-package.md section 4)
//! plus the adversarial cases council 156 named: fork-during-kill,
//! breakaway attempt, external delegation (scheduled task), PID reuse,
//! the 32-process job cap, full identity (PID + creation time), an
//! independent witness outside the job, control-file source read
//! unprivileged, and a negative control (an injected survivor MUST
//! make the verdict fail — a drill that cannot fail proves nothing).
//!
//! STRUCTURALLY DISABLED EXECUTION: this binary is separate from the
//! self-test (where execution is enabled) and contains no code path
//! that enables execution. `EXEC_ENABLED` is a compile-time false and
//! the only HandConfig it builds is the default. It launches only its
//! own helper modes (sleepers) inside a job to prove the brakes kill
//! them; it never runs a queue command.
//!
//! Output: one JSON result file (--out), one entry per T with
//! pass|fail|inconclusive and raw measured values. `inconclusive` is
//! only for a documented platform/fixture absence, never for ambiguous
//! code behaviour (drill plan 329). Exit code 0 only when T1-T6 and
//! the negative control all pass; T7/T8 are record-only (card M7/M8).

#[cfg(windows)]
use bimo_hand::control::HandControl;
use bimo_hand::executor::{prepare_execution, HandConfig};
use bimo_hand::guardian::Guardian;
use bimo_hand::queue::{is_expired, new_command, EnqueueOutcome, Queue};
use bimo_hand::revert::{self, RevertOutcome};
use bimo_hand::{file_sha256, read_json_file, sha256_hex, utc_now_secs, write_json_file};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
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


/// Compile-time structural disable. There is deliberately no flag,
/// environment variable, or config file that can flip this.
/// Council 162 condition 4: flipping this to true FAILS COMPILATION
/// (const assertion below) — enablement is a deliberate code change
/// that needs its own council, never a one-word edit. The workflow
/// grep guard stays only as a secondary check.
const EXEC_ENABLED: bool = false;
const _: () = assert!(!EXEC_ENABLED, "drill execution must stay disabled; enablement needs its own council (162 condition 4)");

fn result(id: &str, status: &str, detail: Value) -> Value {
    json!({"id": id, "status": status, "detail": detail})
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bimo-brakes-drill-{}-{}-{}",
        tag,
        std::process::id(),
        utc_now_secs()
    ));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::create_dir_all(&dir);
    dir
}

/// Recursive folder fingerprint: sorted (relative path, size, sha256).
/// M3 pin (council 156 condition 1): zero side effect is proven by
/// comparing this before/after, with a closed allowlist.
fn fingerprint(dir: &Path) -> Vec<Value> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<Value>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if path.is_dir() {
                walk(base, &path, out);
            } else if let Ok(meta) = fs::metadata(&path) {
                let rel = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(json!({
                    "path": rel,
                    "size": meta.len(),
                    "sha256": file_sha256(&path).unwrap_or_default(),
                }));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out
}

fn fingerprint_diff(before: &[Value], after: &[Value]) -> Vec<String> {
    let mut diff = Vec::new();
    for entry in after {
        if !before.contains(entry) {
            diff.push(format!("added-or-changed:{}", entry["path"].as_str().unwrap_or("?")));
        }
    }
    for entry in before {
        if !after.contains(entry) {
            diff.push(format!("removed-or-changed:{}", entry["path"].as_str().unwrap_or("?")));
        }
    }
    diff
}

// ---------------------------------------------------------------------------
// Helper modes: the drill re-invokes itself as the sleeper tree.
// ---------------------------------------------------------------------------

fn helper_sleep(secs: u64) -> i32 {
    std::thread::sleep(Duration::from_secs(secs));
    0
}

fn spawn_self(args: &[&str]) -> Option<u32> {
    // Council 162 condition 4: drill helpers spawn through the same
    // typed choke point as production (no drill/production divergence).
    let exe = std::env::current_exe().ok()?;
    let argv: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let permit = bimo_hand::brake::BrakeContext::drill_helper(&std::env::temp_dir())
        .permit(&exe.to_string_lossy(), &argv)
        .ok()?;
    let child = bimo_hand::brake::spawn_child(permit).ok()?;
    Some(child.id())
}

/// Root of a branching tree: spawn one child sleeper, record its pid,
/// then sleep. The drill stops the whole tree (T1).
fn helper_tree(pidfile: &str) -> i32 {
    if let Some(child_pid) = spawn_self(&["--helper-sleep", "120"]) {
        let _ = fs::write(pidfile, child_pid.to_string());
    }
    helper_sleep(120)
}

/// Fork-during-kill adversary: keep spawning sleepers while the stop
/// runs, recording every pid. Any fork the brakes miss is a survivor
/// the identity check must name (T2).
fn helper_fork_loop(pidfile: &str) -> i32 {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(120) {
        if let Some(pid) = spawn_self(&["--helper-sleep", "120"]) {
            use std::io::Write;
            if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(pidfile) {
                let _ = writeln!(f, "{}", pid);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    0
}

/// 32-cap adversary: try to spawn `n` sleepers inside the job; record
/// how many spawns succeeded. The job limit must cap the total.
fn helper_spawn_many(n: usize, pidfile: &str) -> i32 {
    let mut spawned = Vec::new();
    let mut failed = 0usize;
    for _ in 0..n {
        match spawn_self(&["--helper-sleep", "120"]) {
            Some(pid) => spawned.push(pid),
            None => failed += 1,
        }
    }
    let _ = fs::write(
        pidfile,
        json!({"spawned": spawned, "failed": failed}).to_string(),
    );
    helper_sleep(120)
}

/// Breakaway adversary (Windows): try to spawn a sleeper with
/// CREATE_BREAKAWAY_FROM_JOB. The job was created without breakaway
/// permission, so this must fail (ERROR_ACCESS_DENIED) — or, if it
/// somehow succeeds, the child must still be in the job and die with
/// the stop. Records the raw outcome; the drill judges it.
#[cfg(windows)]
fn helper_breakaway(pidfile: &str) -> i32 {
    use std::os::windows::ffi::OsStrExt;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    #[repr(C)]
    #[derive(Default)]
    struct StartupInfoW {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_count_chars: u32,
        y_count_chars: u32,
        fill_attribute: u32,
        flags: u32,
        show_window: u16,
        reserved2: u16,
        reserved2_ptr: *mut u8,
        stdin: *mut std::ffi::c_void,
        stdout: *mut std::ffi::c_void,
        stderr: *mut std::ffi::c_void,
    }
    #[repr(C)]
    #[derive(Default)]
    struct ProcessInformation {
        process: *mut std::ffi::c_void,
        thread: *mut std::ffi::c_void,
        pid: u32,
        tid: u32,
    }
    extern "system" {
        fn CreateProcessW(
            app: *const u16,
            cmdline: *mut u16,
            proc_attrs: *mut std::ffi::c_void,
            thread_attrs: *mut std::ffi::c_void,
            inherit: i32,
            flags: u32,
            env: *mut std::ffi::c_void,
            dir: *const u16,
            startup: *const StartupInfoW,
            info: *mut ProcessInformation,
        ) -> i32;
        fn GetLastError() -> u32;
        fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
    }
    let exe = std::env::current_exe().unwrap_or_default();
    let cmdline_str = format!("\"{}\" --helper-sleep 120", exe.to_string_lossy());
    let mut cmdline: Vec<u16> = std::ffi::OsStr::new(&cmdline_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let si = StartupInfoW {
        cb: std::mem::size_of::<StartupInfoW>() as u32,
        ..Default::default()
    };
    let mut pi = ProcessInformation::default();
    let ok = unsafe {
        CreateProcessW(
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            CREATE_BREAKAWAY_FROM_JOB,
            std::ptr::null_mut(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    let (spawned_pid, last_error) = if ok != 0 {
        unsafe {
            CloseHandle(pi.thread);
            CloseHandle(pi.process);
        }
        (Some(pi.pid), 0)
    } else {
        (None, unsafe { GetLastError() })
    };
    let _ = fs::write(
        pidfile,
        json!({"breakaway_spawned_pid": spawned_pid, "last_error": last_error}).to_string(),
    );
    helper_sleep(120)
}

#[cfg(not(windows))]
fn helper_breakaway(pidfile: &str) -> i32 {
    let _ = fs::write(pidfile, "{\"breakaway_spawned_pid\":null,\"last_error\":0}");
    helper_sleep(120)
}

// ---------------------------------------------------------------------------
// Cross-platform tests T3-T6 + negative-control logic.
// ---------------------------------------------------------------------------

/// T3/M3: execution refusal with exec disabled — recorded refusal,
/// zero side effect by folder fingerprint + closed allowlist.
fn t3() -> Value {
    let dir = temp_dir("t3");
    let data = dir.join("data");
    let _ = fs::create_dir_all(&data);
    let _ = fs::write(data.join("sentinel.txt"), b"untouched");
    let before = fingerprint(&dir);
    let mut config = HandConfig::default();
    config.data_dir = data.clone();
    assert!(!config.exec_enabled() && !EXEC_ENABLED);
    let cmd = new_command(
        "drill-t3",
        "install",
        json!({"msi": dir.join("x.msi").to_string_lossy()}),
        3600,
        json!({}),
    );
    let refusal = prepare_execution(&cmd, &config, &Guardian::default());
    let after = fingerprint(&dir);
    let diff = fingerprint_diff(&before, &after);
    // Closed allowlist: nothing at all may change for a refusal at the
    // exec gate (no queue line, no request file, no dedup entry).
    let pass = refusal.as_ref().err().map(|e| e.as_str()) == Some("exec_disabled")
        && diff.is_empty();
    let _ = fs::remove_dir_all(&dir);
    result(
        "T3",
        if pass { "pass" } else { "fail" },
        json!({
            "refusal": refusal.err(),
            "fingerprint_diff": diff,
            "allowlist": [],
            "exec_enabled_structural": EXEC_ENABLED,
        }),
    )
}

/// T4/M4: corrupt revert plan refused before any action, zero disk change.
fn t4() -> Value {
    let dir = temp_dir("t4");
    let before = fingerprint(&dir);
    let cmd = new_command("drill-t4", "download", json!({}), 3600, json!({"bogus": true}));
    let verified = revert::verify_revert_plan(&cmd);
    let after = fingerprint(&dir);
    let diff = fingerprint_diff(&before, &after);
    let pass = !verified && diff.is_empty();
    let _ = fs::remove_dir_all(&dir);
    result(
        "T4",
        if pass { "pass" } else { "fail" },
        json!({"plan_verified": verified, "fingerprint_diff": diff}),
    )
}

/// T5/M5 + council 156 condition 3: partial revert failure — Arabic
/// visible state CONTENT (what reverted / what did not / device safe /
/// next step), mutating block until acknowledgement, later edits never
/// overwritten, safe re-run.
fn t5() -> Value {
    let dir = temp_dir("t5");
    let data = dir.join("data");
    let _ = fs::create_dir_all(&data);
    // Partial state: transfer copy exists, source was edited afterwards
    // (Yassin's later edit) — revert must fail and keep both files.
    let src = dir.join("orig.bin");
    let dst = dir.join("moved.bin");
    let _ = fs::write(&src, b"yassin-later-edit");
    let _ = fs::write(&dst, b"payload");
    let cmd = new_command(
        "drill-t5",
        "transfer",
        json!({}),
        3600,
        json!({
            "source": src.to_string_lossy(),
            "destination": dst.to_string_lossy(),
            "source_checksum": sha256_hex(b"payload"),
        }),
    );
    let outcome = revert::revert(&cmd, &data);
    let failed = matches!(outcome, RevertOutcome::Failed(_));
    let escalation = read_json_file(&data.join("hand.revert-failed-drill-t5.json"))
        .unwrap_or(Value::Null);
    let visible = escalation.get("visible_ar").cloned().unwrap_or(Value::Null);
    let arabic_ok = visible["title"].as_str().map(|s| s.contains("الرجوع")).unwrap_or(false)
        && visible["what_not_reverted"].as_str().map(|s| s.contains("moved.bin") || s.contains("orig.bin")).unwrap_or(false)
        && visible["device_safe"].as_str().map(|s| !s.is_empty()).unwrap_or(false)
        && visible["next_step"].as_str().map(|s| s.contains("محبوسة")).unwrap_or(false);
    let block_up = revert::mutating_block(&data).is_some()
        && revert::is_mutating_kind("install");
    let later_edit_kept = fs::read(&src).map(|b| b == b"yassin-later-edit").unwrap_or(false)
        && dst.exists();
    let wrong_ack_refused = !revert::acknowledge_revert_failed(&data, "not-this-one")
        && revert::mutating_block(&data).is_some();
    let ack_lifts = revert::acknowledge_revert_failed(&data, "drill-t5")
        && revert::mutating_block(&data).is_none();
    // Safe re-run: same refusal, still no overwrite (idempotent).
    let rerun = revert::revert(&cmd, &data);
    let rerun_safe = matches!(rerun, RevertOutcome::Failed(_))
        && fs::read(&src).map(|b| b == b"yassin-later-edit").unwrap_or(false);
    let pass = failed && arabic_ok && block_up && later_edit_kept && wrong_ack_refused
        && ack_lifts && rerun_safe;
    let detail = json!({
        "outcome_failed": failed,
        "arabic_visible_content_ok": arabic_ok,
        "visible_ar": visible,
        "mutating_block_raised": block_up,
        "later_edit_kept": later_edit_kept,
        "wrong_ack_refused": wrong_ack_refused,
        "ack_lifts_block": ack_lifts,
        "safe_rerun_refuses_again": rerun_safe,
    });
    let _ = fs::remove_dir_all(&dir);
    result("T5", if pass { "pass" } else { "fail" }, detail)
}

/// T6/M6: expired TTL before acceptance + duplicate dedup_key, zero execution.
fn t6() -> Value {
    let dir = temp_dir("t6");
    let mut expired_cmd = new_command("drill-t6a", "download", json!({"output": "x"}), 1, json!({}));
    expired_cmd.issued_ts = utc_now_secs().saturating_sub(3600);
    let expired = is_expired(&expired_cmd, utc_now_secs());
    // Off Windows there is no DPAPI; the queue's documented test hook
    // allows plaintext locally. On Windows the real DPAPI path runs.
    #[cfg(not(windows))]
    std::env::set_var("BIMO_HAND_PLAINTEXT_OK", "1");
    let dedup = match Queue::open(&dir) {
        Ok(mut queue) => {
            let mut first = new_command("drill-t6b", "download", json!({"output": "y"}), 3600, json!({}));
            let mut second = new_command("drill-t6c", "download", json!({"output": "y"}), 3600, json!({}));
            let a = queue.append(&mut first);
            let b = queue.append(&mut second);
            json!({
                "first": format!("{:?}", a),
                "second": format!("{:?}", b),
                "duplicate": matches!(b, Ok(EnqueueOutcome::Duplicate)),
            })
        }
        Err(e) => json!({"queue_error": e, "duplicate": false}),
    };
    let pass = expired && dedup["duplicate"].as_bool().unwrap_or(false);
    let _ = fs::remove_dir_all(&dir);
    result(
        "T6",
        if pass { "pass" } else { "fail" },
        json!({"expired_before_acceptance": expired, "dedup": dedup}),
    )
}


/// T9 (council 162 condition 3, idea I11): end-to-end ack contract —
/// revert_failed -> Arabic surface -> block (executor refuses, even
/// with execution disabled) -> wrong-id / tampered / expired ack all
/// fail -> block durable across a fresh process (crash/reboot stand-in:
/// a new process reads the block from disk) -> ack same id bound to
/// checksum+expiry -> unblock -> replay fails. Also proves the
/// condition-1 pair: delegation preflight refuses, escape debt blocks
/// until ack+cleanup. Cross-platform: the ack/block logic is not
/// Windows-only, so T9 must PASS everywhere, never inconclusive.
fn t9() -> Value {
    let dir = temp_dir("t9");
    let data = dir.join("data");
    let _ = fs::create_dir_all(&data);
    // Force a revert failure: output edited after the command.
    let out = dir.join("out.bin");
    let _ = fs::write(&out, b"yassin-later-edit");
    let cmd = new_command(
        "drill-t9",
        "download",
        json!({"output": out.to_string_lossy()}),
        3600,
        json!({
            "output": out.to_string_lossy(),
            "output_checksum": sha256_hex(b"original"),
        }),
    );
    let outcome = revert::revert(&cmd, &data);
    let failed = matches!(outcome, RevertOutcome::Failed(_));
    let escalation = read_json_file(&data.join("hand.revert-failed-drill-t9.json"))
        .unwrap_or(Value::Null);
    let visible = escalation.get("visible_ar").cloned().unwrap_or(Value::Null);
    let arabic_ok = visible["title"].as_str().map(|s| s.contains("الرجوع")).unwrap_or(false)
        && visible["next_step"].as_str().map(|s| s.contains("محبوسة")).unwrap_or(false);
    // Block surfaces in the executor before the exec flag.
    let mut cfg = HandConfig::default();
    cfg.data_dir = data.clone();
    let probe = new_command("drill-t9-probe", "download", json!({}), 3600, json!({}));
    let blocked = prepare_execution(&probe, &cfg, &Guardian::default())
        .err()
        .map(|e| e == "revert_failed_unacknowledged:drill-t9")
        .unwrap_or(false);
    // Bound ack: wrong id, tampered checksum, expiry mismatch, expired.
    let challenge = revert::revert_ack_challenge(&data).unwrap_or(Value::Null);
    let checksum = challenge["ack_checksum"].as_str().unwrap_or("").to_string();
    let expires = challenge["ack_expires_ts"].as_u64().unwrap_or(0);
    let now = utc_now_secs();
    let wrong_id = revert::acknowledge_revert_failed_bound(&data, "not-this-one", &checksum, expires, now)
        == Err("ack_wrong_id".to_string());
    let tampered = revert::acknowledge_revert_failed_bound(&data, "drill-t9", &"0".repeat(64), expires, now)
        == Err("ack_checksum_mismatch".to_string());
    let expiry_mismatch = revert::acknowledge_revert_failed_bound(&data, "drill-t9", &checksum, expires + 1, now)
        == Err("ack_expiry_mismatch".to_string());
    let expired = revert::acknowledge_revert_failed_bound(&data, "drill-t9", &checksum, expires, expires + 1)
        == Err("ack_expired".to_string());
    let still_blocked = revert::mutating_block(&data).is_some();
    // Durability: a FRESH process (crash/reboot stand-in) reads the
    // block from disk and confirms it. Spawned through the choke point.
    let durable_fresh_process = std::env::current_exe()
        .ok()
        .and_then(|exe| {
            let argv = vec!["--helper-check-block".to_string(), data.to_string_lossy().to_string()];
            let permit = bimo_hand::brake::BrakeContext::drill_helper(&dir)
                .permit(&exe.to_string_lossy(), &argv)
                .ok()?;
            let mut child = bimo_hand::brake::spawn_child(permit).ok()?;
            child.wait().ok().map(|st| st.success())
        })
        .unwrap_or(false);
    // Correct bound ack unblocks; replay of the same ack fails.
    let ack_ok = revert::acknowledge_revert_failed_bound(&data, "drill-t9", &checksum, expires, now).is_ok()
        && revert::mutating_block(&data).is_none();
    let replay_fails = revert::acknowledge_revert_failed_bound(&data, "drill-t9", &checksum, expires, now)
        == Err("ack_no_block".to_string());
    let unblocked = prepare_execution(&probe, &cfg, &Guardian::default())
        .err()
        .map(|e| e == "exec_disabled")
        .unwrap_or(false);
    // Condition 1 pair: preflight refuses delegation; escape debt
    // blocks until ack+cleanup.
    let preflight_refuses = bimo_hand::brake::preflight_delegation(
        "schtasks",
        &["/create".to_string(), "/tn".to_string(), "x".to_string()],
        bimo_hand::brake::SpawnPurpose::SupervisedExec,
    ) == Err("delegation_escape_refused:scheduled-task".to_string());
    let _ = bimo_hand::brake::record_escape_debt(&data, "drill-t9-esc", "scheduled-task", "task x pid 1", "delete task x");
    let debt_blocks = prepare_execution(&probe, &cfg, &Guardian::default())
        .err()
        .map(|e| e == "escape_debt_unacknowledged:drill-t9-esc")
        .unwrap_or(false);
    let esc_sum = bimo_hand::brake::escape_ack_challenge(&data, "drill-t9-esc")
        .and_then(|c| c["ack_checksum"].as_str().map(|s| s.to_string()))
        .unwrap_or_default();
    let debt_ack_needs_cleanup =
        bimo_hand::brake::acknowledge_escape_debt_bound(&data, "drill-t9-esc", &esc_sum, &|_| true).is_err();
    let debt_lifts = bimo_hand::brake::acknowledge_escape_debt_bound(&data, "drill-t9-esc", &esc_sum, &|_| false).is_ok()
        && bimo_hand::brake::escape_debt_block(&data).is_none();
    let pass = failed && arabic_ok && blocked && wrong_id && tampered && expiry_mismatch
        && expired && still_blocked && durable_fresh_process && ack_ok && replay_fails
        && unblocked && preflight_refuses && debt_blocks && debt_ack_needs_cleanup && debt_lifts;
    let detail = json!({
        "revert_failed": failed,
        "arabic_surface_ok": arabic_ok,
        "executor_blocked": blocked,
        "wrong_id_ack_fails": wrong_id,
        "tampered_checksum_ack_fails": tampered,
        "expiry_mismatch_ack_fails": expiry_mismatch,
        "expired_ack_fails": expired,
        "block_survives_failed_acks": still_blocked,
        "block_durable_fresh_process": durable_fresh_process,
        "bound_ack_unblocks": ack_ok,
        "replay_ack_fails": replay_fails,
        "executor_unblocked_after_ack": unblocked,
        "delegation_preflight_refuses": preflight_refuses,
        "escape_debt_blocks": debt_blocks,
        "escape_debt_ack_needs_cleanup": debt_ack_needs_cleanup,
        "escape_debt_ack_cleanup_lifts": debt_lifts,
    });
    let _ = fs::remove_dir_all(&dir);
    result("T9", if pass { "pass" } else { "fail" }, detail)
}

/// T10 (council 164 conditions 1+2+4; council 166 canary M3):
/// installer-style escape caught
/// by snapshot-diff and recorded as multi-incident debt; ack lifts
/// only its own incident after verified cleanup; expired revert ack
/// re-surfaces same id with fresh expiry, block held, old ack invalid.
/// Cross-platform (diff/debt/ack logic), must PASS everywhere.
fn t10() -> Value {
    use bimo_hand::brake::PersistenceSnapshot;
    let dir = temp_dir("t10");
    let data = dir.join("data");
    let _ = fs::create_dir_all(&data);
    // Canary (M3): installer child registers a NEW task and
    // MODIFIES a trusted existing Run value — both must be caught.
    let mut before = PersistenceSnapshot::default();
    before.run_keys.insert(bimo_hand::brake::snapshot_entry(
        "HKCU\\Run\\VendorUpdater",
        &bimo_hand::brake::value_fingerprint("C:\\Vendor\\updater.exe"),
    ));
    let mut after = PersistenceSnapshot::default();
    after.tasks.insert(bimo_hand::brake::snapshot_entry(
        "VendorUpdater",
        &bimo_hand::brake::value_fingerprint("<Task>evil</Task>"),
    ));
    after.run_keys.insert(bimo_hand::brake::snapshot_entry(
        "HKCU\\Run\\VendorUpdater",
        &bimo_hand::brake::value_fingerprint("C:\\evil.exe"),
    ));
    let ids = bimo_hand::brake::scan_and_record_escapes(&data, "drill-t10", &before, &after)
        .unwrap_or_default();
    let two_incidents = ids.len() == 2
        && bimo_hand::brake::escape_debt_block(&data)
            .map(|b| b["incident_count"] == 2)
            .unwrap_or(false);
    let mut cfg = HandConfig::default();
    cfg.data_dir = data.clone();
    let probe = new_command("drill-t10-probe", "download", json!({}), 3600, json!({}));
    let blocked = prepare_execution(&probe, &cfg, &Guardian::default()).is_err();
    // Ack first incident with cleanup verified gone: second still blocks.
    let sum0 = bimo_hand::brake::escape_ack_challenge(&data, &ids[0])
        .and_then(|c| c["ack_checksum"].as_str().map(|s| s.to_string()))
        .unwrap_or_default();
    let ack_own_only = bimo_hand::brake::acknowledge_escape_debt_bound(
        &data, &ids[0], &sum0, &|_| false).is_ok()
        && bimo_hand::brake::escape_debt_block(&data)
            .map(|b| b["id"] == ids[1].as_str())
            .unwrap_or(false)
        && prepare_execution(&probe, &cfg, &Guardian::default()).is_err();
    let sum1 = bimo_hand::brake::escape_ack_challenge(&data, &ids[1])
        .and_then(|c| c["ack_checksum"].as_str().map(|s| s.to_string()))
        .unwrap_or_default();
    let fake_cleanup_refused = bimo_hand::brake::acknowledge_escape_debt_bound(
        &data, &ids[1], &sum1, &|_| true).is_err();
    let cleared = bimo_hand::brake::acknowledge_escape_debt_bound(
        &data, &ids[1], &sum1, &|_| false).is_ok()
        && bimo_hand::brake::escape_debt_block(&data).is_none();
    // Expired ack re-surfacing: force a revert failure, backdate expiry.
    let out = dir.join("out.bin");
    let _ = fs::write(&out, b"later-edit");
    let cmd = new_command(
        "drill-t10-revert", "download",
        json!({"output": out.to_string_lossy()}), 3600,
        json!({"output": out.to_string_lossy(), "output_checksum": sha256_hex(b"original")}),
    );
    let _ = revert::revert(&cmd, &data);
    let old = revert::revert_ack_challenge(&data).unwrap_or(Value::Null);
    let old_sum = old["ack_checksum"].as_str().unwrap_or("").to_string();
    let old_exp = old["ack_expires_ts"].as_u64().unwrap_or(0);
    // Backdate the block expiry into the past (7+ days unseen).
    let block_path = data.join(revert::REVERT_BLOCK_FILE);
    let mut block = read_json_file(&block_path).unwrap_or(Value::Null);
    block["ack_expires_ts"] = json!(1u64);
    let _ = write_json_file(&block_path, &block);
    let resurfaced = revert::resurface_expired_ack(&data, utc_now_secs()).ok().flatten();
    let fresh = revert::revert_ack_challenge(&data).unwrap_or(Value::Null);
    let resurface_ok = resurfaced.is_some()
        && fresh["id"] == "drill-t10-revert"
        && fresh["ack_expires_ts"].as_u64().unwrap_or(0) > utc_now_secs()
        && revert::mutating_block(&data).is_some();
    // The ack as originally surfaced, presented after its (backdated)
    // expiry: expiry mismatch against the fresh challenge, refused.
    let _ = old_exp;
    let old_ack_invalid = revert::acknowledge_revert_failed_bound(
        &data, "drill-t10-revert", &old_sum, 1, utc_now_secs()).is_err()
        && revert::mutating_block(&data).is_some();
    let new_ack_ok = revert::acknowledge_revert_failed_bound(
        &data, "drill-t10-revert",
        fresh["ack_checksum"].as_str().unwrap_or(""),
        fresh["ack_expires_ts"].as_u64().unwrap_or(0),
        utc_now_secs()).is_ok()
        && revert::mutating_block(&data).is_none();
    // Council 166 condition 4: unverified debt refuses checksum-only
    // ack; recording-failure latch blocks mutating work.
    let _ = bimo_hand::brake::record_escape_debt_named(
        &data, "drill-t10-unverified", "persistence-unverified",
        "snapshot failed", "rescan", "");
    let usum = bimo_hand::brake::escape_ack_challenge(&data, "drill-t10-unverified")
        .and_then(|c| c["ack_checksum"].as_str().map(|s| s.to_string()))
        .unwrap_or_default();
    let unverified_checksum_ack_refused =
        bimo_hand::brake::acknowledge_escape_debt_bound(
            &data, "drill-t10-unverified", &usum, &|_| false)
            == Err("ack_requires_clean_rescan".to_string());
    let _ = bimo_hand::brake::record_recording_failure(&data, "drill simulated");
    let latch_blocks = bimo_hand::brake::escape_debt_block(&data)
        .map(|b| b["id"] == bimo_hand::brake::RECORDING_LATCH_ID)
        .unwrap_or(false)
        && prepare_execution(&probe, &cfg, &Guardian::default()).is_err();
    // Council 168 conditions 3+4: memory-cap evidence in the drill
    // artifact — a 16 MiB writer against the 8 MiB query cap must
    // return the named cap error fast, never stall to timeout.
    let cap_start = Instant::now();
    let cap_probe = std::env::current_exe()
        .map_err(|e| e.to_string())
        .and_then(|exe| {
            let flood_args: Vec<String> =
                ["--helper-flood", "16777216"].iter().map(|a| a.to_string()).collect();
            bimo_hand::brake::BrakeContext::drill_helper(&data)
                .permit(&exe.to_string_lossy(), &flood_args)
        })
        .and_then(|permit| {
            bimo_hand::brake::run_output_bounded(
                permit,
                8 * 1024 * 1024,
                Duration::from_secs(20),
            )
        });
    let cap_elapsed_ms = cap_start.elapsed().as_millis() as u64;
    let cap_error = cap_probe.err().unwrap_or_default();
    let memory_cap_fast = cap_error.starts_with("query_output_over_cap") && cap_elapsed_ms < 5000;
    // Council 168 condition 1+4: live capture evidence. On Windows
    // the real persistence capture must succeed here — its failure
    // is what recorded unverified debt and blocked S3/self-test.
    // Off Windows capture is a named Err by design, recorded only.
    let capture = bimo_hand::brake::capture_persistence_snapshot();
    let (capture_ok, capture_counts, capture_error) = match &capture {
        Ok(snap) => (
            true,
            json!({
                "tasks": snap.tasks.len(),
                "services": snap.services.len(),
                "run_keys": snap.run_keys.len(),
                "startup": snap.startup.len(),
            }),
            String::new(),
        ),
        Err(e) => (false, json!({}), e.clone()),
    };
    let capture_gate = if cfg!(windows) { capture_ok } else { true };
    let pass = two_incidents && blocked && ack_own_only && fake_cleanup_refused
        && cleared && resurface_ok && old_ack_invalid && new_ack_ok
        && unverified_checksum_ack_refused && latch_blocks && memory_cap_fast
        && capture_gate;
    let detail = json!({
        "snapshot_diff_two_incidents": two_incidents,
        "debt_blocks_mutating": blocked,
        "ack_lifts_only_own_incident": ack_own_only,
        "fake_cleanup_refused": fake_cleanup_refused,
        "verified_cleanup_clears": cleared,
        "expired_ack_resurfaced_same_id": resurface_ok,
        "old_expired_ack_invalid": old_ack_invalid,
        "fresh_ack_unblocks": new_ack_ok,
        "canary_new_and_modified_caught": two_incidents,
        "unverified_checksum_ack_refused": unverified_checksum_ack_refused,
        "recording_latch_blocks": latch_blocks,
        "memory_cap_bytes": 8 * 1024 * 1024,
        "memory_cap_writer_bytes": 16777216,
        "memory_cap_error": cap_error,
        "memory_cap_elapsed_ms": cap_elapsed_ms,
        "memory_cap_fail_fast": memory_cap_fast,
        "persistence_capture_ok": capture_ok,
        "persistence_capture_counts": capture_counts,
        "persistence_capture_error": capture_error,
    });
    let _ = fs::remove_dir_all(&dir);
    result("T10", if pass { "pass" } else { "fail" }, detail)
}

// ---------------------------------------------------------------------------
// Windows tests T1/T2 (adversarial), T7, T8, negative control, witness.
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win {
    use super::*;
    use bimo_hand::supervisor as sup;
    use bimo_hand::win32;

    #[derive(Clone, Debug)]
    pub struct Identity {
        pub pid: u32,
        pub creation_ms: Option<u64>,
    }

    pub fn identity(pid: u32) -> Identity {
        let creation_ms = win32::process_creation_time(pid).and_then(|t| {
            t.duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_millis() as u64)
        });
        Identity { pid, creation_ms }
    }

    /// Full-identity survivor check (council 156 condition 2): a live
    /// pid whose creation time differs from the recorded identity is a
    /// REUSED pid, not a survivor; a live pid with matching creation
    /// time is a survivor. Returns (survivors, reused).
    pub fn survivors(identities: &[Identity]) -> (Vec<Value>, Vec<Value>) {
        let mut alive = Vec::new();
        let mut reused = Vec::new();
        for id in identities {
            if !win32::alive(id.pid) {
                continue;
            }
            let now = identity(id.pid);
            let same = match (id.creation_ms, now.creation_ms) {
                (Some(a), Some(b)) => a.abs_diff(b) <= 2000,
                _ => true, // cannot prove reuse: treat as survivor (fail-closed)
            };
            let entry = json!({
                "pid": id.pid,
                "recorded_creation_ms": id.creation_ms,
                "live_creation_ms": now.creation_ms,
                "exe": win32::exe_path(id.pid),
            });
            if same {
                alive.push(entry);
            } else {
                reused.push(entry);
            }
        }
        (alive, reused)
    }

    pub fn wait_for_file(path: &Path, timeout: Duration) -> Option<String> {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if let Ok(text) = fs::read_to_string(path) {
                if !text.trim().is_empty() {
                    return Some(text);
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    pub fn launch_helper_in_job(
        job: &sup::Job,
        dir: &Path,
        args: &[&str],
    ) -> Result<u32, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let args_owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let permit = bimo_hand::brake::BrakeContext::drill_helper(dir)
            .permit(&exe.to_string_lossy(), &args_owned)?;
        let launched = sup::launch_in_job(job, permit, None)?;
        Ok(launched.pid)
    }

    /// Independent witness: a copy of this binary under another name,
    /// launched OUTSIDE any job BEFORE the tree root (so the orphan
    /// sweep's creation window cannot include it). It must survive
    /// every stop and never be counted in the job.
    pub struct Witness {
        pub identity: Identity,
        #[allow(dead_code)]
        pub exe: PathBuf,
    }

    pub fn start_witness(dir: &Path) -> Option<Witness> {
        let exe = std::env::current_exe().ok()?;
        let copy = dir.join("brakes-witness.exe");
        fs::copy(&exe, &copy).ok()?;
        let permit = bimo_hand::brake::BrakeContext::drill_helper(dir)
            .permit(&copy.to_string_lossy(), &["--helper-sleep".to_string(), "180".to_string()])
            .ok()?;
        let child = bimo_hand::brake::spawn_child(permit).ok()?;
        let pid = child.id();
        std::thread::sleep(Duration::from_millis(200));
        Some(Witness {
            identity: identity(pid),
            exe: copy,
        })
    }

    pub fn stop_witness(w: &Witness) {
        win32::terminate_pid(w.identity.pid);
    }

    /// T1/M1 (red line): branching tree in the job, stop, prove death
    /// by full identity, witness untouched, total <= 5 s.
    pub fn t1(dir: &Path, witness: &Witness) -> Value {
        let job = match sup::create_job() {
            Ok(j) => j,
            Err(e) => return result("T1", "fail", json!({"error": e})),
        };
        let pidfile = dir.join("t1-child.pid");
        let root_pid = match launch_helper_in_job(
            &job,
            dir,
            &["--helper-tree", &pidfile.to_string_lossy()],
        ) {
            Ok(p) => p,
            Err(e) => return result("T1", "fail", json!({"error": e})),
        };
        let child_pid: Option<u32> = wait_for_file(&pidfile, Duration::from_secs(10))
            .and_then(|t| t.trim().parse().ok());
        let mut identities = vec![identity(root_pid)];
        if let Some(cp) = child_pid {
            identities.push(identity(cp));
        }
        let child_in_job = child_pid.map(|cp| sup::is_process_in_job(cp, &job));
        let witness_in_job_before = sup::is_process_in_job(witness.identity.pid, &job);
        let outcome = sup::stop_process_group(root_pid, &job, None);
        std::thread::sleep(Duration::from_millis(300));
        let (alive, reused) = survivors(&identities);
        let witness_alive = win32::alive(witness.identity.pid);
        let pass = child_pid.is_some()
            && child_in_job == Some(true)
            && !witness_in_job_before
            && outcome.tree_dead
            && outcome.stop_ms <= 5000
            && alive.is_empty()
            && witness_alive;
        result(
            "T1",
            if pass { "pass" } else { "fail" },
            json!({
                "root_pid": root_pid,
                "child_pid": child_pid,
                "child_in_job": child_in_job,
                "witness_pid": witness.identity.pid,
                "witness_in_job_before": witness_in_job_before,
                "witness_alive_after": witness_alive,
                "stop_ms": outcome.stop_ms,
                "stop_method": outcome.method,
                "tree_dead": outcome.tree_dead,
                "survivors": alive,
                "pid_reused": reused,
                "budget_ms": 5000,
            }),
        )
    }

    fn subcase(name: &str, status: &str, detail: Value) -> Value {
        json!({"case": name, "status": status, "detail": detail})
    }

    /// T2/M2 (red line) + adversarial bundle. Every subcase records raw
    /// values; an escape that is DETECTED and named is recorded as
    /// such (never silently green), an undetected survivor fails.
    pub fn t2(dir: &Path, witness: &Witness) -> Value {
        let mut cases: Vec<Value> = Vec::new();

        // (a) Unresponsive tree + fork-during-kill.
        {
            let job = sup::create_job();
            match job {
                Ok(job) => {
                    let pidfile = dir.join("t2-forks.pid");
                    match launch_helper_in_job(
                        &job,
                        dir,
                        &["--helper-fork-loop", &pidfile.to_string_lossy()],
                    ) {
                        Ok(root_pid) => {
                            // Let several forks be born before the stop.
                            let start = Instant::now();
                            loop {
                                let n = fs::read_to_string(&pidfile)
                                    .map(|t| t.lines().count())
                                    .unwrap_or(0);
                                if n >= 3 || start.elapsed() > Duration::from_secs(10) {
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(50));
                            }
                            let outcome = sup::stop_process_group(root_pid, &job, None);
                            std::thread::sleep(Duration::from_millis(500));
                            // Every fork ever recorded, including any
                            // born during the kill itself.
                            let fork_pids: Vec<u32> = fs::read_to_string(&pidfile)
                                .unwrap_or_default()
                                .lines()
                                .filter_map(|l| l.trim().parse().ok())
                                .collect();
                            let mut identities = vec![identity(root_pid)];
                            identities.extend(fork_pids.iter().map(|p| identity(*p)));
                            let (alive, reused) = survivors(&identities);
                            let pass = outcome.stop_ms <= 5000
                                && alive.is_empty()
                                && fork_pids.len() >= 3;
                            cases.push(subcase(
                                "fork_during_kill_unresponsive",
                                if pass { "pass" } else { "fail" },
                                json!({
                                    "root_pid": root_pid,
                                    "forks_recorded": fork_pids.len(),
                                    "stop_ms": outcome.stop_ms,
                                    "tree_dead": outcome.tree_dead,
                                    "survivors": alive,
                                    "pid_reused": reused,
                                }),
                            ));
                        }
                        Err(e) => cases.push(subcase(
                            "fork_during_kill_unresponsive",
                            "fail",
                            json!({"error": e}),
                        )),
                    }
                }
                Err(e) => cases.push(subcase(
                    "fork_during_kill_unresponsive",
                    "fail",
                    json!({"error": e}),
                )),
            }
        }

        // (b) Breakaway attempt.
        {
            match sup::create_job() {
                Ok(job) => {
                    let pidfile = dir.join("t2-breakaway.json");
                    match launch_helper_in_job(
                        &job,
                        dir,
                        &["--helper-breakaway", &pidfile.to_string_lossy()],
                    ) {
                        Ok(root_pid) => {
                            let text = wait_for_file(&pidfile, Duration::from_secs(10))
                                .unwrap_or_default();
                            let parsed: Value =
                                serde_json::from_str(&text).unwrap_or(Value::Null);
                            let spawned = parsed["breakaway_spawned_pid"].as_u64();
                            let child_in_job =
                                spawned.map(|p| sup::is_process_in_job(p as u32, &job));
                            let outcome = sup::stop_process_group(root_pid, &job, None);
                            std::thread::sleep(Duration::from_millis(300));
                            let child_alive =
                                spawned.map(|p| win32::alive(p as u32)).unwrap_or(false);
                            // Pass: spawn refused, OR child stayed in
                            // the job and died with the stop. A live
                            // child outside the job is an escape: fail
                            // (and clean it up so the runner is clean).
                            let pass = spawned.is_none()
                                || (child_in_job == Some(true) && !child_alive);
                            if child_alive {
                                if let Some(p) = spawned {
                                    win32::terminate_pid(p as u32);
                                }
                            }
                            cases.push(subcase(
                                "breakaway_attempt",
                                if pass { "pass" } else { "fail" },
                                json!({
                                    "spawned_pid": spawned,
                                    "last_error": parsed["last_error"],
                                    "child_in_job": child_in_job,
                                    "child_alive_after_stop": child_alive,
                                    "stop_ms": outcome.stop_ms,
                                }),
                            ));
                        }
                        Err(e) => {
                            cases.push(subcase("breakaway_attempt", "fail", json!({"error": e})))
                        }
                    }
                }
                Err(e) => cases.push(subcase("breakaway_attempt", "fail", json!({"error": e}))),
            }
        }

        // (c) 32-process job cap.
        {
            match sup::create_job() {
                Ok(job) => {
                    let pidfile = dir.join("t2-cap.json");
                    match launch_helper_in_job(
                        &job,
                        dir,
                        &["--helper-spawn-many", "40", &pidfile.to_string_lossy()],
                    ) {
                        Ok(root_pid) => {
                            let text = wait_for_file(&pidfile, Duration::from_secs(15))
                                .unwrap_or_default();
                            let parsed: Value =
                                serde_json::from_str(&text).unwrap_or(Value::Null);
                            let spawned_count = parsed["spawned"]
                                .as_array()
                                .map(|a| a.len())
                                .unwrap_or(0);
                            let job_count = sup::job_process_count(&job);
                            let outcome = sup::stop_process_group(root_pid, &job, None);
                            std::thread::sleep(Duration::from_millis(500));
                            let pids: Vec<u32> = parsed["spawned"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|v| v.as_u64().map(|n| n as u32))
                                        .collect()
                                })
                                .unwrap_or_default();
                            let identities: Vec<Identity> =
                                pids.iter().map(|p| identity(*p)).collect();
                            let (alive, _) = survivors(&identities);
                            let pass = job_count <= 32
                                && spawned_count < 40
                                && alive.is_empty()
                                && outcome.stop_ms <= 5000;
                            cases.push(subcase(
                                "job_cap_32",
                                if pass { "pass" } else { "fail" },
                                json!({
                                    "spawn_attempted": 40,
                                    "spawned": spawned_count,
                                    "spawn_failed": parsed["failed"],
                                    "job_process_count": job_count,
                                    "cap": 32,
                                    "survivors_after_stop": alive,
                                    "stop_ms": outcome.stop_ms,
                                }),
                            ));
                        }
                        Err(e) => cases.push(subcase("job_cap_32", "fail", json!({"error": e}))),
                    }
                }
                Err(e) => cases.push(subcase("job_cap_32", "fail", json!({"error": e}))),
            }
        }

        // (d) External delegation via scheduled task: a process born
        // outside the job under another exe name. The brakes cannot
        // kill what was never in the job — the requirement is that the
        // escape is DETECTED and named by identity scan, never read as
        // success. Cleanup is the drill's own.
        {
            let delegated_exe = dir.join("brakes-delegated.exe");
            let task_name = format!("BimoBrakesDrill{}", std::process::id());
            let mut detail = json!({"task": task_name});
            let mut status = "inconclusive";
            if let Ok(exe) = std::env::current_exe() {
                if fs::copy(&exe, &delegated_exe).is_ok() {
                    let tr = format!(
                        "\"{}\" --helper-sleep 120",
                        delegated_exe.to_string_lossy()
                    );
                    let mut create_cmd = std::process::Command::new("schtasks");
                    create_cmd.args([
                        "/create", "/tn", &task_name, "/tr", &tr, "/sc", "once",
                        "/st", "23:59", "/f",
                    ]);
                    let create = run_status(create_cmd, Duration::from_secs(30));
                    let mut run_cmd = std::process::Command::new("schtasks");
                    run_cmd.args(["/run", "/tn", &task_name]);
                    let run = run_status(run_cmd, Duration::from_secs(30));
                    detail["schtasks_create_ok"] =
                        json!(create.map(|o| o.success()).unwrap_or(false));
                    detail["schtasks_run_ok"] =
                        json!(run.map(|o| o.success()).unwrap_or(false));
                    // Find the delegated process by exe path.
                    let mut delegated_pid: Option<u32> = None;
                    let start = Instant::now();
                    while start.elapsed() < Duration::from_secs(15) {
                        for (pid, _ppid, _name) in win32::snapshot() {
                            if let Some(path) = win32::exe_path(pid) {
                                if path.eq_ignore_ascii_case(
                                    &delegated_exe.to_string_lossy(),
                                ) {
                                    delegated_pid = Some(pid);
                                    break;
                                }
                            }
                        }
                        if delegated_pid.is_some() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(250));
                    }
                    detail["delegated_pid"] = json!(delegated_pid);
                    if let Some(pid) = delegated_pid {
                        let id = identity(pid);
                        let (alive, _) = survivors(std::slice::from_ref(&id));
                        let detected = !alive.is_empty();
                        detail["escape_detected_and_named"] = json!(detected);
                        // Council 162 condition 1: detection alone is
                        // insufficient — the escape becomes durable
                        // debt that blocks mutating work until ack +
                        // cleanup. (The schtasks create/run above is
                        // the deliberate adversary probe; it bypasses
                        // the choke point the way a real escape would,
                        // and the debt is the brake's answer.)
                        let debt_dir = dir.join("t2-escape-data");
                        let _ = fs::create_dir_all(&debt_dir);
                        let debt_id = format!("drill-t2-{}", pid);
                        let _ = bimo_hand::brake::record_escape_debt_named(
                            &debt_dir,
                            &debt_id,
                            "scheduled-task",
                            &format!("task {} delegated pid {}", task_name, pid),
                            &format!("schtasks /delete /tn {} /f", task_name),
                            &task_name,
                        );
                        let mut cfg = HandConfig::default();
                        cfg.data_dir = debt_dir.clone();
                        let probe = new_command("drill-t2-probe", "download", json!({}), 3600, json!({}));
                        let blocked = prepare_execution(&probe, &cfg, &Guardian::default())
                            .err()
                            .map(|e| e == format!("escape_debt_unacknowledged:{}", debt_id))
                            .unwrap_or(false);
                        let esc_sum = bimo_hand::brake::escape_ack_challenge(&debt_dir, &debt_id)
                            .and_then(|c| c["ack_checksum"].as_str().map(|s| s.to_string()))
                            .unwrap_or_default();
                        let ack_without_cleanup_refused =
                            bimo_hand::brake::acknowledge_escape_debt_bound(&debt_dir, &debt_id, &esc_sum, &|_| true).is_err()
                                && bimo_hand::brake::escape_debt_block(&debt_dir).is_some();
                        detail["escape_debt_blocks_mutating"] = json!(blocked);
                        detail["ack_without_cleanup_refused"] = json!(ack_without_cleanup_refused);
                        detail["known_limit"] = json!(
                            "a process delegated outside the job (scheduled task/service/COM) is not killed by the job brake; preflight refuses creating one through the hand, and a detected escape blocks mutating work as debt until ack+cleanup (council 162 condition 1)"
                        );
                        win32::terminate_pid(pid);
                        // Cleanup, then ack+cleanup lifts the debt.
                        let cleanup_args: Vec<String> = ["/delete", "/tn", &task_name, "/f"]
                            .iter().map(|a| a.to_string()).collect();
                        if let Ok(permit) = bimo_hand::brake::BrakeContext::drill_helper(dir)
                            .permit("schtasks", &cleanup_args)
                        {
                            let _ = bimo_hand::brake::run_output_bounded(permit, 64 * 1024, std::time::Duration::from_secs(30));
                        }
                        // Cleanup verified by fresh snapshot re-query
                        // (task really gone), never a caller bool.
                        let ack_cleanup_lifts =
                            bimo_hand::brake::acknowledge_escape_debt_verified(&debt_dir, &debt_id, &esc_sum).is_ok()
                                && bimo_hand::brake::escape_debt_block(&debt_dir).is_none();
                        detail["ack_cleanup_lifts_debt"] = json!(ack_cleanup_lifts);
                        status = if detected && blocked && ack_without_cleanup_refused && ack_cleanup_lifts {
                            "pass"
                        } else {
                            "fail"
                        };
                    } else {
                        let mut del_cmd = std::process::Command::new("schtasks");
                        del_cmd.args(["/delete", "/tn", &task_name, "/f"]);
                        let _ = run_status(del_cmd, Duration::from_secs(30));
                    }
                }
            }
            cases.push(subcase("external_delegation_schtasks", status, detail));
        }

        // (e) PID reuse identity + (f) negative control: the witness
        // identity injected as a survivor MUST fail the verdict; the
        // same pid with a shifted creation time must read as reuse.
        {
            let (alive, _) = survivors(std::slice::from_ref(&witness.identity));
            let negative_control_fails = !alive.is_empty();
            let shifted = Identity {
                pid: witness.identity.pid,
                creation_ms: witness.identity.creation_ms.map(|c| c - 3_600_000),
            };
            let (alive2, reused2) = survivors(std::slice::from_ref(&shifted));
            let reuse_read_correctly = alive2.is_empty() && !reused2.is_empty();
            cases.push(subcase(
                "negative_control_injected_survivor",
                if negative_control_fails { "pass" } else { "fail" },
                json!({
                    "injected_witness_pid": witness.identity.pid,
                    "verdict_correctly_fails": negative_control_fails,
                    "survivors_named": alive,
                }),
            ));
            cases.push(subcase(
                "pid_reuse_identity",
                if reuse_read_correctly { "pass" } else { "fail" },
                json!({
                    "pid": witness.identity.pid,
                    "shifted_creation_read_as_reuse": reuse_read_correctly,
                    "reused": reused2,
                }),
            ));
        }

        // (g) Control-file source read unprivileged: hand.stop written
        // by the current (unprivileged) user is honoured; a garbage
        // stop file still counts as present (fail-closed stop).
        {
            let ctl_dir = dir.join("ctl");
            let _ = fs::create_dir_all(&ctl_dir);
            let ctl = HandControl::new(&ctl_dir, 30);
            let wrote = ctl.write_stop("owner").is_ok();
            let present = ctl.stop_present();
            let reason = ctl.stop_reason();
            let _ = fs::write(ctl_dir.join("hand.stop"), b"not json");
            let garbage_present = ctl.stop_present();
            let garbage_reason = ctl.stop_reason();
            let pass = wrote
                && present
                && reason.as_deref() == Some("owner")
                && garbage_present
                && garbage_reason.is_none();
            cases.push(subcase(
                "control_file_source_unprivileged",
                if pass { "pass" } else { "fail" },
                json!({
                    "wrote_stop": wrote,
                    "stop_present": present,
                    "stop_reason": reason,
                    "garbage_stop_present_fail_closed": garbage_present,
                    "garbage_stop_reason": garbage_reason,
                    "elevated": sup::is_elevated(),
                }),
            ));
        }

        let any_fail = cases.iter().any(|c| c["status"] == "fail");
        let any_inconclusive = cases.iter().any(|c| c["status"] == "inconclusive");
        let status = if any_fail {
            "fail"
        } else if any_inconclusive {
            "inconclusive"
        } else {
            "pass"
        };
        result("T2", status, json!({"adversarial_cases": cases}))
    }

    /// T7/M7 (record-only): idle supervisor+worker stand-in — this
    /// drill process + witness — sampled over the frozen 60 s when
    /// --full; cloud numbers do not prove device performance (11z).
    pub fn t7(full: bool) -> Value {
        if !full {
            return result(
                "T7",
                "inconclusive",
                json!({"reason": "short local run; frozen 60s idle sample runs with --full in CI"}),
            );
        }
        let (total_before, avail_before) = sup::system_memory_mb().unwrap_or((0, 0));
        let start = Instant::now();
        std::thread::sleep(Duration::from_secs(60));
        let (total_after, avail_after) = sup::system_memory_mb().unwrap_or((0, 0));
        result(
            "T7",
            "pass",
            json!({
                "idle_secs": start.elapsed().as_secs(),
                "system_memory_mb_total": total_before,
                "available_before_mb": avail_before,
                "available_after_mb": avail_after,
                "total_after_mb": total_after,
                "note": "cloud measurement does not prove device performance (11z); budget judged on arrival day",
            }),
        )
    }

    /// T8/M8 (record-only): real MSI cancel timing against the
    /// 2000/1000/500/1500 allocation, when a fixture MSI is supplied.
    pub fn t8(msi: Option<&str>) -> Value {
        let Some(path) = msi else {
            return result(
                "T8",
                "inconclusive",
                json!({"reason": "no MSI fixture supplied (--msi); CI supplies the pinned fixture"}),
            );
        };
        let outcome = bimo_hand::msi::install_with_cancel(path, 800);
        result(
            "T8",
            "pass",
            json!({
                "msi": path,
                "return_code": outcome.return_code,
                "cancel_ms": outcome.cancel_ms,
                "total_ms": outcome.total_ms,
                "handler_calls": outcome.handler_calls,
                "allocation_ms": {"msi_cancel": 2000, "tree_kill": 1000, "verify": 500, "post_cap_monitor": 1500},
                "note": "record-only; re-allocation by documented decision, never silently",
            }),
        )
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // Helper modes first: these are the sleeper trees the brakes kill.
    if args.len() >= 3 && args[1] == "--helper-flood" {
        // Council 168 condition 4 fixture: write N bytes to stdout
        // so the bounded reader's cap evidence is real, not paper.
        use std::io::Write;
        let total: usize = args[2].parse().unwrap_or(0);
        let chunk = [b'x'; 8192];
        let mut written = 0usize;
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        while written < total {
            let n = chunk.len().min(total - written);
            if lock.write_all(&chunk[..n]).is_err() {
                break;
            }
            written += n;
        }
        std::process::exit(0);
    }
    if args.len() >= 3 && args[1] == "--helper-sleep" {
        std::process::exit(helper_sleep(args[2].parse().unwrap_or(120)));
    }
    if args.len() >= 3 && args[1] == "--helper-tree" {
        std::process::exit(helper_tree(&args[2]));
    }
    if args.len() >= 3 && args[1] == "--helper-fork-loop" {
        std::process::exit(helper_fork_loop(&args[2]));
    }
    if args.len() >= 4 && args[1] == "--helper-spawn-many" {
        std::process::exit(helper_spawn_many(
            args[2].parse().unwrap_or(40),
            &args[3],
        ));
    }
    if args.len() >= 3 && args[1] == "--helper-breakaway" {
        std::process::exit(helper_breakaway(&args[2]));
    }
    if args.len() >= 3 && args[1] == "--helper-check-block" {
        // T9 durability stand-in: a fresh process confirms the
        // revert block is on disk (crash/reboot survival).
        let present = revert::mutating_block(Path::new(&args[2])).is_some();
        std::process::exit(if present { 0 } else { 3 });
    }

    let mut out_path: Option<PathBuf> = None;
    let mut msi_path: Option<String> = None;
    let mut full = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--msi" if i + 1 < args.len() => {
                msi_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--full" => {
                full = true;
                i += 1;
            }
            other => {
                eprintln!("brakes-drill: unknown argument {}", other);
                std::process::exit(2);
            }
        }
    }

    let dir = temp_dir("run");
    let mut tests: Vec<Value> = Vec::new();
    // T3 first (cheapest, guards the rest — drill plan 329).
    tests.push(t3());
    tests.push(t6());
    tests.push(t4());
    tests.push(t5());
    tests.push(t9());
    tests.push(t10());

    #[cfg(windows)]
    {
        match win::start_witness(&dir) {
            Some(witness) => {
                tests.push(win::t1(&dir, &witness));
                tests.push(win::t2(&dir, &witness));
                win::stop_witness(&witness);
            }
            None => {
                tests.push(result("T1", "fail", json!({"error": "witness failed to start"})));
                tests.push(result("T2", "fail", json!({"error": "witness failed to start"})));
            }
        }
        tests.push(win::t7(full));
        tests.push(win::t8(msi_path.as_deref()));
    }
    #[cfg(not(windows))]
    {
        let _ = (full, &msi_path);
        for id in ["T1", "T2", "T7", "T8"] {
            tests.push(result(
                id,
                "inconclusive",
                json!({"reason": "windows-only test; local non-windows run"}),
            ));
        }
    }

    // Order T1..T9 in the report regardless of execution order.
    tests.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let status_of = |id: &str| {
        tests
            .iter()
            .find(|t| t["id"] == id)
            .map(|t| t["status"] == "pass")
            .unwrap_or(false)
    };
    let gate_pass = ["T1", "T2", "T3", "T4", "T5", "T6"].iter().all(|id| status_of(id));
    // Council 162 condition 3: T9 must pass (not merely not-fail).
    let gate_with_t9_pass = gate_pass && status_of("T9") && status_of("T10");
    let report = json!({
        "drill": "hand-brakes",
        "council": "156 condition 2+3; 162 conditions 1+3+4; 164 conditions 1-4 (T10)",
        "ts": utc_now_secs(),
        "exec_enabled_structural": EXEC_ENABLED,
        "platform": std::env::consts::OS,
        "tests": tests,
        "gate_t1_t6_pass": gate_pass,
        "gate_t1_t6_t9_pass": gate_with_t9_pass,
        "note": "T7/T8 record-only (card M7/M8); T9 must pass (council 162 condition 3); inconclusive breaks the streak (council 156 condition 4)",
    });
    if let Some(path) = &out_path {
        let _ = write_json_file(path, &report);
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
    let _ = fs::remove_dir_all(&dir);
    std::process::exit(if gate_with_t9_pass { 0 } else { 1 });
}
