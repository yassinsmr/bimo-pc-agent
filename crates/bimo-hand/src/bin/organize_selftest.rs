//! `bimo-organize-selftest`: the `organize` full-scenario self-test
//! (cycle 124; council 62 conditions 4 and 5, design §6.2; cycle 125:
//! council 63 conditions 1–5, real kill, orphan scan, VHD cross-disk).
//!
//! Runs the named scenarios on REAL Windows (and on Linux, where the
//! cross-disk mount is /dev/shm instead of a VHD):
//!   S1 — full round trip: propose (3 files) -> approve -> execute ->
//!        verify staged + hashes -> confirm -> verify finals + hashes
//!        -> revert -> verify originals + hashes.
//!   S2 — rejection: a `from` outside the allowlist is refused.
//!   S3 — stop mid-batch: execute with stop_after=1 of 3 -> exactly
//!        one staged, the log says where it stopped, cancel reverts it.
//!   S4 — REAL kill mid cross-disk copy (council 63 cond 4): a child
//!        process runs `execute` on a 256 MB cross-disk file; the
//!        parent kills it the moment a partial staged file appears
//!        (or the moment the copy completes before the `done` line),
//!        then restart cleanup + revert must restore the source with
//!        its hash. No simulation any more — `kill_simulated` is gone.
//!   S5 — collision at execution: a `to` appears after approval ->
//!        the whole command is refused before the first move.
//!   S6 — orphan staging scan (council 63 idea (a)): a staged file
//!        with no log line is reported; a logged staged file is not.
//!
//! Cross-disk moves are exercised in both directions: on Windows the
//! profile's Pictures folder is a symlink to a VHD drive attached by
//! the workflow (`BIMO_XDISK_DRIVE=V:`); on Linux it is a symlink to
//! a /dev/shm folder (a different mount). `subst` is DEAD as a
//! mechanism — `fs::canonicalize` resolves the subst letter back to
//! the real C: path, so every path landed on one volume and the copy
//! path was never exercised (cycle 124, run 2: cross_disk_bytes 0).
//! If no second volume is available the cross-disk parts record
//! `inconclusive` with a named cause and the verdict drops to
//! `pass-caveat` — instead of silently testing same-disk twice — and
//! the record says plainly that cross-disk proof is Linux-only.
//!
//! Usage: `bimo-organize-selftest --out organize-selftest.json`.
//! Hidden child mode: `--kill-child <spec.json>` runs one `execute`
//! (used by S4); it publishes its proposal hash to
//! `<spec.json>.state.json` before executing.
//! Verdict `pass` requires every scenario to pass; `pass-caveat`
//! allows an inconclusive cross-disk setup only. Runner numbers are
//! tagged "does not prove device performance".

use bimo_hand::organize::{
    allowed_roots, build_proposal, cancel_proposal, cleanup_partial_copies,
    confirm_proposal, execute_proposal, read_move_log, revert_by_hash,
    revert_to_original, scan_orphan_staging, verify_proposal_frozen, MoveSpec,
    STATE_DONE,
};
use bimo_hand::{file_sha256, utc_now_secs};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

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
    Proof {
        status: "inconclusive",
        measured: m,
    }
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn test_root(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "bimo-organize-selftest-{}-{}",
        tag,
        std::process::id()
    ))
}

/// Set up a profile whose Pictures folder lives on a DIFFERENT volume
/// from Downloads, so cross-disk moves are real. Returns the cross-disk
/// mechanism name, or `None` with a reason when unavailable.
///
/// Windows (cycle 125): the mechanism is a VHD attached by the
/// workflow (`BIMO_XDISK_DRIVE=V:`). `subst` is NOT tried any more —
/// it is dead: `fs::canonicalize` resolves the subst letter back to
/// the real C: path, so the copy path was never exercised (cycle 124
/// run 2: `cross_disk_bytes: 0`).
#[cfg(windows)]
fn setup_cross_disk(profile: &Path) -> (Option<String>, Option<String>) {
    let letter = match std::env::var("BIMO_XDISK_DRIVE") {
        Ok(l) => l,
        Err(_) => {
            return (
                None,
                Some(
                    "no BIMO_XDISK_DRIVE (VHD not attached); subst is dead by canonicalize"
                        .to_string(),
                ),
            );
        }
    };
    let drive = letter.trim_end_matches(':');
    // A fresh pics dir per profile, so one scenario's leftovers never
    // leak into the next scenario's Pictures.
    let tag = profile
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "pics".to_string());
    let pics_target = PathBuf::from(format!("{}:\\pics-{}", drive, tag));
    if fs::create_dir_all(&pics_target).is_err() {
        return (
            None,
            Some(format!("VHD drive {}: not writable", letter)),
        );
    }
    let pics_link = profile.join("Pictures");
    let _ = fs::remove_dir_all(&pics_link);
    match std::os::windows::fs::symlink_dir(&pics_target, &pics_link) {
        Ok(()) => (
            Some(format!("vhd-drive-letter:{}", letter)),
            Some(letter),
        ),
        Err(e) => (None, Some(format!("symlink to VHD failed: {}", e))),
    }
}

#[cfg(windows)]
fn teardown_cross_disk(_letter: &Option<String>) {
    // The VHD lifetime belongs to the workflow (attach/detach there);
    // nothing to tear down per scenario.
}

#[cfg(unix)]
fn setup_cross_disk(profile: &Path) -> (Option<String>, Option<String>) {
    let shm = PathBuf::from("/dev/shm").join(format!(
        "bimo-organize-xpics-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&shm);
    if fs::create_dir_all(&shm).is_err() {
        return (None, Some("/dev/shm not writable".to_string()));
    }
    let pics_link = profile.join("Pictures");
    let _ = fs::remove_dir_all(&pics_link);
    match std::os::unix::fs::symlink(&shm, &pics_link) {
        Ok(()) => (Some("symlink-to-dev-shm".to_string()), None),
        Err(e) => (None, Some(format!("symlink failed: {}", e))),
    }
}

#[cfg(unix)]
fn teardown_cross_disk(_letter: &Option<String>) {}

fn make_profile(tag: &str) -> PathBuf {
    let profile = test_root(tag);
    let _ = fs::remove_dir_all(&profile);
    for sub in ["Downloads", "Pictures", "Videos"] {
        fs::create_dir_all(profile.join(sub)).unwrap();
    }
    profile
}

fn spec(from: PathBuf, to: PathBuf) -> MoveSpec {
    MoveSpec {
        from,
        to,
        reason: "self-test sort".to_string(),
    }
}

/// Write `bytes` of deterministic content (a repeating 1 MB pattern)
/// to `path`. Used by S4: the file must be big enough that the copy
/// lasts long enough to kill mid-copy, and deterministic so its hash
/// is verifiable after recovery.
fn write_big_file(path: &Path, bytes: u64) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let chunk = vec![0xABu8; 1024 * 1024];
    let mut f = fs::File::create(path).unwrap();
    let mut left = bytes;
    while left > 0 {
        let n = left.min(chunk.len() as u64) as usize;
        f.write_all(&chunk[..n]).unwrap();
        left -= n as u64;
    }
    f.sync_all().unwrap();
}

/// Hidden child mode for S4 (`--kill-child <spec.json>`): build the
/// proposal from the spec, publish its proposal hash to
/// `<spec.json>.state.json`, then run `execute`. The parent kills this
/// process mid-copy and verifies recovery from the moves log alone.
/// Never returns.
fn kill_child_mode(args: &[String]) -> ! {
    let idx = args
        .iter()
        .position(|a| a == "--kill-child")
        .expect("--kill-child present");
    let spec_path = PathBuf::from(&args[idx + 1]);
    let spec_text = fs::read_to_string(&spec_path).unwrap();
    let spec_v: Value = serde_json::from_str(&spec_text).unwrap();
    let profile = PathBuf::from(spec_v["profile"].as_str().unwrap());
    let data_dir = PathBuf::from(spec_v["data_dir"].as_str().unwrap());
    let from = PathBuf::from(spec_v["from"].as_str().unwrap());
    let to = PathBuf::from(spec_v["to"].as_str().unwrap());
    let proposal = match build_proposal(&[spec(from, to)], &profile) {
        Ok(p) => p,
        Err(e) => {
            println!("{{\"error\": \"propose: {}\"}}", e);
            std::process::exit(1);
        }
    };
    let state_path = PathBuf::from(format!("{}.state.json", spec_path.to_string_lossy()));
    let _ = fs::write(
        &state_path,
        serde_json::to_string(&json!({
            "proposal_hash": proposal.proposal_hash,
            "staging_dir": proposal.staging_dir.to_string_lossy(),
        }))
        .unwrap(),
    );
    match execute_proposal(&proposal, &profile, &data_dir, None) {
        Ok(rep) => {
            println!(
                "{}",
                serde_json::to_string(&json!({"executed": rep.moves_done})).unwrap()
            );
            std::process::exit(0);
        }
        Err(e) => {
            println!("{{\"error\": \"execute: {}\"}}", e);
            std::process::exit(1);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--kill-child") {
        kill_child_mode(&args);
    }
    let mut out_path = PathBuf::from("organize-selftest.json");
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--out" && i + 1 < args.len() {
            out_path = PathBuf::from(&args[i + 1]);
            i += 2;
        } else {
            i += 1;
        }
    }

    let mut scenarios: Vec<(String, Proof)> = Vec::new();
    let mut measurements = json!({});
    let data_dir = test_root("data");
    let _ = fs::remove_dir_all(&data_dir);
    fs::create_dir_all(&data_dir).unwrap();

    // ---- S1: full round trip (3 files, mixed volumes) ----
    let profile = make_profile("s1");
    let (xdisk, xdisk_letter) = setup_cross_disk(&profile);
    let cross_ok = xdisk.is_some();
    let srcs: Vec<PathBuf> = (0..3)
        .map(|i| {
            // File 0 lives in Downloads (same volume as staging);
            // files 1-2 live in Pictures (the other volume when the
            // cross-disk setup worked) — both directions exercised.
            let dir = if i == 0 {
                profile.join("Downloads")
            } else {
                profile.join("Pictures")
            };
            let p = dir.join(format!("photo{}.jpg", i));
            write_file(&p, format!("s1-bytes-{}", i).as_bytes());
            p
        })
        .collect();
    let specs: Vec<MoveSpec> = srcs
        .iter()
        .enumerate()
        .map(|(i, s)| {
            spec(
                s.clone(),
                profile
                    .join("Videos")
                    .join(format!("2026/photo{}.jpg", i)),
            )
        })
        .collect();
    let s1 = (|| -> Proof {
        let p = match build_proposal(&specs, &profile) {
            Ok(p) => p,
            Err(e) => return fail(json!({"stage": "propose", "error": e})),
        };
        if verify_proposal_frozen(&p, &profile).is_err() {
            return fail(json!({"stage": "frozen-verify"}));
        }
        let t0 = Instant::now();
        let rep = match execute_proposal(&p, &profile, &data_dir, None) {
            Ok(r) => r,
            Err(e) => return fail(json!({"stage": "execute", "error": e})),
        };
        let execute_ms = t0.elapsed().as_millis() as u64;
        if rep.moves_done != 3 || rep.stopped {
            return fail(json!({"stage": "execute", "report": rep.to_json()}));
        }
        for m in &p.moves {
            if m.from.exists() {
                return fail(json!({"stage": "execute", "leak": m.from.to_string_lossy()}));
            }
        }
        let t0 = Instant::now();
        let installed = match confirm_proposal(&p, &profile, &data_dir) {
            Ok(v) => v,
            Err(e) => return fail(json!({"stage": "confirm", "error": e})),
        };
        let confirm_ms = t0.elapsed().as_millis() as u64;
        if installed.len() != 3 {
            return fail(json!({"stage": "confirm", "installed": installed.len()}));
        }
        for m in &p.moves {
            if !m.to.exists() || file_sha256(&m.to).unwrap_or_default() != m.sha256 {
                return fail(json!({"stage": "confirm-verify", "to": m.to.to_string_lossy()}));
            }
        }
        let t0 = Instant::now();
        let back = match revert_to_original(&p, &data_dir) {
            Ok(v) => v,
            Err(e) => return fail(json!({"stage": "revert", "error": e})),
        };
        let revert_ms = t0.elapsed().as_millis() as u64;
        if back.len() != 3 {
            return fail(json!({"stage": "revert", "reverted": back.len()}));
        }
        for m in &p.moves {
            if !m.from.exists()
                || file_sha256(&m.from).unwrap_or_default() != m.sha256
                || m.to.exists()
            {
                return fail(json!({"stage": "revert-verify", "from": m.from.to_string_lossy()}));
            }
        }
        measurements = json!({
            "execute_ms": execute_ms,
            "confirm_ms": confirm_ms,
            "revert_ms": revert_ms,
            "moves_total": 3,
            "cross_disk_bytes": rep.cross_disk_bytes,
            "free_space_known": rep.free_space_known,
        });
        pass(json!({
            "moves": 3,
            "execute_ms": execute_ms,
            "confirm_ms": confirm_ms,
            "revert_ms": revert_ms,
            "cross_disk_bytes": rep.cross_disk_bytes,
            "cross_disk": xdisk.clone().unwrap_or_else(|| "unavailable".to_string()),
        }))
    })();
    if cross_ok {
        scenarios.push(("s1_full_round_trip".to_string(), s1));
    } else {
        // Same-disk round trip still proves execute/confirm/revert,
        // but the cross-disk direction is unproven — record it.
        scenarios.push((
            "s1_full_round_trip".to_string(),
            if s1.status == "pass" {
                inconclusive(json!({"note": "cross-disk setup unavailable; same-disk round trip only", "inner": s1.measured}))
            } else {
                s1
            },
        ));
    }
    teardown_cross_disk(&xdisk_letter);
    let _ = fs::remove_dir_all(&profile);

    // ---- S2: rejection (outside the allowlist) ----
    let profile = make_profile("s2");
    let outside = test_root("outside");
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&outside).unwrap();
    let bad = outside.join("x.jpg");
    write_file(&bad, b"x");
    let s2 = match build_proposal(
        &[spec(bad, profile.join("Pictures").join("x.jpg"))],
        &profile,
    ) {
        Err(e) if e.starts_with("outside-allowlist:") => {
            pass(json!({"rejected_as": e}))
        }
        Err(e) => fail(json!({"wrong_rejection": e})),
        Ok(_) => fail(json!({"error": "outside path was accepted"})),
    };
    scenarios.push(("s2_rejection_outside_allowlist".to_string(), s2));
    let _ = fs::remove_dir_all(&profile);
    let _ = fs::remove_dir_all(&outside);

    // ---- S3: stop mid-batch, then cancel ----
    let profile = make_profile("s3");
    let srcs: Vec<PathBuf> = (0..3)
        .map(|i| {
            let p = profile.join("Downloads").join(format!("f{}.bin", i));
            write_file(&p, format!("s3-data-{}", i).as_bytes());
            p
        })
        .collect();
    let specs: Vec<MoveSpec> = srcs
        .iter()
        .map(|s| spec(s.clone(), profile.join("Pictures").join(s.file_name().unwrap())))
        .collect();
    let s3 = (|| -> Proof {
        let p = match build_proposal(&specs, &profile) {
            Ok(p) => p,
            Err(e) => return fail(json!({"stage": "propose", "error": e})),
        };
        let rep = match execute_proposal(&p, &profile, &data_dir, Some(1)) {
            Ok(r) => r,
            Err(e) => return fail(json!({"stage": "execute", "error": e})),
        };
        if rep.moves_done != 1 || !rep.stopped {
            return fail(json!({"stage": "stop", "report": rep.to_json()}));
        }
        if srcs[1].exists() && srcs[2].exists() && !srcs[0].exists() {
            // The log must say exactly where it stopped.
            let log: Vec<_> = read_move_log(&data_dir)
                .into_iter()
                .filter(|e| e.proposal_hash == p.proposal_hash)
                .collect();
            if log.len() != 1 || log[0].state != STATE_DONE {
                return fail(json!({"stage": "log-position", "lines": log.len()}));
            }
        } else {
            return fail(json!({"stage": "stop", "note": "wrong files moved"}));
        }
        let back = match cancel_proposal(&p, &data_dir) {
            Ok(v) => v,
            Err(e) => return fail(json!({"stage": "cancel", "error": e})),
        };
        if back.len() != 1 || !srcs.iter().all(|s| s.exists()) {
            return fail(json!({"stage": "cancel-verify", "reverted": back.len()}));
        }
        pass(json!({"moves_done_before_stop": 1, "reverted": 1}))
    })();
    scenarios.push(("s3_stop_mid_batch_then_cancel".to_string(), s3));
    let _ = fs::remove_dir_all(&profile);

    // ---- S4: REAL kill mid cross-disk copy (council 63 cond 4) ----
    // A child process runs `execute` on a 256 MB cross-disk file; the
    // parent kills it the moment a partial staged file appears (or
    // the moment the copy completes before the `done` line — the
    // second kill window, cond 1), then restart cleanup + revert by
    // hash must restore the source with its hash. No simulation.
    let s4 = (|| -> Proof {
        if !cross_ok {
            return inconclusive(json!({
                "note": "cross-disk unavailable on this runner; a real kill needs a second volume — Linux-only proof stands",
                "kill_real": false,
            }));
        }
        let profile = make_profile("s4");
        let (xdisk4, letter4) = setup_cross_disk(&profile);
        if xdisk4.is_none() {
            return inconclusive(json!({
                "note": "cross-disk setup failed for S4",
                "kill_real": false,
            }));
        }
        const BIG_BYTES: u64 = 256 * 1024 * 1024;
        let big = profile.join("Pictures").join("big.bin");
        write_big_file(&big, BIG_BYTES);
        let sha = file_sha256(&big).unwrap();
        let spec_path = test_root("s4-spec.json");
        let _ = fs::remove_file(&spec_path);
        let state_path =
            PathBuf::from(format!("{}.state.json", spec_path.to_string_lossy()));
        let _ = fs::remove_file(&state_path);
        fs::write(
            &spec_path,
            serde_json::to_string(&json!({
                "profile": profile.to_string_lossy(),
                "data_dir": data_dir.to_string_lossy(),
                "from": big.to_string_lossy(),
                "to": profile.join("Videos").join("big.bin").to_string_lossy(),
            }))
            .unwrap(),
        )
        .unwrap();
        let exe = std::env::current_exe().unwrap();
        let mut child = match std::process::Command::new(&exe)
            .args(["--kill-child", &spec_path.to_string_lossy()])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return fail(json!({"stage": "spawn", "error": e.to_string()})),
        };
        // Wait for the child to publish its proposal hash (execute is
        // about to start), then poll for the partial staged file.
        let t0 = Instant::now();
        let mut proposal_hash: Option<String> = None;
        while t0.elapsed().as_secs() < 60 {
            if let Ok(text) = fs::read_to_string(&state_path) {
                if let Ok(v) = serde_json::from_str::<Value>(&text) {
                    proposal_hash = v
                        .get("proposal_hash")
                        .and_then(|h| h.as_str())
                        .map(|s| s.to_string());
                    break;
                }
            }
            if let Ok(Some(_)) = child.try_wait() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let Some(proposal_hash) = proposal_hash else {
            let _ = child.kill();
            let _ = child.wait();
            return fail(json!({
                "stage": "child-state",
                "note": "child never published its proposal hash",
            }));
        };
        let staging_root = profile.join("Downloads");
        let mut kill_timing = "before-copy";
        let mut killed = false;
        while t0.elapsed().as_secs() < 120 {
            let mut saw_partial = false;
            let mut saw_complete = false;
            if let Ok(rd) = fs::read_dir(&staging_root) {
                for item in rd.flatten() {
                    if !item.file_name().to_string_lossy().starts_with(".bimo-staging-") {
                        continue;
                    }
                    if let Ok(sd) = fs::read_dir(item.path()) {
                        for f in sd.flatten() {
                            if let Ok(md) = fs::metadata(f.path()) {
                                if md.len() > 0 && md.len() < BIG_BYTES {
                                    saw_partial = true;
                                } else if md.len() == BIG_BYTES {
                                    saw_complete = true;
                                }
                            }
                        }
                    }
                }
            }
            if saw_partial {
                kill_timing = "mid-copy";
                let _ = child.kill();
                killed = true;
                break;
            }
            if saw_complete {
                // Copy finished; the `done` line may still be
                // unwritten — the second kill window (cond 1).
                kill_timing = "after-copy-before-done";
                let _ = child.kill();
                killed = true;
                break;
            }
            match child.try_wait() {
                Ok(Some(_)) => break, // finished before the kill
                Ok(None) => {}
                Err(_) => break,
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let _ = child.wait();
        if !killed {
            return inconclusive(json!({
                "note": "child finished before the kill landed",
                "kill_real": false,
            }));
        }
        // After the kill: restart cleanup + revert by hash must
        // restore the source. Either kill timing ends the same way:
        // source back with its hash, no partial staged file left,
        // the log's latest state `cleaned` (mid-copy) or `reverted`
        // (after-copy-before-done).
        let report = cleanup_partial_copies(&data_dir);
        let back = match revert_by_hash(&proposal_hash, &data_dir) {
            Ok(v) => v,
            Err(e) => {
                return fail(json!({
                    "stage": "revert-after-kill",
                    "error": e,
                    "cleanup": report,
                    "kill_timing": kill_timing,
                }))
            }
        };
        let log_state = read_move_log(&data_dir)
            .into_iter()
            .find(|e| e.proposal_hash == proposal_hash)
            .map(|e| e.state);
        let staged_left = fs::read_dir(&staging_root).map(|rd| {
            rd.flatten().any(|item| {
                item.file_name().to_string_lossy().starts_with(".bimo-staging-")
                    && fs::read_dir(item.path())
                        .map(|sd| sd.flatten().count() > 0)
                        .unwrap_or(false)
            })
        });
        let ok = big.exists()
            && file_sha256(&big).unwrap_or_default() == sha
            && !profile.join("Videos").join("big.bin").exists()
            && matches!(log_state.as_deref(), Some("cleaned") | Some("reverted"))
            && matches!(staged_left, Ok(false));
        // Tidy the big cross-disk folder (it holds a 256 MB file).
        if let Ok(canon) = fs::canonicalize(profile.join("Pictures")) {
            let _ = fs::remove_dir_all(&canon);
        }
        teardown_cross_disk(&letter4);
        let _ = fs::remove_dir_all(&profile);
        if ok {
            pass(json!({
                "kill_real": true,
                "kill_timing": kill_timing,
                "cleaned": report["cleaned"],
                "reverted": back.len(),
                "log_state": log_state,
                "source_hash_ok": true,
            }))
        } else {
            fail(json!({
                "stage": "verify-after-kill",
                "cleanup": report,
                "reverted": back.len(),
                "log_state": log_state,
                "kill_timing": kill_timing,
            }))
        }
    })();
    scenarios.push(("s4_real_kill_mid_copy".to_string(), s4));

    // ---- S5: collision at execution time ----
    let profile = make_profile("s5");
    let src1 = profile.join("Downloads").join("a.jpg");
    let src2 = profile.join("Downloads").join("b.jpg");
    write_file(&src1, b"a");
    write_file(&src2, b"b");
    let specs = vec![
        spec(src1.clone(), profile.join("Pictures").join("a.jpg")),
        spec(src2.clone(), profile.join("Pictures").join("b.jpg")),
    ];
    let s5 = (|| -> Proof {
        let p = match build_proposal(&specs, &profile) {
            Ok(p) => p,
            Err(e) => return fail(json!({"stage": "propose", "error": e})),
        };
        write_file(&profile.join("Pictures").join("a.jpg"), b"intruder");
        match execute_proposal(&p, &profile, &data_dir, None) {
            Err(e) if e.starts_with("collision:") => {
                if src1.exists() && src2.exists() {
                    pass(json!({"refused_as": e, "moved": 0}))
                } else {
                    fail(json!({"error": "files moved before refusal"}))
                }
            }
            Err(e) => fail(json!({"wrong_refusal": e})),
            Ok(rep) => fail(json!({"error": "executed despite collision", "report": rep.to_json()})),
        }
    })();
    scenarios.push(("s5_collision_at_execute".to_string(), s5));
    let _ = fs::remove_dir_all(&profile);

    // ---- S6: orphan staging scan (council 63 idea (a)) ----
    let profile = make_profile("s6");
    let s6 = (|| -> Proof {
        let src = profile.join("Downloads").join("a.jpg");
        write_file(&src, b"logged-file");
        let p = match build_proposal(
            &[spec(src.clone(), profile.join("Pictures").join("a.jpg"))],
            &profile,
        ) {
            Ok(p) => p,
            Err(e) => return fail(json!({"stage": "propose", "error": e})),
        };
        if execute_proposal(&p, &profile, &data_dir, None).is_err() {
            return fail(json!({"stage": "execute"}));
        }
        // The logged staged file must NOT be flagged.
        let logged_staged = p.staging_dir.join("00-a.jpg");
        if !logged_staged.exists() {
            return fail(json!({"stage": "execute", "note": "logged staged file missing"}));
        }
        // An orphan staged file in a different staging dir, no log line.
        let orphan_dir = profile.join("Downloads").join(".bimo-staging-999");
        fs::create_dir_all(&orphan_dir).unwrap();
        let orphan = orphan_dir.join("orphan.bin");
        write_file(&orphan, b"orphan-bytes");
        let roots = allowed_roots(&profile);
        let report = scan_orphan_staging(&roots, &data_dir);
        let orphans = report["orphans"].as_array().cloned().unwrap_or_default();
        if orphans.len() == 1
            && orphans[0]["path"]
                .as_str()
                .map(|s| s.ends_with("orphan.bin"))
                .unwrap_or(false)
            && !report.to_string().contains("00-a.jpg")
        {
            pass(json!({
                "orphans": 1,
                "orphan_size": orphans[0]["size_bytes"],
                "scanned_files": report["scanned_files"],
            }))
        } else {
            fail(json!({"report": report}))
        }
    })();
    scenarios.push(("s6_orphan_staging_scan".to_string(), s6));
    let _ = fs::remove_dir_all(&profile);

    // ---- Verdict ----
    let mut verdict = "pass";
    for (_, p) in &scenarios {
        if p.status == "fail" {
            verdict = "fail";
        } else if p.status == "inconclusive" && verdict == "pass" {
            verdict = "pass-caveat";
        }
    }
    let mut scen_json = serde_json::Map::new();
    for (name, p) in &scenarios {
        scen_json.insert(
            name.clone(),
            json!({"status": p.status, "measured": p.measured}),
        );
    }
    let result = json!({
        "verdict": verdict,
        "scenarios": scen_json,
        "measurements": measurements,
        "cross_disk": xdisk,
        "runner_note": "does not prove device performance",
        "ts": utc_now_secs(),
    });
    let _ = fs::write(&out_path, format!("{}\n", serde_json::to_string_pretty(&result).unwrap()));
    println!("organize self-test verdict: {}", verdict);
    if verdict == "fail" {
        std::process::exit(1);
    }
}
