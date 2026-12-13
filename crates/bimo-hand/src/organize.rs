//! `organize.propose` — the dry propose phase of the `organize` command
//! (cycle 123; council 62 conditions 2, 3, 5 + adopted ideas 1 and 2).
//!
//! Propose is a READ-ONLY scan: it reads the candidate moves, verifies
//! them against the frozen rules, and freezes a proposal. It writes
//! NOTHING to the user's files — no move, no rename, no delete. The
//! frozen proposal is what `organize.execute` (cycle 124) may run, and
//! only exactly as frozen.
//!
//! Rules enforced here, by construction (council 62):
//! - Allowlist: `from` and `to` must canonicalise INSIDE one of the
//!   named folders (Downloads / Pictures / Videos under the user
//!   profile). A symlink escaping the allowlist is rejected — the
//!   canonical path is checked, never the lexical one (condition 3).
//! - Collision (condition 2a): a `to` that already exists rejects the
//!   WHOLE proposal before any move. Nothing is ever written over an
//!   existing file.
//! - Hash (condition 3): `sha256` is MANDATORY for every move — the
//!   old "if present" is gone. `proposal_hash` is the SHA-256 of the
//!   canonical JSON of the sorted moves (canonical from/to + sha256 +
//!   size) plus `schema: 1`. Any change after freezing — content,
//!   destination, or a swapped symlink — fails frozen verification.
//! - Modification after approval is a NEW proposal (open question §7.1,
//!   closed by the council 62 improvements list): a new hash, a new
//!   approval, a new `dedup_key`.
//! - Free space (condition 2b): `free_space_margin` names the margin —
//!   the larger of 10% of the batch and 100 MB — checked before any
//!   cross-disk copy (the check itself runs at execute time, cycle 124;
//!   the rule lives here so both phases share one number).
//! - Deletion is OUT of v1 (condition 2c, question §7.3 decided in
//!   writing in cycle 123): v1 moves/renames only. The recycle-bin
//!   delete/restore mechanism stays a v2 capability gated on the
//!   recycle spike (cycle 123); no delete path exists in v1 at all.
//! - Staging (adopted idea 1): `organize.execute` moves first to a
//!   dated staging folder inside the allowed folder; one
//!   `organize.confirm` installs finally, one `organize.cancel`
//!   reverts everything from the moves log. The proposal records the
//!   staging folder so the map shows it.
//! - Before/after map (adopted idea 2): `render_proposal_md` renders
//!   the frozen proposal as `organize-proposal.md` — the human-readable
//!   map attached to the approval request on Yassin's phone.
//!
//! Non-Windows note: all of this is plain `std` + `serde_json` +
//! `sha2`, so the unit tests run on Linux and on the Windows runner.

use crate::{canonical_json, file_sha256, sha256_hex, utc_now_secs};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

/// Schema version of a frozen proposal. Bump on any format change.
pub const PROPOSAL_SCHEMA: u32 = 1;

/// Named folders `organize` may touch, under the user profile.
pub const ALLOWED_SUBFOLDERS: [&str; 3] = ["Downloads", "Pictures", "Videos"];

/// Free-space margin for a cross-disk batch: the larger of 10% of the
/// batch size and 100 MB (council 62 condition 2b — a NAMED margin).
pub fn free_space_margin(batch_bytes: u64) -> u64 {
    std::cmp::max(batch_bytes / 10, 100 * 1024 * 1024)
}

/// True when `free_bytes` covers the batch plus the named margin.
pub fn free_space_ok(free_bytes: u64, batch_bytes: u64) -> bool {
    free_bytes >= batch_bytes.saturating_add(free_space_margin(batch_bytes))
}

/// The user profile directory (`%USERPROFILE%` on Windows, `$HOME` here).
pub fn user_profile_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
}

/// The allowed roots for a profile, canonicalised (they must exist).
pub fn allowed_roots(profile: &Path) -> Vec<PathBuf> {
    ALLOWED_SUBFOLDERS
        .iter()
        .map(|sub| profile.join(sub))
        .filter_map(|p| fs::canonicalize(p).ok())
        .collect()
}

/// Canonicalise `path` and require it to sit under one of `roots`.
/// Symlinks are resolved by `canonicalize`, so an escape is caught.
pub fn canonical_under_roots(path: &Path, roots: &[PathBuf]) -> Result<PathBuf, String> {
    let canon = fs::canonicalize(path)
        .map_err(|e| format!("canonicalize {}: {}", path.display(), e))?;
    if roots.iter().any(|r| canon.starts_with(r)) {
        Ok(canon)
    } else {
        Err(format!("outside-allowlist:{}", path.display()))
    }
}

/// Canonicalise a not-yet-existing destination: canonicalise the nearest
/// existing ancestor (which must sit under the allowlist) and append the
/// remaining components lexically. Propose creates nothing, so a dated
/// destination folder that does not exist yet is still a valid `to`.
pub fn canonical_dest_under_roots(path: &Path, roots: &[PathBuf]) -> Result<PathBuf, String> {
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        if cur.exists() {
            let canon = canonical_under_roots(&cur, roots)?;
            let mut out = canon;
            for comp in rest.iter().rev() {
                out.push(comp);
            }
            return Ok(out);
        }
        match cur.file_name() {
            Some(name) => {
                rest.push(name.to_os_string());
                match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => cur = p.to_path_buf(),
                    _ => return Err(format!("no-parent:{}", path.display())),
                }
            }
            None => return Err(format!("no-parent:{}", path.display())),
        }
    }
}

/// One candidate move, as given to propose (unverified).
#[derive(Debug, Clone)]
pub struct MoveSpec {
    pub from: PathBuf,
    pub to: PathBuf,
    pub reason: String,
}

/// One frozen move: identity verified at propose time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedMove {
    pub from: PathBuf,
    pub to: PathBuf,
    pub reason: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// A frozen proposal: the exact moves `organize.execute` may run.
#[derive(Debug, Clone)]
pub struct Proposal {
    pub schema: u32,
    pub moves: Vec<ProposedMove>,
    pub proposal_hash: String,
    pub created_ts: u64,
    pub total_bytes: u64,
    /// Dated staging folder inside the allowed folder (adopted idea 1).
    pub staging_dir: PathBuf,
}

/// The proposal hash: SHA-256 of the canonical JSON of the sorted
/// moves (canonical from/to + sha256 + size) plus the schema.
/// Literal spec (council 62 condition 3) — any change to any of those
/// fields changes the hash.
pub fn proposal_hash(moves: &[ProposedMove]) -> String {
    let mut sorted: Vec<&ProposedMove> = moves.iter().collect();
    sorted.sort_by(|a, b| a.from.cmp(&b.from));
    let list: Vec<_> = sorted
        .iter()
        .map(|m| {
            json!({
                "from": m.from.to_string_lossy(),
                "to": m.to.to_string_lossy(),
                "sha256": m.sha256,
                "size_bytes": m.size_bytes,
            })
        })
        .collect();
    sha256_hex(
        canonical_json(&json!({"moves": list, "schema": PROPOSAL_SCHEMA})).as_bytes(),
    )
}

/// Build (freeze) a proposal from candidate moves. Fails the WHOLE
/// proposal on the first bad move — no partial proposal is ever returned.
pub fn build_proposal(specs: &[MoveSpec], profile: &Path) -> Result<Proposal, String> {
    let roots = allowed_roots(profile);
    if roots.is_empty() {
        return Err("no-allowed-roots".to_string());
    }
    let mut moves: Vec<ProposedMove> = Vec::new();
    let mut total_bytes: u64 = 0;
    for spec in specs {
        let from = canonical_under_roots(&spec.from, &roots)?;
        if !from.is_file() {
            return Err(format!("not-a-file:{}", spec.from.display()));
        }
        let to = canonical_dest_under_roots(&spec.to, &roots)?;
        // Condition 2a: a destination that already exists rejects the
        // whole proposal — before any move, never by overwriting.
        if to.exists() {
            return Err(format!("collision:{}", to.display()));
        }
        let size_bytes = fs::metadata(&from)
            .map_err(|e| format!("stat {}: {}", from.display(), e))?
            .len();
        // Condition 3: the hash is MANDATORY for every move.
        let sha = file_sha256(&from)?;
        total_bytes = total_bytes.saturating_add(size_bytes);
        moves.push(ProposedMove {
            from,
            to,
            reason: spec.reason.clone(),
            size_bytes,
            sha256: sha,
        });
    }
    moves.sort_by(|a, b| a.from.cmp(&b.from));
    let hash = proposal_hash(&moves);
    // Staging folder (adopted idea 1): dated, inside the first allowed
    // root — execution moves here first, then confirm/cancel decides.
    let staging_dir = roots[0].join(format!(".bimo-staging-{}", utc_now_secs()));
    Ok(Proposal {
        schema: PROPOSAL_SCHEMA,
        moves,
        proposal_hash: hash,
        created_ts: utc_now_secs(),
        total_bytes,
        staging_dir,
    })
}

/// Re-verify a frozen proposal against the live filesystem (execute-time
/// re-check, council 62 condition 3): re-canonicalise every `from`/`to`,
/// re-check the allowlist, re-read size + hash, re-check that no `to`
/// exists. Any mismatch stops the whole command before the first move.
pub fn verify_proposal_frozen(proposal: &Proposal, profile: &Path) -> Result<(), String> {
    let roots = allowed_roots(profile);
    if roots.is_empty() {
        return Err("no-allowed-roots".to_string());
    }
    if proposal.schema != PROPOSAL_SCHEMA {
        return Err(format!(
            "schema-mismatch:{} != {}",
            proposal.schema, PROPOSAL_SCHEMA
        ));
    }
    for m in &proposal.moves {
        let from = canonical_under_roots(&m.from, &roots)?;
        if from != m.from {
            return Err(format!("from-moved:{}", m.from.display()));
        }
        if !from.is_file() {
            return Err(format!("not-a-file:{}", m.from.display()));
        }
        let to = canonical_dest_under_roots(&m.to, &roots)?;
        if to != m.to {
            return Err(format!("to-moved:{}", m.to.display()));
        }
        if to.exists() {
            return Err(format!("collision:{}", to.display()));
        }
        let size = fs::metadata(&from)
            .map_err(|e| format!("stat {}: {}", from.display(), e))?
            .len();
        if size != m.size_bytes {
            return Err(format!("size-changed:{}", m.from.display()));
        }
        let sha = file_sha256(&from)?;
        if sha != m.sha256 {
            return Err(format!("content-changed:{}", m.from.display()));
        }
    }
    if proposal_hash(&proposal.moves) != proposal.proposal_hash {
        return Err("proposal-hash-mismatch".to_string());
    }
    Ok(())
}

/// Queue dedup key for a frozen proposal (flaw-hunt rule 11b).
pub fn dedup_key(proposal: &Proposal) -> String {
    format!("organize:{}", proposal.proposal_hash)
}

// ---------------------------------------------------------------------------
// `organize.execute` / `confirm` / `cancel` / revert — cycle 124.
// Council 62 condition 4: `revert_transfer` was swapped FIRST (see
// revert.rs) — cross-disk revert is copy back -> verify -> delete
// only after verification — before any execute code below was written.
// ---------------------------------------------------------------------------

/// Name of the moves log in the agent data dir. The log is the truth
/// after a kill: every move is recorded (with `fsync`) BEFORE it
/// happens, so a restart can tell exactly where execution stopped.
pub const MOVES_LOG: &str = "organize.moves.jsonl";

/// States a move can be in, in the moves log.
pub const STATE_COPYING: &str = "copying";
/// Pre-install line written by `confirm_proposal` BEFORE the install
/// (council 63 cond 2): the staged file is the install source and
/// `to` is being filled — distinct from `copying` (execute phase),
/// where `from` is the source and the staged file is being filled.
pub const STATE_INSTALLING: &str = "installing";
pub const STATE_DONE: &str = "done";
pub const STATE_CONFIRMED: &str = "confirmed";
pub const STATE_REVERTED: &str = "reverted";
pub const STATE_CLEANED: &str = "cleaned";

/// One line of the moves log.
#[derive(Debug, Clone)]
pub struct MoveLogEntry {
    pub ts: u64,
    pub proposal_hash: String,
    pub from: PathBuf,
    pub to: PathBuf,
    pub staged: PathBuf,
    pub state: String,
    pub sha256: String,
    pub size_bytes: u64,
}

impl MoveLogEntry {
    fn to_json(&self) -> serde_json::Value {
        json!({
            "ts": self.ts,
            "proposal_hash": self.proposal_hash,
            "from": self.from.to_string_lossy(),
            "to": self.to.to_string_lossy(),
            "staged": self.staged.to_string_lossy(),
            "state": self.state,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        })
    }

    fn from_json(v: &serde_json::Value) -> Option<MoveLogEntry> {
        Some(MoveLogEntry {
            ts: v.get("ts")?.as_u64()?,
            proposal_hash: v.get("proposal_hash")?.as_str()?.to_string(),
            from: PathBuf::from(v.get("from")?.as_str()?),
            to: PathBuf::from(v.get("to")?.as_str()?),
            staged: PathBuf::from(v.get("staged")?.as_str()?),
            state: v.get("state")?.as_str()?.to_string(),
            sha256: v.get("sha256")?.as_str()?.to_string(),
            size_bytes: v.get("size_bytes")?.as_u64()?,
        })
    }
}

/// Append one line to the moves log and fsync the file, so the record
/// of a move survives a kill before the move itself does.
fn append_move_line(data_dir: &Path, entry: &MoveLogEntry) -> Result<(), String> {
    use std::io::Write;
    let path = data_dir.join(MOVES_LOG);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut line = crate::canonical_json(&entry.to_json());
    line.push('\n');
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    Ok(())
}

/// Read the moves log; latest state wins per (`proposal_hash`, `from`).
pub fn read_move_log(data_dir: &Path) -> Vec<MoveLogEntry> {
    let path = data_dir.join(MOVES_LOG);
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut latest: Vec<MoveLogEntry> = Vec::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(entry) = MoveLogEntry::from_json(&v) else {
            continue;
        };
        if let Some(prev) = latest.iter_mut().find(|e| {
            e.proposal_hash == entry.proposal_hash && e.from == entry.from
        }) {
            *prev = entry;
        } else {
            latest.push(entry);
        }
    }
    latest
}

/// Volume identity of a path: the nearest existing ancestor's device
/// (unix `st_dev`) or drive/UNC prefix (Windows). Two paths on
/// different volumes must move by copy+verify, never by rename.
#[cfg(unix)]
fn volume_id(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let mut cur = path.to_path_buf();
    loop {
        if let Ok(md) = fs::metadata(&cur) {
            return Some(md.dev());
        }
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p.to_path_buf(),
            _ => return None,
        }
    }
}

#[cfg(windows)]
fn volume_id(path: &Path) -> Option<String> {
    let s = path.to_string_lossy().to_lowercase();
    if s.starts_with("\\\\") {
        // UNC: \\server\share is the volume.
        let mut parts = s.split('\\').filter(|p| !p.is_empty());
        let server = parts.next()?;
        let share = parts.next()?;
        Some(format!("\\\\{}\\{}", server, share))
    } else if s.len() >= 2 && s.as_bytes()[1] == b':' {
        Some(s[..2].to_string())
    } else {
        None
    }
}

/// True when both paths sit on the same volume (rename is possible).
/// Unknown volume identity is treated as DIFFERENT — the copy path
/// is always safe, the rename path is not.
pub fn same_volume(a: &Path, b: &Path) -> bool {
    match (volume_id(a), volume_id(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Staged path for move `index` inside the staging folder. The index
/// prefix keeps two moves with the same file name from colliding in
/// the flat staging folder.
fn staged_path(proposal: &Proposal, index: usize, to: &Path) -> PathBuf {
    let name = to
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    proposal
        .staging_dir
        .join(format!("{:02}-{}", index, name))
}

/// Move one file to its staging path: rename on the same volume,
/// copy -> verify hash -> delete source across volumes. The source
/// is deleted ONLY after the staged copy verifies.
fn move_to_staging(
    from: &Path,
    staged: &Path,
    expected_sha256: &str,
) -> Result<(), String> {
    if same_volume(from, staged) {
        fs::rename(from, staged)
            .map_err(|e| format!("rename to staging: {}", e))?;
    } else {
        fs::copy(from, staged)
            .map_err(|e| format!("copy to staging: {}", e))?;
        match file_sha256(staged) {
            Ok(actual) if actual == expected_sha256 => {}
            Ok(actual) => {
                let _ = fs::remove_file(staged);
                return Err(format!(
                    "staged hash mismatch: {} != {}",
                    actual, expected_sha256
                ));
            }
            Err(e) => {
                let _ = fs::remove_file(staged);
                return Err(format!("hash staged copy: {}", e));
            }
        }
        fs::remove_file(from)
            .map_err(|e| format!("delete source after verified copy: {}", e))?;
    }
    // Verify the staged file whatever the path was.
    match file_sha256(staged) {
        Ok(actual) if actual == expected_sha256 => Ok(()),
        Ok(actual) => Err(format!(
            "staged hash mismatch after move: {} != {}",
            actual, expected_sha256
        )),
        Err(e) => Err(format!("hash staged file: {}", e)),
    }
}

/// Outcome of [`execute_proposal`].
#[derive(Debug, Clone)]
pub struct ExecuteReport {
    pub proposal_hash: String,
    pub moves_done: usize,
    pub moves_total: usize,
    pub stopped: bool,
    pub staged: Vec<PathBuf>,
    pub free_space_known: bool,
    pub cross_disk_bytes: u64,
}

impl ExecuteReport {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "proposal_hash": self.proposal_hash,
            "moves_done": self.moves_done,
            "moves_total": self.moves_total,
            "stopped": self.stopped,
            "staged": self.staged.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>(),
            "free_space_known": self.free_space_known,
            "cross_disk_bytes": self.cross_disk_bytes,
        })
    }
}

/// Execute a frozen proposal (approved): move every file to the
/// staging folder first. Refuses the WHOLE command before the first
/// move on any failed check (frozen verification, collision,
/// free space). `stop_after` stops the batch after that many moves
/// (the supervisor stop path; `None` runs the whole batch).
pub fn execute_proposal(
    proposal: &Proposal,
    profile: &Path,
    data_dir: &Path,
    stop_after: Option<usize>,
) -> Result<ExecuteReport, String> {
    // Re-verify the frozen proposal against the live filesystem
    // before any move (condition 3).
    verify_proposal_frozen(proposal, profile)?;
    // Free-space check for the cross-disk part of the batch (condition
    // 2b): the staging volume must hold the cross-disk bytes plus the
    // named margin. Unknown free space (non-Windows) is recorded, not
    // treated as a failure — the executor's own rule.
    //
    // Cycle 125 fix (found by the Windows run itself): the staging
    // folder MUST be created BEFORE this check. GetDiskFreeSpaceExW
    // fails on a path that does not exist yet, so the old order
    // (check, then create) made the gate silently never engage on
    // Windows — run 46409564612 showed `free_space_known: false`
    // with `cross_disk_bytes: 20`. The gate is real now.
    fs::create_dir_all(&proposal.staging_dir)
        .map_err(|e| format!("create staging dir: {}", e))?;
    let mut cross_disk_bytes: u64 = 0;
    for m in &proposal.moves {
        if !same_volume(&m.from, &proposal.staging_dir) {
            cross_disk_bytes = cross_disk_bytes.saturating_add(m.size_bytes);
        }
    }
    let mut free_space_known = false;
    if cross_disk_bytes > 0 {
        if let Some(free) = crate::executor::free_space_bytes(&proposal.staging_dir) {
            free_space_known = true;
            if !free_space_ok(free, cross_disk_bytes) {
                return Err(format!(
                    "free-space: need {} + margin, have {}",
                    cross_disk_bytes, free
                ));
            }
        }
    }
    let mut staged: Vec<PathBuf> = Vec::new();
    let mut moves_done = 0usize;
    for (i, m) in proposal.moves.iter().enumerate() {
        if let Some(limit) = stop_after {
            if moves_done >= limit {
                break;
            }
        }
        // Re-verify identity right before THIS move (condition 3):
        // size + hash re-read from disk, collision re-checked.
        if m.to.exists() {
            return Err(format!("collision:{}", m.to.display()));
        }
        let size = fs::metadata(&m.from)
            .map_err(|e| format!("stat {}: {}", m.from.display(), e))?
            .len();
        if size != m.size_bytes {
            return Err(format!("size-changed:{}", m.from.display()));
        }
        let sha = file_sha256(&m.from)?;
        if sha != m.sha256 {
            return Err(format!("content-changed:{}", m.from.display()));
        }
        let staged_path = staged_path(proposal, i, &m.to);
        let entry = MoveLogEntry {
            ts: utc_now_secs(),
            proposal_hash: proposal.proposal_hash.clone(),
            from: m.from.clone(),
            to: m.to.clone(),
            staged: staged_path.clone(),
            // Council 63 cond 2: the pre-move line (fsync) is written
            // BEFORE the move for EVERY move — same-disk rename and
            // cross-disk copy alike. The old code wrote the same-disk
            // line only AFTER the rename, so a kill between the rename
            // and the line left a move with no record at all.
            state: STATE_COPYING.to_string(),
            sha256: m.sha256.clone(),
            size_bytes: m.size_bytes,
        };
        append_move_line(data_dir, &entry)?;
        move_to_staging(&m.from, &staged_path, &m.sha256)
            .map_err(|e| format!("move {}: {}", m.from.display(), e))?;
        let done = MoveLogEntry {
            state: STATE_DONE.to_string(),
            ..entry
        };
        append_move_line(data_dir, &done)?;
        staged.push(staged_path);
        moves_done += 1;
    }
    Ok(ExecuteReport {
        proposal_hash: proposal.proposal_hash.clone(),
        moves_done,
        moves_total: proposal.moves.len(),
        stopped: stop_after.is_some_and(|limit| moves_done >= limit)
            && moves_done < proposal.moves.len(),
        staged,
        free_space_known,
        cross_disk_bytes,
    })
}

/// Install the staged files at their final destinations
/// (`organize.confirm`): staged -> `to`, with a collision re-check
/// and a hash verification after each install.
pub fn confirm_proposal(
    proposal: &Proposal,
    profile: &Path,
    data_dir: &Path,
) -> Result<Vec<PathBuf>, String> {
    let mut installed: Vec<PathBuf> = Vec::new();
    for (i, m) in proposal.moves.iter().enumerate() {
        let staged = staged_path(proposal, i, &m.to);
        if !staged.exists() {
            return Err(format!("not-staged:{}", staged.display()));
        }
        let sha = file_sha256(&staged)?;
        if sha != m.sha256 {
            return Err(format!("staged-changed:{}", staged.display()));
        }
        if m.to.exists() {
            return Err(format!("collision:{}", m.to.display()));
        }
        if let Some(parent) = m.to.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create dest dir: {}", e))?;
        }
        // Council 63 cond 3: free-space check on the FINAL volume
        // before a cross-disk install (named margin; unknown free
        // space is recorded, not fatal — free_space_bytes is None
        // off Windows, exactly like execute). The check reads the
        // destination's PARENT directory, which exists (created
        // above): GetDiskFreeSpaceExW fails on the not-yet-existing
        // file path itself — the same ordering bug fixed in execute
        // in cycle 125 (run 46409564612 showed the gate never
        // engaging on Windows).
        let cross = !same_volume(&staged, &m.to);
        if cross {
            if let Some(parent) = m.to.parent() {
                if let Some(free) = crate::executor::free_space_bytes(parent) {
                    if !free_space_ok(free, m.size_bytes) {
                        return Err(format!(
                            "free-space: need {} + margin, have {}",
                            m.size_bytes, free
                        ));
                    }
                }
            }
        }
        // Council 63 cond 2: pre-install line (fsync) BEFORE the
        // install, so a kill between the install and the `confirmed`
        // line leaves a recoverable record instead of a frozen revert.
        let entry = MoveLogEntry {
            ts: utc_now_secs(),
            proposal_hash: proposal.proposal_hash.clone(),
            from: m.from.clone(),
            to: m.to.clone(),
            staged: staged.clone(),
            state: STATE_INSTALLING.to_string(),
            sha256: m.sha256.clone(),
            size_bytes: m.size_bytes,
        };
        append_move_line(data_dir, &entry)?;
        // Same logic as staging: rename on the same volume, copy ->
        // verify -> delete staged across volumes.
        if same_volume(&staged, &m.to) {
            fs::rename(&staged, &m.to)
                .map_err(|e| format!("rename to final: {}", e))?;
        } else {
            match fs::copy(&staged, &m.to) {
                Ok(_) => {}
                Err(e) => {
                    // Cond 3: delete the partial destination on copy
                    // failure — a half-written file at the user's
                    // final path must never survive a failed install.
                    let _ = fs::remove_file(&m.to);
                    return Err(format!("copy to final: {}", e));
                }
            }
            match file_sha256(&m.to) {
                Ok(actual) if actual == m.sha256 => {}
                Ok(actual) => {
                    let _ = fs::remove_file(&m.to);
                    return Err(format!(
                        "final hash mismatch: {} != {}",
                        actual, m.sha256
                    ));
                }
                Err(e) => {
                    let _ = fs::remove_file(&m.to);
                    return Err(format!("hash final file: {}", e));
                }
            }
            fs::remove_file(&staged)
                .map_err(|e| format!("delete staged after verified copy: {}", e))?;
        }
        match file_sha256(&m.to) {
            Ok(actual) if actual == m.sha256 => {}
            Ok(actual) => {
                return Err(format!(
                    "final hash mismatch after install: {} != {}",
                    actual, m.sha256
                ))
            }
            Err(e) => return Err(format!("hash final file: {}", e)),
        }
        let confirmed = MoveLogEntry {
            state: STATE_CONFIRMED.to_string(),
            ..entry
        };
        append_move_line(data_dir, &confirmed)?;
        installed.push(m.to.clone());
    }
    let _ = profile;
    Ok(installed)
}

/// True when the file at `path` exists and its SHA-256 matches.
fn hash_matches(path: &Path, expected: &str) -> bool {
    file_sha256(path).map(|h| h == expected).unwrap_or(false)
}

/// Append a `reverted` line for a move that is back at its origin.
fn mark_reverted(entry: &MoveLogEntry, data_dir: &Path) -> RevertStep {
    let done = MoveLogEntry {
        state: STATE_REVERTED.to_string(),
        ..entry.clone()
    };
    match append_move_line(data_dir, &done) {
        Ok(()) => RevertStep::Reverted(entry.from.clone()),
        Err(e) => RevertStep::Failed(format!("log reverted {}: {}", entry.from.display(), e)),
    }
}

/// Move `current` back to `original`, refusing to overwrite anything
/// that reappeared at the original path since the move (a user file
/// there is never written over — the revert fails loudly instead).
fn restore_to_original(current: &Path, original: &Path, sha256: &str) -> Result<(), String> {
    if original.exists() {
        return Err(format!(
            "original path reoccupied: {}",
            original.display()
        ));
    }
    crate::revert::move_file_back_with_hash(current, original, Some(sha256))
}

/// Outcome of one move's revert step. A failure in one move is
/// collected and the batch continues (council 63 cond 2: a revert
/// never freezes at the first failure).
enum RevertStep {
    Skipped,
    Reverted(PathBuf),
    Failed(String),
}

/// Revert one logged move, by its latest state. Nothing inconsistent
/// is ever deleted: an inconsistent state is reported and left
/// untouched, and the caller continues with the remaining moves.
fn revert_one_move(entry: &MoveLogEntry, data_dir: &Path) -> RevertStep {
    match entry.state.as_str() {
        STATE_REVERTED | STATE_CLEANED => RevertStep::Skipped,
        STATE_COPYING => {
            // Execute phase: `staged` is being filled, `from` is the
            // source. Council 63 cond 1 — the old code deleted the
            // staged file BEFORE checking the source, so the kill
            // window (copy done, source deleted, `done` line never
            // written) lost the only good copy. Now the order is:
            // check first, delete only when the source is intact.
            let staged_ok =
                entry.staged.exists() && hash_matches(&entry.staged, &entry.sha256);
            let from_ok = entry.from.exists() && hash_matches(&entry.from, &entry.sha256);
            if staged_ok && !entry.from.exists() {
                // The kill window: a completed copy whose source was
                // deleted before the `done` line. Restore it — never
                // delete the only good copy.
                match restore_to_original(&entry.staged, &entry.from, &entry.sha256) {
                    Ok(()) => mark_reverted(entry, data_dir),
                    Err(e) => RevertStep::Failed(format!(
                        "restore completed copy {}: {}",
                        entry.from.display(),
                        e
                    )),
                }
            } else if entry.from.exists() && from_ok {
                // Source intact: the staged file is a partial copy or
                // a redundant completed copy. The staging dir is the
                // agent's own, so deleting it is safe.
                if entry.staged.exists() {
                    if let Err(e) = fs::remove_file(&entry.staged) {
                        return RevertStep::Failed(format!(
                            "clean staged {}: {}",
                            entry.staged.display(),
                            e
                        ));
                    }
                }
                mark_reverted(entry, data_dir)
            } else {
                RevertStep::Failed(format!(
                    "inconsistent-copying-state: from={} staged={}",
                    entry.from.display(),
                    entry.staged.display()
                ))
            }
        }
        STATE_INSTALLING => {
            // Confirm phase: `staged` is the install source, `to` is
            // being filled, `from` is absent by design.
            let staged_ok =
                entry.staged.exists() && hash_matches(&entry.staged, &entry.sha256);
            let to_ok = entry.to.exists() && hash_matches(&entry.to, &entry.sha256);
            if to_ok {
                // Install completed; only the `confirmed` line is
                // missing. Revert from `to` (cond 2).
                match restore_to_original(&entry.to, &entry.from, &entry.sha256) {
                    Ok(()) => mark_reverted(entry, data_dir),
                    Err(e) => RevertStep::Failed(format!(
                        "revert completed install {}: {}",
                        entry.from.display(),
                        e
                    )),
                }
            } else if !entry.to.exists() && staged_ok {
                // Install never started: the staged file is intact.
                match restore_to_original(&entry.staged, &entry.from, &entry.sha256) {
                    Ok(()) => mark_reverted(entry, data_dir),
                    Err(e) => RevertStep::Failed(format!(
                        "revert staged {}: {}",
                        entry.from.display(),
                        e
                    )),
                }
            } else if entry.to.exists() && staged_ok {
                // Partial install: `to` is half-written. Delete it
                // ONLY when it is provably incomplete (smaller than
                // the frozen size) — a full-size file with a bad hash
                // at a user-visible path might be the user's own
                // file, and is never deleted here.
                match fs::metadata(&entry.to) {
                    Ok(md) if md.len() < entry.size_bytes => {
                        if fs::remove_file(&entry.to).is_err() {
                            return RevertStep::Failed(format!(
                                "clean partial install {}",
                                entry.to.display()
                            ));
                        }
                        match restore_to_original(&entry.staged, &entry.from, &entry.sha256) {
                            Ok(()) => mark_reverted(entry, data_dir),
                            Err(e) => RevertStep::Failed(format!(
                                "revert staged after partial install {}: {}",
                                entry.from.display(),
                                e
                            )),
                        }
                    }
                    _ => RevertStep::Failed(format!(
                        "inconsistent-installing-state: to={} (full-size, bad hash — kept)",
                        entry.to.display()
                    )),
                }
            } else {
                RevertStep::Failed(format!(
                    "inconsistent-installing-state: from={} to={} staged={}",
                    entry.from.display(),
                    entry.to.display(),
                    entry.staged.display()
                ))
            }
        }
        STATE_DONE => {
            if entry.staged.exists() {
                // Normal: the staged file holds the move.
                if entry.from.exists() && hash_matches(&entry.from, &entry.sha256) {
                    // Both present and the original is intact — the
                    // staged copy is redundant; drop it, don't move.
                    let _ = fs::remove_file(&entry.staged);
                    return mark_reverted(entry, data_dir);
                }
                if entry.from.exists() {
                    return RevertStep::Failed(format!(
                        "inconsistent-done-state: original reoccupied with changed content: {}",
                        entry.from.display()
                    ));
                }
                match restore_to_original(&entry.staged, &entry.from, &entry.sha256) {
                    Ok(()) => mark_reverted(entry, data_dir),
                    Err(e) => RevertStep::Failed(format!(
                        "revert {}: {}",
                        entry.from.display(),
                        e
                    )),
                }
            } else if entry.to.exists() && hash_matches(&entry.to, &entry.sha256) {
                // Cond 2: staged gone but the final file exists with
                // a good hash — a completed install whose `confirmed`
                // line never landed. Revert from `to`, not an error.
                match restore_to_original(&entry.to, &entry.from, &entry.sha256) {
                    Ok(()) => mark_reverted(entry, data_dir),
                    Err(e) => RevertStep::Failed(format!(
                        "revert completed install {}: {}",
                        entry.from.display(),
                        e
                    )),
                }
            } else {
                RevertStep::Failed(format!("staged-missing:{}", entry.staged.display()))
            }
        }
        STATE_CONFIRMED => {
            if !entry.to.exists() {
                return RevertStep::Failed(format!("final-missing:{}", entry.to.display()));
            }
            match restore_to_original(&entry.to, &entry.from, &entry.sha256) {
                Ok(()) => mark_reverted(entry, data_dir),
                Err(e) => RevertStep::Failed(format!(
                    "revert {}: {}",
                    entry.from.display(),
                    e
                )),
            }
        }
        _ => RevertStep::Skipped,
    }
}

/// Revert an executed (staged and/or confirmed) proposal to the
/// original paths, from the moves log (the log is the truth after a
/// kill). Used by `organize.cancel` (staged) and by an explicit
/// revert after confirm. Each file is moved back and hash-verified;
/// the destination is deleted only after the copy back verifies
/// (the `revert_transfer` swap, condition 4). A failure in one move
/// is collected — the rest of the batch still reverts (council 63
/// cond 2) — and the error names every failure at the end.
pub fn revert_to_original(
    proposal: &Proposal,
    data_dir: &Path,
) -> Result<Vec<PathBuf>, String> {
    revert_by_hash(&proposal.proposal_hash, data_dir)
}

/// Same as [`revert_to_original`], by proposal hash instead of a
/// `Proposal` — for callers that only have the log (the real-kill
/// self-test child, which is killed before it can hand its proposal
/// back to the parent).
pub fn revert_by_hash(proposal_hash: &str, data_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = read_move_log(data_dir);
    let mine: Vec<&MoveLogEntry> = entries
        .iter()
        .filter(|e| e.proposal_hash == proposal_hash)
        .collect();
    let mut reverted: Vec<PathBuf> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for entry in mine.iter().rev() {
        match revert_one_move(entry, data_dir) {
            RevertStep::Skipped => {}
            RevertStep::Reverted(p) => reverted.push(p),
            RevertStep::Failed(msg) => failures.push(msg),
        }
    }
    if failures.is_empty() {
        Ok(reverted)
    } else {
        Err(format!(
            "revert-partial: reverted {}, failed {}: {}",
            reverted.len(),
            failures.len(),
            failures.join("; ")
        ))
    }
}

/// Cancel a staged proposal (`organize.cancel`): revert everything
/// from the moves log, then remove the staging folder if empty.
pub fn cancel_proposal(
    proposal: &Proposal,
    data_dir: &Path,
) -> Result<Vec<PathBuf>, String> {
    let reverted = revert_to_original(proposal, data_dir)?;
    if proposal.staging_dir.exists() {
        let _ = fs::remove_dir(&proposal.staging_dir);
    }
    Ok(reverted)
}

/// Restart cleanup (condition 4): any move left in the `copying`
/// state had its copy interrupted — delete the partial staged file.
/// The source is never deleted before a verified copy, so it must
/// still be there with the right hash; anything else is reported as
/// inconsistent and left untouched.
pub fn cleanup_partial_copies(data_dir: &Path) -> serde_json::Value {
    let entries = read_move_log(data_dir);
    let mut cleaned = 0usize;
    let mut inconsistent: Vec<String> = Vec::new();
    for entry in entries
        .iter()
        .filter(|e| e.state == STATE_COPYING)
    {
        if !entry.staged.exists() {
            // Nothing partial on disk — the copy never wrote anything.
            let done = MoveLogEntry {
                state: STATE_CLEANED.to_string(),
                ..entry.clone()
            };
            if append_move_line(data_dir, &done).is_ok() {
                cleaned += 1;
            }
            continue;
        }
        if !entry.from.exists() {
            inconsistent.push(format!(
                "source-gone: {} (staged partial kept)",
                entry.from.display()
            ));
            continue;
        }
        match file_sha256(&entry.from) {
            Ok(sha) if sha == entry.sha256 => {
                if fs::remove_file(&entry.staged).is_ok() {
                    let done = MoveLogEntry {
                        state: STATE_CLEANED.to_string(),
                        ..entry.clone()
                    };
                    if append_move_line(data_dir, &done).is_ok() {
                        cleaned += 1;
                    }
                }
            }
            Ok(_) => inconsistent.push(format!(
                "source-changed: {} (staged partial kept)",
                entry.from.display()
            )),
            Err(e) => inconsistent.push(format!(
                "source-unreadable: {}: {}",
                entry.from.display(),
                e
            )),
        }
    }
    json!({"cleaned": cleaned, "inconsistent": inconsistent})
}

/// Restart orphan-staging scan (council 63 adopted idea (a), cycle
/// 125). At every agent restart, scan the allowed roots for
/// `.bimo-staging-*` folders and compare their contents with the
/// moves log: any staged file with NO matching log line is an ORPHAN
/// — reported (path, size, mtime) in a restart report in the data
/// dir + an alert. DETECT ONLY: no file of Yassin's is written,
/// moved or deleted by this scan in v1. A kill between a rename and
/// its `done` line leaves exactly such a file visible instead of
/// hidden. Explicit limit (reviewers, council 63): a detector, not a
/// healer — it does NOT cover the main loss case (source gone +
/// staged present + a `copying` line), which is not "orphan" by this
/// definition, and it never closes conditions 1–2 by itself.
/// The consumer is the agent itself at restart, after any kill or
/// crash; the self-test exercises it as scenario S6.
pub fn scan_orphan_staging(roots: &[PathBuf], data_dir: &Path) -> serde_json::Value {
    let entries = read_move_log(data_dir);
    let known: std::collections::HashSet<PathBuf> =
        entries.iter().map(|e| e.staged.clone()).collect();
    let mut orphans: Vec<serde_json::Value> = Vec::new();
    let mut scanned_files = 0usize;
    let mut scanned_dirs = 0usize;
    for root in roots {
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if !name.starts_with(".bimo-staging-") || !item.path().is_dir() {
                continue;
            }
            scanned_dirs += 1;
            // Flat staging layout by construction; walk one level
            // deep anyway so a nested file is not missed.
            let mut stack = vec![item.path()];
            while let Some(dir) = stack.pop() {
                let Ok(d) = fs::read_dir(&dir) else {
                    continue;
                };
                for f in d.flatten() {
                    let p = f.path();
                    if p.is_dir() {
                        stack.push(p);
                        continue;
                    }
                    scanned_files += 1;
                    // The log stores canonical paths; compare
                    // canonically (a symlinked root must not hide a
                    // match — or fake one).
                    let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                    if known.contains(&canon) || known.contains(&p) {
                        continue;
                    }
                    let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    let modified = fs::metadata(&p)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    orphans.push(json!({
                        "path": p.to_string_lossy(),
                        "size_bytes": size,
                        "modified_ts": modified,
                    }));
                }
            }
        }
    }
    let report = json!({
        "ts": utc_now_secs(),
        "scanned_roots": roots.len(),
        "scanned_staging_dirs": scanned_dirs,
        "scanned_files": scanned_files,
        "orphans": orphans,
    });
    // Report file + alert live in the AGENT data dir, never in the
    // user's folders. Best effort: a failed report write must not
    // fail the restart itself.
    let path = data_dir.join(format!("organize.restart-report-{}.json", utc_now_secs()));
    let _ = crate::write_json_file(&path, &report);
    if !orphans.is_empty() {
        let _ = crate::alert_event(
            data_dir,
            "organize-orphan-staging",
            json!({"orphans": orphans}),
        );
    }
    report
}

/// Render the frozen proposal as the before/after map attached to the
/// approval request (adopted idea 2 — `organize-proposal.md`).
pub fn render_proposal_md(proposal: &Proposal) -> String {
    let mut out = String::new();
    out.push_str("# Organize proposal\n\n");
    out.push_str(&format!("- proposal_hash: `{}`\n", proposal.proposal_hash));
    out.push_str(&format!("- moves: {}\n", proposal.moves.len()));
    out.push_str(&format!("- total_bytes: {}\n", proposal.total_bytes));
    out.push_str(&format!(
        "- staging_dir: `{}`\n",
        proposal.staging_dir.display()
    ));
    out.push_str(&format!("- created_ts: {}\n\n", proposal.created_ts));
    out.push_str("Execution: files move to the staging folder first; one `organize.confirm` installs them finally, one `organize.cancel` reverts everything from the moves log. No file is ever written over an existing file; deletion is out of v1.\n\n");
    out.push_str("| # | from | to | size | sha256 | reason |\n");
    out.push_str("|---:|------|----|-----:|--------|--------|\n");
    for (i, m) in proposal.moves.iter().enumerate() {
        out.push_str(&format!(
            "| {} | `{}` | `{}` | {} | `{}` | {} |\n",
            i + 1,
            m.from.display(),
            m.to.display(),
            m.size_bytes,
            &m.sha256[..12.min(m.sha256.len())],
            m.reason,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn test_profile(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bimo-organize-{}-{}-{}",
            tag,
            std::process::id(),
            utc_now_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        for sub in ALLOWED_SUBFOLDERS {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        dir
    }

    fn write_file(path: &Path, content: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn proposal_hash_is_stable_and_covers_from_to_hash_size() {
        let profile = test_profile("hash");
        let src = profile.join("Downloads").join("a.jpg");
        write_file(&src, b"photo-bytes");
        let spec = MoveSpec {
            from: src.clone(),
            to: profile.join("Pictures").join("2026").join("a.jpg"),
            reason: "sort by date".to_string(),
        };
        // The dated destination folder does not exist yet — propose
        // must still accept it (it creates nothing).
        let p1 = build_proposal(&[spec.clone()], &profile).unwrap();
        let p2 = build_proposal(&[spec.clone()], &profile).unwrap();
        // Same input, same hash (staging dir differs — it is not hashed).
        assert_eq!(p1.proposal_hash, p2.proposal_hash);
        assert_eq!(p1.proposal_hash.len(), 64);
        // The hash covers the destination: a different `to` changes it.
        let spec2 = MoveSpec {
            to: profile.join("Pictures").join("other").join("a.jpg"),
            ..spec.clone()
        };
        let p3 = build_proposal(&[spec2], &profile).unwrap();
        assert_ne!(p1.proposal_hash, p3.proposal_hash);
        // Frozen verification passes on the untouched files.
        verify_proposal_frozen(&p1, &profile).unwrap();
        let _ = fs::remove_dir_all(&profile);
    }

    #[test]
    fn tampered_content_fails_frozen_verification() {
        let profile = test_profile("tamper");
        let src = profile.join("Downloads").join("a.jpg");
        write_file(&src, b"original");
        let spec = MoveSpec {
            from: src.clone(),
            to: profile.join("Pictures").join("a.jpg"),
            reason: "sort".to_string(),
        };
        let p = build_proposal(&[spec], &profile).unwrap();
        // Content changed after freezing (same size — only the bytes
        // differ): verification must fail on the hash.
        write_file(&src, b"tampered");
        let err = verify_proposal_frozen(&p, &profile).unwrap_err();
        assert!(err.starts_with("content-changed:"), "err: {}", err);
        let _ = fs::remove_dir_all(&profile);
    }

    #[test]
    fn collision_rejects_the_whole_proposal() {
        let profile = test_profile("collision");
        let src1 = profile.join("Downloads").join("one.jpg");
        let src2 = profile.join("Downloads").join("two.jpg");
        write_file(&src1, b"one");
        write_file(&src2, b"two");
        // The destination already exists: the WHOLE proposal is refused.
        let existing = profile.join("Pictures").join("one.jpg");
        write_file(&existing, b"already-here");
        let specs = vec![
            MoveSpec {
                from: src1,
                to: existing.clone(),
                reason: "sort".to_string(),
            },
            MoveSpec {
                from: src2,
                to: profile.join("Pictures").join("two.jpg"),
                reason: "sort".to_string(),
            },
        ];
        let err = build_proposal(&specs, &profile).unwrap_err();
        assert!(err.starts_with("collision:"), "err: {}", err);
        let _ = fs::remove_dir_all(&profile);
    }

    #[test]
    fn symlink_escape_is_rejected() {
        let profile = test_profile("symlink");
        let outside = std::env::temp_dir().join(format!(
            "bimo-organize-outside-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(&outside).unwrap();
        let secret = outside.join("secret.jpg");
        write_file(&secret, b"secret");
        // A symlink inside Downloads pointing outside the allowlist.
        let link = profile.join("Downloads").join("link.jpg");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&secret, &link).unwrap();
        let spec = MoveSpec {
            from: link,
            to: profile.join("Pictures").join("link.jpg"),
            reason: "sort".to_string(),
        };
        let err = build_proposal(&[spec], &profile).unwrap_err();
        assert!(err.starts_with("outside-allowlist:"), "err: {}", err);
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn outside_allowlist_is_rejected() {
        let profile = test_profile("outside");
        let elsewhere = std::env::temp_dir().join(format!(
            "bimo-organize-elsewhere-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&elsewhere);
        fs::create_dir_all(&elsewhere).unwrap();
        let src = elsewhere.join("x.jpg");
        write_file(&src, b"x");
        let spec = MoveSpec {
            from: src,
            to: profile.join("Pictures").join("x.jpg"),
            reason: "sort".to_string(),
        };
        let err = build_proposal(&[spec], &profile).unwrap_err();
        assert!(err.starts_with("outside-allowlist:"), "err: {}", err);
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&elsewhere);
    }

    #[test]
    fn dedup_key_format_and_render_map() {
        let profile = test_profile("render");
        let src = profile.join("Downloads").join("a.jpg");
        write_file(&src, b"bytes");
        let spec = MoveSpec {
            from: src.clone(),
            to: profile.join("Pictures").join("a.jpg"),
            reason: "sort by date".to_string(),
        };
        let p = build_proposal(&[spec], &profile).unwrap();
        assert_eq!(dedup_key(&p), format!("organize:{}", p.proposal_hash));
        let md = render_proposal_md(&p);
        assert!(md.contains("proposal_hash"));
        assert!(md.contains(&p.proposal_hash));
        // The map shows the CANONICAL paths (the frozen identity): on
        // Windows canonicalize adds the `\\?\` prefix, so the raw
        // `src` string is not a substring of the map. Run 1 of the
        // recycle spike failed on exactly this assertion.
        let canon_src = fs::canonicalize(&src).unwrap();
        assert!(md.contains(&canon_src.to_string_lossy().into_owned()));
        assert!(md.contains("Pictures"));
        assert!(md.contains("organize.confirm"));
        assert!(md.contains("organize.cancel"));
        let _ = fs::remove_dir_all(&profile);
    }

    #[test]
    fn free_space_margin_is_named_and_bounded() {
        // 10% of the batch, with a 100 MB floor.
        assert_eq!(free_space_margin(0), 100 * 1024 * 1024);
        assert_eq!(free_space_margin(500 * 1024 * 1024), 100 * 1024 * 1024);
        assert_eq!(free_space_margin(2 * 1024 * 1024 * 1024), 2 * 1024 * 1024 * 1024 / 10);
        assert!(free_space_ok(1_200_000_000, 1_000_000_000));
        assert!(!free_space_ok(1_050_000_000, 1_000_000_000));
    }

    fn data_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bimo-organize-data-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn spec(from: PathBuf, to: PathBuf) -> MoveSpec {
        MoveSpec {
            from,
            to,
            reason: "sort".to_string(),
        }
    }

    #[test]
    fn execute_confirm_revert_round_trip() {
        let profile = test_profile("roundtrip");
        let data = data_dir("roundtrip");
        let srcs: Vec<PathBuf> = (0..3)
            .map(|i| {
                let p = profile
                    .join("Downloads")
                    .join(format!("photo{}.jpg", i));
                write_file(&p, format!("bytes-{}", i).as_bytes());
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
                        .join("Pictures")
                        .join(format!("2026/photo{}.jpg", i)),
                )
            })
            .collect();
        let p = build_proposal(&specs, &profile).unwrap();
        // Execute: everything staged, sources gone, hashes verified.
        let rep = execute_proposal(&p, &profile, &data, None).unwrap();
        assert_eq!(rep.moves_done, 3);
        assert!(!rep.stopped);
        for s in &srcs {
            assert!(!s.exists(), "source must be gone after execute");
        }
        for (i, s) in srcs.iter().enumerate() {
            let staged = p.staging_dir.join(format!("{:02}-photo{}.jpg", i, i));
            assert!(staged.exists());
            assert_eq!(
                file_sha256(&staged).unwrap(),
                p.moves[i].sha256,
                "staged file must match the frozen hash"
            );
            let _ = s;
        }
        // Confirm: finals in place with the frozen hashes.
        let installed = confirm_proposal(&p, &profile, &data).unwrap();
        assert_eq!(installed.len(), 3);
        for (i, m) in p.moves.iter().enumerate() {
            assert!(m.to.exists());
            assert_eq!(file_sha256(&m.to).unwrap(), m.sha256);
            let _ = i;
        }
        // Revert: originals back with hashes, finals gone.
        let back = revert_to_original(&p, &data).unwrap();
        assert_eq!(back.len(), 3);
        for (i, s) in srcs.iter().enumerate() {
            assert!(s.exists());
            assert_eq!(
                file_sha256(s).unwrap(),
                p.moves[i].sha256,
                "hash after revert"
            );
            assert!(!p.moves[i].to.exists());
        }
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    fn stop_mid_batch_then_cancel() {
        let profile = test_profile("stop");
        let data = data_dir("stop");
        let srcs: Vec<PathBuf> = (0..3)
            .map(|i| {
                let p = profile.join("Downloads").join(format!("f{}.bin", i));
                write_file(&p, format!("data-{}", i).as_bytes());
                p
            })
            .collect();
        let specs: Vec<MoveSpec> = srcs
            .iter()
            .map(|s| {
                spec(
                    s.clone(),
                    profile
                        .join("Pictures")
                        .join(s.file_name().unwrap()),
                )
            })
            .collect();
        let p = build_proposal(&specs, &profile).unwrap();
        // Stop after one move: exactly one staged, two untouched.
        let rep = execute_proposal(&p, &profile, &data, Some(1)).unwrap();
        assert_eq!(rep.moves_done, 1);
        assert!(rep.stopped);
        assert!(!srcs[0].exists());
        assert!(srcs[1].exists() && srcs[2].exists());
        // The log says where it stopped: one `done` line, no more.
        let log = read_move_log(&data);
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].state, STATE_DONE);
        // Cancel reverts the one staged file; everything is original.
        let back = cancel_proposal(&p, &data).unwrap();
        assert_eq!(back.len(), 1);
        for s in &srcs {
            assert!(s.exists());
        }
        assert!(!p.staging_dir.exists(), "staging dir removed when empty");
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    fn collision_at_execute_refuses_before_any_move() {
        let profile = test_profile("exec-collision");
        let data = data_dir("exec-collision");
        let src1 = profile.join("Downloads").join("a.jpg");
        let src2 = profile.join("Downloads").join("b.jpg");
        write_file(&src1, b"a");
        write_file(&src2, b"b");
        let specs = vec![
            spec(src1.clone(), profile.join("Pictures").join("a.jpg")),
            spec(src2.clone(), profile.join("Pictures").join("b.jpg")),
        ];
        let p = build_proposal(&specs, &profile).unwrap();
        // A destination appears AFTER approval: the whole command is
        // refused before the first move — nothing moves.
        write_file(&profile.join("Pictures").join("a.jpg"), b"intruder");
        let err = execute_proposal(&p, &profile, &data, None).unwrap_err();
        assert!(err.starts_with("collision:"), "err: {}", err);
        assert!(src1.exists() && src2.exists());
        assert!(!p.staging_dir.exists());
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    fn cleanup_partial_copies_removes_partial_and_keeps_source() {
        // Simulates a kill mid-copy: a `copying` log line + a partial
        // staged file. Cleanup must delete the partial and leave the
        // source intact (the source is only deleted after a verified
        // copy, so it must still be there with the right hash).
        let profile = test_profile("kill");
        let data = data_dir("kill");
        let src = profile.join("Downloads").join("big.bin");
        write_file(&src, b"complete-source-bytes");
        let sha = file_sha256(&src).unwrap();
        let staged = profile.join("Downloads").join(".bimo-staging-0/00-big.bin");
        fs::create_dir_all(staged.parent().unwrap()).unwrap();
        fs::write(&staged, b"partial").unwrap();
        let entry = MoveLogEntry {
            ts: utc_now_secs(),
            proposal_hash: "abc".to_string(),
            from: src.clone(),
            to: profile.join("Pictures").join("big.bin"),
            staged: staged.clone(),
            state: STATE_COPYING.to_string(),
            sha256: sha,
            size_bytes: 21,
        };
        append_move_line(&data, &entry).unwrap();
        let report = cleanup_partial_copies(&data);
        assert_eq!(report["cleaned"], 1);
        assert!(report["inconsistent"].as_array().unwrap().is_empty());
        assert!(!staged.exists(), "partial must be gone");
        assert!(src.exists(), "source must survive");
        assert_eq!(file_sha256(&src).unwrap(), entry.sha256);
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    #[cfg(unix)]
    fn execute_and_confirm_cross_disk() {
        // Cross-disk on Linux: Pictures is a symlink to a /dev/shm
        // folder (a different mount), so moves between Downloads
        // (/tmp) and Pictures (/dev/shm) take the copy+verify path —
        // in BOTH directions (execute and confirm).
        let profile = test_profile("x disk".replace(' ', "-").as_str());
        let data = data_dir("x disk".replace(' ', "-").as_str());
        let shm = PathBuf::from("/dev/shm").join(format!(
            "bimo-organize-xpics-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&shm);
        fs::create_dir_all(&shm).unwrap();
        // Point the profile's Pictures at the other mount.
        fs::remove_dir_all(profile.join("Pictures")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&shm, profile.join("Pictures")).unwrap();
        let src_dl = profile.join("Downloads").join("dl.jpg");
        write_file(&src_dl, b"from-downloads");
        let src_pic = profile.join("Pictures").join("pic.jpg");
        write_file(&src_pic, b"from-pictures");
        let specs = vec![
            spec(src_dl.clone(), profile.join("Pictures").join("dl.jpg")),
            spec(
                src_pic.clone(),
                profile.join("Videos").join("pic.jpg"),
            ),
        ];
        let p = build_proposal(&specs, &profile).unwrap();
        let rep = execute_proposal(&p, &profile, &data, None).unwrap();
        assert_eq!(rep.moves_done, 2);
        assert!(rep.cross_disk_bytes > 0, "one move must be cross-disk");
        // The cross-disk execute move copied + verified + deleted the
        // source; the same-disk one renamed.
        assert!(!src_dl.exists() && !src_pic.exists());
        let installed = confirm_proposal(&p, &profile, &data).unwrap();
        assert_eq!(installed.len(), 2);
        // Confirm also crossed disks (staging on /tmp -> Pictures on
        // /dev/shm): the staged copies must be gone, finals verified.
        for m in &p.moves {
            assert!(m.to.exists());
            assert_eq!(file_sha256(&m.to).unwrap(), m.sha256);
        }
        let back = revert_to_original(&p, &data).unwrap();
        assert_eq!(back.len(), 2);
        assert!(src_dl.exists() && src_pic.exists());
        // Moves are sorted by `from` at freeze time — look the hash
        // up by path, never by position.
        for m in &p.moves {
            assert_eq!(file_sha256(&m.from).unwrap(), m.sha256);
        }
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&shm);
        let _ = fs::remove_dir_all(&data);
    }

    /// Write one moves-log line by hand (kill-window fixtures).
    fn log_line(
        data: &Path,
        hash: &str,
        from: &Path,
        to: &Path,
        staged: &Path,
        state: &str,
        sha: &str,
        size: u64,
    ) {
        append_move_line(
            data,
            &MoveLogEntry {
                ts: utc_now_secs(),
                proposal_hash: hash.to_string(),
                from: from.to_path_buf(),
                to: to.to_path_buf(),
                staged: staged.to_path_buf(),
                state: state.to_string(),
                sha256: sha.to_string(),
                size_bytes: size,
            },
        )
        .unwrap();
    }

    #[test]
    fn execute_writes_pre_move_line_before_the_move() {
        // Council 63 cond 2: even a same-disk rename must have its
        // log line BEFORE the move — the raw log must show `copying`
        // then `done` for the move, never `done` alone.
        let profile = test_profile("preline");
        let data = data_dir("preline");
        let src = profile.join("Downloads").join("a.jpg");
        write_file(&src, b"preline");
        let p = build_proposal(
            &[spec(src.clone(), profile.join("Pictures").join("a.jpg"))],
            &profile,
        )
        .unwrap();
        execute_proposal(&p, &profile, &data, None).unwrap();
        let raw = fs::read_to_string(data.join(MOVES_LOG)).unwrap();
        let states: Vec<String> = raw
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter_map(|v| v.get("state")?.as_str().map(|s| s.to_string()))
            .collect();
        assert_eq!(states, vec!["copying".to_string(), "done".to_string()]);
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    fn revert_copying_restores_completed_copy_when_source_gone() {
        // Council 63 cond 1: the kill window — copy done, source
        // deleted, `done` line never written. The staged copy is the
        // ONLY good copy: revert must restore it, never delete it.
        let profile = test_profile("killwin");
        let data = data_dir("killwin");
        let staged = profile.join("Downloads").join(".bimo-staging-1/00-a.jpg");
        write_file(&staged, b"only-good-copy");
        let sha = file_sha256(&staged).unwrap();
        let from = profile.join("Downloads").join("a.jpg"); // gone
        let to = profile.join("Pictures").join("a.jpg");
        log_line(&data, "h-killwin", &from, &to, &staged, STATE_COPYING, &sha, 14);
        let back = revert_by_hash("h-killwin", &data).unwrap();
        assert_eq!(back, vec![from.clone()]);
        assert!(from.exists(), "source must be restored from the staged copy");
        assert_eq!(file_sha256(&from).unwrap(), sha);
        assert!(!staged.exists(), "staged copy moved back, not left behind");
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    fn revert_installing_completed_install_reverts_from_to() {
        // Council 63 cond 2: staged gone but the final file exists
        // with a good hash — a completed install whose `confirmed`
        // line never landed. Revert from `to`, not an error.
        let profile = test_profile("inst-done");
        let data = data_dir("inst-done");
        let to = profile.join("Pictures").join("a.jpg");
        write_file(&to, b"installed");
        let sha = file_sha256(&to).unwrap();
        let from = profile.join("Downloads").join("a.jpg");
        let staged = profile.join("Downloads").join(".bimo-staging-1/00-a.jpg");
        log_line(&data, "h-instdone", &from, &to, &staged, STATE_INSTALLING, &sha, 9);
        let back = revert_by_hash("h-instdone", &data).unwrap();
        assert_eq!(back, vec![from.clone()]);
        assert!(from.exists() && file_sha256(&from).unwrap() == sha);
        assert!(!to.exists());
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    fn revert_installing_never_started_restores_staged() {
        // Install never started: `to` absent, staged intact.
        let profile = test_profile("inst-never");
        let data = data_dir("inst-never");
        let staged = profile.join("Downloads").join(".bimo-staging-1/00-a.jpg");
        write_file(&staged, b"staged-intact");
        let sha = file_sha256(&staged).unwrap();
        let from = profile.join("Downloads").join("a.jpg");
        let to = profile.join("Pictures").join("a.jpg");
        log_line(&data, "h-instnever", &from, &to, &staged, STATE_INSTALLING, &sha, 13);
        let back = revert_by_hash("h-instnever", &data).unwrap();
        assert_eq!(back, vec![from.clone()]);
        assert!(from.exists() && file_sha256(&from).unwrap() == sha);
        assert!(!staged.exists());
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    fn revert_done_with_staged_missing_but_final_present_reverts_from_to() {
        // Cond 2, same rule on a `done` line: staged gone, final
        // present with a good hash = completed install.
        let profile = test_profile("done-final");
        let data = data_dir("done-final");
        let to = profile.join("Pictures").join("a.jpg");
        write_file(&to, b"final-file");
        let sha = file_sha256(&to).unwrap();
        let from = profile.join("Downloads").join("a.jpg");
        let staged = profile.join("Downloads").join(".bimo-staging-1/00-a.jpg");
        log_line(&data, "h-donefinal", &from, &to, &staged, STATE_DONE, &sha, 10);
        let back = revert_by_hash("h-donefinal", &data).unwrap();
        assert_eq!(back, vec![from.clone()]);
        assert!(from.exists() && file_sha256(&from).unwrap() == sha);
        assert!(!to.exists());
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    fn revert_continues_past_a_failing_move() {
        // Council 63 cond 2: a revert never freezes at the first
        // failure — the good move still reverts, and the error names
        // the broken one.
        let profile = test_profile("nofreeze");
        let data = data_dir("nofreeze");
        let good_staged = profile.join("Downloads").join(".bimo-staging-1/00-good.jpg");
        write_file(&good_staged, b"good");
        let good_sha = file_sha256(&good_staged).unwrap();
        let good_from = profile.join("Downloads").join("good.jpg");
        let good_to = profile.join("Pictures").join("good.jpg");
        log_line(&data, "h-nofreeze", &good_from, &good_to, &good_staged, STATE_DONE, &good_sha, 4);
        // Broken move: staged AND final both gone — nothing to revert.
        let bad_from = profile.join("Downloads").join("bad.jpg");
        let bad_to = profile.join("Pictures").join("bad.jpg");
        let bad_staged = profile.join("Downloads").join(".bimo-staging-1/00-bad.jpg");
        log_line(&data, "h-nofreeze", &bad_from, &bad_to, &bad_staged, STATE_DONE, &"00".repeat(32), 4);
        let err = revert_by_hash("h-nofreeze", &data).unwrap_err();
        assert!(err.starts_with("revert-partial:"), "err: {}", err);
        assert!(err.contains("staged-missing:"), "err: {}", err);
        assert!(good_from.exists(), "good move must still revert");
        assert_eq!(file_sha256(&good_from).unwrap(), good_sha);
        assert!(!bad_from.exists(), "broken move must stay untouched");
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    fn scan_orphan_staging_reports_only_unlogged_files() {
        // Council 63 idea (a): the scan flags a staged file with no
        // log line, and never flags a logged staged file.
        let profile = test_profile("orphan");
        let data = data_dir("orphan");
        let src = profile.join("Downloads").join("a.jpg");
        write_file(&src, b"logged");
        let p = build_proposal(
            &[spec(src.clone(), profile.join("Pictures").join("a.jpg"))],
            &profile,
        )
        .unwrap();
        execute_proposal(&p, &profile, &data, None).unwrap();
        let logged_staged = p.staging_dir.join("00-a.jpg");
        assert!(logged_staged.exists());
        // An orphan staged file in a different staging dir.
        let orphan_dir = profile.join("Downloads").join(".bimo-staging-999");
        fs::create_dir_all(&orphan_dir).unwrap();
        let orphan = orphan_dir.join("orphan.bin");
        write_file(&orphan, b"orphan-bytes");
        let roots = allowed_roots(&profile);
        let report = scan_orphan_staging(&roots, &data);
        let orphans = report["orphans"].as_array().unwrap();
        assert_eq!(orphans.len(), 1, "report: {}", report);
        assert!(orphans[0]["path"].as_str().unwrap().ends_with("orphan.bin"));
        assert_eq!(orphans[0]["size_bytes"], 12);
        assert!(!report.to_string().contains("00-a.jpg"), "logged file flagged: {}", report);
        // The restart report file was written into the agent data dir.
        let report_written = fs::read_dir(&data).unwrap().any(|f| {
            f.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("organize.restart-report-")
        });
        assert!(report_written, "restart report file missing");
        let _ = fs::remove_dir_all(&profile);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    #[cfg(unix)]
    fn confirm_cross_disk_deletes_partial_on_copy_failure() {
        // Council 63 cond 3: deterministic ENOSPC — a 1 MB tmpfs as
        // the Pictures volume, a 5 MB file to install. The copy must
        // fail mid-write and the partial destination must be deleted
        // by confirm. Graceful skip when the mount is unavailable.
        let mnt = std::env::temp_dir().join(format!(
            "bimo-organize-tinyfs-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&mnt);
        fs::create_dir_all(&mnt).unwrap();
        let mount_args: Vec<String> = ["-t", "tmpfs", "-o", "size=1M", "tmpfs"]
            .iter().map(|a| a.to_string())
            .chain(std::iter::once(mnt.to_string_lossy().to_string()))
            .collect();
        let mounted = crate::brake::BrakeContext::test_fixture()
            .permit("mount", &mount_args)
            .and_then(|permit| crate::brake::run_output_bounded(permit, 64 * 1024, std::time::Duration::from_secs(30)))
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !mounted {
            eprintln!("SKIP confirm_cross_disk_deletes_partial_on_copy_failure: tmpfs mount unavailable");
            let _ = fs::remove_dir_all(&mnt);
            return;
        }
        let result = (|| -> Result<(), String> {
            let profile = test_profile("enospc");
            let data = data_dir("enospc");
            fs::remove_dir_all(profile.join("Pictures")).unwrap();
            std::os::unix::fs::symlink(&mnt, profile.join("Pictures"))
                .map_err(|e| e.to_string())?;
            let src = profile.join("Downloads").join("big.bin");
            write_file(&src, &vec![0xCDu8; 5 * 1024 * 1024]);
            let p = build_proposal(
                &[spec(src.clone(), profile.join("Pictures").join("big.bin"))],
                &profile,
            )?;
            execute_proposal(&p, &profile, &data, None)?;
            let staged = p.staging_dir.join("00-big.bin");
            if !staged.exists() {
                return Err("staged missing before confirm".into());
            }
            match confirm_proposal(&p, &profile, &data) {
                Ok(_) => return Err("confirm should have failed on ENOSPC".into()),
                Err(e) if e.contains("copy to final") => {}
                Err(e) => return Err(format!("wrong confirm error: {}", e)),
            }
            if p.moves[0].to.exists() {
                return Err("partial destination survived a failed confirm".into());
            }
            if !staged.exists() {
                return Err("staged file deleted by a failed confirm".into());
            }
            let sha = file_sha256(&staged)?;
            if sha != p.moves[0].sha256 {
                return Err("staged hash changed".into());
            }
            let _ = fs::remove_dir_all(&profile);
            let _ = fs::remove_dir_all(&data);
            Ok(())
        })();
        // Always unmount, even on failure.
        if let Ok(permit) = crate::brake::BrakeContext::test_fixture()
            .permit("umount", &[mnt.to_string_lossy().to_string()])
        {
            let _ = crate::brake::run_output_bounded(permit, 64 * 1024, std::time::Duration::from_secs(30));
        }
        let _ = fs::remove_dir_all(&mnt);
        result.unwrap();
    }
}
