//! OS process operations for the watchdog (Windows only; the daemon
//! is a Windows service).
//!
//! - `pid_is_agent`: liveness check used before any graceful stop or
//!   relaunch. The PID from the heartbeat is verified against the
//!   pinned agent binary's exe path — a bare PID check cannot tell a
//!   dead agent from a PID recycled by another process (run 2). A
//!   failed check returns `None` (unknown) — the decision engine
//!   then waits instead of relaunching blind.
//! - `pid_alive`: the raw PID liveness check (kept for completeness;
//!   the daemon uses `pid_is_agent`).
//! - `kill_tree`: terminate a process and its whole tree (the force
//!   kill after a graceful stop expires).
//! - `launch`: start the pinned agent binary, directly or in the
//!   user's session (session launch, see `session.rs`).
//! - `acquire_singleton`: the `Global\BIMO-Watchdog-Singleton` mutex —
//!   a second watchdog logs `watchdog.second_instance` and exits.
//! - `agent_running_by_path`: the exe-path snapshot — the second
//!   opinion (run 3). Returns `PathCheck`: `Absent` (no process runs
//!   the pinned binary), `Present` (one does), or `Unknown` (the
//!   snapshot itself failed, OR a process whose file name matches the
//!   agent binary could not be opened to read its full path —
//!   council 60, condition 3: an unreadable process is "unknown",
//!   never "absent", because it might be the agent under another
//!   account). Processes with a different file name are safely
//!   skipped: the snapshot entry already carries the file name, so
//!   no open is needed to exclude them.
//! - `acquire_agent_singleton`: the `Global\BIMO-Agent-Singleton`
//!   mutex — the agent holds it for its whole lifetime; a second
//!   agent copy exits at once (council 60, idea (a): the last-resort
//!   net against a twin agent). The watchdog never creates it, it
//!   only relies on the agent holding it.
//!
//! On non-Windows these are stubs: the crate still compiles and its
//! pure logic is testable, but the daemon cannot act.

#[cfg(windows)]
mod imp {
  use crate::config::WatchdogConfig;
  use windows::core::{PCWSTR, PWSTR};
  use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, STILL_ACTIVE};
  use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
  };
  use windows::Win32::System::Threading::{
    CreateMutexW, CreateProcessW, GetExitCodeProcess, OpenProcess, QueryFullProcessImageNameW,
    TerminateProcess, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, STARTUPINFOW,
  };

  fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
  }

  pub fn pid_alive(pid: u32) -> Option<bool> {
    unsafe {
      let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
      let h = match h {
        Ok(h) => h,
        Err(e) => {
          // 87 = ERROR_INVALID_PARAMETER: no such process.
          if e.code().0 == 87 { return Some(false); }
          return None;
        }
      };
      let mut code: u32 = 0;
      let ok = GetExitCodeProcess(h, &mut code).is_ok();
      let _ = CloseHandle(h);
      if !ok {
        return None;
      }
      Some(code == STILL_ACTIVE.0 as u32)
    }
  }

  /// Is the process with this PID the agent at `exe_path`? Opens the
  /// process, reads its image path and compares it (case-insensitive)
  /// to the pinned agent binary. Returns:
  /// - `Some(true)` — the PID is alive AND its exe is the agent.
  /// - `Some(false)` — the PID is dead (OpenProcess 87), the process
  ///   exited, or the PID now belongs to a different exe (reuse).
  /// - `None` — the check itself failed (unknown, never "dead").
  ///
  /// A bare PID liveness check cannot tell a dead agent from a PID
  /// recycled by another process: on a busy runner the PID can be
  /// reused within seconds, and a stale "alive" either stalls the
  /// watchdog in a graceful-stop/kill-fail loop (run 2, S2: 1 attempt
  /// in 120s, no cap) or, worse, terminates an innocent process.
  /// The path check closes that hole: the daemon feeds only this
  /// verified answer to the decision engine.
  pub fn pid_is_agent(pid: u32, exe_path: &std::path::Path) -> Option<bool> {
    let want = exe_path.to_string_lossy().to_lowercase();
    unsafe {
      let h = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
        Ok(h) => h,
        Err(e) => {
          if e.code().0 == 87 { return Some(false); }
          return None;
        }
      };
      let mut buf = [0u16; 1024];
      let mut len: u32 = buf.len() as u32;
      let path = match QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) {
        Ok(()) => String::from_utf16_lossy(&buf[..len as usize]).to_lowercase(),
        Err(_) => {
          let _ = CloseHandle(h);
          return None;
        }
      };
      let mut code: u32 = 0;
      let ok = GetExitCodeProcess(h, &mut code).is_ok();
      let _ = CloseHandle(h);
      if !ok {
        return None;
      }
      if path != want {
        return Some(false);
      }
      Some(code == STILL_ACTIVE.0 as u32)
    }
  }

  fn children_of(pid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    unsafe {
      let snap = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
        Ok(h) => h,
        Err(_) => return out,
      };
      let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
      if Process32FirstW(snap, &mut entry).is_ok() {
        loop {
          if entry.th32ParentProcessID == pid {
            out.push(entry.th32ProcessID);
          }
          if Process32NextW(snap, &mut entry).is_err() {
            break;
          }
        }
      }
      let _ = CloseHandle(snap);
    }
    out
  }

  pub fn kill_tree(pid: u32) -> Result<(), String> {
    for child in children_of(pid) {
      let _ = kill_tree(child);
    }
    unsafe {
      let h = OpenProcess(PROCESS_TERMINATE, false, pid)
        .map_err(|e| format!("open process {pid} for kill: {e}"))?;
      let r = TerminateProcess(h, 1);
      let _ = CloseHandle(h);
      r.map_err(|e| format!("terminate {pid}: {e}"))?;
    }
    Ok(())
  }

  pub fn launch(cfg: &WatchdogConfig) -> Result<u32, String> {
    let mut cmd = format!("\"{}\"", cfg.agent_path.display());
    for a in &cfg.agent_args {
      cmd.push(' ');
      cmd.push_str(a);
    }
    if cfg.session_launch {
      return crate::session::launch_in_active_session(&cmd);
    }
    unsafe {
      let mut si = STARTUPINFOW { cb: std::mem::size_of::<STARTUPINFOW>() as u32, ..Default::default() };
      let mut pi = PROCESS_INFORMATION::default();
      let mut cmd_w = wide(&cmd);
      CreateProcessW(
        PCWSTR::null(),
        Some(PWSTR(cmd_w.as_mut_ptr())),
        None,
        None,
        false,
        PROCESS_CREATION_FLAGS(0),
        None,
        None,
        &mut si,
        &mut pi,
      )
      .map_err(|e| format!("CreateProcessW failed: {e}"))?;
      let _ = CloseHandle(pi.hThread);
      let _ = CloseHandle(pi.hProcess);
      Ok(pi.dwProcessId)
    }
  }

  pub fn acquire_singleton() -> bool {
    unsafe {
      let name = wide("Global\\BIMO-Watchdog-Singleton");
      match CreateMutexW(None, false, PCWSTR(name.as_ptr())) {
        Ok(handle) => {
          // Leak the handle on purpose: the mutex must live for the
          // whole process lifetime. A second instance sees
          // ERROR_ALREADY_EXISTS.
          std::mem::forget(handle);
          windows::Win32::Foundation::GetLastError() != ERROR_ALREADY_EXISTS
        }
        Err(_) => false,
      }
    }
  }

  /// The answer of the exe-path snapshot (the second opinion).
  /// `Unknown` is fail-closed: the caller waits, it never launches
  /// on an `Unknown`.
  #[derive(Debug, Clone, Copy, PartialEq)]
  pub enum PathCheck {
    /// No process runs the pinned agent binary.
    Absent,
    /// A process runs the pinned agent binary (full path matched).
    Present,
    /// Cannot tell: the snapshot itself failed, or a process whose
    /// file name matches the agent binary could not be opened to
    /// read its full path (council 60, condition 3 — it might be
    /// the agent under another account, so it is "unknown", never
    /// "absent").
    Unknown,
  }

  /// Is ANY process currently running the binary at `exe_path`?
  /// Matched by full exe path (case-insensitive), not by PID — this
  /// is the guard for the missing-heartbeat bootstrap case and the
  /// second opinion when the PID check fails (run 3). A process
  /// whose file name does not match the agent binary is skipped
  /// without opening it (the snapshot entry already carries the
  /// file name); a same-name process that cannot be opened makes
  /// the whole answer `Unknown` — it might be the agent under
  /// another account (§18.7), and a blind "absent" could launch a
  /// second live agent.
  pub fn agent_running_by_path(exe_path: &std::path::Path) -> PathCheck {
    use windows::Win32::System::Threading::QueryFullProcessImageNameW;
    let want = exe_path.to_string_lossy().to_lowercase();
    let want_name = exe_path
      .file_name()
      .map(|n| n.to_string_lossy().to_lowercase())
      .unwrap_or_default();
    unsafe {
      let snap = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
        Ok(h) => h,
        Err(_) => return PathCheck::Unknown,
      };
      let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
      let mut found = false;
      let mut blind = false;
      if Process32FirstW(snap, &mut entry).is_ok() {
        loop {
          let pid = entry.th32ProcessID;
          if pid != 0 {
            // The snapshot entry carries the file name with no open
            // needed: a different name excludes the process outright.
            let name = String::from_utf16_lossy(&entry.szExeFile)
              .trim_end_matches('\0')
              .to_lowercase();
            if name == want_name {
              match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                Ok(h) => {
                  let mut buf = [0u16; 1024];
                  let mut len: u32 = buf.len() as u32;
                  if QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).is_ok() {
                    let got = String::from_utf16_lossy(&buf[..len as usize]).to_lowercase();
                    if got == want {
                      found = true;
                    }
                  } else {
                    // Same file name, path unreadable: it might be
                    // the agent under another account.
                    blind = true;
                  }
                  let _ = CloseHandle(h);
                }
                Err(_) => blind = true,
              }
            }
          }
          if found || Process32NextW(snap, &mut entry).is_err() {
            break;
          }
        }
      }
      let _ = CloseHandle(snap);
      if found {
        PathCheck::Present
      } else if blind {
        PathCheck::Unknown
      } else {
        PathCheck::Absent
      }
    }
  }

  /// The agent's single-instance mutex (`Global\BIMO-Agent-Singleton`,
  /// council 60 idea (a)). The agent calls this once at startup and
  /// holds the mutex for its whole lifetime; a second agent copy
  /// gets `false` and must exit at once without touching the
  /// heartbeat or the exit file. Same `Global\` pattern as the
  /// watchdog's own singleton (proven on the runner in cycle 119).
  pub fn acquire_agent_singleton() -> bool {
    unsafe {
      let name = wide("Global\\BIMO-Agent-Singleton");
      match CreateMutexW(None, false, PCWSTR(name.as_ptr())) {
        Ok(handle) => {
          // Leak the handle on purpose: the mutex must live for the
          // whole process lifetime.
          std::mem::forget(handle);
          windows::Win32::Foundation::GetLastError() != ERROR_ALREADY_EXISTS
        }
        Err(_) => false,
      }
    }
  }
}

#[cfg(windows)]
pub use imp::{acquire_agent_singleton, acquire_singleton, agent_running_by_path, kill_tree, launch, pid_alive, pid_is_agent, PathCheck};

#[cfg(not(windows))]
pub fn pid_alive(_pid: u32) -> Option<bool> {
  None
}

#[cfg(not(windows))]
pub fn pid_is_agent(_pid: u32, _exe_path: &std::path::Path) -> Option<bool> {
  None
}

#[cfg(not(windows))]
pub fn kill_tree(_pid: u32) -> Result<(), String> {
  Err("kill_tree is Windows-only".to_string())
}

#[cfg(not(windows))]
pub fn launch(_cfg: &crate::config::WatchdogConfig) -> Result<u32, String> {
  Err("launch is Windows-only".to_string())
}

#[cfg(not(windows))]
pub fn acquire_singleton() -> bool {
  true
}

#[cfg(not(windows))]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PathCheck {
  Absent,
  Present,
  Unknown,
}

#[cfg(not(windows))]
pub fn agent_running_by_path(_exe_path: &std::path::Path) -> PathCheck {
  PathCheck::Unknown
}

#[cfg(not(windows))]
pub fn acquire_agent_singleton() -> bool {
  true
}
