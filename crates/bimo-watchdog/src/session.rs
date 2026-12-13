//! User-session launch spike — council 59 condition 5.
//!
//! The problem (session-0 isolation): a Windows service runs in
//! session 0, which has no desktop. Launching the agent directly from
//! the service would strand it there. The mechanism:
//! `WTSEnumerateSessions` → the active console session →
//! `WTSQueryUserToken` → `CreateProcessAsUser` with the copied token.
//!
//! This module is the SPIKE, run by `watchdog-session-spike` on the
//! real runner in cycle 119. Its report decides the v1 choice:
//! - `launched == true` => session launch works on a service host;
//!   `session_launch: true` becomes the v1 default.
//! - otherwise => the documented fallback (a user-session autostart
//!   program that launches the agent and reports to the watchdog) is
//!   chosen instead, and the spike report says so explicitly.
//! The spike never guesses: when the runner has no interactive
//! session at all, it records `fallback_needed: true` with the reason
//! instead of failing the run on a missing desktop.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpikeReport {
  pub schema: u32,
  pub sessions_found: Vec<u32>,
  pub active_session: Option<u32>,
  pub token_acquired: bool,
  pub launched: bool,
  pub launch_error: Option<String>,
  pub child_exit_code: Option<u32>,
  pub fallback_needed: bool,
  pub note: String,
}

#[cfg(windows)]
mod imp {
  use super::SpikeReport;
  use windows::core::{PCWSTR, PWSTR};
  use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
  use windows::Win32::System::RemoteDesktop::{
    WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQueryUserToken,
    WTS_SESSION_INFOW,
  };
  use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetExitCodeProcess, OpenProcess, WaitForSingleObject,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
  };

  fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
  }

  pub fn enumerate_sessions() -> Vec<u32> {
    let mut out = Vec::new();
    unsafe {
      let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
      let mut count: u32 = 0;
      if WTSEnumerateSessionsW(None, 0, 1, &mut info, &mut count).is_ok() {
        for i in 0..count as usize {
          let s = &*info.add(i);
          out.push(s.SessionId);
        }
        WTSFreeMemory(info as *mut _ as *mut core::ffi::c_void);
      }
    }
    out
  }

  pub fn active_console_session() -> Option<u32> {
    let id = unsafe { WTSGetActiveConsoleSessionId() };
    if id == 0xFFFF_FFFF {
      None
    } else {
      Some(id)
    }
  }

  /// Launch `cmdline` as the user of `session_id`. Returns the child PID.
  pub fn launch_in_session(session_id: u32, cmdline: &str) -> Result<u32, String> {
    unsafe {
      let mut token = HANDLE::default();
      WTSQueryUserToken(session_id, &mut token)
        .map_err(|e| format!("WTSQueryUserToken({session_id}) failed: {e} (code {})", e.code().0))?;
      let mut desktop = wide("winsta0\\default");
      let mut si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        lpDesktop: PWSTR(desktop.as_mut_ptr()),
        ..Default::default()
      };
      let mut pi = PROCESS_INFORMATION::default();
      let mut cmd_w = wide(cmdline);
      let r = CreateProcessAsUserW(
        Some(token),
        PCWSTR::null(),
        Some(PWSTR(cmd_w.as_mut_ptr())),
        None,
        None,
        false,
        windows::Win32::System::Threading::PROCESS_CREATION_FLAGS(0),
        None,
        None,
        &mut si,
        &mut pi,
      );
      let _ = CloseHandle(token);
      r.map_err(|e| format!("CreateProcessAsUserW failed: {e}"))?;
      let _ = CloseHandle(pi.hThread);
      let _ = CloseHandle(pi.hProcess);
      Ok(pi.dwProcessId)
    }
  }

  pub fn launch_in_active_session(cmdline: &str) -> Result<u32, String> {
    let session = active_console_session()
      .ok_or_else(|| "no active console session".to_string())?;
    launch_in_session(session, cmdline)
  }

  pub fn run_spike() -> SpikeReport {
    let sessions = enumerate_sessions();
    let active = active_console_session();
    let mut report = SpikeReport {
      schema: 1,
      sessions_found: sessions,
      active_session: active,
      token_acquired: false,
      launched: false,
      launch_error: None,
      child_exit_code: None,
      fallback_needed: false,
      note: String::new(),
    };
    let Some(session) = active else {
      report.fallback_needed = true;
      report.note = "no active console session on this host; session launch cannot be proven here — autostart fallback applies".to_string();
      return report;
    };
    // Prove the token step separately from the launch step, and keep
    // the raw error code: it tells WHY the token failed (1314 =
    // privilege not held, 5 = access denied, ...).
    let mut token_err: Option<String> = None;
    let token_ok = unsafe {
      let mut token = HANDLE::default();
      match WTSQueryUserToken(session, &mut token) {
        Ok(()) => {
          let _ = CloseHandle(token);
          true
        }
        Err(e) => {
          token_err = Some(format!("{e} (code {})", e.code().0));
          false
        }
      }
    };
    report.token_acquired = token_ok;
    if !token_ok {
      report.fallback_needed = true;
      report.launch_error = Some(format!("WTSQueryUserToken failed: {}", token_err.unwrap_or_default()));
      report.note = "token acquisition failed in this session; autostart fallback applies".to_string();
      return report;
    }
    // The child only proves the launch path: it exits 42 at once.
    match launch_in_session(session, "cmd.exe /c exit 42") {
      Ok(pid) => {
        report.launched = true;
        // Wait briefly for the exit code (best effort; the launch
        // itself is the proof, the code is a bonus).
        unsafe {
          let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
          if let Ok(h) = h {
            if WaitForSingleObject(h, 10_000) == WAIT_OBJECT_0 {
              let mut code: u32 = 0;
              if GetExitCodeProcess(h, &mut code).is_ok() {
                report.child_exit_code = Some(code);
              }
            }
            let _ = CloseHandle(h);
          }
        }
        report.note = "session launch works on this host".to_string();
      }
      Err(e) => {
        report.launch_error = Some(e);
        report.fallback_needed = true;
        report.note = "CreateProcessAsUser failed; autostart fallback applies".to_string();
      }
    }
    report
  }
}

#[cfg(windows)]
pub use imp::{active_console_session, enumerate_sessions, launch_in_active_session, launch_in_session, run_spike};

#[cfg(not(windows))]
pub fn run_spike() -> SpikeReport {
  SpikeReport {
    schema: 1,
    sessions_found: vec![],
    active_session: None,
    token_acquired: false,
    launched: false,
    launch_error: Some("session launch is Windows-only".to_string()),
    child_exit_code: None,
    fallback_needed: true,
    note: "non-Windows host: the spike cannot run here; it must run on the Windows runner".to_string(),
  }
}

#[cfg(not(windows))]
pub fn launch_in_active_session(_cmdline: &str) -> Result<u32, String> {
  Err("session launch is Windows-only".to_string())
}
