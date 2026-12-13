//! Trust anchor (`watchdog.json`) — council 59 condition 5.
//!
//! Lives in the guardian data dir itself (never in a folder the
//! low-privilege games account can write). Only the installer writes
//! it. Before every relaunch the watchdog verifies the agent binary:
//! the path pinned in the file + its SHA-256 must match. Any other
//! binary is refused and logged as `watchdog.binary_rejected`.
//!
//! Format:
//! `{"schema": 1, "agent_path": "<abs path to bimo-agent.exe>",
//!   "agent_args": ["--serve"], "agent_sha256": "<hex>",
//!   "shadow": false, "data_dir": "<abs path>",
//!   "session_launch": false}`.
//! `session_launch: true` selects the user-session launch
//! (`WTSQueryUserToken` + `CreateProcessAsUser`); `false` launches
//! directly from the service. The spike (cycle 119) decides which one
//! v1 uses; the flag stays so the choice can flip without a rebuild.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogConfig {
  pub schema: u32,
  pub agent_path: PathBuf,
  #[serde(default)]
  pub agent_args: Vec<String>,
  pub agent_sha256: String,
  #[serde(default)]
  pub shadow: bool,
  #[serde(default)]
  pub data_dir: PathBuf,
  #[serde(default)]
  pub session_launch: bool,
}

impl WatchdogConfig {
  pub fn load(path: &Path) -> Result<Self, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let cfg: WatchdogConfig = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    if cfg.schema != 1 {
      return Err(format!("watchdog.json schema {} != 1", cfg.schema));
    }
    if cfg.agent_sha256.len() != 64 || !cfg.agent_sha256.chars().all(|c| c.is_ascii_hexdigit()) {
      return Err("watchdog.json agent_sha256 must be 64 hex chars".to_string());
    }
    if !cfg.agent_path.is_absolute() {
      return Err("watchdog.json agent_path must be absolute".to_string());
    }
    Ok(cfg)
  }

  /// Verify the pinned binary's SHA-256. `false` (with the reason)
  /// means: refuse the launch, log `watchdog.binary_rejected`.
  pub fn verify_binary(&self) -> Result<(), String> {
    let bytes = fs::read(&self.agent_path).map_err(|e| format!("cannot read agent binary: {e}"))?;
    let mut h = Sha256::new();
    h.update(&bytes);
    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if got.eq_ignore_ascii_case(&self.agent_sha256) {
      Ok(())
    } else {
      Err(format!("agent binary hash mismatch: got {got}, pinned {}", self.agent_sha256))
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::path::PathBuf;

  fn tmpdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("bimo-watchdog-test-{name}"));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
  }

  #[test]
  fn load_and_verify() {
    let dir = tmpdir("config");
    let bin = dir.join("agent.exe");
    fs::write(&bin, b"fake-agent-binary").unwrap();
    let mut h = Sha256::new();
    h.update(b"fake-agent-binary");
    let hash: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let cfg_path = dir.join("watchdog.json");
    let cfg_json = serde_json::json!({
      "schema": 1,
      "agent_path": bin.to_string_lossy(),
      "agent_args": ["--serve"],
      "agent_sha256": hash,
      "shadow": false,
      "data_dir": dir.to_string_lossy(),
      "session_launch": false,
    });
    fs::write(&cfg_path, cfg_json.to_string()).unwrap();
    let cfg = WatchdogConfig::load(&cfg_path).unwrap();
    assert!(cfg.verify_binary().is_ok());
    // tampered binary is refused
    fs::write(&bin, b"tampered").unwrap();
    assert!(cfg.verify_binary().is_err());
    // bad schema / bad hash / relative path are rejected at load
    let bad = serde_json::json!({ "schema": 2, "agent_path": bin.to_string_lossy(), "agent_sha256": hash });
    fs::write(&cfg_path, bad.to_string()).unwrap();
    assert!(WatchdogConfig::load(&cfg_path).is_err());
    let bad2 = serde_json::json!({ "schema": 1, "agent_path": "relative.exe", "agent_sha256": hash });
    fs::write(&cfg_path, bad2.to_string()).unwrap();
    assert!(WatchdogConfig::load(&cfg_path).is_err());
    let _ = fs::remove_dir_all(&dir);
  }
}
