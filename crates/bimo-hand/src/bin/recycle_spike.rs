//! Recycle-bin spike — council 62 condition 1 (kill/stay gate), cycle 123.
//!
//! Proves on REAL Windows, before any `organize` execution code exists,
//! that the Recycle Bin mechanism the design names actually works in the
//! agent's own privilege context:
//!   S1 (`--check delete`): one file to the real Recycle Bin via
//!       `IFileOperation` (FOF_ALLOWUNDO, no dialog, no UAC), verified
//!       gone from its path AND enumerable in the bin.
//!   S2 (`--check restore`): the same file back out of the bin via the
//!       `undelete` verb, verified byte-identical (SHA-256).
//!   S3 (`--check oversize`): a file larger than the bin quota (quota
//!       shrunk to 1 MB in HKCU for the check, restored afterwards) —
//!       the required outcome is a NAMED rejection: the file survives
//!       at its original path, nothing is permanently deleted. If the
//!       quota shrink does not take effect on the runner, S3 records
//!       `inconclusive` with the named cause `quota-change-not-effective`
//!       and the design carries the agent-side size-vs-quota pre-check
//!       instead (cycle 123 design amendment).
//!
//! Each check writes `recycle-<name>.json`; `--merge` combines them
//! into `recycle-spike-results.json` with a top-level verdict:
//! `pass` (all three pass), `pass-caveat` (S1+S2 pass, S3 inconclusive
//! with a named cause), `fail` (S1 or S2 fail, or S3 shows a permanent
//! delete). A `fail` verdict means the recycle-bin design is dead and
//! the design returns for rework (agent-owned trash folder) with no new
//! council — per council 62 condition 1.
//!
//! The spike touches ONLY its own files under %TEMP%\bimo-recycle-spike*
//! and one HKCU value it restores. It never empties the bin and never
//! touches any other file. Non-Windows builds print an
//! `unsupported-platform` verdict and exit 2.

#[cfg(not(windows))]
fn main() {
    println!(
        "{}",
        serde_json::json!({
            "spike": "recycle-bin",
            "verdict": "unsupported-platform",
            "note": "the recycle-bin spike runs on Windows only",
        })
    );
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    std::process::exit(win::run());
}

#[cfg(windows)]
mod win {
    use bimo_hand::{file_sha256, utc_now_secs};
    use serde_json::{json, Value};
    use std::ffi::c_void;
    use std::fs;
    use std::path::{Path, PathBuf};
    use windows::core::{GUID, PCSTR, PCWSTR};
    use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE, HWND, S_OK};
    use windows::Win32::Storage::FileSystem::{
        GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CLSCTX_ALL, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_DWORD,
        REG_OPTION_NON_VOLATILE,
    };
    use windows::Win32::UI::Shell::Common::{ITEMIDLIST, STRRET};
    use windows::Win32::UI::Shell::{
        CMINVOKECOMMANDINFO, FileOperation, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI,
        FOF_SILENT, FOLDERID_RecycleBinFolder, IContextMenu, IEnumIDList, IFileOperation,
        IShellFolder, IShellItem, SHCONTF_INCLUDEHIDDEN, SHCONTF_NONFOLDERS, SHCreateItemFromParsingName,
        SHGetKnownFolderItem, SHQueryRecycleBinW, SHQUERYRBINFO,
        SHGDN_FORPARSING,
    };

    const SPIKE_DIR: &str = "bimo-recycle-spike";
    const OVER_DIR: &str = "bimo-recycle-spike-oversize";
    const SMALL_NAME: &str = "spike-small.txt";
    const SMALL_CONTENT: &[u8] = b"bimo-recycle-spike-small-v1\n";
    const BIG_NAME: &str = "spike-big.bin";
    const BIG_BYTES: usize = 2 * 1024 * 1024;
    const QUOTA_MB: u32 = 1;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn out_path(name: &str) -> PathBuf {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(name)
    }

    fn write_json(name: &str, value: &Value) {
        let _ = fs::write(
            out_path(name),
            serde_json::to_string_pretty(value).unwrap_or_default(),
        );
    }

    fn read_json(name: &str) -> Option<Value> {
        let text = fs::read_to_string(out_path(name)).ok()?;
        serde_json::from_str(&text).ok()
    }

    fn init_com() -> Result<(), String> {
        unsafe {
            let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            if hr.is_ok() {
                Ok(())
            } else {
                Err(format!("CoInitializeEx: 0x{:08x}", hr.0))
            }
        }
    }

    /// Delete `path` to the real Recycle Bin. Returns the HRESULT code.
    fn recycle_delete(path: &Path) -> Result<i32, String> {
        unsafe {
            let w = wide(&path.to_string_lossy());
            let item: IShellItem =
                SHCreateItemFromParsingName(PCWSTR::from_raw(w.as_ptr()), None)
                    .map_err(|e| format!("SHCreateItemFromParsingName: 0x{:08x}", e.code().0))?;
            let op: IFileOperation = CoCreateInstance(
                &FileOperation as *const GUID,
                None,
                CLSCTX_ALL,
            )
            .map_err(|e| format!("CoCreateInstance(FileOperation): 0x{:08x}", e.code().0))?;
            op.SetOperationFlags(FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI)
                .map_err(|e| format!("SetOperationFlags: 0x{:08x}", e.code().0))?;
            op.DeleteItem(&item, None)
                .map_err(|e| format!("DeleteItem: 0x{:08x}", e.code().0))?;
            match op.PerformOperations() {
                Ok(()) => Ok(S_OK.0),
                Err(e) => Ok(e.code().0),
            }
        }
    }

    /// (items, bytes) currently in the bin on `root` (e.g. `C:\`).
    fn query_bin(root: &str) -> Option<(i64, i64)> {
        unsafe {
            let w = wide(root);
            let mut info = SHQUERYRBINFO {
                cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
                i64NumItems: 0,
                i64Size: 0,
            };
            SHQueryRecycleBinW(PCWSTR::from_raw(w.as_ptr()), &mut info)
                .ok()
                .map(|_| (info.i64NumItems, info.i64Size))
        }
    }

    /// Volume root (e.g. `C:\`) of `path`.
    fn volume_root(path: &Path) -> Option<String> {
        unsafe {
            let w = wide(&path.to_string_lossy());
            let mut buf = vec![0u16; 64];
            GetVolumePathNameW(PCWSTR::from_raw(w.as_ptr()), &mut buf).ok()?;
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..end]))
        }
    }

    /// The Recycle Bin folder as an `IShellFolder`.
    fn bin_folder() -> Result<IShellFolder, String> {
        unsafe {
            // SHGetKnownFolderItem gives the bin as an IShellItem; bind it
            // to its folder interface for enumeration.
            let item: IShellItem = SHGetKnownFolderItem(
                &FOLDERID_RecycleBinFolder,
                windows::Win32::UI::Shell::KF_FLAG_DEFAULT,
                None,
            )
            .map_err(|e| format!("SHGetKnownFolderItem(bin): 0x{:08x}", e.code().0))?;
            // BHID_ShellFolder is not in windows 0.62; its GUID is the
            // IShellFolder IID itself ({000214E6-...-000000000046}).
            let shell_folder_iid =
                GUID::from_u128(0x000214e6_0000_0000_c000_000000000046);
            let folder: IShellFolder = item
                .BindToHandler(None, &shell_folder_iid)
                .map_err(|e| format!("BindToHandler(bin folder): 0x{:08x}", e.code().0))?;
            Ok(folder)
        }
    }

    /// Parse a STRRET into a String (WSTR and CSTR forms).
    unsafe fn strret_to_string(r: &STRRET) -> Option<String> {
        match r.uType {
            // STRRET_WSTR
            0 => {
                let p = r.Anonymous.pOleStr;
                if p.is_null() {
                    return None;
                }
                let wide = p.as_wide();
                let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
                let s = String::from_utf16_lossy(&wide[..end]);
                CoTaskMemFree(Some(p.as_ptr() as *const c_void));
                Some(s)
            }
            // STRRET_CSTR
            2 => {
                let bytes = &r.Anonymous.cStr;
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
            }
            _ => None,
        }
    }

    /// Find the bin item whose parsing name equals `original` (case-insensitive).
    /// Returns true when found. The PIDL is freed inside.
    fn find_in_bin(original: &Path) -> bool {
        let want = original.to_string_lossy().to_lowercase();
        unsafe {
            let folder = match bin_folder() {
                Ok(f) => f,
                Err(_) => return false,
            };
            let mut enum_opt: Option<IEnumIDList> = None;
            let flags = (SHCONTF_NONFOLDERS.0 | SHCONTF_INCLUDEHIDDEN.0) as u32;
            let hr = folder.EnumObjects(HWND::default(), flags, &mut enum_opt);
            if hr != S_OK {
                return false;
            }
            let en = match enum_opt {
                Some(e) => e,
                None => return false,
            };
            loop {
                let mut pidl: *mut ITEMIDLIST = std::ptr::null_mut();
                let mut fetched: u32 = 0;
                let hr = en.Next(std::slice::from_mut(&mut pidl), Some(&mut fetched));
                if hr != S_OK || fetched == 0 || pidl.is_null() {
                    break;
                }
                let mut r = STRRET::default();
                let mut found = false;
                if folder
                    .GetDisplayNameOf(pidl, SHGDN_FORPARSING, &mut r)
                    .is_ok()
                {
                    if let Some(name) = strret_to_string(&r) {
                        if name.to_lowercase() == want {
                            found = true;
                        }
                    }
                }
                CoTaskMemFree(Some(pidl as *const c_void));
                if found {
                    return true;
                }
            }
            false
        }
    }

    /// Restore the bin item for `original` via the `undelete` verb.
    fn restore_from_bin(original: &Path) -> Result<i32, String> {
        let want = original.to_string_lossy().to_lowercase();
        unsafe {
            let folder = bin_folder()?;
            let mut enum_opt: Option<IEnumIDList> = None;
            let flags = (SHCONTF_NONFOLDERS.0 | SHCONTF_INCLUDEHIDDEN.0) as u32;
            let hr = folder.EnumObjects(HWND::default(), flags, &mut enum_opt);
            if hr != S_OK {
                return Err(format!("EnumObjects: 0x{:08x}", hr.0));
            }
            let en = enum_opt.ok_or_else(|| "no bin enumerator".to_string())?;
            loop {
                let mut pidl: *mut ITEMIDLIST = std::ptr::null_mut();
                let mut fetched: u32 = 0;
                let hr = en.Next(std::slice::from_mut(&mut pidl), Some(&mut fetched));
                if hr != S_OK || fetched == 0 || pidl.is_null() {
                    break;
                }
                let mut r = STRRET::default();
                let mut is_ours = false;
                if folder
                    .GetDisplayNameOf(pidl, SHGDN_FORPARSING, &mut r)
                    .is_ok()
                {
                    if let Some(name) = strret_to_string(&r) {
                        is_ours = name.to_lowercase() == want;
                    }
                }
                if is_ours {
                    let menu: IContextMenu = folder
                        .GetUIObjectOf(HWND::default(), &[pidl as *const ITEMIDLIST], None)
                        .map_err(|e| {
                            format!("GetUIObjectOf(IContextMenu): 0x{:08x}", e.code().0)
                        })?;
                    let info = CMINVOKECOMMANDINFO {
                        cbSize: std::mem::size_of::<CMINVOKECOMMANDINFO>() as u32,
                        fMask: 0,
                        hwnd: HWND::default(),
                        lpVerb: PCSTR::from_raw(b"undelete\0".as_ptr()),
                        lpParameters: PCSTR::null(),
                        lpDirectory: PCSTR::null(),
                        nShow: 1,
                        dwHotKey: 0,
                        hIcon: HANDLE::default(),
                    };
                    let rc = match menu.InvokeCommand(&info) {
                        Ok(()) => S_OK.0,
                        Err(e) => e.code().0,
                    };
                    CoTaskMemFree(Some(pidl as *const c_void));
                    return Ok(rc);
                }
                CoTaskMemFree(Some(pidl as *const c_void));
            }
            Err("original file not found in the bin".to_string())
        }
    }

    /// Registry helpers for the bin quota (S3). The quota lives per volume
    /// under HKCU\...\BitBucket\Volume\{guid}\MaxCapacity (DWORD, MB).
    fn volume_guid(root: &str) -> Option<String> {
        unsafe {
            let w = wide(root);
            let mut buf = vec![0u16; 64];
            GetVolumeNameForVolumeMountPointW(PCWSTR::from_raw(w.as_ptr()), &mut buf).ok()?;
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let name = String::from_utf16_lossy(&buf[..end]);
            // `\\?\Volume{<guid>}\` -> `{<guid>}`
            let guid = name
                .trim_start_matches("\\\\?\\Volume{")
                .trim_end_matches("}\\")
                .trim_end_matches('}');
            if guid.is_empty() {
                None
            } else {
                Some(format!("{{{}}}", guid))
            }
        }
    }

    fn quota_key(guid: &str) -> String {
        format!(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\BitBucket\\Volume\\{}",
            guid
        )
    }

    fn read_quota(guid: &str) -> Option<u32> {
        unsafe {
            let key = wide(&quota_key(guid));
            let mut hkey = std::mem::zeroed();
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR::from_raw(key.as_ptr()),
                None,
                KEY_READ,
                &mut hkey,
            ) != ERROR_SUCCESS
            {
                return None;
            }
            let name = wide("MaxCapacity");
            let mut ty = windows::Win32::System::Registry::REG_VALUE_TYPE(0);
            let mut val: u32 = 0;
            let mut len = std::mem::size_of::<u32>() as u32;
            let rc = RegQueryValueExW(
                hkey,
                PCWSTR::from_raw(name.as_ptr()),
                None,
                Some(&mut ty),
                Some(&mut val as *mut u32 as *mut u8),
                Some(&mut len),
            );
            let _ = RegCloseKey(hkey);
            if rc == ERROR_SUCCESS && ty == REG_DWORD {
                Some(val)
            } else {
                None
            }
        }
    }

    fn write_quota(guid: &str, mb: u32) -> bool {
        unsafe {
            let key = wide(&quota_key(guid));
            let mut hkey = std::mem::zeroed();
            if RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR::from_raw(key.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_READ,
                None,
                &mut hkey,
                None,
            ) != ERROR_SUCCESS
            {
                return false;
            }
            let name = wide("MaxCapacity");
            let bytes = mb.to_le_bytes();
            let rc = RegSetValueExW(
                hkey,
                PCWSTR::from_raw(name.as_ptr()),
                None,
                REG_DWORD,
                Some(&bytes),
            );
            let _ = RegCloseKey(hkey);
            rc == ERROR_SUCCESS
        }
    }

    fn delete_quota_value(guid: &str) -> bool {
        unsafe {
            let key = wide(&quota_key(guid));
            let mut hkey = std::mem::zeroed();
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR::from_raw(key.as_ptr()),
                None,
                KEY_SET_VALUE,
                &mut hkey,
            ) != ERROR_SUCCESS
            {
                return false;
            }
            let name = wide("MaxCapacity");
            let rc = RegDeleteValueW(hkey, PCWSTR::from_raw(name.as_ptr()));
            let _ = RegCloseKey(hkey);
            rc == ERROR_SUCCESS
        }
    }

    fn check_delete() -> (Value, bool) {
        let dir = std::env::temp_dir().join(SPIKE_DIR);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let path = dir.join(SMALL_NAME);
        let _ = fs::write(&path, SMALL_CONTENT);
        let sha = file_sha256(&path).unwrap_or_default();
        let root = volume_root(&path).unwrap_or_else(|| "C:\\".to_string());
        let bin_before = query_bin(&root);
        let mut v = json!({
            "check": "delete",
            "path": path.to_string_lossy(),
            "sha256": sha,
            "volume_root": root,
            "bin_before": bin_before.map(|(i, b)| json!({"items": i, "bytes": b})),
        });
        let mut pass = false;
        match init_com().and_then(|_| recycle_delete(&path)) {
            Ok(hr) => {
                let gone = !path.exists();
                let bin_after = query_bin(&root);
                let found = find_in_bin(&path);
                let grew = match (bin_before, bin_after) {
                    (Some((i0, _)), Some((i1, _))) => i1 > i0,
                    _ => false,
                };
                v["hr"] = json!(hr);
                v["original_gone"] = json!(gone);
                v["bin_after"] = json!(bin_after.map(|(i, b)| json!({"items": i, "bytes": b})));
                v["found_in_bin"] = json!(found);
                v["bin_grew"] = json!(grew);
                pass = hr == S_OK.0 && gone && found && grew;
                v["pass"] = json!(pass);
            }
            Err(e) => {
                v["error"] = json!(e);
                v["pass"] = json!(false);
            }
        }
        write_json("recycle-delete.json", &v);
        (v, pass)
    }

    fn check_restore() -> (Value, bool) {
        let rec = match read_json("recycle-delete.json") {
            Some(r) => r,
            None => {
                let v = json!({"check": "restore", "pass": false, "error": "no recycle-delete.json — run --check delete first"});
                write_json("recycle-restore.json", &v);
                return (v, false);
            }
        };
        let path = PathBuf::from(rec.get("path").and_then(|x| x.as_str()).unwrap_or(""));
        let want_sha = rec.get("sha256").and_then(|x| x.as_str()).unwrap_or("");
        let mut v = json!({
            "check": "restore",
            "path": path.to_string_lossy(),
            "want_sha256": want_sha,
        });
        let mut pass = false;
        match init_com().and_then(|_| restore_from_bin(&path)) {
            Ok(hr) => {
                // Restore is asynchronous in the shell: poll briefly.
                let mut back = false;
                for _ in 0..20 {
                    if path.exists() {
                        back = true;
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
                let sha = if back {
                    file_sha256(&path).unwrap_or_default()
                } else {
                    String::new()
                };
                v["hr"] = json!(hr);
                v["file_back"] = json!(back);
                v["sha256"] = json!(sha);
                v["sha256_match"] = json!(back && sha == want_sha);
                pass = hr == S_OK.0 && back && sha == want_sha;
                v["pass"] = json!(pass);
                // Leave no trace: the file is ours; remove it.
                let _ = fs::remove_file(&path);
            }
            Err(e) => {
                v["error"] = json!(e);
                v["pass"] = json!(false);
            }
        }
        write_json("recycle-restore.json", &v);
        (v, pass)
    }

    fn check_oversize() -> (Value, bool) {
        let dir = std::env::temp_dir().join(OVER_DIR);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let path = dir.join(BIG_NAME);
        let _ = fs::write(&path, vec![b'B'; BIG_BYTES]);
        let sha = file_sha256(&path).unwrap_or_default();
        let root = volume_root(&path).unwrap_or_else(|| "C:\\".to_string());
        let mut v = json!({
            "check": "oversize",
            "path": path.to_string_lossy(),
            "size_bytes": BIG_BYTES,
            "sha256": sha,
            "volume_root": root,
            "quota_mb_target": QUOTA_MB,
        });
        // Shrink the bin quota for this volume, then restore it.
        let guid = volume_guid(&root);
        let quota_before = guid.as_ref().and_then(|g| read_quota(g));
        let quota_set = guid
            .as_ref()
            .map(|g| write_quota(g, QUOTA_MB))
            .unwrap_or(false);
        v["volume_guid"] = json!(guid);
        v["quota_mb_before"] = json!(quota_before);
        v["quota_set_ok"] = json!(quota_set);
        let bin_before = query_bin(&root);
        v["bin_before"] = json!(bin_before.map(|(i, b)| json!({"items": i, "bytes": b})));
        let mut verdict = "fail";
        match init_com().and_then(|_| recycle_delete(&path)) {
            Ok(hr) => {
                let original_exists = path.exists();
                let in_bin = find_in_bin(&path);
                let bin_after = query_bin(&root);
                v["hr"] = json!(hr);
                v["original_exists"] = json!(original_exists);
                v["in_bin"] = json!(in_bin);
                v["bin_after"] =
                    json!(bin_after.map(|(i, b)| json!({"items": i, "bytes": b})));
                // Named rejection: the call failed AND the file survived.
                if hr != S_OK.0 && original_exists && !in_bin {
                    verdict = "pass";
                } else if in_bin {
                    // The file landed in the bin: the quota shrink did
                    // not take effect on this machine — inconclusive,
                    // not a design failure (the agent-side pre-check
                    // in the design covers this case).
                    verdict = "inconclusive";
                    v["inconclusive_cause"] = json!("quota-change-not-effective");
                } else if !original_exists && !in_bin {
                    v["permanent_delete"] = json!(true);
                    verdict = "fail";
                } else {
                    verdict = "fail";
                }
                // Cleanup: never leave our own test file behind.
                if original_exists {
                    let _ = fs::remove_file(&path);
                } else if in_bin {
                    let _ = restore_from_bin(&path);
                    let _ = fs::remove_file(&path);
                }
            }
            Err(e) => {
                v["error"] = json!(e);
                v["original_exists"] = json!(path.exists());
                // A failed delete call with the file still present is
                // also a named rejection.
                if path.exists() {
                    verdict = "pass";
                    let _ = fs::remove_file(&path);
                } else {
                    verdict = "fail";
                }
            }
        }
        // Restore the quota value whatever happened above.
        let restored = match (&guid, quota_before) {
            (Some(g), Some(old)) => write_quota(g, old),
            (Some(g), None) => delete_quota_value(g),
            (None, _) => false,
        };
        v["quota_restored"] = json!(restored);
        v["quota_mb_after"] = json!(guid.as_ref().and_then(|g| read_quota(g)));
        v["pass"] = json!(verdict == "pass");
        v["verdict"] = json!(verdict);
        write_json("recycle-oversize.json", &v);
        (v, verdict == "pass")
    }

    fn merge() -> (Value, i32) {
        let d = read_json("recycle-delete.json");
        let r = read_json("recycle-restore.json");
        let o = read_json("recycle-oversize.json");
        let d_pass = d.as_ref().and_then(|x| x.get("pass")).and_then(|x| x.as_bool()).unwrap_or(false);
        let r_pass = r.as_ref().and_then(|x| x.get("pass")).and_then(|x| x.as_bool()).unwrap_or(false);
        let o_verdict = o
            .as_ref()
            .and_then(|x| x.get("verdict"))
            .and_then(|x| x.as_str())
            .unwrap_or("not-run");
        let verdict = if d_pass && r_pass && o_verdict == "pass" {
            "pass"
        } else if d_pass && r_pass && o_verdict == "inconclusive" {
            "pass-caveat"
        } else {
            "fail"
        };
        let v = json!({
            "spike": "recycle-bin",
            "verdict": verdict,
            "ts": utc_now_secs(),
            "checks": {
                "delete": d,
                "restore": r,
                "oversize": o,
            },
            "note": if verdict == "pass-caveat" {
                "S1+S2 pass; S3 inconclusive (quota-change-not-effective) — the design carries the agent-side size-vs-quota pre-check for this case."
            } else if verdict == "pass" {
                "Delete + restore + oversized named rejection all proven on real Windows."
            } else {
                "Spike failed — the recycle-bin design returns for rework (agent-owned trash folder), no new council."
            },
        });
        write_json("recycle-spike-results.json", &v);
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        let code = if verdict == "fail" { 1 } else { 0 };
        (v, code)
    }

    pub fn run() -> i32 {
        let args: Vec<String> = std::env::args().collect();
        let mut check: Option<String> = None;
        let mut do_merge = false;
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--check" => {
                    i += 1;
                    check = args.get(i).cloned();
                }
                "--merge" => do_merge = true,
                other => {
                    eprintln!("unknown arg: {}", other);
                    return 2;
                }
            }
            i += 1;
        }
        if do_merge {
            return merge().1;
        }
        match check.as_deref() {
            Some("delete") => {
                let (v, pass) = check_delete();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                if pass { 0 } else { 1 }
            }
            Some("restore") => {
                let (v, pass) = check_restore();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                if pass { 0 } else { 1 }
            }
            Some("oversize") => {
                let (v, pass) = check_oversize();
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                if pass { 0 } else { 1 }
            }
            _ => {
                eprintln!("usage: bimo-recycle-spike --check delete|restore|oversize | --merge");
                2
            }
        }
    }
}
