//! 里程碑 E1：纯 Rust 深度卸载、流氓软件四维残留扫描与安全清除内核。
//!
//! 安全底线：
//! - 本模块的扫描/枚举函数全部只读（KEY_READ / 文件元数据 / schtasks 查询），不修改系统；
//! - 所有真实删除/启动卸载器操作必须经 `UninstallOpsBackend`（生产 `WindowsUninstallOps`，测试 `MockUninstallOps`）；
//! - 磁盘残留只允许同卷移入 `ARK-Storage-Quarantine`，复用 `cleanup.rs` 保护路径与重解析点铁闸；
//! - 注册表/计划任务删除前必须导出非空 `.reg` / XML 备份，备份失败即中止（Fail-Closed）；
//! - 第三方服务只检测提示（executable=false），绝不自动停用或删除。

use crate::analysis::{self, PreparedRules};
use crate::cleanup::{
    self, CleanupStorageConfig, PlannedItem, QuarantineBatch, QuarantineItem,
};
use crate::model::Identity;
use crate::registry;
use crate::rules::{self, Action, OwnerType, Part, Risk};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_MORE_DATA,
    ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
    KEY_WRITE, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};

pub const UNINSTALL_PLAN_TTL_MS: u64 = 10 * 60 * 1000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const KEY_DELETE: u32 = 0x0001_0000;
const SW_SHOWNORMAL: i32 = 1;

/// 4 处开机自启注册表键（hive, 完整键路径）。
pub const RUN_KEYS: [(&str, &str); 4] = [
    ("HKCU", r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
];

const SHARED_BIG_PUBLISHERS: [&str; 6] = ["adobe", "jetbrains", "microsoft", "tencent", "google", "apple"];

const GENERIC_BLACKLIST: [&str; 29] = [
    "microsoft", "windows", "common", "temp", "tmp", "cache", "data", "files", "program",
    "programs", "software", "app", "apps", "default", "local", "roaming", "system", "users",
    "user", "shared", "packages", "drivers", "update", "updater", "helper", "client", "desktop",
    "download", "downloads",
];

// ============================================================================
// 基础工具
// ============================================================================

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn const_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_reparse_md(md: &fs::Metadata) -> bool {
    md.file_attributes() & 0x400 != 0
}

fn cjk_count(s: &str) -> usize {
    s.chars().filter(|c| ('\u{4E00}'..='\u{9FFF}').contains(c)).count()
}

/// 名称是否足够具体，可作为中等置信度候选：ASCII ≥ 4 字符或含 CJK 汉字 ≥ 2 字符。
fn is_specific_name(name: &str) -> bool {
    let n = name.trim();
    if n.is_empty() {
        return false;
    }
    let cjk = cjk_count(n);
    if cjk >= 2 {
        return true;
    }
    if cjk > 0 {
        return false;
    }
    n.chars().filter(|c| c.is_ascii_alphanumeric()).count() >= 4
}

fn is_generic_blacklisted(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    if lower.is_empty() {
        return true;
    }
    if GENERIC_BLACKLIST.contains(&lower.as_str()) {
        return true;
    }
    // 仅做整词精确匹配，绝不按名称模糊匹配；"common files" 等两词通用名也拒绝。
    let parts: Vec<&str> = lower.split(|c: char| !c.is_alphanumeric()).filter(|s| !s.is_empty()).collect();
    !parts.is_empty() && parts.iter().all(|p| GENERIC_BLACKLIST.contains(p))
}

/// 沿目标路径逐级判断（不跟随重解析点），估算文件/目录字节数；重解析点目录返回 0。
pub fn estimate_bytes_no_reparse(path: &Path) -> u64 {
    let md = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    if is_reparse_md(&md) {
        return 0;
    }
    if md.is_file() {
        return md.len();
    }
    if !md.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for ent in rd.flatten() {
            total = total.saturating_add(estimate_bytes_no_reparse(&ent.path()));
        }
    }
    total
}

fn truncate_chars(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn path_norm_lower(p: &str) -> String {
    p.trim().trim_matches('"').replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

// ============================================================================
// 注册表读取辅助（只读 KEY_READ）
// ============================================================================

struct RegKey(HKEY);
impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn open_reg_key_ro(parent: HKEY, subkey: &str) -> Option<RegKey> {
    let w = wide(subkey);
    let mut h: HKEY = ptr::null_mut();
    let r = unsafe { RegOpenKeyExW(parent, w.as_ptr(), 0, KEY_READ, &mut h) };
    if r == ERROR_SUCCESS && !h.is_null() {
        Some(RegKey(h))
    } else {
        None
    }
}

fn enum_reg_subkeys(key: &RegKey) -> Vec<String> {
    let mut out = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut buf = [0u16; 256];
        let mut len: u32 = (buf.len() - 1) as u32;
        let r = unsafe {
            RegEnumKeyExW(
                key.0,
                index,
                buf.as_mut_ptr(),
                &mut len,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if r == ERROR_NO_MORE_ITEMS || r != ERROR_SUCCESS {
            break;
        }
        out.push(String::from_utf16_lossy(&buf[..len as usize]));
        index += 1;
        if index > 100_000 {
            break;
        }
    }
    out
}

fn query_reg_raw(h: HKEY, name: &str) -> Option<(Vec<u8>, REG_VALUE_TYPE)> {
    let w = wide(name);
    let mut ty: REG_VALUE_TYPE = 0;
    let mut size: u32 = 0;
    let r = unsafe { RegQueryValueExW(h, w.as_ptr(), ptr::null(), &mut ty, ptr::null_mut(), &mut size) };
    if r != ERROR_SUCCESS || size == 0 || size > 4 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; size as usize + 2];
    let mut sz = size;
    let r = unsafe { RegQueryValueExW(h, w.as_ptr(), ptr::null(), &mut ty, buf.as_mut_ptr(), &mut sz) };
    if r != ERROR_SUCCESS {
        return None;
    }
    buf.truncate(sz as usize);
    Some((buf, ty))
}

fn query_reg_string(h: HKEY, name: &str) -> Option<String> {
    let (buf, ty) = query_reg_raw(h, name)?;
    if ty != REG_SZ && ty != REG_EXPAND_SZ {
        return None;
    }
    if buf.len() < 2 {
        return None;
    }
    let chars: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = chars.iter().position(|&c| c == 0).unwrap_or(chars.len());
    let s = String::from_utf16_lossy(&chars[..end]);
    let t = s.trim().to_string();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

fn query_reg_dword(h: HKEY, name: &str) -> Option<u32> {
    let (buf, ty) = query_reg_raw(h, name)?;
    if ty != REG_DWORD || buf.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
}

fn enum_reg_string_values(key: &RegKey) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut name_buf = [0u16; 512];
        let mut name_len: u32 = name_buf.len() as u32;
        let mut ty: REG_VALUE_TYPE = 0;
        let mut data = vec![0u8; 16 * 1024];
        let mut data_len: u32 = data.len() as u32;
        let r = unsafe {
            RegEnumValueW(
                key.0,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                ptr::null(),
                &mut ty,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        if r == ERROR_NO_MORE_ITEMS {
            break;
        }
        if r != ERROR_SUCCESS && r != ERROR_MORE_DATA {
            break;
        }
        if r == ERROR_SUCCESS && (ty == REG_SZ || ty == REG_EXPAND_SZ) {
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let bytes = &data[..(data_len as usize).min(data.len())];
            let chars: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let end = chars.iter().position(|&c| c == 0).unwrap_or(chars.len());
            let val = String::from_utf16_lossy(&chars[..end]);
            out.push((name, val));
        }
        index += 1;
        if index > 20_000 {
            break;
        }
    }
    out
}

fn split_reg_full(full: &str) -> Option<(HKEY, String)> {
    let s = full.trim();
    let (hive, rest) = s.split_once('\\')?;
    if rest.is_empty() {
        return None;
    }
    let root = if hive.eq_ignore_ascii_case("HKCU") {
        HKEY_CURRENT_USER
    } else if hive.eq_ignore_ascii_case("HKLM") {
        HKEY_LOCAL_MACHINE
    } else {
        return None;
    };
    Some((root, rest.to_string()))
}

fn reg_key_exists_windows(full: &str) -> bool {
    let Some((root, rest)) = split_reg_full(full) else { return false };
    open_reg_key_ro(root, &rest).is_some()
}

// ============================================================================
// 数据模型
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UninstallAppEntry {
    pub app_id: String,
    pub hive: String,
    pub view: String,
    pub reg_key_path: String,
    pub subkey: String,
    pub display_name: String,
    pub normalized_name: String,
    pub publisher: Option<String>,
    pub display_version: Option<String>,
    pub install_date: Option<String>,
    pub install_location: Option<String>,
    pub install_location_inferred: bool,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    pub display_icon: Option<String>,
    pub estimated_size_bytes: Option<u64>,
    pub is_msi: bool,
    pub system_component: bool,
    pub is_protected: bool,
    pub protected_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeftoverCandidate {
    pub id: String,
    pub kind: String,
    pub confidence: String,
    pub executable: bool,
    pub target: String,
    pub detail: String,
    pub reason: String,
    pub estimated_bytes: Option<u64>,
    pub requires_admin: bool,
    pub hive_or_root: String,
    #[serde(default)]
    pub value_name: Option<String>,
    #[serde(default)]
    pub value_data: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunValueEntry {
    pub hive: String,
    pub key_path: String,
    pub value_name: String,
    pub value_data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduledTaskEntry {
    pub name: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub image_path: String,
    pub start: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StartupItem {
    pub source: String,
    pub hive: Option<String>,
    pub key_path: Option<String>,
    pub name: String,
    pub command: String,
    pub path: Option<String>,
    pub requires_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeftoverRejected {
    pub candidate_id: String,
    pub target: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeftoverPlanItem {
    pub index: usize,
    pub candidate_id: String,
    pub kind: String,
    pub confidence: String,
    pub target: String,
    pub value_name: Option<String>,
    pub value_data: Option<String>,
    pub hive_or_root: String,
    pub detail: String,
    pub estimated_bytes: u64,
    pub requires_admin: bool,
    pub identity_snapshot: Option<Identity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeftoverPlan {
    pub plan_id: String,
    pub approval_token: String,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub consumed: bool,
    pub app_id: String,
    pub app_display_name: String,
    pub items: Vec<LeftoverPlanItem>,
    pub rejected: Vec<LeftoverRejected>,
    pub has_registry: bool,
    pub has_task: bool,
    pub requires_admin: bool,
    pub total_estimated_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeftoverItemResult {
    pub index: usize,
    pub candidate_id: String,
    pub kind: String,
    pub target: String,
    pub value_name: Option<String>,
    /// quarantined | deleted | requires_admin | failed | identity_changed | cancelled
    pub status: String,
    pub backup_path: Option<String>,
    pub quarantine_path: Option<String>,
    pub moved_bytes: u64,
    pub error: Option<String>,
    pub os_code: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeftoverExecutionReport {
    pub schema: String,
    pub schema_version: u32,
    pub plan_id: String,
    pub app_id: String,
    pub app_display_name: String,
    pub started_ms: u64,
    pub finished_ms: u64,
    pub results: Vec<LeftoverItemResult>,
    pub quarantined_count: u64,
    pub deleted_count: u64,
    pub requires_admin_count: u64,
    pub failed_count: u64,
    pub identity_changed_count: u64,
    pub cancelled_count: u64,
    pub cancelled: bool,
    pub reg_backup_paths: Vec<String>,
    pub task_backup_paths: Vec<String>,
    pub quarantine_manifest: Option<String>,
    pub audit_log: Option<String>,
    #[serde(default)]
    pub audit_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LaunchResult {
    pub program: String,
    pub args: Vec<String>,
    pub is_msi: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UninstallScanRoots {
    pub local_appdata: Option<PathBuf>,
    pub appdata: Option<PathBuf>,
    pub programdata: Option<PathBuf>,
    pub user_desktop: Option<PathBuf>,
    pub start_menu_programs: Option<PathBuf>,
    pub startup_folder: Option<PathBuf>,
}

impl UninstallScanRoots {
    pub fn production() -> Self {
        let env_path = |k: &str| std::env::var_os(k).map(PathBuf::from);
        let appdata = env_path("APPDATA");
        let userprofile = env_path("USERPROFILE");
        let start_menu_programs = appdata
            .as_ref()
            .map(|a| a.join("Microsoft").join("Windows").join("Start Menu").join("Programs"));
        let startup_folder = start_menu_programs.as_ref().map(|p| p.join("Startup"));
        UninstallScanRoots {
            local_appdata: env_path("LOCALAPPDATA"),
            appdata,
            programdata: env_path("PROGRAMDATA"),
            user_desktop: userprofile.map(|u| u.join("Desktop")),
            start_menu_programs,
            startup_folder,
        }
    }

    /// 仅 debug 测试沙箱使用：全部扫描根定向到沙箱目录，绝不扫描真实用户目录。
    pub fn for_sandbox(sb: &Path) -> Self {
        UninstallScanRoots {
            local_appdata: Some(sb.join("localappdata")),
            appdata: Some(sb.join("appdata")),
            programdata: Some(sb.join("programdata")),
            user_desktop: Some(sb.join("desktop")),
            start_menu_programs: Some(sb.join("start_menu_programs")),
            startup_folder: Some(sb.join("startup")),
        }
    }
}

// ============================================================================
// 卸载/清理后端 trait + Windows 实现 + Mock
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpsError {
    pub code: Option<i32>,
    pub message: String,
}

impl OpsError {
    pub fn access_denied(msg: impl Into<String>) -> Self {
        OpsError { code: Some(5), message: msg.into() }
    }
    pub fn other(msg: impl Into<String>) -> Self {
        OpsError { code: None, message: msg.into() }
    }
    pub fn is_access_denied(&self) -> bool {
        self.code == Some(5) || self.code == Some(ERROR_ACCESS_DENIED as i32)
    }
}

pub trait UninstallOpsBackend: Send + Sync {
    fn enumerate_apps(&self) -> Vec<UninstallAppEntry>;
    fn list_run_values(&self) -> Vec<RunValueEntry>;
    fn list_scheduled_tasks(&self) -> Vec<ScheduledTaskEntry>;
    fn list_services(&self) -> Vec<ServiceEntry>;
    fn registry_key_exists(&self, full_key: &str) -> bool;
    fn launch_uninstaller(&self, program: &str, args: &[String]) -> Result<(), String>;
    fn backup_reg_key(&self, full_key: &str, dest: &Path) -> Result<(), String>;
    fn backup_reg_value(&self, key_path: &str, value_name: &str, value_data: &str, dest: &Path) -> Result<(), String>;
    fn backup_task_xml(&self, task_name: &str, dest: &Path) -> Result<(), String>;
    fn delete_reg_key(&self, full_key: &str) -> Result<(), OpsError>;
    fn delete_reg_value(&self, key_path: &str, value_name: &str) -> Result<(), OpsError>;
    fn delete_scheduled_task(&self, task_name: &str) -> Result<(), OpsError>;
}

pub struct WindowsUninstallOps;

impl WindowsUninstallOps {
    pub fn new() -> Self {
        WindowsUninstallOps
    }
    fn system_tool(name: &str) -> String {
        if let Some(root) = std::env::var_os("SystemRoot") {
            let p = PathBuf::from(root).join("System32").join(name);
            if p.is_file() {
                return p.to_string_lossy().into_owned();
            }
        }
        name.to_string()
    }
}

impl Default for WindowsUninstallOps {
    fn default() -> Self {
        Self::new()
    }
}

impl UninstallOpsBackend for WindowsUninstallOps {
    fn enumerate_apps(&self) -> Vec<UninstallAppEntry> {
        enumerate_installed_apps()
    }

    fn list_run_values(&self) -> Vec<RunValueEntry> {
        list_run_values_windows()
    }

    fn list_scheduled_tasks(&self) -> Vec<ScheduledTaskEntry> {
        list_scheduled_tasks_windows()
    }

    fn list_services(&self) -> Vec<ServiceEntry> {
        list_services_windows()
    }

    fn registry_key_exists(&self, full_key: &str) -> bool {
        reg_key_exists_windows(full_key)
    }

    fn launch_uninstaller(&self, program: &str, args: &[String]) -> Result<(), String> {
        let verb = wide("open");
        let file = wide(program);
        let params = wide(&quote_args(args));
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.hwnd = ptr::null_mut();
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = if args.is_empty() { ptr::null() } else { params.as_ptr() };
        info.lpDirectory = ptr::null();
        info.nShow = SW_SHOWNORMAL;
        info.hProcess = ptr::null_mut();
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(format!("启动官方卸载器失败（ShellExecuteExW Win32={code}）"));
        }
        if !info.hProcess.is_null() {
            let h: HANDLE = info.hProcess;
            unsafe {
                CloseHandle(h);
            }
        }
        Ok(())
    }

    fn backup_reg_key(&self, full_key: &str, dest: &Path) -> Result<(), String> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建注册表备份目录失败 {}: {e}", parent.display()))?;
        }
        let reg = Self::system_tool("reg.exe");
        let args = vec![
            "export".to_string(),
            full_key.to_string(),
            dest.to_string_lossy().into_owned(),
            "/y".to_string(),
        ];
        let out = run_process_capture(&reg, &args, Duration::from_secs(15))?;
        if !out.success {
            return Err(format!(
                "reg.exe export 失败（code={:?}）: {}",
                out.code,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        verify_nonempty_file(dest)
    }

    fn backup_reg_value(&self, key_path: &str, value_name: &str, value_data: &str, dest: &Path) -> Result<(), String> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建注册表备份目录失败 {}: {e}", parent.display()))?;
        }
        let text = build_reg_value_fragment(key_path, value_name, value_data);
        let bytes = encode_reg_fragment_utf16le(&text);
        fs::write(dest, &bytes).map_err(|e| format!("写入 .reg 片段失败 {}: {e}", dest.display()))?;
        verify_nonempty_file(dest)
    }

    fn backup_task_xml(&self, task_name: &str, dest: &Path) -> Result<(), String> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建计划任务备份目录失败 {}: {e}", parent.display()))?;
        }
        let schtasks = Self::system_tool("schtasks.exe");
        let args = vec![
            "/Query".to_string(),
            "/TN".to_string(),
            task_name.to_string(),
            "/XML".to_string(),
        ];
        let out = run_process_capture(&schtasks, &args, Duration::from_secs(15))?;
        if !out.success {
            return Err(format!(
                "schtasks /Query /XML 失败（code={:?}）: {}",
                out.code,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        if out.stdout.is_empty() {
            return Err("schtasks /Query /XML 返回空内容，拒绝继续删除".to_string());
        }
        fs::write(dest, &out.stdout).map_err(|e| format!("写入任务 XML 备份失败 {}: {e}", dest.display()))?;
        verify_nonempty_file(dest)
    }

    fn delete_reg_key(&self, full_key: &str) -> Result<(), OpsError> {
        let (root, subkey) = split_reg_full(full_key).ok_or_else(|| OpsError::other("非法注册表键路径"))?;
        let sub_w = wide(&subkey);
        let mut h: HKEY = ptr::null_mut();
        let access = KEY_WRITE | KEY_DELETE;
        let r = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, access, &mut h) };
        if r != ERROR_SUCCESS {
            return Err(OpsError { code: Some(r as i32), message: format!("打开注册表键失败（Win32={r}）: {full_key}") });
        }
        let tree_r = unsafe { RegDeleteTreeW(h, ptr::null()) };
        unsafe {
            RegCloseKey(h);
        }
        if tree_r != ERROR_SUCCESS {
            return Err(OpsError { code: Some(tree_r as i32), message: format!("删除注册表子键/值失败（Win32={tree_r}）: {full_key}") });
        }
        let del_r = unsafe { RegDeleteKeyExW(root, sub_w.as_ptr(), 0, 0) };
        if del_r != ERROR_SUCCESS {
            return Err(OpsError { code: Some(del_r as i32), message: format!("删除注册表键失败（Win32={del_r}）: {full_key}") });
        }
        Ok(())
    }

    fn delete_reg_value(&self, key_path: &str, value_name: &str) -> Result<(), OpsError> {
        let (root, subkey) = split_reg_full(key_path).ok_or_else(|| OpsError::other("非法注册表键路径"))?;
        let sub_w = wide(&subkey);
        let mut h: HKEY = ptr::null_mut();
        let r = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_WRITE, &mut h) };
        if r != ERROR_SUCCESS {
            return Err(OpsError { code: Some(r as i32), message: format!("打开 Run 键失败（Win32={r}）: {key_path}") });
        }
        let name_w = wide(value_name);
        let del_r = unsafe { RegDeleteValueW(h, name_w.as_ptr()) };
        unsafe {
            RegCloseKey(h);
        }
        if del_r != ERROR_SUCCESS {
            return Err(OpsError { code: Some(del_r as i32), message: format!("删除自启值失败（Win32={del_r}）: {value_name}") });
        }
        Ok(())
    }

    fn delete_scheduled_task(&self, task_name: &str) -> Result<(), OpsError> {
        let schtasks = Self::system_tool("schtasks.exe");
        let args = vec![
            "/Delete".to_string(),
            "/TN".to_string(),
            task_name.to_string(),
            "/F".to_string(),
        ];
        let out = run_process_capture(&schtasks, &args, Duration::from_secs(15))
            .map_err(OpsError::other)?;
        if out.success {
            return Ok(());
        }
        let combined = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let lower = combined.to_lowercase();
        if lower.contains("access is denied") || combined.contains("拒绝访问") || lower.contains("0x80070005") {
            return Err(OpsError::access_denied(format!("删除计划任务被拒绝访问: {task_name}")));
        }
        Err(OpsError {
            code: out.code,
            message: format!("删除计划任务失败（code={:?}）: {} {}", out.code, task_name, truncate_chars(combined.trim(), 300)),
        })
    }
}

fn verify_nonempty_file(path: &Path) -> Result<(), String> {
    match fs::metadata(path) {
        Ok(md) if md.is_file() && md.len() > 0 => Ok(()),
        Ok(_) => Err(format!("备份文件为空或不是普通文件，已中止删除: {}", path.display())),
        Err(e) => Err(format!("备份文件不存在或不可访问，已中止删除 {}: {e}", path.display())),
    }
}

fn quote_args(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if a.contains(' ') || a.contains('\t') {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

// ============================================================================
// 进程辅助（CREATE_NO_WINDOW + 超时）
// ============================================================================

struct ProcOutput {
    success: bool,
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run_process_capture(program: &str, args: &[String], timeout: Duration) -> Result<ProcOutput, String> {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().map_err(|e| format!("启动进程失败 {program}: {e}"))?;
    let mut stdout_pipe = child.stdout.take().ok_or_else(|| "无法读取子进程 stdout".to_string())?;
    let mut stderr_pipe = child.stderr.take().ok_or_else(|| "无法读取子进程 stderr".to_string())?;
    let t_out = thread::spawn(move || {
        let mut v = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut v);
        v
    });
    let t_err = thread::spawn(move || {
        let mut v = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut v);
        v
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if started.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("进程超时（{} ms）: {program}", timeout.as_millis()));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("等待进程失败 {program}: {e}")),
        }
    };
    let stdout = t_out.join().unwrap_or_default();
    let stderr = t_err.join().unwrap_or_default();
    Ok(ProcOutput {
        success: status.success(),
        code: status.code(),
        stdout,
        stderr,
    })
}

// ============================================================================
// 1. 已安装软件枚举 + InstallLocation 回退推导 + 保护标记
// ============================================================================

const UNINSTALL_SPECS: [(HKEY, &str, &str, &str, &str); 3] = [
    (
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKLM",
        "64",
        "HKLM64",
    ),
    (
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKLM",
        "wow6432",
        "HKLM32",
    ),
    (
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKCU",
        "user",
        "HKCU",
    ),
];

fn has_brand_token(text_lower: &str, brand: &str) -> bool {
    if brand.contains(' ') {
        return text_lower.contains(brand);
    }
    text_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|t| t == brand)
}

pub fn protected_reason_for(
    system_component: bool,
    display_name: &str,
    publisher: Option<&str>,
    locations: &[&str],
) -> Option<String> {
    if system_component {
        return Some("SystemComponent=1 系统组件，禁止自动清理".to_string());
    }
    let name_l = display_name.to_lowercase();
    let pub_l = publisher.unwrap_or("").to_lowercase();
    let combined = format!("{name_l} {pub_l}");
    for pat in [
        "microsoft visual c++",
        ".net",
        "windows sdk",
        "update for",
        "security update",
    ] {
        if name_l.contains(pat) || pub_l.contains(pat) {
            return Some(format!("关键运行时/系统更新（命中“{pat}”），禁止自动清理"));
        }
    }
    for brand in ["intel", "amd", "nvidia", "realtek"] {
        let extra = if brand == "amd" { combined.contains("advanced micro devices") } else { false };
        if has_brand_token(&name_l, brand) || has_brand_token(&pub_l, brand) || extra {
            return Some(format!("芯片组/驱动厂商关键软件（命中“{brand}”），禁止自动清理"));
        }
    }
    // 动态自保护根（运行时解析，不内置任何个人/本机路径）：当前运行 exe 目录、
    // 含 `engine\Cargo.toml` 的祖先工作区根、`%LOCALAPPDATA%\ARK-Storage`。
    // 按组件边界做大小写不敏感匹配：命中根自身或其任意子路径即视为受保护。
    let self_roots: Vec<String> = rules::self_protection_roots()
        .iter()
        .filter_map(|root| crate::windows::local_display_path(root).ok())
        .map(|display| path_norm_lower(&display))
        .filter(|root| !root.is_empty())
        .collect();
    for loc in locations {
        let l = path_norm_lower(loc);
        if l.is_empty() {
            continue;
        }
        let hit_windows = l == "c:\\windows" || l.starts_with("c:\\windows\\");
        let hit_self = self_roots.iter().any(|root| {
            l == *root
                || (l.starts_with(root.as_str()) && l.as_bytes().get(root.len()) == Some(&b'\\'))
        });
        if hit_windows {
            return Some(format!("安装目录位于受保护系统目录 C:\\Windows: {loc}"));
        }
        if hit_self {
            return Some(format!("安装目录位于受保护的程序/工作区目录: {loc}"));
        }
    }
    None
}

fn extract_exe_path(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_lowercase();
    let idx = lower.find(".exe")?;
    let mut candidate = s[..idx + 4].trim().trim_matches('"').trim().to_string();
    if candidate.is_empty() {
        return None;
    }
    if candidate.contains('%') {
        candidate = rules::expand_env_vars_lenient(&candidate)?;
    }
    candidate = candidate.replace('/', "\\").trim().trim_matches('"').to_string();
    let b = candidate.as_bytes();
    if candidate.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    Some(candidate)
}

fn inferred_location_guard(path: &str) -> bool {
    if registry::is_broad_install_path(path) {
        return false;
    }
    let lower = path.replace('/', "\\").to_lowercase();
    let comps: Vec<&str> = lower.split('\\').skip(1).filter(|s| !s.is_empty()).collect();
    if comps.is_empty() {
        return false;
    }
    // 下载/桌面/文档/备份类目录分量一律拒绝（沙箱可能位于系统 Temp 下，不把 temp 分量当作下载目录）。
    const DOWNLOAD_GUARD_DIRS: [&str; 9] = [
        "download", "downloads", "下载", "desktop", "桌面", "documents", "文档", "backup", "backups",
    ];
    for c in &comps {
        if DOWNLOAD_GUARD_DIRS.contains(c) {
            return false;
        }
        if matches!(*c, "windows" | "system32" | "syswow64" | "winsxs") {
            return false;
        }
    }
    if let Some(sr) = std::env::var_os("SystemRoot") {
        let srn = PathBuf::from(sr).to_string_lossy().replace('/', "\\").to_lowercase();
        if lower == srn || lower.starts_with(&format!("{srn}\\")) {
            return false;
        }
    }
    true
}

/// 从 DisplayIcon 或 UninstallString 提取 `.exe` 所在目录；宽泛/系统/下载类路径一律拒绝。
pub fn infer_install_location(display_icon: Option<&str>, uninstall_string: Option<&str>) -> Option<String> {
    for raw in [display_icon, uninstall_string].into_iter().flatten() {
        let Some(exe) = extract_exe_path(raw) else { continue };
        let Some(pos) = exe.rfind('\\') else { continue };
        if pos < 3 {
            continue;
        }
        let parent = exe[..pos].trim_end_matches('\\');
        if let Some(cleaned) = registry::clean_install_location(parent) {
            if inferred_location_guard(&cleaned) {
                return Some(cleaned);
            }
        }
    }
    None
}

fn uninstall_still_present(opt: Option<&str>) -> bool {
    opt.map(|p| !p.trim().is_empty() && Path::new(p).exists()).unwrap_or(false)
}

pub fn enumerate_installed_apps() -> Vec<UninstallAppEntry> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (root_hive, uninstall_sub, hive, view, id_prefix) in UNINSTALL_SPECS {
        let Some(parent) = open_reg_key_ro(root_hive, uninstall_sub) else { continue };
        for sub in enum_reg_subkeys(&parent) {
            let Some(k) = open_reg_key_ro(parent.0, &sub) else { continue };
            let Some(display_name) = query_reg_string(k.0, "DisplayName") else { continue };
            let reg_key_path = format!("{hive}\\{uninstall_sub}\\{sub}");
            let app_id = format!("{id_prefix}\\{sub}");
            if !seen.insert(app_id.to_lowercase()) {
                continue;
            }
            let publisher = query_reg_string(k.0, "Publisher");
            let display_version = query_reg_string(k.0, "DisplayVersion");
            let install_date = query_reg_string(k.0, "InstallDate");
            let uninstall_string = query_reg_string(k.0, "UninstallString");
            let quiet_uninstall_string = query_reg_string(k.0, "QuietUninstallString");
            let display_icon = query_reg_string(k.0, "DisplayIcon");
            let raw_install_location = query_reg_string(k.0, "InstallLocation");
            let explicit_clean = raw_install_location
                .as_deref()
                .and_then(registry::clean_install_location);
            let explicit_usable = explicit_clean
                .as_ref()
                .filter(|loc| !registry::is_broad_install_path(loc))
                .cloned();
            let (install_location, inferred) = if let Some(loc) = explicit_usable {
                (Some(loc), false)
            } else if let Some(inferred_loc) = infer_install_location(display_icon.as_deref(), uninstall_string.as_deref()) {
                (Some(inferred_loc), true)
            } else {
                (None, false)
            };
            let estimated_size_bytes = query_reg_dword(k.0, "EstimatedSize")
                .map(|kb| (kb as u64).saturating_mul(1024));
            let windows_installer = query_reg_dword(k.0, "WindowsInstaller").unwrap_or(0) == 1;
            let is_msi = windows_installer
                || uninstall_string
                    .as_deref()
                    .map(|s| s.to_lowercase().contains("msiexec"))
                    .unwrap_or(false);
            let system_component = query_reg_dword(k.0, "SystemComponent").unwrap_or(0) == 1;
            let normalized_name = registry::normalize_owner_name(&display_name);
            let mut loc_refs: Vec<&str> = Vec::new();
            if let Some(ref l) = install_location {
                loc_refs.push(l.as_str());
            }
            if let Some(ref l) = explicit_clean {
                if !loc_refs.iter().any(|x| x.eq_ignore_ascii_case(l)) {
                    loc_refs.push(l.as_str());
                }
            }
            let protected_reason = protected_reason_for(
                system_component,
                &display_name,
                publisher.as_deref(),
                &loc_refs,
            );
            out.push(UninstallAppEntry {
                app_id,
                hive: hive.to_string(),
                view: view.to_string(),
                reg_key_path,
                subkey: sub,
                display_name,
                normalized_name,
                publisher,
                display_version,
                install_date,
                install_location,
                install_location_inferred: inferred,
                uninstall_string,
                quiet_uninstall_string,
                display_icon,
                estimated_size_bytes,
                is_msi,
                system_component,
                is_protected: protected_reason.is_some(),
                protected_reason,
            });
        }
    }
    out.sort_by(|a, b| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()).then_with(|| a.app_id.cmp(&b.app_id)));
    out
}

// ============================================================================
// 只读枚举：Run/RunOnce、计划任务、服务
// ============================================================================

fn list_run_values_windows() -> Vec<RunValueEntry> {
    let mut out = Vec::new();
    for (hive, full) in RUN_KEYS {
        let Some((root, rest)) = split_reg_full(full) else { continue };
        let Some(k) = open_reg_key_ro(root, &rest) else { continue };
        for (value_name, value_data) in enum_reg_string_values(&k) {
            if value_name.trim().is_empty() {
                continue;
            }
            out.push(RunValueEntry {
                hive: hive.to_string(),
                key_path: full.to_string(),
                value_name,
                value_data,
            });
        }
    }
    out
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    out.push(cur);
    out
}

fn decode_task_output(bytes: &[u8]) -> String {
    // schtasks 在中文 Windows 上可能输出 OEM/GBK；保留 UTF-8 可解码部分，同时用 lossy 兜底匹配命令 ASCII 路径。
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    let mut s = String::from_utf8_lossy(bytes).into_owned();
    // 常见路径为 ASCII；尝试按 Windows ANSI 代码页回退，失败时保留 lossy 结果。
    if let Ok(v) = String::from_utf8(bytes.to_vec()) {
        s = v;
    }
    s
}

fn list_scheduled_tasks_windows() -> Vec<ScheduledTaskEntry> {
    let schtasks = WindowsUninstallOps::system_tool("schtasks.exe");
    let args = vec!["/Query".to_string(), "/FO".to_string(), "CSV".to_string(), "/V".to_string()];
    let Ok(out) = run_process_capture(&schtasks, &args, Duration::from_secs(20)) else {
        return Vec::new();
    };
    if !out.success {
        return Vec::new();
    }
    let text = decode_task_output(&out.stdout);
    let mut tasks = Vec::new();
    let mut name_idx = 1usize;
    let mut cmd_idx = 8usize;
    let mut header_seen = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols = parse_csv_line(trimmed);
        if cols.len() < 3 {
            continue;
        }
        if !header_seen {
            let lower_cols: Vec<String> = cols.iter().map(|c| c.trim().to_lowercase()).collect();
            if let Some(i) = lower_cols.iter().position(|c| c == "taskname" || c == "任务名") {
                name_idx = i;
            }
            if let Some(i) = lower_cols.iter().position(|c| c == "task to run" || c == "要运行的任务") {
                cmd_idx = i;
            }
            if lower_cols.iter().any(|c| c == "taskname" || c == "任务名") {
                header_seen = true;
                continue;
            }
        }
        if cols.len() <= name_idx.max(cmd_idx) {
            continue;
        }
        let name = cols[name_idx].trim();
        let command = cols[cmd_idx].trim();
        if name.is_empty() || name.eq_ignore_ascii_case("TaskName") || name == "任务名" {
            continue;
        }
        tasks.push(ScheduledTaskEntry {
            name: name.to_string(),
            command: command.to_string(),
        });
    }
    tasks
}

fn list_services_windows() -> Vec<ServiceEntry> {
    let mut out = Vec::new();
    let Some(root) = open_reg_key_ro(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") else {
        return out;
    };
    for sub in enum_reg_subkeys(&root) {
        if out.len() > 5000 {
            break;
        }
        let Some(k) = open_reg_key_ro(root.0, &sub) else { continue };
        let display_name = query_reg_string(k.0, "DisplayName").unwrap_or_else(|| sub.clone());
        let image_path = query_reg_string(k.0, "ImagePath").unwrap_or_default();
        let start = query_reg_dword(k.0, "Start");
        out.push(ServiceEntry { name: sub, display_name, image_path, start });
    }
    out
}

// ============================================================================
// 跨应用防误删守卫
// ============================================================================

struct CrossAppGuard {
    other_display_lower: HashSet<String>,
    other_normalized_lower: HashSet<String>,
    other_dir_lower: HashSet<String>,
    other_publishers_lower: HashSet<String>,
    other_locations_lower: Vec<String>,
    app_publisher_lower: Option<String>,
}

impl CrossAppGuard {
    fn new(app: &UninstallAppEntry, all_apps: &[UninstallAppEntry]) -> Self {
        let mut other_display_lower = HashSet::new();
        let mut other_normalized_lower = HashSet::new();
        let mut other_dir_lower = HashSet::new();
        let mut other_publishers_lower = HashSet::new();
        let mut other_locations_lower = Vec::new();
        for other in all_apps {
            if other.app_id.eq_ignore_ascii_case(&app.app_id) {
                continue;
            }
            let dn = other.display_name.trim().to_lowercase();
            if !dn.is_empty() {
                other_display_lower.insert(dn);
            }
            let nn = other.normalized_name.trim().to_lowercase();
            if !nn.is_empty() {
                other_normalized_lower.insert(nn);
            }
            if let Some(ref loc) = other.install_location {
                let l = path_norm_lower(loc);
                if let Some(base) = l.rsplit('\\').next() {
                    if !base.is_empty() {
                        other_dir_lower.insert(base.to_string());
                    }
                }
                if !l.is_empty() {
                    other_locations_lower.push(l);
                }
            }
            if let Some(ref p) = other.publisher {
                let pn = registry::normalize_owner_name(p).to_lowercase();
                if !pn.is_empty() {
                    other_publishers_lower.insert(pn);
                }
            }
        }
        CrossAppGuard {
            other_display_lower,
            other_normalized_lower,
            other_dir_lower,
            other_publishers_lower,
            other_locations_lower,
            app_publisher_lower: app.publisher.as_ref().map(|p| registry::normalize_owner_name(p).to_lowercase()),
        }
    }

    fn conflicts(&self, name: &str) -> Option<String> {
        let n = name.trim().to_lowercase();
        if n.is_empty() {
            return None;
        }
        if self.other_normalized_lower.contains(&n) || self.other_display_lower.contains(&n) || self.other_dir_lower.contains(&n) {
            return Some(format!("名称“{name}”与其他仍在安装的软件/安装目录冲突，按跨应用防误删守卫降级"));
        }
        if SHARED_BIG_PUBLISHERS.contains(&n.as_str()) && !self.other_publishers_lower.is_empty() {
            return Some(format!("名称“{name}”属于共享大厂发布者且存在其他同厂软件，按跨应用防误删守卫降级"));
        }
        if self.other_publishers_lower.contains(&n) {
            return Some(format!("名称“{name}”与其他已安装软件的发布者冲突，按跨应用防误删守卫降级"));
        }
        if n.chars().count() >= 3 {
            for other in &self.other_normalized_lower {
                if other.chars().count() >= 3 && other.contains(&n) {
                    return Some(format!("名称“{name}”被其他已安装软件名“{other}”包含，按跨应用防误删守卫降级"));
                }
            }
        }
        None
    }

    fn publisher_used_by_others(&self) -> bool {
        match &self.app_publisher_lower {
            Some(p) => self.other_publishers_lower.contains(p) || self.other_publishers_lower.iter().any(|o| o == p),
            None => false,
        }
    }
}

fn task_is_system_or_smartprobe(name: &str) -> bool {
    let trimmed = name.trim().trim_start_matches('\\');
    let lower = trimmed.to_lowercase();
    lower.starts_with("microsoft\\")
        || lower == "microsoft"
        || lower == "ark-storage-smartprobe"
        || lower.starts_with("\\microsoft\\")
}

fn publisher_matches_dir(dir_name: &str, publisher: &str) -> bool {
    let dn = dir_name.trim().to_lowercase();
    let pn = registry::normalize_owner_name(publisher).to_lowercase();
    if dn.is_empty() || pn.is_empty() {
        return false;
    }
    if dn == pn {
        return true;
    }
    let tokens: Vec<&str> = pn.split(|c: char| !c.is_alphanumeric()).filter(|s| s.chars().count() >= 3).collect();
    tokens.contains(&dn.as_str())
}

// ============================================================================
// 2. 四维残留只读扫描
// ============================================================================

struct CandidateSink {
    items: Vec<LeftoverCandidate>,
    seen: HashSet<String>,
}

impl CandidateSink {
    fn new() -> Self {
        CandidateSink { items: Vec::new(), seen: HashSet::new() }
    }
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        kind: &str,
        confidence: &str,
        executable: bool,
        target: String,
        detail: String,
        reason: String,
        estimated_bytes: Option<u64>,
        requires_admin: bool,
        hive_or_root: String,
        value_name: Option<String>,
        value_data: Option<String>,
    ) {
        let dedup = format!(
            "{}|{}|{}",
            kind,
            target.to_lowercase(),
            value_name.as_deref().unwrap_or("").to_lowercase()
        );
        if !self.seen.insert(dedup) {
            return;
        }
        let id = format!("cand-{}-{}", kind, self.items.len());
        self.items.push(LeftoverCandidate {
            id,
            kind: kind.to_string(),
            confidence: confidence.to_string(),
            executable,
            target,
            detail,
            reason,
            estimated_bytes,
            requires_admin,
            hive_or_root,
            value_name,
            value_data,
        });
    }
}

fn scan_first_level_appdata(
    root: Option<&Path>,
    app: &UninstallAppEntry,
    guard: &CrossAppGuard,
    sink: &mut CandidateSink,
    root_label: &str,
) {
    let Some(root) = root else { return };
    let Ok(rd) = fs::read_dir(root) else { return };
    let app_name_l = app.normalized_name.trim().to_lowercase();
    let install_base_l = app
        .install_location
        .as_deref()
        .and_then(|l| path_norm_lower(l).rsplit('\\').next().map(|s| s.to_string()));
    let publisher = app.publisher.as_deref().unwrap_or("");
    let publisher_l = registry::normalize_owner_name(publisher).to_lowercase();
    for ent in rd.flatten() {
        let path = ent.path();
        let Ok(md) = fs::symlink_metadata(&path) else { continue };
        if is_reparse_md(&md) || !md.is_dir() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        let lower = name.trim().to_lowercase();
        if lower.is_empty() || is_generic_blacklisted(&name) {
            continue;
        }
        let normalized_dir = registry::normalize_owner_name(&name).to_lowercase();
        let matches_app_name = !app_name_l.is_empty() && (lower == app_name_l || normalized_dir == app_name_l);
        let matches_install_base = install_base_l
            .as_deref()
            .map(|b| !b.is_empty() && (lower == b || normalized_dir == b))
            .unwrap_or(false);
        if (matches_app_name || matches_install_base) && is_specific_name(&name) {
            let est = estimate_bytes_no_reparse(&path);
            if let Some(conflict) = guard.conflicts(&name) {
                sink.push(
                    "disk_dir",
                    "low",
                    false,
                    path.to_string_lossy().into_owned(),
                    format!("{root_label}\\{name}（{est} 字节，跨应用冲突降级）"),
                    conflict,
                    Some(est),
                    false,
                    root.to_string_lossy().into_owned(),
                    None,
                    None,
                );
            } else {
                sink.push(
                    "disk_dir",
                    "medium",
                    !app.is_protected,
                    path.to_string_lossy().into_owned(),
                    format!("{root_label}\\{name}（{est} 字节）"),
                    format!("目录名精确匹配软件名/安装目录名“{}”", app.display_name),
                    Some(est),
                    false,
                    root.to_string_lossy().into_owned(),
                    None,
                    None,
                );
            }
            continue;
        }
        // 仅匹配 publisher：低置信度人工提示，永不可执行
        if !publisher_l.is_empty()
            && !is_generic_blacklisted(&publisher_l)
            && publisher_matches_dir(&name, publisher)
            && !lower.is_empty()
            && is_specific_name(&name)
        {
            let est = estimate_bytes_no_reparse(&path);
            let reason = if guard.publisher_used_by_others() {
                format!("仅匹配共享发布者“{publisher}”，且其他软件也使用该发布者，仅提示不可执行")
            } else {
                format!("仅匹配发布者“{publisher}”，无法确认归属，仅人工提示不可执行")
            };
            sink.push(
                "disk_dir",
                "low",
                false,
                path.to_string_lossy().into_owned(),
                format!("{root_label}\\{name}（{est} 字节）"),
                reason,
                Some(est),
                false,
                root.to_string_lossy().into_owned(),
                None,
                None,
            );
        }
    }
}

fn scan_shortcuts_recursive(
    dir: &Path,
    depth: usize,
    app: &UninstallAppEntry,
    guard: &CrossAppGuard,
    sink: &mut CandidateSink,
) {
    if depth > 4 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    let display_l = app.display_name.trim().to_lowercase();
    let normalized_l = app.normalized_name.trim().to_lowercase();
    let install_base_l = app
        .install_location
        .as_deref()
        .and_then(|l| path_norm_lower(l).rsplit('\\').next().map(|s| s.to_string()));
    for ent in rd.flatten() {
        let path = ent.path();
        let Ok(md) = fs::symlink_metadata(&path) else { continue };
        if is_reparse_md(&md) {
            continue;
        }
        if md.is_dir() {
            if depth < 4 {
                scan_shortcuts_recursive(&path, depth + 1, app, guard, sink);
            }
            continue;
        }
        if !md.is_file() {
            continue;
        }
        let file_name = ent.file_name().to_string_lossy().into_owned();
        let lower = file_name.to_lowercase();
        if !lower.ends_with(".lnk") {
            continue;
        }
        let stem = &file_name[..file_name.len() - 4];
        let stem_l = stem.trim().to_lowercase();
        let matches = stem_l == display_l
            || stem_l == normalized_l
            || install_base_l
                .as_deref()
                .map(|b| !b.is_empty() && stem_l == b)
                .unwrap_or(false);
        if !matches {
            continue;
        }
        let est = md.len();
        if let Some(conflict) = guard.conflicts(stem) {
            sink.push(
                "disk_file",
                "low",
                false,
                path.to_string_lossy().into_owned(),
                format!("快捷方式 .lnk（{est} 字节，跨应用冲突降级）"),
                conflict,
                Some(est),
                false,
                path.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
                None,
                None,
            );
        } else {
            sink.push(
                "disk_file",
                "high",
                !app.is_protected,
                path.to_string_lossy().into_owned(),
                format!("快捷方式 .lnk（{est} 字节）"),
                format!("快捷方式名称精确匹配“{}”", app.display_name),
                Some(est),
                false,
                path.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
                None,
                None,
            );
        }
    }
}

/// 四维只读残留扫描（磁盘 / 注册表+自启 / 第三方计划任务 / 第三方服务）。
pub fn scan_app_leftovers(
    app: &UninstallAppEntry,
    all_apps: &[UninstallAppEntry],
    roots: &UninstallScanRoots,
    ops: &dyn UninstallOpsBackend,
) -> Vec<LeftoverCandidate> {
    let mut sink = CandidateSink::new();
    let guard = CrossAppGuard::new(app, all_apps);
    let protected = app.is_protected;

    // 1) 磁盘残留：安装目录 + 快捷方式
    if let Some(ref loc) = app.install_location {
        let p = Path::new(loc);
        if let Ok(md) = fs::symlink_metadata(p) {
            if !is_reparse_md(&md) && md.is_dir() {
                let rules = analysis::prepare_rules(None);
                let item = PlannedItem {
                    index: 0,
                    path: loc.clone(),
                    owner: app.normalized_name.clone(),
                    owner_type: OwnerType::Software,
                    part: Part::Other,
                    risk: Risk::Low,
                    action: Action::DeleteDir,
                    reason: Some("uninstall leftover".to_string()),
                    estimated_reclaim_bytes: 0,
                    recoverable: true,
                    identity_snapshot: None,
                };
                if let Ok(ref prepared) = rules {
                    if cleanup::validate_target(&item, prepared).is_ok() {
                        let est = estimate_bytes_no_reparse(p);
                        let base_name = path_norm_lower(loc).rsplit('\\').next().unwrap_or("").to_string();
                        if let Some(conflict) = guard.conflicts(&base_name) {
                            sink.push(
                                "disk_dir",
                                "low",
                                false,
                                loc.clone(),
                                format!("安装目录（{est} 字节，跨应用冲突降级）"),
                                conflict,
                                Some(est),
                                false,
                                p.parent().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default(),
                                None,
                                None,
                            );
                        } else {
                            sink.push(
                                "disk_dir",
                                "high",
                                !protected,
                                loc.clone(),
                                format!(
                                    "安装目录（{est} 字节{}）",
                                    if app.install_location_inferred { "，由 DisplayIcon/UninstallString 推导" } else { "" }
                                ),
                                "安装目录仍存在且通过 cleanup.rs 安全铁闸（不跟随重解析点）".to_string(),
                                Some(est),
                                false,
                                p.parent().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default(),
                                None,
                                None,
                            );
                        }
                    }
                }
            }
        }
    }

    // AppData/ProgramData 一级目录
    scan_first_level_appdata(roots.local_appdata.as_deref(), app, &guard, &mut sink, "%LOCALAPPDATA%");
    scan_first_level_appdata(roots.appdata.as_deref(), app, &guard, &mut sink, "%APPDATA%");
    scan_first_level_appdata(roots.programdata.as_deref(), app, &guard, &mut sink, "%PROGRAMDATA%");

    // 快捷方式
    if let Some(ref d) = roots.user_desktop {
        scan_shortcuts_recursive(d, 0, app, &guard, &mut sink);
    }
    if let Some(ref d) = roots.start_menu_programs {
        scan_shortcuts_recursive(d, 0, app, &guard, &mut sink);
    }
    if let Some(ref d) = roots.startup_folder {
        scan_shortcuts_recursive(d, 0, app, &guard, &mut sink);
    }

    // 2) 注册表：Run/RunOnce 自启值
    let install_lower = app.install_location.as_deref().map(path_norm_lower).unwrap_or_default();
    let normalized_name_l = app.normalized_name.trim().to_lowercase();
    for rv in ops.list_run_values() {
        let key_lower = rv.key_path.to_lowercase();
        if !RUN_KEYS.iter().any(|(_, k)| k.eq_ignore_ascii_case(&key_lower)) {
            continue;
        }
        let data_lower = rv.value_data.to_lowercase().replace('/', "\\");
        let target = rv.key_path.clone();
        let requires_admin = rv.hive.eq_ignore_ascii_case("HKLM");
        let detail = format!(
            "{} → {} = {}",
            rv.key_path,
            rv.value_name,
            truncate_chars(&rv.value_data, 180)
        );
        let cmd_matches_app = !install_lower.is_empty()
            && (data_lower.contains(&install_lower) || data_lower.contains(&install_lower.replace(' ', "")));
        let value_name_l = rv.value_name.trim().to_lowercase();
        let name_matches_app = value_name_l == normalized_name_l && is_specific_name(&rv.value_name);
        if cmd_matches_app {
            let shared_with_other = guard
                .other_locations_lower
                .iter()
                .any(|o| !o.is_empty() && data_lower.contains(o));
            if shared_with_other {
                sink.push(
                    "reg_run_value",
                    "low",
                    false,
                    target,
                    detail,
                    "自启命令行同时指向其他已安装软件的安装目录，按跨应用防误删守卫降级".to_string(),
                    None,
                    requires_admin,
                    rv.key_path,
                    Some(rv.value_name),
                    Some(rv.value_data),
                );
            } else {
                sink.push(
                    "reg_run_value",
                    "high",
                    !protected,
                    target,
                    detail,
                    "开机自启命令行包含本软件安装目录".to_string(),
                    None,
                    requires_admin,
                    rv.hive.clone(),
                    Some(rv.value_name),
                    Some(rv.value_data),
                );
            }
        } else if name_matches_app && !is_generic_blacklisted(&rv.value_name) {
            if let Some(conflict) = guard.conflicts(&rv.value_name) {
                sink.push(
                    "reg_run_value",
                    "low",
                    false,
                    target,
                    detail,
                    conflict,
                    None,
                    requires_admin,
                    rv.hive.clone(),
                    Some(rv.value_name),
                    Some(rv.value_data),
                );
            } else {
                sink.push(
                    "reg_run_value",
                    "medium",
                    !protected,
                    target,
                    detail,
                    "开机自启值名精确匹配软件名（谨慎确认）".to_string(),
                    None,
                    requires_admin,
                    rv.hive.clone(),
                    Some(rv.value_name),
                    Some(rv.value_data),
                );
            }
        }
    }

    // 2b) 软件配置注册表键
    let key_candidate_name = app.normalized_name.trim().to_string();
    if is_specific_name(&key_candidate_name) && !is_generic_blacklisted(&key_candidate_name) {
        let conflict = guard.conflicts(&key_candidate_name);
        for prefix in ["HKCU\\Software", "HKLM\\SOFTWARE", "HKLM\\SOFTWARE\\WOW6432Node"] {
            let full = format!("{prefix}\\{key_candidate_name}");
            if validate_registry_target("reg_key", &full, None).is_err() {
                continue;
            }
            if ops.registry_key_exists(&full) {
                let requires_admin = full.to_uppercase().starts_with("HKLM\\");
                if let Some(ref c) = conflict {
                    sink.push(
                        "reg_key",
                        "low",
                        false,
                        full.clone(),
                        format!("软件配置注册表键 {full}"),
                        c.clone(),
                        None,
                        requires_admin,
                        prefix.to_string(),
                        None,
                        None,
                    );
                } else if let Some(ref reason) = protected_reason_for(false, &key_candidate_name, None, &[]) {
                    sink.push(
                        "reg_key",
                        "high",
                        false,
                        full.clone(),
                        format!("软件配置注册表键 {full}"),
                        reason.clone(),
                        None,
                        requires_admin,
                        prefix.to_string(),
                        None,
                        None,
                    );
                } else {
                    sink.push(
                        "reg_key",
                        "medium",
                        !protected,
                        full.clone(),
                        format!("软件配置注册表键 {full}"),
                        format!("注册表键名精确匹配软件名“{key_candidate_name}”，且通过跨应用防误删检查"),
                        None,
                        requires_admin,
                        prefix.to_string(),
                        None,
                        None,
                    );
                }
            }
        }
    }

    // 2c) 自身卸载注册表键
    if !app.reg_key_path.trim().is_empty()
        && validate_registry_target("uninstall_reg_key", &app.reg_key_path, None).is_ok()
    {
        let loc_exists = uninstall_still_present(app.install_location.as_deref());
        let detail = if loc_exists {
            format!(
                "卸载注册项 {}（安装目录仍存在：{}；建议先运行官方卸载器，或由用户主动勾选清理残留卸载项）",
                app.reg_key_path,
                app.install_location.as_deref().unwrap_or("")
            )
        } else {
            format!("卸载注册项 {}（安装目录已不存在）", app.reg_key_path)
        };
        sink.push(
            "uninstall_reg_key",
            "high",
            !protected,
            app.reg_key_path.clone(),
            detail,
            "当前软件自身的 Uninstall 注册表项".to_string(),
            app.estimated_size_bytes,
            app.hive.eq_ignore_ascii_case("HKLM"),
            app.hive.clone(),
            None,
            None,
        );
    }

    // 3) 第三方计划任务关联（只读枚举）
    let task_name_marker = normalized_name_l.clone();
    for task in ops.list_scheduled_tasks() {
        if task_is_system_or_smartprobe(&task.name) {
            continue;
        }
        let cmd_lower = task.command.to_lowercase().replace('/', "\\");
        let task_name_l = task.name.trim().trim_start_matches('\\').to_lowercase();
        let cmd_matches = !install_lower.is_empty() && cmd_lower.contains(&install_lower);
        let name_matches = !task_name_marker.is_empty()
            && task_name_l.contains(&task_name_marker)
            && is_specific_name(&task_name_marker);
        if !cmd_matches && !name_matches {
            continue;
        }
        let shared_with_other = guard
            .other_locations_lower
            .iter()
            .any(|o| !o.is_empty() && cmd_lower.contains(o));
        let conflict = guard.conflicts(&task.name);
        if cmd_matches && !shared_with_other && conflict.is_none() {
            sink.push(
                "scheduled_task",
                "high",
                !protected,
                task.name.clone(),
                format!("第三方计划任务 {} → {}", task.name, truncate_chars(&task.command, 180)),
                "计划任务要运行的命令行包含本软件安装目录".to_string(),
                None,
                true,
                "task".to_string(),
                None,
                None,
            );
        } else if name_matches && !is_generic_blacklisted(&task.name) {
            let reason = if let Some(c) = conflict {
                c
            } else if shared_with_other {
                "计划任务命令行同时指向其他已安装软件目录，按跨应用防误删守卫降级".to_string()
            } else {
                "计划任务名包含软件名（中等置信度，需人工确认）".to_string()
            };
            let executable = !protected && conflict_is_none(&reason) && !shared_with_other;
            sink.push(
                "scheduled_task",
                if executable { "medium" } else { "low" },
                executable,
                task.name.clone(),
                format!("第三方计划任务 {} → {}", task.name, truncate_chars(&task.command, 180)),
                reason,
                None,
                true,
                "task".to_string(),
                None,
                None,
            );
        } else {
            sink.push(
                "scheduled_task",
                "low",
                false,
                task.name.clone(),
                format!("第三方计划任务 {} → {}", task.name, truncate_chars(&task.command, 180)),
                conflict.unwrap_or_else(|| "计划任务关联存在共享路径冲突，仅提示不可执行".to_string()),
                None,
                true,
                "task".to_string(),
                None,
                None,
            );
        }
    }

    // 4) 第三方 Windows 服务关联（只读，绝不自动停用/删除）
    if !install_lower.is_empty() {
        for svc in ops.list_services() {
            let img_p = svc.image_path.trim().trim_matches('"').replace('/', "\\");
            let image_lower = path_norm_lower(img_p.trim_start_matches("\\??\\"));
            if image_lower.is_empty() {
                continue;
            }
            if image_lower == install_lower || image_lower.starts_with(&format!("{install_lower}\\")) {
                sink.push(
                    "service_info",
                    "high",
                    false,
                    svc.name.clone(),
                    format!(
                        "服务 {}（{}），ImagePath={}，Start={:?}。仅检测提示：本阶段不自动停用或删除任何服务，请人工在“服务”管理器中确认处理。",
                        svc.name, svc.display_name, svc.image_path, svc.start
                    ),
                    "服务 ImagePath 明确指向本软件安装目录（只读提示，executable=false）".to_string(),
                    None,
                    false,
                    "HKLM\\SYSTEM\\CurrentControlSet\\Services".to_string(),
                    None,
                    None,
                );
            }
        }
    }

    sink.items
}

fn conflict_is_none(reason: &str) -> bool {
    !reason.contains("跨应用") && !reason.contains("共享路径冲突")
}

/// 全局开机自启巡检：4 处 Run/RunOnce 注册表值 + 启动文件夹文件（全部只读）。
pub fn list_startup_items_with_ops(
    ops: &dyn UninstallOpsBackend,
    roots: &UninstallScanRoots,
) -> Vec<StartupItem> {
    let mut out = Vec::new();
    for rv in ops.list_run_values() {
        out.push(StartupItem {
            source: "registry_run".to_string(),
            hive: Some(rv.hive.clone()),
            key_path: Some(rv.key_path.clone()),
            name: rv.value_name.clone(),
            command: rv.value_data.clone(),
            path: None,
            requires_admin: rv.hive.eq_ignore_ascii_case("HKLM"),
        });
    }
    if let Some(ref dir) = roots.startup_folder {
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                let path = ent.path();
                let Ok(md) = fs::symlink_metadata(&path) else { continue };
                if is_reparse_md(&md) || !md.is_file() {
                    continue;
                }
                let name = ent.file_name().to_string_lossy().into_owned();
                // 启动文件夹中的 shell 元数据文件不是开机自启项，大小写不敏感跳过。
                let lower_name = name.to_ascii_lowercase();
                if lower_name == "desktop.ini" || lower_name == "thumbs.db" {
                    continue;
                }
                out.push(StartupItem {
                    source: "startup_folder".to_string(),
                    hive: None,
                    key_path: None,
                    name,
                    command: path.to_string_lossy().into_owned(),
                    path: Some(path.to_string_lossy().into_owned()),
                    requires_admin: false,
                });
            }
        }
    }
    out.truncate(1000);
    out
}

pub fn list_startup_items() -> Vec<StartupItem> {
    list_startup_items_with_ops(&WindowsUninstallOps::new(), &UninstallScanRoots::production())
}

// ============================================================================
// 3. 注册表白名单铁闸 + .reg 片段生成
// ============================================================================

fn has_bad_reg_component(s: &str) -> bool {
    let t = s.trim();
    t.is_empty()
        || t == "."
        || t == ".."
        || t.contains('\0')
        || t.chars().any(|c| c.is_control())
        || t.contains('/')
}

fn path_components_exact(s: &str) -> Option<Vec<String>> {
    let t = s.trim();
    if t.is_empty() || t.starts_with('\\') || t.ends_with('\\') || t.contains("\\\\") {
        return None;
    }
    let comps: Vec<&str> = t.split('\\').collect();
    if comps.iter().any(|c| has_bad_reg_component(c)) {
        return None;
    }
    Some(comps.into_iter().map(|c| c.to_string()).collect())
}

fn first_component_blacklisted(seg: &str) -> bool {
    let l = seg.to_lowercase();
    matches!(
        l.as_str(),
        "microsoft"
            | "windows"
            | "policies"
            | "classes"
            | "clients"
            | "registeredapplications"
            | "odbc"
            | "wow6432node"
            | "ark-storage"
    )
}

/// 注册表目标严格白名单校验（绕过/根自身/黑名单一律拒绝）。
/// `kind` 取 `reg_key` | `uninstall_reg_key` | `reg_run_value`；`value_name` 仅在 `reg_run_value` 使用。
pub fn validate_registry_target(kind: &str, target: &str, value_name: Option<&str>) -> Result<(), String> {
    if target.trim() != target || target.is_empty() {
        return Err("注册表目标为空或首尾含空白，拒绝".to_string());
    }
    let comps = path_components_exact(target).ok_or_else(|| format!("注册表路径语法非法（拒绝根/空组件/控制字符/斜杠）: {target}"))?;
    if comps.len() < 2 {
        return Err(format!("注册表路径深度不足: {target}"));
    }
    match kind {
        "reg_run_value" => {
            let allowed = RUN_KEYS.iter().any(|(_, k)| k.eq_ignore_ascii_case(target));
            if !allowed {
                return Err(format!("reg_run_value 仅允许 4 处 Run/RunOnce 键，拒绝: {target}"));
            }
            let Some(vn) = value_name else {
                return Err("reg_run_value 缺少 value_name".to_string());
            };
            if vn.trim().is_empty() || vn != vn.trim() || vn.chars().count() > 255 || vn.chars().any(|c| c.is_control()) || vn.contains('\0') {
                return Err("reg_run_value 的值名非法（空/空白/控制字符/超长）".to_string());
            }
            if vn == "(Default)" || vn.eq_ignore_ascii_case("default") {
                return Err("reg_run_value 拒绝默认值名".to_string());
            }
            Ok(())
        }
        "uninstall_reg_key" => {
            let hive_l = comps[0].to_lowercase();
            if hive_l != "hkcu" && hive_l != "hklm" {
                return Err(format!("uninstall_reg_key 仅允许 HKCU/HKLM: {target}"));
            }
            if comps.get(1).map(|s| s.to_lowercase()).as_deref() != Some("software") {
                return Err(format!("uninstall_reg_key 必须以 SOFTWARE 开头: {target}"));
            }
            let mut idx = 2usize;
            let mut tail: Vec<String> = comps[2..].iter().map(|s| s.to_lowercase()).collect();
            if hive_l == "hklm" && tail.first().map(|s| s.as_str()) == Some("wow6432node") {
                idx += 1;
                tail = comps[3..].iter().map(|s| s.to_lowercase()).collect();
            }
            let _ = idx;
            let expected_prefix = ["microsoft", "windows", "currentversion", "uninstall"];
            if tail.len() != expected_prefix.len() + 1 {
                return Err(format!(
                    "uninstall_reg_key 必须严格为 ...\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\<single_subkey>（拒绝根自身或更深层）: {target}"
                ));
            }
            if !expected_prefix.iter().zip(tail.iter()).all(|(a, b)| a == b) {
                return Err(format!("uninstall_reg_key 路径不在 Uninstall 白名单下: {target}"));
            }
            let sub = &comps[comps.len() - 1];
            if has_bad_reg_component(sub) {
                return Err("uninstall_reg_key 的子键名非法".to_string());
            }
            Ok(())
        }
        "reg_key" => {
            let hive_l = comps[0].to_lowercase();
            if hive_l != "hkcu" && hive_l != "hklm" {
                return Err(format!("reg_key 仅允许 HKCU/HKLM: {target}"));
            }
            if comps[1].to_lowercase() != "software" {
                return Err(format!("reg_key 必须以 Software/SOFTWARE 开头（拒绝 SYSTEM 等服务/系统根）: {target}"));
            }
            if hive_l == "hklm" && comps.len() >= 3 && comps[2].eq_ignore_ascii_case("wow6432node") {
                if comps.len() < 4 {
                    return Err("reg_key 拒绝 WOW6432Node 根自身，必须包含应用子键".to_string());
                }
                if first_component_blacklisted(&comps[3]) {
                    return Err(format!("reg_key 拒绝受保护/系统键首段: {}", comps[3]));
                }
                return Ok(());
            }
            if comps.len() < 3 {
                return Err(format!("reg_key 拒绝 Software 根自身，必须包含应用子键: {target}"));
            }
            if first_component_blacklisted(&comps[2]) {
                return Err(format!("reg_key 拒绝受保护/系统键首段: {}", comps[2]));
            }
            Ok(())
        }
        other => Err(format!("未知注册表目标类型: {other}")),
    }
}

fn reg_hkey_prefix(key_path: &str) -> String {
    if key_path.len() >= 5 && key_path[..5].eq_ignore_ascii_case("HKCU\\") {
        format!("HKEY_CURRENT_USER\\{}", &key_path[5..])
    } else if key_path.len() >= 5 && key_path[..5].eq_ignore_ascii_case("HKLM\\") {
        format!("HKEY_LOCAL_MACHINE\\{}", &key_path[5..])
    } else {
        key_path.to_string()
    }
}

fn escape_reg_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => {}
            c => out.push(c),
        }
    }
    out
}

/// 生成标准 `Windows Registry Editor Version 5.00` 单值还原片段（文本形式）。
pub fn build_reg_value_fragment(key_path: &str, value_name: &str, value_data: &str) -> String {
    format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{}]\r\n\"{}\"=\"{}\"\r\n",
        reg_hkey_prefix(key_path),
        escape_reg_string(value_name),
        escape_reg_string(value_data)
    )
}

/// 将 `.reg` 文本编码为 UTF-16LE（带 BOM），供真机 `reg import` 与 Mock 统一口径复用。
pub fn encode_reg_fragment_utf16le(text: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes
}

// ============================================================================
// 4. 官方卸载器解析/拉起
// ============================================================================

fn find_msi_guid(s: &str) -> Option<String> {
    let open = s.find('{')?;
    let rest = &s[open + 1..];
    let close_rel = rest.find('}')?;
    let inner = &rest[..close_rel];
    let groups: Vec<&str> = inner.split('-').collect();
    let lens = [8usize, 4, 4, 4, 12];
    if groups.len() == lens.len()
        && groups
            .iter()
            .zip(lens.iter())
            .all(|(g, want)| g.len() == *want && g.chars().all(|c| c.is_ascii_hexdigit()))
    {
        Some(format!("{{{inner}}}"))
    } else {
        None
    }
}

fn split_windows_command_line(raw: &str) -> Result<(String, Vec<String>), String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    for ch in raw.trim().chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    tokens.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if in_quotes {
        return Err("卸载命令引号不闭合".to_string());
    }
    if has_token {
        tokens.push(cur);
    }
    let Some(program) = tokens.first().cloned() else {
        return Err("卸载命令为空".to_string());
    };
    Ok((program, tokens.into_iter().skip(1).collect()))
}

/// 解析官方卸载命令：MSI 规范化为 `msiexec.exe /x {GUID}`（绝不追加 /quiet /S）；普通 exe 按引号拆分参数。
pub fn parse_official_uninstaller(app: &UninstallAppEntry) -> Result<LaunchResult, String> {
    let raw = app
        .uninstall_string
        .as_deref()
        .or(app.quiet_uninstall_string.as_deref())
        .ok_or_else(|| "该软件没有 UninstallString，无法自动拉起官方卸载器".to_string())?;
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("UninstallString 为空".to_string());
    }
    let looks_msi = app.is_msi || raw.to_lowercase().contains("msiexec");
    if looks_msi {
        let guid = find_msi_guid(raw)
            .ok_or_else(|| "MSI UninstallString 中未找到 {GUID} 产品码，拒绝拉起".to_string())?;
        return Ok(LaunchResult {
            program: "msiexec.exe".to_string(),
            args: vec!["/x".to_string(), guid],
            is_msi: true,
        });
    }
    let (program, args) = split_windows_command_line(raw)?;
    let mut program_expanded = program.trim().trim_matches('"').replace('/', "\\");
    if program_expanded.contains('%') {
        program_expanded = rules::expand_env_vars_lenient(&program_expanded)
            .ok_or_else(|| "卸载器路径环境变量无法展开".to_string())?;
    }
    if !program_expanded.to_lowercase().ends_with(".exe") {
        return Err(format!("官方卸载器不是 .exe: {program_expanded}"));
    }
    let b = program_expanded.as_bytes();
    if program_expanded.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return Err(format!("官方卸载器必须是本地绝对路径: {program_expanded}"));
    }
    Ok(LaunchResult { program: program_expanded, args, is_msi: false })
}

pub fn launch_official_uninstaller(
    app: &UninstallAppEntry,
    ops: &dyn UninstallOpsBackend,
) -> Result<LaunchResult, String> {
    if app.is_protected {
        return Err(format!(
            "受保护软件禁止自动拉起卸载器：{}（{}）",
            app.display_name,
            app.protected_reason.as_deref().unwrap_or("系统关键组件")
        ));
    }
    let parsed = parse_official_uninstaller(app)?;
    ops.launch_uninstaller(&parsed.program, &parsed.args)?;
    Ok(parsed)
}

// ============================================================================
// 5. 不可变残留清理计划与执行
// ============================================================================

fn disk_action_for_kind(kind: &str) -> Option<Action> {
    match kind {
        "disk_dir" => Some(Action::DeleteDir),
        "disk_file" => Some(Action::DeleteFile),
        _ => None,
    }
}

/// 生成不可变残留清理计划：仅接受存在于当前扫描结果、executable=true 且非 low/服务/受保护/伪造的项。
pub fn create_leftover_plan(
    app: &UninstallAppEntry,
    candidates: &[LeftoverCandidate],
    selected_ids: &[String],
    rules: &PreparedRules,
) -> Result<LeftoverPlan, String> {
    let now = epoch_ms();
    let token_full = crate::server::generate_token();
    let plan_id = format!("plan-{}-{}", now, &token_full[..8.min(token_full.len())]);
    let approval_token = crate::server::generate_token();
    let cand_map: HashMap<&str, &LeftoverCandidate> = candidates.iter().map(|c| (c.id.as_str(), c)).collect();

    let mut items: Vec<LeftoverPlanItem> = Vec::new();
    let mut rejected: Vec<LeftoverRejected> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut seen_targets: HashSet<String> = HashSet::new();

    for sel in selected_ids {
        if !seen_ids.insert(sel.clone()) {
            continue;
        }
        let Some(cand) = cand_map.get(sel.as_str()) else {
            rejected.push(LeftoverRejected {
                candidate_id: sel.clone(),
                target: String::new(),
                reason: "候选 ID 不在当前扫描结果中（疑似伪造/过期），拒绝".to_string(),
            });
            continue;
        };
        let target = cand.target.trim().to_string();
        if app.is_protected {
            rejected.push(LeftoverRejected {
                candidate_id: sel.clone(),
                target,
                reason: format!(
                    "软件受保护（{}），拒绝生成残留清理计划",
                    app.protected_reason.as_deref().unwrap_or("系统关键组件")
                ),
            });
            continue;
        }
        if cand.kind == "service_info" {
            rejected.push(LeftoverRejected {
                candidate_id: sel.clone(),
                target,
                reason: "Windows 服务仅只读提示（executable=false），本阶段绝不自动停用或删除".to_string(),
            });
            continue;
        }
        if cand.confidence == "low" {
            rejected.push(LeftoverRejected {
                candidate_id: sel.clone(),
                target,
                reason: "低置信度候选仅人工提示，拒绝进入执行计划".to_string(),
            });
            continue;
        }
        if cand.kind == "reg_run_value" {
            let Some(ref vn) = cand.value_name else {
                rejected.push(LeftoverRejected {
                    candidate_id: sel.clone(),
                    target,
                    reason: "reg_run_value 缺少值名，拒绝".to_string(),
                });
                continue;
            };
            if validate_registry_target("reg_run_value", &target, Some(vn)).is_err() {
                rejected.push(LeftoverRejected {
                    candidate_id: sel.clone(),
                    target,
                    reason: "Run/RunOnce 单值白名单校验失败，拒绝".to_string(),
                });
                continue;
            }
        }
        if !cand.executable {
            rejected.push(LeftoverRejected {
                candidate_id: sel.clone(),
                target,
                reason: format!("候选 executable=false（kind={}），拒绝进入执行计划", cand.kind),
            });
            continue;
        }
        let dedup = format!(
            "{}|{}|{}",
            cand.kind,
            target.to_lowercase(),
            cand.value_name.as_deref().unwrap_or("").to_lowercase()
        );
        if !seen_targets.insert(dedup) {
            rejected.push(LeftoverRejected {
                candidate_id: sel.clone(),
                target,
                reason: "与已选候选项目标重复，已去重拒绝".to_string(),
            });
            continue;
        }
        if cand.kind == "reg_key" {
            if let Err(reason) = validate_registry_target("reg_key", &target, None) {
                rejected.push(LeftoverRejected { candidate_id: sel.clone(), target, reason });
                continue;
            }
        }
        if cand.kind == "uninstall_reg_key" {
            if let Err(reason) = validate_registry_target("uninstall_reg_key", &target, None) {
                rejected.push(LeftoverRejected { candidate_id: sel.clone(), target, reason });
                continue;
            }
            if !target.eq_ignore_ascii_case(&app.reg_key_path) {
                rejected.push(LeftoverRejected {
                    candidate_id: sel.clone(),
                    target,
                    reason: "uninstall_reg_key 目标与当前软件卸载注册项不一致，拒绝".to_string(),
                });
                continue;
            }
        }
        if cand.kind == "scheduled_task" {
            if target.trim().is_empty() || task_is_system_or_smartprobe(&target) {
                rejected.push(LeftoverRejected {
                    candidate_id: sel.clone(),
                    target,
                    reason: "计划任务属于 Microsoft 系统任务或 ARK-Storage-SmartProbe，硬禁止删除".to_string(),
                });
                continue;
            }
        }
        let mut identity_snapshot: Option<Identity> = None;
        if let Some(action) = disk_action_for_kind(&cand.kind) {
            let mut item = PlannedItem {
                index: 0,
                path: target.clone(),
                owner: app.normalized_name.clone(),
                owner_type: OwnerType::Software,
                part: Part::Other,
                risk: Risk::Low,
                action,
                reason: Some(cand.reason.clone()),
                estimated_reclaim_bytes: cand.estimated_bytes.unwrap_or(0),
                recoverable: true,
                identity_snapshot: None,
            };
            match cleanup::validate_target(&item, rules) {
                Ok(Some(id)) => {
                    item.identity_snapshot = Some(id.clone());
                    identity_snapshot = Some(id);
                }
                Ok(None) => {
                    rejected.push(LeftoverRejected {
                        candidate_id: sel.clone(),
                        target,
                        reason: "磁盘目标未返回 Windows 身份，拒绝".to_string(),
                    });
                    continue;
                }
                Err(reason) => {
                    rejected.push(LeftoverRejected { candidate_id: sel.clone(), target, reason });
                    continue;
                }
            }
        }
        if !matches!(
            cand.kind.as_str(),
            "disk_dir" | "disk_file" | "reg_key" | "reg_run_value" | "uninstall_reg_key" | "scheduled_task"
        ) {
            rejected.push(LeftoverRejected {
                candidate_id: sel.clone(),
                target,
                reason: format!("不支持的候选类型: {}", cand.kind),
            });
            continue;
        }
        items.push(LeftoverPlanItem {
            index: items.len(),
            candidate_id: cand.id.clone(),
            kind: cand.kind.clone(),
            confidence: cand.confidence.clone(),
            target,
            value_name: cand.value_name.clone(),
            value_data: cand.value_data.clone(),
            hive_or_root: cand.hive_or_root.clone(),
            detail: cand.detail.clone(),
            estimated_bytes: cand.estimated_bytes.unwrap_or(0),
            requires_admin: cand.requires_admin,
            identity_snapshot,
        });
    }

    let has_registry = items
        .iter()
        .any(|i| matches!(i.kind.as_str(), "reg_key" | "reg_run_value" | "uninstall_reg_key"));
    let has_task = items.iter().any(|i| i.kind == "scheduled_task");
    let requires_admin = items.iter().any(|i| i.requires_admin);
    let total_estimated_bytes = items.iter().map(|i| i.estimated_bytes).sum();
    Ok(LeftoverPlan {
        plan_id,
        approval_token,
        created_ms: now,
        expires_ms: now.saturating_add(UNINSTALL_PLAN_TTL_MS),
        consumed: false,
        app_id: app.app_id.clone(),
        app_display_name: app.display_name.clone(),
        items,
        rejected,
        has_registry,
        has_task,
        requires_admin,
        total_estimated_bytes,
    })
}

fn write_pretty_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(value).map_err(|e| format!("序列化 JSON 失败: {e}"))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建目录失败 {}: {e}", parent.display()))?;
    }
    fs::write(path, data).map_err(|e| format!("写入文件失败 {}: {e}", path.display()))
}

/// 执行已审批的残留清理计划（令牌常量时间校验 + 未过期 + 一次性消费 + 备份 Fail-Closed）。
pub fn execute_leftover_plan(
    plan: &mut LeftoverPlan,
    approval_token: &str,
    cfg: &CleanupStorageConfig,
    ops: &dyn UninstallOpsBackend,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(usize, &str, &str),
) -> Result<LeftoverExecutionReport, String> {
    if plan.consumed {
        return Err("残留清理计划已被执行过（consumed=true），拒绝重放".to_string());
    }
    if !const_time_eq(approval_token.as_bytes(), plan.approval_token.as_bytes()) {
        return Err("审批令牌 approval_token 不匹配，拒绝执行".to_string());
    }
    let started_ms = epoch_ms();
    if started_ms > plan.expires_ms {
        return Err(format!(
            "残留清理计划已过期（expires_ms={}，当前 now_ms={}），请重新生成计划",
            plan.expires_ms, started_ms
        ));
    }
    if plan.items.is_empty() {
        return Err("残留清理计划没有可执行项，拒绝执行".to_string());
    }
    let rules = analysis::prepare_rules(None)?;
    fs::create_dir_all(&cfg.audit_dir)
        .map_err(|e| format!("无法创建审计目录 {}: {e}", cfg.audit_dir.display()))?;
    let reg_backup_dir = cfg.audit_dir.join("reg-backups");
    let task_backup_dir = cfg.audit_dir.join("task-backups");
    fs::create_dir_all(&reg_backup_dir)
        .map_err(|e| format!("无法创建注册表备份目录 {}: {e}", reg_backup_dir.display()))?;
    fs::create_dir_all(&task_backup_dir)
        .map_err(|e| format!("无法创建任务备份目录 {}: {e}", task_backup_dir.display()))?;

    // 所有前置校验通过后立即消费，任何情况下不可重放。
    plan.consumed = true;
    let plan_id = plan.plan_id.clone();
    let app_id = plan.app_id.clone();
    let app_display_name = plan.app_display_name.clone();
    let items_snapshot = plan.items.clone();

    let mut results: Vec<LeftoverItemResult> = Vec::with_capacity(items_snapshot.len());
    let mut batch_items: Vec<QuarantineItem> = Vec::new();
    let mut quarantine_roots_used: Vec<String> = Vec::new();
    let mut reg_backup_paths: Vec<String> = Vec::new();
    let mut task_backup_paths: Vec<String> = Vec::new();
    let mut quarantined_count = 0u64;
    let mut deleted_count = 0u64;
    let mut requires_admin_count = 0u64;
    let mut failed_count = 0u64;
    let mut identity_changed_count = 0u64;
    let mut cancelled_count = 0u64;
    let mut cancelled_seen = false;

    for item in &items_snapshot {
        let mut res = LeftoverItemResult {
            index: item.index,
            candidate_id: item.candidate_id.clone(),
            kind: item.kind.clone(),
            target: item.target.clone(),
            value_name: item.value_name.clone(),
            status: String::new(),
            backup_path: None,
            quarantine_path: None,
            moved_bytes: 0,
            error: None,
            os_code: None,
        };
        if cancel.load(Ordering::Relaxed) {
            res.status = "cancelled".to_string();
            cancelled_seen = true;
            cancelled_count += 1;
            progress(item.index, &item.target, "cancelled");
            results.push(res);
            continue;
        }
        progress(item.index, &item.target, "running");
        match item.kind.as_str() {
            "disk_dir" | "disk_file" => {
                let Some(action) = disk_action_for_kind(&item.kind) else {
                    res.status = "failed".to_string();
                    res.error = Some("内部错误：磁盘动作缺失".to_string());
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                };
                let mut planned = PlannedItem {
                    index: item.index,
                    path: item.target.clone(),
                    owner: app_display_name.clone(),
                    owner_type: OwnerType::Software,
                    part: Part::Other,
                    risk: Risk::Low,
                    action,
                    reason: None,
                    estimated_reclaim_bytes: item.estimated_bytes,
                    recoverable: true,
                    identity_snapshot: item.identity_snapshot.clone(),
                };
                match cleanup::validate_target(&planned, &rules) {
                    Ok(Some(current_id)) => {
                        planned.identity_snapshot = Some(current_id.clone());
                        if item.identity_snapshot.as_ref() != Some(&current_id) {
                            res.status = "identity_changed".to_string();
                            res.error = Some("目标 Windows 身份与计划快照不一致（可能被替换），已跳过".to_string());
                            identity_changed_count += 1;
                            progress(item.index, &item.target, "identity_changed");
                            results.push(res);
                            continue;
                        }
                    }
                    Ok(None) => {
                        res.status = "failed".to_string();
                        res.error = Some("磁盘目标未返回身份，拒绝移动".to_string());
                        failed_count += 1;
                        progress(item.index, &item.target, "failed");
                        results.push(res);
                        continue;
                    }
                    Err(reason) => {
                        res.status = "failed".to_string();
                        res.error = Some(reason);
                        failed_count += 1;
                        progress(item.index, &item.target, "failed");
                        results.push(res);
                        continue;
                    }
                }
                let (qroot, qroot_norm) = match cleanup::prepare_quarantine_root(cfg, &item.target) {
                    Ok(v) => v,
                    Err(e) => {
                        res.status = "failed".to_string();
                        res.error = Some(e);
                        failed_count += 1;
                        progress(item.index, &item.target, "failed");
                        results.push(res);
                        continue;
                    }
                };
                let dest_dir = qroot.join(&plan_id).join(format!("item-{}", item.index));
                if let Err(e) = fs::create_dir_all(&dest_dir) {
                    res.status = "failed".to_string();
                    res.error = Some(format!("创建隔离目标目录失败 {}: {e}", dest_dir.display()));
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                }
                let target_path = PathBuf::from(&item.target);
                let Some(base) = target_path.file_name().map(|s| s.to_os_string()) else {
                    res.status = "failed".to_string();
                    res.error = Some(format!("目标缺少文件名: {}", item.target));
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                };
                let dest = dest_dir.join(&base);
                let size_before = estimate_bytes_no_reparse(&target_path);
                match fs::rename(&target_path, &dest) {
                    Ok(()) => {
                        res.status = "quarantined".to_string();
                        res.quarantine_path = Some(dest.to_string_lossy().into_owned());
                        res.moved_bytes = size_before;
                        quarantined_count += 1;
                        if !quarantine_roots_used.iter().any(|r| r.eq_ignore_ascii_case(&qroot_norm)) {
                            quarantine_roots_used.push(qroot_norm.clone());
                        }
                        batch_items.push(QuarantineItem {
                            index: item.index,
                            quarantine_root: qroot_norm.clone(),
                            original_path: item.target.clone(),
                            action,
                            quarantine_path: dest.to_string_lossy().into_owned(),
                            moved_children: Vec::new(),
                            estimated_bytes: item.estimated_bytes,
                            moved_bytes: size_before,
                            state: "active".to_string(),
                            restored_children: Vec::new(),
                            conflicts: Vec::new(),
                            restored_ms: None,
                            purged_ms: None,
                            purge_skipped: Vec::new(),
                        });
                    }
                    Err(e) => {
                        res.status = "failed".to_string();
                        res.os_code = e.raw_os_error();
                        res.error = Some(format!(
                            "隔离移动失败（未降级为永久删除）: {} -> {}: {e}",
                            target_path.display(),
                            dest.display()
                        ));
                        failed_count += 1;
                    }
                }
            }
            "reg_key" | "uninstall_reg_key" => {
                if let Err(reason) = validate_registry_target(&item.kind, &item.target, None) {
                    res.status = "failed".to_string();
                    res.error = Some(reason);
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                }
                let backup = reg_backup_dir.join(format!("reg-{}-item-{}.reg", plan_id, item.index));
                let backup_res = ops.backup_reg_key(&item.target, &backup);
                if let Err(e) = backup_res {
                    res.status = "failed".to_string();
                    res.error = Some(format!("注册表备份失败，已按 Fail-Closed 中止删除: {e}"));
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                }
                if let Err(e) = verify_nonempty_file(&backup) {
                    res.status = "failed".to_string();
                    res.error = Some(format!("注册表备份校验失败，已按 Fail-Closed 中止删除: {e}"));
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                }
                res.backup_path = Some(backup.to_string_lossy().into_owned());
                reg_backup_paths.push(backup.to_string_lossy().into_owned());
                match ops.delete_reg_key(&item.target) {
                    Ok(()) => {
                        res.status = "deleted".to_string();
                        deleted_count += 1;
                    }
                    Err(e) if e.is_access_denied() => {
                        res.status = "requires_admin".to_string();
                        res.os_code = Some(5);
                        res.error = Some(format!("需要管理员权限才能删除该 HKLM 注册表键: {}", e.message));
                        requires_admin_count += 1;
                    }
                    Err(e) => {
                        res.status = "failed".to_string();
                        res.os_code = e.code;
                        res.error = Some(e.message);
                        failed_count += 1;
                    }
                }
            }
            "reg_run_value" => {
                let Some(ref vn) = item.value_name else {
                    res.status = "failed".to_string();
                    res.error = Some("缺少 Run 值名".to_string());
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                };
                if let Err(reason) = validate_registry_target("reg_run_value", &item.target, Some(vn)) {
                    res.status = "failed".to_string();
                    res.error = Some(reason);
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                }
                let backup = reg_backup_dir.join(format!("reg-{}-item-{}.reg", plan_id, item.index));
                let value_data = item.value_data.as_deref().unwrap_or("");
                let backup_res = ops.backup_reg_value(&item.target, vn, value_data, &backup);
                if let Err(e) = backup_res {
                    res.status = "failed".to_string();
                    res.error = Some(format!("Run 自启值备份失败，已按 Fail-Closed 中止删除: {e}"));
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                }
                if let Err(e) = verify_nonempty_file(&backup) {
                    res.status = "failed".to_string();
                    res.error = Some(format!("Run 自启值备份校验失败，已按 Fail-Closed 中止删除: {e}"));
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                }
                res.backup_path = Some(backup.to_string_lossy().into_owned());
                reg_backup_paths.push(backup.to_string_lossy().into_owned());
                match ops.delete_reg_value(&item.target, vn) {
                    Ok(()) => {
                        res.status = "deleted".to_string();
                        deleted_count += 1;
                    }
                    Err(e) if e.is_access_denied() => {
                        res.status = "requires_admin".to_string();
                        res.os_code = Some(5);
                        res.error = Some(format!("需要管理员权限才能删除该自启值: {}", e.message));
                        requires_admin_count += 1;
                    }
                    Err(e) => {
                        res.status = "failed".to_string();
                        res.os_code = e.code;
                        res.error = Some(e.message);
                        failed_count += 1;
                    }
                }
            }
            "scheduled_task" => {
                if task_is_system_or_smartprobe(&item.target) {
                    res.status = "failed".to_string();
                    res.error = Some("硬禁止删除 \\Microsoft\\* 系统任务或 ARK-Storage-SmartProbe".to_string());
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                }
                let backup = task_backup_dir.join(format!("task-{}-item-{}.xml", plan_id, item.index));
                let backup_res = ops.backup_task_xml(&item.target, &backup);
                if let Err(e) = backup_res {
                    res.status = "failed".to_string();
                    res.error = Some(format!("计划任务 XML 备份失败，已按 Fail-Closed 中止删除: {e}"));
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                }
                if let Err(e) = verify_nonempty_file(&backup) {
                    res.status = "failed".to_string();
                    res.error = Some(format!("计划任务 XML 备份校验失败，已按 Fail-Closed 中止删除: {e}"));
                    failed_count += 1;
                    progress(item.index, &item.target, "failed");
                    results.push(res);
                    continue;
                }
                res.backup_path = Some(backup.to_string_lossy().into_owned());
                task_backup_paths.push(backup.to_string_lossy().into_owned());
                match ops.delete_scheduled_task(&item.target) {
                    Ok(()) => {
                        res.status = "deleted".to_string();
                        deleted_count += 1;
                    }
                    Err(e) if e.is_access_denied() => {
                        res.status = "requires_admin".to_string();
                        res.os_code = Some(5);
                        res.error = Some(format!("需要管理员权限才能删除该计划任务: {}", e.message));
                        requires_admin_count += 1;
                    }
                    Err(e) => {
                        res.status = "failed".to_string();
                        res.os_code = e.code;
                        res.error = Some(e.message);
                        failed_count += 1;
                    }
                }
            }
            other => {
                res.status = "failed".to_string();
                res.error = Some(format!("计划项类型不支持执行: {other}"));
                failed_count += 1;
            }
        }
        progress(item.index, &item.target, &res.status);
        results.push(res);
    }

    let finished_ms = epoch_ms();
    let mut audit_errors: Vec<String> = Vec::new();
    let quarantine_manifest = if !batch_items.is_empty() {
        let first_root = quarantine_roots_used.first().cloned().unwrap_or_default();
        let batch = QuarantineBatch {
            batch_id: plan_id.clone(),
            plan_id: plan_id.clone(),
            created_ms: started_ms,
            finished_ms,
            report_source: Some("uninstall".to_string()),
            quarantine_root: first_root,
            quarantine_roots: quarantine_roots_used,
            state: "active".to_string(),
            items: batch_items,
        };
        let path = cfg.audit_dir.join(format!("quarantine-{plan_id}.json"));
        match write_pretty_json(&path, &batch) {
            Ok(()) => Some(path.to_string_lossy().into_owned()),
            Err(e) => {
                audit_errors.push(format!("写入隔离清单失败: {e}"));
                None
            }
        }
    } else {
        None
    };

    let audit = LeftoverExecutionReport {
        schema: "ark-uninstall-audit-clean".to_string(),
        schema_version: 1,
        plan_id: plan_id.clone(),
        app_id,
        app_display_name,
        started_ms,
        finished_ms,
        results: results.clone(),
        quarantined_count,
        deleted_count,
        requires_admin_count,
        failed_count,
        identity_changed_count,
        cancelled_count,
        cancelled: cancelled_seen,
        reg_backup_paths: reg_backup_paths.clone(),
        task_backup_paths: task_backup_paths.clone(),
        quarantine_manifest: quarantine_manifest.clone(),
        audit_log: None,
        audit_errors: Vec::new(),
    };
    let audit_path = cfg.audit_dir.join(format!("audit-{plan_id}-uninstall-clean.json"));
    let audit_log = match write_pretty_json(&audit_path, &audit) {
        Ok(()) => Some(audit_path.to_string_lossy().into_owned()),
        Err(e) => {
            audit_errors.push(format!("写入卸载清理审计日志失败: {e}"));
            None
        }
    };
    Ok(LeftoverExecutionReport { audit_log, audit_errors, ..audit })
}

// ============================================================================
// MockUninstallOps + 沙箱 seed（测试专用，绝不触碰真实系统）
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MockUninstallSeed {
    #[serde(default)]
    pub apps: Vec<UninstallAppEntry>,
    #[serde(default)]
    pub run_values: Vec<RunValueEntry>,
    #[serde(default)]
    pub tasks: Vec<ScheduledTaskEntry>,
    #[serde(default)]
    pub services: Vec<ServiceEntry>,
    #[serde(default)]
    pub existing_keys: Vec<String>,
    #[serde(default)]
    pub fail_backup_keys: Vec<String>,
    #[serde(default)]
    pub fail_backup_values: Vec<String>,
    #[serde(default)]
    pub fail_backup_tasks: Vec<String>,
    #[serde(default)]
    pub deny_delete_keys: Vec<String>,
    #[serde(default)]
    pub deny_delete_values: Vec<String>,
    #[serde(default)]
    pub deny_delete_tasks: Vec<String>,
}

#[derive(Default)]
pub struct MockUninstallOps {
    apps: Mutex<Vec<UninstallAppEntry>>,
    run_values: Mutex<Vec<RunValueEntry>>,
    tasks: Mutex<Vec<ScheduledTaskEntry>>,
    services: Mutex<Vec<ServiceEntry>>,
    existing_keys: Mutex<HashSet<String>>,
    fail_backup_keys: Mutex<HashSet<String>>,
    fail_backup_values: Mutex<HashSet<String>>,
    fail_backup_tasks: Mutex<HashSet<String>>,
    deny_delete_keys: Mutex<HashSet<String>>,
    deny_delete_values: Mutex<HashSet<String>>,
    deny_delete_tasks: Mutex<HashSet<String>>,
    deleted_keys: Mutex<Vec<String>>,
    deleted_values: Mutex<Vec<(String, String)>>,
    deleted_tasks: Mutex<Vec<String>>,
    launched: Mutex<Vec<(String, Vec<String>)>>,
}

impl MockUninstallOps {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_seed(seed: MockUninstallSeed) -> Self {
        let m = MockUninstallOps::new();
        *m.apps.lock().unwrap() = seed.apps;
        *m.run_values.lock().unwrap() = seed.run_values;
        *m.tasks.lock().unwrap() = seed.tasks;
        *m.services.lock().unwrap() = seed.services;
        *m.existing_keys.lock().unwrap() = seed.existing_keys.into_iter().map(|s| s.to_lowercase()).collect();
        *m.fail_backup_keys.lock().unwrap() = seed.fail_backup_keys.into_iter().map(|s| s.to_lowercase()).collect();
        *m.fail_backup_values.lock().unwrap() = seed.fail_backup_values.into_iter().map(|s| s.to_lowercase()).collect();
        *m.fail_backup_tasks.lock().unwrap() = seed.fail_backup_tasks.into_iter().map(|s| s.to_lowercase()).collect();
        *m.deny_delete_keys.lock().unwrap() = seed.deny_delete_keys.into_iter().map(|s| s.to_lowercase()).collect();
        *m.deny_delete_values.lock().unwrap() = seed.deny_delete_values.into_iter().map(|s| s.to_lowercase()).collect();
        *m.deny_delete_tasks.lock().unwrap() = seed.deny_delete_tasks.into_iter().map(|s| s.to_lowercase()).collect();
        m
    }
    pub fn set_apps(&self, apps: Vec<UninstallAppEntry>) {
        *self.apps.lock().unwrap() = apps;
    }
    pub fn set_existing_keys(&self, keys: Vec<String>) {
        *self.existing_keys.lock().unwrap() = keys.into_iter().map(|s| s.to_lowercase()).collect();
    }
    pub fn set_fail_backup_key(&self, key: &str, fail: bool) {
        let mut g = self.fail_backup_keys.lock().unwrap();
        if fail { g.insert(key.to_lowercase()); } else { g.remove(&key.to_lowercase()); }
    }
    pub fn set_fail_backup_value(&self, key: &str, fail: bool) {
        let mut g = self.fail_backup_values.lock().unwrap();
        if fail { g.insert(key.to_lowercase()); } else { g.remove(&key.to_lowercase()); }
    }
    pub fn set_fail_backup_task(&self, task: &str, fail: bool) {
        let mut g = self.fail_backup_tasks.lock().unwrap();
        if fail { g.insert(task.to_lowercase()); } else { g.remove(&task.to_lowercase()); }
    }
    pub fn set_deny_delete_key(&self, key: &str, deny: bool) {
        let mut g = self.deny_delete_keys.lock().unwrap();
        if deny { g.insert(key.to_lowercase()); } else { g.remove(&key.to_lowercase()); }
    }
    pub fn deleted_keys(&self) -> Vec<String> {
        self.deleted_keys.lock().map(|g| g.clone()).unwrap_or_default()
    }
    pub fn deleted_values(&self) -> Vec<(String, String)> {
        self.deleted_values.lock().map(|g| g.clone()).unwrap_or_default()
    }
    pub fn deleted_tasks(&self) -> Vec<String> {
        self.deleted_tasks.lock().map(|g| g.clone()).unwrap_or_default()
    }
    pub fn launched(&self) -> Vec<(String, Vec<String>)> {
        self.launched.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl UninstallOpsBackend for MockUninstallOps {
    fn enumerate_apps(&self) -> Vec<UninstallAppEntry> {
        self.apps.lock().map(|g| g.clone()).unwrap_or_default()
    }
    fn list_run_values(&self) -> Vec<RunValueEntry> {
        self.run_values.lock().map(|g| g.clone()).unwrap_or_default()
    }
    fn list_scheduled_tasks(&self) -> Vec<ScheduledTaskEntry> {
        self.tasks.lock().map(|g| g.clone()).unwrap_or_default()
    }
    fn list_services(&self) -> Vec<ServiceEntry> {
        self.services.lock().map(|g| g.clone()).unwrap_or_default()
    }
    fn registry_key_exists(&self, full_key: &str) -> bool {
        self.existing_keys
            .lock()
            .map(|g| g.contains(&full_key.to_lowercase()))
            .unwrap_or(false)
    }
    fn launch_uninstaller(&self, program: &str, args: &[String]) -> Result<(), String> {
        self.launched
            .lock()
            .map_err(|_| "mock lock poisoned".to_string())?
            .push((program.to_string(), args.to_vec()));
        Ok(())
    }
    fn backup_reg_key(&self, full_key: &str, dest: &Path) -> Result<(), String> {
        if self.fail_backup_keys.lock().map(|g| g.contains(&full_key.to_lowercase())).unwrap_or(false) {
            return Err("mock: 模拟注册表备份失败".to_string());
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mock 创建备份目录失败: {e}"))?;
        }
        fs::write(
            dest,
            format!("Windows Registry Editor Version 5.00\r\n\r\n; mock backup of {full_key}\r\n"),
        )
        .map_err(|e| format!("mock 写入备份失败: {e}"))?;
        verify_nonempty_file(dest)
    }
    fn backup_reg_value(&self, key_path: &str, value_name: &str, value_data: &str, dest: &Path) -> Result<(), String> {
        if self.fail_backup_values.lock().map(|g| g.contains(&key_path.to_lowercase())).unwrap_or(false) {
            return Err("mock: 模拟 Run 自启值备份失败".to_string());
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mock 创建备份目录失败: {e}"))?;
        }
        let text = build_reg_value_fragment(key_path, value_name, value_data);
        fs::write(dest, encode_reg_fragment_utf16le(&text))
            .map_err(|e| format!("mock 写入备份失败: {e}"))?;
        verify_nonempty_file(dest)
    }
    fn backup_task_xml(&self, task_name: &str, dest: &Path) -> Result<(), String> {
        if self.fail_backup_tasks.lock().map(|g| g.contains(&task_name.to_lowercase())).unwrap_or(false) {
            return Err("mock: 模拟计划任务 XML 备份失败".to_string());
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mock 创建备份目录失败: {e}"))?;
        }
        fs::write(
            dest,
            format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task><RegistrationInfo><Description>mock backup of {task_name}</Description></RegistrationInfo></Task>\r\n"),
        )
        .map_err(|e| format!("mock 写入任务备份失败: {e}"))?;
        verify_nonempty_file(dest)
    }
    fn delete_reg_key(&self, full_key: &str) -> Result<(), OpsError> {
        if self.deny_delete_keys.lock().map(|g| g.contains(&full_key.to_lowercase())).unwrap_or(false) {
            return Err(OpsError::access_denied("mock: 拒绝访问（需要管理员权限）"));
        }
        self.deleted_keys
            .lock()
            .map_err(|_| OpsError::other("mock lock poisoned"))?
            .push(full_key.to_string());
        Ok(())
    }
    fn delete_reg_value(&self, key_path: &str, value_name: &str) -> Result<(), OpsError> {
        let k = format!("{key_path}|{value_name}").to_lowercase();
        if self.deny_delete_values.lock().map(|g| g.contains(&k)).unwrap_or(false) {
            return Err(OpsError::access_denied("mock: 拒绝访问（需要管理员权限）"));
        }
        self.deleted_values
            .lock()
            .map_err(|_| OpsError::other("mock lock poisoned"))?
            .push((key_path.to_string(), value_name.to_string()));
        Ok(())
    }
    fn delete_scheduled_task(&self, task_name: &str) -> Result<(), OpsError> {
        if self.deny_delete_tasks.lock().map(|g| g.contains(&task_name.to_lowercase())).unwrap_or(false) {
            return Err(OpsError::access_denied("mock: 拒绝访问（需要管理员权限）"));
        }
        self.deleted_tasks
            .lock()
            .map_err(|_| OpsError::other("mock lock poisoned"))?
            .push(task_name.to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_app(id: &str, name: &str, loc: Option<&str>, publisher: Option<&str>) -> UninstallAppEntry {
        UninstallAppEntry {
            app_id: id.to_string(),
            hive: "HKCU".to_string(),
            view: "user".to_string(),
            reg_key_path: format!("HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{name}"),
            subkey: name.to_string(),
            display_name: name.to_string(),
            normalized_name: registry::normalize_owner_name(name),
            publisher: publisher.map(|s| s.to_string()),
            display_version: Some("1.0".to_string()),
            install_date: None,
            install_location: loc.map(|s| s.to_string()),
            install_location_inferred: false,
            uninstall_string: Some(format!("{}\\unins000.exe", loc.unwrap_or("C:\\Apps\\X"))),
            quiet_uninstall_string: None,
            display_icon: None,
            estimated_size_bytes: Some(1024),
            is_msi: false,
            system_component: false,
            is_protected: false,
            protected_reason: None,
        }
    }

    #[test]
    fn validate_registry_target_rejects_system_roots_and_allows_whitelisted_targets() {
        let bad: &[(&str, &str, Option<&str>)] = &[
            ("reg_key", "HKCU\\Software", None),
            ("reg_key", "HKCU\\Software\\", None),
            ("reg_key", "HKCU\\Software\\Microsoft", None),
            ("reg_key", "HKLM\\SOFTWARE\\Microsoft", None),
            ("reg_key", "HKLM\\SOFTWARE\\Policies", None),
            ("reg_key", "HKCU\\Software\\WOW6432Node", None),
            ("reg_key", "HKLM\\SOFTWARE\\WOW6432Node", None),
            ("reg_key", "HKCU\\Software\\ARK-Storage", None),
            ("reg_key", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", None),
            ("reg_key", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EvilSvc", None),
            ("uninstall_reg_key", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", None),
            ("uninstall_reg_key", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", None),
            ("uninstall_reg_key", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\A\\B", None),
            ("reg_run_value", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", Some("")),
            ("reg_run_value", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", Some("(Default)")),
            ("reg_run_value", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Evil", Some("Evil")),
            ("reg_run_value", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\Deleted", Some("Evil")),
        ];
        for (kind, target, vn) in bad {
            assert!(
                validate_registry_target(kind, target, *vn).is_err(),
                "must reject kind={kind} target={target} value={vn:?}"
            );
        }
        assert!(validate_registry_target("reg_key", "HKCU\\Software\\FakeBirdWallpaper", None).is_ok());
        assert!(validate_registry_target("reg_key", "HKLM\\SOFTWARE\\FakeBirdWallpaper", None).is_ok());
        assert!(validate_registry_target("reg_run_value", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", Some("FakeBird")).is_ok());
        assert!(validate_registry_target("uninstall_reg_key", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\FakeBird", None).is_ok());
        assert!(validate_registry_target("uninstall_reg_key", "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\FakeBird", None).is_ok());
    }

    #[test]
    fn install_location_inference_handles_display_icon_and_rejects_system_or_download_guards() {
        assert_eq!(
            infer_install_location(Some("\"E:\\Apps\\BirdWallpaper\\bird.exe\",0"), None).as_deref(),
            Some("E:\\Apps\\BirdWallpaper")
        );
        assert_eq!(
            infer_install_location(None, Some("\"E:\\Apps\\BirdWallpaper\\unins000.exe\" /SILENT")).as_deref(),
            Some("E:\\Apps\\BirdWallpaper")
        );
        assert_eq!(infer_install_location(Some("C:\\Windows\\System32\\notepad.exe,0"), None), None);
        assert_eq!(infer_install_location(Some("E:\\DownLoad\\BirdWallpaper\\bird.exe,0"), None), None);
        assert_eq!(infer_install_location(Some("E:\\Bird.exe,0"), None), None);
    }

    #[test]
    fn protected_reason_covers_system_component_runtime_drivers_and_dynamic_self_roots() {
        assert!(protected_reason_for(true, "Fake App", None, &[]).is_some());
        assert!(protected_reason_for(false, "Microsoft Visual C++ 2015 Redistributable", Some("Microsoft Corporation"), &[]).is_some());
        assert!(protected_reason_for(false, "Windows SDK AddOn", Some("Microsoft"), &[]).is_some());
        assert!(protected_reason_for(false, "Intel(R) Chipset Device Software", Some("Intel Corporation"), &[]).is_some());
        assert!(protected_reason_for(false, "NVIDIA Graphics Driver", Some("NVIDIA Corporation"), &[]).is_some());
        assert!(protected_reason_for(false, "Realtek HD Audio", Some("Realtek Semiconductor"), &[]).is_some());
        assert!(protected_reason_for(false, "Fake", None, &["C:\\Windows\\System32\\Fake"]).is_some());
        // 动态自保护根：不硬编码任何个人路径，而是取运行时解析的受保护根及其子路径。
        let self_root = crate::rules::self_protection_roots()
            .into_iter()
            .find_map(|root| crate::windows::local_display_path(&root).ok())
            .expect("at least one dynamic self-protection root");
        let self_child = format!("{}\\sandbox", self_root.trim_end_matches('\\'));
        let self_child_upper = self_child.to_uppercase();
        assert!(protected_reason_for(false, "Fake", None, &[self_root.as_str()]).is_some());
        assert!(protected_reason_for(false, "Fake", None, &[self_child.as_str()]).is_some());
        assert!(protected_reason_for(false, "Fake", None, &[self_child_upper.as_str()]).is_some());
        assert!(protected_reason_for(false, "FakeBirdWallpaper", Some("FakeBird Studio"), &["E:\\Apps\\BirdWallpaper"]).is_none());
        // 不能因 "IntelliJ" 包含 "intel" 而误判为 Intel 驱动
        assert!(protected_reason_for(false, "IntelliJ IDEA", Some("JetBrains"), &["C:\\Apps\\JetBrains\\IntelliJ"]).is_none());
    }

    #[test]
    fn launch_parser_normalizes_msi_without_quiet_and_parses_plain_exe() {
        let mut msi = test_app("HKCU\\Msi", "Fake Msi", None, None);
        msi.is_msi = true;
        msi.uninstall_string = Some("MsiExec.exe /I{12345678-1234-1234-1234-1234567890AB}".to_string());
        let parsed = parse_official_uninstaller(&msi).expect("msi");
        assert!(parsed.is_msi);
        assert_eq!(parsed.program, "msiexec.exe");
        assert_eq!(parsed.args, vec!["/x".to_string(), "{12345678-1234-1234-1234-1234567890AB}".to_string()]);
        assert!(!parsed.args.iter().any(|a| a.eq_ignore_ascii_case("/quiet") || a.eq_ignore_ascii_case("/s")));

        let mut exe = test_app("HKCU\\Exe", "Fake Exe", Some("E:\\Apps\\FakeExe"), None);
        exe.uninstall_string = Some("\"E:\\Apps\\FakeExe\\unins000.exe\" /SILENT /NORESTART".to_string());
        let parsed = parse_official_uninstaller(&exe).expect("exe");
        assert_eq!(parsed.program, "E:\\Apps\\FakeExe\\unins000.exe");
        assert_eq!(parsed.args, vec!["/SILENT".to_string(), "/NORESTART".to_string()]);

        let mut protected = exe.clone();
        protected.is_protected = true;
        let mock = MockUninstallOps::new();
        assert!(launch_official_uninstaller(&protected, &mock).is_err());
        assert!(mock.launched().is_empty());
    }

    #[test]
    fn reg_fragment_is_standard_utf16_ready_text_and_escapes_values() {
        let frag = build_reg_value_fragment(
            "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "FakeBird",
            r#""E:\Apps\Bird\bird.exe" --auto"#,
        );
        assert!(frag.starts_with("Windows Registry Editor Version 5.00\r\n"));
        assert!(frag.contains("[HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run]"));
        assert!(frag.contains("\"FakeBird\"=\"\\\"E:\\\\Apps\\\\Bird\\\\bird.exe\\\" --auto\""));
    }

    #[test]
    fn plan_rejects_low_service_forged_ids_and_accepts_valid_registry() {
        let app = test_app("HKCU\\FakeBird", "FakeBird", None, None);
        let mut low = LeftoverCandidate {
            id: "cand-low".to_string(),
            kind: "reg_key".to_string(),
            confidence: "low".to_string(),
            executable: true,
            target: "HKCU\\Software\\FakeBird".to_string(),
            detail: String::new(),
            reason: String::new(),
            estimated_bytes: None,
            requires_admin: false,
            hive_or_root: "HKCU".to_string(),
            value_name: None,
            value_data: None,
        };
        let mut svc = low.clone();
        svc.id = "cand-svc".to_string();
        svc.kind = "service_info".to_string();
        svc.confidence = "high".to_string();
        svc.executable = false;
        low.confidence = "low".to_string();
        let mut ok = LeftoverCandidate {
            id: "cand-ok".to_string(),
            kind: "reg_key".to_string(),
            confidence: "medium".to_string(),
            executable: true,
            target: "HKCU\\Software\\FakeBird".to_string(),
            detail: String::new(),
            reason: String::new(),
            estimated_bytes: None,
            requires_admin: false,
            hive_or_root: "HKCU".to_string(),
            value_name: None,
            value_data: None,
        };
        ok.id = "cand-ok".to_string();
        let cands = vec![low, svc, ok];
        let rules = analysis::prepare_rules(None).expect("rules");
        let plan = create_leftover_plan(
            &app,
            &cands,
            &[
                "cand-low".to_string(),
                "cand-svc".to_string(),
                "forged-id".to_string(),
                "cand-ok".to_string(),
            ],
            &rules,
        )
        .expect("plan");
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].candidate_id, "cand-ok");
        assert_eq!(plan.rejected.len(), 3);
        assert!(plan.has_registry);
        assert!(!plan.has_task);
    }

    #[test]
    fn mock_ops_cross_app_and_startup_filters_are_read_only() {
        let mut premiere = test_app("HKCU\\AdobePremiere", "Adobe Premiere Pro", Some("C:\\Apps\\Adobe\\Premiere"), Some("Adobe Inc."));
        premiere.uninstall_string = Some("\"C:\\Apps\\Adobe\\Premiere\\unins000.exe\"".to_string());
        let photoshop = test_app("HKCU\\AdobePhotoshop", "Adobe Photoshop", Some("C:\\Apps\\Adobe\\Photoshop"), Some("Adobe Inc."));
        let mock = MockUninstallOps::new();
        mock.set_apps(vec![premiere.clone(), photoshop.clone()]);
        let roots = UninstallScanRoots::default();
        let cands = scan_app_leftovers(&premiere, &[premiere.clone(), photoshop], &roots, &mock);
        // 无文件系统安装目录时，不会产生安装目录 high；Uninstall 注册项仍应为 high 且 executable
        assert!(cands.iter().any(|c| c.kind == "uninstall_reg_key" && c.confidence == "high" && c.executable));
        assert!(mock.deleted_keys().is_empty() && mock.deleted_tasks().is_empty() && mock.deleted_values().is_empty());
    }

    #[test]
    fn startup_folder_ignores_desktop_ini_and_thumbs_db_case_insensitively() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let sb = std::env::temp_dir().join(format!("ark-storage-mf-startup-{}-{nonce}", std::process::id()));
        let startup = sb.join("startup");
        fs::create_dir_all(&startup).unwrap();
        for name in ["desktop.ini", "Desktop.INI", "thumbs.db", "THUMBS.DB", "RealApp.lnk"] {
            fs::write(startup.join(name), b"probe").unwrap();
        }
        let roots = UninstallScanRoots::for_sandbox(&sb);
        let mock = MockUninstallOps::new();
        let items = list_startup_items_with_ops(&mock, &roots);
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["RealApp.lnk"], "filtered startup items: {names:?}");
        assert!(items.iter().all(|i| {
            let lower = i.name.to_ascii_lowercase();
            lower != "desktop.ini" && lower != "thumbs.db"
        }));
        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn task_system_and_smartprobe_filter_works() {
        assert!(task_is_system_or_smartprobe("\\Microsoft\\Windows\\Defrag\\ScheduledDefrag"));
        assert!(task_is_system_or_smartprobe("Microsoft\\Windows\\UpdateOrchestrator\\Update"));
        assert!(task_is_system_or_smartprobe("ARK-Storage-SmartProbe"));
        assert!(task_is_system_or_smartprobe("\\ARK-Storage-SmartProbe"));
        assert!(!task_is_system_or_smartprobe("\\FakeBirdWallpaper AutoStart"));
        assert!(!task_is_system_or_smartprobe("MyVendor\\UpdateTask"));
    }
}