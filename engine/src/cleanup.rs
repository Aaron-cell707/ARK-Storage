//! 里程碑 C1：安全清理执行内核 + 隔离恢复 + 审计日志。
//!
//! 设计红线（对应指令单 #5）：
//! - 只允许 `DeleteDir` / `DeleteContents` / `EmptyRecycleBin` 三种动作进入执行内核；
//! - 所有可恢复动作先做同卷 `rename` 进入隔离区，绝不使用不可恢复删除做清理；
//! - 执行前必须重跑多层安全铁闸（硬编码系统根、受保护规则、重解析点、Windows 身份二次复核）；
//! - 任何失败都不得降级为永久删除；`EmptyRecycleBin` 的不可逆执行必须显式授权；
//! - 本模块不读取/写入真实用户文件，所有路径来自经校验的计划，测试只允许在沙箱内运行。

use crate::analysis::{PreparedRules, SuggestionRow};
use crate::backend::ScanBackend;
use crate::model::{Identity, Kind};
use crate::rules::{self, Action, CompiledRule, OwnerType, Part, Risk, RuleDef, RuleSource, Seg};
use crate::windows::{local_display_path, WindowsBackend};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::UI::Shell::{
    SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND,
};

/// 清理计划的默认有效期（10 分钟），过期后必须重新生成计划并审批。
pub const PLAN_TTL_MS: u64 = 10 * 60 * 1000;

/// 清理/隔离相关存储配置。生产默认审计目录 `%LOCALAPPDATA%\ARK-Storage\audit`；
/// 隔离区默认位于目标所在盘根的 `\ARK-Storage-Quarantine`。
/// 测试必须显式传入指向沙箱的配置，绝不使用生产默认值。
#[derive(Debug, Clone)]
pub struct CleanupStorageConfig {
    pub audit_dir: PathBuf,
    pub quarantine_root_override: Option<PathBuf>,
}

impl CleanupStorageConfig {
    pub fn production_default() -> Self {
        let base = match std::env::var_os("LOCALAPPDATA") {
            Some(v) => PathBuf::from(v).join("ARK-Storage"),
            None => std::env::temp_dir().join("ARK-Storage"),
        };
        CleanupStorageConfig {
            audit_dir: base.join("audit"),
            quarantine_root_override: None,
        }
    }
}

/// 回收站清空后端抽象：生产实现调用 Win32 `SHEmptyRecycleBinW`，测试只允许使用 `MockRecycleBin`。
pub trait RecycleBinBackend {
    fn empty_drive(&self, drive_root: &str) -> Result<(), String>;
}

/// 真实 Windows 回收站清空实现。仅接受形如 `C:\` 的本地驱动器根。
pub struct WindowsRecycleBin;

impl RecycleBinBackend for WindowsRecycleBin {
    fn empty_drive(&self, drive_root: &str) -> Result<(), String> {
        let letter = valid_drive_root(drive_root)
            .ok_or_else(|| format!("WindowsRecycleBin 仅接受形如 C:\\ 的本地驱动器根: {drive_root}"))?;
        let dt = drive_type_for_letter(letter);
        if dt != 2 && dt != 3 {
            return Err(format!(
                "WindowsRecycleBin 拒绝非本地固定/可移动驱动器: {} (GetDriveTypeW={dt})",
                drive_root.trim()
            ));
        }
        let wide_root = format!("{letter}:\\");
        let wide: Vec<u16> = OsStr::new(&wide_root)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
        let hr = unsafe { SHEmptyRecycleBinW(std::ptr::null_mut(), wide.as_ptr(), flags) };
        if hr == 0 {
            return Ok(());
        }
        // 回收站本来就空时，部分 Windows 版本返回 E_UNEXPECTED (0x8000FFFF)。按指令视为成功并说明。
        if hr as u32 == 0x8000_FFFF {
            log::info!("回收站 {wide_root} 本就为空（HRESULT=0x8000FFFF E_UNEXPECTED），视为清空成功");
            return Ok(());
        }
        Err(format!(
            "清空回收站失败（{wide_root}）: HRESULT=0x{:08X}",
            hr as u32
        ))
    }
}

/// 仅供测试/沙箱演练的回收站后端：只记录调用，不触碰真实 Windows 回收站。
#[derive(Debug, Default)]
pub struct MockRecycleBin {
    calls: Mutex<Vec<String>>,
}

impl MockRecycleBin {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl RecycleBinBackend for MockRecycleBin {
    fn empty_drive(&self, drive_root: &str) -> Result<(), String> {
        if valid_drive_root(drive_root).is_none() {
            return Err(format!("MockRecycleBin: 非法驱动器根 {drive_root}"));
        }
        if let Ok(mut g) = self.calls.lock() {
            g.push(drive_root.to_string());
        }
        Ok(())
    }
}

/// 清理计划中的单条待执行项（与报告建议行一一对应，另带采集时的 Windows 身份快照）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedItem {
    pub index: usize,
    pub path: String,
    pub owner: String,
    pub owner_type: OwnerType,
    pub part: Part,
    pub risk: Risk,
    pub action: Action,
    pub reason: Option<String>,
    pub estimated_reclaim_bytes: u64,
    /// `EmptyRecycleBin` 不可还原，固定为 false；其余隔离动作可还原，为 true。
    pub recoverable: bool,
    /// 目录动作在计划生成时采集的 Windows 身份（卷序列号 + FileId）；清空回收站为 None。
    pub identity_snapshot: Option<Identity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedItem {
    pub path: String,
    pub reason: String,
}

/// 不可变清理计划：由 `create_plan` 生成，`approval_token` 必须由用户显式批准后带回执行。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupPlan {
    pub plan_id: String,
    pub approval_token: String,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub consumed: bool,
    pub report_source: Option<String>,
    pub items: Vec<PlannedItem>,
    pub rejected: Vec<RejectedItem>,
    pub total_estimated_bytes: u64,
    pub recoverable_bytes: u64,
    pub irreversible_bytes: u64,
    pub has_irreversible: bool,
    /// 生成计划时固化的受保护规则模式快照，执行前用于重建保护规则（不信任外部变更）。
    #[serde(default)]
    pub protected_rule_patterns: Vec<String>,
}

/// 隔离执行阶段单条结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemResult {
    pub index: usize,
    pub path: String,
    pub action: Action,
    /// `quarantined` | `partial` | `emptied` | `failed` | `cancelled` | `identity_changed`
    pub status: String,
    pub quarantine_path: Option<String>,
    pub moved_children: Vec<String>,
    pub moved_bytes: u64,
    pub released_bytes: u64,
    pub skipped_reparse: u64,
    pub skipped_in_use: u64,
    pub error: Option<String>,
    pub os_code: Option<i32>,
}

/// 执行阶段完整结果（同时写入 `audit-<plan_id>-execute.json`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub schema: String,
    pub schema_version: u32,
    pub plan_id: String,
    pub started_ms: u64,
    pub finished_ms: u64,
    pub report_source: Option<String>,
    pub results: Vec<ItemResult>,
    pub total_quarantined_bytes: u64,
    pub total_direct_released_bytes: u64,
    pub quarantined_count: u64,
    pub partial_count: u64,
    pub emptied_count: u64,
    pub failed_count: u64,
    pub cancelled_count: u64,
    pub identity_changed_count: u64,
    pub cancelled: bool,
    pub quarantine_manifest: Option<String>,
    pub audit_log: Option<String>,
    #[serde(default)]
    pub audit_errors: Vec<String>,
}

/// 隔离区批次清单：`quarantine-<batch_id>.json`。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineBatch {
    pub batch_id: String,
    pub plan_id: String,
    pub created_ms: u64,
    pub finished_ms: u64,
    pub report_source: Option<String>,
    /// 首个隔离区根（兼容旧清单；多根批次见 `quarantine_roots`）。
    pub quarantine_root: String,
    /// 本批次涉及的全部隔离区根（去重，按首次使用顺序；跨盘混合批次会有多个根）。
    #[serde(default)]
    pub quarantine_roots: Vec<String>,
    /// `active` | `partially_restored` | `restored` | `purged` | `partial_purged`
    pub state: String,
    pub items: Vec<QuarantineItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub index: usize,
    /// 该条目实际使用的隔离区根（为空时兼容回退到 `QuarantineBatch.quarantine_root`）。
    #[serde(default)]
    pub quarantine_root: String,
    pub original_path: String,
    pub action: Action,
    /// `DeleteDir`: 被移动目录在隔离区内的完整路径；`DeleteContents`: 存放已移入子项的隔离目录。
    pub quarantine_path: String,
    /// `DeleteContents` 已移入隔离区的直接子项名称；`DeleteDir` 为空（整个目录由 quarantine_path 表示）。
    pub moved_children: Vec<String>,
    pub estimated_bytes: u64,
    pub moved_bytes: u64,
    /// `active` | `restored` | `partial_restored` | `purged` | `partial_purged`
    pub state: String,
    #[serde(default)]
    pub restored_children: Vec<String>,
    #[serde(default)]
    pub conflicts: Vec<String>,
    pub restored_ms: Option<u64>,
    pub purged_ms: Option<u64>,
    /// 永久释放时因占用/权限被跳过而暂留的样本（相对/完整路径），用于界面提示与重试。
    #[serde(default)]
    pub purge_skipped: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreResult {
    pub batch_id: String,
    pub item_index: usize,
    pub original_path: String,
    /// `restored` | `partial_restored`
    pub status: String,
    pub restored_children: Vec<String>,
    pub conflicts: Vec<String>,
    pub audit_log: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeResult {
    pub batch_id: String,
    pub released_bytes: u64,
    pub removed_items: usize,
    pub batch_dir_removed: bool,
    pub audit_log: String,
    #[serde(default)]
    pub skipped_count: usize,
    #[serde(default)]
    pub skipped_samples: Vec<String>,
    #[serde(default)]
    pub remaining_bytes: u64,
    /// `purged` | `partial_purged`
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RestoreAudit {
    schema: String,
    schema_version: u32,
    batch_id: String,
    item_index: usize,
    restored_ms: u64,
    status: String,
    original_path: String,
    quarantine_path: String,
    restored_children: Vec<String>,
    conflicts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PurgeAudit {
    schema: String,
    schema_version: u32,
    batch_id: String,
    purged_ms: u64,
    released_bytes: u64,
    removed_items: usize,
    removed_paths: Vec<String>,
    batch_dir_removed: bool,
    #[serde(default)]
    skipped_count: usize,
    #[serde(default)]
    skipped_samples: Vec<String>,
    #[serde(default)]
    remaining_bytes: u64,
    /// `purged` | `partial_purged`
    #[serde(default)]
    status: String,
}

// ============================================================================
// 基础工具
// ============================================================================

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn action_key(action: Action) -> &'static str {
    match action {
        Action::None => "none",
        Action::DeleteContents => "delete_contents",
        Action::DeleteDir => "delete_dir",
        Action::DeleteFile => "delete_file",
        Action::ReviewManually => "review_manually",
        Action::Uninstall => "uninstall",
        Action::EmptyRecycleBin => "empty_recycle_bin",
        Action::SystemTool => "system_tool",
    }
}

fn risk_key(risk: Risk) -> &'static str {
    match risk {
        Risk::Low => "low",
        Risk::Review => "review",
        Risk::High => "high",
        Risk::Protected => "protected",
    }
}

fn is_reparse_md(md: &fs::Metadata) -> bool {
    md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// 把 `local_display_path` 的输出拆成 `(盘符如 "E:", 组件列表)`。
/// `local_display_path` 返回形如 `E:\` 或 `E:\a\b`（无尾随反斜杠）。
fn split_norm(norm: &str) -> Option<(String, Vec<String>)> {
    let bytes = norm.as_bytes();
    if bytes.len() < 3 || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let drive = format!("{}:", (bytes[0] as char).to_ascii_uppercase());
    let rest = &norm[3..];
    let comps: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split('\\')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    };
    Some((drive, comps))
}

fn lower_comps(comps: &[String]) -> Vec<String> {
    comps.iter().map(|s| s.to_lowercase()).collect()
}

fn path_is_within_or_equal(norm: &str, root_norm: &str) -> bool {
    let (Some((drive, comps)), Some((rdrive, rcomps))) = (split_norm(norm), split_norm(root_norm)) else {
        return false;
    };
    if !drive.eq_ignore_ascii_case(&rdrive) {
        return false;
    }
    let l = lower_comps(&comps);
    let rl = lower_comps(&rcomps);
    rl.len() <= l.len() && rl.iter().zip(l.iter()).all(|(a, b)| a == b)
}

fn is_strictly_under_batch(path_norm: &str, root_norm: &str, batch_id: &str) -> Result<(), String> {
    let (pd, pc) = split_norm(path_norm).ok_or_else(|| format!("路径无法解析: {path_norm}"))?;
    let (rd, rc) = split_norm(root_norm).ok_or_else(|| format!("隔离区根无法解析: {root_norm}"))?;
    if !pd.eq_ignore_ascii_case(&rd) {
        return Err(format!("路径不在隔离区所在驱动器: {path_norm}"));
    }
    let pl = lower_comps(&pc);
    let mut allowed = lower_comps(&rc);
    allowed.push(batch_id.to_lowercase());
    if pl.len() <= allowed.len() || !allowed.iter().zip(pl.iter()).all(|(a, b)| a == b) {
        return Err(format!(
            "路径不在隔离批次目录 <隔离区根>\\{batch_id} 之下，拒绝操作: {path_norm}"
        ));
    }
    Ok(())
}

fn push_unique_root(roots: &mut Vec<String>, root_norm: &str) {
    if !roots.iter().any(|r| r.eq_ignore_ascii_case(root_norm)) {
        roots.push(root_norm.to_string());
    }
}

fn valid_batch_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn valid_single_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.ends_with('.')
        && !name.ends_with(' ')
        && !name
            .chars()
            .any(|c| c == '\\' || c == '/' || c == ':' || c.is_control())
}

fn valid_drive_root(s: &str) -> Option<char> {
    let b = s.as_bytes();
    if b.len() == 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/')
    {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

fn drive_type_for_letter(letter: char) -> u32 {
    let root = format!("{}:\\", letter.to_ascii_uppercase());
    let wide: Vec<u16> = OsStr::new(&root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe { GetDriveTypeW(wide.as_ptr()) }
}

fn drive_type_from_norm(norm: &str) -> Option<u32> {
    let (drive, _) = split_norm(norm)?;
    let b = drive.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() {
        Some(drive_type_for_letter(b[0] as char))
    } else {
        None
    }
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| format!("序列化 JSON 失败: {e}"))?;
    fs::write(path, bytes).map_err(|e| format!("写入 {} 失败: {e}", path.display()))
}

// ============================================================================
// 安全铁闸：路径/规则/硬编码保护 + 文件系统身份验证
// ============================================================================

/// 仅用于本仓库隔离沙箱测试的窄口径豁免：
/// 测试进程显式设置 `ARK_STORAGE_MC_TEST_SANDBOX=1`，且目标严格位于当前进程自己的
/// `<repo>\sandbox\MC-fixture\run-<pid>-*\...` 测试子目录内时才返回 true。
/// 沙箱根相对 `CARGO_MANIFEST_DIR` 动态解析，不包含任何硬编码个人路径。
/// 生产/普通调用不设置该环境变量时完全不生效；例外仅覆盖 MC-fixture 内本进程临时 run 目录，
/// 项目源码、engine、其它 fixture 及工作区根目录本身仍被动态自保护与内置规则硬拒绝。
#[cfg(debug_assertions)]
fn mc_test_sandbox_exempt(norm: &str) -> bool {
    if std::env::var("ARK_STORAGE_MC_TEST_SANDBOX").ok().as_deref() != Some("1") {
        return false;
    }
    let Some((drive, comps)) = split_norm(norm) else {
        return false;
    };
    let Some(repo_root) = Path::new(env!("CARGO_MANIFEST_DIR")).parent() else {
        return false;
    };
    let sandbox_root = repo_root.join("sandbox").join("MC-fixture");
    let Ok(root_norm) = local_display_path(&sandbox_root) else {
        return false;
    };
    let Some((root_drive, root_comps)) = split_norm(&root_norm) else {
        return false;
    };
    if !drive.eq_ignore_ascii_case(&root_drive) {
        return false;
    }
    let lower = lower_comps(&comps);
    let root_lower = lower_comps(&root_comps);
    if lower.len() < root_lower.len() + 2 {
        return false;
    }
    if !root_lower.iter().zip(lower.iter()).all(|(a, b)| a == b) {
        return false;
    }
    let pid_prefix = format!("run-{}-", std::process::id());
    lower[root_lower.len()].starts_with(&pid_prefix)
}

/// 正式 release 构建彻底剔除测试豁免环境变量路径：恒不豁免。
#[cfg(not(debug_assertions))]
fn mc_test_sandbox_exempt(_norm: &str) -> bool {
    false
}

/// 硬编码系统/动态自保护根（含子树与父级语义，按组件比较，大小写不敏感）。
/// 动态自保护根由 `rules::self_protection_roots()` 运行时解析：
/// 当前运行 exe 目录、开发构建所在的工作区根（含 `engine\Cargo.toml` 的祖先）、`%LOCALAPPDATA%\ARK-Storage`。
fn hardcoded_protection_reason(norm: &str) -> Option<String> {
    let (drive, comps) = split_norm(norm)?;
    let lower = lower_comps(&comps);
    let lrefs: Vec<&str> = lower.iter().map(|s| s.as_str()).collect();
    let sandbox_exempt = mc_test_sandbox_exempt(norm);

    let under = |p: &[&str]| lrefs.len() >= p.len() && p.iter().zip(lrefs.iter()).all(|(a, b)| a == b);

    if under(&["windows"]) {
        return Some("禁止清理 Windows 系统目录及其子树".to_string());
    }
    if !sandbox_exempt {
        for root in rules::self_protection_roots() {
            let Ok(root_norm) = local_display_path(&root) else {
                continue;
            };
            let Some((root_drive, root_comps)) = split_norm(&root_norm) else {
                continue;
            };
            if !root_drive.eq_ignore_ascii_case(&drive) {
                continue;
            }
            let root_lower = lower_comps(&root_comps);
            if root_lower.is_empty() {
                continue;
            }
            let root_refs: Vec<&str> = root_lower.iter().map(|s| s.as_str()).collect();
            if lrefs.len() >= root_refs.len() && root_refs.iter().zip(lrefs.iter()).all(|(a, b)| a == b) {
                return Some(format!("禁止清理受保护程序/工作区目录及其子树: {root_norm}"));
            }
            if lrefs.len() < root_refs.len() && lrefs.iter().zip(root_refs.iter()).all(|(a, b)| a == b) {
                return Some(format!("禁止清理受保护程序/工作区目录的父级: {root_norm}"));
            }
        }
    }
    for (label, p) in [
        ("Program Files", ["program files"]),
        ("Program Files (x86)", ["program files (x86)"]),
    ] {
        if under(&p) {
            return Some(format!("禁止清理系统程序目录及其子树: {label}"));
        }
    }
    if lrefs.as_slice() == ["programdata"] {
        return Some("禁止清理 ProgramData 根目录".to_string());
    }
    if lrefs.as_slice() == ["users"] {
        return Some("禁止清理 Users 根目录".to_string());
    }
    if under(&["ark-storage-quarantine"]) {
        return Some("禁止清理 ARK-Storage 隔离区".to_string());
    }
    for var in ["USERPROFILE", "LOCALAPPDATA", "APPDATA"] {
        if let Ok(v) = std::env::var(var) {
            if let Ok(vn) = local_display_path(Path::new(&v)) {
                if vn.eq_ignore_ascii_case(norm) {
                    return Some(format!("禁止清理环境根目录 %{var}%: {vn}"));
                }
                if let Some((ed, ec)) = split_norm(&vn) {
                    if ed.eq_ignore_ascii_case(&drive) {
                        let el = lower_comps(&ec);
                        let elr: Vec<&str> = el.iter().map(|s| s.as_str()).collect();
                        if lrefs.len() < elr.len() && lrefs.iter().zip(elr.iter()).all(|(a, b)| a == b) {
                            return Some(format!("禁止清理环境根目录 %{var}% 的父级: {vn}"));
                        }
                    }
                }
            }
        }
    }
    None
}

/// 若受保护模式在首个通配符之前存在字面前缀，返回 `(盘符字面或 None 表示 ?:，字面路径组件)`。
fn protected_literal_prefix(rule: &CompiledRule) -> Option<(Option<String>, Vec<String>)> {
    let first = rule.segments.first()?;
    let mut drive: Option<String> = None;
    let idx: usize;
    match first {
        Seg::DriveWildcard => idx = 1,
        Seg::Glob(g) if is_drive_literal(g) => {
            drive = Some(g.to_lowercase());
            idx = 1;
        }
        _ => return None,
    }
    let mut comps: Vec<String> = Vec::new();
    for seg in &rule.segments[idx..] {
        match seg {
            Seg::Glob(g) if !g.contains('*') && !g.contains('?') => comps.push(g.to_lowercase()),
            _ => break,
        }
    }
    if comps.is_empty() {
        return None;
    }
    Some((drive, comps))
}

fn is_drive_literal(g: &str) -> bool {
    let b = g.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// 检查目标路径及其每一级祖先是否命中受保护规则；同时拒绝“受保护规则字面前缀的父级”。
fn check_protected_rules(norm: &str, protected: &[CompiledRule]) -> Option<String> {
    let (drive, comps) = split_norm(norm)?;
    let drive_lower = drive.to_lowercase();
    let lower = lower_comps(&comps);

    // 1) 目标本身与所有祖先逐级匹配（CompiledRule 要求整路径匹配，因此先对每个前缀尝试）。
    for k in 1..=comps.len() {
        let mut lrefs: Vec<&str> = Vec::with_capacity(k + 1);
        lrefs.push(drive_lower.as_str());
        for c in lower.iter().take(k) {
            lrefs.push(c.as_str());
        }
        let mut orefs: Vec<&str> = Vec::with_capacity(k + 1);
        orefs.push(drive.as_str());
        for c in comps.iter().take(k) {
            orefs.push(c.as_str());
        }
        for rule in protected {
            if rule.matches(&lrefs, &orefs).is_some() {
                return Some(format!(
                    "命中受保护规则（{} -> {}），禁止清理: {norm}",
                    rule.pattern_original, rule.expanded
                ));
            }
        }
    }

    // 2) 父级检查：如规则 `D:\MyImportant\*` 未匹配 `D:\MyImportant` 本身，但目标是受保护内容的父目录。
    for rule in protected {
        if let Some((pdrive, pcomps)) = protected_literal_prefix(rule) {
            if let Some(ref pd) = pdrive {
                if !pd.eq_ignore_ascii_case(&drive) {
                    continue;
                }
            }
            if lower.len() <= pcomps.len()
                && lower.iter().zip(pcomps.iter()).all(|(a, b)| a == b)
            {
                return Some(format!(
                    "目标为受保护路径（{} -> {}）的父级或本身，禁止清理: {norm}",
                    rule.pattern_original, rule.expanded
                ));
            }
        }
    }
    None
}

/// 公开安全铁闸：验证一条计划项是否允许执行。
/// 返回 `Ok(Some(identity))`（目录动作）或 `Ok(None)`（EmptyRecycleBin），失败返回原因。
pub fn validate_target(item: &PlannedItem, rules: &PreparedRules) -> Result<Option<Identity>, String> {
    let protected: Vec<CompiledRule> = rules
        .rules
        .iter()
        .filter(|r| r.risk == Risk::Protected)
        .cloned()
        .collect();
    validate_target_core(item, &protected, None)
}

fn validate_target_core(
    item: &PlannedItem,
    protected: &[CompiledRule],
    quarantine_root_norm: Option<&str>,
) -> Result<Option<Identity>, String> {
    // 1) 动作白名单
    match item.action {
        Action::DeleteContents | Action::DeleteDir | Action::DeleteFile | Action::EmptyRecycleBin => {}
        other => {
            return Err(format!(
                "动作 {} 不在可执行白名单内（仅允许 DeleteDir / DeleteContents / DeleteFile / EmptyRecycleBin）",
                action_key(other)
            ))
        }
    }

    // 2) 风险级别与资产归属
    if item.risk != Risk::Low && item.risk != Risk::Review {
        return Err(format!(
            "风险级别 {} 不允许清理（仅允许 low / review，禁止 high / protected）",
            risk_key(item.risk)
        ));
    }
    if item.owner_type == OwnerType::Unknown {
        return Err("未知资产（owner_type=unknown）不允许清理".to_string());
    }

    // 3) 路径语法（复用 windows.rs 解析规则：仅本地盘绝对路径，拒绝 UNC/设备/ADS/相对/歧义组件）
    let norm = local_display_path(Path::new(&item.path))
        .map_err(|e| format!("路径语法不安全，拒绝清理: {} ({e})", item.path))?;
    let (drive, comps) = split_norm(&norm).ok_or_else(|| "路径无法解析为本地驱动器路径".to_string())?;
    if comps.is_empty() {
        return Err(format!("拒绝清理驱动器根目录: {norm}"));
    }
    if comps.iter().any(|c| {
        c.chars()
            .any(|ch| matches!(ch, '*' | '?' | '"' | '<' | '>' | '|') || ch.is_control())
    }) {
        return Err(format!("路径包含非法通配/控制字符，拒绝清理: {norm}"));
    }

    // 4) EmptyRecycleBin 特例：必须严格为 <Drive>:\$Recycle.Bin，且驱动器为本地固定/可移动盘。
    //    这里只检查语法和盘类型，绝不访问 $Recycle.Bin 目录、也不调用 SHEmptyRecycleBinW。
    if item.action == Action::EmptyRecycleBin {
        if comps.len() != 1 || !comps[0].eq_ignore_ascii_case("$Recycle.Bin") {
            return Err(format!(
                "EmptyRecycleBin 路径必须严格为 <盘符>:\\$Recycle.Bin，实际: {norm}"
            ));
        }
        let dt = drive_type_from_norm(&norm).unwrap_or(0);
        if dt != 2 && dt != 3 {
            return Err(format!(
                "EmptyRecycleBin 仅允许本地固定盘或可移动盘（{drive} GetDriveTypeW={dt}）"
            ));
        }
        return Ok(None);
    }

    // 5) 硬编码系统/开发环境根保护
    if let Some(reason) = hardcoded_protection_reason(&norm) {
        return Err(reason);
    }

    // 6) 禁止清理隔离区根及其内部
    if let Some(q) = quarantine_root_norm {
        if path_is_within_or_equal(&norm, q) {
            return Err(format!("目标位于隔离区根目录内，禁止清理: {norm}"));
        }
    }

    // 7) 受保护规则（含祖先与父级检查）
    if let Some(reason) = check_protected_rules(&norm, protected) {
        return Err(reason);
    }

    // 8) 文件系统实体验证：open_root 检查盘类型 2/3、祖先无重解析点；metadata 要求目录且非重解析点。
    let backend = WindowsBackend;
    let (_normalized, handle) = backend.open_root(Path::new(&norm)).map_err(|e| {
        format!("无法安全打开目标（不存在、不可访问或祖先包含重解析点），拒绝清理: {norm}: {e}")
    })?;
    let meta = backend.metadata(&handle);
    match (item.action, meta.kind) {
        (Action::DeleteDir | Action::DeleteContents | Action::EmptyRecycleBin, Kind::Directory) => {}
        (Action::DeleteFile, Kind::File) => {}
        (_, Kind::Reparse) => {
            return Err(format!(
                "目标本身是重解析点（junction/symlink），拒绝清理: {norm}"
            ))
        }
        (Action::DeleteFile, Kind::Directory) => {
            return Err(format!("目标不是文件，拒绝按文件动作清理: {norm}"))
        }
        (_, Kind::File) => return Err(format!("目标不是目录，拒绝按目录动作清理: {norm}")),
        (_, Kind::Directory) => {
            return Err(format!("动作 {:?} 不允许清理目录，拒绝: {norm}", item.action))
        }
        (_, Kind::Unknown) => {
            return Err(format!(
                "无法确定目标类型（metadata 错误: {:?}），拒绝清理: {norm}",
                meta.metadata_errors
            ))
        }
    }
    if !meta.metadata_errors.is_empty() {
        return Err(format!(
            "目标元数据存在错误，拒绝清理: {norm}: {:?}",
            meta.metadata_errors
        ));
    }
    let identity = meta
        .identity
        .clone()
        .ok_or_else(|| format!("无法采集目标 Windows 身份（volume serial / file id），拒绝清理: {norm}"))?;
    // 关键：Windows 打开句柄时不共享 DELETE，必须在 rename 前释放句柄及其祖先句柄。
    drop(handle);
    Ok(Some(identity))
}

fn compile_protected_patterns(patterns: &[String]) -> Result<Vec<CompiledRule>, String> {
    let mut out = Vec::with_capacity(patterns.len());
    for (i, p) in patterns.iter().enumerate() {
        let def = RuleDef {
            pattern: p.clone(),
            owner_type: OwnerType::UserFiles,
            owner: "protected".to_string(),
            part: Part::Other,
            risk: Risk::Protected,
            action: Action::None,
            group: None,
            reason: None,
            requires_marker: None,
            requires_parent_marker: None,
            priority: 1,
            override_protected: false,
        };
        let mut warnings = Vec::new();
        let compiled = rules::compile_with_env(
            &def,
            RuleSource::Builtin,
            i,
            1,
            &|_| None,
            &mut warnings,
        )
        .map_err(|e| format!("受保护规则快照无效: {p}: {e}"))?;
        match compiled {
            Some(r) => out.push(r),
            None => {
                return Err(format!(
                    "受保护规则快照展开失败: {p} (warnings: {warnings:?})"
                ))
            }
        }
    }
    Ok(out)
}

// ============================================================================
// 隔离区路径解析与安全
// ============================================================================

/// 计算/验证目标对应的隔离区根（覆盖优先；否则目标盘根 `\ARK-Storage-Quarantine`）。
/// 覆盖根必须与目标同卷，否则同卷 rename 无法成立。
fn quarantine_root_for(cfg: &CleanupStorageConfig, target_norm: &str) -> Result<PathBuf, String> {
    let (drive, _) = split_norm(target_norm).ok_or_else(|| format!("目标路径无法解析: {target_norm}"))?;
    match &cfg.quarantine_root_override {
        Some(p) => {
            let norm = local_display_path(p)
                .map_err(|e| format!("隔离区根路径非法: {}: {e}", p.display()))?;
            let (rd, _) = split_norm(&norm).ok_or_else(|| "隔离区根无法解析".to_string())?;
            if !rd.eq_ignore_ascii_case(&drive) {
                return Err(format!(
                    "隔离区根 {norm} 与目标驱动器 {drive} 不在同一卷，无法原子移动"
                ));
            }
            Ok(PathBuf::from(norm))
        }
        None => Ok(PathBuf::from(format!("{drive}\\ARK-Storage-Quarantine"))),
    }
}

fn ensure_quarantine_root_safe(root: &Path) -> Result<(), String> {
    // keep signature private; public wrapper below returns normalized root string for reuse by uninstall.rs
    let norm = local_display_path(root)
        .map_err(|e| format!("隔离区根路径非法: {}: {e}", root.display()))?;
    let (drive, comps) = split_norm(&norm).ok_or_else(|| "隔离区根无法解析".to_string())?;
    let mut cur = PathBuf::from(format!("{drive}\\"));
    for c in &comps {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(md) => {
                if is_reparse_md(&md) {
                    return Err(format!("隔离区路径包含重解析点，拒绝使用: {}", cur.display()));
                }
                if !md.is_dir() {
                    return Err(format!("隔离区路径分量不是目录: {}", cur.display()));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(format!("检查隔离区路径失败 {}: {e}", cur.display())),
        }
    }
    fs::create_dir_all(&norm).map_err(|e| format!("创建隔离区根目录失败 {norm}: {e}"))?;
    let md = fs::symlink_metadata(&norm)
        .map_err(|e| format!("读取隔离区根属性失败 {norm}: {e}"))?;
    if is_reparse_md(&md) || !md.is_dir() {
        return Err(format!("隔离区根不是普通目录: {norm}"));
    }
    Ok(())
}

/// 公开给卸载残留执行内核复用：按目标路径解析同卷隔离区根、执行重解析点安全检查并创建根目录，
/// 返回 `(实际根路径, 规范化根字符串)`；规范化根字符串与 `restore_quarantine_item` 的校验口径一致。
pub fn prepare_quarantine_root(cfg: &CleanupStorageConfig, target_path: &str) -> Result<(PathBuf, String), String> {
    let norm = local_display_path(Path::new(target_path))
        .map_err(|e| format!("目标路径语法非法: {target_path}: {e}"))?;
    let root = quarantine_root_for(cfg, &norm)?;
    ensure_quarantine_root_safe(&root)?;
    let root_norm = local_display_path(&root)
        .map_err(|e| format!("隔离区根路径非法: {}: {e}", root.display()))?;
    Ok((root, root_norm))
}

/// 检查路径链条每一级都存在且均非重解析点（用于还原/释放前的隔离区与目标父目录校验）。
fn check_no_reparse_chain(norm: &str) -> Result<(), String> {
    let (drive, comps) = split_norm(norm).ok_or_else(|| format!("路径无法解析: {norm}"))?;
    let mut cur = PathBuf::from(format!("{drive}\\"));
    for c in &comps {
        cur.push(c);
        let md = fs::symlink_metadata(&cur)
            .map_err(|e| format!("路径不存在或无法访问 {}: {e}", cur.display()))?;
        if is_reparse_md(&md) {
            return Err(format!("路径包含重解析点，拒绝操作: {}", cur.display()));
        }
    }
    Ok(())
}

fn expected_quarantine_root(cfg: &CleanupStorageConfig, original_path: &str) -> Result<String, String> {
    let norm = local_display_path(Path::new(original_path))
        .map_err(|e| format!("原路径语法非法: {original_path}: {e}"))?;
    let (drive, _) = split_norm(&norm).ok_or_else(|| "原路径无法解析".to_string())?;
    match &cfg.quarantine_root_override {
        Some(p) => {
            let rn = local_display_path(p)
                .map_err(|e| format!("隔离区根路径非法: {}: {e}", p.display()))?;
            let (rd, _) = split_norm(&rn).ok_or_else(|| "隔离区根无法解析".to_string())?;
            if !rd.eq_ignore_ascii_case(&drive) {
                return Err(format!("隔离区根 {rn} 与原路径驱动器 {drive} 不在同一卷"));
            }
            Ok(rn)
        }
        None => Ok(format!("{drive}\\ARK-Storage-Quarantine")),
    }
}

// ============================================================================
// 计划生成
// ============================================================================

fn compare_key(path: &str) -> String {
    path.trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn is_strict_component_ancestor(parent_norm: &str, child_norm: &str) -> bool {
    let (Some((pd, pc)), Some((cd, cc))) = (split_norm(parent_norm), split_norm(child_norm)) else {
        return false;
    };
    if !pd.eq_ignore_ascii_case(&cd) || pc.len() >= cc.len() {
        return false;
    }
    let pl = lower_comps(&pc);
    let cl = lower_comps(&cc);
    pl.iter().zip(cl.iter()).all(|(a, b)| a == b)
}

/// 由分析报告建议行生成不可变清理计划。
///
/// - `selected_paths` 必须与 `report_suggestions` 中的路径按规范化后大小写不敏感精确匹配；
/// - 伪造路径、白名单外动作、高风险/未知资产、受保护目录、重解析点等一律进入 `rejected`；
/// - 选中路径去重；同时选中父目录与子目录时拒绝子目录（嵌套冲突）；
/// - 每个可执行目录项在生成计划时采集 Windows 身份快照，供执行前二次复核（TOCTOU 防护）。
pub fn create_plan(
    report_suggestions: &[SuggestionRow],
    selected_paths: &[String],
    rules: &PreparedRules,
    report_source: Option<String>,
) -> Result<CleanupPlan, String> {
    let now = epoch_ms();
    let token_full = crate::server::generate_token();
    let plan_id = format!("plan-{}-{}", now, &token_full[..8.min(token_full.len())]);
    let approval_token = crate::server::generate_token();

    let suggestion_map: std::collections::HashMap<String, &SuggestionRow> = report_suggestions
        .iter()
        .map(|s| (compare_key(&s.path), s))
        .collect();

    let protected_patterns: Vec<String> = rules
        .rules
        .iter()
        .filter(|r| r.risk == Risk::Protected)
        .map(|r| r.expanded.clone())
        .collect();

    let mut accepted: Vec<PlannedItem> = Vec::new();
    let mut rejected: Vec<RejectedItem> = Vec::new();
    let mut seen_selected: HashSet<String> = HashSet::new();

    for sel in selected_paths {
        let key = compare_key(sel);
        if !seen_selected.insert(key.clone()) {
            continue; // 去重
        }
        let Some(sugg) = suggestion_map.get(&key) else {
            rejected.push(RejectedItem {
                path: sel.clone(),
                reason: "路径不在当前分析报告的建议清单中，拒绝执行".to_string(),
            });
            continue;
        };
        let recoverable = sugg.action != Action::EmptyRecycleBin;
        let mut item = PlannedItem {
            index: 0,
            path: sugg.path.clone(),
            owner: sugg.owner.clone(),
            owner_type: sugg.owner_type,
            part: sugg.part,
            risk: sugg.risk,
            action: sugg.action,
            reason: sugg.reason.clone(),
            estimated_reclaim_bytes: sugg.estimated_reclaim_bytes,
            recoverable,
            identity_snapshot: None,
        };
        match validate_target(&item, rules) {
            Ok(snapshot) => {
                item.identity_snapshot = snapshot;
                accepted.push(item);
            }
            Err(reason) => rejected.push(RejectedItem {
                path: sel.clone(),
                reason,
            }),
        }
    }

    // 嵌套冲突：只对目录动作（DeleteDir / DeleteContents）检查；拒绝子项，保留父项。
    let norms: Vec<Option<String>> = accepted
        .iter()
        .map(|it| local_display_path(Path::new(&it.path)).ok())
        .collect();
    let mut keep = vec![true; accepted.len()];
    for i in 0..accepted.len() {
        if !matches!(accepted[i].action, Action::DeleteDir | Action::DeleteContents) {
            continue;
        }
        let Some(child_norm) = norms[i].as_deref() else { continue };
        for j in 0..accepted.len() {
            if i == j || !keep[j] {
                continue;
            }
            if !matches!(accepted[j].action, Action::DeleteDir | Action::DeleteContents) {
                continue;
            }
            let Some(parent_norm) = norms[j].as_deref() else { continue };
            if is_strict_component_ancestor(parent_norm, child_norm) {
                keep[i] = false;
                rejected.push(RejectedItem {
                    path: accepted[i].path.clone(),
                    reason: format!(
                        "与已选父目录 {} 嵌套冲突（同时选中父目录与子目录），已拒绝子路径",
                        accepted[j].path
                    ),
                });
                break;
            }
        }
    }

    let mut items: Vec<PlannedItem> = Vec::new();
    for (i, item) in accepted.into_iter().enumerate() {
        if keep[i] {
            let mut it = item;
            it.index = items.len();
            items.push(it);
        }
    }

    let mut total_estimated_bytes = 0u64;
    let mut recoverable_bytes = 0u64;
    let mut irreversible_bytes = 0u64;
    let mut has_irreversible = false;
    for it in &items {
        total_estimated_bytes = total_estimated_bytes.saturating_add(it.estimated_reclaim_bytes);
        if it.recoverable {
            recoverable_bytes = recoverable_bytes.saturating_add(it.estimated_reclaim_bytes);
        } else {
            irreversible_bytes = irreversible_bytes.saturating_add(it.estimated_reclaim_bytes);
            has_irreversible = true;
        }
    }

    Ok(CleanupPlan {
        plan_id,
        approval_token,
        created_ms: now,
        expires_ms: now.saturating_add(PLAN_TTL_MS),
        consumed: false,
        report_source,
        items,
        rejected,
        total_estimated_bytes,
        recoverable_bytes,
        irreversible_bytes,
        has_irreversible,
        protected_rule_patterns: protected_patterns,
    })
}

// ============================================================================
// 执行
// ============================================================================

fn estimate_bytes_no_reparse(path: &Path) -> u64 {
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

/// 执行已审批的清理计划。
///
/// 校验顺序：未消费 -> 审批令牌全串常量时间比较 -> 未过期 -> 不可逆项显式授权 -> 保护规则快照可编译
/// -> 审计目录可创建 -> 立即置 `consumed=true` -> 逐项重跑安全铁闸与身份二次复核 -> 同卷移动到隔离区。
/// 校验失败时不会消费计划；校验通过后即使发生错误也不会降级为永久删除，也不会二次消费。
pub fn execute_plan(
    plan: &mut CleanupPlan,
    approval_token: &str,
    allow_irreversible: bool,
    cfg: &CleanupStorageConfig,
    recycle: &dyn RecycleBinBackend,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(usize, &str, &str),
) -> Result<ExecutionReport, String> {
    if plan.consumed {
        return Err("清理计划已被执行过（consumed=true），拒绝重放".to_string());
    }
    if !constant_time_eq(approval_token.as_bytes(), plan.approval_token.as_bytes()) {
        return Err("审批令牌 approval_token 不匹配，拒绝执行".to_string());
    }
    let started_ms = epoch_ms();
    if started_ms > plan.expires_ms {
        return Err(format!(
            "清理计划已过期（expires_ms={}，当前 now_ms={}），请重新生成计划",
            plan.expires_ms, started_ms
        ));
    }
    // 不信任可被外部修改的 has_irreversible 字段：任一 item 标为不可恢复或动作为 EmptyRecycleBin 都必须显式授权。
    let effective_irreversible = plan.has_irreversible
        || plan
            .items
            .iter()
            .any(|it| !it.recoverable || it.action == Action::EmptyRecycleBin);
    if effective_irreversible && !allow_irreversible {
        return Err(
            "清理计划包含不可逆项（如清空回收站），必须显式传 allow_irreversible=true 才允许执行"
                .to_string(),
        );
    }
    let protected = compile_protected_patterns(&plan.protected_rule_patterns)?;
    fs::create_dir_all(&cfg.audit_dir)
        .map_err(|e| format!("无法创建审计目录 {}: {e}", cfg.audit_dir.display()))?;

    // 所有前置校验与审计目录准备完成后立即消费计划，任何情况下不可重放。
    plan.consumed = true;

    let plan_id = plan.plan_id.clone();
    let report_source = plan.report_source.clone();
    let items_snapshot = plan.items.clone();

    let mut results: Vec<ItemResult> = Vec::with_capacity(items_snapshot.len());
    let mut batch_items: Vec<QuarantineItem> = Vec::new();
    let mut quarantine_roots_used: Vec<String> = Vec::new();

    let mut total_quarantined_bytes = 0u64;
    let mut total_direct_released_bytes = 0u64;
    let mut quarantined_count = 0u64;
    let mut partial_count = 0u64;
    let mut emptied_count = 0u64;
    let mut failed_count = 0u64;
    let mut cancelled_count = 0u64;
    let mut identity_changed_count = 0u64;
    let mut cancelled_seen = false;

    for item in &items_snapshot {
        let mut res = ItemResult {
            index: item.index,
            path: item.path.clone(),
            action: item.action,
            status: String::new(),
            quarantine_path: None,
            moved_children: Vec::new(),
            moved_bytes: 0,
            released_bytes: 0,
            skipped_reparse: 0,
            skipped_in_use: 0,
            error: None,
            os_code: None,
        };

        // 每条开始前检查取消信号
        if cancel.load(Ordering::Relaxed) {
            res.status = "cancelled".to_string();
            cancelled_seen = true;
            cancelled_count += 1;
            progress(item.index, &item.path, "cancelled");
            results.push(res);
            continue;
        }

        // 实时进度前移：执行实际移动/清空回收站之前，先回调一次 "running"（执行结束后仍保留原有的结果状态回调）。
        progress(item.index, &item.path, "running");

        // 解析规范化路径与隔离区根（目录动作需要）
        let norm = match local_display_path(Path::new(&item.path)) {
            Ok(n) => n,
            Err(e) => {
                res.status = "failed".to_string();
                res.error = Some(format!("路径语法非法，拒绝执行: {}", item.path));
                let _ = e;
                failed_count += 1;
                progress(item.index, &item.path, "failed");
                results.push(res);
                continue;
            }
        };

        let qroot_info: Result<Option<(PathBuf, String)>, String> = match item.action {
            Action::DeleteDir | Action::DeleteContents | Action::DeleteFile => {
                match quarantine_root_for(cfg, &norm) {
                    Ok(root) => match local_display_path(&root) {
                        Ok(rn) => Ok(Some((root, rn))),
                        Err(e) => Err(format!("隔离区根无法规范化: {e}")),
                    },
                    Err(e) => Err(e),
                }
            }
            _ => Ok(None),
        };

        let qroot_norm_opt: Option<String> = match &qroot_info {
            Ok(Some((_, rn))) => Some(rn.clone()),
            Ok(None) => None,
            Err(e) => {
                res.status = "failed".to_string();
                res.error = Some(e.clone());
                res.os_code = None;
                failed_count += 1;
                progress(item.index, &item.path, "failed");
                results.push(res);
                continue;
            }
        };

        // 执行前重跑安全铁闸
        match validate_target_core(item, &protected, qroot_norm_opt.as_deref()) {
            Err(reason) => {
                res.status = "failed".to_string();
                res.error = Some(reason);
                failed_count += 1;
                progress(item.index, &item.path, "failed");
                results.push(res);
                continue;
            }
            Ok(None) => {
                if item.action == Action::EmptyRecycleBin {
                    let drive_root = split_norm(&norm)
                        .map(|(d, _)| format!("{d}\\"))
                        .unwrap_or_default();
                    match recycle.empty_drive(&drive_root) {
                        Ok(()) => {
                            res.status = "emptied".to_string();
                            res.released_bytes = item.estimated_reclaim_bytes;
                            total_direct_released_bytes = total_direct_released_bytes
                                .saturating_add(item.estimated_reclaim_bytes);
                            emptied_count += 1;
                        }
                        Err(e) => {
                            res.status = "failed".to_string();
                            res.error = Some(format!("清空回收站失败: {e}"));
                            failed_count += 1;
                        }
                    }
                    progress(item.index, &item.path, &res.status);
                    results.push(res);
                    continue;
                }
                // 目录动作必须返回身份；缺失快照视为身份校验失败
                res.status = "identity_changed".to_string();
                res.error = Some("目标身份快照缺失（目录动作必须采集 Windows 身份），拒绝移动".to_string());
                identity_changed_count += 1;
                progress(item.index, &item.path, "identity_changed");
                results.push(res);
                continue;
            }
            Ok(Some(current_identity)) => {
                let snapshot_ok = item.identity_snapshot.as_ref() == Some(&current_identity);
                if !snapshot_ok {
                    res.status = "identity_changed".to_string();
                    res.error = Some(
                        "目标 Windows 身份（卷序列号 + FileId）与计划快照不一致，可能被并发替换/改名/删建；已跳过，未移动任何文件"
                            .to_string(),
                    );
                    identity_changed_count += 1;
                    progress(item.index, &item.path, "identity_changed");
                    results.push(res);
                    continue;
                }

                let Some((qroot, qroot_norm)) = qroot_info.ok().flatten() else {
                    res.status = "failed".to_string();
                    res.error = Some("缺少隔离区根配置，拒绝执行".to_string());
                    failed_count += 1;
                    progress(item.index, &item.path, "failed");
                    results.push(res);
                    continue;
                };

                if let Err(e) = ensure_quarantine_root_safe(&qroot) {
                    res.status = "failed".to_string();
                    res.error = Some(e);
                    failed_count += 1;
                    progress(item.index, &item.path, "failed");
                    results.push(res);
                    continue;
                }

                let dest_dir = qroot.join(&plan_id).join(format!("item-{}", item.index));
                if let Err(e) = fs::create_dir_all(&dest_dir) {
                    res.status = "failed".to_string();
                    res.error = Some(format!(
                        "创建隔离目标目录失败 {}: {e}",
                        dest_dir.display()
                    ));
                    failed_count += 1;
                    progress(item.index, &item.path, "failed");
                    results.push(res);
                    continue;
                }

                if item.action == Action::DeleteDir || item.action == Action::DeleteFile {
                    let target = PathBuf::from(&norm);
                    let Some(base) = target.file_name().map(|s| s.to_os_string()) else {
                        res.status = "failed".to_string();
                        res.error = Some(format!("目标缺少目录名: {norm}"));
                        failed_count += 1;
                        progress(item.index, &item.path, "failed");
                        results.push(res);
                        continue;
                    };
                    let dest = dest_dir.join(&base);
                    let size_before = estimate_bytes_no_reparse(&target);
                    match fs::rename(&target, &dest) {
                        Ok(()) => {
                            res.status = "quarantined".to_string();
                            res.quarantine_path = Some(dest.to_string_lossy().into_owned());
                            res.moved_bytes = size_before;
                            total_quarantined_bytes = total_quarantined_bytes.saturating_add(size_before);
                            quarantined_count += 1;
                            push_unique_root(&mut quarantine_roots_used, &qroot_norm);
                            batch_items.push(QuarantineItem {
                                index: item.index,
                                quarantine_root: qroot_norm.clone(),
                                original_path: item.path.clone(),
                                action: item.action,
                                quarantine_path: dest.to_string_lossy().into_owned(),
                                moved_children: Vec::new(),
                                estimated_bytes: item.estimated_reclaim_bytes,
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
                                target.display(),
                                dest.display()
                            ));
                            failed_count += 1;
                        }
                    }
                } else if item.action == Action::DeleteContents {
                    let target = PathBuf::from(&norm);
                    match fs::read_dir(&target) {
                        Err(e) => {
                            res.status = "failed".to_string();
                            res.os_code = e.raw_os_error();
                            res.error = Some(format!("读取目标目录失败: {}: {e}", target.display()));
                            failed_count += 1;
                        }
                        Ok(rd) => {
                            let mut moved_children: Vec<String> = Vec::new();
                            let mut moved_bytes = 0u64;
                            let mut skipped_reparse = 0u64;
                            let mut skipped_in_use = 0u64;
                            let mut other_errors: Vec<String> = Vec::new();
                            let mut cancel_mid = false;
                            for ent in rd {
                                if cancel.load(Ordering::Relaxed) {
                                    cancel_mid = true;
                                    break;
                                }
                                let ent = match ent {
                                    Ok(e) => e,
                                    Err(e) => {
                                        other_errors.push(format!("枚举子项失败: {e}"));
                                        continue;
                                    }
                                };
                                let child = ent.path();
                                let name = ent.file_name();
                                let name_str = name.to_string_lossy().into_owned();
                                let md = match fs::symlink_metadata(&child) {
                                    Ok(m) => m,
                                    Err(e) => {
                                        let code = e.raw_os_error();
                                        if matches!(code, Some(5) | Some(32) | Some(33)) {
                                            skipped_in_use += 1;
                                        } else {
                                            other_errors.push(format!(
                                                "读取子项属性失败 {}: {e}",
                                                child.display()
                                            ));
                                        }
                                        continue;
                                    }
                                };
                                // 重解析点（junction/symlink）绝不移动/不跟随，留在原处并如实计数。
                                if is_reparse_md(&md) {
                                    skipped_reparse += 1;
                                    continue;
                                }
                                let sz = if md.is_dir() {
                                    estimate_bytes_no_reparse(&child)
                                } else {
                                    md.len()
                                };
                                let dest = dest_dir.join(&name);
                                match fs::rename(&child, &dest) {
                                    Ok(()) => {
                                        moved_bytes = moved_bytes.saturating_add(sz);
                                        moved_children.push(name_str);
                                    }
                                    Err(e) => {
                                        let code = e.raw_os_error();
                                        if matches!(code, Some(5) | Some(32) | Some(33)) {
                                            skipped_in_use += 1;
                                        } else {
                                            other_errors.push(format!(
                                                "移动子项失败 {}: {e}",
                                                child.display()
                                            ));
                                        }
                                    }
                                }
                            }

                            res.skipped_reparse = skipped_reparse;
                            res.skipped_in_use = skipped_in_use;
                            res.moved_children = moved_children.clone();

                            if cancel_mid && moved_children.is_empty() {
                                res.status = "cancelled".to_string();
                                cancelled_seen = true;
                                cancelled_count += 1;
                                let _ = fs::remove_dir(&dest_dir);
                            } else if cancel_mid {
                                res.status = "partial".to_string();
                                cancelled_seen = true;
                                res.error = Some(
                                    "执行过程中收到取消信号：已移动子项保留在隔离区，其余子项未处理"
                                        .to_string(),
                                );
                                partial_count += 1;
                            } else if !other_errors.is_empty()
                                && moved_children.is_empty()
                                && skipped_reparse == 0
                                && skipped_in_use == 0
                            {
                                res.status = "failed".to_string();
                                res.error = Some(other_errors.join("; "));
                                failed_count += 1;
                                let _ = fs::remove_dir(&dest_dir);
                            } else if !other_errors.is_empty()
                                || skipped_reparse > 0
                                || skipped_in_use > 0
                            {
                                res.status = "partial".to_string();
                                res.error = Some(format!(
                                    "部分子项已隔离：跳过重解析点 {} 项，占用/权限跳过 {} 项，其他错误 {} 项{}",
                                    skipped_reparse,
                                    skipped_in_use,
                                    other_errors.len(),
                                    if other_errors.is_empty() {
                                        String::new()
                                    } else {
                                        format!("（{}）", other_errors.join("; "))
                                    }
                                ));
                                partial_count += 1;
                            } else {
                                res.status = "quarantined".to_string();
                                quarantined_count += 1;
                            }

                            res.moved_bytes = moved_bytes;
                            if !moved_children.is_empty() {
                                res.quarantine_path = Some(dest_dir.to_string_lossy().into_owned());
                                total_quarantined_bytes =
                                    total_quarantined_bytes.saturating_add(moved_bytes);
                                push_unique_root(&mut quarantine_roots_used, &qroot_norm);
                                batch_items.push(QuarantineItem {
                                    index: item.index,
                                    quarantine_root: qroot_norm.clone(),
                                    original_path: item.path.clone(),
                                    action: item.action,
                                    quarantine_path: dest_dir.to_string_lossy().into_owned(),
                                    moved_children,
                                    estimated_bytes: item.estimated_reclaim_bytes,
                                    moved_bytes,
                                    state: "active".to_string(),
                                    restored_children: Vec::new(),
                                    conflicts: Vec::new(),
                                    restored_ms: None,
                                    purged_ms: None,
                                    purge_skipped: Vec::new(),
                                });
                            } else if matches!(res.status.as_str(), "quarantined" | "cancelled" | "failed") {
                                // 空目录无隔离内容，移走空壳占位目录
                                let _ = fs::remove_dir(&dest_dir);
                            }
                        }
                    }
                } else {
                    res.status = "failed".to_string();
                    res.error = Some(format!("动作 {} 不支持隔离执行", action_key(item.action)));
                    failed_count += 1;
                }
            }
        }

        progress(item.index, &item.path, &res.status);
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
            report_source: report_source.clone(),
            quarantine_root: first_root,
            quarantine_roots: quarantine_roots_used,
            state: "active".to_string(),
            items: batch_items,
        };
        let path = cfg.audit_dir.join(format!("quarantine-{plan_id}.json"));
        match write_json(&path, &batch) {
            Ok(()) => Some(path.to_string_lossy().into_owned()),
            Err(e) => {
                audit_errors.push(format!("写入隔离清单失败: {e}"));
                None
            }
        }
    } else {
        None
    };

    let audit = ExecutionReport {
        schema: "ark-cleanup-audit-execute".to_string(),
        schema_version: 1,
        plan_id: plan_id.clone(),
        started_ms,
        finished_ms,
        report_source,
        results: results.clone(),
        total_quarantined_bytes,
        total_direct_released_bytes,
        quarantined_count,
        partial_count,
        emptied_count,
        failed_count,
        cancelled_count,
        identity_changed_count,
        cancelled: cancelled_seen,
        quarantine_manifest: quarantine_manifest.clone(),
        audit_log: None,
        audit_errors: Vec::new(),
    };
    let audit_path = cfg.audit_dir.join(format!("audit-{plan_id}-execute.json"));
    let audit_log = match write_json(&audit_path, &audit) {
        Ok(()) => Some(audit_path.to_string_lossy().into_owned()),
        Err(e) => {
            audit_errors.push(format!("写入执行审计日志失败: {e}"));
            None
        }
    };

    Ok(ExecutionReport {
        audit_log,
        audit_errors,
        ..audit
    })
}

// ============================================================================
// 隔离区管理：列出 / 还原 / 彻底释放
// ============================================================================

fn manifest_path(cfg: &CleanupStorageConfig, batch_id: &str) -> PathBuf {
    cfg.audit_dir.join(format!("quarantine-{batch_id}.json"))
}

fn load_batch(cfg: &CleanupStorageConfig, batch_id: &str) -> Result<QuarantineBatch, String> {
    if !valid_batch_id(batch_id) {
        return Err(format!("非法 batch_id（仅允许字母数字、- 和 _，长度 1..=96）: {batch_id}"));
    }
    let path = manifest_path(cfg, batch_id);
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("读取隔离批次清单失败 {}: {e}", path.display()))?;
    let batch: QuarantineBatch = serde_json::from_str(&text)
        .map_err(|e| format!("解析隔离批次清单失败 {}: {e}", path.display()))?;
    if batch.batch_id != batch_id {
        return Err(format!(
            "隔离清单 batch_id 不匹配（文件 {batch_id}，内容 {}），拒绝操作",
            batch.batch_id
        ));
    }
    Ok(batch)
}

/// 列出审计目录中的全部隔离批次清单，按创建时间倒序（同时间按 batch_id 倒序）。
pub fn list_quarantine_batches(cfg: &CleanupStorageConfig) -> Result<Vec<QuarantineBatch>, String> {
    let rd = match fs::read_dir(&cfg.audit_dir) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("读取审计目录失败 {}: {e}", cfg.audit_dir.display())),
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("quarantine-") && name.ends_with(".json")) {
            continue;
        }
        if let Ok(text) = fs::read_to_string(ent.path()) {
            if let Ok(b) = serde_json::from_str::<QuarantineBatch>(&text) {
                out.push(b);
            }
        }
    }
    out.sort_by(|a, b| {
        b.created_ms
            .cmp(&a.created_ms)
            .then_with(|| b.batch_id.cmp(&a.batch_id))
    });
    Ok(out)
}

/// 只读列出审计目录中最新 `limit` 条 `audit-*.json`（按修改时间倒序），解析 JSON 并附带 `filename`。
pub fn list_audit_logs(
    cfg: &CleanupStorageConfig,
    limit: usize,
) -> Result<Vec<serde_json::Value>, String> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let rd = match fs::read_dir(&cfg.audit_dir) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("读取审计目录失败 {}: {e}", cfg.audit_dir.display())),
    };
    let mut files: Vec<(u128, String, PathBuf)> = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("audit-") && name.ends_with(".json")) {
            continue;
        }
        let Ok(md) = ent.metadata() else { continue };
        if !md.is_file() {
            continue;
        }
        let modified = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis())
            .unwrap_or(0);
        files.push((modified, name, ent.path()));
    }
    files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    files.truncate(limit);
    let mut out = Vec::with_capacity(files.len());
    for (_, name, path) in files {
        let Ok(text) = fs::read_to_string(&path) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        let mut map = match v {
            serde_json::Value::Object(m) => m,
            other => {
                let mut m = serde_json::Map::new();
                m.insert("data".to_string(), other);
                m
            }
        };
        map.insert("filename".to_string(), serde_json::Value::String(name));
        out.push(serde_json::Value::Object(map));
    }
    Ok(out)
}

fn recompute_batch_state(batch: &mut QuarantineBatch) {
    if !batch.items.is_empty() && batch.items.iter().all(|i| i.state == "purged") {
        batch.state = "purged".to_string();
        return;
    }
    // 永久释放状态优先于还原状态：只要已进入释放流程且仍有条目未清空或处于 partial_purged，
    // 批次统一视为 partial_purged（供前端保留“继续释放残留”入口）。
    if batch
        .items
        .iter()
        .any(|i| i.state == "partial_purged" || i.state == "purged")
    {
        batch.state = "partial_purged".to_string();
        return;
    }
    let any_active = batch.items.iter().any(|i| i.state == "active");
    let any_partial = batch.items.iter().any(|i| i.state == "partial_restored");
    let any_restored = batch
        .items
        .iter()
        .any(|i| i.state == "restored" || i.state == "partial_restored");
    if any_active {
        batch.state = if any_restored {
            "partially_restored".to_string()
        } else {
            "active".to_string()
        };
    } else if any_partial {
        batch.state = "partially_restored".to_string();
    } else {
        batch.state = "restored".to_string();
    }
}

fn validate_manifest_root(
    cfg: &CleanupStorageConfig,
    batch: &QuarantineBatch,
    item: &QuarantineItem,
) -> Result<(String, String), String> {
    let expected = expected_quarantine_root(cfg, &item.original_path)?;
    // 优先使用条目自身记录的隔离区根（跨盘混合批次各条目根可能不同）；旧清单为空时回退批次首个根。
    let recorded_root = if item.quarantine_root.trim().is_empty() {
        batch.quarantine_root.as_str()
    } else {
        item.quarantine_root.as_str()
    };
    if recorded_root.trim().is_empty() {
        return Err(format!(
            "清单条目 index={} 未记录隔离区根，拒绝操作",
            item.index
        ));
    }
    let manifest_root = local_display_path(Path::new(recorded_root))
        .map_err(|e| format!("清单隔离根非法: {recorded_root}: {e}"))?;
    if !manifest_root.eq_ignore_ascii_case(&expected) {
        return Err(format!(
            "条目 index={} 清单隔离根 {} 与当前配置计算的隔离根 {} 不一致，拒绝操作",
            item.index, recorded_root, expected
        ));
    }
    let qpath = local_display_path(Path::new(&item.quarantine_path))
        .map_err(|e| format!("隔离目录语法非法: {}: {e}", item.quarantine_path))?;
    is_strictly_under_batch(&qpath, &manifest_root, &batch.batch_id)?;
    Ok((manifest_root, qpath))
}

/// 还原隔离区中的单条隔离项（冲突保护：绝不覆盖原路径已存在的新文件/目录）。
///
/// - `DeleteDir`：原路径已存在则直接报错拒绝覆盖；否则整体重命名回原路径；
/// - `DeleteContents`：原目录不存在或非普通目录则报错；逐个子项还原，同名冲突跳过并记录在 `conflicts`，
///   其余无冲突子项正常还原；有冲突时该项状态为 `partial_restored`。
/// 还原成功后更新清单并写入 `audit-<batch_id>-restore-<epoch_ms>.json`。
pub fn restore_quarantine_item(
    cfg: &CleanupStorageConfig,
    batch_id: &str,
    item_index: usize,
) -> Result<RestoreResult, String> {
    let mut batch = load_batch(cfg, batch_id)?;
    let Some(item_pos) = batch.items.iter().position(|it| it.index == item_index) else {
        return Err(format!(
            "隔离批次 {batch_id} 中不存在 index={item_index} 的条目"
        ));
    };
    if batch.items[item_pos].state != "active" {
        return Err(format!(
            "条目 index={item_index} 当前状态为 {}，不可重复还原",
            batch.items[item_pos].state
        ));
    }
    let item_snapshot = batch.items[item_pos].clone();
    let (_manifest_root_norm, qpath_norm) = validate_manifest_root(cfg, &batch, &item_snapshot)?;

    // 隔离目录必须先存在且整条链无重解析点
    check_no_reparse_chain(&qpath_norm)?;
    let qmd = fs::symlink_metadata(&qpath_norm)
        .map_err(|e| format!("隔离路径不存在或不可访问 {qpath_norm}: {e}"))?;
    let file_action = item_snapshot.action == Action::DeleteFile;
    if is_reparse_md(&qmd)
        || (file_action && !qmd.is_file())
        || (!file_action && !qmd.is_dir())
    {
        return Err(format!(
            "隔离路径类型与动作不匹配（不是普通{}），拒绝还原: {qpath_norm}",
            if file_action { "文件" } else { "目录" }
        ));
    }

    let orig_norm = local_display_path(Path::new(&item_snapshot.original_path))
        .map_err(|e| format!("原路径语法非法: {}: {e}", item_snapshot.original_path))?;
    let now = epoch_ms();
    let mut restored_children: Vec<String> = Vec::new();
    let mut conflicts: Vec<String> = Vec::new();
    let status: String;

    match item_snapshot.action {
        Action::DeleteFile => {
            if let Ok(_) = fs::symlink_metadata(&orig_norm) {
                return Err(format!("原路径已存在，拒绝覆盖: {orig_norm}"));
            }
            let qmd = fs::symlink_metadata(&qpath_norm)
                .map_err(|e| format!("隔离路径不存在或不可访问 {qpath_norm}: {e}"))?;
            if is_reparse_md(&qmd) || !qmd.is_file() {
                return Err(format!("隔离路径不是普通文件，拒绝还原: {qpath_norm}"));
            }
            let orig_path = Path::new(&orig_norm);
            let parent = orig_path
                .parent()
                .ok_or_else(|| format!("原路径缺少父目录: {orig_norm}"))?;
            let parent_norm = local_display_path(parent)
                .map_err(|e| format!("原父目录语法非法: {}: {e}", parent.display()))?;
            check_no_reparse_chain(&parent_norm)?;
            let pmd = fs::symlink_metadata(&parent_norm)
                .map_err(|e| format!("原父目录不存在或不可访问 {parent_norm}: {e}"))?;
            if is_reparse_md(&pmd) || !pmd.is_dir() {
                return Err(format!("原父目录不是普通目录，拒绝还原: {parent_norm}"));
            }
            match fs::rename(Path::new(&qpath_norm), orig_path) {
                Ok(()) => {
                    let base = orig_path
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if !base.is_empty() {
                        restored_children.push(base);
                    }
                    status = "restored".to_string();
                }
                Err(e) => {
                    return Err(format!(
                        "还原移动失败（未修改清单）: {qpath_norm} -> {orig_norm}: {e}"
                    ));
                }
            }
        }
        Action::DeleteDir => {
            if let Ok(_) = fs::symlink_metadata(&orig_norm) {
                return Err(format!("原路径已存在，拒绝覆盖: {orig_norm}"));
            }
            let orig_path = Path::new(&orig_norm);
            let parent = orig_path
                .parent()
                .ok_or_else(|| format!("原路径缺少父目录: {orig_norm}"))?;
            let parent_norm = local_display_path(parent)
                .map_err(|e| format!("原父目录语法非法: {}: {e}", parent.display()))?;
            check_no_reparse_chain(&parent_norm)?;
            let pmd = fs::symlink_metadata(&parent_norm)
                .map_err(|e| format!("原父目录不存在或不可访问 {parent_norm}: {e}"))?;
            if is_reparse_md(&pmd) || !pmd.is_dir() {
                return Err(format!("原父目录不是普通目录，拒绝还原: {parent_norm}"));
            }
            match fs::rename(Path::new(&qpath_norm), orig_path) {
                Ok(()) => {
                    let base = orig_path
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if !base.is_empty() {
                        restored_children.push(base);
                    }
                    status = "restored".to_string();
                }
                Err(e) => {
                    return Err(format!(
                        "还原移动失败（未修改清单）: {qpath_norm} -> {orig_norm}: {e}"
                    ));
                }
            }
        }
        Action::DeleteContents => {
            check_no_reparse_chain(&orig_norm)
                .map_err(|e| format!("原目录不存在、不可访问或链路含重解析点，拒绝还原: {orig_norm}: {e}"))?;
            let omd = fs::symlink_metadata(&orig_norm)
                .map_err(|e| format!("原目录不存在或不可访问 {orig_norm}: {e}"))?;
            if is_reparse_md(&omd) || !omd.is_dir() {
                return Err(format!("原路径不是普通目录，拒绝还原: {orig_norm}"));
            }
            let qdir = Path::new(&qpath_norm);
            let odir = Path::new(&orig_norm);
            for name in &item_snapshot.moved_children {
                if !valid_single_component(name) {
                    conflicts.push(name.clone());
                    continue;
                }
                let qchild = qdir.join(name);
                match fs::symlink_metadata(&qchild) {
                    Ok(md) if !is_reparse_md(&md) => {}
                    _ => {
                        conflicts.push(name.clone());
                        continue;
                    }
                }
                let dest = odir.join(name);
                if fs::symlink_metadata(&dest).is_ok() {
                    // 冲突保护：原目录已存在同名新文件/目录，拒绝覆盖。
                    conflicts.push(name.clone());
                    continue;
                }
                match fs::rename(&qchild, &dest) {
                    Ok(()) => restored_children.push(name.clone()),
                    Err(_) => conflicts.push(name.clone()),
                }
            }
            status = if conflicts.is_empty() {
                "restored".to_string()
            } else {
                "partial_restored".to_string()
            };
        }
        other => {
            return Err(format!(
                "条目动作 {} 不支持从隔离区还原",
                action_key(other)
            ));
        }
    }

    {
        let it = &mut batch.items[item_pos];
        it.state = status.clone();
        it.restored_children = restored_children.clone();
        it.conflicts = conflicts.clone();
        it.restored_ms = Some(now);
    }
    recompute_batch_state(&mut batch);
    write_json(&manifest_path(cfg, batch_id), &batch)?;

    let audit = RestoreAudit {
        schema: "ark-cleanup-audit-restore".to_string(),
        schema_version: 1,
        batch_id: batch_id.to_string(),
        item_index,
        restored_ms: now,
        status: status.clone(),
        original_path: item_snapshot.original_path.clone(),
        quarantine_path: qpath_norm,
        restored_children: restored_children.clone(),
        conflicts: conflicts.clone(),
    };
    let audit_path = cfg
        .audit_dir
        .join(format!("audit-{batch_id}-restore-{now}.json"));
    write_json(&audit_path, &audit)?;

    Ok(RestoreResult {
        batch_id: batch_id.to_string(),
        item_index,
        original_path: item_snapshot.original_path,
        status,
        restored_children,
        conflicts,
        audit_log: audit_path.to_string_lossy().into_owned(),
    })
}

fn clear_readonly(path: &Path, md: &fs::Metadata) -> Result<(), String> {
    if md.permissions().readonly() {
        let mut perms = md.permissions();
        perms.set_readonly(false);
        fs::set_permissions(path, perms)
            .map_err(|e| format!("清除只读属性失败 {}: {e}", path.display()))?;
    }
    Ok(())
}

fn check_no_reparse_tree(dir: &Path) -> Result<(), String> {
    let md = fs::symlink_metadata(dir)
        .map_err(|e| format!("无法读取待删除路径 {}: {e}", dir.display()))?;
    if is_reparse_md(&md) {
        return Err(format!("检测到重解析点，拒绝递归删除: {}", dir.display()));
    }
    if md.is_dir() {
        let rd = fs::read_dir(dir)
            .map_err(|e| format!("枚举待删除目录失败 {}: {e}", dir.display()))?;
        for ent in rd {
            let ent = ent.map_err(|e| format!("枚举待删除目录条目失败 {}: {e}", dir.display()))?;
            check_no_reparse_tree(&ent.path())?;
        }
    }
    Ok(())
}

fn remove_tree_checked(dir: &Path) -> Result<u64, String> {
    let mut freed = 0u64;
    let rd = fs::read_dir(dir)
        .map_err(|e| format!("枚举待删除目录失败 {}: {e}", dir.display()))?;
    for ent in rd {
        let ent = ent.map_err(|e| format!("枚举待删除目录条目失败 {}: {e}", dir.display()))?;
        let p = ent.path();
        let md = fs::symlink_metadata(&p)
            .map_err(|e| format!("读取待删除条目属性失败 {}: {e}", p.display()))?;
        if is_reparse_md(&md) {
            return Err(format!("检测到重解析点，拒绝递归删除: {}", p.display()));
        }
        if md.is_dir() {
            freed = freed.saturating_add(remove_tree_checked(&p)?);
        } else if md.is_file() {
            clear_readonly(&p, &md)?;
            fs::remove_file(&p)
                .map_err(|e| format!("删除文件失败 {}: {e}", p.display()))?;
            freed = freed.saturating_add(md.len());
        } else {
            return Err(format!("不支持的条目类型，拒绝删除: {}", p.display()));
        }
    }
    let dmd = fs::symlink_metadata(dir)
        .map_err(|e| format!("读取待删除目录属性失败 {}: {e}", dir.display()))?;
    if is_reparse_md(&dmd) {
        return Err(format!("检测到重解析点，拒绝递归删除: {}", dir.display()));
    }
    clear_readonly(dir, &dmd)?;
    fs::remove_dir(dir).map_err(|e| format!("删除目录失败 {}: {e}", dir.display()))?;
    Ok(freed)
}

/// 不跟随任何重解析点的目录递归删除：删除前先整树预检，只要树中（含根自身）存在 junction/symlink
/// 就立即报错且不删除任何内容；只读文件/目录先清除只读属性再删除；返回实际移除的文件逻辑字节总和。
pub fn remove_tree_no_reparse(dir: &Path) -> Result<u64, String> {
    let md = fs::symlink_metadata(dir)
        .map_err(|e| format!("无法读取待删除路径 {}: {e}", dir.display()))?;
    if is_reparse_md(&md) {
        return Err(format!("路径本身是重解析点，拒绝递归删除: {}", dir.display()));
    }
    if !md.is_dir() {
        return Err(format!(
            "remove_tree_no_reparse 仅接受目录: {}",
            dir.display()
        ));
    }
    check_no_reparse_tree(dir)?;
    remove_tree_checked(dir)
}

/// 容错递归删除结果：释放字节 + 跳过计数 + 根因样本（最多 50 条）。
#[derive(Debug, Clone, Default)]
pub struct RemoveTreeOutcome {
    pub released_bytes: u64,
    pub skipped_count: usize,
    pub skipped_samples: Vec<String>,
}

fn is_busy_skip_code(code: Option<i32>) -> bool {
    matches!(code, Some(5) | Some(32) | Some(33) | Some(145))
}

fn is_busy_permission_code(code: Option<i32>) -> bool {
    matches!(code, Some(5) | Some(32) | Some(33))
}

fn push_skipped_sample(samples: &mut Vec<String>, path: &Path) {
    if samples.len() < 50 {
        samples.push(path.display().to_string());
    }
}

fn clear_readonly_io(path: &Path, md: &fs::Metadata) -> io::Result<()> {
    if md.permissions().readonly() {
        let mut perms = md.permissions();
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

fn remove_dir_best_effort(
    dir: &Path,
    md: &fs::Metadata,
    out: &mut RemoveTreeOutcome,
) -> Result<(), String> {
    if is_reparse_md(md) {
        return Err(format!("检测到重解析点，拒绝递归删除: {}", dir.display()));
    }
    if let Err(e) = clear_readonly_io(dir, md) {
        let code = e.raw_os_error();
        if is_busy_permission_code(code) {
            out.skipped_count += 1;
            push_skipped_sample(&mut out.skipped_samples, dir);
            return Ok(());
        }
        return Err(format!("清除只读属性失败 {}: {e}", dir.display()));
    }
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) => {
            let code = e.raw_os_error();
            if is_busy_skip_code(code) {
                out.skipped_count += 1;
                // 145=目录非空（子项已被跳过）只计数不重复堆叠样本；5/32/33 为根因目录。
                if code != Some(145) {
                    push_skipped_sample(&mut out.skipped_samples, dir);
                }
                Ok(())
            } else {
                Err(format!("删除目录失败 {}: {e}", dir.display()))
            }
        }
    }
}

fn remove_tree_best_effort_inner(
    dir: &Path,
    out: &mut RemoveTreeOutcome,
) -> Result<(), String> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            let code = e.raw_os_error();
            if is_busy_permission_code(code) {
                out.skipped_count += 1;
                push_skipped_sample(&mut out.skipped_samples, dir);
                return Ok(());
            }
            return Err(format!("枚举待删除目录失败 {}: {e}", dir.display()));
        }
    };
    for ent in rd {
        let ent = ent.map_err(|e| format!("枚举待删除目录条目失败 {}: {e}", dir.display()))?;
        let p = ent.path();
        let md = match fs::symlink_metadata(&p) {
            Ok(md) => md,
            Err(e) => {
                let code = e.raw_os_error();
                if is_busy_skip_code(code) {
                    out.skipped_count += 1;
                    push_skipped_sample(&mut out.skipped_samples, &p);
                    continue;
                }
                return Err(format!("读取待删除条目属性失败 {}: {e}", p.display()));
            }
        };
        // 安全底线：即使前置整树预检已通过，删除过程中仍绝不放宽重解析点拒绝。
        if is_reparse_md(&md) {
            return Err(format!("检测到重解析点，拒绝递归删除: {}", p.display()));
        }
        if md.is_dir() {
            remove_tree_best_effort_inner(&p, out)?;
            remove_dir_best_effort(&p, &md, out)?;
        } else if md.is_file() {
            if let Err(e) = clear_readonly_io(&p, &md) {
                let code = e.raw_os_error();
                if is_busy_permission_code(code) {
                    out.skipped_count += 1;
                    push_skipped_sample(&mut out.skipped_samples, &p);
                    continue;
                }
                return Err(format!("清除只读属性失败 {}: {e}", p.display()));
            }
            match fs::remove_file(&p) {
                Ok(()) => {
                    out.released_bytes = out.released_bytes.saturating_add(md.len());
                }
                Err(e) => {
                    let code = e.raw_os_error();
                    if is_busy_skip_code(code) {
                        out.skipped_count += 1;
                        push_skipped_sample(&mut out.skipped_samples, &p);
                        continue;
                    }
                    return Err(format!("删除文件失败 {}: {e}", p.display()));
                }
            }
        } else {
            return Err(format!("不支持的条目类型，拒绝删除: {}", p.display()));
        }
    }
    Ok(())
}

/// 不跟随重解析点的容错递归删除：删除前仍先整树预检（发现任何重解析点立即 Err、0 删除），
/// 之后自底向上删除；普通文件/目录遇到 Windows 占用或拒绝访问错误（OS 5/32/33/145）时
/// 记录跳过并继续处理同级与后续目录，成功删除的文件字节累加到 `released_bytes`。
pub fn remove_tree_best_effort_no_reparse(dir: &Path) -> Result<RemoveTreeOutcome, String> {
    let md = fs::symlink_metadata(dir)
        .map_err(|e| format!("无法读取待删除路径 {}: {e}", dir.display()))?;
    if is_reparse_md(&md) {
        return Err(format!("路径本身是重解析点，拒绝递归删除: {}", dir.display()));
    }
    if !md.is_dir() {
        return Err(format!(
            "remove_tree_best_effort_no_reparse 仅接受目录: {}",
            dir.display()
        ));
    }
    check_no_reparse_tree(dir)?;
    let mut out = RemoveTreeOutcome::default();
    remove_tree_best_effort_inner(dir, &mut out)?;
    remove_dir_best_effort(dir, &md, &mut out)?;
    Ok(out)
}

/// 永久释放整批隔离内容（删除隔离目录并更新清单 + 写释放审计日志）。
/// 删除前严格校验每个待删路径都在 `<quarantine_root>\<batch_id>` 之下，且配置的隔离根与清单一致。
/// 重解析点仍整树预检并硬拒绝（0 删除）；普通文件/目录的对象占用/拒绝访问（OS 5/32/33/145）
/// 只跳过该项并继续释放同批其余条目，如实记录 `partial_purged`、剩余字节与跳过样本。
pub fn purge_quarantine_batch(
    cfg: &CleanupStorageConfig,
    batch_id: &str,
) -> Result<PurgeResult, String> {
    let mut batch = load_batch(cfg, batch_id)?;
    if batch.items.is_empty() {
        return Err(format!("隔离批次 {batch_id} 清单没有条目，拒绝释放"));
    }

    // 释放前逐项按各自条目根安全校验（任一项不合法则整批拒绝，不删除任何文件）
    let mut involved_roots: Vec<String> = Vec::new();
    let mut checks: Vec<(usize, String, String)> = Vec::new();
    for (pos, item) in batch.items.iter().enumerate() {
        let (item_root_norm, qpath_norm) = validate_manifest_root(cfg, &batch, item)?;
        push_unique_root(&mut involved_roots, &item_root_norm);
        checks.push((pos, item_root_norm, qpath_norm));
    }

    let mut released_bytes = 0u64;
    let mut removed_paths: Vec<String> = Vec::new();
    let mut removed_items = 0usize;
    let mut skipped_count = 0usize;
    let mut skipped_samples: Vec<String> = Vec::new();

    for (pos, item_root_norm, qpath_norm) in &checks {
        if batch.items[*pos].state == "purged" {
            continue;
        }
        let qpath = Path::new(qpath_norm);
        let mut fully_purged = false;
        let mut item_skip_events = 0usize;
        let mut item_skipped_samples: Vec<String> = Vec::new();
        match fs::symlink_metadata(qpath) {
            Ok(md) => {
                if is_reparse_md(&md) {
                    return Err(format!("隔离路径是重解析点，拒绝释放: {qpath_norm}"));
                }
                if md.is_file() {
                    let mut skipped = false;
                    if let Err(e) = clear_readonly_io(qpath, &md) {
                        let code = e.raw_os_error();
                        if is_busy_permission_code(code) {
                            skipped = true;
                            item_skip_events += 1;
                            push_skipped_sample(&mut item_skipped_samples, qpath);
                        } else {
                            return Err(format!("清除只读属性失败 {qpath_norm}: {e}"));
                        }
                    }
                    if !skipped {
                        match fs::remove_file(qpath) {
                            Ok(()) => {
                                released_bytes = released_bytes.saturating_add(md.len());
                                removed_paths.push(qpath_norm.clone());
                                removed_items += 1;
                                fully_purged = true;
                            }
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                                fully_purged = true;
                            }
                            Err(e) => {
                                let code = e.raw_os_error();
                                if is_busy_permission_code(code) {
                                    item_skip_events += 1;
                                    push_skipped_sample(&mut item_skipped_samples, qpath);
                                } else {
                                    return Err(format!("删除隔离文件失败 {qpath_norm}: {e}"));
                                }
                            }
                        }
                    }
                } else if md.is_dir() {
                    let outcome = remove_tree_best_effort_no_reparse(qpath)?;
                    released_bytes = released_bytes.saturating_add(outcome.released_bytes);
                    if outcome.skipped_count == 0 {
                        removed_paths.push(qpath_norm.clone());
                        removed_items += 1;
                        fully_purged = true;
                    } else {
                        item_skip_events += outcome.skipped_count;
                        for s in outcome.skipped_samples {
                            if item_skipped_samples.len() < 50 {
                                item_skipped_samples.push(s);
                            }
                        }
                    }
                } else {
                    return Err(format!("隔离路径类型不支持释放: {qpath_norm}"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fully_purged = true;
            }
            Err(e) => {
                let code = e.raw_os_error();
                if is_busy_permission_code(code) {
                    item_skip_events += 1;
                    push_skipped_sample(&mut item_skipped_samples, qpath);
                } else {
                    return Err(format!("检查隔离路径失败 {qpath_norm}: {e}"));
                }
            }
        }
        // 清理空的 item-<idx> 父目录（仅当它严格位于该条目所属批次目录之下且为普通目录）
        if fully_purged {
            if let Some(parent) = qpath.parent() {
                if let Ok(pn) = local_display_path(parent) {
                    if is_strictly_under_batch(&pn, item_root_norm, batch_id).is_ok() {
                        if let Ok(md) = fs::symlink_metadata(&pn) {
                            if md.is_dir() && !is_reparse_md(&md) {
                                let _ = fs::remove_dir(&pn);
                            }
                        }
                    }
                }
            }
        }
        let now = epoch_ms();
        let item = &mut batch.items[*pos];
        if fully_purged {
            item.state = "purged".to_string();
            item.moved_bytes = 0;
            item.purge_skipped.clear();
            item.purged_ms = Some(now);
        } else {
            item.state = "partial_purged".to_string();
            item.moved_bytes = estimate_bytes_no_reparse(qpath);
            item.purge_skipped = item_skipped_samples.clone();
            item.purged_ms = None;
            skipped_count = skipped_count.saturating_add(item_skip_events.max(1));
            for s in &item_skipped_samples {
                if skipped_samples.len() < 50 {
                    skipped_samples.push(s.clone());
                }
            }
        }
    }

    // 清理本批次涉及的每一个去重隔离区根下的空批次目录 <qroot>\<batch_id>：
    // 仅当该根下所有条目均已彻底 purged（无跳过项）才尝试；仍有跳过残留时保留残余空壳。
    let mut batch_dir_removed = true;
    for manifest_root_norm in &involved_roots {
        let batch_dir_norm = format!("{}\\{}", manifest_root_norm.trim_end_matches('\\'), batch_id);
        let (bd_drive, bd_comps) = split_norm(&batch_dir_norm)
            .ok_or_else(|| format!("批次目录路径无法解析: {batch_dir_norm}"))?;
        let (mr_drive, mr_comps) = split_norm(manifest_root_norm)
            .ok_or_else(|| "隔离根无法解析".to_string())?;
        if !bd_drive.eq_ignore_ascii_case(&mr_drive)
            || bd_comps.len() != mr_comps.len() + 1
            || !lower_comps(&mr_comps)
                .iter()
                .zip(lower_comps(&bd_comps).iter())
                .all(|(a, b)| a == b)
        {
            return Err(format!("批次目录路径异常，拒绝释放: {batch_dir_norm}"));
        }
        let root_ready = checks.iter().all(|(pos, root_norm, _)| {
            !root_norm.eq_ignore_ascii_case(manifest_root_norm)
                || (batch.items[*pos].state == "purged"
                    && batch.items[*pos].purge_skipped.is_empty())
        });
        if !root_ready {
            batch_dir_removed = false;
            continue;
        }
        let batch_dir = Path::new(&batch_dir_norm);
        match fs::symlink_metadata(batch_dir) {
            Ok(md) => {
                if is_reparse_md(&md) || !md.is_dir() {
                    return Err(format!("隔离批次目录不是普通目录，拒绝释放: {batch_dir_norm}"));
                }
                let outcome = remove_tree_best_effort_no_reparse(batch_dir)?;
                released_bytes = released_bytes.saturating_add(outcome.released_bytes);
                if outcome.skipped_count == 0 {
                    removed_paths.push(batch_dir_norm.clone());
                } else {
                    batch_dir_removed = false;
                    skipped_count = skipped_count.saturating_add(outcome.skipped_count);
                    for s in outcome.skipped_samples {
                        if skipped_samples.len() < 50 {
                            skipped_samples.push(s);
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("检查隔离批次目录失败 {batch_dir_norm}: {e}")),
        }
    }

    recompute_batch_state(&mut batch);
    if !batch_dir_removed {
        batch.state = "partial_purged".to_string();
    }
    let mut remaining_bytes = 0u64;
    for (_, _, qpath_norm) in &checks {
        remaining_bytes = remaining_bytes
            .saturating_add(estimate_bytes_no_reparse(Path::new(qpath_norm)));
    }
    let status = if batch.state == "purged" && batch_dir_removed && skipped_count == 0 {
        "purged"
    } else {
        "partial_purged"
    };
    for it in &mut batch.items {
        if it.state == "purged" && it.purged_ms.is_none() {
            it.purged_ms = Some(epoch_ms());
        }
    }
    write_json(&manifest_path(cfg, batch_id), &batch)?;

    let now = epoch_ms();
    let audit = PurgeAudit {
        schema: "ark-cleanup-audit-purge".to_string(),
        schema_version: 1,
        batch_id: batch_id.to_string(),
        purged_ms: now,
        released_bytes,
        removed_items,
        removed_paths,
        batch_dir_removed,
        skipped_count,
        skipped_samples: skipped_samples.clone(),
        remaining_bytes,
        status: status.to_string(),
    };
    let audit_path = cfg
        .audit_dir
        .join(format!("audit-{batch_id}-purge-{now}.json"));
    write_json(&audit_path, &audit)?;

    Ok(PurgeResult {
        batch_id: batch_id.to_string(),
        released_bytes,
        removed_items,
        batch_dir_removed,
        audit_log: audit_path.to_string_lossy().into_owned(),
        skipped_count,
        skipped_samples,
        remaining_bytes,
        status: status.to_string(),
    })
}

// ============================================================================
// 单元测试（纯逻辑，不触碰真实用户文件/真实回收站）
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_item(path: &str, action: Action, risk: Risk, owner_type: OwnerType) -> PlannedItem {
        PlannedItem {
            index: 0,
            path: path.to_string(),
            owner: "test".to_string(),
            owner_type,
            part: Part::Other,
            risk,
            action,
            reason: None,
            estimated_reclaim_bytes: 0,
            recoverable: action != Action::EmptyRecycleBin,
            identity_snapshot: None,
        }
    }

    #[test]
    fn unit_valid_batch_id_rejects_traversal() {
        assert!(valid_batch_id("plan-123-abcdef12"));
        assert!(valid_batch_id("batch_A-1"));
        assert!(!valid_batch_id(""));
        assert!(!valid_batch_id("../escape"));
        assert!(!valid_batch_id("a/b"));
        assert!(!valid_batch_id("a\\b"));
        assert!(!valid_batch_id(&"x".repeat(97)));
    }

    #[test]
    fn unit_hardcoded_protected_roots() {
        let mut blocked: Vec<String> = vec![
            r"C:\Windows".to_string(),
            r"C:\Windows\System32".to_string(),
            r"C:\Program Files".to_string(),
            r"C:\Program Files (x86)\Foo".to_string(),
            r"C:\ProgramData".to_string(),
            r"C:\Users".to_string(),
            r"D:\ARK-Storage-Quarantine".to_string(),
            r"D:\ARK-Storage-Quarantine\plan-1\item-0".to_string(),
        ];
        // 动态自保护：当前运行 exe 目录、开发构建工作区根（含 engine\Cargo.toml 的祖先）及其父级。
        let exe = std::env::current_exe().expect("current exe");
        let exe_dir = exe.parent().expect("exe parent").to_path_buf();
        blocked.push(exe.to_string_lossy().into_owned());
        blocked.push(exe_dir.to_string_lossy().into_owned());
        blocked.push(exe_dir.join("sub").to_string_lossy().into_owned());
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("engine parent").to_path_buf();
        blocked.push(repo_root.to_string_lossy().into_owned());
        blocked.push(repo_root.join("engine").to_string_lossy().into_owned());
        blocked.push(repo_root.join("sandbox").join("MC-fixture").to_string_lossy().into_owned());
        blocked.push(repo_root.join("sandbox").join("MC-fixture").join("run-0-not-this-pid").join("targets").to_string_lossy().into_owned());
        if let Some(parent) = repo_root.parent() {
            blocked.push(parent.to_string_lossy().into_owned());
        }
        for root in rules::self_protection_roots() {
            if let Ok(n) = local_display_path(&root) {
                blocked.push(n);
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.is_empty() {
                let app_dir = Path::new(&local).join("ARK-Storage");
                blocked.push(app_dir.to_string_lossy().into_owned());
                blocked.push(app_dir.join("audit").to_string_lossy().into_owned());
            }
        }
        for p in &blocked {
            assert!(hardcoded_protection_reason(p).is_some(), "should block {p}");
        }
        for allowed in [
            r"D:\Projects\RawData\cache",
            r"C:\Data\Temp",
            r"E:\Storage-Test\work",
            r"C:\ProgramData\MyApp\cache",
            r"E:\DownLoad\Hermes\cache",
        ] {
            assert!(hardcoded_protection_reason(allowed).is_none(), "should allow {allowed}");
        }
    }

    #[test]
    fn unit_gate_rejects_action_risk_unknown_without_fs() {
        let rules = PreparedRules {
            rules: Vec::new(),
            info: crate::analysis::RulesInfo {
                builtin_count: 0,
                registry_count: 0,
                user_count: 0,
                warnings: Vec::new(),
            },
            apps: Vec::new(),
        };
        for action in [
            Action::None,
            Action::Uninstall,
            Action::ReviewManually,
            Action::SystemTool,
        ] {
            let it = dummy_item(r"E:\__ARK_NO_SUCH_PATH__", action, Risk::Low, OwnerType::Software);
            let err = validate_target(&it, &rules).unwrap_err();
            assert!(err.contains("白名单"), "{action:?}: {err}");
        }
        let high = dummy_item(r"E:\__ARK_NO_SUCH_PATH__", Action::DeleteDir, Risk::High, OwnerType::Software);
        assert!(validate_target(&high, &rules).unwrap_err().contains("风险级别"));
        let protected = dummy_item(r"E:\__ARK_NO_SUCH_PATH__", Action::DeleteDir, Risk::Protected, OwnerType::Software);
        assert!(validate_target(&protected, &rules).unwrap_err().contains("风险级别"));
        let unknown = dummy_item(r"E:\__ARK_NO_SUCH_PATH__", Action::DeleteDir, Risk::Low, OwnerType::Unknown);
        assert!(validate_target(&unknown, &rules).unwrap_err().contains("未知资产"));
    }

    #[test]
    fn unit_reparse_bin_and_drive_root_rejected_before_move() {
        assert!(valid_drive_root("E:\\").is_some());
        assert!(valid_drive_root("E:/").is_some());
        assert!(valid_drive_root("E:").is_none());
        assert!(valid_drive_root("E:\\sub").is_none());
        assert!(!is_strictly_under_batch(
            r"E:\q\plan-1",
            r"E:\q",
            "plan-1"
        )
        .is_ok());
        assert!(is_strictly_under_batch(
            r"E:\q\plan-1\item-0\foo",
            r"E:\q",
            "plan-1"
        )
        .is_ok());
    }
}