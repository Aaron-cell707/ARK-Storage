// `analyze` command: offline classification + accounting aggregation with no double counting.
use crate::{
    classify::{classify_tree, ClassInfo, Classification},
    drives,
    fastscan::{fast_scan_roots, FastScanOptions, FastScanRootResult},
    registry::{self, InstalledApp, WslRegistration, WslRegistrySnapshot, WslRegistryStatus},
    rules::{self, Action, CompiledRule, OwnerType, Part, Risk},
    tree::{NodeTotals, ScanTree, NODE_DIR, NODE_FILE},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Instant,
};

pub const SCHEMA: &str = "ark-analysis";
pub const SCHEMA_VERSION: u32 = 1;
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const UNACCOUNTED_LABEL: &str = "未统计（系统保留/无权限/卷影副本/NTFS 元数据）";
const MAX_ERROR_SAMPLE: usize = 200;
const MAX_LOCATIONS: usize = 8;

const GENERIC_ASSET_WORDS: [&str; 18] = [
    "data", "app", "apps", "temp", "cache", "files", "file", "user", "users", "windows", "microsoft", "system", "default", "common", "local", "roaming",
    "program", "software",
];
const CJK_GENERIC_WORDS: [&str; 14] = ["系统", "文件", "数据", "缓存", "下载", "文档", "临时", "备份", "程序", "软件", "应用", "工具", "默认", "用户"];

#[derive(Debug, Clone)]
pub struct AnalyzeOptions {
    pub top: usize,
    pub min_suggest_bytes: u64,
    pub file_node_bytes: u64,
    pub max_entries: u64,
    pub out: Option<PathBuf>,
    pub rules_path: Option<PathBuf>,
    pub quiet: bool,
}
impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            top: 50,
            min_suggest_bytes: 50 * 1024 * 1024,
            file_node_bytes: 16 * 1024 * 1024,
            max_entries: 20_000_000,
            out: None,
            rules_path: None,
            quiet: false,
        }
    }
}

#[derive(Debug)]
pub enum AnalyzeError {
    /// Bad arguments or unusable rule file -> CLI exit code 2.
    InvalidArgs(String),
    /// I/O or internal failure -> CLI exit code 1.
    Failed(String),
}

#[derive(Debug, Serialize, Clone)]
pub struct RulesInfo {
    pub builtin_count: usize,
    pub registry_count: usize,
    pub user_count: usize,
    pub warnings: Vec<String>,
}

/// Compiled rule set ready for classifying trees, plus registry apps for asset-name canonicalization.
pub struct PreparedRules {
    pub rules: Vec<CompiledRule>,
    pub info: RulesInfo,
    pub apps: Vec<InstalledApp>,
}

/// In-memory per-root scan data kept when a live scan completes (used by the UI server's tree drilling).
#[derive(Debug, Clone)]
pub struct LiveRoot {
    pub root: String,
    pub tree: ScanTree,
    pub totals: Vec<NodeTotals>,
    pub class: Classification,
}

#[derive(Debug, Serialize)]
pub struct RootReport {
    pub path: String,
    pub volume_serial: Option<u64>,
    pub fs: Option<String>,
    pub total: u64,
    pub free: u64,
    pub used: u64,
    pub scanned_unique_alloc: u64,
    pub scanned_path_logical: u64,
    pub unaccounted: u64,
    pub files: u64,
    pub dirs: u64,
    pub inaccessible_dirs: u64,
    pub skipped_reparse: u64,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct OwnerTypeRow {
    #[serde(rename = "type")]
    pub kind: String,
    pub label_zh: String,
    pub unique_alloc: u64,
    pub path_logical: u64,
    pub files: u64,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
pub struct PartsReport {
    pub body: u64,
    pub data: u64,
    pub cache: u64,
    pub build: u64,
    pub download: u64,
    pub model: u64,
    pub other: u64,
}

#[derive(Debug, Serialize, Clone)]
pub struct LocationRow {
    pub path: String,
    pub part: Part,
    pub unique_alloc: u64,
}

#[derive(Debug, Serialize)]
pub struct AssetRow {
    pub owner: String,
    pub owner_type: OwnerType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub risk_max: Risk,
    pub unique_alloc: u64,
    pub parts: PartsReport,
    pub locations: Vec<LocationRow>,
}

#[derive(Debug, Serialize)]
pub struct DirRow {
    pub path: String,
    pub unique_alloc: u64,
    pub path_logical: u64,
    pub owner: String,
    pub owner_type: OwnerType,
    pub part: Part,
    pub risk: Risk,
}

#[derive(Debug, Serialize)]
pub struct FileRow {
    pub path: String,
    pub unique_alloc: u64,
    pub path_logical: u64,
    pub owner: String,
    pub owner_type: OwnerType,
    pub part: Part,
    pub risk: Risk,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SuggestionRow {
    pub path: String,
    pub owner: String,
    pub owner_type: OwnerType,
    pub part: Part,
    pub risk: Risk,
    pub action: Action,
    pub reason: Option<String>,
    pub estimated_reclaim_bytes: u64,
    pub note: String,
}

/// Workbench guidance category for VHDX / WSL / Docker suggestions (read-only hints; never executed by the app).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkbenchGuidanceKind {
    Wsl,
    Docker,
    Vhdx,
}

/// Structured state of a workbench guidance item:
/// - `WslRegistered`: path belongs to / contains a BasePath registered in HKCU Lxss.
/// - `SuspectedWslOrphan`: WSL-shaped path outside every registered BasePath while registry status is known
///   (`available`, or `absent` meaning the Lxss key does not exist); still only a suspicion, never a confirmed orphan.
/// - `RegistryUnknown`: WSL-shaped path but the registry state is `unreadable` or `unknown`; cannot be called orphaned.
/// - `DockerManaged`: Docker Desktop managed disk/data; never conflated with confirmed orphaned images.
/// - `GenericVhdx`: standalone VHDX with no Docker/WSL match; manual confirmation only.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkbenchGuidanceStatus {
    WslRegistered,
    SuspectedWslOrphan,
    RegistryUnknown,
    DockerManaged,
    GenericVhdx,
}

/// Copyable command hint shown in the UI; ARK-Storage only displays/copies it and never runs it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReadOnlyCommandHint {
    pub label: String,
    pub command: String,
    pub description: String,
}

/// Optional structured guidance carried on the report for VHDX / WSL / Docker suggestions.
/// Keyed by `path` (identical to the matching SuggestionRow.path). Older reports without this field stay valid.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkbenchGuidance {
    pub path: String,
    pub kind: WorkbenchGuidanceKind,
    pub status: WorkbenchGuidanceStatus,
    pub title: String,
    pub message: String,
    pub registry_status: WslRegistryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_base_path: Option<String>,
    #[serde(default)]
    pub commands: Vec<ReadOnlyCommandHint>,
}

#[derive(Debug, Serialize)]
pub struct ErrorRow {
    pub root: String,
    pub path: String,
    pub stage: String,
    pub os_code: Option<i32>,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct AnalysisReport {
    pub schema: &'static str,
    pub schema_version: u32,
    pub engine_version: &'static str,
    pub elapsed_ms: u64,
    pub rules: RulesInfo,
    pub roots: Vec<RootReport>,
    pub owner_types: Vec<OwnerTypeRow>,
    pub assets: Vec<AssetRow>,
    pub top_dirs: Vec<DirRow>,
    pub top_files: Vec<FileRow>,
    pub suggestions: Vec<SuggestionRow>,
    /// Optional structured VHDX / WSL / Docker guidance aligned with `suggestions` (same order, keyed by path).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workbench_guidance: Vec<WorkbenchGuidance>,
    pub errors_sample: Vec<ErrorRow>,
    pub notes: Vec<&'static str>,
    #[serde(skip)]
    pub exit_code: i32,
}

impl AnalysisReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Total unique allocation over all non-unaccounted owner types (used by tests / callers to verify the invariant).
pub fn owner_types_sum(rows: &[OwnerTypeRow]) -> u64 {
    rows.iter().filter(|r| r.kind != "unaccounted").map(|r| r.unique_alloc).sum()
}

fn pidx(p: Part) -> usize {
    match p {
        Part::Body => 0,
        Part::Data => 1,
        Part::Cache => 2,
        Part::Build => 3,
        Part::Download => 4,
        Part::Model => 5,
        Part::Other => 6,
    }
}

fn oidx(t: OwnerType) -> usize {
    OwnerType::ALL.iter().position(|&x| x == t).unwrap_or(8)
}

/// Normalized asset key: lowercase, version/arch suffixes stripped, punctuation and whitespace removed.
pub fn asset_key(owner: &str) -> String {
    let n = registry::normalize_owner_name(owner).to_lowercase();
    n.chars().filter(|c| c.is_alphanumeric()).collect()
}

/// True when the two normalized keys should be treated as the same asset for registry-name merging:
/// equal, or one contains the other. ASCII keys need >= 4 chars; keys containing CJK ideographs may be
/// as short as 2 chars (e.g. "夸克" merges into "夸克网盘"); generic words are excluded in both cases.
pub fn keys_contain(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (short, long) = if a.chars().count() <= b.chars().count() { (a, b) } else { (b, a) };
    let has_cjk = short.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c));
    let min_len = if has_cjk { 2 } else { 4 };
    if short.chars().count() < min_len {
        return false;
    }
    if GENERIC_ASSET_WORDS.contains(&short) {
        return false;
    }
    if CJK_GENERIC_WORDS.contains(&short) {
        return false;
    }
    long.contains(short)
}

#[derive(Default)]
struct OwnerTotals {
    unique_alloc: u64,
    path_logical: u64,
    files: u64,
}

struct LocAcc {
    path: String,
    part: Part,
    unique_alloc: u64,
}

struct AssetAcc {
    owner: String,
    owner_type: OwnerType,
    group: Option<String>,
    risk_max: Risk,
    unique_alloc: u64,
    parts: [u64; 7],
    locations: Vec<LocAcc>,
}

impl AssetAcc {
    fn new(ci: &ClassInfo) -> Self {
        Self { owner: ci.owner.clone(), owner_type: ci.owner_type, group: ci.group.clone(), risk_max: ci.risk, unique_alloc: 0, parts: [0; 7], locations: Vec::new() }
    }
}

fn triggers(ci: &ClassInfo) -> bool {
    matches!(ci.risk, Risk::Low | Risk::Review) && !matches!(ci.action, Action::None | Action::Uninstall)
}

fn note_for(a: Action) -> String {
    match a {
        Action::DeleteContents => "仅清理该目录内的内容，保留目录本身",
        Action::DeleteDir => "删除整个目录，可由对应工具重新生成",
        Action::DeleteFile => "删除单个文件（移入隔离区，可还原）",
        Action::ReviewManually => "请人工核对确认后再处理",
        Action::EmptyRecycleBin => "通过系统回收站的“清空回收站”操作完成",
        Action::SystemTool => "需由你手动使用 Windows 自带工具或命令处理，本软件不执行",
        Action::Uninstall => "请使用系统卸载功能或对应游戏平台卸载",
        Action::None => "",
    }
    .to_string()
}

fn is_drive_root_path(p: &str) -> bool {
    let b = p.as_bytes();
    p.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

fn parts_report(p: [u64; 7]) -> PartsReport {
    PartsReport { body: p[0], data: p[1], cache: p[2], build: p[3], download: p[4], model: p[5], other: p[6] }
}

const NOTES: [&str; 7] = [
    "本工具为纯只读分析，不删除、不移动、不修改任何文件；estimated_reclaim_bytes 仅为预估可释放空间，不承诺实际释放量。",
    "同一卷内硬链接按 FILE_ID 去重统计唯一分配（scanned_unique_alloc）；不同卷之间不合并去重。",
    "owner_types 与 assets（含 parts）按每个节点自身增量归属到其分类，无子树重复计数；非 unaccounted 的 owner_types unique_alloc 之和精确等于所有 roots.scanned_unique_alloc 之和。",
    "top_files 仅包含分配大小 >= --file-node-mb 的独立文件节点；更小的文件聚合计入其所在目录节点的 own_* 增量，不单独列出。",
    "unaccounted = 卷已用空间 − 扫描到的唯一分配，主要来自无权限目录、系统保留文件（如 pagefile.sys/hiberfil.sys）、卷影副本、NTFS 元数据与元文件；不代表可清理空间。",
    "快速扫描模式下目录记录可能轻微滞后：大量小文件聚合到其所在目录节点，目录路径仅用于定位。",
    "locations / top_dirs / suggestions 使用子树汇总（按卷内唯一分配）；同一资产的子树可能包含其它已分类内容，仅供定位参考。",
];

/// Loads builtin + optional user rules and the read-only registry rules into one compiled rule set.
pub fn prepare_rules(rules_path: Option<&Path>) -> Result<PreparedRules, String> {
    let user_path: Option<PathBuf> = match rules_path {
        Some(p) => Some(p.to_path_buf()),
        None => {
            let candidate = rules::default_user_rules_path();
            if candidate.is_file() {
                Some(candidate)
            } else {
                None
            }
        }
    };
    let set = rules::load_rule_set(user_path.as_deref())?;
    let (apps, registry_warnings) = registry::scan_installed_apps();
    let defs = registry::registry_rule_defs(&apps);
    let (all_rules, registry_count, mut warnings) = rules::combine_with_registry(&set, &defs);
    warnings.extend(registry_warnings);
    let info = RulesInfo { builtin_count: set.builtin_count, registry_count, user_count: set.user_count, warnings };
    Ok(PreparedRules { rules: all_rules, info, apps })
}

fn command_hint(label: &str, command: &str, description: &str) -> ReadOnlyCommandHint {
    ReadOnlyCommandHint { label: label.to_string(), command: command.to_string(), description: description.to_string() }
}

fn looks_docker_managed_path(path: &str) -> bool {
    let comps = registry::windows_path_components(path).unwrap_or_default();
    if comps.iter().any(|c| c == "docker" || c == ".docker") {
        return true;
    }
    match comps.last() {
        Some(last) => last == "docker_data.vhdx" || last == "docker-desktop.vhdx" || last.starts_with("docker_data."),
        None => false,
    }
}

fn looks_wsl_path(path: &str) -> bool {
    let comps = registry::windows_path_components(path).unwrap_or_default();
    if comps.iter().any(|c| c == "wsl" || c == "_wsl-backup" || c.starts_with("_wsl-backup")) {
        return true;
    }
    comps.windows(2).any(|w| w[0] == "packages" && w[1].starts_with("canonicalgrouplimited"))
}

/// Most specific registered BasePath that equals or contains `path`.
fn deepest_registered_base<'a>(path: &str, registrations: &'a [WslRegistration]) -> Option<&'a WslRegistration> {
    let mut best: Option<(&WslRegistration, (usize, String))> = None;
    for reg in registrations {
        if !registry::windows_path_within_or_equal(path, &reg.base_path) {
            continue;
        }
        let Some(comps) = registry::windows_path_components(&reg.base_path) else { continue };
        let key = (comps.len(), comps.join("\\"));
        if best.as_ref().map_or(true, |(_, bk)| key > *bk) {
            best = Some((reg, key));
        }
    }
    best.map(|(reg, _)| reg)
}

/// Registered BasePath that lies inside `path` (i.e. the suggested directory contains an active distro).
fn registered_base_inside<'a>(path: &str, registrations: &'a [WslRegistration]) -> Option<&'a WslRegistration> {
    let mut best: Option<(&WslRegistration, String)> = None;
    for reg in registrations {
        if !registry::windows_path_within_or_equal(&reg.base_path, path) {
            continue;
        }
        let Some(comps) = registry::windows_path_components(&reg.base_path) else { continue };
        let key = comps.join("\\");
        if best.as_ref().map_or(true, |(_, bk)| key < *bk) {
            best = Some((reg, key));
        }
    }
    best.map(|(reg, _)| reg)
}

/// Produces structured read-only guidance for a VHDX / WSL / Docker related suggestion.
/// Pure and deterministic: `wsl` is injected, so tests never touch the real registry and no external command is run.
/// Returns None for unrelated suggestions. Existing manual classifications are never changed here.
pub fn workbench_guidance_for(path: &str, owner: &str, group: Option<&str>, wsl: &WslRegistrySnapshot) -> Option<WorkbenchGuidance> {
    let owner_lower = owner.to_lowercase();
    let group_lower = group.map(|g| g.to_lowercase());
    let is_vhdx = path.to_lowercase().ends_with(".vhdx");
    let docker_class = group_lower.as_deref() == Some("docker") || owner_lower == "docker";
    let wsl_class = group_lower.as_deref() == Some("wsl") || owner_lower.contains("wsl");

    // Docker first: Docker Desktop disk images are managed data, never "confirmed orphaned images",
    // even when the WSL registry has no matching entry or is unknown.
    if docker_class || (is_vhdx && looks_docker_managed_path(path)) {
        return Some(WorkbenchGuidance {
            path: path.to_string(),
            kind: WorkbenchGuidanceKind::Docker,
            status: WorkbenchGuidanceStatus::DockerManaged,
            title: "Docker 托管磁盘".to_string(),
            message: "Docker Desktop 管理的虚拟磁盘/数据目录，请优先通过 Docker 命令回收空间，勿将其当作已确认的孤立镜像直接删除。".to_string(),
            registry_status: wsl.status,
            matched_base_path: None,
            commands: vec![
                command_hint("查看 Docker 空间占用", "docker system df", "只读查看镜像、容器、卷和构建缓存占用。"),
                command_hint("清理未使用 Docker 数据", "docker system prune", "确认不需要相关容器、镜像或缓存后再手动执行；本软件不会执行。"),
            ],
        });
    }

    if wsl_class || (is_vhdx && looks_wsl_path(path)) {
        let wsl_commands = || {
            vec![
                command_hint("查看已登记发行版", "wsl -l -v", "核对当前 WSL 发行版名称与运行状态。"),
                command_hint("关闭 WSL", "wsl --shutdown", "准备手动检查或处理虚拟磁盘前先手动关闭 WSL；本软件不会执行。"),
            ]
        };
        if let Some(reg) = deepest_registered_base(path, &wsl.registrations) {
            return Some(WorkbenchGuidance {
                path: path.to_string(),
                kind: WorkbenchGuidanceKind::Wsl,
                status: WorkbenchGuidanceStatus::WslRegistered,
                title: "WSL 已登记发行版".to_string(),
                message: format!(
                    "该路径位于当前 WSL 注册表 BasePath 登记目录（{}）中，属于使用中的发行版数据；请通过 wsl 命令管理，勿直接删除。",
                    reg.base_path
                ),
                registry_status: wsl.status,
                matched_base_path: Some(reg.base_path.clone()),
                commands: wsl_commands(),
            });
        }
        if let Some(reg) = registered_base_inside(path, &wsl.registrations) {
            return Some(WorkbenchGuidance {
                path: path.to_string(),
                kind: WorkbenchGuidanceKind::Wsl,
                status: WorkbenchGuidanceStatus::WslRegistered,
                title: "WSL 已登记发行版".to_string(),
                message: format!(
                    "该目录包含当前 WSL 注册表 BasePath 登记的发行版目录（{}），请通过 wsl 命令管理，勿整体删除。",
                    reg.base_path
                ),
                registry_status: wsl.status,
                matched_base_path: Some(reg.base_path.clone()),
                commands: wsl_commands(),
            });
        }
        return Some(match wsl.status {
            WslRegistryStatus::Available | WslRegistryStatus::Absent => WorkbenchGuidance {
                path: path.to_string(),
                kind: WorkbenchGuidanceKind::Wsl,
                status: WorkbenchGuidanceStatus::SuspectedWslOrphan,
                title: "疑似孤立旧备份".to_string(),
                message: "疑似孤立旧备份（未在当前 WSL 注册表挂载目录中），核对时间戳后可点击「打开位置」手动删除".to_string(),
                registry_status: wsl.status,
                matched_base_path: None,
                commands: vec![command_hint("核对已登记发行版", "wsl -l -v", "旧备份处理前先确认没有发行版仍指向它；本软件不会执行。")],
            },
            WslRegistryStatus::Unreadable | WslRegistryStatus::Unknown => WorkbenchGuidance {
                path: path.to_string(),
                kind: WorkbenchGuidanceKind::Wsl,
                status: WorkbenchGuidanceStatus::RegistryUnknown,
                title: "WSL 注册状态未知".to_string(),
                message: "无法确认当前 WSL 注册表登记信息（注册表状态未知或不可读），不能判定为孤立旧备份；请先核对后再处理。".to_string(),
                registry_status: wsl.status,
                matched_base_path: None,
                commands: vec![command_hint("核对已登记发行版", "wsl -l -v", "先手动确认该路径是否仍被某个 WSL 发行版使用。")],
            },
        });
    }

    if is_vhdx {
        return Some(WorkbenchGuidance {
            path: path.to_string(),
            kind: WorkbenchGuidanceKind::Vhdx,
            status: WorkbenchGuidanceStatus::GenericVhdx,
            title: "虚拟磁盘镜像".to_string(),
            message: "独立 VHDX 虚拟磁盘镜像，未匹配 WSL 注册目录或 Docker 托管路径；请先确认所属虚拟机/工具及挂载状态后再人工处理。".to_string(),
            registry_status: wsl.status,
            matched_base_path: None,
            commands: Vec::new(),
        });
    }
    None
}

/// Builds the analysis report from finished scan results. When `keep_live` is true, per-root ScanTree,
/// subtree totals and classifications are returned too (used by the local UI server for tree drilling).
pub fn build_report(
    results: Vec<FastScanRootResult>,
    prepared: &PreparedRules,
    top: usize,
    min_suggest_bytes: u64,
    file_node_bytes: u64,
    elapsed_ms: u64,
    keep_live: bool,
) -> (AnalysisReport, Vec<LiveRoot>) {
    let wsl_registry = registry::read_wsl_registrations();
    build_report_with_wsl_snapshot(results, prepared, top, min_suggest_bytes, file_node_bytes, elapsed_ms, keep_live, &wsl_registry)
}

/// Same as `build_report` with an injected WSL registration snapshot (used by deterministic unit tests).
pub fn build_report_with_wsl_snapshot(
    results: Vec<FastScanRootResult>,
    prepared: &PreparedRules,
    top: usize,
    min_suggest_bytes: u64,
    file_node_bytes: u64,
    elapsed_ms: u64,
    keep_live: bool,
    wsl_registry: &WslRegistrySnapshot,
) -> (AnalysisReport, Vec<LiveRoot>) {
    let mut live: Vec<LiveRoot> = Vec::new();
    let all_rules = &prepared.rules;
    let apps = &prepared.apps;
    let rules_info = prepared.info.clone();
    let mut root_reports: Vec<RootReport> = Vec::with_capacity(results.len());
    let mut owner_totals: [OwnerTotals; 9] = Default::default();
    let mut assets: HashMap<(usize, String), AssetAcc> = HashMap::new();
    let mut top_dirs: Vec<DirRow> = Vec::new();
    let mut top_files: Vec<FileRow> = Vec::new();
    let mut suggestions: Vec<SuggestionRow> = Vec::new();
    let mut guidance_by_path: HashMap<String, WorkbenchGuidance> = HashMap::new();
    let mut errors_sample: Vec<ErrorRow> = Vec::new();
    let mut unaccounted_total = 0u64;
    let mut any_failed = false;
    let mut any_partial = false;
    let mut any_cancelled = false;

    for r in results {
        let rollup = r.tree.rollup();
        let n = r.tree.nodes.len();
        let cls: Classification = classify_tree(&r.tree, all_rules);

        // ---- (1) Own-increment accounting per node i -> class[i]. No subtree totals here. ----
        let mut class_inc: Vec<(u64, u64, u64)> = vec![(0, 0, 0); cls.classes.len()];
        for i in 0..n {
            let node = &r.tree.nodes[i];
            let cid = cls.node_class[i] as usize;
            let inc = &mut class_inc[cid];
            inc.0 = inc.0.saturating_add(node.own_alloc_unique);
            inc.1 = inc.1.saturating_add(node.own_logical);
            inc.2 = inc.2.saturating_add(node.own_files as u64);
            let o = oidx(cls.classes[cid].owner_type);
            owner_totals[o].unique_alloc = owner_totals[o].unique_alloc.saturating_add(node.own_alloc_unique);
            owner_totals[o].path_logical = owner_totals[o].path_logical.saturating_add(node.own_logical);
            owner_totals[o].files = owner_totals[o].files.saturating_add(node.own_files as u64);
        }

        let class_keys: Vec<(OwnerType, String)> = cls.classes.iter().map(|c| (c.owner_type, asset_key(&c.owner))).collect();
        for (cid, ci) in cls.classes.iter().enumerate() {
            let (ua, _pl, _f) = class_inc[cid];
            if ua == 0 {
                continue;
            }
            let key = (oidx(ci.owner_type), class_keys[cid].1.clone());
            let e = assets.entry(key).or_insert_with(|| AssetAcc::new(ci));
            e.unique_alloc = e.unique_alloc.saturating_add(ua);
            e.parts[pidx(ci.part)] = e.parts[pidx(ci.part)].saturating_add(ua);
            if ci.risk > e.risk_max {
                e.risk_max = ci.risk;
            }
            if e.group.is_none() {
                e.group = ci.group.clone();
            }
        }

        // ---- (2) Asset locations: contiguous roots of an asset region using subtree totals. ----
        for i in 1..n {
            let node = &r.tree.nodes[i];
            let alloc = rollup[i].alloc_unique;
            if alloc == 0 {
                continue;
            }
            let cid = cls.node_class[i] as usize;
            let pcid = cls.node_class[node.parent as usize] as usize;
            if pcid == cid {
                continue;
            }
            if class_keys[pcid] == class_keys[cid] {
                continue;
            }
            let ci = &cls.classes[cid];
            let key = (oidx(ci.owner_type), class_keys[cid].1.clone());
            if let Some(a) = assets.get_mut(&key) {
                a.locations.push(LocAcc { path: r.tree.full_path(i), part: ci.part, unique_alloc: alloc });
            }
        }

        // ---- (3) top_dirs (subtree totals, excluding the synthetic root node). ----
        let mut dir_idx: Vec<usize> = (1..n).filter(|&i| r.tree.nodes[i].kind == NODE_DIR && rollup[i].alloc_unique > 0).collect();
        dir_idx.sort_by(|&a, &b| rollup[b].alloc_unique.cmp(&rollup[a].alloc_unique).then(a.cmp(&b)));
        for &i in dir_idx.iter().take(top) {
            let ci = &cls.classes[cls.node_class[i] as usize];
            top_dirs.push(DirRow {
                path: r.tree.full_path(i),
                unique_alloc: rollup[i].alloc_unique,
                path_logical: rollup[i].logical,
                owner: ci.owner.clone(),
                owner_type: ci.owner_type,
                part: ci.part,
                risk: ci.risk,
            });
        }

        // ---- (4) top_files: standalone NODE_FILE nodes with allocation >= file_node_bytes. ----
        let mut file_idx: Vec<usize> = (1..n)
            .filter(|&i| {
                let nd = &r.tree.nodes[i];
                nd.kind == NODE_FILE && nd.own_alloc_unique > 0 && nd.own_alloc_unique >= file_node_bytes
            })
            .collect();
        file_idx.sort_by(|&a, &b| r.tree.nodes[b].own_alloc_unique.cmp(&r.tree.nodes[a].own_alloc_unique).then(a.cmp(&b)));
        for &i in file_idx.iter().take(top) {
            let nd = &r.tree.nodes[i];
            let ci = &cls.classes[cls.node_class[i] as usize];
            top_files.push(FileRow {
                path: r.tree.full_path(i),
                unique_alloc: nd.own_alloc_unique,
                path_logical: nd.own_logical,
                owner: ci.owner.clone(),
                owner_type: ci.owner_type,
                part: ci.part,
                risk: ci.risk,
            });
        }

        // ---- (5) suggestions: direct triggers only; any ancestor that already triggers a suggestion
        // (low or review, regardless of threshold) blocks all descendant suggestions. ----
        let mut blocked: Vec<bool> = vec![false; n];
        for i in 1..n {
            let node = &r.tree.nodes[i];
            let p = node.parent as usize;
            let cid = cls.node_class[i] as usize;
            let pcid = cls.node_class[p] as usize;
            let ci = &cls.classes[cid];
            let ancestor_blocked = blocked[p];
            let direct = triggers(ci) && cid != pcid;
            blocked[i] = ancestor_blocked || direct;
            if direct && !ancestor_blocked {
                let est = rollup[i].alloc_unique;
                if est >= min_suggest_bytes {
                    let path = r.tree.full_path(i);
                    if let Some(guidance) = workbench_guidance_for(&path, &ci.owner, ci.group.as_deref(), wsl_registry) {
                        guidance_by_path.insert(guidance.path.clone(), guidance);
                    }
                    suggestions.push(SuggestionRow {
                        path,
                        owner: ci.owner.clone(),
                        owner_type: ci.owner_type,
                        part: ci.part,
                        risk: ci.risk,
                        action: ci.action,
                        reason: ci.reason.clone(),
                        estimated_reclaim_bytes: est,
                        note: note_for(ci.action),
                    });
                }
            }
        }

        // ---- (6) errors sample ----
        for issue in &r.error_samples {
            if errors_sample.len() >= MAX_ERROR_SAMPLE {
                break;
            }
            errors_sample.push(ErrorRow { root: r.root.clone(), path: issue.path.clone(), stage: issue.stage.clone(), os_code: issue.os_code, message: issue.message.clone() });
        }

        // ---- (7) root report ----
        let (total, free) = drives::volume_space(Path::new(&r.root)).unwrap_or((0, 0));
        let used = total.saturating_sub(free);
        let (fs_name, serial_hint) = drives::volume_fs_and_serial(&r.root);
        let status = if r.fatal_error.is_some() {
            any_failed = true;
            "failed"
        } else if r.cancelled {
            any_cancelled = true;
            "cancelled"
        } else if r.limited || r.inaccessible_dirs > 0 || r.error_count > 0 {
            any_partial = true;
            "partial"
        } else {
            "complete"
        };
        let unaccounted = if r.fatal_error.is_some() || r.cancelled {
            0
        } else if is_drive_root_path(&r.root) {
            r.unaccounted_bytes.unwrap_or_else(|| used.saturating_sub(r.alloc_unique))
        } else {
            0
        };
        unaccounted_total = unaccounted_total.saturating_add(unaccounted);
        root_reports.push(RootReport {
            path: r.root.clone(),
            volume_serial: r.volume_serial.or(serial_hint.map(|s| s as u64)),
            fs: fs_name,
            total,
            free,
            used,
            scanned_unique_alloc: r.alloc_unique,
            scanned_path_logical: r.path_logical,
            unaccounted,
            files: r.file_paths,
            dirs: rollup[0].dirs.saturating_sub(1),
            inaccessible_dirs: r.inaccessible_dirs,
            skipped_reparse: r.skipped_reparse,
            status: status.to_string(),
        });
        if keep_live {
            let root_name = r.root.clone();
            live.push(LiveRoot { root: root_name, tree: r.tree, totals: rollup, class: cls });
        }
    }

    // ---- owner_types rows (fixed order + unaccounted pseudo row) ----
    let mut owner_rows: Vec<OwnerTypeRow> = Vec::with_capacity(10);
    for t in OwnerType::ALL {
        let o = &owner_totals[oidx(t)];
        owner_rows.push(OwnerTypeRow { kind: t.key().to_string(), label_zh: t.label_zh().to_string(), unique_alloc: o.unique_alloc, path_logical: o.path_logical, files: o.files });
    }
    owner_rows.push(OwnerTypeRow { kind: "unaccounted".to_string(), label_zh: UNACCOUNTED_LABEL.to_string(), unique_alloc: unaccounted_total, path_logical: 0, files: 0 });

    // ---- assets: registry-name merging then sort/truncate ----
    let mut asset_rows = finalize_assets(assets, apps, top);

    top_dirs.sort_by(|a, b| b.unique_alloc.cmp(&a.unique_alloc).then_with(|| a.path.cmp(&b.path)));
    top_dirs.truncate(top);
    top_files.sort_by(|a, b| b.unique_alloc.cmp(&a.unique_alloc).then_with(|| a.path.cmp(&b.path)));
    top_files.truncate(top);
    suggestions.sort_by(|a, b| {
        let ra = if a.risk == Risk::Low { 0u8 } else { 1u8 };
        let rb = if b.risk == Risk::Low { 0u8 } else { 1u8 };
        ra.cmp(&rb).then_with(|| b.estimated_reclaim_bytes.cmp(&a.estimated_reclaim_bytes)).then_with(|| a.path.cmp(&b.path))
    });
    let workbench_guidance: Vec<WorkbenchGuidance> = suggestions.iter().filter_map(|s| guidance_by_path.remove(&s.path)).collect();
    asset_rows.truncate(top);

    let exit_code = if any_failed {
        1
    } else if any_cancelled {
        4
    } else if any_partial {
        3
    } else {
        0
    };

    (
        AnalysisReport {
            schema: SCHEMA,
            schema_version: SCHEMA_VERSION,
            engine_version: ENGINE_VERSION,
            elapsed_ms,
            rules: rules_info,
            roots: root_reports,
            owner_types: owner_rows,
            assets: asset_rows,
            top_dirs,
            top_files,
            suggestions,
            workbench_guidance,
            errors_sample,
            notes: NOTES.to_vec(),
            exit_code,
        },
        live,
    )
}

/// Runs the full read-only analyze pipeline. Writes nothing to disk (the caller writes `--out`).
pub fn run_analyze(roots: &[PathBuf], opts: &AnalyzeOptions, cancel: &AtomicBool) -> Result<AnalysisReport, AnalyzeError> {
    let start = Instant::now();
    if roots.is_empty() {
        return Err(AnalyzeError::InvalidArgs("analyze 至少需要一个根路径".to_string()));
    }
    if opts.top == 0 {
        return Err(AnalyzeError::InvalidArgs("--top 必须 >= 1".to_string()));
    }
    if let Some(out) = &opts.out {
        if out.exists() {
            return Err(AnalyzeError::InvalidArgs(format!("输出文件已存在，拒绝覆盖: {}", out.display())));
        }
    }
    let prepared = prepare_rules(opts.rules_path.as_deref()).map_err(AnalyzeError::InvalidArgs)?;
    let scan_opts = FastScanOptions { file_node_bytes: opts.file_node_bytes, max_entries: opts.max_entries, ..FastScanOptions::default() };
    let quiet = opts.quiet;
    let progress = |pairs: &[(&str, u64)], total: u64| {
        if quiet {
            return;
        }
        let mut line = format!("analyze progress: entries={total}");
        for (root, count) in pairs {
            line.push_str(&format!(" | {root}={count}"));
        }
        eprintln!("{line}");
    };
    let results = fast_scan_roots(roots, scan_opts, cancel, &progress).map_err(AnalyzeError::InvalidArgs)?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    let (report, _live) = build_report(results, &prepared, opts.top, opts.min_suggest_bytes, opts.file_node_bytes, elapsed_ms, false);
    Ok(report)
}

fn finalize_assets(mut assets: HashMap<(usize, String), AssetAcc>, apps: &[InstalledApp], top: usize) -> Vec<AssetRow> {
    // Registry canonical names: (owner_type index, normalized key, standard display name).
    let mut reg: Vec<(usize, String, String)> = Vec::new();
    for app in apps {
        let t = if app.is_game { OwnerType::Game } else { OwnerType::Software };
        let k = asset_key(&app.owner);
        if k.is_empty() {
            continue;
        }
        if reg.iter().any(|(rt, rk, _)| *rt == oidx(t) && *rk == k) {
            continue;
        }
        reg.push((oidx(t), k, app.owner.clone()));
    }
    let mut keys: Vec<(usize, String)> = assets.keys().cloned().collect();
    keys.sort();
    let mut out_map: HashMap<(usize, String), AssetAcc> = HashMap::new();
    for key in keys {
        let Some(mut acc) = assets.remove(&key) else { continue };
        let exact = reg.iter().any(|(rt, rk, _)| *rt == key.0 && *rk == key.1);
        let mut target_key = key.clone();
        if !exact {
            if let Some(b) = reg.iter().filter(|e| e.0 == key.0 && keys_contain(&key.1, &e.1)).max_by_key(|e| e.1.chars().count()) {
                target_key = (b.0, b.1.clone());
                acc.owner = b.2.clone();
            }
        }
        match out_map.entry(target_key) {
            std::collections::hash_map::Entry::Occupied(mut e) => {
                let t = e.get_mut();
                t.unique_alloc = t.unique_alloc.saturating_add(acc.unique_alloc);
                for j in 0..7 {
                    t.parts[j] = t.parts[j].saturating_add(acc.parts[j]);
                }
                if acc.risk_max > t.risk_max {
                    t.risk_max = acc.risk_max;
                }
                if t.group.is_none() {
                    t.group = acc.group;
                }
                t.locations.extend(acc.locations);
            }
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(acc);
            }
        }
    }

    let mut rows: Vec<AssetRow> = out_map
        .into_values()
        .map(|mut a| {
            a.locations.sort_by(|x, y| y.unique_alloc.cmp(&x.unique_alloc).then_with(|| x.path.cmp(&y.path)));
            a.locations.truncate(MAX_LOCATIONS);
            AssetRow {
                owner: a.owner,
                owner_type: a.owner_type,
                group: a.group,
                risk_max: a.risk_max,
                unique_alloc: a.unique_alloc,
                parts: parts_report(a.parts),
                locations: a.locations.into_iter().map(|l| LocationRow { path: l.path, part: l.part, unique_alloc: l.unique_alloc }).collect(),
            }
        })
        .collect();
    rows.sort_by(|x, y| y.unique_alloc.cmp(&x.unique_alloc).then_with(|| x.owner.cmp(&y.owner)));
    rows.truncate(top);
    rows
}

/// Writes the report JSON to a new file (`create_new`; never overwrites). Returns an error message on failure.
pub fn write_report_file(path: &Path, json: &str) -> Result<(), String> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path).map_err(|e| format!("无法创建输出文件 {}: {e}", path.display()))?;
    f.write_all(json.as_bytes()).and_then(|_| f.write_all(b"\n")).map_err(|e| format!("写入输出文件失败 {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_key_normalization_and_containment() {
        assert_eq!(asset_key("Google Chrome"), "googlechrome");
        assert_eq!(asset_key("Visual Studio Code"), "visualstudiocode");
        assert_eq!(asset_key("Python 3.12.1 (64-bit)"), "python");
        assert_eq!(asset_key("Steam 着色器缓存"), "steam着色器缓存");
        assert_eq!(asset_key("D:\\BaiduNetdiskDownload"), "dbaidunetdiskdownload");
        assert_eq!(asset_key("Conda 环境 myenv"), "conda环境myenv");

        assert!(keys_contain("googlechrome", "googlechrome"));
        assert!(keys_contain("steam着色器缓存", "steam"));
        assert!(keys_contain("jetbrains", "jetbrains toolbox"));
        // Generic words and short names never merge.
        assert!(!keys_contain("data", "mydataapp"));
        assert!(!keys_contain("git", "githubdesktop"));
        assert!(!keys_contain("steam", "goggalaxy"));
        assert!(!keys_contain("visualstudiocode", "chrome"));
        // CJK keys may be as short as 2 chars: "夸克" merges into "夸克网盘"; CJK generic words never merge.
        assert!(keys_contain("夸克", "夸克网盘"));
        assert!(keys_contain("夸克网盘", "夸克"));
        assert!(!keys_contain("夸克网盘", "百度网盘"));
        assert!(!keys_contain("下载", "下载备份"));
        assert!(!keys_contain("数据", "数据恢复工具"));
        assert!(!keys_contain("qq", "qq音乐"), "ASCII keys still require >= 4 chars");
        // "Ollama version" normalizes to the same asset key as "Ollama".
        assert_eq!(asset_key("Ollama version"), "ollama");
        assert_eq!(asset_key("夸克"), "夸克");
    }

    #[test]
    fn suggestions_do_not_repeat_inside_node_modules() {
        let base = std::env::temp_dir().join(format!("ark-storage-mb1-suggest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let proj = base.join("proj");
        std::fs::create_dir_all(proj.join("node_modules").join("pkg").join("dist")).expect("create fixture dirs");
        std::fs::write(proj.join("package.json"), b"{}").expect("write package.json");
        std::fs::write(proj.join("node_modules").join("pkg").join("dist").join("index.js"), b"0123456789abcdef").expect("write dist file");
        let cancel = AtomicBool::new(false);
        let progress = |_: &[(&str, u64)], _: u64| {};
        let results = fast_scan_roots(&[base.clone()], FastScanOptions { file_node_bytes: 0, max_entries: 10_000, ..Default::default() }, &cancel, &progress).expect("scan temp fixture");
        let prepared = prepare_rules(None).expect("rules");
        let (report, _) = build_report(results, &prepared, 50, 0, 0, 0, false);
        let _ = std::fs::remove_dir_all(&base);
        let nm = report
            .suggestions
            .iter()
            .find(|s| s.path.to_lowercase().ends_with("\\node_modules"))
            .unwrap_or_else(|| panic!("node_modules suggestion missing: {:?}", report.suggestions.iter().map(|s| s.path.clone()).collect::<Vec<_>>()));
        assert_eq!(nm.owner, "proj");
        assert_eq!(nm.action, Action::DeleteDir);
        assert_eq!(nm.risk, Risk::Low);
        for s in &report.suggestions {
            let lower = s.path.to_lowercase();
            assert!(!lower.contains("\\node_modules\\"), "descendant inside node_modules must not get its own suggestion: {} ({:?})", s.path, s.action);
        }
    }

    fn app(owner: &str, is_game: bool) -> InstalledApp {
        InstalledApp { display_name: owner.to_string(), owner: owner.to_string(), install_location: r"D:\Apps\X".to_string(), publisher: None, is_game, source: "HKLM".to_string() }
    }

    #[test]
    fn registry_merge_redirects_cache_assets_to_standard_name() {
        let mk = |owner: &str, ot: OwnerType, part: Part, alloc: u64, group: Option<&str>| {
            let ci = ClassInfo { owner_type: ot, owner: owner.to_string(), part, risk: Risk::Low, action: Action::DeleteContents, reason: None, group: group.map(|s| s.to_string()) };
            let mut a = AssetAcc::new(&ci);
            a.unique_alloc = alloc;
            a.parts[pidx(part)] = alloc;
            a
        };
        let mut map: HashMap<(usize, String), AssetAcc> = HashMap::new();
        map.insert((oidx(OwnerType::Software), asset_key("Google Chrome")), mk("Google Chrome", OwnerType::Software, Part::Cache, 100, Some("Google Chrome")));
        map.insert((oidx(OwnerType::Software), asset_key("Steam 着色器缓存")), mk("Steam 着色器缓存", OwnerType::Software, Part::Cache, 40, Some("Steam")));
        map.insert((oidx(OwnerType::Software), asset_key("Steam")), mk("Steam", OwnerType::Software, Part::Body, 60, None));
        map.insert((oidx(OwnerType::Software), asset_key("UnknownTool")), mk("UnknownTool", OwnerType::Software, Part::Data, 10, None));
        let apps = vec![app("Google Chrome", false), app("Steam", false)];
        let rows = finalize_assets(map, &apps, 50);
        let by = |name: &str| rows.iter().find(|r| r.owner == name).unwrap_or_else(|| panic!("missing asset {name}"));
        assert_eq!(by("Google Chrome").unique_alloc, 100);
        assert_eq!(by("Google Chrome").parts.cache, 100);
        assert_eq!(by("Steam").unique_alloc, 100, "Steam shader cache merges into registry Steam");
        assert_eq!(by("Steam").parts.cache, 40);
        assert_eq!(by("Steam").parts.body, 60);
        assert!(!rows.iter().any(|r| r.owner == "Steam 着色器缓存"), "contained cache asset must be merged away");
        assert_eq!(by("UnknownTool").unique_alloc, 10, "unrelated asset stays separate");
        assert_eq!(rows.len(), 3);
        // Sorted by unique_alloc desc.
        assert_eq!(rows[0].owner, "Google Chrome");
    }

    fn mock_wsl(status: WslRegistryStatus, pairs: &[(&str, &str)]) -> WslRegistrySnapshot {
        WslRegistrySnapshot {
            status,
            registrations: pairs.iter().map(|(d, b)| WslRegistration { distro: d.to_string(), base_path: b.to_string() }).collect(),
        }
    }

    #[test]
    fn guidance_distinguishes_registered_wsl_from_suspected_old_backup() {
        let wsl = mock_wsl(WslRegistryStatus::Available, &[("Ubuntu", r"\\?\D:\WSL\Ubuntu")]);
        // Registered BasePath: extended prefix, case and separators must not break the match.
        let g = workbench_guidance_for(r"\\?\d:/wsl/UBUNTU/ext4.vhdx", "WSL 虚拟环境", Some("WSL"), &wsl).expect("wsl guidance");
        assert_eq!(g.kind, WorkbenchGuidanceKind::Wsl);
        assert_eq!(g.status, WorkbenchGuidanceStatus::WslRegistered);
        assert_eq!(g.registry_status, WslRegistryStatus::Available);
        assert_eq!(g.matched_base_path.as_deref(), Some(r"\\?\D:\WSL\Ubuntu"));
        assert!(g.message.contains("BasePath") && g.message.contains("勿直接删除"), "message={}", g.message);
        assert!(g.commands.iter().any(|c| c.command == "wsl --shutdown"));
        let _ = g.title;

        // Suggestion on the registered distro directory itself and on a parent directory containing it.
        let dir = workbench_guidance_for(r"D:\WSL\Ubuntu", "WSL 虚拟环境", Some("WSL"), &wsl).expect("dir guidance");
        assert_eq!(dir.status, WorkbenchGuidanceStatus::WslRegistered);
        let parent = workbench_guidance_for(r"D:\WSL", "WSL 虚拟环境", Some("WSL"), &wsl).expect("parent guidance");
        assert_eq!(parent.status, WorkbenchGuidanceStatus::WslRegistered);
        assert!(parent.message.contains("包含"), "parent message={}", parent.message);

        // Component boundary: Ubuntu-Backup is NOT inside D:\WSL\Ubuntu, so it is only a suspected old backup.
        let backup = workbench_guidance_for(r"D:\WSL\Ubuntu-Backup", "WSL 虚拟环境", Some("WSL"), &wsl).expect("backup guidance");
        assert_eq!(backup.kind, WorkbenchGuidanceKind::Wsl);
        assert_eq!(backup.status, WorkbenchGuidanceStatus::SuspectedWslOrphan);
        assert_eq!(backup.title, "疑似孤立旧备份");
        assert_eq!(backup.message, "疑似孤立旧备份（未在当前 WSL 注册表挂载目录中），核对时间戳后可点击「打开位置」手动删除");
        assert_eq!(backup.matched_base_path, None);
        assert_eq!(backup.registry_status, WslRegistryStatus::Available);
        assert!(!backup.commands.iter().any(|c| c.command == "wsl --shutdown"), "orphan hint must not tell user to shut down blindly");

        // Registry key absent is a known "no registrations" state -> still suspected old backup with absent status.
        let absent = mock_wsl(WslRegistryStatus::Absent, &[]);
        let g_absent = workbench_guidance_for(r"E:\_WSL-Backup\ext4.vhdx", "WSL 虚拟环境", Some("WSL"), &absent).expect("absent guidance");
        assert_eq!(g_absent.status, WorkbenchGuidanceStatus::SuspectedWslOrphan);
        assert_eq!(g_absent.registry_status, WslRegistryStatus::Absent);
    }

    #[test]
    fn guidance_never_claims_orphan_when_registry_status_is_unknown() {
        for status in [WslRegistryStatus::Unknown, WslRegistryStatus::Unreadable] {
            let wsl = mock_wsl(status, &[]);
            let g = workbench_guidance_for(r"E:\_WSL-Backup\ext4.vhdx", "WSL 虚拟环境", Some("WSL"), &wsl).expect("unknown guidance");
            assert_eq!(g.kind, WorkbenchGuidanceKind::Wsl);
            assert_eq!(g.status, WorkbenchGuidanceStatus::RegistryUnknown, "status={status:?}");
            assert_ne!(g.title, "疑似孤立旧备份");
            assert!(g.message.contains("不能判定为孤立旧备份"), "message={}", g.message);
            assert_eq!(g.registry_status, status);
            assert!(g.commands.iter().any(|c| c.command == "wsl -l -v"));
        }
        // A partially read snapshot still recognises a BasePath it did read.
        let partial = mock_wsl(WslRegistryStatus::Unreadable, &[("Ubuntu", r"D:\WSL\Ubuntu")]);
        let matched = workbench_guidance_for(r"D:\WSL\Ubuntu\ext4.vhdx", "WSL 虚拟环境", Some("WSL"), &partial).expect("partial guidance");
        assert_eq!(matched.status, WorkbenchGuidanceStatus::WslRegistered);
    }

    #[test]
    fn guidance_treats_docker_managed_disks_as_managed_not_orphaned() {
        for status in [WslRegistryStatus::Available, WslRegistryStatus::Absent, WslRegistryStatus::Unknown, WslRegistryStatus::Unreadable] {
            let wsl = mock_wsl(status, &[]);
            for (path, owner, group) in [
                (r"C:\Users\Tester\AppData\Local\Docker\wsl\data\ext4.vhdx", "Docker", Some("Docker")),
                (r"D:\Docker\wsl\data\docker_data.vhdx", "Docker", Some("Docker")),
                (r"E:\Containers\docker_data.vhdx", "虚拟磁盘镜像 (VHDX)", None),
            ] {
                let g = workbench_guidance_for(path, owner, group, &wsl).expect("docker guidance");
                assert_eq!(g.kind, WorkbenchGuidanceKind::Docker, "path={path}");
                assert_eq!(g.status, WorkbenchGuidanceStatus::DockerManaged, "path={path}");
                assert_ne!(g.status, WorkbenchGuidanceStatus::SuspectedWslOrphan);
                assert!(g.title.contains("Docker"));
                assert!(g.message.contains("勿将其当作已确认的孤立镜像"));
                assert!(g.commands.iter().any(|c| c.command == "docker system prune"));
            }
        }
        // Even when a Docker disk path happens to sit under a BasePath, Docker management wins.
        let wsl = mock_wsl(WslRegistryStatus::Available, &[("docker-desktop-data", r"D:\Docker\wsl\data")]);
        let g = workbench_guidance_for(r"D:\Docker\wsl\data\ext4.vhdx", "Docker", Some("Docker"), &wsl).expect("docker precedence");
        assert_eq!(g.status, WorkbenchGuidanceStatus::DockerManaged);
    }

    #[test]
    fn guidance_generic_vhdx_unrelated_paths_and_serde_compatibility() {
        let wsl = mock_wsl(WslRegistryStatus::Available, &[("Ubuntu", r"D:\WSL\Ubuntu")]);
        let g = workbench_guidance_for(r"D:\VMs\disk.vhdx", "虚拟磁盘镜像 (VHDX)", None, &wsl).expect("generic vhdx guidance");
        assert_eq!(g.kind, WorkbenchGuidanceKind::Vhdx);
        assert_eq!(g.status, WorkbenchGuidanceStatus::GenericVhdx);
        assert!(g.commands.is_empty());
        assert!(g.message.contains("确认所属虚拟机"));
        assert_eq!(workbench_guidance_for(r"D:\proj\node_modules", "proj", None, &wsl), None);

        // Legacy suggestion JSON without any new structured field still deserializes unchanged.
        let legacy = serde_json::json!({
            "path": "D:\\proj\\node_modules",
            "owner": "proj",
            "owner_type": "project",
            "part": "build",
            "risk": "low",
            "action": "delete_dir",
            "reason": null,
            "estimated_reclaim_bytes": 123,
            "note": "删除整个目录，可由对应工具重新生成"
        });
        let row: SuggestionRow = serde_json::from_value(legacy).expect("legacy SuggestionRow must still deserialize");
        assert_eq!(row.action, Action::DeleteDir);
        // Optional structured guidance fields deserialize with defaults when omitted.
        let minimal = serde_json::json!({
            "path": "D:\\VMs\\disk.vhdx",
            "kind": "vhdx",
            "status": "generic_vhdx",
            "title": "虚拟磁盘镜像",
            "message": "m",
            "registry_status": "unknown"
        });
        let parsed: WorkbenchGuidance = serde_json::from_value(minimal).expect("minimal guidance");
        assert_eq!(parsed.matched_base_path, None);
        assert!(parsed.commands.is_empty());
    }

    #[test]
    fn report_carries_injected_mock_guidance_for_wsl_suggestion() {
        let base = std::env::temp_dir().join(format!("ark-storage-mgux-wsl-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
        let distro_dir = base.join("WSL").join("Ubuntu-Probe");
        std::fs::create_dir_all(&distro_dir).expect("create temp distro fixture");
        std::fs::write(distro_dir.join("ext4.vhdx"), b"0123456789abcdef").expect("write temp vhdx fixture");
        let cancel = AtomicBool::new(false);
        let progress = |_: &[(&str, u64)], _: u64| {};
        let prepared = prepare_rules(None).expect("rules");
        let scan = |base: &Path| {
            fast_scan_roots(&[base.to_path_buf()], FastScanOptions { file_node_bytes: 0, max_entries: 10_000, ..Default::default() }, &cancel, &progress).expect("scan temp fixture")
        };
        let distro_str = distro_dir.to_string_lossy().to_string();
        let matched = mock_wsl(WslRegistryStatus::Available, &[("Ubuntu-Probe", distro_str.as_str())]);
        let (report_matched, _) = build_report_with_wsl_snapshot(scan(&base), &prepared, 50, 0, 0, 0, false, &matched);
        let g = report_matched.workbench_guidance.iter().find(|g| g.path.to_lowercase().ends_with("\\wsl\\ubuntu-probe")).unwrap_or_else(|| panic!("guidance missing: {:?}", report_matched.workbench_guidance));
        assert_eq!(g.status, WorkbenchGuidanceStatus::WslRegistered, "injected BasePath must match");

        let other = mock_wsl(WslRegistryStatus::Available, &[("Ubuntu", r"D:\WSL\Ubuntu")]);
        let (report_orphan, _) = build_report_with_wsl_snapshot(scan(&base), &prepared, 50, 0, 0, 0, false, &other);
        let g2 = report_orphan.workbench_guidance.iter().find(|g| g.path.to_lowercase().ends_with("\\wsl\\ubuntu-probe")).unwrap_or_else(|| panic!("guidance missing: {:?}", report_orphan.workbench_guidance));
        assert_eq!(g2.status, WorkbenchGuidanceStatus::SuspectedWslOrphan, "non-matching mock registry must be suspected only");

        // Guidance order mirrors suggestions order and paths match exactly.
        let paths: Vec<&str> = report_orphan.suggestions.iter().map(|s| s.path.as_str()).collect();
        let gpaths: Vec<&str> = report_orphan.workbench_guidance.iter().map(|g| g.path.as_str()).collect();
        assert_eq!(gpaths, paths);
        let _ = std::fs::remove_dir_all(&base);
    }
}