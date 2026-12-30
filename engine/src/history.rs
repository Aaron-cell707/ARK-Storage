//! Milestone D1: 本地容量快照与增长溯源引擎（`history.rs`）。
//!
//! - 快照从标准 `ark-analysis` v1 JSON 精简抽取并落盘到 `<history_dir>\snapshots\snap-<epoch_ms>-<8hex>.json`；
//! - 最多保留 180 份快照，超出时自动淘汰最旧的超额文件；
//! - 任意两份快照可做 diff：按盘符 / owner 类型 / 资产（含 7 个 part 差值）/ 目录定位暴涨与清理成果；
//! - 持久化目录全部通过 `HistoryConfig` 注入，测试必须指向临时沙箱，绝不写入用户的 `%LOCALAPPDATA%\ARK-Storage`。

use crate::analysis::PartsReport;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{hash_map::RandomState, BTreeMap},
    fs,
    hash::{BuildHasher, Hasher},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub const SNAPSHOT_SCHEMA: &str = "ark-storage-snapshot";
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const MAX_SNAPSHOTS: usize = 180;
pub const MAX_SNAPSHOT_ASSETS: usize = 200;
pub const MAX_SNAPSHOT_DIRS: usize = 100;
/// `load_snapshot` 对“ID 合法但文件不存在”返回的错误消息前缀（供 server 区分 404 与 400）。
pub const SNAPSHOT_NOT_FOUND_PREFIX: &str = "快照不存在";

static SNAP_NONCE: AtomicU64 = AtomicU64::new(0);

/// 历史快照与 SMART 历史的持久化配置。生产默认 `%LOCALAPPDATA%\ARK-Storage\history`；
/// 测试必须显式传入临时沙箱目录。
#[derive(Debug, Clone)]
pub struct HistoryConfig {
    pub history_dir: PathBuf,
}

impl HistoryConfig {
    pub fn production_default() -> Self {
        let base = match std::env::var_os("LOCALAPPDATA") {
            Some(v) => PathBuf::from(v).join("ARK-Storage"),
            None => std::env::temp_dir().join("ARK-Storage"),
        };
        HistoryConfig { history_dir: base.join("history") }
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.history_dir.join("snapshots")
    }

    pub fn smart_history_path(&self) -> PathBuf {
        self.history_dir.join("smart-history.jsonl")
    }

    pub fn smart_config_path(&self) -> PathBuf {
        self.history_dir.join("smart-config.json")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotRoot {
    pub path: String,
    pub used: u64,
    pub total: u64,
    pub scanned_unique_alloc: u64,
    pub unaccounted: u64,
    pub files: u64,
    pub dirs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotOwnerType {
    pub kind: String,
    pub label_zh: String,
    pub unique_alloc: u64,
    pub files: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotAsset {
    pub owner: String,
    pub owner_type: String,
    pub group: Option<String>,
    pub unique_alloc: u64,
    pub parts: PartsReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotDir {
    pub path: String,
    pub unique_alloc: u64,
    pub owner: String,
    pub owner_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageSnapshot {
    pub schema: String,
    pub schema_version: u32,
    pub snapshot_id: String,
    pub timestamp_ms: u64,
    pub source: String,
    pub note: Option<String>,
    pub roots: Vec<SnapshotRoot>,
    pub owner_types: Vec<SnapshotOwnerType>,
    pub assets: Vec<SnapshotAsset>,
    pub top_dirs: Vec<SnapshotDir>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotSummary {
    pub snapshot_id: String,
    pub timestamp_ms: u64,
    pub source: String,
    pub note: Option<String>,
    pub total_used_bytes: u64,
    pub total_scanned_bytes: u64,
    pub roots_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootDelta {
    pub path: String,
    pub from_used: u64,
    pub to_used: u64,
    pub used_delta: i64,
    pub from_scanned: u64,
    pub to_scanned: u64,
    pub scanned_delta: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnerTypeDelta {
    pub kind: String,
    pub label_zh: String,
    pub from_bytes: u64,
    pub to_bytes: u64,
    pub delta_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PartsDelta {
    pub body: i64,
    pub data: i64,
    pub cache: i64,
    pub build: i64,
    pub download: i64,
    pub model: i64,
    pub other: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetDelta {
    pub owner: String,
    pub owner_type: String,
    pub from_bytes: u64,
    pub to_bytes: u64,
    pub delta_bytes: i64,
    pub parts_delta: PartsDelta,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirDelta {
    pub path: String,
    pub owner: String,
    pub owner_type: String,
    pub from_bytes: u64,
    pub to_bytes: u64,
    pub delta_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotDiff {
    pub from_id: String,
    pub to_id: String,
    pub from_ts_ms: u64,
    pub to_ts_ms: u64,
    pub elapsed_hours: f64,
    pub roots_delta: Vec<RootDelta>,
    pub owner_types_delta: Vec<OwnerTypeDelta>,
    pub top_growing_assets: Vec<AssetDelta>,
    pub top_shrinking_assets: Vec<AssetDelta>,
    pub top_growing_dirs: Vec<DirDelta>,
    pub total_used_delta: i64,
    pub total_scanned_delta: i64,
}

fn epoch_ms_u64() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn random_hex8() -> String {
    let mut out = String::with_capacity(8);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let nonce = SNAP_NONCE.fetch_add(1, Ordering::Relaxed);
    let rs = RandomState::new();
    let mut h = rs.build_hasher();
    let stack_marker = &out as *const String as usize;
    h.write_u128(now);
    h.write_u32(std::process::id());
    h.write_u64(nonce);
    h.write_usize(stack_marker);
    let v = h.finish().to_le_bytes();
    for b in &v[..4] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sanitize_note(note: Option<String>) -> Option<String> {
    let n = note?;
    let trimmed = n.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clipped: String = trimmed.chars().take(200).collect();
    Some(clipped)
}

fn val_u64(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(|x| x.as_u64()).unwrap_or(0)
}

fn val_str(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn parse_parts(v: Option<&Value>) -> PartsReport {
    let Some(p) = v else { return PartsReport::default() };
    PartsReport {
        body: val_u64(p, "body"),
        data: val_u64(p, "data"),
        cache: val_u64(p, "cache"),
        build: val_u64(p, "build"),
        download: val_u64(p, "download"),
        model: val_u64(p, "model"),
        other: val_u64(p, "other"),
    }
}

fn extract_snapshot(report: &Value, snapshot_id: String, timestamp_ms: u64, source: &str, note: Option<String>) -> Result<StorageSnapshot, String> {
    let schema = report.get("schema").and_then(|x| x.as_str()).unwrap_or("");
    if schema != "ark-analysis" {
        return Err(format!("报告不是 ark-analysis JSON（schema={schema:?}），无法保存容量快照"));
    }
    if let Some(v) = report.get("schema_version").and_then(|x| x.as_u64()) {
        if v != 1 {
            return Err(format!("仅支持 ark-analysis schema_version=1（实际 {v}）"));
        }
    }
    let mut roots: Vec<SnapshotRoot> = Vec::new();
    if let Some(arr) = report.get("roots").and_then(|x| x.as_array()) {
        for r in arr {
            roots.push(SnapshotRoot {
                path: val_str(r, "path"),
                used: val_u64(r, "used"),
                total: val_u64(r, "total"),
                scanned_unique_alloc: val_u64(r, "scanned_unique_alloc"),
                unaccounted: val_u64(r, "unaccounted"),
                files: val_u64(r, "files"),
                dirs: val_u64(r, "dirs"),
            });
        }
    }
    let mut owner_types: Vec<SnapshotOwnerType> = Vec::new();
    if let Some(arr) = report.get("owner_types").and_then(|x| x.as_array()) {
        for t in arr {
            let kind = t.get("type").or_else(|| t.get("kind")).and_then(|x| x.as_str()).unwrap_or("").to_string();
            owner_types.push(SnapshotOwnerType {
                kind,
                label_zh: val_str(t, "label_zh"),
                unique_alloc: val_u64(t, "unique_alloc"),
                files: val_u64(t, "files"),
            });
        }
    }
    let mut assets: Vec<SnapshotAsset> = Vec::new();
    if let Some(arr) = report.get("assets").and_then(|x| x.as_array()) {
        for a in arr {
            assets.push(SnapshotAsset {
                owner: val_str(a, "owner"),
                owner_type: val_str(a, "owner_type"),
                group: a.get("group").and_then(|x| x.as_str()).map(|s| s.to_string()),
                unique_alloc: val_u64(a, "unique_alloc"),
                parts: parse_parts(a.get("parts")),
            });
        }
    }
    assets.sort_by(|x, y| y.unique_alloc.cmp(&x.unique_alloc).then_with(|| x.owner.cmp(&y.owner)));
    assets.truncate(MAX_SNAPSHOT_ASSETS);
    let mut top_dirs: Vec<SnapshotDir> = Vec::new();
    if let Some(arr) = report.get("top_dirs").and_then(|x| x.as_array()) {
        for d in arr {
            top_dirs.push(SnapshotDir {
                path: val_str(d, "path"),
                unique_alloc: val_u64(d, "unique_alloc"),
                owner: val_str(d, "owner"),
                owner_type: val_str(d, "owner_type"),
            });
        }
    }
    top_dirs.sort_by(|x, y| y.unique_alloc.cmp(&x.unique_alloc).then_with(|| x.path.cmp(&y.path)));
    top_dirs.truncate(MAX_SNAPSHOT_DIRS);

    Ok(StorageSnapshot {
        schema: SNAPSHOT_SCHEMA.to_string(),
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        snapshot_id,
        timestamp_ms,
        source: source.to_string(),
        note: sanitize_note(note),
        roots,
        owner_types,
        assets,
        top_dirs,
    })
}

fn summarize(s: &StorageSnapshot) -> SnapshotSummary {
    let mut total_used = 0u64;
    let mut total_scanned = 0u64;
    let mut paths: Vec<String> = Vec::with_capacity(s.roots.len());
    for r in &s.roots {
        total_used = total_used.saturating_add(r.used);
        total_scanned = total_scanned.saturating_add(r.scanned_unique_alloc);
        paths.push(r.path.clone());
    }
    SnapshotSummary {
        snapshot_id: s.snapshot_id.clone(),
        timestamp_ms: s.timestamp_ms,
        source: s.source.clone(),
        note: s.note.clone(),
        total_used_bytes: total_used,
        total_scanned_bytes: total_scanned,
        roots_summary: paths.join(", "),
    }
}

fn list_snapshot_files(dir: &PathBuf) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else { return Vec::new() };
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".json") && entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            files.push(p);
        }
    }
    files
}

/// 淘汰超过 `MAX_SNAPSHOTS` 的最旧快照文件。按 (timestamp_ms, snapshot_id) 升序删除；损坏文件视为最旧。
fn prune_snapshots(dir: &PathBuf) {
    let files = list_snapshot_files(dir);
    if files.len() <= MAX_SNAPSHOTS {
        return;
    }
    let mut entries: Vec<(u64, String, PathBuf)> = Vec::with_capacity(files.len());
    for p in files {
        let (ts, id) = match fs::read_to_string(&p).ok().and_then(|t| serde_json::from_str::<StorageSnapshot>(&t).ok()) {
            Some(s) => (s.timestamp_ms, s.snapshot_id),
            None => (0, p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()),
        };
        entries.push((ts, id, p));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let excess = entries.len().saturating_sub(MAX_SNAPSHOTS);
    for (_, _, p) in entries.into_iter().take(excess) {
        let _ = fs::remove_file(p);
    }
}

/// 从标准 `ark-analysis` v1 JSON 抽取生成精简 `StorageSnapshot` 并落盘。
pub fn save_snapshot_from_report(cfg: &HistoryConfig, report: &Value, source: &str, note: Option<String>) -> Result<SnapshotSummary, String> {
    let dir = cfg.snapshots_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("无法创建快照目录 {}: {e}", dir.display()))?;
    let timestamp_ms = epoch_ms_u64();
    // 生成唯一 snapshot_id：`snap-<epoch_ms>-<8hex>`，若同一毫秒内撞名则重试随机后缀。
    let mut saved: Option<StorageSnapshot> = None;
    for _ in 0..16 {
        let id = format!("snap-{timestamp_ms}-{}", random_hex8());
        let snap = extract_snapshot(report, id.clone(), timestamp_ms, source, note.clone())?;
        let path = dir.join(format!("{id}.json"));
        if path.exists() {
            continue;
        }
        let bytes = serde_json::to_vec(&snap).map_err(|e| format!("序列化快照失败: {e}"))?;
        fs::write(&path, &bytes).map_err(|e| format!("写入快照文件 {} 失败: {e}", path.display()))?;
        saved = Some(snap);
        break;
    }
    let Some(snap) = saved else {
        return Err("无法生成唯一 snapshot_id（同一毫秒内连续保存过多）".to_string());
    };
    prune_snapshots(&dir);
    Ok(summarize(&snap))
}

/// 按 `timestamp_ms` 倒序返回全部快照摘要；目录不存在时返回空列表；损坏文件跳过不崩溃。
pub fn list_snapshots(cfg: &HistoryConfig) -> Result<Vec<SnapshotSummary>, String> {
    let dir = cfg.snapshots_dir();
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut list: Vec<SnapshotSummary> = Vec::new();
    for p in list_snapshot_files(&dir) {
        let Ok(text) = fs::read_to_string(&p) else { continue };
        let Ok(snap) = serde_json::from_str::<StorageSnapshot>(&text) else { continue };
        if snap.schema != SNAPSHOT_SCHEMA {
            continue;
        }
        list.push(summarize(&snap));
    }
    list.sort_by(|a, b| b.timestamp_ms.cmp(&a.timestamp_ms).then_with(|| b.snapshot_id.cmp(&a.snapshot_id)));
    Ok(list)
}

/// `snapshot_id` 仅允许 `[A-Za-z0-9_-]`，防止路径遍历。
pub fn snapshot_id_valid(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// 严格校验 `snapshot_id` 后加载单份快照。
pub fn load_snapshot(cfg: &HistoryConfig, snapshot_id: &str) -> Result<StorageSnapshot, String> {
    if !snapshot_id_valid(snapshot_id) {
        return Err(format!("非法 snapshot_id（仅允许 A-Za-z0-9_-，且长度 1..=128）: {snapshot_id}"));
    }
    let path = cfg.snapshots_dir().join(format!("{snapshot_id}.json"));
    if !path.is_file() {
        return Err(format!("{SNAPSHOT_NOT_FOUND_PREFIX}: {snapshot_id}"));
    }
    let text = fs::read_to_string(&path).map_err(|e| format!("读取快照文件失败 {}: {e}", path.display()))?;
    let snap: StorageSnapshot = serde_json::from_str(&text).map_err(|e| format!("快照文件损坏 {}: {e}", path.display()))?;
    if snap.schema != SNAPSHOT_SCHEMA {
        return Err(format!("快照 schema 不符: {}", snap.schema));
    }
    Ok(snap)
}

fn idelta(from: u64, to: u64) -> i64 {
    if to >= from {
        (to - from).min(i64::MAX as u64) as i64
    } else {
        -((from - to).min(i64::MAX as u64) as i64)
    }
}

fn root_key(path: &str) -> String {
    let t = path.trim();
    let chars: Vec<char> = t.chars().collect();
    // 仅把盘符根（C:\ / C: / C:/）归一为 "c:"；非卷根的扫描路径保持完整小写路径，避免同一盘上的多个自定义根被错误合并。
    if chars.len() >= 2 && chars[0].is_ascii_alphabetic() && chars[1] == ':' && (chars.len() == 2 || (chars.len() == 3 && (chars[2] == '\\' || chars[2] == '/'))) {
        return format!("{}:", chars[0].to_ascii_lowercase());
    }
    t.to_lowercase()
}

#[derive(Default)]
struct AssetAcc {
    owner: String,
    owner_type: String,
    from_bytes: u64,
    to_bytes: u64,
    from_parts: [u64; 7],
    to_parts: [u64; 7],
}

fn parts_array(p: &PartsReport) -> [u64; 7] {
    [p.body, p.data, p.cache, p.build, p.download, p.model, p.other]
}

fn parts_delta(from: [u64; 7], to: [u64; 7]) -> PartsDelta {
    PartsDelta {
        body: idelta(from[0], to[0]),
        data: idelta(from[1], to[1]),
        cache: idelta(from[2], to[2]),
        build: idelta(from[3], to[3]),
        download: idelta(from[4], to[4]),
        model: idelta(from[5], to[5]),
        other: idelta(from[6], to[6]),
    }
}

/// 对比任意两份快照，定位暴涨/减少的资产与目录（并给出每个 part 的差值）。
pub fn diff_snapshots(from: &StorageSnapshot, to: &StorageSnapshot) -> SnapshotDiff {
    // ---- roots: 按盘符（不区分大小写）匹配 ----
    struct RootAcc {
        path: String,
        from_used: u64,
        to_used: u64,
        from_scanned: u64,
        to_scanned: u64,
    }
    let mut roots: BTreeMap<String, RootAcc> = BTreeMap::new();
    for r in &from.roots {
        let e = roots.entry(root_key(&r.path)).or_insert_with(|| RootAcc { path: r.path.clone(), from_used: 0, to_used: 0, from_scanned: 0, to_scanned: 0 });
        e.from_used = e.from_used.saturating_add(r.used);
        e.from_scanned = e.from_scanned.saturating_add(r.scanned_unique_alloc);
    }
    for r in &to.roots {
        let e = roots.entry(root_key(&r.path)).or_insert_with(|| RootAcc { path: r.path.clone(), from_used: 0, to_used: 0, from_scanned: 0, to_scanned: 0 });
        e.path = r.path.clone();
        e.to_used = e.to_used.saturating_add(r.used);
        e.to_scanned = e.to_scanned.saturating_add(r.scanned_unique_alloc);
    }
    let mut roots_delta: Vec<RootDelta> = roots
        .into_values()
        .map(|r| RootDelta {
            path: r.path,
            from_used: r.from_used,
            to_used: r.to_used,
            used_delta: idelta(r.from_used, r.to_used),
            from_scanned: r.from_scanned,
            to_scanned: r.to_scanned,
            scanned_delta: idelta(r.from_scanned, r.to_scanned),
        })
        .collect();
    roots_delta.sort_by(|a, b| a.path.to_lowercase().cmp(&b.path.to_lowercase()).then_with(|| a.path.cmp(&b.path)));

    // ---- owner_types: 按 kind 匹配 ----
    struct OwnerAcc {
        label_zh: String,
        from_bytes: u64,
        to_bytes: u64,
    }
    let mut owners: BTreeMap<String, OwnerAcc> = BTreeMap::new();
    for t in &from.owner_types {
        let e = owners.entry(t.kind.clone()).or_insert_with(|| OwnerAcc { label_zh: String::new(), from_bytes: 0, to_bytes: 0 });
        if e.label_zh.is_empty() {
            e.label_zh = t.label_zh.clone();
        }
        e.from_bytes = e.from_bytes.saturating_add(t.unique_alloc);
    }
    for t in &to.owner_types {
        let e = owners.entry(t.kind.clone()).or_insert_with(|| OwnerAcc { label_zh: String::new(), from_bytes: 0, to_bytes: 0 });
        if !t.label_zh.is_empty() {
            e.label_zh = t.label_zh.clone();
        }
        e.to_bytes = e.to_bytes.saturating_add(t.unique_alloc);
    }
    let mut owner_types_delta: Vec<OwnerTypeDelta> = owners
        .into_iter()
        .map(|(kind, a)| OwnerTypeDelta { kind, label_zh: a.label_zh, from_bytes: a.from_bytes, to_bytes: a.to_bytes, delta_bytes: idelta(a.from_bytes, a.to_bytes) })
        .collect();
    owner_types_delta.sort_by(|a, b| b.delta_bytes.cmp(&a.delta_bytes).then_with(|| a.kind.cmp(&b.kind)));

    // ---- assets: 按 (owner_type, owner) 不区分大小写匹配 ----
    let mut assets: BTreeMap<String, AssetAcc> = BTreeMap::new();
    for a in &from.assets {
        let key = format!("{}\u{0}{}", a.owner_type.to_lowercase(), a.owner.to_lowercase());
        let e = assets.entry(key).or_insert_with(|| AssetAcc { owner: a.owner.clone(), owner_type: a.owner_type.clone(), ..Default::default() });
        e.from_bytes = e.from_bytes.saturating_add(a.unique_alloc);
        let p = parts_array(&a.parts);
        for i in 0..7 {
            e.from_parts[i] = e.from_parts[i].saturating_add(p[i]);
        }
    }
    for a in &to.assets {
        let key = format!("{}\u{0}{}", a.owner_type.to_lowercase(), a.owner.to_lowercase());
        let e = assets.entry(key).or_insert_with(|| AssetAcc { owner: a.owner.clone(), owner_type: a.owner_type.clone(), ..Default::default() });
        e.owner = a.owner.clone();
        e.owner_type = a.owner_type.clone();
        e.to_bytes = e.to_bytes.saturating_add(a.unique_alloc);
        let p = parts_array(&a.parts);
        for i in 0..7 {
            e.to_parts[i] = e.to_parts[i].saturating_add(p[i]);
        }
    }
    let all_assets: Vec<AssetDelta> = assets
        .into_values()
        .map(|a| AssetDelta {
            owner: a.owner,
            owner_type: a.owner_type,
            from_bytes: a.from_bytes,
            to_bytes: a.to_bytes,
            delta_bytes: idelta(a.from_bytes, a.to_bytes),
            parts_delta: parts_delta(a.from_parts, a.to_parts),
        })
        .collect();
    let mut top_growing_assets: Vec<AssetDelta> = all_assets.iter().filter(|a| a.delta_bytes > 0).cloned().collect();
    top_growing_assets.sort_by(|a, b| b.delta_bytes.cmp(&a.delta_bytes).then_with(|| a.owner.cmp(&b.owner)).then_with(|| a.owner_type.cmp(&b.owner_type)));
    top_growing_assets.truncate(20);
    let mut top_shrinking_assets: Vec<AssetDelta> = all_assets.into_iter().filter(|a| a.delta_bytes < 0).collect();
    top_shrinking_assets.sort_by(|a, b| a.delta_bytes.cmp(&b.delta_bytes).then_with(|| a.owner.cmp(&b.owner)).then_with(|| a.owner_type.cmp(&b.owner_type)));
    top_shrinking_assets.truncate(10);

    // ---- dirs: 按目录路径不区分大小写匹配 ----
    struct DirAcc {
        path: String,
        owner: String,
        owner_type: String,
        from_bytes: u64,
        to_bytes: u64,
    }
    let mut dirs: BTreeMap<String, DirAcc> = BTreeMap::new();
    for d in &from.top_dirs {
        let e = dirs
            .entry(d.path.to_lowercase())
            .or_insert_with(|| DirAcc { path: d.path.clone(), owner: d.owner.clone(), owner_type: d.owner_type.clone(), from_bytes: 0, to_bytes: 0 });
        e.from_bytes = e.from_bytes.saturating_add(d.unique_alloc);
    }
    for d in &to.top_dirs {
        let e = dirs
            .entry(d.path.to_lowercase())
            .or_insert_with(|| DirAcc { path: d.path.clone(), owner: d.owner.clone(), owner_type: d.owner_type.clone(), from_bytes: 0, to_bytes: 0 });
        e.path = d.path.clone();
        e.owner = d.owner.clone();
        e.owner_type = d.owner_type.clone();
        e.to_bytes = e.to_bytes.saturating_add(d.unique_alloc);
    }
    let mut top_growing_dirs: Vec<DirDelta> = dirs
        .into_values()
        .filter_map(|d| {
            let delta = idelta(d.from_bytes, d.to_bytes);
            if delta > 0 {
                Some(DirDelta { path: d.path, owner: d.owner, owner_type: d.owner_type, from_bytes: d.from_bytes, to_bytes: d.to_bytes, delta_bytes: delta })
            } else {
                None
            }
        })
        .collect();
    top_growing_dirs.sort_by(|a, b| b.delta_bytes.cmp(&a.delta_bytes).then_with(|| a.path.cmp(&b.path)));
    top_growing_dirs.truncate(20);

    let mut total_used_delta: i64 = 0;
    let mut total_scanned_delta: i64 = 0;
    for r in &roots_delta {
        total_used_delta = total_used_delta.saturating_add(r.used_delta);
        total_scanned_delta = total_scanned_delta.saturating_add(r.scanned_delta);
    }

    SnapshotDiff {
        from_id: from.snapshot_id.clone(),
        to_id: to.snapshot_id.clone(),
        from_ts_ms: from.timestamp_ms,
        to_ts_ms: to.timestamp_ms,
        elapsed_hours: (to.timestamp_ms as f64 - from.timestamp_ms as f64) / 3_600_000.0,
        roots_delta,
        owner_types_delta,
        top_growing_assets,
        top_shrinking_assets,
        top_growing_dirs,
        total_used_delta,
        total_scanned_delta,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct TempDir {
        path: PathBuf,
    }
    impl TempDir {
        fn new(tag: &str) -> Self {
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            let path = std::env::temp_dir().join(format!("ark-storage-md1-{tag}-{}-{nonce}", std::process::id()));
            fs::create_dir_all(&path).expect("create temp dir");
            TempDir { path }
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn cfg_in(t: &TempDir) -> HistoryConfig {
        HistoryConfig { history_dir: t.path.join("history") }
    }

    fn sample_report(root_used: u64, asset_bytes: u64) -> Value {
        json!({
            "schema": "ark-analysis",
            "schema_version": 1,
            "roots": [{
                "path": "C:\\", "used": root_used, "total": 1_000_000,
                "scanned_unique_alloc": asset_bytes, "unaccounted": 0, "files": 10, "dirs": 2
            }],
            "owner_types": [{"type": "software", "label_zh": "软件", "unique_alloc": asset_bytes, "files": 3}],
            "assets": [{
                "owner": "DemoApp", "owner_type": "software", "group": null,
                "unique_alloc": asset_bytes,
                "parts": {"body": asset_bytes, "data": 0, "cache": 0, "build": 0, "download": 0, "model": 0, "other": 0}
            }],
            "top_dirs": [{"path": "C:\\Demo", "unique_alloc": asset_bytes, "owner": "DemoApp", "owner_type": "software"}]
        })
    }

    #[test]
    fn snapshot_save_list_load_and_cap_eviction() {
        let t = TempDir::new("snap-cap");
        let cfg = cfg_in(&t);
        let first = save_snapshot_from_report(&cfg, &sample_report(4096, 2048), "live_scan", Some("  基线  ".into())).expect("save first");
        assert!(first.snapshot_id.starts_with("snap-"), "id format: {}", first.snapshot_id);
        assert_eq!(first.source, "live_scan");
        assert_eq!(first.note.as_deref(), Some("基线"), "note must be trimmed");
        assert_eq!(first.total_used_bytes, 4096);
        assert_eq!(first.total_scanned_bytes, 2048);
        assert!(first.roots_summary.contains("C:\\"), "roots_summary: {}", first.roots_summary);
        let first_file = cfg.snapshots_dir().join(format!("{}.json", first.snapshot_id));
        assert!(first_file.is_file(), "snapshot file must be on disk: {}", first_file.display());

        let listed = list_snapshots(&cfg).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].snapshot_id, first.snapshot_id);
        let loaded = load_snapshot(&cfg, &first.snapshot_id).expect("load");
        assert_eq!(loaded.schema, SNAPSHOT_SCHEMA);
        assert_eq!(loaded.schema_version, SNAPSHOT_SCHEMA_VERSION);
        assert_eq!(loaded.assets.len(), 1);
        assert_eq!(loaded.assets[0].owner, "DemoApp");
        assert_eq!(loaded.top_dirs[0].path, "C:\\Demo");

        // 超过 180 份上限时自动淘汰最旧快照：再保存 185 份（时间戳严格递增）后应只剩 180 份，最早的被淘汰。
        let mut last_id = String::new();
        for i in 0..185u64 {
            std::thread::sleep(std::time::Duration::from_millis(2));
            let s = save_snapshot_from_report(&cfg, &sample_report(4096 + i, 2048 + i), "imported_report", Some(format!("s{i}"))).expect("save more");
            last_id = s.snapshot_id;
        }
        let files = list_snapshot_files(&cfg.snapshots_dir());
        assert_eq!(files.len(), MAX_SNAPSHOTS, "snapshot files must be capped at {MAX_SNAPSHOTS}");
        assert!(!first_file.exists(), "oldest snapshot must be evicted");
        assert!(cfg.snapshots_dir().join(format!("{last_id}.json")).is_file(), "newest snapshot must remain");
        let listed = list_snapshots(&cfg).expect("list after cap");
        assert_eq!(listed.len(), MAX_SNAPSHOTS);
        assert!(listed.windows(2).all(|w| w[0].timestamp_ms >= w[1].timestamp_ms), "list must be sorted by timestamp desc");
        assert_eq!(listed[0].snapshot_id, last_id);
        assert!(load_snapshot(&cfg, &first.snapshot_id).is_err(), "evicted snapshot must no longer load");
    }

    #[test]
    fn load_snapshot_rejects_path_traversal_ids() {
        let t = TempDir::new("snap-trav");
        let cfg = cfg_in(&t);
        fs::create_dir_all(cfg.snapshots_dir()).unwrap();
        // 沙箱内放一个“快照目录之外”的合法 JSON，确认任何越权 ID 都读不到它。
        fs::write(t.path.join("secret.json"), br#"{"schema":"ark-storage-snapshot"}"#).unwrap();
        fs::write(cfg.snapshots_dir().join("..").join("secret.json"), br#"{"schema":"ark-storage-snapshot"}"#).unwrap();
        for bad in [
            "../secret", "..\\secret", "snap/../../secret", "snap\\..\\secret", "snap-1/2", "", ".", "..", "snap-1.json", "snap-1;", "snap-1*", "a b", "C:secret",
        ] {
            let err = load_snapshot(&cfg, bad).expect_err(&format!("bad id must be rejected: {bad:?}"));
            assert!(err.contains("非法 snapshot_id"), "bad id {bad:?} must hit id validation, got: {err}");
        }
        let long = "a".repeat(129);
        assert!(load_snapshot(&cfg, &long).is_err(), "over-long id rejected");
        // 合法格式但不存在 -> 明确的“不存在”错误
        let missing = load_snapshot(&cfg, "snap-0000000000000-abcdef12").expect_err("missing must err");
        assert!(missing.starts_with(SNAPSHOT_NOT_FOUND_PREFIX), "missing error: {missing}");
        // 合法存在的快照可正常加载
        let s = save_snapshot_from_report(&cfg, &sample_report(1, 1), "live_scan", None).expect("save");
        let loaded = load_snapshot(&cfg, &s.snapshot_id).expect("valid load");
        assert_eq!(loaded.snapshot_id, s.snapshot_id);
        assert_eq!(loaded.note, None);
    }

    fn mk_snapshot(id: &str, ts: u64, roots: Vec<SnapshotRoot>, owners: Vec<SnapshotOwnerType>, assets: Vec<SnapshotAsset>, dirs: Vec<SnapshotDir>) -> StorageSnapshot {
        StorageSnapshot {
            schema: SNAPSHOT_SCHEMA.into(),
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            snapshot_id: id.into(),
            timestamp_ms: ts,
            source: "live_scan".into(),
            note: None,
            roots,
            owner_types: owners,
            assets,
            top_dirs: dirs,
        }
    }

    fn part(body: u64, cache: u64) -> PartsReport {
        PartsReport { body, cache, ..Default::default() }
    }

    #[test]
    fn diff_snapshots_identifies_growth_shrink_parts_and_dirs() {
        let t0 = 1_700_000_000_000u64;
        let t1 = t0 + 36 * 3_600_000u64;
        let from = mk_snapshot(
            "snap-from",
            t0,
            vec![
                SnapshotRoot { path: "c:\\".into(), used: 1000, total: 5000, scanned_unique_alloc: 300, unaccounted: 0, files: 1, dirs: 1 },
                SnapshotRoot { path: "D:\\".into(), used: 500, total: 5000, scanned_unique_alloc: 200, unaccounted: 0, files: 1, dirs: 1 },
            ],
            vec![
                SnapshotOwnerType { kind: "software".into(), label_zh: "软件".into(), unique_alloc: 250, files: 1 },
                SnapshotOwnerType { kind: "game".into(), label_zh: "游戏".into(), unique_alloc: 900, files: 1 },
            ],
            vec![
                SnapshotAsset { owner: "GrowApp".into(), owner_type: "software".into(), group: None, unique_alloc: 300, parts: part(100, 200) },
                SnapshotAsset { owner: "ShrinkApp".into(), owner_type: "game".into(), group: None, unique_alloc: 900, parts: part(900, 0) },
                SnapshotAsset { owner: "Stable".into(), owner_type: "software".into(), group: None, unique_alloc: 50, parts: part(50, 0) },
            ],
            vec![
                SnapshotDir { path: "C:\\Grow".into(), unique_alloc: 100, owner: "GrowApp".into(), owner_type: "software".into() },
                SnapshotDir { path: "D:\\Cache".into(), unique_alloc: 200, owner: "GrowApp".into(), owner_type: "software".into() },
                SnapshotDir { path: "D:\\ShrinkDir".into(), unique_alloc: 900, owner: "ShrinkApp".into(), owner_type: "game".into() },
            ],
        );
        let to = mk_snapshot(
            "snap-to",
            t1,
            vec![
                SnapshotRoot { path: "C:\\".into(), used: 1600, total: 5000, scanned_unique_alloc: 900, unaccounted: 0, files: 1, dirs: 1 },
                SnapshotRoot { path: "D:\\".into(), used: 200, total: 5000, scanned_unique_alloc: 100, unaccounted: 0, files: 1, dirs: 1 },
                SnapshotRoot { path: "E:\\".into(), used: 50, total: 5000, scanned_unique_alloc: 0, unaccounted: 0, files: 0, dirs: 0 },
            ],
            vec![
                SnapshotOwnerType { kind: "software".into(), label_zh: "软件".into(), unique_alloc: 800, files: 2 },
                SnapshotOwnerType { kind: "game".into(), label_zh: "游戏".into(), unique_alloc: 400, files: 1 },
            ],
            vec![
                SnapshotAsset { owner: "GrowApp".into(), owner_type: "software".into(), group: None, unique_alloc: 850, parts: part(150, 700) },
                SnapshotAsset { owner: "ShrinkApp".into(), owner_type: "game".into(), group: None, unique_alloc: 400, parts: part(400, 0) },
                SnapshotAsset { owner: "Stable".into(), owner_type: "software".into(), group: None, unique_alloc: 50, parts: part(50, 0) },
                SnapshotAsset { owner: "NewApp".into(), owner_type: "software".into(), group: None, unique_alloc: 120, parts: part(0, 120) },
            ],
            vec![
                SnapshotDir { path: "c:\\grow".into(), unique_alloc: 650, owner: "GrowApp".into(), owner_type: "software".into() },
                SnapshotDir { path: "D:\\Cache".into(), unique_alloc: 700, owner: "GrowApp".into(), owner_type: "software".into() },
                SnapshotDir { path: "D:\\ShrinkDir".into(), unique_alloc: 400, owner: "ShrinkApp".into(), owner_type: "game".into() },
                SnapshotDir { path: "C:\\NewDir".into(), unique_alloc: 120, owner: "NewApp".into(), owner_type: "software".into() },
            ],
        );
        let d = diff_snapshots(&from, &to);
        assert_eq!(d.from_id, "snap-from");
        assert_eq!(d.to_id, "snap-to");
        assert!((d.elapsed_hours - 36.0).abs() < 1e-9, "elapsed_hours: {}", d.elapsed_hours);
        // roots: 盘符不区分大小写匹配；新增根按 0 基线统计
        assert_eq!(d.roots_delta.len(), 3);
        let c = d.roots_delta.iter().find(|r| r.path.eq_ignore_ascii_case("C:\\")).expect("C delta");
        assert_eq!((c.from_used, c.to_used, c.used_delta), (1000, 1600, 600));
        assert_eq!((c.from_scanned, c.to_scanned, c.scanned_delta), (300, 900, 600));
        let dd = d.roots_delta.iter().find(|r| r.path.eq_ignore_ascii_case("D:\\")).expect("D delta");
        assert_eq!(dd.used_delta, -300);
        assert_eq!(dd.scanned_delta, -100);
        let e = d.roots_delta.iter().find(|r| r.path.eq_ignore_ascii_case("E:\\")).expect("E delta");
        assert_eq!((e.from_used, e.to_used, e.used_delta), (0, 50, 50));
        assert_eq!(d.total_used_delta, 350);
        assert_eq!(d.total_scanned_delta, 500);
        // owner_types
        let sw = d.owner_types_delta.iter().find(|o| o.kind == "software").unwrap();
        assert_eq!((sw.from_bytes, sw.to_bytes, sw.delta_bytes), (250, 800, 550));
        assert_eq!(sw.label_zh, "软件");
        let gm = d.owner_types_delta.iter().find(|o| o.kind == "game").unwrap();
        assert_eq!(gm.delta_bytes, -500);
        // assets：增长按 delta 降序，含逐 part 差值
        let growing: Vec<&str> = d.top_growing_assets.iter().map(|a| a.owner.as_str()).collect();
        assert_eq!(growing, vec!["GrowApp", "NewApp"], "growing assets order");
        let g = &d.top_growing_assets[0];
        assert_eq!((g.from_bytes, g.to_bytes, g.delta_bytes), (300, 850, 550));
        assert_eq!(g.parts_delta.body, 50);
        assert_eq!(g.parts_delta.cache, 500);
        assert_eq!(g.parts_delta.data, 0);
        let n = &d.top_growing_assets[1];
        assert_eq!(n.delta_bytes, 120);
        assert_eq!(n.parts_delta.cache, 120);
        // assets：减少按 delta 升序
        assert_eq!(d.top_shrinking_assets.len(), 1);
        let s = &d.top_shrinking_assets[0];
        assert_eq!(s.owner, "ShrinkApp");
        assert_eq!(s.delta_bytes, -500);
        assert_eq!(s.parts_delta.body, -500);
        // dirs：路径不区分大小写合并（c:\grow 与 C:\Grow）；仅保留增长并按 delta 降序
        let dirs: Vec<(&str, i64)> = d.top_growing_dirs.iter().map(|x| (x.path.as_str(), x.delta_bytes)).collect();
        assert_eq!(dirs, vec![("c:\\grow", 550), ("D:\\Cache", 500), ("C:\\NewDir", 120)]);
        let grow_dir = d.top_growing_dirs.iter().find(|x| x.path.eq_ignore_ascii_case("c:\\grow")).expect("grow dir");
        assert_eq!(grow_dir.delta_bytes, 550, "case-insensitive dir merge: 100 -> 650");
        assert_eq!(grow_dir.owner, "GrowApp");
        let cache_dir = d.top_growing_dirs.iter().find(|x| x.path == "D:\\Cache").expect("cache dir");
        assert_eq!(cache_dir.delta_bytes, 500);
        assert!(d.top_growing_dirs.iter().all(|x| x.delta_bytes > 0), "shrinking dirs excluded from top_growing_dirs");
        assert!(!d.top_growing_dirs.iter().any(|x| x.path == "D:\\ShrinkDir"));
    }

    #[test]
    fn snapshot_truncates_assets_and_dirs_and_skips_corrupt_files() {
        let t = TempDir::new("snap-limit");
        let cfg = cfg_in(&t);
        let assets: Vec<Value> = (0..250u64)
            .map(|i| json!({"owner": format!("App{i:03}"), "owner_type": "software", "unique_alloc": i + 1, "parts": {"body": i + 1}}))
            .collect();
        let dirs: Vec<Value> = (0..150u64)
            .map(|i| json!({"path": format!("C:\\d{i:03}"), "unique_alloc": i + 1, "owner": "App", "owner_type": "software"}))
            .collect();
        let report = json!({"schema": "ark-analysis", "schema_version": 1, "roots": [], "owner_types": [], "assets": assets, "top_dirs": dirs});
        let s = save_snapshot_from_report(&cfg, &report, "imported_report", None).expect("save");
        let snap = load_snapshot(&cfg, &s.snapshot_id).expect("load");
        assert_eq!(snap.assets.len(), MAX_SNAPSHOT_ASSETS);
        assert_eq!(snap.assets[0].owner, "App249", "kept assets sorted desc");
        assert_eq!(snap.assets[199].owner, "App050");
        assert_eq!(snap.top_dirs.len(), MAX_SNAPSHOT_DIRS);
        assert_eq!(snap.top_dirs[0].path, "C:\\d149");
        // 损坏文件与错误 schema 文件被列表忽略；错误报告被 save 拒绝
        fs::write(cfg.snapshots_dir().join("snap-broken-00000000.json"), b"{not json").unwrap();
        fs::write(cfg.snapshots_dir().join("snap-otherschema-00000000.json"), br#"{"schema":"other"}"#).unwrap();
        let listed = list_snapshots(&cfg).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].snapshot_id, s.snapshot_id);
        assert!(save_snapshot_from_report(&cfg, &json!({"schema": "something-else"}), "live_scan", None).is_err());
        assert!(list_snapshots(&HistoryConfig { history_dir: t.path.join("no-such-history") }).expect("missing dir").is_empty());
    }

    #[test]
    fn internal_snapshot_ids_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            assert!(seen.insert(random_hex8()), "random_hex8 must not collide");
        }
    }
}