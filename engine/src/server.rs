// Milestone B1: zero-dependency local read-only HTTP/JSON backend for the ARK-Storage desktop UI.
// Security model: binds 127.0.0.1:<random port> only; validates Host (anti DNS-rebinding) on every request;
// requires a 256-bit per-session token (X-ARK-Token header, or ?token= for the root page only); strictly read-only.
use crate::{
    analysis::{self, LiveRoot, PreparedRules, SuggestionRow},
    classify::ClassInfo,
    cleanup::{
        self, CleanupPlan, CleanupStorageConfig, ExecutionReport, RecycleBinBackend,
        WindowsRecycleBin,
    },
    drives,
    fastscan::{self, FastScanOptions, FastScanRootResult, RootScanResult},
    history::{self, HistoryConfig, StorageSnapshot},
    rules::{self, Action, AddUserRuleRequest, Risk},
    smart::{self, SmartElevationBackend, WindowsSmartElevation},
    tree::{is_same_or_nested, ScanTree, NODE_DIR, NODE_FILE, NODE_INACCESSIBLE, NODE_REPARSE},
    uninstall::{
        self, LeftoverCandidate, LeftoverExecutionReport, LeftoverPlan, UninstallOpsBackend,
        UninstallScanRoots, WindowsUninstallOps,
    },
};
#[cfg(debug_assertions)]
use crate::{cleanup::MockRecycleBin, smart::MockSmartBackend, uninstall::MockUninstallOps};
use serde_json::{json, Value};
use std::{
    collections::{hash_map::RandomState, HashSet},
    hash::{BuildHasher, Hasher},
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

/// Set by POST /api/shutdown or the console Ctrl+C handler to stop the accept loop.
pub static STOP: AtomicBool = AtomicBool::new(false);

const MAX_CONNS: usize = 32;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLE_CSS: &str = include_str!("../ui/style.css");
const APP_JS: &str = include_str!("../ui/app.js");
pub const TOKEN_PLACEHOLDER: &str = "__ARK_TOKEN_PLACEHOLDER__";

#[derive(Debug, Clone)]
pub struct UiOptions {
    pub report: Option<PathBuf>,
    pub port: u16,
    pub no_browser: bool,
    /// 仅 debug 测试构建可用：把审计目录与隔离区重定向到该沙箱目录，并注入 `MockRecycleBin`。
    pub test_cleanup_sandbox: Option<PathBuf>,
}

struct RunningScan {
    started_ms: u128,
    roots: Vec<String>,
    counters: Vec<Arc<AtomicU64>>,
    cancel: Arc<AtomicBool>,
    /// T002：请求的扫描模式（replace / merge_roots / refresh_subdir）。
    mode: &'static str,
    /// T002：请求阶段即确定的实际应用模式（见 handle_scan_start 契约注释）。
    mode_applied: &'static str,
}

enum ScanState {
    Idle,
    Running(RunningScan),
    Completed { elapsed_ms: u64, roots: Vec<(String, u64)>, mode: &'static str, mode_applied: &'static str },
    Cancelled { elapsed_ms: u64, roots: Vec<(String, u64)>, mode: &'static str },
    Failed { message: String, elapsed_ms: u64, roots: Vec<(String, u64)>, mode: &'static str },
}

enum CleanupJobState {
    Idle,
    Running {
        plan_id: String,
        started_ms: u64,
        total: usize,
        done: usize,
        current_path: String,
        /// 当前正在执行条目的动作键（delete_dir / delete_contents / empty_recycle_bin）；进度回调前移后实时可见。
        current_action: String,
        /// 与 PlannedItem.index 对齐的动作键表。
        action_keys: Vec<&'static str>,
        cancel: Arc<AtomicBool>,
    },
    Completed(ExecutionReport),
    Failed(String),
}

enum UninstallJobState {
    Idle,
    Running {
        plan_id: String,
        started_ms: u64,
        total: usize,
        done: usize,
        current_target: String,
        cancel: Arc<AtomicBool>,
    },
    Completed(LeftoverExecutionReport),
    Failed(String),
}

struct AppState {
    token: String,
    port: u16,
    scan: ScanState,
    report: Option<Value>,
    report_source: Option<String>,
    live_trees: Option<Vec<LiveRoot>>,
    /// T002：与 live_trees 一一对应的轻量 RootScanResult（不含 ScanTree），用于 merge_roots / refresh_subdir
    /// 在不重扫未涉及磁盘的前提下通过 analysis::build_report 重建完整报告与 live_trees。
    live_roots: Option<Vec<RootScanResult>>,
    /// T002：最近一次实时扫描生效的参数；增量重扫未显式传参时沿用这些默认值。
    live_params: RetainedScanParams,
    active_plan: Option<CleanupPlan>,
    cleanup_job: CleanupJobState,
    cleanup_cfg: CleanupStorageConfig,
    recycle_backend: Arc<dyn RecycleBinBackend + Send + Sync>,
    /// D1：容量快照 / SMART 历史的持久化目录（生产默认 %LOCALAPPDATA%\ARK-Storage\history，测试注入沙箱）。
    history_cfg: HistoryConfig,
    /// D1：SMART 提权采样与计划任务后端（生产单次 UAC；测试注入 MockSmartBackend）。
    smart_backend: Arc<dyn SmartElevationBackend + Send + Sync>,
    /// E1：深度卸载与残留清理后端（生产 WindowsUninstallOps；debug 测试沙箱注入 MockUninstallOps）。
    uninstall_ops: Arc<dyn UninstallOpsBackend + Send + Sync>,
    /// E1：残留扫描根（生产真实用户/ProgramData 目录；debug 测试沙箱全部重定向到沙箱子目录）。
    uninstall_roots: UninstallScanRoots,
    /// E1：最近一次单软件残留扫描缓存（app_id + candidates）。
    last_leftover_scan: Option<(String, Vec<LeftoverCandidate>)>,
    /// E1：当前待审批/执行的不可变残留清理计划。
    active_leftover_plan: Option<LeftoverPlan>,
    uninstall_job: UninstallJobState,
    /// F：自定义用户规则文件路径（生产默认路径；debug 测试沙箱重定向到 <sandbox>\user-rules.json）。
    user_rules_path: PathBuf,
    /// F：在资源管理器中定位路径的后端（生产 WindowsRevealBackend；debug 沙箱注入 MockRevealBackend）。
    reveal_backend: Arc<dyn RevealBackend + Send + Sync>,
}

impl AppState {
    /// T002：保留的实时扫描状态是否完整可用（live_trees 与 live_roots 同时存在且数量一致）。
    fn has_live_scan(&self) -> bool {
        match (&self.live_trees, &self.live_roots) {
            (Some(trees), Some(roots)) => trees.len() == roots.len(),
            _ => false,
        }
    }
}

/// F：资源管理器定位后端。测试注入 Mock，绝不在测试期间弹出资源管理器窗口。
pub trait RevealBackend: Send + Sync {
    fn reveal(&self, normalized_path: &str) -> Result<(), String>;
}

/// F：生产后端：仅用 explorer.exe /select,"<norm>" 定位，驱动器根直接打开 "<norm>"，非阻塞 spawn。
pub struct WindowsRevealBackend;

impl RevealBackend for WindowsRevealBackend {
    fn reveal(&self, normalized_path: &str) -> Result<(), String> {
        use std::os::windows::process::CommandExt;
        let is_drive_root = normalized_path.len() == 3
            && normalized_path.as_bytes().get(1) == Some(&b':')
            && normalized_path.ends_with(":\\");
        let raw_arg = if is_drive_root {
            format!("\"{normalized_path}\"")
        } else {
            format!("/select,\"{normalized_path}\"")
        };
        std::process::Command::new(r"C:\Windows\explorer.exe")
            .raw_arg(raw_arg)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("启动资源管理器失败: {e}"))
    }
}

/// F：debug 测试沙箱后端，仅记录调用路径到 `<sandbox>\mock-reveal-calls.log`，绝不启动 explorer.exe。
#[cfg(debug_assertions)]
pub struct MockRevealBackend {
    calls: Mutex<Vec<String>>,
    log_path: Option<PathBuf>,
}

#[cfg(debug_assertions)]
impl MockRevealBackend {
    pub fn with_log(log_path: PathBuf) -> Self {
        MockRevealBackend { calls: Mutex::new(Vec::new()), log_path: Some(log_path) }
    }
}

#[cfg(debug_assertions)]
impl RevealBackend for MockRevealBackend {
    fn reveal(&self, normalized_path: &str) -> Result<(), String> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).push(normalized_path.to_string());
        if let Some(log) = &self.log_path {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log)
                .map_err(|e| format!("mock reveal 日志打开失败: {e}"))?;
            writeln!(f, "{normalized_path}").map_err(|e| format!("mock reveal 日志写入失败: {e}"))?;
        }
        Ok(())
    }
}

struct Shared {
    state: Mutex<AppState>,
    active: AtomicUsize,
    output_dirs: Vec<PathBuf>,
}

fn epoch_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

/// 256-bit session token as 64 lowercase hex chars, sampled from std `RandomState` hashers + clock/pid/stack entropy.
pub fn generate_token() -> String {
    let mut out = String::with_capacity(64);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let pid = std::process::id();
    for i in 0u64..4 {
        let rs = RandomState::new();
        let mut h = rs.build_hasher();
        let stack_marker = &out as *const String as usize;
        h.write_u64(i);
        h.write_u128(now);
        h.write_u32(pid);
        h.write_usize(stack_marker);
        let v = h.finish();
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn is_hex_token(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let hex = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(hi), Some(lo)) => {
                    out.push((hi << 4) | lo);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Request {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    fn query_get(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    fn body_json(&self) -> Result<Value, String> {
        if self.body.is_empty() {
            return Err("请求体为空，需要 JSON 对象".to_string());
        }
        serde_json::from_slice::<Value>(&self.body).map_err(|e| format!("请求体不是合法 JSON: {e}"))
    }
}

type HttpError = (u16, &'static str);

fn read_request(stream: &mut TcpStream) -> Result<Request, HttpError> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        if let Some(pos) = find_sub(&buf, b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err((431, "request headers too large"));
        }
        let n = stream.read(&mut tmp).map_err(|_| (400, "failed to read request"))?;
        if n == 0 {
            return Err((400, "empty request"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    if header_end > MAX_HEADER_BYTES {
        return Err((431, "request headers too large"));
    }
    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| (400, "non-UTF-8 headers"))?;
    let mut lines = head.split("\r\n");
    let reqline = lines.next().ok_or((400, "missing request line"))?;
    let mut parts = reqline.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() || !version.starts_with("HTTP/1.") {
        return Err((400, "bad request line"));
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':').ok_or((400, "bad header"))?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    if headers.iter().any(|(k, _)| k == "transfer-encoding") {
        return Err((400, "Transfer-Encoding is not supported; send Content-Length"));
    }
    let content_len: usize = match headers.iter().find(|(k, _)| k == "content-length") {
        Some((_, v)) => v.parse::<usize>().map_err(|_| (400, "bad Content-Length"))?,
        None => 0,
    };
    if content_len > MAX_BODY_BYTES {
        return Err((413, "request body too large"));
    }
    let body_start = header_end + 4;
    let mut body = buf[body_start..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).map_err(|_| (400, "failed to read body"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    let (path, query_str) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    let mut query: Vec<(String, String)> = Vec::new();
    for pair in query_str.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        query.push((percent_decode(k), percent_decode(v)));
    }
    Ok(Request { method, path, query, headers, body })
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn write_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) -> bool {
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        reason_phrase(status),
        body.len()
    );
    stream.write_all(head.as_bytes()).and_then(|_| stream.write_all(body)).and_then(|_| stream.flush()).is_ok()
}

fn send_json(stream: &mut TcpStream, status: u16, value: &Value) {
    let body = value.to_string();
    let _ = write_response(stream, status, "application/json; charset=utf-8", body.as_bytes());
}

fn err_json(stream: &mut TcpStream, status: u16, message: impl Into<String>) {
    send_json(stream, status, &json!({ "ok": false, "error": message.into() }));
}

fn host_allowed(host: &str, port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}")
}

fn handle_connection(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let req = match read_request(stream) {
        Ok(r) => r,
        Err((code, msg)) => {
            err_json(stream, code, msg);
            return;
        }
    };
    let (port, token) = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        (st.port, st.token.clone())
    };
    // Anti DNS-rebinding: Host must be exactly 127.0.0.1:<port> or localhost:<port>.
    match req.header("host") {
        Some(h) if host_allowed(h, port) => {}
        _ => {
            err_json(stream, 403, "forbidden: Host header not allowed");
            return;
        }
    }
    let method = req.method.as_str();
    let path = req.path.as_str();
    if path == "/" {
        if method != "GET" {
            err_json(stream, 405, "method not allowed");
            return;
        }
        let ok = req.query_get("token").map(|t| t == token).unwrap_or(false);
        if !ok {
            err_json(stream, 403, "forbidden: missing or invalid token");
            return;
        }
        let html = INDEX_HTML.replace(TOKEN_PLACEHOLDER, &token);
        let _ = write_response(stream, 200, "text/html; charset=utf-8", html.as_bytes());
        return;
    }
    if path == "/assets/style.css" {
        if method != "GET" {
            err_json(stream, 405, "method not allowed");
            return;
        }
        let _ = write_response(stream, 200, "text/css; charset=utf-8", STYLE_CSS.as_bytes());
        return;
    }
    if path == "/assets/app.js" {
        if method != "GET" {
            err_json(stream, 405, "method not allowed");
            return;
        }
        let _ = write_response(stream, 200, "application/javascript; charset=utf-8", APP_JS.as_bytes());
        return;
    }
    if path.starts_with("/api/") {
        let token_ok = req.header("x-ark-token").map(|t| t == token).unwrap_or(false);
        if !token_ok {
            err_json(stream, 403, "forbidden: missing or invalid X-ARK-Token");
            return;
        }
        handle_api(&req, stream, shared);
        return;
    }
    err_json(stream, 404, "not found");
}

fn valid_output_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name.to_lowercase().ends_with(".json")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains(':')
        && !name.contains('\0')
}

/// Workspace root discovered dynamically from the running executable:
/// the nearest ancestor containing `engine\Cargo.toml` (dev/test build or portable repo layout).
fn exe_workspace_root() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    for anc in dir.ancestors() {
        if anc.join("engine").join("Cargo.toml").is_file() {
            return Some(anc.to_path_buf());
        }
    }
    None
}

fn collect_output_dirs() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if p.is_dir() && !v.iter().any(|x| x == &p) {
            v.push(p);
        }
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            push(d.join("output"));
        }
    }
    if let Some(root) = exe_workspace_root() {
        push(root.join("engine").join("output"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        push(cwd.join("engine").join("output"));
        push(cwd.join("output"));
        if let Some(parent) = cwd.parent() {
            push(parent.join("engine").join("output"));
        }
    }
    v
}

fn list_recent(dirs: &[PathBuf]) -> Vec<Value> {
    let mut items: Vec<(u128, String, u64)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else { continue };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.to_lowercase().ends_with(".json") {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.is_file() {
                continue;
            }
            let modified = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis()).unwrap_or(0);
            if seen.insert(name.clone()) {
                items.push((modified, name, meta.len()));
            }
        }
    }
    items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    items.truncate(10);
    items.into_iter().map(|(m, name, size)| json!({ "name": name, "size_bytes": size, "modified_ms": m as u64 })).collect()
}

fn report_summary(v: &Value) -> Value {
    let len_of = |key: &str| v.get(key).and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0);
    json!({
        "schema": v.get("schema"),
        "schema_version": v.get("schema_version"),
        "engine_version": v.get("engine_version"),
        "roots": len_of("roots"),
        "assets": len_of("assets"),
        "top_dirs": len_of("top_dirs"),
        "top_files": len_of("top_files"),
        "suggestions": len_of("suggestions"),
        "elapsed_ms": v.get("elapsed_ms"),
    })
}

fn load_report_file(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("无法读取报告文件 {}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("报告文件 {} 不是合法 JSON: {e}", path.display()))?;
    if v.get("schema").and_then(|s| s.as_str()) != Some("ark-analysis") {
        return Err(format!("文件 {} 不是 ark-analysis 报告", path.display()));
    }
    Ok(v)
}

fn latest_auto_report() -> Option<(Value, String)> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !dirs.iter().any(|x| x == &p) {
            dirs.push(p);
        }
    };
    // Dynamic fallbacks so launching from any working directory (double-clicking the exe or
    // the .bat launcher) still preloads the latest report without any compiled-in personal path.
    if let Some(root) = exe_workspace_root() {
        push(root.join("engine").join("output"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        push(cwd.join("engine").join("output"));
        push(cwd.join("output"));
        if let Some(parent) = cwd.parent() {
            push(parent.join("engine").join("output"));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            push(d.join("output"));
        }
    }
    latest_report_in(&dirs)
}

fn latest_report_in(dirs: &[PathBuf]) -> Option<(Value, String)> {
    let mut best: Option<(u128, PathBuf)> = None;
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else { continue };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let lower = name.to_lowercase();
            if !(lower.starts_with("ma-real-") && lower.ends_with(".json")) {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.is_file() {
                continue;
            }
            let m = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis()).unwrap_or(0);
            let path = entry.path();
            if best.as_ref().map(|(bm, _)| m > *bm).unwrap_or(true) {
                best = Some((m, path));
            }
        }
    }
    let (_, path) = best?;
    let v = load_report_file(&path).ok()?;
    Some((v, format!("file:{}", path.display())))
}

fn handle_api(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let method = req.method.as_str();
    let path = req.path.as_str();
    match (method, path) {
        ("GET", "/api/health") => {
            let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            send_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "engine_version": analysis::ENGINE_VERSION,
                    "has_report": st.report.is_some(),
                    "has_live_tree": st.live_trees.is_some(),
                    "report_source": st.report_source,
                }),
            );
        }
        ("GET", "/api/drives") => {
            let list = drives::list_drives();
            match serde_json::to_value(&list) {
                Ok(v) => send_json(stream, 200, &v),
                Err(e) => err_json(stream, 500, format!("序列化磁盘列表失败: {e}")),
            }
        }
        ("GET", "/api/report") => {
            let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            match &st.report {
                Some(v) => send_json(stream, 200, v),
                None => err_json(stream, 404, "尚无分析报告，请先加载报告或启动扫描"),
            }
        }
        ("GET", "/api/reports/recent") => {
            let items = list_recent(&shared.output_dirs);
            send_json(stream, 200, &json!({ "ok": true, "files": items }));
        }
        ("POST", "/api/report/load") => {
            let body = match req.body_json() {
                Ok(v) => v,
                Err(msg) => {
                    err_json(stream, 400, msg);
                    return;
                }
            };
            let Some(name) = body.get("filename").and_then(|v| v.as_str()) else {
                err_json(stream, 400, "缺少 filename 字段");
                return;
            };
            if !valid_output_filename(name) {
                err_json(stream, 400, "filename 必须是 output 目录内的单段 .json 文件名（禁止路径分隔符或 ..）");
                return;
            }
            let mut found: Option<PathBuf> = None;
            for dir in &shared.output_dirs {
                let cand = dir.join(name);
                if cand.is_file() {
                    found = Some(cand);
                    break;
                }
            }
            let Some(file_path) = found else {
                err_json(stream, 404, format!("output 目录中未找到报告文件: {name}"));
                return;
            };
            match load_report_file(&file_path) {
                Ok(v) => {
                    let summary = report_summary(&v);
                    let source = format!("file:{}", file_path.display());
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.report = Some(v);
                    st.report_source = Some(source.clone());
                    st.live_trees = None;
                    // T002：加载静态报告时同步清除保留的实时扫描根与参数（与 live_trees 保持一致）。
                    st.live_roots = None;
                    st.live_params = RetainedScanParams::default();
                    send_json(stream, 200, &json!({ "ok": true, "filename": name, "report_source": source, "summary": summary }));
                }
                Err(msg) => err_json(stream, 400, msg),
            }
        }
        ("POST", "/api/scan/start") => handle_scan_start(req, stream, shared),
        ("GET", "/api/scan/status") => {
            let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            let has_live = st.live_trees.is_some();
            let (state, elapsed, roots, error, mode, mode_applied): (&str, u64, Vec<Value>, Option<String>, Option<&'static str>, Option<&'static str>) = match &st.scan {
                ScanState::Idle => ("idle", 0, Vec::new(), None, None, None),
                ScanState::Running(r) => {
                    let elapsed = epoch_ms().saturating_sub(r.started_ms) as u64;
                    let roots = r
                        .roots
                        .iter()
                        .enumerate()
                        .map(|(i, p)| json!({ "path": p, "scanned_entries": r.counters.get(i).map(|c| c.load(Ordering::Relaxed)).unwrap_or(0) }))
                        .collect();
                    ("running", elapsed, roots, None, Some(r.mode), Some(r.mode_applied))
                }
                ScanState::Completed { elapsed_ms, roots, mode, mode_applied } => {
                    ("completed", *elapsed_ms, roots.iter().map(|(p, n)| json!({ "path": p, "scanned_entries": n })).collect(), None, Some(*mode), Some(*mode_applied))
                }
                ScanState::Cancelled { elapsed_ms, roots, mode } => {
                    ("cancelled", *elapsed_ms, roots.iter().map(|(p, n)| json!({ "path": p, "scanned_entries": n })).collect(), None, Some(*mode), None)
                }
                ScanState::Failed { message, elapsed_ms, roots, mode } => {
                    ("failed", *elapsed_ms, roots.iter().map(|(p, n)| json!({ "path": p, "scanned_entries": n })).collect(), Some(message.clone()), Some(*mode), None)
                }
            };
            let total: u64 = roots.iter().filter_map(|r| r.get("scanned_entries").and_then(|n| n.as_u64())).sum();
            send_json(
                stream,
                200,
                &json!({
                    "state": state,
                    "elapsed_ms": elapsed,
                    "roots": roots,
                    "total_entries": total,
                    "error": error,
                    "has_live_tree": has_live,
                    "mode": mode,
                    "mode_applied": mode_applied,
                }),
            )
        }
        ("POST", "/api/scan/cancel") => {
            let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            if let ScanState::Running(r) = &st.scan {
                r.cancel.store(true, Ordering::Relaxed);
            }
            send_json(stream, 200, &json!({ "ok": true }));
        }
        ("GET", "/api/tree/children") => handle_tree_children(req, stream, shared),
        ("POST", "/api/cleanup/plan") => handle_cleanup_plan(req, stream, shared),
        ("POST", "/api/cleanup/execute") => handle_cleanup_execute(req, stream, shared),
        ("GET", "/api/cleanup/status") => handle_cleanup_status(stream, shared),
        ("POST", "/api/cleanup/cancel") => handle_cleanup_cancel(stream, shared),
        ("GET", "/api/quarantine/list") => handle_quarantine_list(stream, shared),
        ("POST", "/api/quarantine/restore") => handle_quarantine_restore(req, stream, shared),
        ("POST", "/api/quarantine/purge") => handle_quarantine_purge(req, stream, shared),
        ("GET", "/api/audit/list") => handle_audit_list(stream, shared),
        ("GET", "/api/history/snapshots") => handle_history_snapshots(stream, shared),
        ("POST", "/api/history/snapshot/save") => handle_history_snapshot_save(req, stream, shared),
        ("GET", "/api/history/diff") => handle_history_diff(req, stream, shared),
        ("GET", "/api/smart/overview") => handle_smart_overview(stream, shared),
        ("POST", "/api/smart/probe") => handle_smart_probe(stream, shared),
        ("POST", "/api/smart/config") => handle_smart_config(req, stream, shared),
        ("POST", "/api/smart/schedule") => handle_smart_schedule(req, stream, shared),
        ("GET", "/api/uninstall/apps") => handle_uninstall_apps(stream, shared),
        ("GET", "/api/uninstall/startup") => handle_uninstall_startup(stream, shared),
        ("POST", "/api/uninstall/launch") => handle_uninstall_launch(req, stream, shared),
        ("POST", "/api/uninstall/scan-leftovers") => handle_uninstall_scan_leftovers(req, stream, shared),
        ("POST", "/api/uninstall/plan") => handle_uninstall_plan(req, stream, shared),
        ("POST", "/api/uninstall/execute") => handle_uninstall_execute(req, stream, shared),
        ("GET", "/api/uninstall/status") => handle_uninstall_status(stream, shared),
        ("POST", "/api/uninstall/cancel") => handle_uninstall_cancel(stream, shared),
        ("POST", "/api/system/reveal") => handle_system_reveal(req, stream, shared),
        ("POST", "/api/system/check-paths") => handle_system_check_paths(req, stream),
        ("GET", "/api/rules/user") => handle_rules_user_get(stream, shared),
        ("POST", "/api/rules/user/add") => handle_rules_user_add(req, stream, shared),
        ("POST", "/api/rules/user/delete") => handle_rules_user_delete(req, stream, shared),
        ("POST", "/api/shutdown") => {
            let _ = write_response(stream, 200, "application/json; charset=utf-8", br#"{"ok":true}"#);
            STOP.store(true, Ordering::SeqCst);
        }
        _ => err_json(stream, 404, "unknown API endpoint"),
    }
}

// ============================================================================
// Milestone C2: safe cleanup / quarantine / audit APIs
// ============================================================================

fn const_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// F：扫描/清理/卸载计划加载规则时显式传入用户规则文件；仅在文件存在时传入，避免空路径报错。
fn prepare_rules_with_user_rules(shared: &Arc<Shared>) -> Result<PreparedRules, String> {
    let user_rules_path = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.user_rules_path.is_file() {
            Some(st.user_rules_path.clone())
        } else {
            None
        }
    };
    analysis::prepare_rules(user_rules_path.as_deref())
}

fn handle_cleanup_plan(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(arr) = body.get("paths").and_then(|v| v.as_array()) else {
        err_json(stream, 400, "paths 必须是字符串数组");
        return;
    };
    if arr.is_empty() || arr.len() > 500 {
        err_json(stream, 400, "paths 数量必须在 1..=500 之间");
        return;
    }
    let mut selected_paths: Vec<String> = Vec::with_capacity(arr.len());
    for item in arr {
        match item.as_str() {
            Some(s) if !s.trim().is_empty() => selected_paths.push(s.to_string()),
            _ => {
                err_json(stream, 400, "paths 中存在非字符串或空路径");
                return;
            }
        }
    }
    let (report_value, report_source) = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        (st.report.clone(), st.report_source.clone())
    };
    let Some(report_value) = report_value else {
        err_json(stream, 400, "尚无分析报告，无法生成清理计划；请先加载报告或完成扫描");
        return;
    };
    let sugg_value = report_value
        .get("suggestions")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let suggestions: Vec<SuggestionRow> = match serde_json::from_value(sugg_value) {
        Ok(v) => v,
        Err(e) => {
            err_json(stream, 400, format!("当前报告的 suggestions 无法解析为清理建议: {e}"));
            return;
        }
    };
    let rules = match prepare_rules_with_user_rules(shared) {
        Ok(p) => p,
        Err(msg) => {
            err_json(stream, 500, format!("规则加载失败: {msg}"));
            return;
        }
    };
    let plan = match cleanup::create_plan(&suggestions, &selected_paths, &rules, report_source) {
        Ok(p) => p,
        Err(msg) => {
            err_json(stream, 400, format!("生成清理计划失败: {msg}"));
            return;
        }
    };
    {
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(st.cleanup_job, CleanupJobState::Running { .. }) {
            err_json(stream, 409, "已有清理任务正在运行，无法生成新计划");
            return;
        }
        st.active_plan = Some(plan.clone());
    }
    match serde_json::to_value(&plan) {
        Ok(v) => send_json(stream, 200, &v),
        Err(e) => err_json(stream, 500, format!("序列化清理计划失败: {e}")),
    }
}

fn handle_cleanup_execute(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(plan_id) = body.get("plan_id").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 plan_id 字段");
        return;
    };
    let Some(approval_token_str) = body.get("approval_token").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 approval_token 字段");
        return;
    };
    let approval_token = approval_token_str.to_string();
    let Some(allow_irreversible) = body.get("allow_irreversible").and_then(|v| v.as_bool()) else {
        err_json(stream, 400, "缺少布尔字段 allow_irreversible");
        return;
    };

    let (plan, cfg, recycle) = {
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(st.scan, ScanState::Running(_)) {
            err_json(stream, 409, "已有扫描正在运行，请等待扫描结束后再执行清理");
            return;
        }
        if matches!(st.cleanup_job, CleanupJobState::Running { .. }) {
            err_json(stream, 409, "已有清理任务正在运行");
            return;
        }
        let Some(active) = st.active_plan.as_ref() else {
            err_json(stream, 400, "当前没有待执行的清理计划，请重新预览生成计划");
            return;
        };
        if active.plan_id != plan_id {
            err_json(stream, 400, format!("plan_id 不匹配：当前待执行计划为 {}", active.plan_id));
            return;
        }
        let active = st.active_plan.as_ref().expect("checked");
        if active.consumed {
            err_json(stream, 400, "清理计划已被执行过，拒绝重放，请重新预览生成计划");
            return;
        }
        if !const_time_eq(approval_token.as_bytes(), active.approval_token.as_bytes()) {
            err_json(stream, 400, "审批令牌 approval_token 不匹配，拒绝执行");
            return;
        }
        let now_ms = epoch_ms() as u64;
        if now_ms > active.expires_ms {
            err_json(
                stream,
                400,
                format!("清理计划已过期（当前 {now_ms} ms，过期时间 {} ms），请重新预览生成计划", active.expires_ms),
            );
            return;
        }
        let effective_irreversible = active.has_irreversible
            || active
                .items
                .iter()
                .any(|it| !it.recoverable || it.action == Action::EmptyRecycleBin);
        if effective_irreversible && !allow_irreversible {
            err_json(stream, 400, "清理计划包含不可逆项（清空回收站），必须显式勾选确认并传 allow_irreversible=true");
            return;
        }
        let plan = st.active_plan.take().expect("active plan present");
        let cfg = st.cleanup_cfg.clone();
        let recycle = Arc::clone(&st.recycle_backend);
        let cancel = Arc::new(AtomicBool::new(false));
        let mut action_keys: Vec<&'static str> = vec![""; plan.items.len()];
        for it in &plan.items {
            if it.index < action_keys.len() {
                action_keys[it.index] = action_key(it.action);
            }
        }
        st.cleanup_job = CleanupJobState::Running {
            plan_id: plan.plan_id.clone(),
            started_ms: epoch_ms() as u64,
            total: plan.items.len(),
            done: 0,
            current_path: String::new(),
            current_action: String::new(),
            action_keys,
            cancel: cancel.clone(),
        };
        (plan, cfg, recycle)
    };

    let shared2 = Arc::clone(shared);
    std::thread::spawn(move || {
        let mut plan = plan;
        let cancel = {
            let st = shared2.state.lock().unwrap_or_else(|e| e.into_inner());
            match &st.cleanup_job {
                CleanupJobState::Running { cancel, .. } => cancel.clone(),
                _ => Arc::new(AtomicBool::new(false)),
            }
        };
        let mut progress = |item_index: usize, path: &str, status: &str| {
            let mut st = shared2.state.lock().unwrap_or_else(|e| e.into_inner());
            if let CleanupJobState::Running { done, total, current_path, current_action, action_keys, .. } = &mut st.cleanup_job {
                *current_path = path.to_string();
                if let Some(k) = action_keys.get(item_index) {
                    *current_action = (*k).to_string();
                }
                // "running" 只表示“开始处理该条”，完成计数只在最终结果状态回调时前移。
                if status != "running" {
                    *done = (*done).max(item_index.saturating_add(1)).min(*total);
                }
            }
        };
        let result = cleanup::execute_plan(
            &mut plan,
            &approval_token,
            allow_irreversible,
            &cfg,
            recycle.as_ref(),
            &cancel,
            &mut progress,
        );
        let mut st = shared2.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cleanup_job = match result {
            Ok(report) => CleanupJobState::Completed(report),
            Err(msg) => CleanupJobState::Failed(msg),
        };
    });
    send_json(
        stream,
        202,
        &json!({ "ok": true, "state": "running", "plan_id": plan_id }),
    );
}

fn handle_cleanup_status(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
    let value = match &st.cleanup_job {
        CleanupJobState::Idle => json!({
            "state": "idle",
            "plan_id": Value::Null,
            "total": 0,
            "done": 0,
            "current_path": "",
            "current_action": "",
            "elapsed_ms": 0,
            "report": Value::Null,
            "error": Value::Null,
        }),
        CleanupJobState::Running { plan_id, started_ms, total, done, current_path, current_action, .. } => json!({
            "state": "running",
            "plan_id": plan_id,
            "started_ms": started_ms,
            "elapsed_ms": epoch_ms().saturating_sub(*started_ms as u128) as u64,
            "total": total,
            "done": done,
            "current_path": current_path,
            "current_action": current_action,
            "report": Value::Null,
            "error": Value::Null,
        }),
        CleanupJobState::Completed(report) => {
            let report_val = serde_json::to_value(report).unwrap_or(Value::Null);
            json!({
                "state": "completed",
                "plan_id": report.plan_id,
                "total": report.results.len(),
                "done": report.results.len(),
                "current_path": "",
                "current_action": "",
                "elapsed_ms": 0,
                "report": report_val,
                "error": Value::Null,
            })
        }
        CleanupJobState::Failed(msg) => json!({
            "state": "failed",
            "plan_id": Value::Null,
            "total": 0,
            "done": 0,
            "current_path": "",
            "current_action": "",
            "elapsed_ms": 0,
            "report": Value::Null,
            "error": msg,
        }),
    };
    send_json(stream, 200, &value);
}

fn handle_cleanup_cancel(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
    if let CleanupJobState::Running { cancel, .. } = &st.cleanup_job {
        cancel.store(true, Ordering::Relaxed);
    }
    send_json(stream, 200, &json!({ "ok": true }));
}

fn handle_quarantine_list(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let cfg = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cleanup_cfg.clone()
    };
    match cleanup::list_quarantine_batches(&cfg) {
        Ok(batches) => match serde_json::to_value(&batches) {
            Ok(v) => send_json(stream, 200, &json!({ "ok": true, "batches": v })),
            Err(e) => err_json(stream, 500, format!("序列化隔离批次失败: {e}")),
        },
        Err(msg) => err_json(stream, 400, msg),
    }
}

fn handle_quarantine_restore(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(batch_id) = body.get("batch_id").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 batch_id 字段");
        return;
    };
    let Some(item_index) = body.get("item_index").and_then(|v| v.as_u64()) else {
        err_json(stream, 400, "缺少整数 item_index 字段");
        return;
    };
    let cfg = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cleanup_cfg.clone()
    };
    match cleanup::restore_quarantine_item(&cfg, batch_id, item_index as usize) {
        Ok(result) => match serde_json::to_value(&result) {
            Ok(v) => send_json(stream, 200, &v),
            Err(e) => err_json(stream, 500, format!("序列化还原结果失败: {e}")),
        },
        Err(msg) => err_json(stream, 400, msg),
    }
}

fn handle_quarantine_purge(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(batch_id) = body.get("batch_id").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 batch_id 字段");
        return;
    };
    let Some(confirm_batch_id) = body.get("confirm_batch_id").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 confirm_batch_id 字段（需显式二次确认）");
        return;
    };
    if confirm_batch_id != batch_id {
        err_json(stream, 400, "confirm_batch_id 与 batch_id 不一致，拒绝永久释放");
        return;
    }
    let cfg = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cleanup_cfg.clone()
    };
    match cleanup::purge_quarantine_batch(&cfg, batch_id) {
        Ok(result) => match serde_json::to_value(&result) {
            Ok(v) => send_json(stream, 200, &v),
            Err(e) => err_json(stream, 500, format!("序列化释放结果失败: {e}")),
        },
        Err(msg) => err_json(stream, 400, msg),
    }
}

fn handle_audit_list(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let cfg = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cleanup_cfg.clone()
    };
    match cleanup::list_audit_logs(&cfg, 50) {
        Ok(logs) => send_json(stream, 200, &json!({ "ok": true, "logs": logs })),
        Err(msg) => err_json(stream, 400, msg),
    }
}

// ============================================================================
// Milestone E1: deep uninstall / four-dimension leftover scan & safe cleanup APIs
// ============================================================================

fn uninstall_parts(shared: &Arc<Shared>) -> (Arc<dyn UninstallOpsBackend + Send + Sync>, UninstallScanRoots) {
    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
    (Arc::clone(&st.uninstall_ops), st.uninstall_roots.clone())
}

fn find_installed_app(app_id: &str, ops: &dyn UninstallOpsBackend) -> Option<uninstall::UninstallAppEntry> {
    ops.enumerate_apps().into_iter().find(|a| a.app_id == app_id)
}

fn handle_uninstall_apps(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let (ops, _) = uninstall_parts(shared);
    let apps = ops.enumerate_apps();
    let total = apps.len();
    let protected_count = apps.iter().filter(|a| a.is_protected).count();
    match serde_json::to_value(&apps) {
        Ok(v) => send_json(
            stream,
            200,
            &json!({ "ok": true, "apps": v, "total": total, "protected_count": protected_count }),
        ),
        Err(e) => err_json(stream, 500, format!("序列化已安装软件列表失败: {e}")),
    }
}

fn handle_uninstall_startup(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let (ops, roots) = uninstall_parts(shared);
    let items = uninstall::list_startup_items_with_ops(ops.as_ref(), &roots);
    match serde_json::to_value(&items) {
        Ok(v) => send_json(stream, 200, &json!({ "ok": true, "items": v })),
        Err(e) => err_json(stream, 500, format!("序列化开机自启项失败: {e}")),
    }
}

fn handle_uninstall_launch(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(app_id) = body.get("app_id").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 app_id 字段");
        return;
    };
    if app_id.is_empty() || app_id.len() > 512 {
        err_json(stream, 400, "app_id 非法");
        return;
    }
    let (ops, _) = uninstall_parts(shared);
    let Some(app) = find_installed_app(app_id, ops.as_ref()) else {
        err_json(stream, 400, "app_id 不在当前只读枚举的已安装软件白名单中");
        return;
    };
    match uninstall::launch_official_uninstaller(&app, ops.as_ref()) {
        Ok(launched) => send_json(
            stream,
            200,
            &json!({
                "ok": true,
                "app_id": app.app_id,
                "display_name": app.display_name,
                "program": launched.program,
                "args": launched.args,
                "is_msi": launched.is_msi,
                "message": "已非阻塞拉起官方卸载器；请在弹出的官方卸载向导中人工确认操作",
            }),
        ),
        Err(msg) => err_json(stream, 400, msg),
    }
}

fn handle_uninstall_scan_leftovers(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(app_id) = body.get("app_id").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 app_id 字段");
        return;
    };
    let (ops, roots) = uninstall_parts(shared);
    let all_apps = ops.enumerate_apps();
    let Some(app) = all_apps.iter().find(|a| a.app_id == app_id).cloned() else {
        err_json(stream, 400, "app_id 不在当前只读枚举的已安装软件白名单中");
        return;
    };
    let started = Instant::now();
    let candidates = uninstall::scan_app_leftovers(&app, &all_apps, &roots, ops.as_ref());
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let mut low = 0usize;
    let mut medium = 0usize;
    let mut high = 0usize;
    let mut executable_count = 0usize;
    for c in &candidates {
        match c.confidence.as_str() {
            "high" => high += 1,
            "medium" => medium += 1,
            _ => low += 1,
        }
        if c.executable {
            executable_count += 1;
        }
    }
    {
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(st.uninstall_job, UninstallJobState::Running { .. }) {
            err_json(stream, 409, "已有卸载残留清理任务正在运行，请等待结束后再扫描");
            return;
        }
        st.last_leftover_scan = Some((app.app_id.clone(), candidates.clone()));
        st.active_leftover_plan = None;
    }
    match serde_json::to_value(&candidates) {
        Ok(v) => {
            let app_value = serde_json::to_value(&app).unwrap_or(Value::Null);
            send_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "app_id": app.app_id,
                    "display_name": app.display_name,
                    "app": app_value,
                    "is_protected": app.is_protected,
                    "elapsed_ms": elapsed_ms,
                    "total": candidates.len(),
                    "executable_count": executable_count,
                    "confidence_counts": { "high": high, "medium": medium, "low": low },
                    "candidates": v,
                }),
            );
        }
        Err(e) => err_json(stream, 500, format!("序列化残留候选失败: {e}")),
    }
}

fn handle_uninstall_plan(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(app_id) = body.get("app_id").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 app_id 字段");
        return;
    };
    let Some(arr) = body.get("candidate_ids").and_then(|v| v.as_array()) else {
        err_json(stream, 400, "candidate_ids 必须是字符串数组");
        return;
    };
    if arr.is_empty() || arr.len() > 500 {
        err_json(stream, 400, "candidate_ids 数量必须在 1..=500 之间");
        return;
    }
    let mut candidate_ids: Vec<String> = Vec::with_capacity(arr.len());
    for item in arr {
        match item.as_str() {
            Some(s) if !s.trim().is_empty() => candidate_ids.push(s.to_string()),
            _ => {
                err_json(stream, 400, "candidate_ids 中存在非字符串或空值");
                return;
            }
        }
    }
    let (ops, cached, job_running) = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        (
            Arc::clone(&st.uninstall_ops),
            st.last_leftover_scan.clone(),
            matches!(st.uninstall_job, UninstallJobState::Running { .. }),
        )
    };
    if job_running {
        err_json(stream, 409, "已有卸载残留清理任务正在运行，无法生成新计划");
        return;
    }
    let Some((cached_app_id, candidates)) = cached else {
        err_json(stream, 400, "尚无残留扫描缓存，请先调用 /api/uninstall/scan-leftovers");
        return;
    };
    if cached_app_id != app_id {
        err_json(stream, 400, "残留扫描缓存与 app_id 不一致，请重新扫描该软件");
        return;
    }
    let Some(app) = find_installed_app(app_id, ops.as_ref()) else {
        err_json(stream, 400, "app_id 不在当前只读枚举的已安装软件白名单中");
        return;
    };
    let rules = match prepare_rules_with_user_rules(shared) {
        Ok(p) => p,
        Err(msg) => {
            err_json(stream, 500, format!("规则加载失败: {msg}"));
            return;
        }
    };
    let plan = match uninstall::create_leftover_plan(&app, &candidates, &candidate_ids, &rules) {
        Ok(p) => p,
        Err(msg) => {
            err_json(stream, 400, format!("生成残留清理计划失败: {msg}"));
            return;
        }
    };
    {
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(st.uninstall_job, UninstallJobState::Running { .. }) {
            err_json(stream, 409, "已有卸载残留清理任务正在运行，无法生成新计划");
            return;
        }
        st.active_leftover_plan = Some(plan.clone());
    }
    match serde_json::to_value(&plan) {
        Ok(mut v) => {
            if let Some(obj) = v.as_object_mut() {
                obj.insert("ok".to_string(), Value::Bool(true));
            }
            send_json(stream, 200, &v);
        }
        Err(e) => err_json(stream, 500, format!("序列化残留清理计划失败: {e}")),
    }
}

fn handle_uninstall_execute(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(plan_id) = body.get("plan_id").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 plan_id 字段");
        return;
    };
    let Some(approval_token_str) = body.get("approval_token").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 approval_token 字段");
        return;
    };
    let approval_token = approval_token_str.to_string();

    let (plan, cfg, ops, cancel, plan_id_out) = {
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(st.uninstall_job, UninstallJobState::Running { .. }) {
            err_json(stream, 409, "已有卸载残留清理任务正在运行");
            return;
        }
        let Some(active) = st.active_leftover_plan.as_ref() else {
            err_json(stream, 400, "当前没有待执行的残留清理计划，请重新生成计划");
            return;
        };
        if active.plan_id != plan_id {
            err_json(stream, 400, format!("plan_id 不匹配：当前待执行计划为 {}", active.plan_id));
            return;
        }
        if active.consumed {
            err_json(stream, 400, "残留清理计划已被执行过，拒绝重放，请重新扫描并生成计划");
            return;
        }
        if !const_time_eq(approval_token.as_bytes(), active.approval_token.as_bytes()) {
            err_json(stream, 400, "审批令牌 approval_token 不匹配，拒绝执行");
            return;
        }
        let now_ms = epoch_ms() as u64;
        if now_ms > active.expires_ms {
            err_json(
                stream,
                400,
                format!("残留清理计划已过期（当前 {now_ms} ms，过期时间 {} ms），请重新生成计划", active.expires_ms),
            );
            return;
        }
        if active.items.is_empty() {
            err_json(stream, 400, "残留清理计划没有可执行项，拒绝执行");
            return;
        }
        let plan = st.active_leftover_plan.take().expect("active leftover plan present");
        let cfg = st.cleanup_cfg.clone();
        let ops = Arc::clone(&st.uninstall_ops);
        let cancel = Arc::new(AtomicBool::new(false));
        let plan_id_out = plan.plan_id.clone();
        st.uninstall_job = UninstallJobState::Running {
            plan_id: plan.plan_id.clone(),
            started_ms: now_ms,
            total: plan.items.len(),
            done: 0,
            current_target: String::new(),
            cancel: cancel.clone(),
        };
        (plan, cfg, ops, cancel, plan_id_out)
    };

    let shared2 = Arc::clone(shared);
    std::thread::spawn(move || {
        let mut plan = plan;
        let mut progress = |item_index: usize, target: &str, status: &str| {
            let mut st = shared2.state.lock().unwrap_or_else(|e| e.into_inner());
            if let UninstallJobState::Running { done, total, current_target, .. } = &mut st.uninstall_job {
                *current_target = target.to_string();
                if status != "running" {
                    *done = (*done).max(item_index.saturating_add(1)).min(*total);
                }
            }
        };
        let result = uninstall::execute_leftover_plan(
            &mut plan,
            &approval_token,
            &cfg,
            ops.as_ref(),
            &cancel,
            &mut progress,
        );
        let mut st = shared2.state.lock().unwrap_or_else(|e| e.into_inner());
        st.uninstall_job = match result {
            Ok(report) => UninstallJobState::Completed(report),
            Err(msg) => UninstallJobState::Failed(msg),
        };
    });
    send_json(
        stream,
        202,
        &json!({ "ok": true, "state": "running", "plan_id": plan_id_out }),
    );
}

fn handle_uninstall_status(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
    let now_ms = epoch_ms() as u64;
    let value = match &st.uninstall_job {
        UninstallJobState::Idle => json!({
            "ok": true,
            "state": "idle",
            "phase": "idle",
            "plan_id": Value::Null,
            "started_ms": Value::Null,
            "total": 0,
            "done": 0,
            "current_target": "",
            "elapsed_ms": 0,
            "report": Value::Null,
            "error": Value::Null,
        }),
        UninstallJobState::Running { plan_id, started_ms, total, done, current_target, .. } => json!({
            "ok": true,
            "state": "running",
            "phase": "running",
            "plan_id": plan_id,
            "started_ms": started_ms,
            "total": total,
            "done": done,
            "current_target": current_target,
            "elapsed_ms": now_ms.saturating_sub(*started_ms),
            "report": Value::Null,
            "error": Value::Null,
        }),
        UninstallJobState::Completed(report) => {
            let report_val = serde_json::to_value(report).unwrap_or(Value::Null);
            let total = report.results.len();
            json!({
                "ok": true,
                "state": "completed",
                "phase": "done",
                "plan_id": report.plan_id,
                "started_ms": report.started_ms,
                "total": total,
                "done": total,
                "current_target": "",
                "elapsed_ms": report.finished_ms.saturating_sub(report.started_ms),
                "report": report_val,
                "error": Value::Null,
            })
        }
        UninstallJobState::Failed(msg) => json!({
            "ok": true,
            "state": "failed",
            "phase": "failed",
            "plan_id": Value::Null,
            "started_ms": Value::Null,
            "total": 0,
            "done": 0,
            "current_target": "",
            "elapsed_ms": 0,
            "report": Value::Null,
            "error": msg,
        }),
    };
    send_json(stream, 200, &value);
}

fn handle_uninstall_cancel(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
    if let UninstallJobState::Running { cancel, .. } = &st.uninstall_job {
        cancel.store(true, Ordering::Relaxed);
    }
    send_json(stream, 200, &json!({ "ok": true }));
}

// ============================================================================
// Milestone D1: local capacity snapshots / growth tracing & NVMe SMART health APIs
// ============================================================================

fn history_cfg_of(shared: &Arc<Shared>) -> HistoryConfig {
    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
    st.history_cfg.clone()
}

fn smart_parts(shared: &Arc<Shared>) -> (HistoryConfig, Arc<dyn SmartElevationBackend + Send + Sync>) {
    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
    (st.history_cfg.clone(), Arc::clone(&st.smart_backend))
}

fn send_overview(stream: &mut TcpStream, overview: &smart::SmartOverview) {
    match serde_json::to_value(overview) {
        Ok(v) => send_json(stream, 200, &v),
        Err(e) => err_json(stream, 500, format!("序列化 SMART 总览失败: {e}")),
    }
}

fn handle_history_snapshots(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let cfg = history_cfg_of(shared);
    match history::list_snapshots(&cfg) {
        Ok(list) => send_json(stream, 200, &json!({ "ok": true, "snapshots": list })),
        Err(msg) => err_json(stream, 500, msg),
    }
}

fn handle_history_snapshot_save(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let mut note: Option<String> = None;
    if !req.body.is_empty() {
        let body = match req.body_json() {
            Ok(v) => v,
            Err(msg) => {
                err_json(stream, 400, msg);
                return;
            }
        };
        match body.get("note") {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) => note = Some(s.clone()),
            Some(_) => {
                err_json(stream, 400, "note 必须是字符串");
                return;
            }
        }
    }
    let (report, source, cfg) = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        (st.report.clone(), st.report_source.clone().unwrap_or_default(), st.history_cfg.clone())
    };
    let Some(report) = report else {
        err_json(stream, 400, "尚无分析报告，请先加载报告或启动扫描后再保存容量快照");
        return;
    };
    let source_kind = if source == "live_scan" { "live_scan" } else { "imported_report" };
    match history::save_snapshot_from_report(&cfg, &report, source_kind, note) {
        Ok(summary) => match serde_json::to_value(&summary) {
            Ok(v) => send_json(stream, 200, &v),
            Err(e) => err_json(stream, 500, format!("序列化快照摘要失败: {e}")),
        },
        Err(msg) => err_json(stream, 500, msg),
    }
}

fn handle_history_diff(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let (Some(from_id), Some(to_id)) = (req.query_get("from"), req.query_get("to")) else {
        err_json(stream, 400, "缺少 from 或 to 查询参数（两份快照的 snapshot_id）");
        return;
    };
    if !history::snapshot_id_valid(from_id) || !history::snapshot_id_valid(to_id) {
        err_json(stream, 400, "非法 snapshot_id：仅允许 A-Za-z0-9_-（长度 1..=128）");
        return;
    }
    let cfg = history_cfg_of(shared);
    let load_one = |id: &str| -> Result<StorageSnapshot, (u16, String)> {
        match history::load_snapshot(&cfg, id) {
            Ok(s) => Ok(s),
            Err(msg) => {
                if msg.starts_with(history::SNAPSHOT_NOT_FOUND_PREFIX) {
                    Err((404, msg))
                } else {
                    Err((400, msg))
                }
            }
        }
    };
    let from = match load_one(from_id) {
        Ok(s) => s,
        Err((code, msg)) => {
            err_json(stream, code, msg);
            return;
        }
    };
    let to = match load_one(to_id) {
        Ok(s) => s,
        Err((code, msg)) => {
            err_json(stream, code, msg);
            return;
        }
    };
    let diff = history::diff_snapshots(&from, &to);
    match serde_json::to_value(&diff) {
        Ok(v) => send_json(stream, 200, &v),
        Err(e) => err_json(stream, 500, format!("序列化快照对比失败: {e}")),
    }
}

fn handle_smart_overview(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let (cfg, backend) = smart_parts(shared);
    let live = backend.basic_probe();
    let task = backend.task_status();
    let overview = smart::evaluate_smart_overview(&cfg, &live, task);
    match serde_json::to_value(&overview) {
        Ok(v) => send_json(stream, 200, &json!({ "ok": true, "overview": v })),
        Err(e) => err_json(stream, 500, format!("序列化 SMART 总览失败: {e}")),
    }
}

fn handle_smart_probe(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let (cfg, backend) = smart_parts(shared);
    match backend.run_elevated_probe(&cfg) {
        Ok(_sample) => {
            let live = backend.basic_probe();
            let task = backend.task_status();
            let overview = smart::evaluate_smart_overview(&cfg, &live, task);
            send_overview(stream, &overview);
        }
        Err(msg) => err_json(stream, 400, msg),
    }
}

fn handle_smart_config(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(disk_key) = body.get("disk_key").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 disk_key 字符串字段");
        return;
    };
    let Some(rated_tbw_tb) = body.get("rated_tbw_tb").and_then(|v| v.as_f64()) else {
        err_json(stream, 400, "缺少数值字段 rated_tbw_tb");
        return;
    };
    let (cfg, backend) = smart_parts(shared);
    if let Err(msg) = smart::set_disk_tbw_override(&cfg, disk_key, rated_tbw_tb) {
        err_json(stream, 400, msg);
        return;
    }
    let live = backend.basic_probe();
    let task = backend.task_status();
    let overview = smart::evaluate_smart_overview(&cfg, &live, task);
    send_overview(stream, &overview);
}

fn handle_smart_schedule(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(enabled) = body.get("enabled").and_then(|v| v.as_bool()) else {
        err_json(stream, 400, "缺少布尔字段 enabled");
        return;
    };
    let (cfg, backend) = smart_parts(shared);
    match backend.set_daily_task(enabled, &cfg) {
        Ok(status) => match serde_json::to_value(&status) {
            Ok(v) => send_json(stream, 200, &v),
            Err(e) => err_json(stream, 500, format!("序列化计划任务状态失败: {e}")),
        },
        Err(msg) => err_json(stream, 400, msg),
    }
}

fn opt_int(body: &Value, key: &str, default: u64, lo: u64, hi: u64) -> Result<u64, String> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => match v.as_u64() {
            Some(n) if n >= lo && n <= hi => Ok(n),
            _ => Err(format!("参数 {key} 必须是 {lo}..={hi} 的整数")),
        },
    }
}

// ============================================================================
// MG UX subtask 2 (T002): partial directory / single-drive fast rescan
// ============================================================================

const SCAN_MODE_REPLACE: &str = "replace";
const SCAN_MODE_MERGE_ROOTS: &str = "merge_roots";
const SCAN_MODE_REFRESH_SUBDIR: &str = "refresh_subdir";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    Replace,
    MergeRoots,
    RefreshSubdir,
}

impl ScanMode {
    fn parse(value: Option<&Value>) -> Result<Self, String> {
        match value {
            None | Some(Value::Null) => Ok(ScanMode::Replace),
            Some(Value::String(s)) => match s.as_str() {
                SCAN_MODE_REPLACE => Ok(ScanMode::Replace),
                SCAN_MODE_MERGE_ROOTS => Ok(ScanMode::MergeRoots),
                SCAN_MODE_REFRESH_SUBDIR => Ok(ScanMode::RefreshSubdir),
                other => Err(format!("mode 必须是 \"replace\"、\"merge_roots\" 或 \"refresh_subdir\" 之一，收到: {other}")),
            },
            Some(_) => Err("mode 必须是字符串（\"replace\" / \"merge_roots\" / \"refresh_subdir\"）".to_string()),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            ScanMode::Replace => SCAN_MODE_REPLACE,
            ScanMode::MergeRoots => SCAN_MODE_MERGE_ROOTS,
            ScanMode::RefreshSubdir => SCAN_MODE_REFRESH_SUBDIR,
        }
    }
}

/// 保留的实时扫描参数（增量重扫未显式传 top/min_suggest_mb/file_node_mb/max_entries 时沿用）。
#[derive(Debug, Clone)]
struct RetainedScanParams {
    top: usize,
    min_suggest_bytes: u64,
    file_node_bytes: u64,
    max_entries: u64,
}

impl Default for RetainedScanParams {
    fn default() -> Self {
        Self { top: 50, min_suggest_bytes: 50 * 1024 * 1024, file_node_bytes: 16 * 1024 * 1024, max_entries: 20_000_000 }
    }
}

/// T002：扫描线程要执行的工作种类（在请求阶段结合当前保留状态确定）。
enum ScanWorkPlan {
    /// 全量替换：默认 replace；也用于无既有实时状态的 merge_roots，以及无既有扫描覆盖的 refresh_subdir 独立扫描。
    ReplaceAll { scan_paths: Vec<PathBuf> },
    /// 只重扫请求的 roots，与既有保留根合并后重建报告。
    MergeRoots { scan_paths: Vec<PathBuf> },
    /// 只重扫既有实时根内的一个目录，替换其子树并向上传播汇总。
    RefreshSplice { target: String, root_idx: usize, node_idx: usize },
    /// 目标目录经 symlink_metadata 确认缺失：从既有实时树中移除该子树（或清零整根）。
    RefreshRemove { target: String, root_idx: usize, node_idx: usize },
}

/// 只读逐级探测目标目录状态（从盘符根逐分量 `symlink_metadata`，不枚举、不跟随重解析点）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum DirProbe {
    OkDir,
    Missing,
    /// 任意分量（含最终分量）是重解析点：refresh_subdir 一律拒绝，避免穿过 junction/symlink 重扫。
    ReparseBlocked { path: String },
    NotDir,
    Error(String),
}

fn probe_local_directory(norm: &str) -> DirProbe {
    if norm.len() < 3 {
        return DirProbe::Error(format!("非法规范化路径: {norm}"));
    }
    let drive_root = &norm[..3];
    let rest = &norm[3..];
    let comps: Vec<&str> = if rest.is_empty() { Vec::new() } else { rest.split('\\').filter(|s| !s.is_empty()).collect() };
    let mut cur = PathBuf::from(drive_root);
    if comps.is_empty() {
        return match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if is_reparse_metadata(&md) {
                    return DirProbe::ReparseBlocked { path: cur.display().to_string() };
                }
                if md.is_dir() {
                    DirProbe::OkDir
                } else {
                    DirProbe::NotDir
                }
            }
            Err(e) if error_is_not_found(&e) => DirProbe::Missing,
            Err(e) => DirProbe::Error(format!("无法读取路径属性 {}: {e}", cur.display())),
        };
    }
    for (i, comp) in comps.iter().enumerate() {
        cur.push(comp);
        let is_final = i + 1 == comps.len();
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if is_reparse_metadata(&md) {
                    return DirProbe::ReparseBlocked { path: cur.display().to_string() };
                }
                if !md.is_dir() {
                    return if is_final { DirProbe::NotDir } else { DirProbe::Missing };
                }
                if is_final {
                    return DirProbe::OkDir;
                }
            }
            Err(e) if error_is_not_found(&e) => return DirProbe::Missing,
            Err(e) => return DirProbe::Error(format!("无法读取路径属性 {}: {e}", cur.display())),
        }
    }
    DirProbe::Error("内部状态：目录探测未完成".to_string())
}

fn is_drive_root_display(p: &str) -> bool {
    let b = p.as_bytes();
    p.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

fn root_drive_letter(root: &str) -> Option<char> {
    let b = root.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some(b[0].to_ascii_uppercase() as char)
    } else {
        None
    }
}

fn volume_serial_key_of_root(root: &str) -> Option<u32> {
    let letter = root_drive_letter(root)?;
    drives::volume_serial_for_root(&format!("{letter}:\\"))
}

/// 拒绝同一物理卷通过不同盘符映射（如 subst X:\ -> E:\）重复进入同一份实时状态，保持既有 subst 排除语义。
fn is_same_volume_via_other_drive_mapping(existing_root: &str, target_root: &str) -> bool {
    let (Some(a), Some(b)) = (root_drive_letter(existing_root), root_drive_letter(target_root)) else { return false };
    if a == b {
        return false;
    }
    match (volume_serial_key_of_root(existing_root), volume_serial_key_of_root(target_root)) {
        (Some(sa), Some(sb)) => sa != 0 && sa == sb,
        _ => false,
    }
}

/// 自动保存容量快照策略：请求模式为 replace / merge_roots，或请求根全部是盘符根时保存；
/// refresh_subdir 的独立单目录回退扫描（非盘符根）不写入全盘容量历史，避免污染历史趋势。
fn should_auto_save_history(requested: ScanMode, roots: &[String]) -> bool {
    match requested {
        ScanMode::Replace | ScanMode::MergeRoots => true,
        ScanMode::RefreshSubdir => !roots.is_empty() && roots.iter().all(|r| is_drive_root_display(r)),
    }
}

/// 在保留的实时状态中查找覆盖 target 的根及目录节点索引（路径分量边界 + ASCII 大小写不敏感）。
/// 仅匹配 NODE_DIR / NODE_INACCESSIBLE 节点（后者说明上次无法打开，本次可重新打开并替换）。
fn locate_refresh_target(live_roots: &[RootScanResult], live_trees: &[LiveRoot], target: &str) -> Option<(usize, usize)> {
    if live_roots.len() != live_trees.len() {
        return None;
    }
    let target_trim = target.trim_end_matches('\\');
    for (i, lr) in live_trees.iter().enumerate() {
        if !live_roots[i].root.eq_ignore_ascii_case(&lr.root) {
            continue;
        }
        if !is_same_or_nested(&lr.root, target) {
            continue;
        }
        let root_trim = lr.root.trim_end_matches('\\');
        if target_trim.len() == root_trim.len() {
            if target_trim.eq_ignore_ascii_case(root_trim) {
                return Some((i, 0));
            }
            continue;
        }
        if target_trim.len() < root_trim.len() || !target_trim.is_char_boundary(root_trim.len()) {
            continue;
        }
        let rel = &target_trim[root_trim.len()..];
        let rel = rel.strip_prefix('\\')?;
        let comps: Vec<&str> = rel.split('\\').filter(|s| !s.is_empty()).collect();
        if comps.is_empty() {
            return Some((i, 0));
        }
        let mut cur = 0usize;
        for comp in comps {
            let child = lr.tree.children_of(cur).into_iter().find(|&j| {
                let nd = &lr.tree.nodes[j];
                (nd.kind == NODE_DIR || nd.kind == NODE_INACCESSIBLE) && nd.name.eq_ignore_ascii_case(comp)
            });
            match child {
                Some(j) => cur = j,
                None => return None,
            }
        }
        return Some((i, cur));
    }
    None
}

/// 请求阶段校验 merge_roots 与既有保留根的兼容性；返回 Err 时调用方回 400。
fn validate_merge_roots_overlap(existing_roots: &[RootScanResult], requested: &[String]) -> Result<(), String> {
    for target in requested {
        if existing_roots.iter().any(|m| m.root.eq_ignore_ascii_case(target)) {
            continue;
        }
        if let Some(holder) = existing_roots.iter().find(|m| is_same_or_nested(&m.root, target)) {
            return Err(format!(
                "根路径 {target} 位于已扫描根 {} 内部；单目录快速重扫请使用 mode=\"refresh_subdir\"，全量重扫请使用 mode=\"replace\"",
                holder.root
            ));
        }
        if let Some(mapped) = existing_roots.iter().find(|m| is_same_volume_via_other_drive_mapping(&m.root, target)) {
            return Err(format!(
                "根路径 {target} 与已扫描根 {} 属于同一物理卷但盘符不同（疑似 subst 映射），已拒绝重复扫描",
                mapped.root
            ));
        }
    }
    Ok(())
}

/// 请求阶段规划扫描工作并确定实际应用模式（纯函数，可单测）。
fn plan_scan_work(
    mode: ScanMode,
    existing_roots: Option<&[RootScanResult]>,
    live_trees: Option<&[LiveRoot]>,
    roots: &[PathBuf],
    validated: &[String],
    probe: Option<&DirProbe>,
) -> Result<(ScanWorkPlan, &'static str), (u16, String)> {
    let live = match (existing_roots, live_trees) {
        (Some(r), Some(t)) if r.len() == t.len() => Some((r, t)),
        _ => None,
    };
    match mode {
        ScanMode::Replace => Ok((ScanWorkPlan::ReplaceAll { scan_paths: roots.to_vec() }, SCAN_MODE_REPLACE)),
        ScanMode::MergeRoots => {
            if let Some((existing, _)) = live {
                validate_merge_roots_overlap(existing, validated).map_err(|msg| (400u16, format!("无效的 merge_roots: {msg}")))?;
                Ok((ScanWorkPlan::MergeRoots { scan_paths: roots.to_vec() }, SCAN_MODE_MERGE_ROOTS))
            } else {
                // 无既有实时扫描：干净地退化为独立全量扫描，并如实报告 mode_applied = replace。
                Ok((ScanWorkPlan::ReplaceAll { scan_paths: roots.to_vec() }, SCAN_MODE_REPLACE))
            }
        }
        ScanMode::RefreshSubdir => {
            if validated.len() != 1 || roots.len() != 1 {
                return Err((400, "refresh_subdir 仅接受 roots 中的 1 个本地目录路径".to_string()));
            }
            let target = validated[0].clone();
            let probe = match probe {
                Some(p) => p.clone(),
                None => DirProbe::Error("内部状态：缺少目录探测结果".to_string()),
            };
            match probe {
                DirProbe::Missing => {
                    let located = match live {
                        Some((roots_ref, trees_ref)) => locate_refresh_target(roots_ref, trees_ref, &target),
                        None => None,
                    };
                    if let Some((ri, ni)) = located {
                        Ok((ScanWorkPlan::RefreshRemove { target, root_idx: ri, node_idx: ni }, SCAN_MODE_REFRESH_SUBDIR))
                    } else if let Some((roots_ref, _)) = live {
                        if roots_ref.iter().any(|m| is_same_volume_via_other_drive_mapping(&m.root, &target)) {
                            Err((400, format!("目标路径 {target} 与已扫描根属于同一物理卷但盘符不同（疑似 subst 映射），已拒绝快速重扫")))
                        } else {
                            Err((404, format!("目标目录不存在，且当前没有保存的实时扫描覆盖该路径，无法快速重扫: {target}")))
                        }
                    } else {
                        Err((404, format!("目标目录不存在，且当前没有保存的实时扫描覆盖该路径，无法快速重扫: {target}")))
                    }
                }
                DirProbe::OkDir => {
                    if let Some((roots_ref, trees_ref)) = live {
                        if let Some((ri, ni)) = locate_refresh_target(roots_ref, trees_ref, &target) {
                            return Ok((ScanWorkPlan::RefreshSplice { target, root_idx: ri, node_idx: ni }, SCAN_MODE_REFRESH_SUBDIR));
                        }
                        if roots_ref.iter().any(|m| is_same_volume_via_other_drive_mapping(&m.root, &target)) {
                            return Err((400, format!("目标路径 {target} 与已扫描根属于同一物理卷但盘符不同（疑似 subst 映射），已拒绝快速重扫")));
                        }
                        if let Some(holder) = roots_ref.iter().find(|m| is_same_or_nested(&m.root, &target)) {
                            return Err((
                                400,
                                format!(
                                    "目标目录 {target} 位于已扫描根 {} 内，但当前实时目录树中没有对应的目录节点（可能是扫描后新建、上次被跳过或受限）；请改为重扫其已存在的上级目录，或使用 mode=\"merge_roots\" / mode=\"replace\"",
                                    holder.root
                                ),
                            ));
                        }
                    }
                    // 没有既有实时扫描覆盖：按独立扫描处理（mode_applied = replace）。
                    Ok((ScanWorkPlan::ReplaceAll { scan_paths: roots.to_vec() }, SCAN_MODE_REPLACE))
                }
                DirProbe::ReparseBlocked { path } => Err((400, format!("路径经过或指向重解析点（junction/symlink），已拒绝快速重扫: {path}"))),
                DirProbe::NotDir => Err((400, format!("目标路径不是目录，refresh_subdir 仅接受本地目录: {target}"))),
                DirProbe::Error(msg) => Err((400, format!("无法确认目标目录状态: {msg}"))),
            }
        }
    }
}

/// merge_roots 核心合并（不执行扫描）：用 `refreshed`（与请求 roots 同序的新扫描结果）更新/追加到既有实时状态。
/// - 与既有根路径完全相同（忽略大小写）：原位替换；
/// - 新根是既有根的祖先：吸收（移除）被其包含的既有根，并在被移除的第一个位置插入新根；
/// - 与既有根互不包含：追加到末尾。
/// 调用前已在请求阶段拒绝“新根严格位于既有根内部”与 subst 同卷映射；这里再次校验以保持不变式。
fn merge_refreshed_roots(
    retained: &[RootScanResult],
    live: Vec<LiveRoot>,
    refreshed: Vec<FastScanRootResult>,
) -> Result<(Vec<RootScanResult>, Vec<FastScanRootResult>), String> {
    if retained.len() != live.len() {
        return Err("保留的实时扫描状态不一致（RootScanResult 与 live_trees 数量不匹配）".to_string());
    }
    let mut existing: Vec<Option<(RootScanResult, ScanTree)>> = Vec::with_capacity(live.len());
    for (meta, lr) in retained.iter().cloned().zip(live.into_iter()) {
        if !meta.root.eq_ignore_ascii_case(&lr.root) || !meta.root.eq_ignore_ascii_case(&lr.tree.root_path) {
            return Err(format!("保留的实时扫描状态不一致：根路径 {} / {} 不匹配", meta.root, lr.root));
        }
        existing.push(Some((meta, lr.tree)));
    }
    let n_existing = existing.len();
    let mut insert_before: Vec<(usize, FastScanRootResult)> = Vec::new();
    let mut appends: Vec<FastScanRootResult> = Vec::new();
    for r in refreshed {
        let new_root = r.root.clone();
        if let Some(pos) = existing.iter().position(|slot| slot.as_ref().is_some_and(|(m, _)| m.root.eq_ignore_ascii_case(&new_root))) {
            existing[pos] = Some((RootScanResult::from_result(&r), r.tree));
            continue;
        }
        let mut subsumed: Vec<usize> = Vec::new();
        for (i, slot) in existing.iter().enumerate() {
            let Some((m, _)) = slot else { continue };
            if is_same_or_nested(&new_root, &m.root) {
                subsumed.push(i);
            } else if is_same_or_nested(&m.root, &new_root) {
                return Err(format!("新根 {new_root} 位于既有已扫描根 {} 内部；单目录快速重扫请使用 mode=\"refresh_subdir\"", m.root));
            } else if is_same_volume_via_other_drive_mapping(&m.root, &new_root) {
                return Err(format!("新根 {new_root} 与既有已扫描根 {} 属于同一物理卷但盘符不同（疑似 subst 映射），已拒绝", m.root));
            }
        }
        if subsumed.is_empty() {
            appends.push(r);
        } else {
            let insert_at = *subsumed.iter().min().unwrap();
            for i in subsumed {
                existing[i] = None;
            }
            insert_before.push((insert_at, r));
        }
    }
    insert_before.sort_by_key(|(i, _)| *i);
    let mut out_meta: Vec<RootScanResult> = Vec::new();
    let mut out_results: Vec<FastScanRootResult> = Vec::new();
    let mut pending = insert_before.into_iter().peekable();
    for i in 0..n_existing {
        while pending.peek().is_some_and(|(pos, _)| *pos == i) {
            let (_, r) = pending.next().expect("peeked");
            out_meta.push(RootScanResult::from_result(&r));
            out_results.push(r);
        }
        if let Some(entry) = existing[i].take() {
            out_meta.push(entry.0.clone());
            out_results.push(entry.0.into_result(entry.1));
        }
    }
    while let Some((_, r)) = pending.next() {
        out_meta.push(RootScanResult::from_result(&r));
        out_results.push(r);
    }
    for r in appends {
        out_meta.push(RootScanResult::from_result(&r));
        out_results.push(r);
    }
    Ok((out_meta, out_results))
}

/// 按当前卷已用空间刷新整盘根的 unaccounted_bytes（非盘符根保持 None）。
fn refresh_root_unaccounted(meta: &mut RootScanResult) {
    if meta.fatal_error.is_some() || meta.cancelled {
        return;
    }
    if is_drive_root_display(&meta.root) {
        if let Ok((total, free)) = drives::volume_space(Path::new(&meta.root)) {
            let used = total.saturating_sub(free);
            meta.unaccounted_bytes = Some(fastscan::compute_unaccounted(used, meta.alloc_unique));
        }
    }
}

/// 将目录 target（对应 live[root_idx] 的 node_idx 节点）替换为重新扫描结果 scan，并同步修正保留统计。
/// 仅改动这一个根；其他根对象完全未被触碰。所有校验在变更前完成。
fn apply_refresh_splice(
    retained: &mut [RootScanResult],
    live: &mut [LiveRoot],
    root_idx: usize,
    node_idx: usize,
    scan: FastScanRootResult,
    target: &str,
) -> Result<(), String> {
    if root_idx >= live.len() || root_idx >= retained.len() {
        return Err("保留的实时扫描根索引超出范围".to_string());
    }
    if node_idx >= live[root_idx].tree.nodes.len() {
        return Err(format!("目标目录节点索引 {node_idx} 已失效"));
    }
    if scan.cancelled {
        return Err("目录重扫已取消".to_string());
    }
    if let Some(msg) = scan.fatal_error.as_ref() {
        return Err(format!("目录重扫失败: {msg}"));
    }
    if !scan.root.eq_ignore_ascii_case(target) {
        return Err(format!("重扫结果根路径 {} 与目标目录 {} 不一致", scan.root, target));
    }
    let meta = &mut retained[root_idx];
    if node_idx == 0 {
        // 整根重扫：直接用新扫描结果替换整棵树与全部统计。
        *meta = RootScanResult::from_result(&scan);
        live[root_idx].root = meta.root.clone();
        live[root_idx].tree = scan.tree;
        return Ok(());
    }
    let old_sub = live[root_idx].tree.subtree_totals(node_idx).ok_or_else(|| format!("无法计算节点 {node_idx} 的旧子树汇总"))?;
    let (start, end) = live[root_idx].tree.subtree_range(node_idx).ok_or_else(|| format!("无法定位节点 {node_idx} 的子树范围"))?;
    let mut old_reparse = 0u64;
    let mut old_inaccessible = 0u64;
    for nd in &live[root_idx].tree.nodes[start..end] {
        match nd.kind {
            NODE_REPARSE => old_reparse += 1,
            NODE_INACCESSIBLE => old_inaccessible += 1,
            _ => {}
        }
    }
    let old_error_hits = meta.error_samples.iter().filter(|s| is_same_or_nested(target, &s.path)).count() as u64;
    live[root_idx].tree.replace_subtree(node_idx, scan.tree)?;
    let new_sub = live[root_idx].tree.subtree_totals(node_idx).ok_or_else(|| "替换后无法计算新子树汇总".to_string())?;
    meta.file_paths = meta.file_paths.saturating_sub(old_sub.files).saturating_add(new_sub.files);
    meta.path_logical = meta.path_logical.saturating_sub(old_sub.logical).saturating_add(new_sub.logical);
    meta.alloc_path = meta.alloc_path.saturating_sub(old_sub.alloc_path).saturating_add(new_sub.alloc_path);
    meta.alloc_unique = meta.alloc_unique.saturating_sub(old_sub.alloc_unique).saturating_add(new_sub.alloc_unique);
    // unique_files / unique_logical 为近似值：子树重扫无法跨边界重建硬链接去重，尽力按旧子树路径总量扣减。
    meta.unique_files = meta.unique_files.saturating_sub(old_sub.files).saturating_add(scan.unique_files).min(meta.file_paths);
    meta.unique_logical = meta.unique_logical.saturating_sub(old_sub.logical).saturating_add(scan.unique_logical);
    meta.skipped_reparse = meta.skipped_reparse.saturating_sub(old_reparse).saturating_add(scan.skipped_reparse);
    meta.inaccessible_dirs = meta.inaccessible_dirs.saturating_sub(old_inaccessible).saturating_add(scan.inaccessible_dirs);
    meta.error_count = meta.error_count.saturating_sub(old_error_hits).saturating_add(scan.error_count);
    meta.error_samples.retain(|s| !is_same_or_nested(target, &s.path));
    for s in scan.error_samples {
        if meta.error_samples.len() < fastscan::MAX_ERROR_SAMPLES {
            meta.error_samples.push(s);
        }
    }
    meta.limited |= scan.limited;
    meta.elapsed_ms = meta.elapsed_ms.saturating_add(scan.elapsed_ms);
    refresh_root_unaccounted(meta);
    Ok(())
}

/// 目标目录已确认缺失：从既有树中移除对应子树（node_idx == 0 时清零整根为失败状态）并同步扣减统计。
fn apply_refresh_removal(
    retained: &mut [RootScanResult],
    live: &mut [LiveRoot],
    root_idx: usize,
    node_idx: usize,
    target: &str,
) -> Result<(), String> {
    if root_idx >= live.len() || root_idx >= retained.len() {
        return Err("保留的实时扫描根索引超出范围".to_string());
    }
    if node_idx >= live[root_idx].tree.nodes.len() {
        return Err(format!("目标目录节点索引 {node_idx} 已失效"));
    }
    let meta = &mut retained[root_idx];
    if node_idx == 0 {
        let root_name = meta.root.clone();
        let volume_serial = meta.volume_serial;
        let mut cleared = RootScanResult::empty_root(root_name.clone());
        cleared.volume_serial = volume_serial;
        cleared.error_count = 1;
        cleared.fatal_error = Some("目标根目录不存在（已外部移除）".to_string());
        cleared.error_samples.push(fastscan::FastScanIssue {
            path: target.to_string(),
            stage: "symlink_metadata".to_string(),
            os_code: Some(2),
            message: "目标根目录不存在（已外部移除）".to_string(),
        });
        if is_drive_root_display(&root_name) {
            if let Ok((total, free)) = drives::volume_space(Path::new(&root_name)) {
                cleared.unaccounted_bytes = Some(total.saturating_sub(free));
            }
        }
        *meta = cleared;
        live[root_idx].root = root_name.clone();
        live[root_idx].tree = ScanTree::new(root_name);
        return Ok(());
    }
    let old_sub = live[root_idx].tree.subtree_totals(node_idx).ok_or_else(|| format!("无法计算节点 {node_idx} 的旧子树汇总"))?;
    let (start, end) = live[root_idx].tree.subtree_range(node_idx).ok_or_else(|| format!("无法定位节点 {node_idx} 的子树范围"))?;
    let mut old_reparse = 0u64;
    let mut old_inaccessible = 0u64;
    for nd in &live[root_idx].tree.nodes[start..end] {
        match nd.kind {
            NODE_REPARSE => old_reparse += 1,
            NODE_INACCESSIBLE => old_inaccessible += 1,
            _ => {}
        }
    }
    let old_error_hits = meta.error_samples.iter().filter(|s| is_same_or_nested(target, &s.path)).count() as u64;
    live[root_idx].tree.remove_subtree(node_idx)?;
    meta.file_paths = meta.file_paths.saturating_sub(old_sub.files);
    meta.path_logical = meta.path_logical.saturating_sub(old_sub.logical);
    meta.alloc_path = meta.alloc_path.saturating_sub(old_sub.alloc_path);
    meta.alloc_unique = meta.alloc_unique.saturating_sub(old_sub.alloc_unique);
    meta.unique_files = meta.unique_files.saturating_sub(old_sub.files).min(meta.file_paths);
    meta.unique_logical = meta.unique_logical.saturating_sub(old_sub.logical);
    meta.skipped_reparse = meta.skipped_reparse.saturating_sub(old_reparse);
    meta.inaccessible_dirs = meta.inaccessible_dirs.saturating_sub(old_inaccessible);
    meta.error_count = meta.error_count.saturating_sub(old_error_hits);
    meta.error_samples.retain(|s| !is_same_or_nested(target, &s.path));
    refresh_root_unaccounted(meta);
    Ok(())
}

/// 用保留的轻量 RootScanResult 与 live 树重建完整报告和新的 live_trees（不重新扫描任何目录，树仅移动不克隆）。
/// 调用方必须保证 `retained.len() == live.len()`。
fn build_report_from_live(
    retained: Vec<RootScanResult>,
    live: Vec<LiveRoot>,
    prepared: &PreparedRules,
    params: &RetainedScanParams,
    elapsed_ms: u64,
) -> (Value, Vec<LiveRoot>, Vec<RootScanResult>) {
    assert_eq!(retained.len(), live.len(), "build_report_from_live: RootScanResult 与 live_trees 数量必须一致");
    let metadata = retained.clone();
    let results: Vec<FastScanRootResult> = retained.into_iter().zip(live.into_iter()).map(|(meta, lr)| meta.into_result(lr.tree)).collect();
    let (report, new_live) = analysis::build_report(results, prepared, params.top, params.min_suggest_bytes, params.file_node_bytes, elapsed_ms, true);
    let value = serde_json::to_value(&report).unwrap_or(Value::Null);
    (value, new_live, metadata)
}

/// 扫描/重扫成功后的统一状态写回：更新 report/live_trees/live_roots/live_params，清除旧 active_plan，
/// 记录 Completed（含 mode 与 mode_applied）；按策略返回待写入 history 的快照输入。
fn finalize_scan_success(
    st: &mut AppState,
    report_value: Value,
    live: Vec<LiveRoot>,
    retained: Vec<RootScanResult>,
    params: RetainedScanParams,
    elapsed_ms: u64,
    root_counts: Vec<(String, u64)>,
    requested_mode: &'static str,
    applied_mode: &'static str,
    should_snapshot: bool,
) -> Option<Value> {
    let snapshot = if should_snapshot { Some(report_value.clone()) } else { None };
    st.report = Some(report_value);
    st.report_source = Some("live_scan".to_string());
    st.live_trees = Some(live);
    st.live_roots = Some(retained);
    st.live_params = params;
    // T002：任何扫描/重扫成功后旧清理计划立即失效，必须重新预览生成计划。
    st.active_plan = None;
    st.scan = ScanState::Completed { elapsed_ms, roots: root_counts, mode: requested_mode, mode_applied: applied_mode };
    snapshot
}

fn collect_root_counts(validated: &[String], counters: &[Arc<AtomicU64>]) -> Vec<(String, u64)> {
    validated
        .iter()
        .enumerate()
        .map(|(i, p)| (p.clone(), counters.get(i).map(|c| c.load(Ordering::Relaxed)).unwrap_or(0)))
        .collect()
}

/// POST /api/scan/start —— 扫描 / 局部快速重扫统一入口（T002 扩展，完全向后兼容仅传 roots 的既有调用）。
///
/// 请求 JSON（全部字段）：
///   {
///     "roots": ["E:\\", "D:\\"],             // 必需，1..=32 个本地绝对路径；沿用既有校验：拒绝相对路径/UNC/重复/嵌套/
///                                            // 同物理卷不同盘符映射（如 X:\ subst）。
///     "mode": "replace" | "merge_roots" | "refresh_subdir",   // 可选，缺省或 null => "replace"；其他值 => 400。
///     "top": 50, "min_suggest_mb": 50, "file_node_mb": 16, "max_entries": 20000000   // 可选，范围与默认值同既有实现；
///                                            // merge_roots / refresh_subdir 未显式传时沿用上次实时扫描保留的参数。
///   }
///
/// 模式语义：
///   - "replace"（默认）：保持既有行为——只扫描 roots，完成后整体替换 report 与 live state。
///   - "merge_roots"：单盘/选定根快速重扫。只重扫 roots；与既有保留根路径相同的根原位替换，新根若是既有根的祖先则
///     吸收被包含的既有根，完全不重叠的新根追加；其余已扫描根原样保留（不重扫），随后在内存重建完整 report /
///     live_trees。若当前没有既有实时扫描状态：退化为独立全量扫描，并如实返回 mode_applied="replace"。
///     若请求根严格位于某个已扫描根内部 => 400（应改用 refresh_subdir）；同卷不同盘符（subst）=> 400。
///   - "refresh_subdir"：定向目录重扫。roots 必须恰好 1 个本地目录路径；逐分量 symlink_metadata 校验目录状态
///     （任意分量含最终分量为重解析点 => 400；非目录 => 400；权限/IO 错误 => 400）。
///       * 目标存在且被既有实时根覆盖（等于某根或位于其下，且树中存在对应目录节点）：只重扫该目录，替换其子树并
///         向上传播大小/分配/文件/目录汇总，重建 report / live_trees，mode_applied="refresh_subdir"。
///       * 目标经 symlink_metadata 确认为 NotFound 缺失且被既有实时根覆盖：不扫描磁盘，移除（整根则清零）该子树并
///         重建报告，mode_applied="refresh_subdir"。
///       * 目标存在但没有既有实时扫描覆盖：按独立扫描处理该目录，mode_applied="replace"。
///       * 目标缺失且没有既有实时扫描覆盖：HTTP 404 明确报错，不改变现有状态。
///       * 目标位于已扫描根内但目录树中无对应节点（扫描后新建/上次被跳过）：HTTP 400 并提示改用上级目录/
///         merge_roots/replace。
///
/// 响应（HTTP 202）：{ "ok": true, "state": "running", "roots": ["<规范化路径>", ...],
///                    "mode": "<请求的 mode>", "mode_applied": "<实际将应用的 mode>" }
/// 错误：400（参数/模式/路径非法、重解析点、非目录、merge 重叠、树节点缺失）、404（refresh_subdir 缺失且无覆盖）、
///       409（已有扫描运行中）；均为 { "ok": false, "error": "<说明>" }。
///
/// /api/scan/status（HTTP 200）新增字段：
///   "mode": "replace" | "merge_roots" | "refresh_subdir" | null   // idle 时为 null；其余状态为请求模式。
///   "mode_applied": "replace" | "merge_roots" | "refresh_subdir" | null
///       // running：已规划将应用的模式；completed：实际成功应用的模式；
///       // cancelled / failed：null（未应用任何变更）；idle：null。
/// 其余既有字段（state/elapsed_ms/roots/total_entries/error/has_live_tree）保持原样。
///
/// 安全与一致性：成功后 `st.active_plan = None`（旧清理计划不可执行）；取消沿用 POST /api/scan/cancel；
///   subst 排斥与重解析点保护沿用 fastscan/windows 层并叠加本模块校验；自动容量快照仅在请求模式为
///   replace/merge_roots 或全部 roots 为盘符根时写入 history（独立单目录 refresh_subdir 不污染全盘历史）。
fn handle_scan_start(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(st.scan, ScanState::Running(_)) {
            err_json(stream, 409, "已有扫描正在运行");
            return;
        }
    }
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let mode = match ScanMode::parse(body.get("mode")) {
        Ok(m) => m,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(arr) = body.get("roots").and_then(|v| v.as_array()) else {
        err_json(stream, 400, "roots 必须是绝对路径字符串数组");
        return;
    };
    if arr.is_empty() || arr.len() > 32 {
        err_json(stream, 400, "roots 数量必须在 1..=32 之间");
        return;
    }
    let mut roots: Vec<PathBuf> = Vec::with_capacity(arr.len());
    for item in arr {
        match item.as_str() {
            Some(s) if !s.trim().is_empty() => roots.push(PathBuf::from(s)),
            _ => {
                err_json(stream, 400, "roots 中存在非字符串或空路径");
                return;
            }
        }
    }
    if mode == ScanMode::RefreshSubdir && roots.len() != 1 {
        err_json(stream, 400, "refresh_subdir 仅接受 roots 中的 1 个本地目录路径");
        return;
    }
    let defaults: RetainedScanParams = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if mode != ScanMode::Replace && st.has_live_scan() {
            st.live_params.clone()
        } else {
            RetainedScanParams::default()
        }
    };
    let top = match opt_int(&body, "top", defaults.top as u64, 1, 1000) {
        Ok(n) => n as usize,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let min_suggest_mb = match opt_int(&body, "min_suggest_mb", defaults.min_suggest_bytes / (1024 * 1024), 0, 1_000_000) {
        Ok(n) => n,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let file_node_mb = match opt_int(&body, "file_node_mb", defaults.file_node_bytes / (1024 * 1024), 0, 1_000_000) {
        Ok(n) => n,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let max_entries = match opt_int(&body, "max_entries", defaults.max_entries, 1, 100_000_000) {
        Ok(n) => n,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let validated = match fastscan::validate_roots(&roots) {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, format!("无效的 roots: {msg}"));
            return;
        }
    };
    let probe = if mode == ScanMode::RefreshSubdir { Some(probe_local_directory(&validated[0])) } else { None };
    let prepared: PreparedRules = match prepare_rules_with_user_rules(shared) {
        Ok(p) => p,
        Err(msg) => {
            err_json(stream, 400, format!("规则加载失败: {msg}"));
            return;
        }
    };
    let counters: Vec<Arc<AtomicU64>> = (0..validated.len()).map(|_| Arc::new(AtomicU64::new(0))).collect();
    let cancel = Arc::new(AtomicBool::new(false));
    let history_cfg: HistoryConfig;
    let plan: ScanWorkPlan;
    let applied_mode: &'static str;
    {
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(st.scan, ScanState::Running(_)) {
            err_json(stream, 409, "已有扫描正在运行");
            return;
        }
        history_cfg = st.history_cfg.clone();
        let live_available = st.has_live_scan();
        let existing_roots = if live_available { st.live_roots.as_deref() } else { None };
        let live_trees = if live_available { st.live_trees.as_deref() } else { None };
        match plan_scan_work(mode, existing_roots, live_trees, &roots, &validated, probe.as_ref()) {
            Ok((p, applied)) => {
                plan = p;
                applied_mode = applied;
            }
            Err((status, msg)) => {
                drop(st);
                err_json(stream, status, msg);
                return;
            }
        }
        st.scan = ScanState::Running(RunningScan {
            started_ms: epoch_ms(),
            roots: validated.clone(),
            counters: counters.clone(),
            cancel: cancel.clone(),
            mode: mode.as_str(),
            mode_applied: applied_mode,
        });
    }
    let shared2 = Arc::clone(shared);
    let validated2 = validated.clone();
    let thread_counters = counters.clone();
    let params = RetainedScanParams { top, min_suggest_bytes: min_suggest_mb.saturating_mul(1024 * 1024), file_node_bytes: file_node_mb.saturating_mul(1024 * 1024), max_entries };
    let requested_mode = mode.as_str();
    let should_snapshot = should_auto_save_history(mode, &validated);
    std::thread::spawn(move || {
        let started = Instant::now();
        let progress = {
            let ctrs = thread_counters.clone();
            move |pairs: &[(&str, u64)], _total: u64| {
                for (i, (_, n)) in pairs.iter().enumerate() {
                    if let Some(c) = ctrs.get(i) {
                        c.store(*n, Ordering::Relaxed);
                    }
                }
            }
        };
        let opts = FastScanOptions { file_node_bytes: params.file_node_bytes, max_entries: params.max_entries, ..FastScanOptions::default() };
        let save_snapshot = |snapshot: Value| {
            if let Err(e) = history::save_snapshot_from_report(&history_cfg, &snapshot, "live_scan", None) {
                eprintln!("自动保存容量快照失败: {e}");
            }
        };
        match plan {
            ScanWorkPlan::ReplaceAll { scan_paths } => {
                let res = fastscan::fast_scan_roots(&scan_paths, opts, &cancel, &progress);
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let root_counts = collect_root_counts(&validated2, &thread_counters);
                let mut st = shared2.state.lock().unwrap_or_else(|e| e.into_inner());
                match res {
                    Err(msg) => {
                        st.scan = ScanState::Failed { message: msg, elapsed_ms, roots: root_counts, mode: requested_mode };
                    }
                    Ok(results) => {
                        if cancel.load(Ordering::Relaxed) || results.iter().any(|r| r.cancelled) {
                            st.scan = ScanState::Cancelled { elapsed_ms, roots: root_counts, mode: requested_mode };
                        } else {
                            let retained: Vec<RootScanResult> = results.iter().map(RootScanResult::from_result).collect();
                            let (report, live) =
                                analysis::build_report(results, &prepared, params.top, params.min_suggest_bytes, params.file_node_bytes, elapsed_ms, true);
                            let value = serde_json::to_value(&report).unwrap_or(Value::Null);
                            let snapshot = finalize_scan_success(
                                &mut st,
                                value,
                                live,
                                retained,
                                params,
                                elapsed_ms,
                                root_counts,
                                requested_mode,
                                applied_mode,
                                should_snapshot,
                            );
                            drop(st);
                            if let Some(s) = snapshot {
                                save_snapshot(s);
                            }
                        }
                    }
                }
            }
            ScanWorkPlan::MergeRoots { scan_paths } => {
                let res = fastscan::fast_scan_roots(&scan_paths, opts, &cancel, &progress);
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let root_counts = collect_root_counts(&validated2, &thread_counters);
                let mut st = shared2.state.lock().unwrap_or_else(|e| e.into_inner());
                match res {
                    Err(msg) => {
                        st.scan = ScanState::Failed { message: msg, elapsed_ms, roots: root_counts, mode: requested_mode };
                    }
                    Ok(results) => {
                        if cancel.load(Ordering::Relaxed) || results.iter().any(|r| r.cancelled) {
                            st.scan = ScanState::Cancelled { elapsed_ms, roots: root_counts, mode: requested_mode };
                        } else if let Some(bad) = results.iter().find(|r| r.fatal_error.is_some()) {
                            let msg = format!("根 {} 重扫失败: {}", bad.root, bad.fatal_error.clone().unwrap_or_default());
                            st.scan = ScanState::Failed { message: msg, elapsed_ms, roots: root_counts, mode: requested_mode };
                        } else if !st.has_live_scan() {
                            st.scan = ScanState::Failed {
                                message: "增量合并失败：保留的实时扫描状态在重扫期间已被清除（可能加载了其他报告），本次结果未应用".to_string(),
                                elapsed_ms,
                                roots: root_counts,
                                mode: requested_mode,
                            };
                        } else {
                            let prior_roots = st.live_roots.take().expect("checked");
                            let prior_trees = st.live_trees.take().expect("checked");
                            match merge_refreshed_roots(&prior_roots, prior_trees.clone(), results) {
                                Err(msg) => {
                                    st.live_roots = Some(prior_roots);
                                    st.live_trees = Some(prior_trees);
                                    st.scan = ScanState::Failed { message: msg, elapsed_ms, roots: root_counts, mode: requested_mode };
                                }
                                Ok((retained, full_results)) => {
                                    let (report, live) =
                                        analysis::build_report(full_results, &prepared, params.top, params.min_suggest_bytes, params.file_node_bytes, elapsed_ms, true);
                                    let value = serde_json::to_value(&report).unwrap_or(Value::Null);
                                    let snapshot = finalize_scan_success(
                                        &mut st,
                                        value,
                                        live,
                                        retained,
                                        params,
                                        elapsed_ms,
                                        root_counts,
                                        requested_mode,
                                        applied_mode,
                                        should_snapshot,
                                    );
                                    drop(st);
                                    if let Some(s) = snapshot {
                                        save_snapshot(s);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ScanWorkPlan::RefreshSplice { target, root_idx, node_idx } => {
                let res = fastscan::fast_scan_roots(&[PathBuf::from(&target)], opts, &cancel, &progress);
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let root_counts = vec![(target.clone(), thread_counters.first().map(|c| c.load(Ordering::Relaxed)).unwrap_or(0))];
                let mut st = shared2.state.lock().unwrap_or_else(|e| e.into_inner());
                match res {
                    Err(msg) => {
                        st.scan = ScanState::Failed { message: msg, elapsed_ms, roots: root_counts, mode: requested_mode };
                    }
                    Ok(results) => {
                        let cancelled = cancel.load(Ordering::Relaxed) || results.iter().any(|r| r.cancelled);
                        if cancelled {
                            st.scan = ScanState::Cancelled { elapsed_ms, roots: root_counts, mode: requested_mode };
                        } else if results.len() != 1 {
                            st.scan = ScanState::Failed { message: "目录重扫未返回唯一结果".to_string(), elapsed_ms, roots: root_counts, mode: requested_mode };
                        } else if let Some(bad) = results[0].fatal_error.clone() {
                            st.scan = ScanState::Failed { message: format!("目录重扫失败: {bad}"), elapsed_ms, roots: root_counts, mode: requested_mode };
                        } else if !st.has_live_scan() {
                            st.scan = ScanState::Failed {
                                message: "目录重扫失败：保留的实时扫描状态在重扫期间已被清除（可能加载了其他报告），本次结果未应用".to_string(),
                                elapsed_ms,
                                roots: root_counts,
                                mode: requested_mode,
                            };
                        } else {
                            let mut roots = st.live_roots.take().expect("checked");
                            let mut trees = st.live_trees.take().expect("checked");
                            let scan = results.into_iter().next().expect("len checked");
                            let invalid = root_idx >= trees.len() || node_idx >= trees[root_idx].tree.nodes.len();
                            let applied = if invalid {
                                Err(format!("目标目录节点索引已失效（root={root_idx}, node={node_idx}）"))
                            } else {
                                apply_refresh_splice(&mut roots, &mut trees, root_idx, node_idx, scan, &target)
                            };
                            match applied {
                                Err(msg) => {
                                    st.live_roots = Some(roots);
                                    st.live_trees = Some(trees);
                                    st.scan = ScanState::Failed { message: msg, elapsed_ms, roots: root_counts, mode: requested_mode };
                                }
                                Ok(()) => {
                                    let (value, new_live, new_retained) = build_report_from_live(roots, trees, &prepared, &params, elapsed_ms);
                                    let snapshot = finalize_scan_success(
                                        &mut st,
                                        value,
                                        new_live,
                                        new_retained,
                                        params,
                                        elapsed_ms,
                                        root_counts,
                                        requested_mode,
                                        applied_mode,
                                        should_snapshot,
                                    );
                                    drop(st);
                                    if let Some(s) = snapshot {
                                        save_snapshot(s);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ScanWorkPlan::RefreshRemove { target, root_idx, node_idx } => {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let root_counts = vec![(target.clone(), 0u64)];
                let mut st = shared2.state.lock().unwrap_or_else(|e| e.into_inner());
                if !st.has_live_scan() {
                    st.scan = ScanState::Failed {
                        message: "目录移除失败：保留的实时扫描状态在重扫期间已被清除（可能加载了其他报告），本次结果未应用".to_string(),
                        elapsed_ms,
                        roots: root_counts,
                        mode: requested_mode,
                    };
                } else {
                    let mut roots = st.live_roots.take().expect("checked");
                    let mut trees = st.live_trees.take().expect("checked");
                    let invalid = root_idx >= trees.len() || node_idx >= trees[root_idx].tree.nodes.len();
                    let applied = if invalid {
                        Err(format!("目标目录节点索引已失效（root={root_idx}, node={node_idx}）"))
                    } else {
                        apply_refresh_removal(&mut roots, &mut trees, root_idx, node_idx, &target)
                    };
                    match applied {
                        Err(msg) => {
                            st.live_roots = Some(roots);
                            st.live_trees = Some(trees);
                            st.scan = ScanState::Failed { message: msg, elapsed_ms, roots: root_counts, mode: requested_mode };
                        }
                        Ok(()) => {
                            let (value, new_live, new_retained) = build_report_from_live(roots, trees, &prepared, &params, elapsed_ms);
                            let snapshot = finalize_scan_success(
                                &mut st,
                                value,
                                new_live,
                                new_retained,
                                params,
                                elapsed_ms,
                                root_counts,
                                requested_mode,
                                applied_mode,
                                should_snapshot,
                            );
                            drop(st);
                            if let Some(s) = snapshot {
                                save_snapshot(s);
                            }
                        }
                    }
                }
            }
        }
    });
    send_json(stream, 202, &json!({ "ok": true, "state": "running", "roots": validated, "mode": requested_mode, "mode_applied": applied_mode }));
}

fn kind_key(kind: u8) -> &'static str {
    match kind {
        NODE_DIR => "dir",
        NODE_FILE => "file",
        NODE_REPARSE => "reparse",
        NODE_INACCESSIBLE => "inaccessible",
        _ => "unknown",
    }
}

fn risk_key(r: Risk) -> &'static str {
    match r {
        Risk::Low => "low",
        Risk::Review => "review",
        Risk::High => "high",
        Risk::Protected => "protected",
    }
}

fn action_key(a: Action) -> &'static str {
    match a {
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

fn handle_tree_children(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let Some(root_idx) = req.query_get("root").and_then(|s| s.parse::<usize>().ok()) else {
        err_json(stream, 400, "缺少或非法参数 root");
        return;
    };
    let Some(node_idx) = req.query_get("node").and_then(|s| s.parse::<usize>().ok()) else {
        err_json(stream, 400, "缺少或非法参数 node");
        return;
    };
    let limit = match req.query_get("limit") {
        Some(s) => match s.parse::<usize>() {
            Ok(n) => n.clamp(1, 1000),
            Err(_) => {
                err_json(stream, 400, "参数 limit 非法");
                return;
            }
        },
        None => 100,
    };
    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
    let Some(live) = &st.live_trees else {
        err_json(stream, 404, "尚无实时扫描目录树（请先通过界面/接口完成一次实时扫描）");
        return;
    };
    let Some(lr) = live.get(root_idx) else {
        err_json(stream, 400, format!("root 索引超出范围: {root_idx}"));
        return;
    };
    if node_idx >= lr.tree.nodes.len() {
        err_json(stream, 400, format!("node 索引超出范围: {node_idx}"));
        return;
    }
    let class_of = |i: usize| -> &ClassInfo { &lr.class.classes[lr.class.node_class[i] as usize] };
    let item = |i: usize| -> Value {
        let ci = class_of(i);
        let t = &lr.totals[i];
        json!({
            "node": i,
            "name": lr.tree.nodes[i].name.as_ref(),
            "path": lr.tree.full_path(i),
            "kind": kind_key(lr.tree.nodes[i].kind),
            "alloc_unique": t.alloc_unique,
            "logical": t.logical,
            "files": t.files,
            "dirs": t.dirs,
            "owner": ci.owner,
            "owner_type": ci.owner_type.key(),
            "part": ci.part.key(),
            "risk": risk_key(ci.risk),
            "action": action_key(ci.action),
        })
    };
    let mut chain: Vec<usize> = Vec::new();
    let mut cur = node_idx;
    loop {
        chain.push(cur);
        let p = lr.tree.nodes[cur].parent;
        if p == u32::MAX || p as usize >= lr.tree.nodes.len() {
            break;
        }
        cur = p as usize;
    }
    chain.reverse();
    let breadcrumbs: Vec<Value> = chain.iter().map(|&i| json!({ "node": i, "name": lr.tree.nodes[i].name.as_ref(), "path": lr.tree.full_path(i) })).collect();

    // Unified child row list: real child nodes + one synthetic "own_files" row when this directory itself
    // aggregates small direct files (own_alloc_unique > 0), so treemap areas close 100% at every level.
    #[derive(Clone)]
    struct ChildRow {
        node: Option<usize>,
        name: String,
        path: String,
        kind: &'static str,
        alloc_unique: u64,
        logical: u64,
        files: u64,
        dirs: u64,
        owner: String,
        owner_type: &'static str,
        part: &'static str,
        risk: &'static str,
        action: &'static str,
    }
    impl ChildRow {
        fn to_json(&self) -> Value {
            json!({
                "node": match self.node { Some(i) => json!(i), None => Value::Null },
                "name": self.name,
                "path": self.path,
                "kind": self.kind,
                "alloc_unique": self.alloc_unique,
                "logical": self.logical,
                "files": self.files,
                "dirs": self.dirs,
                "owner": self.owner,
                "owner_type": self.owner_type,
                "part": self.part,
                "risk": self.risk,
                "action": self.action,
            })
        }
    }
    let mut rows: Vec<ChildRow> = Vec::new();
    for i in 0..lr.tree.nodes.len() {
        if lr.tree.nodes[i].parent != node_idx as u32 {
            continue;
        }
        let ci = class_of(i);
        let t = &lr.totals[i];
        rows.push(ChildRow {
            node: Some(i),
            name: lr.tree.nodes[i].name.to_string(),
            path: lr.tree.full_path(i),
            kind: kind_key(lr.tree.nodes[i].kind),
            alloc_unique: t.alloc_unique,
            logical: t.logical,
            files: t.files,
            dirs: t.dirs,
            owner: ci.owner.clone(),
            owner_type: ci.owner_type.key(),
            part: ci.part.key(),
            risk: risk_key(ci.risk),
            action: action_key(ci.action),
        });
    }
    let cur_node = &lr.tree.nodes[node_idx];
    if cur_node.own_alloc_unique > 0 {
        let ci = class_of(node_idx);
        rows.push(ChildRow {
            node: None,
            name: format!("当前目录直属文件 ({} 个)", cur_node.own_files),
            path: lr.tree.full_path(node_idx),
            kind: "own_files",
            alloc_unique: cur_node.own_alloc_unique,
            logical: cur_node.own_logical,
            files: cur_node.own_files as u64,
            dirs: 0,
            owner: ci.owner.clone(),
            owner_type: ci.owner_type.key(),
            part: ci.part.key(),
            risk: risk_key(ci.risk),
            action: action_key(ci.action),
        });
    }
    rows.sort_by(|a, b| {
        b.alloc_unique.cmp(&a.alloc_unique).then_with(|| match (a.node, b.node) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        })
    });
    let total_children = rows.len();
    let mut children: Vec<Value> = rows.iter().take(limit).map(|r| r.to_json()).collect();
    if rows.len() > limit {
        let rest = &rows[limit..];
        let mut alloc = 0u64;
        let mut logical = 0u64;
        let mut files = 0u64;
        let mut dirs = 0u64;
        for r in rest {
            alloc = alloc.saturating_add(r.alloc_unique);
            logical = logical.saturating_add(r.logical);
            files = files.saturating_add(r.files);
            dirs = dirs.saturating_add(r.dirs);
        }
        children.push(json!({
            "node": Value::Null,
            "name": format!("其余 {} 项", rest.len()),
            "path": "",
            "kind": "aggregate",
            "alloc_unique": alloc,
            "logical": logical,
            "files": files,
            "dirs": dirs,
            "owner": "",
            "owner_type": "",
            "part": "",
            "risk": "",
            "action": "",
        }));
    }
    send_json(
        stream,
        200,
        &json!({
            "ok": true,
            "root": root_idx,
            "node": node_idx,
            "breadcrumbs": breadcrumbs,
            "current": item(node_idx),
            "children": children,
            "total_children": total_children,
            "limit": limit,
        }),
    );
}

// ============================================================================
// Milestone F: system reveal + user-defined rules APIs
// ============================================================================

fn user_rules_payload(path: &Path, file: &rules::UserRulesFile) -> Value {
    json!({
        "ok": true,
        "path": path.to_string_lossy(),
        "protected_paths": &file.protected_paths,
        "rules": &file.rules,
    })
}

fn handle_system_reveal(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(raw) = body.get("path").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 path 字段");
        return;
    };
    if raw.is_empty() || raw.trim() != raw {
        err_json(stream, 400, "path 不能为空或包含首尾空白");
        return;
    }
    if raw.contains('"') || raw.chars().any(|c| c.is_control()) {
        err_json(stream, 400, "path 不能包含双引号或控制字符");
        return;
    }
    let norm = match crate::windows::local_display_path(Path::new(raw)) {
        Ok(n) => n,
        Err(e) => {
            err_json(stream, 400, format!("非法路径（仅允许本地绝对路径，拒绝 UNC/设备/相对/..）: {e}"));
            return;
        }
    };
    if !Path::new(&norm).exists() {
        err_json(stream, 404, format!("路径不存在: {norm}"));
        return;
    }
    let backend = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&st.reveal_backend)
    };
    match backend.reveal(&norm) {
        Ok(()) => send_json(stream, 200, &json!({ "ok": true, "path": norm })),
        Err(msg) => err_json(stream, 500, format!("打开所在位置失败: {msg}")),
    }
}

// ============================================================================
// MG UX #1: read-only batch path existence check: POST /api/system/check-paths
// ============================================================================
//
// Contract for frontend integration (all /api/* endpoints keep the existing Host + X-ARK-Token guards):
//
// POST /api/system/check-paths
//   Headers: Host: 127.0.0.1:<port> (or localhost:<port>), X-ARK-Token: <session token>
//   Body:    { "paths": ["E:\\a\\b", ...] }   // string array, 1..=200 entries, input order preserved
//   400:     malformed JSON / missing or non-array paths / empty list / >200 entries / non-string entry /
//            empty or surrounding-whitespace path / quote or control char / invalid local path syntax
//            (UNC, device, relative, `..` — the same validation as POST /api/system/reveal). No filesystem
//            metadata is read for a 400 response.
//   200:     {
//              "ok": true,
//              "checked": <number of results>,
//              "counts": { "present": n, "missing": n, "unknown": n, "reparse_blocked": n },
//              "results": [
//                { "path": "<original input string, verbatim>",
//                  "normalized_path": "<local_display_path result: drive uppercase, backslashes, no trailing \\>",
//                  "exists": true | false | null,
//                  "status": "present" | "missing" | "unknown" | "reparse_blocked",
//                  "error": null | "<message>" }
//              ]
//            }
//   Semantics: read-only `symlink_metadata` per path component from the drive root; no directory enumeration,
//   no following reparse points. `present` (exists=true): final entry exists via symlink_metadata (a reparse
//   point at the FINAL component is reported as present without being followed). `missing` (exists=false):
//   only when the OS reported a not-found/not-a-directory result for the path or an ancestor. `unknown`
//   (exists=null): access denied or any other I/O error — NEVER a confirmed deletion. `reparse_blocked`
//   (exists=null): an ancestor component is a reparse point, so the path is not traversed/confirmed.
//   Frontend rule: only mark an item `已外部删除` when `status === "missing"` (equivalently `exists === false`);
//   `unknown` and `reparse_blocked` must keep the item as-is and may show the error text.
//
// Reveal handler contract for comparison: POST /api/system/reveal returns 200 {"ok":true,"path":norm};
// missing path returns HTTP 404 {"ok":false,"error":"路径不存在: <norm>"}; invalid input returns HTTP 400
// {"ok":false,"error":"..."}. Reveal's `Path::exists()` can also be false on metadata errors, so on a reveal
// 404 the frontend should prefer confirming via check-paths (`status === "missing"`) before marking a row deleted.

const MAX_CHECK_PATHS: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PathCheckResult {
    path: String,
    normalized_path: String,
    exists: Option<bool>,
    status: &'static str,
    error: Option<String>,
}

impl PathCheckResult {
    fn to_json(&self) -> Value {
        json!({
            "path": self.path,
            "normalized_path": self.normalized_path,
            "exists": self.exists,
            "status": self.status,
            "error": self.error,
        })
    }
}

fn parse_check_paths_request(body: &Value) -> Result<Vec<String>, String> {
    let Some(arr) = body.get("paths").and_then(|v| v.as_array()) else {
        return Err("paths 必须是字符串数组".to_string());
    };
    if arr.is_empty() || arr.len() > MAX_CHECK_PATHS {
        return Err(format!("paths 数量必须在 1..={MAX_CHECK_PATHS} 之间"));
    }
    let mut paths: Vec<String> = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let Some(raw) = item.as_str() else {
            return Err(format!("paths[{i}] 必须是字符串"));
        };
        validate_check_path_syntax(raw, i)?;
        paths.push(raw.to_string());
    }
    Ok(paths)
}

fn validate_check_path_syntax(raw: &str, index: usize) -> Result<(), String> {
    if raw.is_empty() || raw.trim() != raw {
        return Err(format!("paths[{index}] 不能为空或包含首尾空白"));
    }
    if raw.contains('"') || raw.chars().any(|c| c.is_control()) {
        return Err(format!("paths[{index}] 不能包含双引号或控制字符"));
    }
    Ok(())
}

fn is_reparse_metadata(md: &std::fs::Metadata) -> bool {
    md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// True only for OS results that prove the path cannot exist; access-denied/sharing errors stay unknown.
fn error_is_not_found(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound || matches!(e.raw_os_error(), Some(2) | Some(3) | Some(267))
}

fn inspect_normalized_path(raw: &str, norm: &str) -> PathCheckResult {
    let result = |exists: Option<bool>, status: &'static str, error: Option<String>| PathCheckResult {
        path: raw.to_string(),
        normalized_path: norm.to_string(),
        exists,
        status,
        error,
    };
    // local_display_path output is always "X:\" or "X:\a\b".
    let drive_root = &norm[..3];
    let rest = &norm[3..];
    let comps: Vec<&str> = if rest.is_empty() { Vec::new() } else { rest.split('\\').filter(|s| !s.is_empty()).collect() };
    if comps.is_empty() {
        return match std::fs::symlink_metadata(norm) {
            Ok(_) => result(Some(true), "present", None),
            Err(e) if error_is_not_found(&e) => result(Some(false), "missing", None),
            Err(e) => result(None, "unknown", Some(format!("无法读取路径属性: {e}"))),
        };
    }
    let mut cur = PathBuf::from(drive_root);
    for (i, comp) in comps.iter().enumerate() {
        cur.push(comp);
        let is_final = i + 1 == comps.len();
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if !is_final {
                    if is_reparse_metadata(&md) {
                        return result(None, "reparse_blocked", Some(format!("路径经过重解析点，已拒绝继续读取: {}", cur.display())));
                    }
                    if !md.is_dir() {
                        return result(Some(false), "missing", Some(format!("路径前缀不是目录: {}", cur.display())));
                    }
                } else {
                    // symlink_metadata never follows a reparse point at the final component.
                    return result(Some(true), "present", None);
                }
            }
            Err(e) if error_is_not_found(&e) => return result(Some(false), "missing", None),
            Err(e) => return result(None, "unknown", Some(format!("无法读取路径属性 {}: {e}", cur.display()))),
        }
    }
    result(None, "unknown", Some("内部状态：路径检查未完成".to_string()))
}

/// Validates + normalizes every input first (400 on any invalid path), then checks each path read-only in input order.
fn check_local_paths(raw_paths: &[String]) -> Result<Vec<PathCheckResult>, String> {
    if raw_paths.is_empty() || raw_paths.len() > MAX_CHECK_PATHS {
        return Err(format!("paths 数量必须在 1..={MAX_CHECK_PATHS} 之间"));
    }
    let mut normalized: Vec<(&str, String)> = Vec::with_capacity(raw_paths.len());
    for (i, raw) in raw_paths.iter().enumerate() {
        validate_check_path_syntax(raw, i)?;
        let norm = crate::windows::local_display_path(Path::new(raw))
            .map_err(|e| format!("paths[{i}] 非法路径（仅允许本地绝对路径，拒绝 UNC/设备/相对/..）: {e}"))?;
        normalized.push((raw.as_str(), norm));
    }
    Ok(normalized.into_iter().map(|(raw, norm)| inspect_normalized_path(raw, &norm)).collect())
}

fn check_paths_response(results: &[PathCheckResult]) -> Value {
    let count = |status: &str| results.iter().filter(|r| r.status == status).count();
    json!({
        "ok": true,
        "checked": results.len(),
        "counts": {
            "present": count("present"),
            "missing": count("missing"),
            "unknown": count("unknown"),
            "reparse_blocked": count("reparse_blocked"),
        },
        "results": results.iter().map(|r| r.to_json()).collect::<Vec<Value>>(),
    })
}

fn handle_system_check_paths(req: &Request, stream: &mut TcpStream) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let paths = match parse_check_paths_request(&body) {
        Ok(p) => p,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    match check_local_paths(&paths) {
        Ok(results) => send_json(stream, 200, &check_paths_response(&results)),
        Err(msg) => err_json(stream, 400, msg),
    }
}

fn handle_rules_user_get(stream: &mut TcpStream, shared: &Arc<Shared>) {
    let rules_path = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.user_rules_path.clone()
    };
    match rules::read_user_rules_file(&rules_path) {
        Ok(file) => send_json(stream, 200, &user_rules_payload(&rules_path, &file)),
        Err(msg) => err_json(stream, 500, msg),
    }
}

fn handle_rules_user_add(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let add_req: AddUserRuleRequest = match serde_json::from_value(body) {
        Ok(r) => r,
        Err(e) => {
            err_json(stream, 400, format!("请求体字段不合法: {e}"));
            return;
        }
    };
    let rules_path = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.user_rules_path.clone()
    };
    match rules::add_user_rule(&rules_path, add_req) {
        Ok(file) => {
            let mut v = user_rules_payload(&rules_path, &file);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("note".to_string(), Value::String("已保存自定义规则，下次扫描时自动生效".to_string()));
            }
            send_json(stream, 200, &v);
        }
        Err(msg) => err_json(stream, 400, msg),
    }
}

fn handle_rules_user_delete(req: &Request, stream: &mut TcpStream, shared: &Arc<Shared>) {
    let body = match req.body_json() {
        Ok(v) => v,
        Err(msg) => {
            err_json(stream, 400, msg);
            return;
        }
    };
    let Some(kind) = body.get("kind").and_then(|v| v.as_str()) else {
        err_json(stream, 400, "缺少 kind 字段");
        return;
    };
    let Some(index_u64) = body.get("index").and_then(|v| v.as_u64()) else {
        err_json(stream, 400, "缺少非负整数 index 字段");
        return;
    };
    let Ok(index) = usize::try_from(index_u64) else {
        err_json(stream, 400, "index 超出范围");
        return;
    };
    let rules_path = {
        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.user_rules_path.clone()
    };
    match rules::delete_user_rule(&rules_path, kind, index) {
        Ok(file) => send_json(stream, 200, &user_rules_payload(&rules_path, &file)),
        Err(msg) => err_json(stream, 400, msg),
    }
}

fn launch_edge(url: &str) -> Result<(), String> {
    let candidates = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"];
    let edge = candidates.iter().find(|p| Path::new(p).is_file()).ok_or_else(|| "未找到 Microsoft Edge".to_string())?;
    let profile_dir = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|p| p.join("ARK-Storage").join("ui-profile"))
        .unwrap_or_else(|| std::env::temp_dir().join("ARK-Storage-ui-profile"));
    std::fs::create_dir_all(&profile_dir).map_err(|e| format!("创建 UI 配置目录失败: {e}"))?;
    std::process::Command::new(edge)
        .arg(format!("--app={url}"))
        .arg("--window-size=1360,860")
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("启动 Edge 失败: {e}"))
}

fn load_initial_report(explicit: Option<&Path>) -> Result<(Option<Value>, Option<String>), String> {
    match explicit {
        Some(path) => {
            let v = load_report_file(path)?;
            Ok((Some(v), Some(format!("file:{}", path.display()))))
        }
        None => Ok(latest_auto_report().map(|(v, s)| (Some(v), Some(s))).unwrap_or((None, None))),
    }
}

/// Starts the local read-only UI backend and blocks until POST /api/shutdown or Ctrl+C.
pub fn run_ui(opts: UiOptions) -> Result<(), String> {
    STOP.store(false, Ordering::SeqCst);
    let token = generate_token();
    debug_assert!(is_hex_token(&token));
    let (initial_report, report_source) = load_initial_report(opts.report.as_deref())?;
    let listener = TcpListener::bind(("127.0.0.1", opts.port)).map_err(|e| format!("无法绑定 127.0.0.1:{}: {e}", opts.port))?;
    let port = listener.local_addr().map_err(|e| format!("无法获取监听地址: {e}"))?.port();
    listener.set_nonblocking(true).map_err(|e| format!("设置非阻塞监听失败: {e}"))?;
    let output_dirs = collect_output_dirs();
    let production_history_cfg = HistoryConfig::production_default();
    let (
        cleanup_cfg,
        recycle_backend,
        history_cfg,
        smart_backend,
        uninstall_ops,
        uninstall_roots,
        user_rules_path,
        reveal_backend,
    ): (
        CleanupStorageConfig,
        Arc<dyn RecycleBinBackend + Send + Sync>,
        HistoryConfig,
        Arc<dyn SmartElevationBackend + Send + Sync>,
        Arc<dyn UninstallOpsBackend + Send + Sync>,
        UninstallScanRoots,
        PathBuf,
        Arc<dyn RevealBackend + Send + Sync>,
    ) = match &opts.test_cleanup_sandbox {
        Some(sb) => {
            #[cfg(debug_assertions)]
            {
                if !sb.is_absolute() {
                    return Err(format!("测试沙箱目录必须是绝对路径: {}", sb.display()));
                }
                let audit_dir = sb.join("audit");
                let quarantine_dir = sb.join("quarantine");
                std::fs::create_dir_all(&audit_dir)
                    .map_err(|e| format!("创建测试审计目录失败 {}: {e}", audit_dir.display()))?;
                std::fs::create_dir_all(&quarantine_dir)
                    .map_err(|e| format!("创建测试隔离目录失败 {}: {e}", quarantine_dir.display()))?;
                let roots = UninstallScanRoots::for_sandbox(sb);
                for dir in [
                    roots.local_appdata.as_deref(),
                    roots.appdata.as_deref(),
                    roots.programdata.as_deref(),
                    roots.user_desktop.as_deref(),
                    roots.start_menu_programs.as_deref(),
                    roots.startup_folder.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    std::fs::create_dir_all(dir)
                        .map_err(|e| format!("创建测试残留扫描根目录失败 {}: {e}", dir.display()))?;
                }
                let seed_path = sb.join("mock-uninstall.json");
                let mock_ops = if seed_path.is_file() {
                    let bytes = std::fs::read(&seed_path)
                        .map_err(|e| format!("读取 mock-uninstall.json 失败 {}: {e}", seed_path.display()))?;
                    let seed: uninstall::MockUninstallSeed = serde_json::from_slice(&bytes)
                        .map_err(|e| format!("解析 mock-uninstall.json 失败: {e}"))?;
                    MockUninstallOps::from_seed(seed)
                } else {
                    MockUninstallOps::new()
                };
                (
                    CleanupStorageConfig {
                        audit_dir,
                        quarantine_root_override: Some(quarantine_dir),
                    },
                    Arc::new(MockRecycleBin::new()),
                    HistoryConfig { history_dir: sb.join("history") },
                    Arc::new(MockSmartBackend::new()),
                    Arc::new(mock_ops),
                    roots,
                    sb.join("user-rules.json"),
                    Arc::new(MockRevealBackend::with_log(sb.join("mock-reveal-calls.log"))),
                )
            }
            #[cfg(not(debug_assertions))]
            {
                let _ = sb;
                return Err("正式 release 构建不接受 --test-cleanup-sandbox 测试参数".to_string());
            }
        }
        None => (
            CleanupStorageConfig::production_default(),
            Arc::new(WindowsRecycleBin),
            production_history_cfg,
            Arc::new(WindowsSmartElevation::new()),
            Arc::new(WindowsUninstallOps::new()),
            UninstallScanRoots::production(),
            rules::default_user_rules_path(),
            Arc::new(WindowsRevealBackend),
        ),
    };
    let shared = Arc::new(Shared {
        state: Mutex::new(AppState {
            token: token.clone(),
            port,
            scan: ScanState::Idle,
            report: initial_report,
            report_source,
            live_trees: None,
            live_roots: None,
            live_params: RetainedScanParams::default(),
            active_plan: None,
            cleanup_job: CleanupJobState::Idle,
            cleanup_cfg,
            recycle_backend,
            history_cfg,
            smart_backend,
            uninstall_ops,
            uninstall_roots,
            last_leftover_scan: None,
            active_leftover_plan: None,
            uninstall_job: UninstallJobState::Idle,
            user_rules_path,
            reveal_backend,
        }),
        active: AtomicUsize::new(0),
        output_dirs,
    });
    let url = format!("http://127.0.0.1:{port}/?token={token}");
    if opts.no_browser {
        let line = json!({ "url": url, "port": port, "token": token }).to_string();
        println!("{line}");
        let _ = std::io::stdout().flush();
    }
    eprintln!("ARK-Storage UI 本地只读服务已启动: {url}");
    if !opts.no_browser {
        if let Err(msg) = launch_edge(&url) {
            eprintln!("未能自动启动 Edge 应用窗口（{msg}）。请手动用浏览器打开: {url}");
        }
    }
    while !STOP.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                let cur = shared.active.fetch_add(1, Ordering::SeqCst) + 1;
                if cur > MAX_CONNS {
                    shared.active.fetch_sub(1, Ordering::SeqCst);
                    let _ = write_response(&mut stream, 503, "application/json; charset=utf-8", br#"{"ok":false,"error":"too many connections"}"#);
                    continue;
                }
                let sh = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let _ = stream.set_nonblocking(false);
                    handle_connection(&mut stream, &sh);
                    sh.active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    }
    // Give in-flight response writes a brief moment to flush before the process exits.
    std::thread::sleep(Duration::from_millis(80));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_64_hex_chars_and_not_constant() {
        let a = generate_token();
        let b = generate_token();
        assert!(is_hex_token(&a), "token must be 64 hex chars: {a}");
        assert!(is_hex_token(&b));
        assert_ne!(a, b, "tokens must differ between calls");
    }

    #[test]
    fn host_validation_is_strict() {
        assert!(host_allowed("127.0.0.1:12345", 12345));
        assert!(host_allowed("localhost:12345", 12345));
        assert!(host_allowed("LOCALHOST:12345", 12345));
        assert!(!host_allowed("127.0.0.1:12346", 12345));
        assert!(!host_allowed("127.0.0.1", 12345));
        assert!(!host_allowed("evil.com:12345", 12345));
        assert!(!host_allowed("127.0.0.1:12345.evil.com", 12345));
        assert!(!host_allowed("[::1]:12345", 12345));
    }

    #[test]
    fn output_filename_validation_blocks_traversal() {
        assert!(valid_output_filename("ma-real-20261225-2355.json"));
        assert!(!valid_output_filename("../secret.json"));
        assert!(!valid_output_filename("sub\\a.json"));
        assert!(!valid_output_filename("a/b.json"));
        assert!(!valid_output_filename("..json"));
        assert!(!valid_output_filename(r"C:\x\a.json"));
        assert!(!valid_output_filename("notes.txt"));
        assert!(!valid_output_filename(""));
    }

    #[test]
    fn workspace_output_dirs_are_resolved_dynamically() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().expect("engine parent").to_path_buf();
        assert_eq!(exe_workspace_root(), Some(repo_root.clone()), "workspace root must be discovered from current_exe");
        let dirs = collect_output_dirs();
        assert!(dirs.iter().all(|p| p.is_absolute()), "output dirs must be absolute: {dirs:?}");
        assert!(
            dirs.contains(&repo_root.join("engine").join("output")),
            "workspace engine/output must be discovered dynamically: {dirs:?}"
        );
    }

    fn unique_check_paths_temp_dir(tag: &str) -> PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("ark-storage-check-paths-{tag}-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp fixture dir");
        dir
    }

    #[test]
    fn check_paths_preserves_order_and_never_confirms_access_errors() {
        let base = unique_check_paths_temp_dir("order");
        let file = base.join("exists.txt");
        let dir = base.join("sub dir");
        std::fs::write(&file, b"fixture").expect("write fixture file");
        std::fs::create_dir_all(&dir).expect("create fixture dir");
        let missing = base.join("ghost").join("gone.txt");
        let file_s = file.to_string_lossy().to_string();
        let dir_forward = dir.to_string_lossy().replace('\\', "/");
        let raw_paths = vec![file_s.clone(), missing.to_string_lossy().to_string(), dir_forward.clone(), file_s.clone()];
        let results = check_local_paths(&raw_paths).expect("valid local fixture paths");
        assert_eq!(results.len(), 4);
        assert_eq!(results[0].path, file_s);
        assert_eq!(results[0].status, "present");
        assert_eq!(results[0].exists, Some(true));
        assert!(results[0].error.is_none());
        assert_eq!(results[1].path, raw_paths[1]);
        assert_eq!(results[1].status, "missing");
        assert_eq!(results[1].exists, Some(false));
        assert!(results[1].error.is_none(), "confirmed missing carries no error");
        assert_eq!(results[2].path, dir_forward, "original input echoed verbatim");
        assert_eq!(results[2].status, "present");
        assert!(results[2].normalized_path.contains('\\') && !results[2].normalized_path.contains('/'), "normalized_path={}", results[2].normalized_path);
        assert_eq!(results[3].path, file_s, "duplicate input keeps its own ordered result");
        assert_eq!(results[3].status, "present");
        let body = check_paths_response(&results);
        assert_eq!(body["ok"], true);
        assert_eq!(body["checked"], 4);
        assert_eq!(body["counts"]["present"], 3);
        assert_eq!(body["counts"]["missing"], 1);
        assert_eq!(body["counts"]["unknown"], 0);
        assert_eq!(body["counts"]["reparse_blocked"], 0);
        let arr = body["results"].as_array().expect("results array");
        assert_eq!(arr[0]["path"], file_s);
        assert_eq!(arr[0]["exists"], true);
        assert_eq!(arr[0]["status"], "present");
        assert_eq!(arr[1]["path"], raw_paths[1]);
        assert_eq!(arr[1]["exists"], false);
        assert_eq!(arr[1]["status"], "missing");
        assert!(arr[1]["error"].is_null());
        // Access-denied (5) / sharing violation (32) must never become confirmed missing.
        assert!(!error_is_not_found(&std::io::Error::from_raw_os_error(5)));
        assert!(!error_is_not_found(&std::io::Error::from_raw_os_error(32)));
        assert!(error_is_not_found(&std::io::Error::from_raw_os_error(2)));
        assert!(error_is_not_found(&std::io::Error::from_raw_os_error(3)));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn check_paths_request_validation_rejects_bad_batches() {
        assert!(parse_check_paths_request(&json!({})).is_err());
        assert!(parse_check_paths_request(&json!({"paths": "C:\\x"})).is_err());
        assert!(parse_check_paths_request(&json!({"paths": []})).is_err());
        assert!(parse_check_paths_request(&json!({"paths": [1]})).is_err());
        assert!(parse_check_paths_request(&json!({"paths": [""]})).is_err());
        assert!(parse_check_paths_request(&json!({"paths": [" C:\\x"]})).is_err());
        assert!(parse_check_paths_request(&json!({"paths": ["C:\\x "]})).is_err());
        assert!(parse_check_paths_request(&json!({"paths": ["C:\\a\"b"]})).is_err());
        assert!(parse_check_paths_request(&json!({"paths": ["C:\\a\nb"]})).is_err());
        let max = vec!["C:\\x"; 200];
        assert_eq!(parse_check_paths_request(&json!({"paths": max})).expect("200 allowed").len(), 200);
        let too_many = vec!["C:\\x"; 201];
        assert!(parse_check_paths_request(&json!({"paths": too_many})).is_err(), "201 paths must be rejected");
        for bad in [r"", r" C:\x", r"C:\x ", "C:\\a\"b", "C:\\a\nb", r"\\server\share\x", r"C:\a\..\b", r"relative\x", r"\\?\C:\x"] {
            let raw = vec![bad.to_string()];
            assert!(check_local_paths(&raw).is_err(), "path {bad:?} must be rejected");
        }
        // Any invalid path rejects the whole batch during validation; no metadata read happens.
        let mixed = vec![r"C:\ok".to_string(), r"\\server\share\x".to_string()];
        assert!(check_local_paths(&mixed).is_err());
    }

    #[test]
    fn check_paths_blocks_reparse_ancestors_but_reports_final_reparse_as_present() {
        let base = unique_check_paths_temp_dir("junction");
        let target = base.join("target");
        let nested = target.join("nested");
        std::fs::create_dir_all(&nested).expect("create target");
        std::fs::write(nested.join("child.txt"), b"junction-data").expect("write target child");
        let link = base.join("link");
        let out = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&link)
            .arg(&target)
            .output()
            .expect("run mklink /J");
        assert!(out.status.success(), "mklink /J failed: {:?} {}", out.status, String::from_utf8_lossy(&out.stderr));
        let link_s = link.to_string_lossy().to_string();
        let through = link.join("nested").join("child.txt").to_string_lossy().to_string();
        let results = check_local_paths(&[link_s, through]).expect("valid fixture paths");
        // The junction itself is an existing entry (final symlink_metadata does not follow it).
        assert_eq!(results[0].status, "present");
        assert_eq!(results[0].exists, Some(true));
        // A path traversing the junction as an ancestor is blocked and not confirmed present/missing.
        assert_eq!(results[1].status, "reparse_blocked");
        assert_eq!(results[1].exists, None);
        assert!(results[1].error.as_deref().unwrap_or("").contains("重解析点"));
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&base);
    }

    fn check_paths_test_shared(port: u16, token: &str, sandbox: &Path) -> Arc<Shared> {
        Arc::new(Shared {
            state: Mutex::new(AppState {
                token: token.to_string(),
                port,
                scan: ScanState::Idle,
                report: None,
                report_source: None,
                live_trees: None,
                live_roots: None,
                live_params: RetainedScanParams::default(),
                active_plan: None,
                cleanup_job: CleanupJobState::Idle,
                cleanup_cfg: CleanupStorageConfig { audit_dir: sandbox.join("audit"), quarantine_root_override: Some(sandbox.join("quarantine")) },
                recycle_backend: Arc::new(MockRecycleBin::new()),
                history_cfg: HistoryConfig { history_dir: sandbox.join("history") },
                smart_backend: Arc::new(MockSmartBackend::new()),
                uninstall_ops: Arc::new(MockUninstallOps::new()),
                uninstall_roots: UninstallScanRoots::for_sandbox(sandbox),
                last_leftover_scan: None,
                active_leftover_plan: None,
                uninstall_job: UninstallJobState::Idle,
                user_rules_path: sandbox.join("user-rules.json"),
                reveal_backend: Arc::new(MockRevealBackend::with_log(sandbox.join("mock-reveal-calls.log"))),
            }),
            active: AtomicUsize::new(0),
            output_dirs: Vec::new(),
        })
    }

    fn http_once(port: u16, raw: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to test listener");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        stream.write_all(raw.as_bytes()).expect("write raw request");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).expect("read raw response");
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = match text.split_once("\r\n\r\n") {
            Some((h, b)) => (h.to_string(), b.to_string()),
            None => (text, String::new()),
        };
        let status = head.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
        (status, body)
    }

    #[test]
    fn check_paths_endpoint_guards_auth_limit_and_contract() {
        let base = unique_check_paths_temp_dir("http");
        let file = base.join("exists.txt");
        std::fs::write(&file, b"fixture").expect("write fixture file");
        let missing = base.join("missing.txt");
        let token = "a".repeat(64);
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test listener");
        let port = listener.local_addr().expect("listener addr").port();
        let shared = check_paths_test_shared(port, &token, &base);
        let handle = std::thread::spawn(move || {
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().expect("accept test connection");
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                handle_connection(&mut stream, &shared);
            }
        });
        let host = format!("127.0.0.1:{port}");
        let body = json!({"paths": [file.to_string_lossy(), missing.to_string_lossy()]}).to_string();

        // 1. Missing X-ARK-Token -> 403.
        let raw = format!("POST /api/system/check-paths HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let (st, resp) = http_once(port, &raw);
        assert_eq!(st, 403, "no token must be 403: {resp}");
        assert!(resp.contains("X-ARK-Token"));

        // 2. Wrong Host with valid token -> 403 (same Host guard as every route).
        let raw = format!("POST /api/system/check-paths HTTP/1.1\r\nHost: evil.example\r\nX-ARK-Token: {token}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let (st, resp) = http_once(port, &raw);
        assert_eq!(st, 403, "bad Host must be 403: {resp}");

        // 3. Valid request -> 200 with ordered results and explicit statuses.
        let raw = format!("POST /api/system/check-paths HTTP/1.1\r\nHost: {host}\r\nX-ARK-Token: {token}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let (st, resp) = http_once(port, &raw);
        assert_eq!(st, 200, "valid check-paths must be 200: {resp}");
        let v: Value = serde_json::from_str(&resp).expect("check-paths JSON");
        assert_eq!(v["ok"], true);
        assert_eq!(v["checked"], 2);
        assert_eq!(v["results"][0]["path"], file.to_string_lossy().as_ref());
        assert_eq!(v["results"][0]["exists"], true);
        assert_eq!(v["results"][0]["status"], "present");
        assert_eq!(v["results"][1]["path"], missing.to_string_lossy().as_ref());
        assert_eq!(v["results"][1]["exists"], false);
        assert_eq!(v["results"][1]["status"], "missing");
        assert_eq!(v["counts"]["present"], 1);
        assert_eq!(v["counts"]["missing"], 1);

        // 4. More than 200 paths -> 400.
        let many = json!({"paths": vec!["C:\\x"; 201]}).to_string();
        let raw = format!("POST /api/system/check-paths HTTP/1.1\r\nHost: {host}\r\nX-ARK-Token: {token}\r\nContent-Length: {}\r\n\r\n{many}", many.len());
        let (st, resp) = http_once(port, &raw);
        assert_eq!(st, 400, "201 paths must be 400: {resp}");
        assert!(resp.contains("200"));

        // 5. Invalid path syntax (UNC) -> 400, consistent with reveal validation.
        let bad = json!({"paths": [r"\\server\share\x"]}).to_string();
        let raw = format!("POST /api/system/check-paths HTTP/1.1\r\nHost: {host}\r\nX-ARK-Token: {token}\r\nContent-Length: {}\r\n\r\n{bad}", bad.len());
        let (st, resp) = http_once(port, &raw);
        assert_eq!(st, 400, "UNC path must be 400: {resp}");

        // 6. Non-POST method is not routed (consistent with other POST-only API routes).
        let raw = format!("GET /api/system/check-paths HTTP/1.1\r\nHost: {host}\r\nX-ARK-Token: {token}\r\n\r\n");
        let (st, resp) = http_once(port, &raw);
        assert_eq!(st, 404, "GET check-paths must be 404 unknown endpoint: {resp}");

        handle.join().expect("test listener thread");
        let _ = std::fs::remove_dir_all(&base);
    }

    // ========================================================================
    // T002: partial directory / single-drive fast rescan tests (synthetic temp fixtures only)
    // ========================================================================

    fn t2_temp_base(tag: &str) -> PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let base = std::env::temp_dir().join(format!("ark-storage-mg-ux-t2-{tag}-{}-{nonce}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create temp fixture base");
        base
    }

    fn t2_write(path: &Path, size: usize) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create fixture parent");
        }
        std::fs::write(path, vec![0x5Au8; size]).expect("write fixture file");
    }

    fn t2_scan(paths: &[PathBuf], file_node_bytes: u64) -> Vec<FastScanRootResult> {
        let cancel = AtomicBool::new(false);
        let progress = |_: &[(&str, u64)], _: u64| {};
        fastscan::fast_scan_roots(paths, FastScanOptions { file_node_bytes, max_entries: 100_000, ..FastScanOptions::default() }, &cancel, &progress)
            .expect("scan temp fixture")
    }

    fn t2_params(file_node_bytes: u64) -> RetainedScanParams {
        RetainedScanParams { top: 50, min_suggest_bytes: 50 * 1024 * 1024, file_node_bytes, max_entries: 100_000 }
    }

    fn t2_initial_state(paths: &[PathBuf], prepared: &PreparedRules, params: &RetainedScanParams) -> (Value, Vec<LiveRoot>, Vec<RootScanResult>) {
        let results = t2_scan(paths, params.file_node_bytes);
        let retained: Vec<RootScanResult> = results.iter().map(RootScanResult::from_result).collect();
        let (report, live) = analysis::build_report(results, prepared, params.top, params.min_suggest_bytes, params.file_node_bytes, 0, true);
        (serde_json::to_value(&report).expect("report json"), live, retained)
    }

    fn t2_root_entry<'a>(report: &'a Value, path: &str) -> &'a Value {
        report["roots"]
            .as_array()
            .expect("roots array")
            .iter()
            .find(|r| r["path"].as_str().map(|p| p.eq_ignore_ascii_case(path)).unwrap_or(false))
            .unwrap_or_else(|| panic!("root {path} missing from report"))
    }

    fn t2_tree_has_name(tree: &ScanTree, name: &str) -> bool {
        tree.nodes.iter().any(|n| n.name.eq_ignore_ascii_case(name))
    }

    fn t2_subtree_by_path(tree: &ScanTree, display: &str) -> Option<usize> {
        (0..tree.nodes.len()).find(|&i| tree.full_path(i).eq_ignore_ascii_case(display))
    }

    fn t2_owner_and_root_sums(report: &Value) -> (u64, u64) {
        let owner_sum: u64 = report["owner_types"].as_array().expect("owner_types").iter().filter_map(|r| r["unique_alloc"].as_u64()).sum();
        let roots_sum: u64 = report["roots"].as_array().expect("roots").iter().filter_map(|r| r["scanned_unique_alloc"].as_u64()).sum();
        (owner_sum, roots_sum)
    }

    #[test]
    fn scan_mode_parse_history_policy_and_plan_fallbacks() {
        assert_eq!(ScanMode::parse(None), Ok(ScanMode::Replace));
        let null_v = json!(null);
        assert_eq!(ScanMode::parse(Some(&null_v)), Ok(ScanMode::Replace));
        let replace_v = json!("replace");
        let merge_v = json!("merge_roots");
        let refresh_v = json!("refresh_subdir");
        let bogus_v = json!("bogus");
        let number_v = json!(123);
        assert_eq!(ScanMode::parse(Some(&replace_v)).unwrap(), ScanMode::Replace);
        assert_eq!(ScanMode::parse(Some(&merge_v)).unwrap(), ScanMode::MergeRoots);
        assert_eq!(ScanMode::parse(Some(&refresh_v)).unwrap(), ScanMode::RefreshSubdir);
        assert!(ScanMode::parse(Some(&bogus_v)).is_err());
        assert!(ScanMode::parse(Some(&number_v)).is_err());

        // History snapshot policy: full/merged drive scans keep auto snapshot; standalone single-subdirectory does not.
        assert!(should_auto_save_history(ScanMode::Replace, &["D:\\Data".to_string()]));
        assert!(should_auto_save_history(ScanMode::MergeRoots, &["D:\\Data".to_string()]));
        assert!(!should_auto_save_history(ScanMode::RefreshSubdir, &["D:\\Data".to_string()]));
        assert!(should_auto_save_history(ScanMode::RefreshSubdir, &["E:\\".to_string()]));
        assert!(!should_auto_save_history(ScanMode::RefreshSubdir, &[]));

        // Planning without prior live state: merge_roots and standalone refresh_subdir degrade to replace.
        let base = t2_temp_base("plan");
        let solo = base.join("solo");
        std::fs::create_dir_all(&solo).expect("create solo dir");
        let solo_disp = crate::windows::local_display_path(&solo).expect("solo display");
        let probe = probe_local_directory(&solo_disp);
        assert_eq!(probe, DirProbe::OkDir);
        match plan_scan_work(ScanMode::MergeRoots, None, None, std::slice::from_ref(&solo), std::slice::from_ref(&solo_disp), None) {
            Ok((ScanWorkPlan::ReplaceAll { .. }, "replace")) => {}
            Ok((_, applied)) => panic!("merge_roots without live state must apply replace, got {applied}"),
            Err((status, msg)) => panic!("unexpected merge_roots rejection {status}: {msg}"),
        }
        match plan_scan_work(ScanMode::RefreshSubdir, None, None, std::slice::from_ref(&solo), std::slice::from_ref(&solo_disp), Some(&probe)) {
            Ok((ScanWorkPlan::ReplaceAll { .. }, "replace")) => {}
            Ok((_, applied)) => panic!("standalone refresh_subdir must apply replace, got {applied}"),
            Err((status, msg)) => panic!("unexpected refresh_subdir rejection {status}: {msg}"),
        }
        // refresh_subdir requires exactly one root.
        match plan_scan_work(ScanMode::RefreshSubdir, None, None, &[solo.clone(), solo.clone()], &[solo_disp.clone(), solo_disp.clone()], Some(&probe)) {
            Err((400, msg)) => assert!(msg.contains("1 个"), "msg={msg}"),
            Ok((_, _)) => panic!("two roots must be rejected for refresh_subdir"),
            Err((status, msg)) => panic!("unexpected status {status}: {msg}"),
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn merge_roots_refreshes_requested_root_and_preserves_untouched_root() {
        let base = t2_temp_base("merge");
        let root_a = base.join("root_a");
        let root_b = base.join("root_b");
        t2_write(&root_a.join("alpha").join("a1.bin"), 65_536);
        t2_write(&root_a.join("alpha").join("a2.bin"), 32_768);
        t2_write(&root_a.join("root_a_file.bin"), 16_384);
        t2_write(&root_b.join("beta").join("b1.bin"), 131_072);
        t2_write(&root_b.join("b_root.bin"), 49_152);
        let prepared = analysis::prepare_rules(None).expect("rules");
        let params = t2_params(0);
        let paths = vec![root_a.clone(), root_b.clone()];
        let (initial_report, initial_live, initial_retained) = t2_initial_state(&paths, &prepared, &params);
        let root_a_disp = initial_retained[0].root.clone();
        let root_b_disp = initial_retained[1].root.clone();
        let rb_initial = t2_root_entry(&initial_report, &root_b_disp).clone();
        let b_files_initial = rb_initial["files"].as_u64().expect("b files");
        let b_dirs_initial = rb_initial["dirs"].as_u64().expect("b dirs");
        let b_unique_initial = initial_retained[1].alloc_unique;
        let b_logical_initial = initial_retained[1].path_logical;
        let b_tree_nodes_initial = initial_live[1].tree.nodes.len();
        let b_tree_logical_initial = initial_live[1].totals[0].logical;
        assert_eq!(b_files_initial, 2, "root_b has two files");
        assert_eq!(rb_initial["scanned_unique_alloc"].as_u64(), Some(b_unique_initial));
        assert_eq!(rb_initial["scanned_path_logical"].as_u64(), Some(b_logical_initial));
        assert!(t2_tree_has_name(&initial_live[1].tree, "b1.bin"));

        // Sentinel added to root_b AFTER the initial scan: merge_roots rescans only root_a, so it must never appear.
        t2_write(&root_b.join("late_b_sentinel.bin"), 81_920);

        // Mutate root_a on disk: shrink/delete/add files.
        std::fs::remove_file(root_a.join("alpha").join("a2.bin")).expect("delete a2");
        t2_write(&root_a.join("alpha").join("a1.bin"), 196_608);
        t2_write(&root_a.join("new_dir").join("fresh.bin"), 24_576);
        let refreshed = t2_scan(std::slice::from_ref(&root_a), params.file_node_bytes);
        assert_eq!(refreshed.len(), 1);
        let new_a_alloc_unique = refreshed[0].alloc_unique;
        let new_a_logical = refreshed[0].path_logical;
        let new_a_files = refreshed[0].file_paths;
        assert_ne!(new_a_logical, initial_retained[0].path_logical, "root_a changed on disk");

        let (merged_meta, merged_results) = merge_refreshed_roots(&initial_retained, initial_live, refreshed).expect("merge refreshed roots");
        assert_eq!(merged_results.len(), 2, "one refreshed + one preserved root");
        assert!(merged_meta[0].root.eq_ignore_ascii_case(&root_a_disp));
        assert!(merged_meta[1].root.eq_ignore_ascii_case(&root_b_disp));
        // Retained metadata for untouched root_b is unchanged.
        assert_eq!(merged_meta[1].alloc_unique, b_unique_initial);
        assert_eq!(merged_meta[1].file_paths, b_files_initial);
        assert_eq!(merged_meta[1].path_logical, b_logical_initial);
        assert_eq!(merged_results[1].tree.nodes.len(), b_tree_nodes_initial, "untouched tree moved, not rescanned");

        let (report, new_live) = analysis::build_report(merged_results, &prepared, params.top, params.min_suggest_bytes, params.file_node_bytes, 0, true);
        let merged_report = serde_json::to_value(&report).expect("merged report json");
        let roots = merged_report["roots"].as_array().expect("roots");
        assert_eq!(roots.len(), 2, "both roots present in rebuilt report");
        let ra_after = t2_root_entry(&merged_report, &root_a_disp).clone();
        let rb_after = t2_root_entry(&merged_report, &root_b_disp).clone();
        assert_eq!(ra_after["files"].as_u64(), Some(new_a_files), "requested root refreshed");
        assert_eq!(ra_after["scanned_unique_alloc"].as_u64(), Some(new_a_alloc_unique));
        assert_eq!(ra_after["scanned_path_logical"].as_u64(), Some(new_a_logical));
        // Untouched root_b preserved exactly in rebuilt report.
        assert_eq!(rb_after["files"].as_u64(), Some(b_files_initial), "root_b must keep original file count (sentinel not scanned)");
        assert_eq!(rb_after["dirs"].as_u64(), Some(b_dirs_initial));
        assert_eq!(rb_after["scanned_unique_alloc"].as_u64(), Some(b_unique_initial));
        assert_eq!(rb_after["scanned_path_logical"].as_u64(), Some(b_logical_initial));
        assert!(!t2_tree_has_name(&new_live[1].tree, "late_b_sentinel.bin"), "untouched root_b must not be re-scanned by merge_roots");
        assert!(t2_tree_has_name(&new_live[0].tree, "fresh.bin"), "refreshed root_a tree updated");
        assert!(!t2_tree_has_name(&new_live[0].tree, "a2.bin"), "deleted file removed from refreshed root_a tree");
        assert_eq!(new_live[0].totals[0].logical, new_a_logical);
        assert_eq!(new_live[1].totals[0].logical, b_tree_logical_initial);
        // Cross-check report accounting with mixed refreshed/preserved roots.
        let (owner_sum, roots_sum) = t2_owner_and_root_sums(&merged_report);
        assert_eq!(owner_sum, roots_sum, "owner_types unique_alloc sum must equal roots scanned_unique_alloc sum");
        assert_eq!(roots_sum, new_a_alloc_unique + b_unique_initial);

        // Validation: a root strictly inside an existing scanned root must be rejected in favour of refresh_subdir.
        let nested_target = format!("{root_a_disp}\\alpha");
        let err = validate_merge_roots_overlap(&merged_meta, std::slice::from_ref(&nested_target)).expect_err("nested root must be rejected");
        assert!(err.contains("refresh_subdir"), "err={err}");

        // A new disjoint root is appended while both existing roots stay intact.
        let root_c = base.join("root_c");
        t2_write(&root_c.join("c.bin"), 12_288);
        let c_results = t2_scan(std::slice::from_ref(&root_c), params.file_node_bytes);
        let c_disp = c_results[0].root.clone();
        let (meta3, results3) = merge_refreshed_roots(&merged_meta, new_live, c_results).expect("append disjoint root");
        assert_eq!(results3.len(), 3);
        assert!(meta3[2].root.eq_ignore_ascii_case(&c_disp));
        let (report3, _live3) = analysis::build_report(results3, &prepared, params.top, params.min_suggest_bytes, params.file_node_bytes, 0, true);
        let report3_value = serde_json::to_value(&report3).expect("3-root report json");
        assert_eq!(report3_value["roots"].as_array().expect("roots").len(), 3);
        assert_eq!(t2_root_entry(&report3_value, &root_b_disp)["files"].as_u64(), Some(b_files_initial), "root_b still preserved after second merge");
        assert_eq!(t2_root_entry(&report3_value, &c_disp)["files"].as_u64(), Some(1));
        let (owner_sum3, roots_sum3) = t2_owner_and_root_sums(&report3_value);
        assert_eq!(owner_sum3, roots_sum3);
        assert_eq!(roots_sum3, new_a_alloc_unique + b_unique_initial + meta3[2].alloc_unique);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn refresh_subdir_splices_target_without_rescanning_siblings_and_rejects_bad_paths() {
        let base = t2_temp_base("refresh");
        let root = base.join("root");
        let sub1 = root.join("sub1");
        let sub2 = root.join("sub2");
        t2_write(&sub1.join("keep.bin"), 65_536);
        t2_write(&sub1.join("del.bin"), 131_072);
        t2_write(&sub1.join("deep").join("deep.bin"), 32_768);
        t2_write(&sub2.join("sib.bin"), 262_144);
        t2_write(&root.join("rootfile.bin"), 16_384);
        let prepared = analysis::prepare_rules(None).expect("rules");
        let params = t2_params(0);
        let (initial_report, initial_live, initial_retained) = t2_initial_state(std::slice::from_ref(&root), &prepared, &params);
        let root_disp = initial_retained[0].root.clone();
        let sub1_disp = crate::windows::local_display_path(&sub1).expect("sub1 display");
        let sub2_disp = crate::windows::local_display_path(&sub2).expect("sub2 display");
        let initial_entry = t2_root_entry(&initial_report, &root_disp).clone();
        let initial_files = initial_entry["files"].as_u64().expect("initial files");
        let initial_unique = initial_entry["scanned_unique_alloc"].as_u64().expect("initial unique");
        let initial_logical = initial_entry["scanned_path_logical"].as_u64().expect("initial logical");
        assert_eq!(initial_files, 5, "keep, del, deep/deep, sib, rootfile");
        let sub1_idx = t2_subtree_by_path(&initial_live[0].tree, &sub1_disp).expect("sub1 node");
        let sub2_idx = t2_subtree_by_path(&initial_live[0].tree, &sub2_disp).expect("sub2 node");
        let old_sub1 = initial_live[0].tree.subtree_totals(sub1_idx).expect("old sub1 totals");
        let old_sub2 = initial_live[0].tree.subtree_totals(sub2_idx).expect("old sub2 totals");
        assert_eq!(old_sub1.files, 3);
        assert_eq!(old_sub2.files, 1);

        // Mutate sub1 only; a sentinel is added to sibling sub2 AFTER the initial scan to prove it is not rescanned.
        std::fs::remove_file(sub1.join("del.bin")).expect("delete del.bin");
        t2_write(&sub1.join("keep.bin"), 98_304);
        t2_write(&sub1.join("new.bin"), 40_960);
        t2_write(&sub2.join("late_sibling_sentinel.bin"), 122_880);

        let validated = fastscan::validate_roots(std::slice::from_ref(&sub1)).expect("validate sub1 path");
        assert_eq!(validated, vec![sub1_disp.clone()]);
        assert_eq!(probe_local_directory(&validated[0]), DirProbe::OkDir);
        assert_eq!(locate_refresh_target(&initial_retained, &initial_live, &sub1_disp), Some((0, sub1_idx)));
        // refresh_subdir plans: targeted splice only.
        match plan_scan_work(ScanMode::RefreshSubdir, Some(&initial_retained), Some(&initial_live), std::slice::from_ref(&sub1), &validated, Some(&DirProbe::OkDir)) {
            Ok((ScanWorkPlan::RefreshSplice { root_idx, node_idx, target }, "refresh_subdir")) => {
                assert_eq!((root_idx, node_idx), (0, sub1_idx));
                assert_eq!(target, sub1_disp);
            }
            Ok((_, applied)) => panic!("unexpected applied mode {applied}"),
            Err((status, msg)) => panic!("unexpected planning error {status}: {msg}"),
        }

        // Rescan ONLY sub1 through fast_scan_roots, then splice into the retained tree.
        let scan_sub1 = t2_scan(std::slice::from_ref(&sub1), params.file_node_bytes);
        assert_eq!(scan_sub1.len(), 1);
        let new_sub1_files = scan_sub1[0].file_paths;
        let new_sub1_logical = scan_sub1[0].path_logical;
        let new_sub1_unique = scan_sub1[0].alloc_unique;
        assert_eq!(new_sub1_files, 3, "keep.bin + new.bin + deep/deep.bin");
        let mut retained_work = initial_retained.clone();
        let mut live_work = initial_live.clone();
        let scan_result = scan_sub1.into_iter().next().expect("one result");
        apply_refresh_splice(&mut retained_work, &mut live_work, 0, sub1_idx, scan_result, &sub1_disp).expect("splice sub1");
        let (report2, new_live, new_retained) = build_report_from_live(retained_work, live_work, &prepared, &params, 0);

        let expected_files = initial_files - old_sub1.files + new_sub1_files;
        let expected_logical = initial_logical - old_sub1.logical + new_sub1_logical;
        let expected_unique = initial_unique - old_sub1.alloc_unique + new_sub1_unique;
        assert_eq!(new_retained.len(), 1);
        assert_eq!(new_retained[0].file_paths, expected_files);
        assert_eq!(new_retained[0].path_logical, expected_logical);
        assert_eq!(new_retained[0].alloc_unique, expected_unique);
        let entry2 = t2_root_entry(&report2, &root_disp).clone();
        assert_eq!(entry2["files"].as_u64(), Some(expected_files));
        assert_eq!(entry2["scanned_path_logical"].as_u64(), Some(expected_logical));
        assert_eq!(entry2["scanned_unique_alloc"].as_u64(), Some(expected_unique));
        let tree2 = &new_live[0].tree;
        assert!(t2_tree_has_name(tree2, "new.bin"), "new file spliced into tree");
        assert!(!t2_tree_has_name(tree2, "del.bin"), "deleted file removed from tree");
        assert!(!t2_tree_has_name(tree2, "late_sibling_sentinel.bin"), "sibling sub2 must NOT be rescanned by refresh_subdir");
        let sub1_idx2 = t2_subtree_by_path(tree2, &sub1_disp).expect("sub1 after splice");
        let sub2_idx2 = t2_subtree_by_path(tree2, &sub2_disp).expect("sub2 after splice");
        let new_sub1_totals = tree2.subtree_totals(sub1_idx2).expect("new sub1 totals");
        assert_eq!(new_sub1_totals.files, new_sub1_files);
        assert_eq!(new_sub1_totals.logical, new_sub1_logical);
        assert_eq!(new_sub1_totals.alloc_unique, new_sub1_unique);
        assert_eq!(tree2.subtree_totals(sub2_idx2), Some(old_sub2), "sibling subtree totals unchanged");
        let rollup2 = tree2.rollup();
        assert_eq!(rollup2[0].files, expected_files);
        assert_eq!(rollup2[0].logical, expected_logical);
        assert_eq!(rollup2[0].alloc_unique, expected_unique);
        assert_eq!(rollup2[0].dirs, 4, "root + sub1 + sub1/deep + sub2");
        for i in 0..tree2.nodes.len() {
            assert_eq!(tree2.subtree_totals(i), Some(rollup2[i]), "ancestor totals must propagate exactly after splice at {i}");
        }
        let (owner_sum2, roots_sum2) = t2_owner_and_root_sums(&report2);
        assert_eq!(owner_sum2, roots_sum2);
        assert_eq!(roots_sum2, expected_unique);

        // Missing target branch: delete sub1 from disk, probe must report Missing, plan must choose RefreshRemove.
        std::fs::remove_dir_all(&sub1).expect("remove sub1");
        assert_eq!(probe_local_directory(&sub1_disp), DirProbe::Missing);
        let located2 = locate_refresh_target(&new_retained, &new_live, &sub1_disp).expect("locate sub1 in updated state");
        let (ri2, ni2) = located2;
        match plan_scan_work(ScanMode::RefreshSubdir, Some(&new_retained), Some(&new_live), std::slice::from_ref(&sub1), std::slice::from_ref(&sub1_disp), Some(&DirProbe::Missing)) {
            Ok((ScanWorkPlan::RefreshRemove { root_idx, node_idx, target }, "refresh_subdir")) => {
                assert_eq!((root_idx, node_idx), (ri2, ni2));
                assert_eq!(target, sub1_disp);
            }
            Ok((_, applied)) => panic!("covered missing target must plan RefreshRemove, got {applied}"),
            Err((status, msg)) => panic!("covered missing target rejected {status}: {msg}"),
        }
        let sub1_totals_now = new_live[ri2].tree.subtree_totals(ni2).expect("sub1 totals before removal");
        let sub2_totals_now = new_live[ri2].tree.subtree_totals(sub2_idx2).expect("sub2 totals before removal");
        let mut retained_rem = new_retained.clone();
        let mut live_rem = new_live.clone();
        apply_refresh_removal(&mut retained_rem, &mut live_rem, ri2, ni2, &sub1_disp).expect("remove missing sub1");
        let (report3, live3, retained3) = build_report_from_live(retained_rem, live_rem, &prepared, &params, 0);
        let expected_files_removed = expected_files - sub1_totals_now.files;
        let expected_logical_removed = expected_logical - sub1_totals_now.logical;
        let expected_unique_removed = expected_unique - sub1_totals_now.alloc_unique;
        assert_eq!(expected_files_removed, 2, "sib.bin + rootfile.bin remain");
        assert_eq!(retained3[0].file_paths, expected_files_removed);
        assert_eq!(retained3[0].path_logical, expected_logical_removed);
        assert_eq!(retained3[0].alloc_unique, expected_unique_removed);
        let entry3 = t2_root_entry(&report3, &root_disp).clone();
        assert_eq!(entry3["files"].as_u64(), Some(expected_files_removed));
        assert_eq!(entry3["scanned_path_logical"].as_u64(), Some(expected_logical_removed));
        assert_eq!(entry3["scanned_unique_alloc"].as_u64(), Some(expected_unique_removed));
        let tree3 = &live3[0].tree;
        assert!(!t2_tree_has_name(tree3, "sub1"), "removed subtree node must disappear");
        assert!(!t2_tree_has_name(tree3, "keep.bin"));
        assert!(!t2_tree_has_name(tree3, "late_sibling_sentinel.bin"), "sibling still untouched");
        assert!(t2_tree_has_name(tree3, "sib.bin"));
        let sub2_idx3 = t2_subtree_by_path(tree3, &sub2_disp).expect("sub2 after removal");
        assert_eq!(tree3.subtree_totals(sub2_idx3), Some(sub2_totals_now), "sibling totals unchanged after removal");
        assert_eq!(tree3.subtree_totals(0).expect("root totals after removal").files, expected_files_removed);
        let (owner_sum3, roots_sum3) = t2_owner_and_root_sums(&report3);
        assert_eq!(owner_sum3, roots_sum3);
        assert_eq!(roots_sum3, expected_unique_removed);

        // --- Invalid / reparse-ancestor / missing-uncovered rejections ---
        // 1) Relative path fails existing local normalization validation.
        assert!(fastscan::validate_roots(&[PathBuf::from("relative\\path")]).is_err());
        // 2) Positional binding check the handler relies on: existing root index resolution stays case-insensitive.
        assert_eq!(locate_refresh_target(&retained3, &live3, &sub1_disp.to_lowercase()), None, "removed node no longer locatable");
        // 3) Missing and not covered by any retained live root -> HTTP 404 planning error.
        let ghost = base.join("ghost_not_scanned");
        let ghost_disp = crate::windows::local_display_path(&ghost).expect("ghost display");
        let ghost_probe = probe_local_directory(&ghost_disp);
        assert_eq!(ghost_probe, DirProbe::Missing);
        match plan_scan_work(ScanMode::RefreshSubdir, Some(&new_retained), Some(&new_live), std::slice::from_ref(&ghost), std::slice::from_ref(&ghost_disp), Some(&ghost_probe)) {
            Err((404, msg)) => assert!(msg.contains("不存在"), "msg={msg}"),
            Ok((_, _)) => panic!("missing uncovered target must be rejected"),
            Err((status, msg)) => panic!("unexpected status {status}: {msg}"),
        }
        // 4) Existing non-directory target -> NotDir -> HTTP 400.
        let file_target = base.join("not_a_dir.txt");
        t2_write(&file_target, 1024);
        let file_disp = crate::windows::local_display_path(&file_target).expect("file display");
        let file_probe = probe_local_directory(&file_disp);
        assert_eq!(file_probe, DirProbe::NotDir);
        match plan_scan_work(ScanMode::RefreshSubdir, Some(&new_retained), Some(&new_live), std::slice::from_ref(&file_target), std::slice::from_ref(&file_disp), Some(&file_probe)) {
            Err((400, msg)) => assert!(msg.contains("不是目录"), "msg={msg}"),
            Ok((_, _)) => panic!("file target must be rejected"),
            Err((status, msg)) => panic!("unexpected status {status}: {msg}"),
        }
        // 5) Reparse-point ancestor (junction): both traversal-through and junction-as-final-target are blocked as HTTP 400.
        let link = base.join("junction_link");
        let out = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&link)
            .arg(&root)
            .output()
            .expect("run mklink /J");
        assert!(out.status.success(), "mklink /J failed: {:?} {}", out.status, String::from_utf8_lossy(&out.stderr));
        let through = link.join("sub2");
        let through_disp = crate::windows::local_display_path(&through).expect("through-junction display");
        assert!(fastscan::validate_roots(std::slice::from_ref(&through)).is_ok(), "lexical validation alone accepts junction paths; reparse guard must reject");
        let probe_ancestor = probe_local_directory(&through_disp);
        match &probe_ancestor {
            DirProbe::ReparseBlocked { path } => assert!(path.to_lowercase().contains("junction_link"), "path={path}"),
            other => panic!("junction ancestor must be ReparseBlocked, got {other:?}"),
        }
        match plan_scan_work(ScanMode::RefreshSubdir, Some(&new_retained), Some(&new_live), std::slice::from_ref(&through), std::slice::from_ref(&through_disp), Some(&probe_ancestor)) {
            Err((400, msg)) => assert!(msg.contains("重解析点"), "msg={msg}"),
            Ok((_, _)) => panic!("reparse ancestor must be rejected"),
            Err((status, msg)) => panic!("unexpected status {status}: {msg}"),
        }
        let link_disp = crate::windows::local_display_path(&link).expect("junction display");
        let probe_final = probe_local_directory(&link_disp);
        assert!(matches!(probe_final, DirProbe::ReparseBlocked { .. }), "junction as final target must also be blocked, got {probe_final:?}");
        match plan_scan_work(ScanMode::RefreshSubdir, Some(&new_retained), Some(&new_live), std::slice::from_ref(&link), std::slice::from_ref(&link_disp), Some(&probe_final)) {
            Err((400, msg)) => assert!(msg.contains("重解析点"), "msg={msg}"),
            Ok((_, _)) => panic!("final reparse target must be rejected"),
            Err((status, msg)) => panic!("unexpected status {status}: {msg}"),
        }

        // Clean up: remove the junction link itself first (never follow into target), then the whole temp fixture.
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&base);
    }
}