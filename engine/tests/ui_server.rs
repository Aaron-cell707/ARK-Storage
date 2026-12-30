// Milestone C2 integration tests: spawn the real `ark-storage ui --no-browser --port 0` binary and talk raw HTTP/1.1.
// Purely offline; never launches Edge; uses only std + serde_json (no extra crates).
use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Guard {
    child: Option<Child>,
}
impl Guard {
    fn take_for_wait(&mut self) -> Child {
        self.child.take().expect("child already taken")
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn raw_http(port: u16, raw: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to ui server");
    stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(15))).ok();
    stream.write_all(raw.as_bytes()).expect("write request");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).expect("read response");
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = match text.split_once("\r\n\r\n") {
        Some((h, b)) => (h.to_string(), b.to_string()),
        None => (text.clone(), String::new()),
    };
    let status = head.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    (status, head.to_ascii_lowercase(), body)
}

fn request(port: u16, method: &str, path: &str, token: Option<&str>, host: Option<&str>, body: Option<&str>) -> (u16, String, String) {
    let host = host.map(|h| h.to_string()).unwrap_or_else(|| format!("127.0.0.1:{port}"));
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if let Some(t) = token {
        raw.push_str(&format!("X-ARK-Token: {t}\r\n"));
    }
    if let Some(b) = body {
        raw.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
    }
    raw.push_str("\r\n");
    if let Some(b) = body {
        raw.push_str(b);
    }
    raw_http(port, &raw)
}

fn json(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("response body is not JSON: {e}; body={body}"))
}

fn wait_exit(child: &mut Child, secs: u64) -> Option<ExitStatus> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        match child.try_wait().expect("try_wait") {
            Some(st) => return Some(st),
            None => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        }
    }
}

/// D1: 测试专用临时沙箱（history / snapshots / smart-history / smart-config 全部落在系统临时目录下，绝不写入生产目录）。
struct D1Sandbox {
    path: PathBuf,
}
impl D1Sandbox {
    fn new(tag: &str) -> Self {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let path = std::env::temp_dir().join(format!("ark-storage-md1-ui-{tag}-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp sandbox");
        D1Sandbox { path }
    }
}
impl Drop for D1Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn ui_server_security_routes_scan_tree_and_shutdown() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().expect("repo root").join("sandbox").join("MA-fixture");
    assert!(fixture.is_dir(), "MA-fixture missing: {}", fixture.display());

    // D1: 必须使用 debug 测试沙箱，避免实时扫描自动快照写入生产 %LOCALAPPDATA%\ARK-Storage\history。
    let sandbox = D1Sandbox::new("security");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ark-storage"))
        .args(["ui", "--no-browser", "--port", "0", "--test-cleanup-sandbox"])
        .arg(&sandbox.path)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ark-storage ui");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read startup JSON line");
    let info = json(line.trim());
    let port = info["port"].as_u64().expect("port in startup JSON") as u16;
    let token = info["token"].as_str().expect("token in startup JSON").to_string();
    let url = info["url"].as_str().expect("url in startup JSON").to_string();
    assert!(port > 0, "ephemeral port must be non-zero");
    assert_eq!(token.len(), 64, "token must be 64 hex chars");
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()), "token must be hex");
    assert_eq!(url, format!("http://127.0.0.1:{port}/?token={token}"));

    let mut guard = Guard { child: Some(child) };

    // --- Auth / Host rejection: all must be 403 ---
    // /api/drives with no token
    let (st, _, _) = request(port, "GET", "/api/drives", None, None, None);
    assert_eq!(st, 403, "no token must be rejected");
    // wrong token
    let (st, _, _) = request(port, "GET", "/api/drives", Some("deadbeef"), None, None);
    assert_eq!(st, 403, "wrong token must be rejected");
    // forged Host with correct token
    let (st, _, _) = request(port, "GET", "/api/drives", Some(&token), Some("evil.example:80"), None);
    assert_eq!(st, 403, "forged Host must be rejected");
    // Host without port
    let (st, _, _) = request(port, "GET", "/api/drives", Some(&token), Some("127.0.0.1"), None);
    assert_eq!(st, 403, "Host without port must be rejected");
    // root page without token
    let (st, _, _) = request(port, "GET", "/", None, None, None);
    assert_eq!(st, 403, "/ without token must be rejected");
    // root page with wrong token
    let (st, _, _) = request(port, "GET", "/?token=wrong", None, None, None);
    assert_eq!(st, 403, "/ with wrong token must be rejected");

    // --- Valid routes ---
    // root page with token: 200, HTML, injected token, ready text
    let (st, head, page) = request(port, "GET", &format!("/?token={token}"), None, None, None);
    assert_eq!(st, 200, "root with token must be 200");
    assert!(head.contains("text/html"), "root content-type html: {head}");
    assert!(page.contains(&format!("window.__ARK_TOKEN__ = \"{token}\"")), "token must be injected into HTML");
    assert!(!page.contains("__ARK_TOKEN_PLACEHOLDER__"), "placeholder must be replaced");
    // Milestone E2 full offline page: seven view containers present, no external URLs, no unsafe DOM sinks.
    assert!(page.contains("本地安全模式"), "local safe mode badge text present");
    let mut view_count = 0usize;
    for view_id in ["view-dashboard", "view-treemap", "view-rankings", "view-cleanup", "view-quarantine", "view-trends", "view-uninstall"] {
        assert!(page.contains(&format!("id=\"{view_id}\"")), "index.html must contain view container {view_id}");
        view_count += 1;
    }
    assert_eq!(view_count, 7, "desktop UI must expose all 7 views");
    for tab_id in ["tab-dashboard", "tab-treemap", "tab-rankings", "tab-cleanup", "tab-quarantine", "tab-trends", "tab-uninstall"] {
        assert!(page.contains(&format!("id=\"{tab_id}\"")), "index.html must contain nav tab {tab_id}");
    }
    assert!(page.contains("data-view=\"uninstall\""), "index.html must contain uninstall nav view binding");
    assert!(page.contains("id=\"cleanup-modal\""), "index.html must contain cleanup confirmation modal");
    assert!(page.contains("id=\"confirm-modal\""), "index.html must contain independent confirm modal");
    assert!(page.contains("我确认永久清空上述磁盘回收站（不可恢复）"), "irreversible recycle-bin confirmation checkbox present");
    // Milestone D2 UI: live cleanup stopwatch/current item, released-total card label, SMART probe and snapshot save controls.
    assert!(page.contains("已耗时"), "index.html must contain cleanup elapsed stopwatch label");
    assert!(page.contains("id=\"cleanup-progress-stopwatch\""), "index.html must contain cleanup stopwatch element");
    assert!(page.contains("id=\"cleanup-progress-current\""), "index.html must contain current cleanup item element");
    assert!(page.contains("id=\"cleanup-recycle-hint\""), "index.html must contain recycle-bin progress hint");
    assert!(page.contains("已释放空间累计"), "index.html must contain released-space cumulative label");
    assert!(page.contains("采集硬件 SMART"), "index.html must contain SMART probe button text");
    assert!(page.contains("将当前报告存为快照"), "index.html must contain snapshot save button text");
    assert!(page.contains("趋势与硬盘"), "index.html must contain compact trends nav tab text");
    // Milestone E2 UI: deep uninstall view, two subtabs, protected filter, startup inspection and three-stage modal.
    assert!(page.contains("深度卸载"), "index.html must contain deep uninstall nav tab text");
    assert!(page.contains("深度卸载工作台：支持拉起官方卸载器，或针对流氓/失效软件直接深度排查磁盘、注册表、开机自启与第三方计划任务残留。磁盘残留默认移入同卷隔离区（可一键还原）；注册表与计划任务删除前自动导出 .reg / XML 备份；系统关键组件默认受保护禁删。"), "uninstall safety banner exact text present");
    assert!(page.contains("隐藏系统/受保护组件"), "index.html must contain hide-protected checkbox label");
    assert!(page.contains("id=\"uninstall-hide-protected\" checked"), "hide-protected checkbox must be checked by default");
    assert!(page.contains("全局开机自启巡检"), "index.html must contain startup inspection subtab text");
    assert!(page.contains("data-utab=\"apps\""), "index.html must contain apps subtab");
    assert!(page.contains("data-utab=\"startup\""), "index.html must contain startup subtab");
    assert!(page.contains("预览并清除所选残留"), "index.html must contain leftover preview button text");
    assert!(page.contains("id=\"uninstall-leftover-panel\""), "index.html must contain leftover panel");
    assert!(page.contains("id=\"uninstall-modal\""), "index.html must contain deep uninstall three-stage modal");
    assert!(page.contains("id=\"uninstall-progress-stopwatch\""), "index.html must contain uninstall progress stopwatch");
    assert!(page.contains("id=\"uninstall-progress-fill\""), "index.html must contain uninstall progress fill");
    assert!(page.contains("确认执行深度清理"), "index.html must contain uninstall confirm button text");
    assert!(page.contains("id=\"uninstall-startup-view\""), "index.html must contain startup inspection view");
    assert!(page.contains("id=\"uninstall-startup-list\""), "index.html must contain startup table container");
    assert!(!page.to_ascii_lowercase().contains("http://"), "index.html must not contain http:// links");
    assert!(!page.to_ascii_lowercase().contains("https://"), "index.html must not contain https:// links");
    assert!(!page.contains("innerHTML"), "index.html must not use innerHTML");
    assert!(!page.contains("eval("), "index.html must not use eval");

    // static assets: Host ok, no token needed
    let (st, head, css) = request(port, "GET", "/assets/style.css", None, None, None);
    assert_eq!(st, 200);
    assert!(head.contains("text/css; charset=utf-8"), "css content-type: {head}");
    assert!(!css.is_empty());
    assert!(!css.to_ascii_lowercase().contains("http://"), "style.css must not reference http:// resources");
    assert!(!css.to_ascii_lowercase().contains("https://"), "style.css must not reference https:// resources");
    assert!(!css.contains("innerHTML"), "style.css must not contain innerHTML");
    assert!(!css.contains("eval("), "style.css must not contain eval");
    let (st, head, js) = request(port, "GET", "/assets/app.js", None, None, None);
    assert_eq!(st, 200);
    assert!(head.contains("application/javascript; charset=utf-8"), "js content-type: {head}");
    assert!(!js.to_ascii_lowercase().contains("http://"), "app.js must not reference http:// resources");
    assert!(!js.to_ascii_lowercase().contains("https://"), "app.js must not reference https:// resources");
    assert!(!js.contains("innerHTML"), "app.js must not use innerHTML");
    assert!(!js.contains("eval("), "app.js must not use eval");
    assert!(js.contains("/api/health"));
    assert!(js.contains("X-ARK-Token"), "app.js must send X-ARK-Token header");
    assert!(js.contains("/api/report/load"), "app.js must support switching reports");
    assert!(js.contains("/api/tree/children"), "app.js must support live tree drilldown");
    assert!(js.contains("/api/scan/start"), "app.js must support live scan start");
    assert!(js.contains("ark-cleanup-plan"), "app.js must export ark-cleanup-plan JSON via Blob");
    for api_path in [
        "/api/cleanup/plan",
        "/api/cleanup/execute",
        "/api/cleanup/status",
        "/api/cleanup/cancel",
        "/api/quarantine/list",
        "/api/quarantine/restore",
        "/api/quarantine/purge",
        "/api/audit/list",
        "/api/history/snapshots",
        "/api/history/snapshot/save",
        "/api/history/diff",
        "/api/smart/overview",
        "/api/smart/probe",
        "/api/smart/config",
        "/api/smart/schedule",
        "/api/uninstall/apps",
        "/api/uninstall/startup",
        "/api/uninstall/launch",
        "/api/uninstall/scan-leftovers",
        "/api/uninstall/plan",
        "/api/uninstall/execute",
        "/api/uninstall/status",
        "/api/uninstall/cancel",
    ] {
        assert!(js.contains(api_path), "app.js must call {api_path}");
    }
    assert!(js.contains("仅人工核对（不自动删除）"), "manual-only suggestion label present");
    assert!(js.contains("#cleanup-modal") || js.contains("cleanup-modal"), "cleanup modal logic present in app.js");
    // Milestone E2 interaction wiring assertions
    for ui_id in [
        "uninstall-search",
        "uninstall-hide-protected",
        "uninstall-sort",
        "uninstall-count",
        "uninstall-apps-list",
        "btn-leftover-select-high",
        "btn-leftover-clear",
        "btn-leftover-preview",
        "btn-uninstall-confirm",
        "btn-uninstall-abort",
        "btn-uninstall-done",
        "btn-uninstall-goto-quarantine",
        "uninstall-startup-view",
        "startup-search",
        "btn-startup-refresh",
    ] {
        assert!(js.contains(&format!("\"{ui_id}\"")), "app.js must bind or render UI element {ui_id}");
    }
    assert!(js.contains("data-utab"), "app.js must handle deep uninstall subtab switching");
    assert!(js.contains("#leftover-dim-tabs"), "app.js must wire leftover dimension filter buttons");
    assert!(page.contains("id=\"leftover-dim-tabs\""), "index.html must contain leftover dimension filter tabs");
    assert!(js.contains("仅人工核对（不自动删除）"), "app.js must render manual-only badge text");
    assert!(page.contains("勾选全部高置信度"), "index.html must contain high-confidence quick select button text");
    assert!(page.contains("清空选择"), "index.html must contain clear selection button text");
    assert!(js.contains("已删除(已备份)"), "app.js must map deleted result label");
    assert!(js.contains("需管理员权限"), "app.js must map requires_admin result label");
    assert!(js.contains("身份变化跳过"), "app.js must map identity_changed result label");
    assert!(js.contains("confirmUninstallExecution"), "app.js must wire deep uninstall execute confirmation");
    assert!(js.contains("setInterval(pollUninstallOnce, 250)"), "app.js must poll uninstall status every 250ms");
    assert!(js.contains("/api/uninstall/cancel"), "app.js must wire uninstall cancel");
    assert!(js.contains("setInterval(pollUninstallOnce, 250)"), "app.js must poll uninstall status every 250ms");

    // Milestone F static/interaction assertions: reveal, user rules, low-space banner, topbar polish, dark theme.
    for html_id in ["low-space-banner", "user-rule-modal", "rules-manager-modal", "btn-rules-manager", "cleanup-hide-done", "low-space-pct", "low-space-gb"] {
        assert!(page.contains(&format!("id=\"{html_id}\"")), "index.html must contain milestone-F element {html_id}");
    }
    assert!(page.contains("隐藏已完成项"), "index.html must contain hide-done checkbox label");
    assert!(page.contains("归类 / 永久保护"), "index.html must contain user-rule modal title");
    assert!(page.contains("自定义规则管理"), "index.html must contain rules-manager modal title");
    assert!(page.contains("立即前往清理工作台") || js.contains("立即前往清理工作台"), "low-space banner CTA present");
    assert!(!page.contains("report-source"), "topbar must no longer expose the redundant report-source fragment");
    for label in ["打开位置", "归类/保护", "规则管理", "隐藏已完成项", "当前：实时扫描结果", "预警阈值设置", "ark-storage-low-space-cfg", "规则已保存，点击『新建扫描』即可按新规则重新归类"] {
        assert!(page.contains(label) || js.contains(label), "UI (html/js) must contain label/identifier {label}");
    }
    for api_path in ["/api/system/reveal", "/api/rules/user", "/api/rules/user/add", "/api/rules/user/delete", "/api/drives"] {
        assert!(js.contains(api_path), "app.js must call milestone-F API {api_path}");
    }
    assert!(!js.contains("report-source"), "app.js must not reference removed report-source DOM node");
    assert!(js.contains("已在资源管理器中定位"), "app.js reveal success toast text present");
    assert!(js.contains("打开所在位置失败"), "app.js reveal failure toast text present");
    // all $("id") references in app.js must exist in index.html
    let mut missing_ids: Vec<String> = Vec::new();
    let mut scan_rest: &str = &js;
    while let Some(pos) = scan_rest.find("$(\"") {
        let tail = &scan_rest[pos + 3..];
        if let Some(end) = tail.find('"') {
            let id = &tail[..end];
            if !id.is_empty() && !page.contains(&format!("id=\"{id}\"")) {
                missing_ids.push(id.to_string());
            }
            scan_rest = &tail[end + 1..];
        } else {
            break;
        }
    }
    assert!(missing_ids.is_empty(), "app.js references DOM ids missing from index.html: {missing_ids:?}");
    // CSS dark-theme and toast placement assertions
    for needle in [
        "bottom: 76px", "left: 50%", "transform: translateX(-50%)",
        "html[data-theme=\"dark\"] #view-trends", "html[data-theme=\"dark\"] #view-uninstall",
        "html[data-theme=\"dark\"] #uninstall-modal", "html[data-theme=\"dark\"] #user-rule-modal",
        "html[data-theme=\"dark\"] #rules-manager-modal", "html[data-theme=\"dark\"] .low-space-banner",
        "html[data-theme=\"dark\"] .data-table tbody tr:hover", "html[data-theme=\"dark\"] .cleanup-item.disabled-manual",
        "html[data-theme=\"dark\"] input::placeholder",
    ] {
        assert!(css.contains(needle), "style.css must contain milestone-F polish rule {needle}");
    }
    let node_check = Command::new("node")
        .arg("--check")
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ui").join("app.js"))
        .status()
        .expect("spawn node --check");
    assert!(node_check.success(), "node --check engine/ui/app.js must exit 0");
    // JS zero external links / innerHTML / eval already checked above for the served assets.

    // /api/health
    let (st, _, body) = request(port, "GET", "/api/health", Some(&token), None, None);
    assert_eq!(st, 200, "health 200");
    let h = json(&body);
    assert_eq!(h["ok"], true);
    assert_eq!(h["engine_version"], "0.2.0");
    assert!(h["has_report"].is_boolean());
    assert_eq!(h["has_live_tree"], false, "no live tree before scan");

    // /api/drives
    let (st, _, body) = request(port, "GET", "/api/drives", Some(&token), None, None);
    assert_eq!(st, 200, "drives 200");
    let drives = json(&body);
    assert!(drives.is_array(), "drives must be a JSON array: {body}");
    assert!(!drives.as_array().unwrap().is_empty(), "expected at least one local drive");

    // /api/reports/recent
    let (st, _, body) = request(port, "GET", "/api/reports/recent", Some(&token), None, None);
    assert_eq!(st, 200);
    let recent = json(&body);
    assert!(recent["ok"].as_bool().unwrap_or(false));
    assert!(recent["files"].is_array());

    // /api/tree/children before any live scan -> 404
    let (st, _, _) = request(port, "GET", "/api/tree/children?root=0&node=0", Some(&token), None, None);
    assert_eq!(st, 404, "tree/children must be 404 before a live scan");

    // /api/report/load success path: load engine/output/mb1-spotcheck.json (cwd is engine, so engine/output is in output_dirs)
    {
        let load_body = r#"{"filename":"mb1-spotcheck.json"}"#;
        let (st, _, body) = request(port, "POST", "/api/report/load", Some(&token), None, Some(load_body));
        assert_eq!(st, 200, "report/load mb1-spotcheck.json must be 200; body={body}");
        let loaded = json(&body);
        assert_eq!(loaded["ok"], true);
        assert_eq!(loaded["filename"], "mb1-spotcheck.json");
        let src = loaded["report_source"].as_str().unwrap_or("");
        assert!(src.starts_with("file:") && src.to_lowercase().ends_with("mb1-spotcheck.json"), "report_source must point to the loaded file: {src}");
        let summary = &loaded["summary"];
        assert_eq!(summary["schema"], "ark-analysis", "summary schema: {summary}");
        assert_eq!(summary["schema_version"], 1);
        assert!(summary["roots"].as_u64().unwrap_or(0) >= 1, "summary roots count: {summary}");
        assert!(summary["assets"].as_u64().unwrap_or(0) >= 1, "summary assets count: {summary}");
        assert!(summary["suggestions"].as_u64().unwrap_or(0) >= 1, "summary suggestions count: {summary}");
        assert!(summary["elapsed_ms"].is_number(), "summary elapsed_ms: {summary}");

        // GET /api/report afterwards returns the file content just loaded
        let (st, _, body) = request(port, "GET", "/api/report", Some(&token), None, None);
        assert_eq!(st, 200, "report 200 after report/load");
        let rep = json(&body);
        assert_eq!(rep["schema"], "ark-analysis");
        assert_eq!(rep["roots"].as_array().map(|a| a.len() as u64).unwrap_or(0), summary["roots"].as_u64().unwrap_or(0));
        assert_eq!(rep["suggestions"].as_array().map(|a| a.len() as u64).unwrap_or(0), summary["suggestions"].as_u64().unwrap_or(0));

        // health reflects file source + no live tree
        let (st, _, body) = request(port, "GET", "/api/health", Some(&token), None, None);
        assert_eq!(st, 200);
        let h = json(&body);
        assert_eq!(h["has_report"], true);
        assert_eq!(h["has_live_tree"], false, "loading a file report clears live tree");
        assert!(h["report_source"].as_str().unwrap_or("").to_lowercase().ends_with("mb1-spotcheck.json"), "health report_source: {h}");
    }

    // /api/report/load rejects traversal filenames
    for bad in ["../Cargo.toml", "sub/a.json", "a\\b.json", "notes.txt"] {
        let b = format!(r#"{{"filename":"{}"}}"#, bad.replace('\\', "\\\\"));
        let (st, _, _) = request(port, "POST", "/api/report/load", Some(&token), None, Some(&b));
        assert_eq!(st, 400, "bad filename {bad:?} must be 400");
    }

    // /api/scan/start: invalid root -> 400
    {
        let b = r#"{"roots":["relative\\path"]}"#;
        let (st, _, _) = request(port, "POST", "/api/scan/start", Some(&token), None, Some(b));
        assert_eq!(st, 400, "relative root must be 400");
    }

    // /api/scan/start: scan the MA-fixture
    let start_body = serde_json::json!({
        "roots": [fixture.to_string_lossy().to_string()],
        "top": 50,
        "min_suggest_mb": 50,
        "file_node_mb": 16
    })
    .to_string();
    let (st, _, body) = request(port, "POST", "/api/scan/start", Some(&token), None, Some(&start_body));
    assert_eq!(st, 202, "scan start must be 202; body={body}");
    let started = json(&body);
    assert_eq!(started["ok"], true);
    assert_eq!(started["state"], "running");

    // poll /api/scan/status until completed
    let deadline = Instant::now() + Duration::from_secs(60);
    let fs: Value = loop {
        let (st, _, body) = request(port, "GET", "/api/scan/status", Some(&token), None, None);
        assert_eq!(st, 200, "scan status 200");
        let s = json(&body);
        let state = s["state"].as_str().unwrap_or("");
        if state == "completed" {
            break s;
        }
        if state == "failed" || state == "cancelled" {
            panic!("scan ended unexpectedly with state={state}: {body}");
        }
        if Instant::now() >= deadline {
            panic!("scan timed out; last status={body}");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(fs["has_live_tree"], true, "completed scan must keep live tree");
    assert!(fs["total_entries"].as_u64().unwrap_or(0) >= 11, "expected scanned entries >= 11");
    assert!(fs["roots"].as_array().map(|a| a.len() == 1).unwrap_or(false));

    // /api/report after scan: valid ark-analysis JSON
    let (st, _, body) = request(port, "GET", "/api/report", Some(&token), None, None);
    assert_eq!(st, 200, "report 200 after scan");
    let report = json(&body);
    assert_eq!(report["schema"], "ark-analysis", "report schema");
    assert!(report["roots"].is_array() && !report["roots"].as_array().unwrap().is_empty());
    assert!(report["assets"].is_array(), "report must contain assets");
    assert!(report["suggestions"].is_array(), "report must contain suggestions");

    // health now reflects has_report + has_live_tree + report_source=live_scan
    let (st, _, body) = request(port, "GET", "/api/health", Some(&token), None, None);
    assert_eq!(st, 200);
    let h = json(&body);
    assert_eq!(h["has_report"], true);
    assert_eq!(h["has_live_tree"], true);
    assert_eq!(h["report_source"], "live_scan");

    // /api/tree/children?root=0&node=0 -> children + breadcrumbs
    let (st, _, body) = request(port, "GET", "/api/tree/children?root=0&node=0", Some(&token), None, None);
    assert_eq!(st, 200, "tree children 200; body={body}");
    let tr = json(&body);
    assert_eq!(tr["ok"], true);
    let crumbs = tr["breadcrumbs"].as_array().expect("breadcrumbs array");
    assert_eq!(crumbs.len(), 1, "root node has a single breadcrumb");
    assert!(crumbs[0]["path"].as_str().unwrap_or("").to_lowercase().ends_with("ma-fixture"));
    assert_eq!(tr["current"]["kind"], "dir");
    let children = tr["children"].as_array().expect("children array");
    assert!(!children.is_empty(), "MA-fixture root must have children");
    let names: Vec<String> = children.iter().filter_map(|c| c["name"].as_str().map(|s| s.to_string())).collect();
    assert!(names.iter().any(|n| n == "proj-node"), "children should include proj-node: {names:?}");
    // sorted descending by alloc_unique
    let allocs: Vec<u64> = children.iter().filter_map(|c| c["alloc_unique"].as_u64()).collect();
    assert!(allocs.windows(2).all(|w| w[0] >= w[1]), "children must be sorted by alloc_unique desc: {allocs:?}");
    let first = &children[0];
    for key in ["node", "name", "path", "kind", "alloc_unique", "logical", "files", "dirs", "owner", "owner_type", "part", "risk", "action"] {
        assert!(first.get(key).is_some(), "child item missing key {key}: {first}");
    }
    // breadcrumbs deepen when descending into a child (proj-node)
    let proj_node_idx = children
        .iter()
        .find(|c| c["name"] == "proj-node")
        .and_then(|c| c["node"].as_u64())
        .expect("proj-node node id") as u64;
    let (st, _, body) = request(port, "GET", &format!("/api/tree/children?root=0&node={proj_node_idx}"), Some(&token), None, None);
    assert_eq!(st, 200, "tree children of proj-node 200; body={body}");
    let tr2 = json(&body);
    let crumbs2 = tr2["breadcrumbs"].as_array().expect("breadcrumbs array");
    assert_eq!(crumbs2.len(), 2, "child node has root + itself as breadcrumbs");
    assert!(crumbs2[1]["path"].as_str().unwrap_or("").to_lowercase().ends_with("proj-node"));
    let sub_names: Vec<String> = tr2["children"].as_array().unwrap().iter().filter_map(|c| c["name"].as_str().map(|s| s.to_string())).collect();
    assert!(sub_names.iter().any(|n| n == "node_modules"), "proj-node children should include node_modules: {sub_names:?}");

    // synthetic own_files row: proj-node aggregates its direct small files (package.json) into one row
    let tr2_children = tr2["children"].as_array().expect("children array");
    let own = tr2_children
        .iter()
        .find(|c| c["kind"] == "own_files")
        .unwrap_or_else(|| panic!("proj-node children must include a synthetic own_files row: {tr2_children:?}"));
    assert!(own["node"].is_null(), "own_files row must have node = null: {own}");
    let own_name = own["name"].as_str().unwrap_or("");
    assert!(own_name.starts_with("当前目录直属文件 ("), "own_files row name must describe direct files: {own_name}");
    let own_path = own["path"].as_str().unwrap_or("").to_lowercase();
    assert!(own_path.ends_with("proj-node"), "own_files row path must equal current directory path: {own_path}");
    assert!(own["files"].as_u64().unwrap_or(0) >= 1, "own_files row must report at least one direct file: {own}");
    assert_eq!(own["dirs"], 0, "own_files row must not count directories: {own}");
    for key in ["alloc_unique", "logical", "owner", "owner_type", "part", "risk", "action"] {
        assert!(own.get(key).is_some(), "own_files row missing key {key}: {own}");
    }
    // area closure: children (real dirs + own_files) sum to current.alloc_unique when not truncated
    let cur_alloc = tr2["current"]["alloc_unique"].as_u64().expect("current.alloc_unique");
    let sum_children: u64 = tr2_children.iter().filter_map(|c| c["alloc_unique"].as_u64()).sum();
    assert_eq!(sum_children, cur_alloc, "children alloc_unique sum must equal current.alloc_unique (area closure)");
    let allocs2: Vec<u64> = tr2_children.iter().filter_map(|c| c["alloc_unique"].as_u64()).collect();
    assert!(allocs2.windows(2).all(|w| w[0] >= w[1]), "proj-node children must be sorted by alloc_unique desc: {allocs2:?}");

    // limit truncation produces aggregate row
    let (st, _, body) = request(port, "GET", "/api/tree/children?root=0&node=0&limit=1", Some(&token), None, None);
    assert_eq!(st, 200);
    let tr = json(&body);
    let ch = tr["children"].as_array().unwrap();
    assert!(ch.len() >= 2, "limit=1 should append an aggregate row");
    assert_eq!(ch.last().unwrap()["kind"], "aggregate");
    assert!(ch.last().unwrap()["name"].as_str().unwrap().starts_with("其余 "));

    // scan cancel when idle is a harmless ok
    let (st, _, body) = request(port, "POST", "/api/scan/cancel", Some(&token), None, Some("{}"));
    assert_eq!(st, 200);
    assert_eq!(json(&body)["ok"], true);

    // shutdown -> clean exit code 0
    let (st, _, body) = request(port, "POST", "/api/shutdown", Some(&token), None, Some("{}"));
    assert_eq!(st, 200, "shutdown 200");
    assert_eq!(json(&body)["ok"], true);
    let mut child = guard.take_for_wait();
    let status = wait_exit(&mut child, 10).expect("ui process should exit after /api/shutdown");
    assert!(status.success(), "ui process must exit with code 0, got {status:?}");
}

struct TempSandbox {
    dir: PathBuf,
}
impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn read_startup(reader: &mut BufReader<std::process::ChildStdout>) -> (u16, String) {
    let mut line = String::new();
    reader.read_line(&mut line).expect("read startup JSON line");
    let info = json(line.trim());
    let port = info["port"].as_u64().expect("port in startup JSON") as u16;
    let token = info["token"].as_str().expect("token in startup JSON").to_string();
    (port, token)
}

fn poll_cleanup_completed(port: u16, token: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (st, _, body) = request(port, "GET", "/api/cleanup/status", Some(token), None, None);
        assert_eq!(st, 200, "cleanup status must be 200; body={body}");
        let s = json(&body);
        match s["state"].as_str().unwrap_or("") {
            "completed" => return s,
            "failed" => panic!("cleanup failed unexpectedly: {body}"),
            "running" | "idle" => {}
            other => panic!("unexpected cleanup state {other}: {body}"),
        }
        if Instant::now() >= deadline {
            panic!("cleanup timed out; last status={body}");
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

#[cfg(debug_assertions)]
#[test]
fn ui_server_cleanup_quarantine_audit_flow_in_debug_sandbox() {
    // 仅使用系统临时目录下的独立沙箱（不写 %LOCALAPPDATA%\ARK-Storage，绝不触碰真实盘/真实回收站）。
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let sandbox = std::env::temp_dir().join(format!("ark-storage-mc2-ui-{}-{}", std::process::id(), nonce));
    fs::create_dir_all(&sandbox).expect("create temp sandbox");
    let _sandbox_guard = TempSandbox { dir: sandbox.clone() };

    let good_dir = sandbox.join("targets").join("good_dir");
    let good_contents = sandbox.join("targets").join("good_contents");
    let manual_dir = sandbox.join("targets").join("manual_dir");
    fs::create_dir_all(&good_dir).unwrap();
    fs::create_dir_all(&good_contents).unwrap();
    fs::create_dir_all(&manual_dir).unwrap();
    fs::write(good_dir.join("recover_me.txt"), b"RECOVER").unwrap();
    fs::write(good_contents.join("cache_a.bin"), b"CACHE-A").unwrap();
    fs::write(good_contents.join("cache_b.bin"), b"CACHE-B").unwrap();

    let p_good_dir = good_dir.to_string_lossy().to_string();
    let p_good_contents = good_contents.to_string_lossy().to_string();
    let p_manual = manual_dir.to_string_lossy().to_string();
    let report_path = sandbox.join("sandbox-report.json");
    let report = serde_json::json!({
        "schema": "ark-analysis",
        "schema_version": 1,
        "engine_version": "0.1.0",
        "roots": [],
        "owner_types": [],
        "assets": [],
        "top_dirs": [],
        "top_files": [],
        "suggestions": [
            {
                "path": p_good_dir, "owner": "SandboxGoodDir", "owner_type": "project",
                "part": "build", "risk": "low", "action": "delete_dir",
                "reason": "沙箱可清理目录", "estimated_reclaim_bytes": 2048, "note": "mc2-ui-test"
            },
            {
                "path": p_good_contents, "owner": "SandboxCache", "owner_type": "software",
                "part": "cache", "risk": "review", "action": "delete_contents",
                "reason": "沙箱缓存内容", "estimated_reclaim_bytes": 1024, "note": "mc2-ui-test"
            },
            {
                "path": p_manual, "owner": "SandboxManual", "owner_type": "user_files",
                "part": "download", "risk": "low", "action": "review_manually",
                "reason": "仅人工核对项", "estimated_reclaim_bytes": 512, "note": "mc2-ui-test"
            },
            {
                "path": "E:\\$Recycle.Bin", "owner": "回收站", "owner_type": "recycle_bin",
                "part": "other", "risk": "review", "action": "empty_recycle_bin",
                "reason": "沙箱模拟回收站建议（MockRecycleBin，不调用真实回收站）", "estimated_reclaim_bytes": 4096, "note": "mc2-ui-test"
            }
        ],
        "errors_sample": [],
        "notes": []
    });
    fs::write(&report_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_ark-storage"))
        .arg("ui")
        .arg("--no-browser")
        .arg("--port")
        .arg("0")
        .arg("--report")
        .arg(&report_path)
        .arg("--test-cleanup-sandbox")
        .arg(&sandbox)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ark-storage ui debug sandbox");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let (port, token) = read_startup(&mut reader);
    let mut guard = Guard { child: Some(child) };

    // --- /api/cleanup/plan ---
    let plan_body = serde_json::json!({
        "paths": [
            p_good_dir,
            p_good_contents,
            "C:\\ArkStorageForgedPath_NotInReport",
            p_manual,
            "E:\\$Recycle.Bin"
        ]
    })
    .to_string();
    let (st, _, body) = request(port, "POST", "/api/cleanup/plan", Some(&token), None, Some(&plan_body));
    assert_eq!(st, 200, "cleanup plan must be 200; body={body}");
    let plan1 = json(&body);
    let plan1_id = plan1["plan_id"].as_str().expect("plan_id").to_string();
    let plan1_token = plan1["approval_token"].as_str().expect("approval_token").to_string();
    assert_eq!(plan1_token.len(), 64, "approval token must be 64 hex chars");
    let items1 = plan1["items"].as_array().expect("plan items");
    assert_eq!(items1.len(), 3, "good_dir + good_contents + recycle_bin expected: {plan1}");
    let rejected1 = plan1["rejected"].as_array().expect("plan rejected");
    assert_eq!(rejected1.len(), 2, "forged path and manual-only action must be rejected: {plan1}");
    let rej_paths: Vec<String> = rejected1.iter().filter_map(|r| r["path"].as_str().map(|s| s.to_string())).collect();
    assert!(rej_paths.iter().any(|p| p.contains("ArkStorageForgedPath_NotInReport")), "forged path rejected: {rej_paths:?}");
    assert!(rej_paths.iter().any(|p| p == &p_manual), "manual-only suggestion rejected: {rej_paths:?}");
    assert_eq!(plan1["has_irreversible"], true);
    assert_eq!(plan1["recoverable_bytes"], 3072);
    assert_eq!(plan1["irreversible_bytes"], 4096);

    // --- /api/cleanup/execute: wrong token -> 400 ---
    let wrong_tok_body = serde_json::json!({
        "plan_id": plan1_id, "approval_token": "deadbeef", "allow_irreversible": true
    })
    .to_string();
    let (st, _, body) = request(port, "POST", "/api/cleanup/execute", Some(&token), None, Some(&wrong_tok_body));
    assert_eq!(st, 400, "wrong approval token must be 400; body={body}");
    assert!(good_dir.join("recover_me.txt").is_file(), "nothing may move after rejected execute");

    // --- /api/cleanup/execute: irreversible not allowed -> 400 ---
    let no_irrev_body = serde_json::json!({
        "plan_id": plan1_id, "approval_token": plan1_token, "allow_irreversible": false
    })
    .to_string();
    let (st, _, body) = request(port, "POST", "/api/cleanup/execute", Some(&token), None, Some(&no_irrev_body));
    assert_eq!(st, 400, "irreversible execute without allow_irreversible must be 400; body={body}");
    assert!(body.contains("不可逆") || body.contains("清空回收站"), "clear Chinese reason expected: {body}");
    assert!(good_dir.join("recover_me.txt").is_file(), "nothing may move when irreversible not authorized");

    // --- /api/cleanup/execute: valid token + allow_irreversible -> 202 ---
    let exec_body = serde_json::json!({
        "plan_id": plan1_id, "approval_token": plan1_token, "allow_irreversible": true
    })
    .to_string();
    let (st, _, body) = request(port, "POST", "/api/cleanup/execute", Some(&token), None, Some(&exec_body));
    assert_eq!(st, 202, "valid execute must be 202; body={body}");
    let done1 = poll_cleanup_completed(port, &token);
    let report1 = &done1["report"];
    assert_eq!(done1["plan_id"], plan1_id);
    assert_eq!(report1["quarantined_count"], 2, "two recoverable items must be quarantined: {report1}");
    assert_eq!(report1["emptied_count"], 1, "mock recycle-bin item must be emptied: {report1}");
    assert_eq!(report1["total_direct_released_bytes"], 4096);
    assert_eq!(report1["failed_count"], 0);
    assert!(!good_dir.exists(), "DeleteDir target must be moved into quarantine");
    assert!(good_contents.is_dir(), "DeleteContents keeps the parent directory");
    assert_eq!(fs::read_dir(&good_contents).unwrap().count(), 0, "all children moved into quarantine");
    let results1 = report1["results"].as_array().expect("results");
    assert!(results1.iter().any(|r| r["action"] == "empty_recycle_bin" && r["status"] == "emptied"));
    assert!(results1.iter().any(|r| r["action"] == "delete_dir" && r["status"] == "quarantined"));

    // replay same plan -> 400
    let (st, _, body) = request(port, "POST", "/api/cleanup/execute", Some(&token), None, Some(&exec_body));
    assert_eq!(st, 400, "replaying a consumed plan must be 400; body={body}");

    // --- /api/quarantine/list -> restore -> verify original file recovered ---
    let (st, _, body) = request(port, "GET", "/api/quarantine/list", Some(&token), None, None);
    assert_eq!(st, 200, "quarantine list must be 200; body={body}");
    let qlist = json(&body);
    let batches = qlist["batches"].as_array().expect("batches array");
    let batch1 = batches
        .iter()
        .find(|b| b["batch_id"].as_str() == Some(plan1_id.as_str()))
        .expect("batch for plan1");
    assert_eq!(batch1["state"], "active");
    let b1_items = batch1["items"].as_array().expect("batch items");
    assert_eq!(b1_items.len(), 2);
    assert!(b1_items.iter().all(|it| it["quarantine_root"].as_str().map(|s| !s.is_empty()).unwrap_or(false)), "each item records its quarantine_root: {batch1}");
    assert_eq!(batch1["quarantine_roots"].as_array().map(|a| a.len()), Some(1));
    let restore_item = b1_items
        .iter()
        .find(|it| it["original_path"].as_str() == Some(p_good_dir.as_str()))
        .expect("good_dir item in quarantine batch");
    let restore_idx = restore_item["index"].as_u64().expect("item index");
    let restore_body = serde_json::json!({ "batch_id": plan1_id, "item_index": restore_idx }).to_string();
    let (st, _, body) = request(port, "POST", "/api/quarantine/restore", Some(&token), None, Some(&restore_body));
    assert_eq!(st, 200, "restore must be 200; body={body}");
    let restored = json(&body);
    assert_eq!(restored["status"], "restored");
    assert_eq!(fs::read(good_dir.join("recover_me.txt")).unwrap(), b"RECOVER");

    // --- 再次隔离：new plan -> execute -> completed ---
    let plan2_body = serde_json::json!({ "paths": [p_good_dir] }).to_string();
    let (st, _, body) = request(port, "POST", "/api/cleanup/plan", Some(&token), None, Some(&plan2_body));
    assert_eq!(st, 200, "second cleanup plan must be 200; body={body}");
    let plan2 = json(&body);
    let plan2_id = plan2["plan_id"].as_str().expect("plan2_id").to_string();
    let plan2_token = plan2["approval_token"].as_str().expect("plan2 approval token").to_string();
    assert_eq!(plan2["items"].as_array().map(|a| a.len()), Some(1));
    let exec2_body = serde_json::json!({
        "plan_id": plan2_id, "approval_token": plan2_token, "allow_irreversible": false
    })
    .to_string();
    let (st, _, body) = request(port, "POST", "/api/cleanup/execute", Some(&token), None, Some(&exec2_body));
    assert_eq!(st, 202, "second execute must be 202; body={body}");
    let done2 = poll_cleanup_completed(port, &token);
    assert_eq!(done2["report"]["quarantined_count"], 1, "second batch has one item: {done2}");
    assert!(!good_dir.exists());

    // --- /api/quarantine/purge: confirm_batch_id mismatch -> 400; match -> 200 ---
    let purge_bad = serde_json::json!({ "batch_id": plan2_id, "confirm_batch_id": "wrong-id" }).to_string();
    let (st, _, body) = request(port, "POST", "/api/quarantine/purge", Some(&token), None, Some(&purge_bad));
    assert_eq!(st, 400, "mismatched confirm_batch_id must be 400; body={body}");
    let purge_ok = serde_json::json!({ "batch_id": plan2_id, "confirm_batch_id": plan2_id }).to_string();
    let (st, _, body) = request(port, "POST", "/api/quarantine/purge", Some(&token), None, Some(&purge_ok));
    assert_eq!(st, 200, "matching purge must be 200; body={body}");
    let purged = json(&body);
    assert_eq!(purged["batch_id"], plan2_id);
    assert!(purged["released_bytes"].as_u64().unwrap_or(0) >= 7, "released bytes must include restored-then-requarantined file: {purged}");
    let (st, _, body) = request(port, "GET", "/api/quarantine/list", Some(&token), None, None);
    assert_eq!(st, 200);
    let qlist2 = json(&body);
    let batch2 = qlist2["batches"].as_array().unwrap().iter().find(|b| b["batch_id"].as_str() == Some(plan2_id.as_str())).expect("batch2");
    assert_eq!(batch2["state"], "purged");
    assert!(batch2["items"].as_array().unwrap().iter().all(|it| it["state"] == "purged"));

    // --- /api/audit/list contains execute + restore + purge records ---
    let (st, _, body) = request(port, "GET", "/api/audit/list", Some(&token), None, None);
    assert_eq!(st, 200, "audit list must be 200; body={body}");
    let audit = json(&body);
    assert_eq!(audit["ok"], true);
    let logs = audit["logs"].as_array().expect("audit logs array");
    assert!(logs.len() >= 4, "expected 2 execute + 1 restore + 1 purge logs: {logs:?}");
    for schema in [
        "ark-cleanup-audit-execute",
        "ark-cleanup-audit-restore",
        "ark-cleanup-audit-purge",
    ] {
        assert!(
            logs.iter().any(|l| l["schema"].as_str() == Some(schema)),
            "audit logs must include {schema}: {logs:?}"
        );
    }
    assert!(logs.iter().all(|l| l["filename"].as_str().map(|s| s.ends_with(".json")).unwrap_or(false)));

    let (st, _, _) = request(port, "POST", "/api/shutdown", Some(&token), None, Some("{}"));
    assert_eq!(st, 200);
    let mut child = guard.take_for_wait();
    let status = wait_exit(&mut child, 10).expect("ui process should exit after /api/shutdown");
    assert!(status.success(), "ui process must exit with code 0, got {status:?}");
}
// ============================================================================
// Milestone D1 integration test: capacity snapshots / growth diff + NVMe SMART mock flow
// ============================================================================

fn spawn_ui_sandbox(sandbox: &std::path::Path, report: Option<&std::path::Path>) -> (Child, u16, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ark-storage"));
    cmd.args(["ui", "--no-browser", "--port", "0", "--test-cleanup-sandbox"]).arg(sandbox);
    if let Some(r) = report {
        cmd.arg("--report").arg(r);
    }
    cmd.current_dir(env!("CARGO_MANIFEST_DIR")).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn ark-storage ui (sandbox)");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read startup JSON line");
    let info = json(line.trim());
    let port = info["port"].as_u64().expect("port in startup JSON") as u16;
    let token = info["token"].as_str().expect("token in startup JSON").to_string();
    (child, port, token)
}

fn shutdown_ui(port: u16, token: &str, guard: &mut Guard) {
    let (st, _, body) = request(port, "POST", "/api/shutdown", Some(token), None, None);
    assert_eq!(st, 200, "shutdown must be 200: {body}");
    let mut child = guard.take_for_wait();
    let status = wait_exit(&mut child, 10).expect("ui process should exit after /api/shutdown");
    assert!(status.success(), "ui process must exit with code 0, got {status:?}");
}

fn poll_scan_done(port: u16, token: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (st, _, body) = request(port, "GET", "/api/scan/status", Some(token), None, None);
        assert_eq!(st, 200, "scan status http: {st}");
        let v = json(&body);
        let state = v["state"].as_str().unwrap_or("");
        if state != "running" {
            return v;
        }
        if Instant::now() >= deadline {
            panic!("scan did not finish in time: {v}");
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn poll_snapshots(port: u16, token: &str, want: usize) -> Vec<Value> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (st, _, body) = request(port, "GET", "/api/history/snapshots", Some(token), None, None);
        assert_eq!(st, 200, "snapshots http: {st} body={body}");
        let v = json(&body);
        assert_eq!(v["ok"], true, "snapshots envelope: {v}");
        let list = v["snapshots"].as_array().cloned().unwrap_or_default();
        if list.len() >= want {
            return list;
        }
        if Instant::now() >= deadline {
            panic!("snapshot count never reached {want}: {list:?}");
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn craft_parts(body: u64, cache: u64) -> Value {
    serde_json::json!({ "body": body, "data": 0, "cache": cache, "build": 0, "download": 0, "model": 0, "other": 0 })
}

fn craft_report_v1() -> Value {
    serde_json::json!({
        "schema": "ark-analysis",
        "schema_version": 1,
        "engine_version": "0.1.0",
        "elapsed_ms": 120,
        "roots": [
            { "path": "C:\\", "total": 2000, "free": 1500, "used": 500, "scanned_unique_alloc": 1000, "unaccounted": 0, "files": 10, "dirs": 2 },
            { "path": "D:\\", "total": 2000, "free": 1600, "used": 400, "scanned_unique_alloc": 800, "unaccounted": 0, "files": 5, "dirs": 1 }
        ],
        "owner_types": [
            { "type": "software", "label_zh": "软件", "unique_alloc": 350, "files": 2 },
            { "type": "game", "label_zh": "游戏", "unique_alloc": 900, "files": 1 }
        ],
        "assets": [
            { "owner": "GrowApp", "owner_type": "software", "group": null, "unique_alloc": 300, "parts": craft_parts(100, 200) },
            { "owner": "ShrinkApp", "owner_type": "game", "group": null, "unique_alloc": 900, "parts": craft_parts(900, 0) },
            { "owner": "Stable", "owner_type": "software", "group": null, "unique_alloc": 50, "parts": craft_parts(50, 0) }
        ],
        "top_dirs": [
            { "path": "C:\\Grow", "unique_alloc": 100, "owner": "GrowApp", "owner_type": "software" },
            { "path": "D:\\ShrinkDir", "unique_alloc": 900, "owner": "ShrinkApp", "owner_type": "game" }
        ]
    })
}

fn craft_report_v2() -> Value {
    serde_json::json!({
        "schema": "ark-analysis",
        "schema_version": 1,
        "engine_version": "0.1.0",
        "elapsed_ms": 150,
        "roots": [
            { "path": "C:\\", "total": 2000, "free": 1200, "used": 800, "scanned_unique_alloc": 1600, "unaccounted": 0, "files": 12, "dirs": 3 },
            { "path": "D:\\", "total": 2000, "free": 1750, "used": 250, "scanned_unique_alloc": 500, "unaccounted": 0, "files": 4, "dirs": 2 }
        ],
        "owner_types": [
            { "type": "software", "label_zh": "软件", "unique_alloc": 1020, "files": 3 },
            { "type": "game", "label_zh": "游戏", "unique_alloc": 400, "files": 1 }
        ],
        "assets": [
            { "owner": "GrowApp", "owner_type": "software", "group": null, "unique_alloc": 850, "parts": craft_parts(150, 700) },
            { "owner": "ShrinkApp", "owner_type": "game", "group": null, "unique_alloc": 400, "parts": craft_parts(400, 0) },
            { "owner": "Stable", "owner_type": "software", "group": null, "unique_alloc": 50, "parts": craft_parts(50, 0) },
            { "owner": "NewApp", "owner_type": "software", "group": null, "unique_alloc": 120, "parts": craft_parts(0, 120) }
        ],
        "top_dirs": [
            { "path": "C:\\Grow", "unique_alloc": 650, "owner": "GrowApp", "owner_type": "software" },
            { "path": "D:\\ShrinkDir", "unique_alloc": 400, "owner": "ShrinkApp", "owner_type": "game" },
            { "path": "D:\\Cache", "unique_alloc": 700, "owner": "GrowApp", "owner_type": "software" },
            { "path": "C:\\NewDir", "unique_alloc": 120, "owner": "NewApp", "owner_type": "software" }
        ]
    })
}

#[test]
fn ui_server_history_snapshots_and_smart_flow_in_debug_sandbox() {
    let sandbox = D1Sandbox::new("history-smart");
    let production_history = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).map(|p| p.join("ARK-Storage").join("history"));
    let production_existed_before = production_history.as_ref().map(|p| p.exists()).unwrap_or(false);

    // ---------- Server A: 加载手工报告 v1 -> 保存快照 -> 两次真实实时扫描自动保存快照并 diff ----------
    let report_v1_path = sandbox.path.join("report-v1.json");
    fs::write(&report_v1_path, craft_report_v1().to_string()).expect("write report v1");
    let (child_a, port_a, token_a) = spawn_ui_sandbox(&sandbox.path, Some(&report_v1_path));
    let mut guard_a = Guard { child: Some(child_a) };

    // 新增 7 个 API 全部要求 X-ARK-Token
    for (m, p) in [
        ("GET", "/api/history/snapshots"),
        ("POST", "/api/history/snapshot/save"),
        ("GET", "/api/history/diff?from=a&to=b"),
        ("GET", "/api/smart/overview"),
        ("POST", "/api/smart/probe"),
        ("POST", "/api/smart/config"),
        ("POST", "/api/smart/schedule"),
    ] {
        let (st, _, _) = request(port_a, m, p, None, None, None);
        assert_eq!(st, 403, "{m} {p} without token must be 403");
    }

    // 无快照时为 200 空列表
    let (st, _, body) = request(port_a, "GET", "/api/history/snapshots", Some(&token_a), None, None);
    assert_eq!(st, 200, "empty snapshots: {body}");
    let empty = json(&body);
    assert_eq!(empty["ok"], true);
    assert_eq!(empty["snapshots"].as_array().unwrap().len(), 0);

    // POST /api/history/snapshot/save（手工报告 -> imported_report）
    let (st, _, body) = request(port_a, "POST", "/api/history/snapshot/save", Some(&token_a), None, Some(r#"{"note":"基线 v1"}"#));
    assert_eq!(st, 200, "save snapshot v1: {body}");
    let s1 = json(&body);
    let id_v1 = s1["snapshot_id"].as_str().expect("snapshot_id").to_string();
    assert!(id_v1.starts_with("snap-"), "snapshot id format: {id_v1}");
    assert_eq!(s1["source"], "imported_report");
    assert_eq!(s1["note"], "基线 v1");
    assert_eq!(s1["total_used_bytes"].as_u64().unwrap(), 900);
    assert_eq!(s1["total_scanned_bytes"].as_u64().unwrap(), 1800);
    assert!(s1["roots_summary"].as_str().unwrap().contains("C:\\"));
    assert!(s1["timestamp_ms"].as_u64().unwrap() > 0);
    let snap_file_v1 = sandbox.path.join("history").join("snapshots").join(format!("{id_v1}.json"));
    assert!(snap_file_v1.is_file(), "snapshot file must exist under sandbox history: {}", snap_file_v1.display());

    // 非法 note 类型 -> 400
    let (st, _, _) = request(port_a, "POST", "/api/history/snapshot/save", Some(&token_a), None, Some(r#"{"note":123}"#));
    assert_eq!(st, 400, "non-string note must be 400");

    // 实时扫描 1：grow/a.bin(1MiB) + shrink/b.bin(3MiB) -> 自动保存 live_scan 快照
    let scan_root = sandbox.path.join("scanroot");
    let grow = scan_root.join("grow");
    let shrink = scan_root.join("shrink");
    fs::create_dir_all(&grow).unwrap();
    fs::create_dir_all(&shrink).unwrap();
    let one_mib = 1024 * 1024usize;
    fs::write(grow.join("a.bin"), vec![1u8; one_mib]).unwrap();
    fs::write(shrink.join("b.bin"), vec![2u8; 3 * one_mib]).unwrap();

    let scan_body = serde_json::json!({ "roots": [scan_root.to_string_lossy()] }).to_string();
    let (st, _, body) = request(port_a, "POST", "/api/scan/start", Some(&token_a), None, Some(&scan_body));
    assert_eq!(st, 202, "scan start 1: {body}");
    let status1 = poll_scan_done(port_a, &token_a);
    assert_eq!(status1["state"], "completed", "scan 1 must complete: {status1}");
    let list_after_scan1 = poll_snapshots(port_a, &token_a, 2);
    assert_eq!(list_after_scan1.len(), 2, "manual + auto live snapshot: {list_after_scan1:?}");
    let id_live1 = list_after_scan1[0]["snapshot_id"].as_str().unwrap().to_string();
    assert_eq!(list_after_scan1[0]["source"], "live_scan", "auto snapshot source: {:?}", list_after_scan1[0]);
    assert!(list_after_scan1[0]["note"].is_null(), "auto snapshot must have no note");
    assert_eq!(list_after_scan1[1]["snapshot_id"], id_v1, "newest snapshot first");
    let scan_snap_bytes1 = list_after_scan1[0]["total_scanned_bytes"].as_u64().unwrap();
    assert_eq!(scan_snap_bytes1, 4 * one_mib as u64, "scan 1 scanned bytes = 1MiB + 3MiB");

    // 修改扫描根：删除 shrink/b.bin（-3MiB），新增 grow/c.bin（+4MiB），再扫描 -> 第二份 live_scan 快照
    fs::remove_dir_all(&shrink).unwrap();
    fs::write(grow.join("c.bin"), vec![3u8; 4 * one_mib]).unwrap();
    let (st, _, body) = request(port_a, "POST", "/api/scan/start", Some(&token_a), None, Some(&scan_body));
    assert_eq!(st, 202, "scan start 2: {body}");
    let status2 = poll_scan_done(port_a, &token_a);
    assert_eq!(status2["state"], "completed", "scan 2 must complete: {status2}");
    let list_after_scan2 = poll_snapshots(port_a, &token_a, 3);
    assert_eq!(list_after_scan2.len(), 3);
    let id_live2 = list_after_scan2[0]["snapshot_id"].as_str().unwrap().to_string();
    assert_eq!(list_after_scan2[0]["source"], "live_scan");
    assert_ne!(id_live2, id_live1);
    assert_eq!(list_after_scan2[0]["total_scanned_bytes"].as_u64().unwrap(), 5 * one_mib as u64, "scan 2 scanned bytes = 1MiB + 4MiB");

    // 两份实时快照 diff：+4MiB -3MiB = +1MiB，grow 目录增长 +4MiB
    let (st, _, body) = request(port_a, "GET", &format!("/api/history/diff?from={id_live1}&to={id_live2}"), Some(&token_a), None, None);
    assert_eq!(st, 200, "live diff: {body}");
    let live_diff = json(&body);
    assert_eq!(live_diff["from_id"], id_live1);
    assert_eq!(live_diff["to_id"], id_live2);
    assert_eq!(live_diff["total_scanned_delta"].as_i64().unwrap(), (4 * one_mib as i64) - (3 * one_mib as i64));
    assert_eq!(live_diff["roots_delta"].as_array().unwrap().len(), 1);
    assert_eq!(live_diff["roots_delta"][0]["scanned_delta"].as_i64().unwrap(), one_mib as i64);
    let grow_delta = live_diff["top_growing_dirs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| {
            let p = d["path"].as_str().unwrap_or("").to_ascii_lowercase();
            p.split(['\\', '/']).last() == Some("grow")
        })
        .expect("grow dir must appear in top_growing_dirs");
    assert_eq!(grow_delta["delta_bytes"].as_i64().unwrap(), 4 * one_mib as i64, "grow dir +4MiB: {grow_delta}");
    assert!(live_diff["elapsed_hours"].as_f64().is_some());

    // diff 参数校验：缺参 400、路径遍历 ID 400、合法但不存在 404
    let (st, _, _) = request(port_a, "GET", &format!("/api/history/diff?from={id_v1}"), Some(&token_a), None, None);
    assert_eq!(st, 400, "missing to must be 400");
    let (st, _, _) = request(port_a, "GET", &format!("/api/history/diff?from=..%2Fsecret&to={id_v1}"), Some(&token_a), None, None);
    assert_eq!(st, 400, "path traversal snapshot id must be 400");
    let (st, _, _) = request(port_a, "GET", &format!("/api/history/diff?from=snap-0000000000000-00000000&to={id_v1}"), Some(&token_a), None, None);
    assert_eq!(st, 404, "valid-format missing snapshot must be 404");

    shutdown_ui(port_a, &token_a, &mut guard_a);

    // ---------- Server B: 同一沙箱加载手工报告 v2 -> 精确资产/目录/盘符 diff + SMART mock 全流程 ----------
    let report_v2_path = sandbox.path.join("report-v2.json");
    fs::write(&report_v2_path, craft_report_v2().to_string()).expect("write report v2");
    let (child_b, port_b, token_b) = spawn_ui_sandbox(&sandbox.path, Some(&report_v2_path));
    let mut guard_b = Guard { child: Some(child_b) };

    let (st, _, body) = request(port_b, "POST", "/api/history/snapshot/save", Some(&token_b), None, None);
    assert_eq!(st, 200, "save snapshot v2 without body: {body}");
    let s2 = json(&body);
    let id_v2 = s2["snapshot_id"].as_str().unwrap().to_string();
    assert_eq!(s2["source"], "imported_report");
    assert!(s2["note"].is_null());
    assert_eq!(s2["total_used_bytes"].as_u64().unwrap(), 1050);
    assert_eq!(s2["total_scanned_bytes"].as_u64().unwrap(), 2100);

    // 历史快照跨重启持久化：4 份（v1、2 份 live_scan、v2）
    let list = poll_snapshots(port_b, &token_b, 4);
    assert_eq!(list.len(), 4, "snapshots persist across restarts: {list:?}");
    let sorted_ok = list.windows(2).all(|w| w[0]["timestamp_ms"].as_u64().unwrap() >= w[1]["timestamp_ms"].as_u64().unwrap());
    assert!(sorted_ok, "snapshots sorted by timestamp desc: {list:?}");
    assert_eq!(list[0]["snapshot_id"], id_v2);

    // 手工 v1 -> v2 精确 diff
    let (st, _, body) = request(port_b, "GET", &format!("/api/history/diff?from={id_v1}&to={id_v2}"), Some(&token_b), None, None);
    assert_eq!(st, 200, "crafted diff: {body}");
    let d = json(&body);
    assert_eq!(d["from_id"], id_v1);
    assert_eq!(d["to_id"], id_v2);
    assert!(d["elapsed_hours"].as_f64().unwrap() >= 0.0);
    assert_eq!(d["total_used_delta"].as_i64().unwrap(), 150);
    assert_eq!(d["total_scanned_delta"].as_i64().unwrap(), 300);
    let roots = d["roots_delta"].as_array().unwrap();
    let root_c = roots.iter().find(|r| r["path"] == "C:\\").expect("C root delta");
    assert_eq!(root_c["from_used"].as_u64().unwrap(), 500);
    assert_eq!(root_c["to_used"].as_u64().unwrap(), 800);
    assert_eq!(root_c["used_delta"].as_i64().unwrap(), 300);
    assert_eq!(root_c["from_scanned"].as_u64().unwrap(), 1000);
    assert_eq!(root_c["to_scanned"].as_u64().unwrap(), 1600);
    assert_eq!(root_c["scanned_delta"].as_i64().unwrap(), 600);
    let root_d = roots.iter().find(|r| r["path"] == "D:\\").expect("D root delta");
    assert_eq!(root_d["used_delta"].as_i64().unwrap(), -150);
    assert_eq!(root_d["scanned_delta"].as_i64().unwrap(), -300);
    let owners = d["owner_types_delta"].as_array().unwrap();
    assert_eq!(owners[0]["kind"], "software");
    assert_eq!(owners[0]["delta_bytes"].as_i64().unwrap(), 670);
    assert_eq!(owners[0]["label_zh"], "软件");
    assert_eq!(owners[1]["kind"], "game");
    assert_eq!(owners[1]["delta_bytes"].as_i64().unwrap(), -500);
    let growing = d["top_growing_assets"].as_array().unwrap();
    assert_eq!(growing.len(), 2, "growing assets: {growing:?}");
    assert_eq!(growing[0]["owner"], "GrowApp");
    assert_eq!(growing[0]["owner_type"], "software");
    assert_eq!(growing[0]["from_bytes"].as_u64().unwrap(), 300);
    assert_eq!(growing[0]["to_bytes"].as_u64().unwrap(), 850);
    assert_eq!(growing[0]["delta_bytes"].as_i64().unwrap(), 550);
    assert_eq!(growing[0]["parts_delta"]["body"].as_i64().unwrap(), 50);
    assert_eq!(growing[0]["parts_delta"]["cache"].as_i64().unwrap(), 500);
    assert_eq!(growing[0]["parts_delta"]["data"].as_i64().unwrap(), 0);
    assert_eq!(growing[1]["owner"], "NewApp");
    assert_eq!(growing[1]["delta_bytes"].as_i64().unwrap(), 120);
    assert_eq!(growing[1]["parts_delta"]["cache"].as_i64().unwrap(), 120);
    let shrinking = d["top_shrinking_assets"].as_array().unwrap();
    assert_eq!(shrinking.len(), 1, "shrinking assets: {shrinking:?}");
    assert_eq!(shrinking[0]["owner"], "ShrinkApp");
    assert_eq!(shrinking[0]["delta_bytes"].as_i64().unwrap(), -500);
    assert_eq!(shrinking[0]["parts_delta"]["body"].as_i64().unwrap(), -500);
    let dirs = d["top_growing_dirs"].as_array().unwrap();
    let dir_pairs: Vec<(&str, i64)> = dirs.iter().map(|x| (x["path"].as_str().unwrap(), x["delta_bytes"].as_i64().unwrap())).collect();
    assert_eq!(dir_pairs, vec![("D:\\Cache", 700), ("C:\\Grow", 550), ("C:\\NewDir", 120)], "dir growth order");

    // ---------- SMART mock flow（不弹 UAC、不触碰真实 schtasks） ----------
    let (st, _, body) = request(port_b, "GET", "/api/smart/overview", Some(&token_b), None, None);
    assert_eq!(st, 200, "smart overview: {body}");
    let ov0 = json(&body);
    assert_eq!(ov0["ok"], true);
    assert_eq!(ov0["overview"]["scheduled_task"]["enabled"], false);
    assert_eq!(ov0["overview"]["scheduled_task"]["supported"], true);
    let disks0 = ov0["overview"]["disks"].as_array().unwrap();
    assert_eq!(disks0.len(), 1, "mock basic probe exposes 1 synthetic disk: {disks0:?}");
    assert_eq!(disks0[0]["disk_key"], "MOCK-NVME-512G");
    assert_eq!(disks0[0]["bus_type"], "NVMe");
    assert_eq!(disks0[0]["has_smart"], false);
    assert_eq!(disks0[0]["alert_level"], "ok");
    assert!((disks0[0]["rated_tbw_tb"].as_f64().unwrap() - 300.0).abs() < 1e-9);
    assert_eq!(disks0[0]["tbw_overridden"], false);
    assert!(disks0[0]["latest"].is_null());
    assert_eq!(disks0[0]["history_points"].as_array().unwrap().len(), 0);

    // 第 1 次采样：单样本，周期增量 None
    let (st, _, body) = request(port_b, "POST", "/api/smart/probe", Some(&token_b), None, None);
    assert_eq!(st, 200, "mock probe 1: {body}");
    let o1 = json(&body);
    let d1 = &o1["disks"][0];
    assert_eq!(d1["has_smart"], true);
    assert_eq!(d1["latest"]["health_remaining_pct"].as_u64().unwrap(), 92);
    assert_eq!(d1["latest"]["temperature_c"].as_i64().unwrap(), 45);
    assert!(d1["write_7d_bytes"].is_null(), "single sample => write_7d_bytes null: {d1}");
    assert!(d1["write_30d_bytes"].is_null());
    assert!(d1["write_since_prev_bytes"].is_null());
    assert_eq!(d1["alert_level"], "ok");
    assert!(d1["alerts"].as_array().unwrap().is_empty());
    assert_eq!(d1["history_points"].as_array().unwrap().len(), 1);

    // 第 2 次采样：写入 +3,000,000 data units = 1,536,000,000,000 B，300 TBW 默认预算下触发 warn
    let (st, _, body) = request(port_b, "POST", "/api/smart/probe", Some(&token_b), None, None);
    assert_eq!(st, 200, "mock probe 2: {body}");
    let o2 = json(&body);
    let d2 = &o2["disks"][0];
    assert_eq!(d2["write_since_prev_bytes"].as_u64().unwrap(), 1_536_000_000_000);
    assert_eq!(d2["write_7d_bytes"].as_u64().unwrap(), 1_536_000_000_000);
    assert_eq!(d2["write_30d_bytes"].as_u64().unwrap(), 1_536_000_000_000);
    assert!((d2["write_7d_gb"].as_f64().unwrap() - 1536.0).abs() < 1e-6);
    assert!(d2["hours_since_prev"].as_f64().unwrap() >= 0.0);
    assert_eq!(d2["alert_level"], "warn", "1536 GB/7d must be warn at default 300 TBW: {d2}");
    let alerts = d2["alerts"].as_array().unwrap();
    assert!(alerts.iter().any(|a| a.as_str().unwrap().contains("近 7 天写入") && a.as_str().unwrap().contains("≥100%")), "alerts: {alerts:?}");
    assert_eq!(d2["history_points"].as_array().unwrap().len(), 2);
    let smart_hist_file = sandbox.path.join("history").join("smart-history.jsonl");
    assert!(smart_hist_file.is_file(), "smart history must be written under sandbox history");
    assert_eq!(fs::read_to_string(&smart_hist_file).unwrap().lines().filter(|l| !l.trim().is_empty()).count(), 2);

    // 配置校验：越界 / 缺字段 -> 400 且不落盘
    for bad in [
        r#"{"disk_key":"MOCK-NVME-512G","rated_tbw_tb":5}"#,
        r#"{"disk_key":"MOCK-NVME-512G"}"#,
        r#"{"rated_tbw_tb":300}"#,
    ] {
        let (st, _, body) = request(port_b, "POST", "/api/smart/config", Some(&token_b), None, Some(bad));
        assert_eq!(st, 400, "bad config {bad} must be 400: {body}");
    }
    assert!(!sandbox.path.join("history").join("smart-config.json").exists(), "invalid config must not persist");

    // 覆盖 rated_tbw_tb=1000 -> 预算抬高 -> 预警回落 ok，并持久化到沙箱 smart-config.json
    let (st, _, body) = request(port_b, "POST", "/api/smart/config", Some(&token_b), None, Some(r#"{"disk_key":"MOCK-NVME-512G","rated_tbw_tb":1000}"#));
    assert_eq!(st, 200, "smart config override: {body}");
    let o3 = json(&body);
    let d3 = &o3["disks"][0];
    assert!((d3["rated_tbw_tb"].as_f64().unwrap() - 1000.0).abs() < 1e-9);
    assert_eq!(d3["tbw_overridden"], true);
    assert!((d3["safe_weekly_gb"].as_f64().unwrap() - 3846.153846).abs() < 1e-2, "safe_weekly_gb: {}", d3["safe_weekly_gb"]);
    assert_eq!(d3["alert_level"], "ok", "override raises budget -> ok: {d3}");
    assert!(d3["alerts"].as_array().unwrap().is_empty(), "alerts must clear: {d3}");
    let cfg_file = sandbox.path.join("history").join("smart-config.json");
    assert!(cfg_file.is_file(), "smart-config.json must be persisted under sandbox history");
    let cfg_text = fs::read_to_string(&cfg_file).unwrap();
    assert!(cfg_text.contains("MOCK-NVME-512G") && cfg_text.contains("1000"), "config content: {cfg_text}");

    // 计划任务开关（Mock 内存状态；只要真实 schtasks 被调用就会改变 detail 或不等于 Mock 文案）
    let (st, _, body) = request(port_b, "POST", "/api/smart/schedule", Some(&token_b), None, Some(r#"{"enabled":true}"#));
    assert_eq!(st, 200, "schedule enable: {body}");
    let sch_on = json(&body);
    assert_eq!(sch_on["supported"], true);
    assert_eq!(sch_on["enabled"], true);
    assert!(sch_on["detail"].as_str().unwrap().contains("MockSmartBackend"), "schedule must use mock backend: {sch_on}");
    let (st, _, body) = request(port_b, "GET", "/api/smart/overview", Some(&token_b), None, None);
    assert_eq!(st, 200, "overview after schedule enable: {body}");
    assert_eq!(json(&body)["overview"]["scheduled_task"]["enabled"], true);
    let (st, _, body) = request(port_b, "POST", "/api/smart/schedule", Some(&token_b), None, Some(r#"{"enabled":false}"#));
    assert_eq!(st, 200, "schedule disable: {body}");
    assert_eq!(json(&body)["enabled"], false);
    let (st, _, _) = request(port_b, "POST", "/api/smart/schedule", Some(&token_b), None, Some(r#"{"enabled":"yes"}"#));
    assert_eq!(st, 400, "non-bool enabled must be 400");

    shutdown_ui(port_b, &token_b, &mut guard_b);

    // 生产历史目录必须不被测试触碰
    if !production_existed_before {
        if let Some(p) = &production_history {
            assert!(!p.exists(), "tests must never write production history dir: {}", p.display());
        }
    }
}

// ============================================================================
// Milestone E1 integration test: /api/uninstall/* auth, sandbox execute & restore
// ============================================================================

fn poll_uninstall_completed(port: u16, token: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (st, _, body) = request(port, "GET", "/api/uninstall/status", Some(token), None, None);
        assert_eq!(st, 200, "uninstall status must be 200; body={body}");
        let s = json(&body);
        match s["state"].as_str().unwrap_or("") {
            "completed" => return s,
            "failed" => panic!("uninstall job failed unexpectedly: {body}"),
            "running" | "idle" => {}
            other => panic!("unexpected uninstall state {other}: {body}"),
        }
        if Instant::now() >= deadline {
            panic!("uninstall job timed out; last status={body}");
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

#[cfg(debug_assertions)]
#[test]
fn ui_server_uninstall_routes_auth_replay_and_sandbox_restore() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let sandbox = std::env::temp_dir().join(format!("ark-storage-me1-ui-{}-{}", std::process::id(), nonce));
    fs::create_dir_all(&sandbox).expect("create temp sandbox");
    let _sandbox_guard = TempSandbox { dir: sandbox.clone() };

    // 沙箱扫描根下的目标文件/快捷方式（绝不触碰真实用户目录）
    let app_dir = sandbox.join("localappdata").join("FakeBirdWallpaper");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(app_dir.join("bird.dat"), vec![5u8; 300]).unwrap();
    let desktop = sandbox.join("desktop");
    fs::create_dir_all(&desktop).unwrap();
    fs::write(desktop.join("FakeBirdWallpaper.lnk"), vec![6u8; 40]).unwrap();

    let app_dir_s = app_dir.to_string_lossy().replace('/', "\\");
    let seed = serde_json::json!({
        "apps": [
            {
                "app_id": "HKCU\\FakeBirdWallpaper",
                "hive": "HKCU",
                "view": "user",
                "reg_key_path": "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\FakeBirdWallpaper",
                "subkey": "FakeBirdWallpaper",
                "display_name": "FakeBirdWallpaper",
                "normalized_name": "FakeBirdWallpaper",
                "publisher": "FakeBird Studio",
                "display_version": "1.0",
                "install_date": null,
                "install_location": app_dir_s,
                "install_location_inferred": false,
                "uninstall_string": format!("\"{}\\unins000.exe\" /SILENT", app_dir_s),
                "quiet_uninstall_string": null,
                "display_icon": null,
                "estimated_size_bytes": 300,
                "is_msi": false,
                "system_component": false,
                "is_protected": false,
                "protected_reason": null
            },
            {
                "app_id": "HKLM64\\FakeCritical",
                "hive": "HKLM",
                "view": "64",
                "reg_key_path": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\FakeCritical",
                "subkey": "FakeCritical",
                "display_name": "Microsoft Visual C++ 2015 Redistributable",
                "normalized_name": "Microsoft Visual C++ 2015 Redistributable",
                "publisher": "Microsoft Corporation",
                "display_version": "14.0",
                "install_date": null,
                "install_location": null,
                "install_location_inferred": false,
                "uninstall_string": null,
                "quiet_uninstall_string": null,
                "display_icon": null,
                "estimated_size_bytes": 1024,
                "is_msi": true,
                "system_component": true,
                "is_protected": true,
                "protected_reason": "SystemComponent=1 系统组件，禁止自动清理"
            }
        ],
        "run_values": [
            {
                "hive": "HKLM",
                "key_path": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                "value_name": "FakeBirdWallpaper",
                "value_data": format!("\"{}\" --startup", app_dir_s)
            }
        ],
        "tasks": [],
        "services": [],
        "existing_keys": []
    });
    fs::write(sandbox.join("mock-uninstall.json"), serde_json::to_string_pretty(&seed).unwrap()).unwrap();

    let (child, port, token) = spawn_ui_sandbox(&sandbox, None);
    let mut guard = Guard { child: Some(child) };

    // --- 鉴权：全部 /api/uninstall/* 无 token 或错误 token 必须 403 ---
    for (method, path) in [
        ("GET", "/api/uninstall/apps"),
        ("GET", "/api/uninstall/startup"),
        ("POST", "/api/uninstall/launch"),
        ("POST", "/api/uninstall/scan-leftovers"),
        ("POST", "/api/uninstall/plan"),
        ("POST", "/api/uninstall/execute"),
        ("GET", "/api/uninstall/status"),
        ("POST", "/api/uninstall/cancel"),
    ] {
        let body = if method == "POST" { Some("{}") } else { None };
        let (st, _, _) = request(port, method, path, None, None, body);
        assert_eq!(st, 403, "{method} {path} without token must be 403");
        let (st, _, _) = request(port, method, path, Some("deadbeef"), None, body);
        assert_eq!(st, 403, "{method} {path} with wrong token must be 403");
    }

    // --- GET /api/uninstall/apps & startup ---
    let (st, _, body) = request(port, "GET", "/api/uninstall/apps", Some(&token), None, None);
    assert_eq!(st, 200, "uninstall apps: {body}");
    let apps = json(&body);
    assert_eq!(apps["ok"], true);
    assert_eq!(apps["total"], 2);
    assert_eq!(apps["protected_count"], 1);
    assert_eq!(apps["apps"].as_array().unwrap().len(), 2);

    let (st, _, body) = request(port, "GET", "/api/uninstall/startup", Some(&token), None, None);
    assert_eq!(st, 200, "uninstall startup: {body}");
    let startup = json(&body);
    assert_eq!(startup["ok"], true);
    assert_eq!(startup["items"].as_array().unwrap().len(), 1);
    assert_eq!(startup["items"][0]["name"], "FakeBirdWallpaper");
    assert_eq!(startup["items"][0]["requires_admin"], true);

    // --- POST /api/uninstall/launch：仅白名单 app_id；受保护/不存在拒绝；普通 exe 走 mock 非阻塞 ---
    let (st, _, body) = request(port, "POST", "/api/uninstall/launch", Some(&token), None, Some(r#"{"app_id":"HKCU\\Forged"}"#));
    assert_eq!(st, 400, "forged app_id launch must be 400: {body}");
    let (st, _, body) = request(port, "POST", "/api/uninstall/launch", Some(&token), None, Some(r#"{"app_id":"HKLM64\\FakeCritical"}"#));
    assert_eq!(st, 400, "protected app launch must be 400: {body}");
    let (st, _, body) = request(port, "POST", "/api/uninstall/launch", Some(&token), None, Some(r#"{"app_id":"HKCU\\FakeBirdWallpaper"}"#));
    assert_eq!(st, 200, "valid launch via mock: {body}");
    let launched = json(&body);
    assert_eq!(launched["ok"], true);
    assert!(launched["program"].as_str().unwrap().ends_with("unins000.exe"));
    assert_eq!(launched["is_msi"], false);

    // --- POST /api/uninstall/scan-leftovers ---
    let (st, _, body) = request(port, "POST", "/api/uninstall/scan-leftovers", Some(&token), None, Some(r#"{"app_id":"HKCU\\FakeBirdWallpaper"}"#));
    assert_eq!(st, 200, "scan leftovers: {body}");
    let scan = json(&body);
    assert_eq!(scan["ok"], true);
    assert_eq!(scan["app"]["app_id"], "HKCU\\FakeBirdWallpaper");
    assert_eq!(scan["app"]["display_name"], "FakeBirdWallpaper");
    let cands = scan["candidates"].as_array().unwrap();
    let dir_c = cands
        .iter()
        .find(|c| c["kind"] == "disk_dir" && c["target"].as_str().unwrap().ends_with("FakeBirdWallpaper"))
        .expect("disk_dir candidate");
    assert_eq!(dir_c["confidence"], "high");
    assert_eq!(dir_c["executable"], true);
    assert_eq!(dir_c["estimated_bytes"], 300);
    let file_c = cands
        .iter()
        .find(|c| c["kind"] == "disk_file" && c["target"].as_str().unwrap().ends_with("FakeBirdWallpaper.lnk"))
        .expect("disk_file candidate");
    assert_eq!(file_c["executable"], true);
    let ids = serde_json::json!([dir_c["id"], file_c["id"]]);

    // --- POST /api/uninstall/plan + execute（错 token 400；正确 202；重放 400） ---
    let plan_body = serde_json::json!({"app_id": "HKCU\\FakeBirdWallpaper", "candidate_ids": ids}).to_string();
    let (st, _, body) = request(port, "POST", "/api/uninstall/plan", Some(&token), None, Some(&plan_body));
    assert_eq!(st, 200, "uninstall plan: {body}");
    let plan = json(&body);
    assert_eq!(plan["ok"], true);
    assert_eq!(plan["items"].as_array().unwrap().len(), 2);
    let plan_id = plan["plan_id"].as_str().expect("plan_id").to_string();
    let approval = plan["approval_token"].as_str().expect("approval_token").to_string();
    assert_eq!(approval.len(), 64);

    let bad_exec = serde_json::json!({"plan_id": plan_id, "approval_token": "0".repeat(64)}).to_string();
    let (st, _, body) = request(port, "POST", "/api/uninstall/execute", Some(&token), None, Some(&bad_exec));
    assert_eq!(st, 400, "wrong approval token must be 400: {body}");
    let (st, _, body) = request(port, "POST", "/api/uninstall/execute", Some(&token), None, Some(&bad_exec));
    assert_eq!(st, 400, "plan still pending after wrong token: {body}");

    let exec_body = serde_json::json!({"plan_id": plan_id, "approval_token": approval}).to_string();
    let (st, _, body) = request(port, "POST", "/api/uninstall/execute", Some(&token), None, Some(&exec_body));
    assert_eq!(st, 202, "execute must be 202: {body}");
    assert_eq!(json(&body)["state"], "running");
    let done = poll_uninstall_completed(port, &token);
    assert_eq!(done["done"], 2);
    assert_eq!(done["total"], 2);
    assert_eq!(done["report"]["quarantined_count"], 2);
    assert_eq!(done["report"]["failed_count"], 0);
    assert!(!app_dir.exists(), "install dir moved to sandbox quarantine");
    assert!(!desktop.join("FakeBirdWallpaper.lnk").exists(), "shortcut moved to sandbox quarantine");

    // 重放拦截：同一 plan_id/token 再次执行必须 400
    let (st, _, body) = request(port, "POST", "/api/uninstall/execute", Some(&token), None, Some(&exec_body));
    assert_eq!(st, 400, "replayed execute must be 400: {body}");
    assert_eq!(json(&body)["ok"], false);

    // --- 隔离区还原：/api/quarantine/restore 复用 cleanup 清单 ---
    let restore0 = serde_json::json!({"batch_id": plan_id, "item_index": 0}).to_string();
    let (st, _, body) = request(port, "POST", "/api/quarantine/restore", Some(&token), None, Some(&restore0));
    assert_eq!(st, 200, "restore item 0: {body}");
    let restore1 = serde_json::json!({"batch_id": plan_id, "item_index": 1}).to_string();
    let (st, _, body) = request(port, "POST", "/api/quarantine/restore", Some(&token), None, Some(&restore1));
    assert_eq!(st, 200, "restore item 1: {body}");
    assert_eq!(fs::read(app_dir.join("bird.dat")).unwrap().len(), 300);
    assert_eq!(fs::read(desktop.join("FakeBirdWallpaper.lnk")).unwrap().len(), 40);

    // --- 审计日志可被 /api/audit/list 读取 ---
    let (st, _, body) = request(port, "GET", "/api/audit/list", Some(&token), None, None);
    assert_eq!(st, 200, "audit list: {body}");
    let audit = json(&body);
    let expected = format!("audit-{plan_id}-uninstall-clean.json");
    assert!(
        audit["logs"].as_array().unwrap().iter().any(|v| v["filename"].as_str() == Some(expected.as_str())),
        "uninstall audit log must be listed: {audit}"
    );

    // cancel 空闲状态无害返回 ok
    let (st, _, body) = request(port, "POST", "/api/uninstall/cancel", Some(&token), None, Some("{}"));
    assert_eq!(st, 200, "cancel idle: {body}");
    assert_eq!(json(&body)["ok"], true);

    shutdown_ui(port, &token, &mut guard);
}

// ============================================================================
// Milestone F integration test: system reveal (mock backend) + user rules sandbox flow
// ============================================================================
#[test]
fn ui_server_f_reveal_and_user_rules_sandbox_flow() {
    let sandbox = D1Sandbox::new("f-reveal-rules");
    let reveal_dir = sandbox.path.join("reveal-target");
    fs::create_dir_all(&reveal_dir).expect("create reveal target dir");
    let reveal_file = reveal_dir.join("probe.txt");
    fs::write(&reveal_file, b"milestone-f").expect("write probe file");

    let prod_rules = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|p| p.join("ARK-Storage").join("user-rules.json"));
    let prod_before = prod_rules.as_ref().and_then(|p| fs::read(p).ok());

    let (child, port, token) = spawn_ui_sandbox(&sandbox.path, None);
    let mut guard = Guard { child: Some(child) };

    // All new routes require Host + X-ARK-Token.
    for (m, p, body) in [
        ("POST", "/api/system/reveal", Some(r#"{"path":"C:\\"}"#)),
        ("GET", "/api/rules/user", None),
        ("POST", "/api/rules/user/add", Some(r#"{"mode":"protect","path":"D:\\X"}"#)),
        ("POST", "/api/rules/user/delete", Some(r#"{"kind":"rule","index":0}"#)),
    ] {
        let (st, _, resp) = request(port, m, p, None, None, body);
        assert_eq!(st, 403, "{m} {p} without token must be 403: {resp}");
    }

    // GET /api/rules/user: empty initial state redirected to sandbox.
    let (st, _, body) = request(port, "GET", "/api/rules/user", Some(&token), None, None);
    assert_eq!(st, 200, "initial rules GET: {body}");
    let initial = json(&body);
    assert_eq!(initial["ok"], true);
    assert_eq!(initial["protected_paths"].as_array().unwrap().len(), 0);
    assert_eq!(initial["rules"].as_array().unwrap().len(), 0);
    let rules_path = initial["path"].as_str().expect("rules path").to_string();
    assert!(rules_path.ends_with("user-rules.json"), "sandbox rules path: {rules_path}");
    assert_eq!(PathBuf::from(&rules_path), sandbox.path.join("user-rules.json"), "debug sandbox must redirect user-rules.json");
    assert!(!sandbox.path.join("user-rules.json").exists(), "GET must not create the rules file");

    // Reveal: existing dir -> 200 via MockRevealBackend, recorded in sandbox log, no Explorer launched.
    let reveal_body = serde_json::json!({"path": reveal_dir.to_string_lossy()}).to_string();
    let (st, _, body) = request(port, "POST", "/api/system/reveal", Some(&token), None, Some(&reveal_body));
    assert_eq!(st, 200, "reveal existing dir must be 200: {body}");
    let revealed = json(&body);
    assert_eq!(revealed["ok"], true);
    let revealed_path = revealed["path"].as_str().expect("normalized reveal path").to_string();
    assert!(revealed_path.ends_with("reveal-target"), "normalized reveal path: {revealed_path}");
    let log_path = sandbox.path.join("mock-reveal-calls.log");
    let log_text = fs::read_to_string(&log_path).expect("mock reveal log must exist");
    assert_eq!(log_text.lines().collect::<Vec<_>>(), vec![revealed_path.as_str()], "mock backend must record one reveal call");

    // Reveal drive root is also delegated to backend (mock records C:\).
    let (st, _, body) = request(port, "POST", "/api/system/reveal", Some(&token), None, Some(r#"{"path":"C:\\"}"#));
    assert_eq!(st, 200, "reveal drive root must be 200: {body}");
    assert_eq!(json(&body)["path"], "C:\\");
    let log_text = fs::read_to_string(&log_path).unwrap();
    assert!(log_text.lines().any(|l| l == "C:\\"), "drive root call recorded in mock log: {log_text}");

    // Reveal missing -> 404.
    let missing_body = serde_json::json!({"path": sandbox.path.join("definitely-missing-f-target").to_string_lossy()}).to_string();
    let (st, _, body) = request(port, "POST", "/api/system/reveal", Some(&token), None, Some(&missing_body));
    assert_eq!(st, 404, "missing reveal path must be 404: {body}");

    // Reveal invalid inputs -> 400 (UNC / traversal / quote / control / relative).
    for bad in [
        r#"{"path":"\\\\server\\share\\folder"}"#,
        r#"{"path":"D:\\Data\\..\\Windows"}"#,
        r#"{"path":"E:\\A\"B"}"#,
        r#"{"path":"E:\\A\nB"}"#,
        r#"{"path":"relative\\folder"}"#,
        r#"{"path":""}"#,
    ] {
        let (st, _, body) = request(port, "POST", "/api/system/reveal", Some(&token), None, Some(bad));
        assert_eq!(st, 400, "invalid reveal body {bad} must be 400: {body}");
    }
    assert_eq!(fs::read_to_string(&log_path).unwrap().lines().count(), 2, "invalid/404 reveal requests must never reach backend");

    // User rules: protect (with de-dup), classify, list, validate, delete.
    let protect = r#"{"mode":"protect","path":"d:/MockProtected/"}"#;
    let (st, _, body) = request(port, "POST", "/api/rules/user/add", Some(&token), None, Some(protect));
    assert_eq!(st, 200, "add protect: {body}");
    let v = json(&body);
    assert_eq!(v["note"], "已保存自定义规则，下次扫描时自动生效");
    assert_eq!(v["protected_paths"], serde_json::json!(["D:\\MockProtected"]));
    let (st, _, body) = request(port, "POST", "/api/rules/user/add", Some(&token), None, Some(r#"{"mode":"protect","path":"D:\\mockprotected"}"#));
    assert_eq!(st, 200, "dedup protect: {body}");
    assert_eq!(json(&body)["protected_paths"].as_array().unwrap().len(), 1, "case-insensitive protect de-dup");

    let classify = serde_json::json!({
        "mode": "classify",
        "path": "e:/MockClassify/",
        "owner_type": "ai_model",
        "owner": "验收模型",
        "part": "model",
        "reason": "里程碑 F 集成测试"
    }).to_string();
    let (st, _, body) = request(port, "POST", "/api/rules/user/add", Some(&token), None, Some(&classify));
    assert_eq!(st, 200, "add classify: {body}");
    let v = json(&body);
    let r = &v["rules"][0];
    assert_eq!(r["pattern"], "E:\\MockClassify");
    assert_eq!(r["owner_type"], "ai_model");
    assert_eq!(r["owner"], "验收模型");
    assert_eq!(r["part"], "model");
    assert_eq!(r["priority"], 50);
    assert_eq!(r["risk"], "review");
    assert_eq!(r["action"], "none");
    assert_eq!(r["override_protected"], false);
    assert_eq!(r["reason"], "里程碑 F 集成测试");
    assert_eq!(v["protected_paths"].as_array().unwrap().len(), 1);
    assert_eq!(v["rules"].as_array().unwrap().len(), 1);
    let written = fs::read_to_string(sandbox.path.join("user-rules.json")).expect("sandbox user-rules.json written");
    assert!(written.contains("E:\\\\MockClassify") && written.contains("验收模型"), "rules file content: {written}");

    // Reject invalid/user-hostile classification & deletion requests.
    for bad in [
        r#"{"mode":"classify","path":"C:\\Windows","owner_type":"project","owner":"x"}"#,
        r#"{"mode":"classify","path":"C:\\Windows\\System32","owner_type":"project","owner":"x"}"#,
        r#"{"mode":"classify","path":"D:\\ARK-Storage-Quarantine\\plan-1","owner_type":"project","owner":"x"}"#,
        r#"{"mode":"protect","path":"C:\\"}"#,
        r#"{"mode":"classify","path":"D:\\Safe","owner_type":"system","owner":"x"}"#,
        r#"{"mode":"classify","path":"D:\\Safe","owner_type":"project","owner":""}"#,
        r#"{"mode":"classify","path":"D:\\Safe","owner_type":"project","owner":"x","part":"cache"}"#,
        r#"{"mode":"protect","path":"\\\\server\\share\\x"}"#,
    ] {
        let (st, _, body) = request(port, "POST", "/api/rules/user/add", Some(&token), None, Some(bad));
        assert_eq!(st, 400, "bad add request {bad} must be 400: {body}");
    }
    for bad in [
        r#"{"kind":"rule","index":99}"#,
        r#"{"kind":"protected_path","index":99}"#,
        r#"{"kind":"bogus","index":0}"#,
        r#"{"kind":"rule","index":-1}"#,
    ] {
        let (st, _, body) = request(port, "POST", "/api/rules/user/delete", Some(&token), None, Some(bad));
        assert_eq!(st, 400, "bad delete request {bad} must be 400: {body}");
    }

    // Delete protected path then custom rule; lists shrink atomically.
    let (st, _, body) = request(port, "POST", "/api/rules/user/delete", Some(&token), None, Some(r#"{"kind":"protected_path","index":0}"#));
    assert_eq!(st, 200, "delete protected: {body}");
    let v = json(&body);
    assert!(v["protected_paths"].as_array().unwrap().is_empty());
    assert_eq!(v["rules"].as_array().unwrap().len(), 1);
    let (st, _, body) = request(port, "POST", "/api/rules/user/delete", Some(&token), None, Some(r#"{"kind":"rule","index":0}"#));
    assert_eq!(st, 200, "delete rule: {body}");
    let v = json(&body);
    assert!(v["rules"].as_array().unwrap().is_empty());
    let (st, _, body) = request(port, "GET", "/api/rules/user", Some(&token), None, None);
    assert_eq!(st, 200, "final GET: {body}");
    let fin = json(&body);
    assert!(fin["protected_paths"].as_array().unwrap().is_empty() && fin["rules"].as_array().unwrap().is_empty());

    // Production %LOCALAPPDATA%\ARK-Storage\user-rules.json must never be touched by sandbox tests.
    let prod_after = prod_rules.as_ref().and_then(|p| fs::read(p).ok());
    assert_eq!(prod_before, prod_after, "production user-rules.json must remain untouched");

    shutdown_ui(port, &token, &mut guard);
}
// ============================================================================
// MG UX integration test (T003): check-paths end-to-end, single-drive / partial
// rescan modes through HTTP, and embedded UI asset hygiene.
// ============================================================================

fn mg_write(path: &std::path::Path, size: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create fixture parent dirs");
    }
    fs::write(path, vec![b'x'; size]).expect("write fixture file");
}

fn mg_root_entry<'a>(report: &'a Value, path: &std::path::Path) -> &'a Value {
    let want = path.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase();
    report["roots"]
        .as_array()
        .unwrap_or_else(|| panic!("report roots must be an array: {report}"))
        .iter()
        .find(|r| {
            r["path"]
                .as_str()
                .unwrap_or("")
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_lowercase()
                == want
        })
        .unwrap_or_else(|| panic!("root {want} not found in report roots: {}", report["roots"]))
}

fn mg_start_scan(port: u16, token: &str, body: &Value) -> (u16, Value, String) {
    let text = body.to_string();
    let (st, _, resp) = request(port, "POST", "/api/scan/start", Some(token), None, Some(&text));
    let parsed = serde_json::from_str::<Value>(&resp).unwrap_or(Value::Null);
    (st, parsed, resp)
}

fn mg_assert_safe_ui_asset(label: &str, text: &str) {
    let lower = text.to_ascii_lowercase();
    assert_eq!(text.matches("innerHTML").count(), 0, "{label} must contain 0 innerHTML");
    assert_eq!(text.matches("eval(").count(), 0, "{label} must contain 0 eval(");
    assert_eq!(lower.matches("http://").count(), 0, "{label} must contain 0 http:// URLs");
    assert_eq!(lower.matches("https://").count(), 0, "{label} must contain 0 https:// URLs");
    assert_eq!(
        text.matches("src=\"//").count() + text.matches("href=\"//").count(),
        0,
        "{label} must contain 0 protocol-relative URLs"
    );
}

#[test]
fn ui_server_mg_ux_check_paths_rescan_modes_and_ui_hygiene() {
    let sandbox = D1Sandbox::new("mg-ux");
    let root_a = sandbox.path.join("scanroot_a");
    let root_b = sandbox.path.join("scanroot_b");
    let sub1 = root_a.join("sub1");
    let sub2 = root_a.join("sub2");
    let sub3 = root_a.join("sub3");
    mg_write(&root_a.join("alpha.bin"), 4096);
    mg_write(&sub1.join("keep.bin"), 8192);
    mg_write(&sub1.join("del.bin"), 4096);
    mg_write(&sub2.join("sibling.bin"), 8192);
    mg_write(&root_b.join("beta.bin"), 12288);

    let (child, port, token) = spawn_ui_sandbox(&sandbox.path, None);
    let mut guard = Guard { child: Some(child) };

    // ---------- POST /api/system/check-paths: auth + order preservation + contract ----------
    let missing_path = sandbox.path.join("gone-dir").join("ghost.bin").to_string_lossy().to_string();
    let alpha_path = root_a.join("alpha.bin").to_string_lossy().to_string();
    let root_a_raw = root_a.to_string_lossy().to_string();
    let root_a_fwd = root_a_raw.replace('\\', "/");
    let root_a_trailing = format!("{root_a_raw}\\");
    let order_body = serde_json::json!({
        "paths": [missing_path, alpha_path, root_a_raw, root_a_fwd, root_a_trailing, missing_path]
    })
    .to_string();

    let (st, _, resp) = request(port, "POST", "/api/system/check-paths", None, None, Some(&order_body));
    assert_eq!(st, 403, "check-paths without token must be 403: {resp}");
    let (st, _, resp) = request(port, "POST", "/api/system/check-paths", Some(&token), Some("evil.example:80"), Some(&order_body));
    assert_eq!(st, 403, "check-paths with forged Host must be 403: {resp}");

    let (st, _, resp) = request(port, "POST", "/api/system/check-paths", Some(&token), None, Some(&order_body));
    assert_eq!(st, 200, "check-paths with token must be 200: {resp}");
    let checked = json(&resp);
    assert_eq!(checked["ok"], true, "check-paths ok flag: {resp}");
    assert_eq!(checked["checked"], 6, "check-paths checked count: {resp}");
    let results = checked["results"].as_array().expect("check-paths results array");
    assert_eq!(results.len(), 6, "results must preserve every input entry: {resp}");
    let echo: Vec<&str> = results.iter().map(|r| r["path"].as_str().expect("echoed path")).collect();
    assert_eq!(
        echo,
        vec![
            missing_path.as_str(),
            alpha_path.as_str(),
            root_a_raw.as_str(),
            root_a_fwd.as_str(),
            root_a_trailing.as_str(),
            missing_path.as_str()
        ],
        "check-paths must preserve input order and echo raw path strings verbatim"
    );
    for idx in [0usize, 5usize] {
        assert_eq!(results[idx]["status"], "missing", "missing result {idx}: {}", results[idx]);
        assert_eq!(results[idx]["exists"], false, "missing result {idx}: {}", results[idx]);
        assert!(results[idx]["normalized_path"].as_str().unwrap_or("").to_lowercase().ends_with("ghost.bin"));
    }
    for idx in [1usize, 2, 3, 4] {
        assert_eq!(results[idx]["status"], "present", "present result {idx}: {}", results[idx]);
        assert_eq!(results[idx]["exists"], true, "present result {idx}: {}", results[idx]);
    }
    let norm_root = results[2]["normalized_path"].as_str().expect("normalized root path");
    assert!(norm_root.len() >= 3 && norm_root.as_bytes()[1] == b':', "normalized root keeps drive: {norm_root}");
    assert!(!norm_root.ends_with('\\'), "normalized display path must not keep trailing backslash: {norm_root}");
    assert_eq!(results[2]["normalized_path"], results[3]["normalized_path"], "forward-slash input normalizes identically");
    assert_eq!(results[2]["normalized_path"], results[4]["normalized_path"], "trailing-backslash input normalizes identically");
    let counts = &checked["counts"];
    assert_eq!(counts["present"], 4, "counts.present: {counts}");
    assert_eq!(counts["missing"], 2, "counts.missing: {counts}");
    assert_eq!(counts["unknown"], 0, "counts.unknown: {counts}");
    assert_eq!(counts["reparse_blocked"], 0, "counts.reparse_blocked: {counts}");

    // Batch validation: >200 paths -> 400; malformed bodies -> 400 with Chinese error, nothing executed.
    let too_many: Vec<String> = (0..201).map(|_| root_a_raw.clone()).collect();
    let (st, _, resp) = request(port, "POST", "/api/system/check-paths", Some(&token), None, Some(&serde_json::json!({ "paths": too_many }).to_string()));
    assert_eq!(st, 400, "201 paths must be rejected with 400: {resp}");
    assert!(json(&resp)["error"].as_str().unwrap_or("").contains("200"), "error should mention cap 200: {resp}");
    for bad in [
        r#"{"paths":[]}"#,
        r#"{"paths":"C:\\"}"#,
        r#"{"paths":["\\\\server\\share\\x"]}"#,
        r#"{"paths":[123]}"#,
        r#"{}"#,
    ] {
        let (st, _, resp) = request(port, "POST", "/api/system/check-paths", Some(&token), None, Some(bad));
        assert_eq!(st, 400, "invalid check-paths body {bad} must be 400: {resp}");
        assert_eq!(json(&resp)["ok"], false, "error envelope must be ok=false: {resp}");
        assert!(
            json(&resp)["error"].as_str().map(|s| !s.is_empty()).unwrap_or(false),
            "error message must be non-empty: {resp}"
        );
    }

    // ---------- Fresh state: idle status shape + merge_roots degradation (no live tree) ----------
    let (st, _, body) = request(port, "GET", "/api/scan/status", Some(&token), None, None);
    assert_eq!(st, 200);
    let idle = json(&body);
    assert_eq!(idle["state"], "idle", "fresh server should be idle: {idle}");
    assert!(idle["mode"].is_null(), "idle mode must be null: {idle}");
    assert!(idle["mode_applied"].is_null(), "idle mode_applied must be null: {idle}");
    assert_eq!(idle["has_live_tree"], false);

    let (st, started, resp) = mg_start_scan(port, &token, &serde_json::json!({ "roots": [root_a_raw.clone()], "mode": "merge_roots" }));
    assert_eq!(st, 202, "merge_roots on fresh server must be accepted (degraded): {resp}");
    assert_eq!(started["mode"], "merge_roots", "request mode echoed: {started}");
    assert_eq!(started["mode_applied"], "replace", "no live baseline => mode_applied=replace: {started}");
    let done = poll_scan_done(port, &token);
    assert_eq!(done["state"], "completed", "degraded merge scan must complete: {done}");
    assert_eq!(done["mode"], "merge_roots", "completed status keeps requested mode: {done}");
    assert_eq!(done["mode_applied"], "replace", "completed status reports actual applied mode: {done}");
    let (st, _, body) = request(port, "GET", "/api/report", Some(&token), None, None);
    assert_eq!(st, 200);
    let degraded_report = json(&body);
    assert_eq!(degraded_report["roots"].as_array().map(|a| a.len()), Some(1), "degraded merge scans only requested root");
    assert_eq!(mg_root_entry(&degraded_report, &root_a)["files"].as_u64(), Some(4));

    // ---------- Baseline replace scan of both roots ----------
    let (st, started, resp) = mg_start_scan(
        port,
        &token,
        &serde_json::json!({
            "roots": [root_a_raw.clone(), root_b.to_string_lossy().to_string()],
            "mode": "replace",
            "top": 50,
            "min_suggest_mb": 50,
            "file_node_mb": 16
        }),
    );
    assert_eq!(st, 202, "replace scan must be 202: {resp}");
    assert_eq!(started["mode"], "replace", "replace response mode: {started}");
    assert_eq!(started["mode_applied"], "replace", "replace response mode_applied: {started}");
    let done = poll_scan_done(port, &token);
    assert_eq!(done["state"], "completed", "baseline scan: {done}");
    let (st, _, body) = request(port, "GET", "/api/report", Some(&token), None, None);
    assert_eq!(st, 200);
    let base_report = json(&body);
    assert_eq!(base_report["roots"].as_array().map(|a| a.len()), Some(2), "baseline must hold both roots");
    let a0 = mg_root_entry(&base_report, &root_a).clone();
    let b0 = mg_root_entry(&base_report, &root_b).clone();
    assert_eq!(a0["files"].as_u64(), Some(4), "root_a initial file count: {a0}");
    assert_eq!(b0["files"].as_u64(), Some(1), "root_b initial file count: {b0}");
    let a0_alloc = a0["scanned_unique_alloc"].as_u64().expect("root_a alloc");
    let b0_alloc = b0["scanned_unique_alloc"].as_u64().expect("root_b alloc");
    assert!(a0_alloc > 0 && b0_alloc > 0, "baseline allocations must be positive");

    // Mutate disk AFTER baseline: root_a changes (delete + add); root_b gets a sentinel that merge_roots [root_a] must NOT scan.
    fs::remove_file(sub1.join("del.bin")).expect("delete fixture file");
    mg_write(&sub1.join("new1.bin"), 16384);
    mg_write(&sub1.join("new2.bin"), 16384);
    mg_write(&sub3.join("extra.bin"), 4096);
    mg_write(&root_b.join("late_b_sentinel.bin"), 4096);

    // ---------- merge_roots [root_a] with live baseline (single-drive fast rescan path) ----------
    let (st, started, resp) = mg_start_scan(port, &token, &serde_json::json!({ "roots": [root_a_raw.clone()], "mode": "merge_roots" }));
    assert_eq!(st, 202, "merge_roots must be 202: {resp}");
    assert_eq!(started["state"], "running", "merge start state: {started}");
    assert_eq!(started["mode"], "merge_roots", "merge response mode: {started}");
    assert_eq!(started["mode_applied"], "merge_roots", "merge response mode_applied: {started}");
    let done = poll_scan_done(port, &token);
    assert_eq!(done["state"], "completed", "merge_roots must complete: {done}");
    assert_eq!(done["mode"], "merge_roots", "status mode after merge: {done}");
    assert_eq!(done["mode_applied"], "merge_roots", "status mode_applied after merge: {done}");
    assert_eq!(done["has_live_tree"], true, "live tree must be retained after merge: {done}");
    let (st, _, body) = request(port, "GET", "/api/report", Some(&token), None, None);
    assert_eq!(st, 200);
    let merged = json(&body);
    let a1 = mg_root_entry(&merged, &root_a).clone();
    let b1 = mg_root_entry(&merged, &root_b).clone();
    assert_eq!(merged["roots"].as_array().map(|a| a.len()), Some(2), "merge_roots must keep both roots: {}", merged["roots"]);
    // root_a: alpha, sub1/keep, sub1/new1, sub1/new2, sub2/sibling, sub3/extra = 6 files.
    assert_eq!(a1["files"].as_u64(), Some(6), "requested root must be re-scanned: {a1}");
    let a1_alloc = a1["scanned_unique_alloc"].as_u64().expect("root_a alloc after merge");
    assert!(a1_alloc > a0_alloc, "root_a allocation must grow after adding larger files: {a1_alloc} vs {a0_alloc}");
    assert_eq!(b1["files"].as_u64(), Some(1), "unrequested root_b must keep the last result (sentinel not scanned): {b1}");
    assert_eq!(b1["scanned_unique_alloc"].as_u64(), Some(b0_alloc), "unrequested root_b allocation must stay identical: {b1}");
    assert!(!body.to_lowercase().contains("late_b_sentinel"), "merge report must not mention the unscanned root_b sentinel");

    // merge_roots error contract: nested root strictly inside an already-scanned root -> 400 suggesting refresh_subdir.
    let nested_body = serde_json::json!({ "roots": [sub1.to_string_lossy().to_string()], "mode": "merge_roots" }).to_string();
    let (st, _, resp) = request(port, "POST", "/api/scan/start", Some(&token), None, Some(&nested_body));
    assert_eq!(st, 400, "nested merge_roots target must be 400: {resp}");
    let nested_err = json(&resp)["error"].as_str().unwrap_or("").to_string();
    assert!(nested_err.contains("refresh_subdir"), "nested merge error should point at refresh_subdir: {nested_err}");
    // unknown mode -> 400 Chinese error; refresh_subdir with two roots -> 400.
    let (st, _, resp) = request(port, "POST", "/api/scan/start", Some(&token), None, Some(r#"{"roots":["C:\\"],"mode":"bogus"}"#));
    assert_eq!(st, 400, "unknown mode must be 400: {resp}");
    assert!(json(&resp)["error"].as_str().unwrap_or("").contains("mode 必须是"), "unknown mode error: {resp}");
    let two_roots = serde_json::json!({
        "roots": [sub1.to_string_lossy().to_string(), sub2.to_string_lossy().to_string()],
        "mode": "refresh_subdir"
    })
    .to_string();
    let (st, _, resp) = request(port, "POST", "/api/scan/start", Some(&token), None, Some(&two_roots));
    assert_eq!(st, 400, "refresh_subdir with two roots must be 400: {resp}");
    assert!(json(&resp)["error"].as_str().unwrap_or("").contains("refresh_subdir 仅接受"), "multi-root refresh error: {resp}");

    // ---------- refresh_subdir: mutate sub2 only (delete sibling, add big.bin); root_b untouched ----------
    fs::remove_file(sub2.join("sibling.bin")).expect("delete sub2 sibling");
    mg_write(&sub2.join("big.bin"), 49152);
    let refresh_sub2 = serde_json::json!({ "roots": [sub2.to_string_lossy().to_string()], "mode": "refresh_subdir" });
    let (st, started, resp) = mg_start_scan(port, &token, &refresh_sub2);
    assert_eq!(st, 202, "refresh_subdir must be 202: {resp}");
    assert_eq!(started["state"], "running", "refresh start state: {started}");
    assert_eq!(started["mode"], "refresh_subdir", "refresh response mode: {started}");
    assert_eq!(started["mode_applied"], "refresh_subdir", "refresh response mode_applied: {started}");
    let done = poll_scan_done(port, &token);
    assert_eq!(done["state"], "completed", "refresh_subdir must complete: {done}");
    assert_eq!(done["mode"], "refresh_subdir", "status mode after refresh: {done}");
    assert_eq!(done["mode_applied"], "refresh_subdir", "status mode_applied after refresh: {done}");
    let (st, _, body) = request(port, "GET", "/api/report", Some(&token), None, None);
    assert_eq!(st, 200);
    let refreshed = json(&body);
    let a2 = mg_root_entry(&refreshed, &root_a).clone();
    let b2 = mg_root_entry(&refreshed, &root_b).clone();
    assert_eq!(refreshed["roots"].as_array().map(|a| a.len()), Some(2), "refresh_subdir keeps both roots");
    // file count unchanged: sub2 lost sibling.bin, gained big.bin.
    assert_eq!(a2["files"].as_u64(), Some(6), "refresh_subdir must keep root_a file count: {a2}");
    let a2_alloc = a2["scanned_unique_alloc"].as_u64().expect("root_a alloc after refresh");
    assert!(a2_alloc > a1_alloc, "refresh_subdir must splice the enlarged sub2 subtree into root totals: {a2_alloc} vs {a1_alloc}");
    assert_eq!(b2["files"].as_u64(), Some(1), "root_b untouched by subdir refresh: {b2}");
    assert_eq!(b2["scanned_unique_alloc"].as_u64(), Some(b0_alloc), "root_b alloc untouched by subdir refresh");
    // Tree drilldown reflects the refreshed sub2 (direct file big.bin aggregated; sibling.bin gone).
    let (st, _, body) = request(port, "GET", "/api/tree/children?root=0&node=0", Some(&token), None, None);
    assert_eq!(st, 200, "tree children after refresh: {body}");
    let tree_root = json(&body);
    let sub2_node = tree_root["children"]
        .as_array()
        .expect("root children")
        .iter()
        .find(|c| c["name"] == "sub2")
        .and_then(|c| c["node"].as_u64())
        .expect("sub2 node in refreshed tree");
    let (st, _, body) = request(port, "GET", &format!("/api/tree/children?root=0&node={sub2_node}"), Some(&token), None, None);
    assert_eq!(st, 200, "sub2 tree children: {body}");
    let sub2_tree = json(&body);
    let sub2_path = sub2_tree["current"]["path"].as_str().unwrap_or("").to_lowercase();
    assert!(sub2_path.ends_with("sub2"), "drilled node must be sub2: {sub2_tree}");
    assert_eq!(sub2_tree["current"]["files"].as_u64(), Some(1), "refreshed sub2 must have exactly 1 file: {sub2_tree}");
    assert!(
        sub2_tree["current"]["alloc_unique"].as_u64().unwrap_or(0) >= 49152,
        "refreshed sub2 allocation must reflect big.bin: {sub2_tree}"
    );
    let sub2_names: Vec<String> = sub2_tree["children"]
        .as_array()
        .expect("sub2 children")
        .iter()
        .filter_map(|c| c["name"].as_str().map(|s| s.to_string()))
        .collect();
    assert!(!sub2_names.iter().any(|n| n == "sibling.bin"), "removed sibling.bin must be gone from refreshed subtree: {sub2_names:?}");
    let own_files_row = sub2_tree["children"].as_array().expect("sub2 children").iter().find(|c| c["kind"] == "own_files");
    assert!(
        own_files_row.map(|r| r["files"].as_u64() == Some(1)).unwrap_or(false),
        "sub2 direct file list should aggregate big.bin: {sub2_tree}"
    );

    // ---------- refresh_subdir error contract: file target 400, missing uncovered target 404 ----------
    let file_target = serde_json::json!({
        "roots": [root_a.join("alpha.bin").to_string_lossy().to_string()],
        "mode": "refresh_subdir"
    })
    .to_string();
    let (st, _, resp) = request(port, "POST", "/api/scan/start", Some(&token), None, Some(&file_target));
    assert_eq!(st, 400, "refresh_subdir on a file must be 400: {resp}");
    assert!(json(&resp)["error"].as_str().unwrap_or("").contains("不是目录"), "file target error text: {resp}");
    let missing_target = serde_json::json!({
        "roots": [sandbox.path.join("never-scanned-missing-dir").to_string_lossy().to_string()],
        "mode": "refresh_subdir"
    })
    .to_string();
    let (st, _, resp) = request(port, "POST", "/api/scan/start", Some(&token), None, Some(&missing_target));
    assert_eq!(st, 404, "refresh_subdir missing uncovered dir must be 404: {resp}");
    assert!(json(&resp)["error"].as_str().unwrap_or("").contains("目标目录不存在"), "missing target error text: {resp}");
    // Rejected requests must not disturb the live report.
    let (st, _, body) = request(port, "GET", "/api/report", Some(&token), None, None);
    assert_eq!(st, 200);
    let still = json(&body);
    assert_eq!(mg_root_entry(&still, &root_a)["files"].as_u64(), Some(6), "rejected rescan requests must leave live report unchanged");

    // ---------- refresh_subdir removal: delete sub3 from disk then refresh it (covered by live root) ----------
    fs::remove_dir_all(&sub3).expect("delete sub3 dir");
    let remove_sub3 = serde_json::json!({ "roots": [sub3.to_string_lossy().to_string()], "mode": "refresh_subdir" });
    let (st, started, resp) = mg_start_scan(port, &token, &remove_sub3);
    assert_eq!(st, 202, "refresh_subdir on removed covered dir must be 202: {resp}");
    assert_eq!(started["mode_applied"], "refresh_subdir", "removal still applies refresh_subdir: {started}");
    let done = poll_scan_done(port, &token);
    assert_eq!(done["state"], "completed", "removal refresh must complete: {done}");
    assert_eq!(done["mode_applied"], "refresh_subdir", "removal status mode_applied: {done}");
    let (st, _, body) = request(port, "GET", "/api/report", Some(&token), None, None);
    assert_eq!(st, 200);
    let removed = json(&body);
    let a3 = mg_root_entry(&removed, &root_a).clone();
    assert_eq!(a3["files"].as_u64(), Some(5), "removing sub3 subtree must drop root_a files from 6 to 5: {a3}");
    let a3_alloc = a3["scanned_unique_alloc"].as_u64().expect("root_a alloc after removal");
    assert!(a3_alloc < a2_alloc, "removing sub3 subtree must reduce root_a allocation: {a3_alloc} vs {a2_alloc}");
    assert_eq!(mg_root_entry(&removed, &root_b)["files"].as_u64(), Some(1), "root_b still untouched");

    // ---------- Embedded UI assets: serve 200 + zero innerHTML / eval( / external URLs + MG UX markers ----------
    let (st, head, page) = request(port, "GET", &format!("/?token={token}"), None, None, None);
    assert_eq!(st, 200, "root page with token must be 200");
    assert!(head.contains("text/html"), "root content-type: {head}");
    assert!(!page.contains("__ARK_TOKEN_PLACEHOLDER__"), "token placeholder must be replaced");
    mg_assert_safe_ui_asset("index.html", &page);
    for needle in [
        "id=\"btn-verify-paths\"",
        "核验当前列表",
        "id=\"scan-mode-replace\"",
        "id=\"scan-mode-merge\"",
        "id=\"scan-mode-merge-wrap\"",
        "id=\"scan-mode-hint\"",
        "全量重扫（替换当前结果）",
        "仅重扫所选盘符（合并保留其余盘）",
        "仅重扫所选根，其余盘保留上次结果",
        "已外部删除",
        "隐藏已完成项",
    ] {
        assert!(page.contains(needle), "index.html must contain MG UX marker {needle}");
    }
    for needle in ["id=\"tm-mode-assets\"", "id=\"rank-content\"", "id=\"cleanup-list\"", "id=\"toast\""] {
        assert!(page.contains(needle), "index.html must keep existing container {needle}");
    }

    let (st, head, css) = request(port, "GET", "/assets/style.css", None, None, None);
    assert_eq!(st, 200, "style.css must serve 200");
    assert!(head.contains("text/css"), "style.css content-type: {head}");
    mg_assert_safe_ui_asset("style.css", &css);
    for needle in [
        ".manual-flag",
        ".cleanup-item.external-deleted",
        ".tag-ext-del",
        ".guide-block",
        ".guide-badge.guide-orphan",
        ".guide-badge.guide-registered",
        ".guide-badge.guide-docker",
        ".guide-code",
        ".guide-copy-btn",
        ".radio-option",
        ".scan-mode-hint",
        ".btn-rescan-dir",
        "html[data-theme=\"dark\"] .manual-flag",
        "html[data-theme=\"dark\"] .guide-block",
        "html[data-theme=\"dark\"] .guide-badge.guide-orphan",
        "html[data-theme=\"dark\"] .radio-option",
    ] {
        assert!(css.contains(needle), "style.css must contain MG UX rule {needle}");
    }

    let (st, head, js) = request(port, "GET", "/assets/app.js", None, None, None);
    assert_eq!(st, 200, "app.js must serve 200");
    assert!(head.contains("application/javascript"), "app.js content-type: {head}");
    mg_assert_safe_ui_asset("app.js", &js);
    for needle in [
        "/api/system/check-paths",
        "/api/system/reveal",
        "/api/scan/start",
        "/api/scan/status",
        "X-ARK-Token",
        "btn-verify-paths",
        "核验当前列表",
        "已外部删除",
        "文件已不存在，已标记为「已外部删除」",
        "仅人工核对，请点击右侧「打开位置」手动处理",
        "verifyCurrentList",
        "checkPathsBatched",
        "CHECK_PATHS_MAX = 200",
        "status === \"missing\"",
        "workbench_guidance",
        "buildGuideMap",
        "renderGuideBlock",
        "guide-copy-btn",
        "已复制命令",
        "复制命令",
        "merge_roots",
        "refresh_subdir",
        "mode_applied",
        "快速重扫",
        "重扫此目录",
        "局部重扫中…",
        "单盘合并重扫中…",
        "仅重扫所选根，其余盘保留上次结果",
        "隐藏已完成项",
    ] {
        assert!(js.contains(needle), "app.js must contain MG UX marker {needle}");
    }

    shutdown_ui(port, &token, &mut guard);
}
