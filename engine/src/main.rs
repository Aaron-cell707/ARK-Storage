use ark_storage::{
    analysis::{self, AnalyzeError, AnalyzeOptions},
    engine::{scan, Limits},
    history::HistoryConfig,
    model::Status,
    smart,
    windows::WindowsBackend,
};
use std::{
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
static CANCEL: AtomicBool = AtomicBool::new(false);
unsafe extern "system" fn ctrl(kind: u32) -> i32 {
    if kind == 0 || kind == 1 {
        CANCEL.store(true, Ordering::Relaxed);
        ark_storage::server::STOP.store(true, Ordering::Relaxed);
        1
    } else {
        0
    }
}
fn help() {
    println!(
        "ARK-Storage {} (Windows x64 read-only)\nUsage: ark-storage scan <ABSOLUTE_LOCAL_PATH> [--max-entries N] [--max-depth N] [--top N] [--cancel-after N] [--quiet]\nJSON goes only to stdout; progress/errors to stderr. No files are written by the CLI.\nCtrl+C requests cooperative cancellation. --cancel-after N is an explicit entry-count cancellation budget.\nLocal fixed/removable drive paths only; UNC/device paths, traversal and reparse ancestors refused.\nExit: 0 complete; 1 failed/internal; 2 invalid arguments; 3 partial; 4 cancelled.\nDefault: max entries 100000, depth 128, top 20. No MFT/USN/cleanup/network.\nAlso read-only: ark-storage drives (prints JSON array of local fixed/removable drives to stdout; exit 0).\nAlso read-only: ark-storage analyze <ROOT>... [--out FILE] [--top N] [--min-suggest-mb N] [--file-node-mb N] [--max-entries N] [--rules FILE] [--quiet]\n  Offline read-only classification and accounting over one or more roots (e.g. C:\\ D:\\ E:\\). Never deletes or modifies files.\n  --out FILE must not exist yet (refused with exit 2); JSON goes to FILE, otherwise stdout.\n  Defaults: --top 50, --min-suggest-mb 50, --file-node-mb 16, --max-entries 20000000.\n  --rules FILE loads user rules explicitly; otherwise <exe dir>\\ark-data\\user-rules.json is used when present.\n  Exit: 0 complete; 1 failed; 2 invalid arguments or bad --rules file; 3 partial (inaccessible dirs/limits/errors); 4 cancelled.\nAlso: ark-storage ui [--report FILE] [--port 0] [--no-browser]\n  Starts the local read-only HTTP/JSON backend for the desktop UI, bound to 127.0.0.1:<port> only (default random port).\n  Session token is printed in the URL; every /api/* request requires Host 127.0.0.1:<port>|localhost:<port> and X-ARK-Token.\n  --report FILE preloads an existing ark-analysis JSON; otherwise the latest ma-real-*.json under <cwd>\\engine\\output or <exe dir>\\output is loaded when present.\n  --no-browser prints one JSON line {{\"url\",\"port\",\"token\"}} to stdout and does not launch Edge; otherwise Edge app mode is opened when available.\n  POST /api/shutdown (or Ctrl+C) stops the server with exit code 0. No cleanup/delete/registry-write capability exists.\nAlso read-only: ark-storage smart-probe [--out FILE] [--append-history] [--history-dir DIR]\n  Read-only enumerates physical disks and (when the process has GENERIC_READ) reads the NVMe Health Log via IOCTL_STORAGE_QUERY_PROPERTY; prints ark-smart-sample JSON to stdout or --out FILE.\n  --append-history appends the sample to <history-dir>\\smart-history.jsonl (max 1000 lines; default %LOCALAPPDATA%\\ARK-Storage\\history). Never writes registry/system state or claims admin.\nAlso: ark-storage smart-task <status|enable|disable> [--history-dir DIR]\n  status is a read-only schtasks /Query (exit 0). enable/disable create or delete the daily 09:30 highest-privilege task ARK-Storage-SmartProbe and print the resulting task status JSON.\n  enable/disable require administrator rights (run explicitly by the user; the UI elevates once via UAC).",
        env!("CARGO_PKG_VERSION")
    );
}
fn invalid(s: &str) -> ! {
    eprintln!("{s}\nUse --help.");
    std::process::exit(2)
}
fn number(v: Option<OsString>, lo: usize, hi: usize) -> usize {
    v.and_then(|s| s.into_string().ok()).and_then(|s| s.parse::<usize>().ok()).filter(|n| *n >= lo && *n <= hi).unwrap_or_else(|| invalid("invalid numeric option"))
}

fn analyze_cmd(mut a: impl Iterator<Item = OsString>) -> ! {
    let mut opts = AnalyzeOptions::default();
    let mut roots: Vec<PathBuf> = Vec::new();
    while let Some(arg) = a.next() {
        match arg.to_str() {
            Some("--out") => {
                let v = a.next().filter(|s| !s.is_empty()).unwrap_or_else(|| invalid("--out requires a file path"));
                opts.out = Some(PathBuf::from(v));
            }
            Some("--rules") => {
                let v = a.next().filter(|s| !s.is_empty()).unwrap_or_else(|| invalid("--rules requires a file path"));
                opts.rules_path = Some(PathBuf::from(v));
            }
            Some("--quiet") => opts.quiet = true,
            Some("--top") => opts.top = number(a.next(), 1, 1000),
            Some("--min-suggest-mb") => opts.min_suggest_bytes = number(a.next(), 0, 1_000_000) as u64 * 1024 * 1024,
            Some("--file-node-mb") => opts.file_node_bytes = number(a.next(), 0, 1_000_000) as u64 * 1024 * 1024,
            Some("--max-entries") => opts.max_entries = number(a.next(), 1, 100_000_000) as u64,
            Some(s) if s.starts_with("--") => invalid(&format!("unknown analyze option: {s}")),
            _ => roots.push(PathBuf::from(arg)),
        }
    }
    if roots.is_empty() {
        invalid("analyze requires at least one root path");
    }
    if let Some(out) = &opts.out {
        if out.exists() {
            invalid(&format!("output file already exists: {}", out.display()));
        }
    }
    if unsafe { SetConsoleCtrlHandler(Some(ctrl), 1) } == 0 {
        eprintln!("Warning: Ctrl+C handler unavailable.");
    }
    let started = Instant::now();
    let report = match analysis::run_analyze(&roots, &opts, &CANCEL) {
        Ok(r) => r,
        Err(AnalyzeError::InvalidArgs(msg)) => invalid(&msg),
        Err(AnalyzeError::Failed(msg)) => {
            eprintln!("analyze failed: {msg}");
            std::process::exit(1);
        }
    };
    let json = report.to_json();
    if let Some(out) = &opts.out {
        if let Err(msg) = analysis::write_report_file(out, &json) {
            eprintln!("analyze failed: {msg}");
            std::process::exit(1);
        }
        if !opts.quiet {
            eprintln!("analyze: wrote {} ({} bytes)", out.display(), json.len());
        }
    } else {
        let stdout = io::stdout();
        let mut o = io::BufWriter::new(stdout.lock());
        if o.write_all(json.as_bytes()).is_err() || o.write_all(b"\n").is_err() || o.flush().is_err() {
            std::process::exit(1);
        }
    }
    if !opts.quiet {
        eprintln!("analyze: elapsed={}ms exit_code={} roots={}", started.elapsed().as_millis(), report.exit_code, report.roots.len());
    }
    std::process::exit(report.exit_code);
}

fn smart_probe_cmd(mut a: impl Iterator<Item = OsString>) -> ! {
    let mut out: Option<PathBuf> = None;
    let mut append_history = false;
    let mut history_dir: Option<PathBuf> = None;
    while let Some(arg) = a.next() {
        match arg.to_str() {
            Some("--out") => {
                let v = a.next().filter(|s| !s.is_empty()).unwrap_or_else(|| invalid("--out requires a file path"));
                out = Some(PathBuf::from(v));
            }
            Some("--append-history") => append_history = true,
            Some("--history-dir") => {
                let v = a.next().filter(|s| !s.is_empty()).unwrap_or_else(|| invalid("--history-dir requires a directory"));
                history_dir = Some(PathBuf::from(v));
            }
            Some(s) if s.starts_with("--") => invalid(&format!("unknown smart-probe option: {s}")),
            _ => invalid("smart-probe does not accept positional arguments"),
        }
    }
    let cfg = match history_dir {
        Some(dir) => HistoryConfig { history_dir: dir },
        None => HistoryConfig::production_default(),
    };
    let sample = smart::probe_physical_disks();
    if append_history {
        if let Err(msg) = smart::append_smart_sample(&cfg, &sample) {
            eprintln!("smart-probe failed: {msg}");
            std::process::exit(1);
        }
    }
    let json = match serde_json::to_vec(&sample) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("smart-probe failed: serialize error: {e}");
            std::process::exit(1);
        }
    };
    if let Some(out) = out {
        if let Err(e) = std::fs::write(&out, &json) {
            eprintln!("smart-probe failed: cannot write {}: {e}", out.display());
            std::process::exit(1);
        }
    } else {
        let stdout = io::stdout();
        let mut o = io::BufWriter::new(stdout.lock());
        if o.write_all(&json).is_err() || o.write_all(b"\n").is_err() || o.flush().is_err() {
            std::process::exit(1);
        }
    }
    std::process::exit(0);
}

fn smart_task_cmd(mut a: impl Iterator<Item = OsString>) -> ! {
    let action = a.next().and_then(|s| s.into_string().ok()).unwrap_or_else(|| invalid("smart-task requires status, enable or disable"));
    let mut history_dir: Option<PathBuf> = None;
    while let Some(arg) = a.next() {
        match arg.to_str() {
            Some("--history-dir") => {
                let v = a.next().filter(|s| !s.is_empty()).unwrap_or_else(|| invalid("--history-dir requires a directory"));
                history_dir = Some(PathBuf::from(v));
            }
            Some(s) if s.starts_with("--") => invalid(&format!("unknown smart-task option: {s}")),
            _ => invalid("smart-task does not accept extra positional arguments"),
        }
    }
    let cfg = match history_dir {
        Some(dir) => HistoryConfig { history_dir: dir },
        None => HistoryConfig::production_default(),
    };
    let mut exit_code = 0;
    match action.as_str() {
        "status" => {}
        "enable" => {
            if let Err(msg) = smart::cli_smart_task_enable(&cfg) {
                eprintln!("smart-task enable failed: {msg}");
                exit_code = 1;
            }
        }
        "disable" => {
            if let Err(msg) = smart::cli_smart_task_disable() {
                eprintln!("smart-task disable failed: {msg}");
                exit_code = 1;
            }
        }
        other => invalid(&format!("unknown smart-task action: {other} (expected status|enable|disable)")),
    }
    let status = smart::query_smart_task_status();
    let out = io::stdout();
    let mut o = io::BufWriter::new(out.lock());
    if serde_json::to_writer(&mut o, &status).is_err() || o.write_all(b"\n").is_err() || o.flush().is_err() {
        std::process::exit(1);
    }
    std::process::exit(exit_code);
}

fn ui_cmd(mut a: impl Iterator<Item = OsString>) -> ! {
    let mut report: Option<PathBuf> = None;
    let mut port: u16 = 0;
    let mut no_browser = false;
    #[cfg_attr(not(debug_assertions), allow(unused_mut))]
    let mut test_cleanup_sandbox: Option<PathBuf> = None;
    while let Some(arg) = a.next() {
        match arg.to_str() {
            Some("--report") => {
                let v = a.next().filter(|s| !s.is_empty()).unwrap_or_else(|| invalid("--report requires a file path"));
                report = Some(PathBuf::from(v));
            }
            Some("--port") => port = number(a.next(), 0, 65535) as u16,
            Some("--no-browser") => no_browser = true,
            Some("--test-cleanup-sandbox") => {
                #[cfg(debug_assertions)]
                {
                    let v = a
                        .next()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| invalid("--test-cleanup-sandbox requires a directory"));
                    test_cleanup_sandbox = Some(PathBuf::from(v));
                }
                #[cfg(not(debug_assertions))]
                {
                    invalid("unknown ui option: --test-cleanup-sandbox (debug test builds only)");
                }
            }
            Some(s) if s.starts_with("--") => invalid(&format!("unknown ui option: {s}")),
            _ => invalid("ui does not accept positional arguments"),
        }
    }
    if unsafe { SetConsoleCtrlHandler(Some(ctrl), 1) } == 0 {
        eprintln!("Warning: Ctrl+C handler unavailable.");
    }
    let opts = ark_storage::server::UiOptions { report, port, no_browser, test_cleanup_sandbox };
    match ark_storage::server::run_ui(opts) {
        Ok(()) => std::process::exit(0),
        Err(msg) => {
            eprintln!("ui failed: {msg}");
            std::process::exit(1);
        }
    }
}

fn main() {
    let mut a = std::env::args_os().skip(1);
    let op = a.next().unwrap_or_else(|| "--help".into());
    if op == "--help" || op == "-h" {
        help();
        return;
    }
    if op == "--version" {
        println!("ark-storage {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if op == "drives" {
        let list = ark_storage::drives::list_drives();
        let out = io::stdout();
        let mut o = io::BufWriter::new(out.lock());
        if serde_json::to_writer(&mut o, &list).is_err() || o.write_all(b"\n").is_err() || o.flush().is_err() {
            std::process::exit(1);
        }
        return;
    }
    if op == "analyze" {
        analyze_cmd(a);
    }
    if op == "ui" {
        ui_cmd(a);
    }
    if op == "smart-probe" {
        smart_probe_cmd(a);
    }
    if op == "smart-task" {
        smart_task_cmd(a);
    }
    if op != "scan" {
        invalid("expected scan, drives, analyze, ui, smart-probe or smart-task");
    }
    let path = PathBuf::from(a.next().unwrap_or_else(|| invalid("explicit scan path required")));
    let mut l = Limits::default();
    let mut cancel_after = None;
    let mut quiet = false;
    while let Some(opt) = a.next() {
        match opt.to_str() {
            Some("--max-entries") => l.max_entries = number(a.next(), 1, 1_000_000),
            Some("--max-depth") => l.max_depth = number(a.next(), 1, 256),
            Some("--top") => l.top = number(a.next(), 1, 1000),
            Some("--cancel-after") => cancel_after = Some(number(a.next(), 1, 1_000_000)),
            Some("--quiet") => quiet = true,
            _ => invalid("unknown option"),
        }
    }
    if unsafe { SetConsoleCtrlHandler(Some(ctrl), 1) } == 0 {
        eprintln!("Warning: Ctrl+C handler unavailable; deterministic cancellation budget remains available.");
    }
    let mut last = Instant::now();
    let report = scan(&WindowsBackend, &path, l, &CANCEL, |p| {
        if cancel_after.is_some_and(|n| p.entries >= n) {
            CANCEL.store(true, Ordering::Relaxed)
        }
        if !quiet && (p.entries == 1 || last.elapsed().as_millis() >= 500) {
            eprintln!("scanned={} errors={}", p.entries, p.errors);
            last = Instant::now()
        }
    });
    let status = report.status;
    if !quiet {
        eprintln!("status={status:?}; entries={}; errors={}", report.entries.len(), report.errors.len())
    }
    let out = io::stdout();
    let mut o = io::BufWriter::new(out.lock());
    if serde_json::to_writer(&mut o, &report).is_err() || o.write_all(b"\n").is_err() || o.flush().is_err() {
        std::process::exit(1)
    }
    std::process::exit(match status {
        Status::Complete => 0,
        Status::Failed => 1,
        Status::Partial => 3,
        Status::Cancelled => 4,
    });
}