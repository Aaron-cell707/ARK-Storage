// Fast read-only directory traversal: relative handles for directories only, directory records for files.
use crate::{
    backend::ScanBackend,
    drives,
    tree::{is_same_or_nested, markers_for_name, Node, ScanTree, NODE_DIR, NODE_FILE, NODE_INACCESSIBLE, NODE_REPARSE},
    windows::{local_display_path, DirRecord, Handle, WindowsBackend},
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashSet},
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE,
};

pub const MAX_ERROR_SAMPLES: usize = 200;
const ROOT_NODE: usize = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastScanOptions {
    /// Files with allocation >= this size become individual NODE_FILE nodes; smaller ones aggregate into the parent directory.
    /// `0` makes every file an individual node.
    pub file_node_bytes: u64,
    pub max_entries: u64,
    pub max_depth: usize,
}
impl Default for FastScanOptions {
    fn default() -> Self {
        Self { file_node_bytes: 16 * 1024 * 1024, max_entries: 20_000_000, max_depth: 256 }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FastScanIssue {
    pub path: String,
    pub stage: String,
    pub os_code: Option<i32>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FastScanRootResult {
    pub root: String,
    pub volume_serial: Option<u64>,
    pub tree: ScanTree,
    /// Number of file paths observed (hard-linked duplicates counted per path).
    pub file_paths: u64,
    /// Number of distinct file objects (non-zero FILE_ID first occurrences; zero IDs counted as distinct).
    pub unique_files: u64,
    pub path_logical: u64,
    pub unique_logical: u64,
    /// Allocation summed over every path occurrence.
    pub alloc_path: u64,
    /// Allocation summed once per distinct file object.
    pub alloc_unique: u64,
    pub skipped_reparse: u64,
    pub inaccessible_dirs: u64,
    pub error_count: u64,
    pub error_samples: Vec<FastScanIssue>,
    /// For drive roots only: volume used bytes minus scanned unique allocation (floor 0). `None` for partial scans or non-drive roots.
    pub unaccounted_bytes: Option<u64>,
    pub cancelled: bool,
    pub limited: bool,
    pub fatal_error: Option<String>,
    pub elapsed_ms: u64,
}

/// Volume used minus scanned unique allocation, truncated at zero.
pub fn compute_unaccounted(volume_used: u64, scanned_unique_alloc: u64) -> u64 {
    volume_used.saturating_sub(scanned_unique_alloc)
}

/// T002: lightweight retained per-root scan metadata (every `FastScanRootResult` field except the `ScanTree`).
/// The UI server keeps these next to the live trees so `merge_roots` / `refresh_subdir` can rebuild the
/// report through `analysis::build_report` without re-scanning untouched roots or cloning trees.
#[derive(Debug, Clone, Serialize)]
pub struct RootScanResult {
    pub root: String,
    pub volume_serial: Option<u64>,
    pub file_paths: u64,
    pub unique_files: u64,
    pub path_logical: u64,
    pub unique_logical: u64,
    pub alloc_path: u64,
    pub alloc_unique: u64,
    pub skipped_reparse: u64,
    pub inaccessible_dirs: u64,
    pub error_count: u64,
    pub error_samples: Vec<FastScanIssue>,
    pub unaccounted_bytes: Option<u64>,
    pub cancelled: bool,
    pub limited: bool,
    pub fatal_error: Option<String>,
    pub elapsed_ms: u64,
}

impl RootScanResult {
    /// Extracts metadata from a finished scan result (the tree itself is not copied).
    pub fn from_result(r: &FastScanRootResult) -> Self {
        Self {
            root: r.root.clone(),
            volume_serial: r.volume_serial,
            file_paths: r.file_paths,
            unique_files: r.unique_files,
            path_logical: r.path_logical,
            unique_logical: r.unique_logical,
            alloc_path: r.alloc_path,
            alloc_unique: r.alloc_unique,
            skipped_reparse: r.skipped_reparse,
            inaccessible_dirs: r.inaccessible_dirs,
            error_count: r.error_count,
            error_samples: r.error_samples.clone(),
            unaccounted_bytes: r.unaccounted_bytes,
            cancelled: r.cancelled,
            limited: r.limited,
            fatal_error: r.fatal_error.clone(),
            elapsed_ms: r.elapsed_ms,
        }
    }

    /// Re-attaches a tree to rebuild the full `FastScanRootResult` consumed by `analysis::build_report`.
    pub fn into_result(self, tree: ScanTree) -> FastScanRootResult {
        FastScanRootResult {
            root: self.root,
            volume_serial: self.volume_serial,
            tree,
            file_paths: self.file_paths,
            unique_files: self.unique_files,
            path_logical: self.path_logical,
            unique_logical: self.unique_logical,
            alloc_path: self.alloc_path,
            alloc_unique: self.alloc_unique,
            skipped_reparse: self.skipped_reparse,
            inaccessible_dirs: self.inaccessible_dirs,
            error_count: self.error_count,
            error_samples: self.error_samples,
            unaccounted_bytes: self.unaccounted_bytes,
            cancelled: self.cancelled,
            limited: self.limited,
            fatal_error: self.fatal_error,
            elapsed_ms: self.elapsed_ms,
        }
    }

    /// Zeroed metadata record for a root whose directory disappeared externally (used when clearing a root).
    pub fn empty_root(root: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            volume_serial: None,
            file_paths: 0,
            unique_files: 0,
            path_logical: 0,
            unique_logical: 0,
            alloc_path: 0,
            alloc_unique: 0,
            skipped_reparse: 0,
            inaccessible_dirs: 0,
            error_count: 0,
            error_samples: Vec::new(),
            unaccounted_bytes: None,
            cancelled: false,
            limited: false,
            fatal_error: None,
            elapsed_ms: 0,
        }
    }
}

#[derive(Default)]
struct Stats {
    entries: u64,
    file_paths: u64,
    unique_files: u64,
    path_logical: u64,
    unique_logical: u64,
    alloc_path: u64,
    alloc_unique: u64,
    skipped_reparse: u64,
    inaccessible_dirs: u64,
    error_count: u64,
}

struct Ctx<'a> {
    backend: &'a WindowsBackend,
    opts: FastScanOptions,
    cancel: &'a AtomicBool,
    scanned: &'a AtomicU64,
    seen: HashSet<u64>,
    tree: ScanTree,
    stats: Stats,
    issues: Vec<FastScanIssue>,
    cancelled: bool,
    limited: bool,
}

impl<'a> Ctx<'a> {
    fn record_issue(&mut self, path: &Path, stage: &str, os_code: Option<i32>, message: String) {
        self.stats.error_count += 1;
        if self.issues.len() < MAX_ERROR_SAMPLES {
            self.issues.push(FastScanIssue { path: path.to_string_lossy().into_owned(), stage: stage.to_string(), os_code, message });
        }
    }
    fn issue(&mut self, path: &Path, stage: &str, e: &io::Error) {
        self.record_issue(path, stage, e.raw_os_error(), e.to_string());
    }
    fn push_node(&mut self, parent: usize, name: &std::ffi::OsStr, kind: u8, markers: u32, last_write: i64, os_code: Option<i32>) -> usize {
        self.tree.push(Node {
            name: name.to_string_lossy().into_owned().into_boxed_str(),
            parent: parent as u32,
            kind,
            markers,
            own_files: 0,
            own_logical: 0,
            own_alloc_unique: 0,
            own_alloc_path: 0,
            last_write,
            os_code,
        })
    }
}

fn walk(ctx: &mut Ctx, h: &Handle, dir_idx: usize, dir_path: &Path, depth: usize) {
    let backend = ctx.backend;
    let cancel = ctx.cancel;
    let max_entries = ctx.opts.max_entries;
    let mut records: Vec<DirRecord> = Vec::new();
    let mut local_cancel = false;
    let mut local_limit = false;
    let res = backend.children_detailed(h, &mut |rec| {
        if ctx.stats.entries + records.len() as u64 >= max_entries {
            local_limit = true;
            return Ok(false);
        }
        records.push(rec);
        if cancel.load(Ordering::Relaxed) {
            local_cancel = true;
            return Ok(false);
        }
        Ok(true)
    });
    if local_cancel {
        ctx.cancelled = true;
    }
    if local_limit {
        ctx.limited = true;
    }
    if let Err(e) = res {
        ctx.issue(dir_path, "enumerate", &e);
    }

    for rec in records {
        if ctx.cancelled {
            break;
        }
        if ctx.limited {
            break;
        }
        if ctx.cancel.load(Ordering::Relaxed) {
            ctx.cancelled = true;
            break;
        }
        if ctx.stats.entries >= ctx.opts.max_entries {
            ctx.limited = true;
            break;
        }
        ctx.stats.entries += 1;
        ctx.scanned.fetch_add(1, Ordering::Relaxed);

        let attrs = rec.attributes;
        let markers = markers_for_name(&rec.name);
        let child_path = dir_path.join(&rec.name);
        // Every enumerated child name contributes to the parent directory's marker bitmask.
        ctx.tree.nodes[dir_idx].markers |= markers;

        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            // The parent's marker mask was already updated; a reparse node's own mask stays 0.
            ctx.push_node(dir_idx, &rec.name, NODE_REPARSE, 0, rec.last_write, None);
            ctx.stats.skipped_reparse += 1;
            continue;
        }

        if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
            let listed = if rec.file_id == 0 { None } else { Some(rec.file_id) };
            match backend.open_child(h, &rec.name, true, listed) {
                Ok(child_h) => {
                    // A directory node's markers describe flags INSIDE that directory, never its own name.
                    let child_idx = ctx.push_node(dir_idx, &rec.name, NODE_DIR, 0, rec.last_write, None);
                    if depth >= ctx.opts.max_depth {
                        ctx.limited = true;
                        ctx.record_issue(&child_path, "depth_limit", None, "maximum depth reached".to_string());
                    } else {
                        walk(ctx, &child_h, child_idx, &child_path, depth + 1);
                    }
                    drop(child_h);
                }
                Err(e) => {
                    ctx.stats.inaccessible_dirs += 1;
                    ctx.push_node(dir_idx, &rec.name, NODE_INACCESSIBLE, 0, rec.last_write, e.raw_os_error());
                    ctx.issue(&child_path, "open_dir", &e);
                }
            }
            continue;
        }

        // Regular file: use the directory record directly; only sparse/compressed files are opened for exact sizes.
        let mut logical = rec.end_of_file;
        let mut allocation = rec.allocation;
        if attrs & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED) != 0 {
            let listed = if rec.file_id == 0 { None } else { Some(rec.file_id) };
            match backend.open_child(h, &rec.name, false, listed) {
                Ok(fh) => {
                    let m = backend.metadata(&fh);
                    match (m.logical_bytes, m.allocation_bytes) {
                        (Some(l), Some(a)) => {
                            logical = l;
                            allocation = a;
                        }
                        _ => {
                            let msg = m.metadata_errors.first().cloned().unwrap_or_else(|| "standard info unavailable".to_string());
                            ctx.record_issue(&child_path, "sparse_metadata", None, msg);
                        }
                    }
                    drop(fh);
                }
                Err(e) => ctx.issue(&child_path, "sparse_open", &e),
            }
        }

        let first = if rec.file_id == 0 { true } else { ctx.seen.insert(rec.file_id) };
        ctx.stats.file_paths = ctx.stats.file_paths.saturating_add(1);
        ctx.stats.path_logical = ctx.stats.path_logical.saturating_add(logical);
        ctx.stats.alloc_path = ctx.stats.alloc_path.saturating_add(allocation);
        let unique_alloc = if first {
            ctx.stats.unique_files = ctx.stats.unique_files.saturating_add(1);
            ctx.stats.unique_logical = ctx.stats.unique_logical.saturating_add(logical);
            ctx.stats.alloc_unique = ctx.stats.alloc_unique.saturating_add(allocation);
            allocation
        } else {
            0
        };

        if ctx.opts.file_node_bytes == 0 || allocation >= ctx.opts.file_node_bytes {
            let idx = ctx.push_node(dir_idx, &rec.name, NODE_FILE, markers, rec.last_write, None);
            let node = &mut ctx.tree.nodes[idx];
            node.own_files = 1;
            node.own_logical = logical;
            node.own_alloc_unique = unique_alloc;
            node.own_alloc_path = allocation;
        } else {
            let node = &mut ctx.tree.nodes[dir_idx];
            node.own_files = node.own_files.saturating_add(1);
            node.own_logical = node.own_logical.saturating_add(logical);
            node.own_alloc_unique = node.own_alloc_unique.saturating_add(unique_alloc);
            node.own_alloc_path = node.own_alloc_path.saturating_add(allocation);
        }
    }
}

/// Scans one local directory (or drive root) read-only. Never returns an error value; failures are reported inside the result.
pub fn fast_scan_root(root: &Path, opts: FastScanOptions, cancel: &AtomicBool, scanned_counter: &AtomicU64) -> FastScanRootResult {
    let start = Instant::now();
    let input_display = root.to_string_lossy().into_owned();
    let mut out = FastScanRootResult {
        root: input_display.clone(),
        volume_serial: None,
        tree: ScanTree::new(input_display.clone()),
        file_paths: 0,
        unique_files: 0,
        path_logical: 0,
        unique_logical: 0,
        alloc_path: 0,
        alloc_unique: 0,
        skipped_reparse: 0,
        inaccessible_dirs: 0,
        error_count: 0,
        error_samples: Vec::new(),
        unaccounted_bytes: None,
        cancelled: false,
        limited: false,
        fatal_error: None,
        elapsed_ms: 0,
    };
    let finish = |mut r: FastScanRootResult, start: Instant| -> FastScanRootResult {
        r.elapsed_ms = start.elapsed().as_millis() as u64;
        r
    };

    if cancel.load(Ordering::Relaxed) {
        out.cancelled = true;
        return finish(out, start);
    }

    let backend = WindowsBackend;
    let (normalized, handle) = match backend.open_root(root) {
        Ok(x) => x,
        Err(e) => {
            let msg = format!("open_root: {e}");
            out.error_count = 1;
            out.error_samples.push(FastScanIssue { path: input_display, stage: "open_root".into(), os_code: e.raw_os_error(), message: e.to_string() });
            out.fatal_error = Some(msg);
            return finish(out, start);
        }
    };
    let display = normalized.to_string_lossy().into_owned();
    out.root = display.clone();
    out.tree = ScanTree::new(display.clone());
    out.volume_serial = backend.volume_serial(&handle).ok();

    let mut ctx = Ctx {
        backend: &backend,
        opts,
        cancel,
        scanned: scanned_counter,
        seen: HashSet::new(),
        tree: ScanTree::new(display.clone()),
        stats: Stats::default(),
        issues: Vec::new(),
        cancelled: false,
        limited: false,
    };
    if cancel.load(Ordering::Relaxed) {
        ctx.cancelled = true;
    } else {
        walk(&mut ctx, &handle, ROOT_NODE, &normalized, 0);
    }
    drop(handle);

    // Drive root: compare volume used bytes with scanned unique allocation.
    let unaccounted = if normalized.parent().is_none() && !ctx.cancelled && !ctx.limited {
        match drives::volume_space(&normalized) {
            Ok((total, free)) => Some(compute_unaccounted(total.saturating_sub(free), ctx.stats.alloc_unique)),
            Err(e) => {
                ctx.issue(&normalized, "volume_space", &e);
                None
            }
        }
    } else {
        None
    };

    out.tree = ctx.tree;
    out.file_paths = ctx.stats.file_paths;
    out.unique_files = ctx.stats.unique_files;
    out.path_logical = ctx.stats.path_logical;
    out.unique_logical = ctx.stats.unique_logical;
    out.alloc_path = ctx.stats.alloc_path;
    out.alloc_unique = ctx.stats.alloc_unique;
    out.skipped_reparse = ctx.stats.skipped_reparse;
    out.inaccessible_dirs = ctx.stats.inaccessible_dirs;
    out.error_count = ctx.stats.error_count;
    out.error_samples = ctx.issues;
    out.cancelled = ctx.cancelled;
    out.limited = ctx.limited;
    out.unaccounted_bytes = unaccounted;
    finish(out, start)
}

struct NormalizedRoot {
    display: String,
    path: PathBuf,
    volume_key: String,
}

fn normalize_root(root: &Path) -> Result<NormalizedRoot, String> {
    let display = local_display_path(root).map_err(|e| format!("invalid root {}: {e}", root.display()))?;
    let drive_letter = &display[..2];
    let volume_key = match drives::volume_serial_for_root(&format!("{drive_letter}\\")) {
        Some(serial) => format!("serial:{serial}"),
        None => format!("letter:{drive_letter}"),
    };
    Ok(NormalizedRoot { path: PathBuf::from(&display), display, volume_key })
}

/// Scans multiple roots concurrently: one thread per physical volume (grouped by volume serial), results in input order.
/// Rejects duplicate roots, nested roots, and the same physical volume reached through different drive mappings (e.g. subst).
/// `progress` receives `(per-root (display, scanned entries), total)` every ~500 ms and once more when all workers finish.
/// Root-level open failures are reported inside the corresponding result (`fatal_error`), not as `Err`.
/// Normalizes and validates root paths: absolute local paths only; rejects duplicate roots, nested roots and
/// the same physical volume reached through different drive mappings (e.g. subst).
fn normalize_roots(roots: &[PathBuf]) -> Result<Vec<NormalizedRoot>, String> {
    let mut normalized: Vec<NormalizedRoot> = Vec::with_capacity(roots.len());
    for root in roots.iter() {
        let cur = normalize_root(root)?;
        for prev in &normalized {
            if prev.display.to_lowercase() == cur.display.to_lowercase() {
                return Err(format!("duplicate root rejected: {} and {}", prev.display, cur.display));
            }
            if is_same_or_nested(&prev.display, &cur.display) || is_same_or_nested(&cur.display, &prev.display) {
                return Err(format!("nested roots rejected: {} and {}", prev.display, cur.display));
            }
            if prev.volume_key == cur.volume_key && prev.display[..2].to_ascii_uppercase() != cur.display[..2].to_ascii_uppercase() {
                return Err(format!(
                    "same physical volume through different drive mappings rejected: {} and {}",
                    prev.display, cur.display
                ));
            }
        }
        normalized.push(cur);
    }
    Ok(normalized)
}

/// Validates and normalizes root paths without scanning (same checks as `fast_scan_roots`).
pub fn validate_roots(roots: &[PathBuf]) -> Result<Vec<String>, String> {
    if roots.is_empty() {
        return Err("至少需要一个根路径".to_string());
    }
    Ok(normalize_roots(roots)?.into_iter().map(|n| n.display).collect())
}

pub fn fast_scan_roots(
    roots: &[PathBuf],
    opts: FastScanOptions,
    cancel: &AtomicBool,
    progress: &(dyn Fn(&[(&str, u64)], u64) + Sync),
) -> Result<Vec<FastScanRootResult>, String> {
    if roots.is_empty() {
        return Ok(Vec::new());
    }
    let normalized = normalize_roots(roots)?;

    // One thread per volume (BTreeMap keeps deterministic group order).
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (pos, n) in normalized.iter().enumerate() {
        groups.entry(n.volume_key.clone()).or_default().push(pos);
    }
    let counters: Vec<AtomicU64> = (0..normalized.len()).map(|_| AtomicU64::new(0)).collect();
    let slots: Mutex<Vec<Option<FastScanRootResult>>> = Mutex::new((0..normalized.len()).map(|_| None).collect());
    let active_workers = AtomicUsize::new(groups.len());

    std::thread::scope(|scope| {
        for positions in groups.values() {
            let normalized_ref = &normalized;
            let counters_ref = &counters;
            let slots_ref = &slots;
            let active_ref = &active_workers;
            scope.spawn(move || {
                for &pos in positions {
                    let n = &normalized_ref[pos];
                    let result = fast_scan_root(&n.path, opts, cancel, &counters_ref[pos]);
                    let mut guard = slots_ref.lock().unwrap_or_else(|e| e.into_inner());
                    guard[pos] = Some(result);
                }
                active_ref.fetch_sub(1, Ordering::Release);
            });
        }
        // Live progress: poll counters every 50 ms, emit a snapshot every 500 ms, and once after all workers finish.
        let normalized_ref = &normalized;
        let counters_ref = &counters;
        let active_ref = &active_workers;
        scope.spawn(move || {
            let mut pairs: Vec<(&str, u64)> = Vec::with_capacity(normalized_ref.len());
            let mut ticks: u32 = 0;
            loop {
                std::thread::sleep(Duration::from_millis(50));
                if active_ref.load(Ordering::Acquire) == 0 {
                    break;
                }
                ticks = ticks.wrapping_add(1);
                if ticks % 10 != 0 {
                    continue;
                }
                pairs.clear();
                let mut total = 0u64;
                for (i, n) in normalized_ref.iter().enumerate() {
                    let c = counters_ref[i].load(Ordering::Relaxed);
                    total = total.saturating_add(c);
                    pairs.push((n.display.as_str(), c));
                }
                progress(&pairs, total);
            }
            pairs.clear();
            let mut total = 0u64;
            for (i, n) in normalized_ref.iter().enumerate() {
                let c = counters_ref[i].load(Ordering::Relaxed);
                total = total.saturating_add(c);
                pairs.push((n.display.as_str(), c));
            }
            progress(&pairs, total);
        });
    });

    let mut collected = slots.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut results = Vec::with_capacity(roots.len());
    for (pos, slot) in collected.iter_mut().enumerate() {
        match slot.take() {
            Some(r) => results.push(r),
            None => return Err(format!("root {} was not scanned", normalized[pos].display)),
        }
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::NODE_REPARSE;

    fn p0_fixture() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("sandbox/P0-fixture/scan")
    }
    fn p1_fixture() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("sandbox/P1-R1-fixture/scan")
    }

    #[test]
    fn p0_fixture_matches_baseline_exactly() {
        let fixture = p0_fixture();
        let opts = FastScanOptions { file_node_bytes: 0, ..FastScanOptions::default() };
        let cancel = AtomicBool::new(false);
        let counter = AtomicU64::new(0);
        let r = fast_scan_root(&fixture, opts, &cancel, &counter);
        assert!(r.fatal_error.is_none(), "fatal: {:?}", r.fatal_error);
        assert_eq!(r.error_count, 0, "errors: {:?}", r.error_samples);
        assert!(!r.cancelled && !r.limited);
        // Six frozen P0 baseline values, byte-for-byte.
        assert_eq!(r.file_paths, 8, "file path count");
        assert_eq!(r.unique_files, 7, "unique file count");
        assert_eq!(r.path_logical, 12_451_855, "path logical bytes");
        assert_eq!(r.unique_logical, 11_403_279, "unique logical bytes");
        assert_eq!(r.alloc_unique, 2_097_168, "unique allocation bytes");
        assert_eq!(r.skipped_reparse, 1, "skipped reparse points");
        // Supporting checks.
        assert_eq!(r.alloc_path, 2_162_704, "path allocation bytes");
        assert_eq!(r.inaccessible_dirs, 0);
        assert!(r.unaccounted_bytes.is_none(), "non-drive root has no unaccounted value");
        assert!(r.volume_serial.is_some());
        assert!(r.error_samples.iter().all(|i| !i.path.contains("sentinel")));

        // Tree: root + 3 files at top + 2 dirs... verify node count and rollup agree with stats.
        // The P0 fixture contains no project marker names.
        assert_eq!(r.tree.nodes[0].markers, 0);
        let junction = r.tree.nodes.iter().find(|n| n.kind == NODE_REPARSE && &*n.name == "junction").expect("reparse node");
        assert!(junction.own_logical == 0 && junction.own_alloc_unique == 0);
        // With file_node_bytes = 0 every file is a node: 8 file nodes.
        let file_nodes = r.tree.nodes.iter().filter(|n| n.kind == NODE_FILE).count();
        assert_eq!(file_nodes, 8);
        // Hard link dedup: normal.bin and hardlink.bin share FILE_ID; first gets alloc_unique, second gets 0.
        let hard: Vec<_> = r.tree.nodes.iter().filter(|n| n.kind == NODE_FILE && matches!(&*n.name, "normal.bin" | "hardlink.bin")).collect();
        assert_eq!(hard.len(), 2);
        assert_eq!(hard.iter().map(|n| n.own_alloc_path).sum::<u64>(), 131_072);
        assert_eq!(hard.iter().map(|n| n.own_alloc_unique).sum::<u64>(), 65_536);
        let totals = r.tree.rollup();
        assert_eq!(totals[0].files, 8);
        assert_eq!(totals[0].dirs, 6, "root + AppMock + cache + ProjectMock + node_modules + src");
        assert_eq!(totals[0].logical, 12_451_855);
        assert_eq!(totals[0].alloc_unique, 2_097_168);
        assert_eq!(totals[0].alloc_path, 2_162_704);
        assert!(counter.load(Ordering::Relaxed) >= 12);
    }

    #[test]
    fn nested_and_duplicate_roots_are_rejected() {
        let scan = p0_fixture();
        let opts = FastScanOptions::default();
        let cancel = AtomicBool::new(false);
        let progress = |_: &[(&str, u64)], _: u64| {};
        let nested = fast_scan_roots(&[scan.clone(), scan.join("AppMock")], opts, &cancel, &progress);
        assert!(nested.is_err(), "nested roots accepted");
        assert!(nested.unwrap_err().contains("nested"));
        let reversed = fast_scan_roots(&[scan.join("AppMock"), scan.clone()], opts, &cancel, &progress);
        assert!(reversed.is_err(), "reversed nested roots accepted");
        let duplicate = fast_scan_roots(&[scan.clone(), scan.clone()], opts, &cancel, &progress);
        assert!(duplicate.is_err(), "duplicate roots accepted");
        assert!(duplicate.unwrap_err().contains("duplicate"));
        let case_duplicate = fast_scan_roots(&[scan.clone(), PathBuf::from(scan.to_string_lossy().to_uppercase())], opts, &cancel, &progress);
        assert!(case_duplicate.is_err(), "case-variant duplicate roots accepted");
    }

    #[test]
    fn unaccounted_difference_and_floor() {
        assert_eq!(compute_unaccounted(1_000, 400), 600);
        assert_eq!(compute_unaccounted(1_000, 1_000), 0);
        assert_eq!(compute_unaccounted(1_000, 2_500), 0, "over-counted scan must floor at zero, not underflow");
        assert_eq!(compute_unaccounted(0, 0), 0);
    }

    #[test]
    fn multi_root_scan_runs_by_volume_and_reports_one_result_per_root() {
        // Two non-nested directories on the same volume share one worker thread and keep input order.
        let a = p0_fixture().join("AppMock");
        let b = p0_fixture().join("ProjectMock");
        let cancel = AtomicBool::new(false);
        let calls = Mutex::new(Vec::<Vec<(String, u64)>>::new());
        let progress = |pairs: &[(&str, u64)], _total: u64| {
            calls.lock().unwrap().push(pairs.iter().map(|(root, count)| (root.to_string(), *count)).collect());
        };
        let results = fast_scan_roots(&[a.clone(), b.clone()], FastScanOptions { file_node_bytes: 0, ..FastScanOptions::default() }, &cancel, &progress)
            .expect("non-nested same-volume roots should scan");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].root.to_lowercase(), crate::windows::local_display_path(&a).unwrap().to_lowercase());
        assert_eq!(results[1].root.to_lowercase(), crate::windows::local_display_path(&b).unwrap().to_lowercase());
        assert_eq!(results[0].file_paths, 2);
        assert_eq!(results[0].path_logical, 524_288 + 131_072);
        assert_eq!(results[1].file_paths, 2);
        assert_eq!(results[1].path_logical, 262_144 + 15);
        // The poller emits at least one final snapshot containing both roots in input order.
        let recorded = calls.lock().unwrap();
        assert!(!recorded.is_empty(), "progress callback never fired");
        let last = recorded.last().unwrap();
        assert_eq!(last.len(), 2);
        assert_eq!(last[0].1, 3, "AppMock entries: cache dir + 2 files");
        assert_eq!(last[1].1, 4, "ProjectMock entries: 2 dirs + 2 files");
    }

    #[test]
    fn small_files_aggregate_into_parent_directory() {
        let fixture = p1_fixture();
        let opts = FastScanOptions { file_node_bytes: 16 * 1024 * 1024, ..FastScanOptions::default() };
        let r = fast_scan_root(&fixture, opts, &AtomicBool::new(false), &AtomicU64::new(0));
        assert!(r.fatal_error.is_none());
        assert_eq!(r.file_paths, 4);
        assert_eq!(r.unique_files, 3);
        assert_eq!(r.skipped_reparse, 1);
        // All files are tiny: no individual NODE_FILE nodes, everything aggregated into directories.
        assert_eq!(r.tree.nodes.iter().filter(|n| n.kind == NODE_FILE).count(), 0);
        let totals = r.tree.rollup();
        assert_eq!(totals[0].files, 4);
        assert_eq!(totals[0].logical, r.path_logical);
        assert_eq!(totals[0].alloc_unique, r.alloc_unique);
        assert_eq!(totals[0].alloc_path, r.alloc_path);
        assert!(totals[0].logical > 0);
    }
}