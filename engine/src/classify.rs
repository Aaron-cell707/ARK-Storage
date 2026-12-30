// Offline classification of a scanned tree: single preorder pass, inheritance + rule matching + project heuristics.
use crate::rules::{expand_owner, Action, CompiledRule, OwnerType, Part, Risk};
use crate::tree::*;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClassInfo {
    pub owner_type: OwnerType,
    pub owner: String,
    pub part: Part,
    pub risk: Risk,
    pub action: Action,
    pub reason: Option<String>,
    pub group: Option<String>,
}

/// Result of classifying one tree. `classes` is a deduplicated table; `node_class[i]` indexes into it.
#[derive(Debug, Clone)]
pub struct Classification {
    pub classes: Vec<ClassInfo>,
    pub node_class: Vec<u32>,
}

fn intern(map: &mut HashMap<ClassInfo, u32>, classes: &mut Vec<ClassInfo>, ci: ClassInfo) -> u32 {
    if let Some(&id) = map.get(&ci) {
        return id;
    }
    let id = classes.len() as u32;
    map.insert(ci.clone(), id);
    classes.push(ci);
    id
}

fn full_path_of(root_path: &str, segments: &[String]) -> String {
    let mut s = String::from(root_path);
    for seg in segments {
        if !s.ends_with('\\') {
            s.push('\\');
        }
        s.push_str(seg);
    }
    s
}

fn is_build_low_dir(name: &str) -> bool {
    matches!(name, "__pycache__" | ".next" | ".gradle" | ".pytest_cache")
}
fn is_build_review_dir(name: &str) -> bool {
    matches!(name, "build" | "dist" | "bin" | "obj")
}

fn is_generic_project_name(name_lower: &str) -> bool {
    matches!(name_lower, "app" | "src" | "dist" | "build" | "extracted" | "pypkg" | "app.asar.unpacked")
}

/// True for pure version-like directory names: starts with an ASCII digit and consists only of digits,
/// '.', '-', and the alpha tokens `rc` / `v` / `alpha` / `beta` (e.g. `0.2.1-rc.2`, `1.0.0-beta.2`, `2024`).
fn is_version_like_name(name_lower: &str) -> bool {
    let mut chars = name_lower.chars();
    let Some(first) = chars.next() else { return false };
    if !first.is_ascii_digit() {
        return false;
    }
    let mut alpha_run = String::new();
    let valid_run = |run: &str| run.is_empty() || matches!(run, "rc" | "v" | "alpha" | "beta");
    for c in chars {
        if c.is_ascii_digit() || c == '.' || c == '-' {
            if !valid_run(&alpha_run) {
                return false;
            }
            alpha_run.clear();
        } else if c.is_ascii_lowercase() {
            alpha_run.push(c);
        } else {
            return false;
        }
    }
    valid_run(&alpha_run)
}

/// Classifies every node of `tree` (preorder: parent index < child index).
/// - Unmatched nodes inherit their parent's class (subtree inheritance).
/// - A protected parent makes protection sticky unless a rule sets `override_protected`.
/// - Top-level unmatched nodes become `unknown` with owner = their full path (never suggested for cleanup).
pub fn classify_tree(tree: &ScanTree, rules: &[CompiledRule]) -> Classification {
    let n = tree.nodes.len();
    let mut classes: Vec<ClassInfo> = Vec::new();
    let mut map: HashMap<ClassInfo, u32> = HashMap::new();
    let mut node_class: Vec<u32> = Vec::with_capacity(n);

    // Split the scanned root path into the drive segment and the directory components beneath the drive,
    // so rule matching sees full paths even when the scan root is a subdirectory (e.g. D:\Docker, E:\DownLoad).
    let root_segs: Vec<String> = tree.root_path.split(['\\', '/']).filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
    let drive_orig: String = root_segs.first().cloned().unwrap_or_else(|| "?:".to_string());
    let drive_lower = drive_orig.to_lowercase();
    let root_rest_orig: Vec<String> = root_segs.iter().skip(1).cloned().collect();
    let root_rest_lower: Vec<String> = root_rest_orig.iter().map(|s| s.to_lowercase()).collect();

    // The root itself is matched against rules using its full path; unmatched roots keep the Unknown default.
    let mut root_chosen: Option<ClassInfo> = None;
    if n > 0 {
        let mut lrefs: Vec<&str> = Vec::with_capacity(root_rest_lower.len() + 1);
        lrefs.push(drive_lower.as_str());
        lrefs.extend(root_rest_lower.iter().map(|s| s.as_str()));
        let mut orefs: Vec<&str> = Vec::with_capacity(root_rest_orig.len() + 1);
        orefs.push(drive_orig.as_str());
        orefs.extend(root_rest_orig.iter().map(|s| s.as_str()));
        for rule in rules {
            if let Some(caps) = rule.matches(&lrefs, &orefs) {
                if !rule.markers_ok(tree.nodes[0].markers, 0) {
                    continue;
                }
                root_chosen = Some(ClassInfo {
                    owner_type: rule.owner_type,
                    owner: expand_owner(&rule.owner, &caps),
                    part: rule.part,
                    risk: rule.risk,
                    action: rule.action,
                    reason: rule.reason.clone(),
                    group: rule.group.clone(),
                });
                break;
            }
        }
    }
    let root_ci = root_chosen.unwrap_or_else(|| ClassInfo {
        owner_type: OwnerType::Unknown,
        owner: tree.root_path.clone(),
        part: Part::Other,
        risk: Risk::Review,
        action: Action::None,
        reason: Some("未识别内容，本软件不提供清理建议".to_string()),
        group: None,
    });
    let root_id = intern(&mut map, &mut classes, root_ci);
    node_class.push(root_id);

    // Stack of node indices currently on the DFS path, plus original/lowercase segment names
    // (seeded with the root directory components below the drive, excluding the root node itself).
    let mut node_stack: Vec<usize> = vec![0];
    let mut orig: Vec<String> = root_rest_orig;
    let mut lower: Vec<String> = root_rest_lower;

    for i in 1..n {
        let node = &tree.nodes[i];
        let p = node.parent as usize;
        debug_assert!(p < i, "tree must be in DFS preorder");
        while node_stack.last().copied() != Some(p) {
            if node_stack.len() <= 1 {
                break;
            }
            node_stack.pop();
            orig.pop();
            lower.pop();
        }
        node_stack.push(i);
        orig.push(node.name.to_string());
        lower.push(node.name.to_lowercase());

        let mut lrefs: Vec<&str> = Vec::with_capacity(lower.len() + 1);
        lrefs.push(drive_lower.as_str());
        lrefs.extend(lower.iter().map(|s| s.as_str()));
        let mut orefs: Vec<&str> = Vec::with_capacity(orig.len() + 1);
        orefs.push(drive_orig.as_str());
        orefs.extend(orig.iter().map(|s| s.as_str()));
        let name_lower: &str = lower.last().map(|s| s.as_str()).unwrap_or("");
        let parent_id = node_class[p];
        let inherited = classes[parent_id as usize].clone();
        let parent_protected = inherited.risk == Risk::Protected;
        let parent_markers = tree.nodes[p].markers;

        let mut chosen: Option<ClassInfo> = None;
        // Descendants of an already-deletable build dir (node_modules / target / .venv / caches) simply inherit
        // its class: never re-trigger build/dist/bin/obj review rules or extension fallbacks inside them.
        let force_inherit = inherited.part == Part::Build && inherited.action == Action::DeleteDir;

        if !force_inherit {
        // 1+2: find the first matching rule in (priority, index) order.
        for rule in rules {
            if let Some(caps) = rule.matches(&lrefs, &orefs) {
                if !rule.markers_ok(node.markers, parent_markers) {
                    continue;
                }
                if parent_protected && !rule.override_protected {
                    // Sticky protection: a normal rule can never reclassify a protected subtree.
                    chosen = None;
                    break;
                }
                chosen = Some(ClassInfo {
                    owner_type: rule.owner_type,
                    owner: expand_owner(&rule.owner, &caps),
                    part: rule.part,
                    risk: rule.risk,
                    action: rule.action,
                    reason: rule.reason.clone(),
                    group: rule.group.clone(),
                });
                break;
            }
        }

        if chosen.is_none() && !parent_protected {
            // 4: project-internal process files (parent class is project).
            if inherited.owner_type == OwnerType::Project && node.kind == NODE_DIR {
                if name_lower == "node_modules" {
                    chosen = Some(ClassInfo {
                        owner_type: OwnerType::Project,
                        owner: inherited.owner.clone(),
                        part: Part::Build,
                        risk: Risk::Low,
                        action: Action::DeleteDir,
                        reason: Some("Node.js 依赖目录，可通过 npm/pnpm install 重建".to_string()),
                        group: inherited.group.clone(),
                    });
                } else if name_lower == "target" && (parent_markers & MARKER_CARGO_TOML) != 0 {
                    chosen = Some(ClassInfo {
                        owner_type: OwnerType::Project,
                        owner: inherited.owner.clone(),
                        part: Part::Build,
                        risk: Risk::Low,
                        action: Action::DeleteDir,
                        reason: Some("Rust 编译产物，可通过 cargo build 重建".to_string()),
                        group: inherited.group.clone(),
                    });
                } else if (name_lower == ".venv" || name_lower == "venv") && (node.markers & MARKER_PYVENV_CFG) != 0 {
                    chosen = Some(ClassInfo {
                        owner_type: OwnerType::Project,
                        owner: inherited.owner.clone(),
                        part: Part::Build,
                        risk: Risk::Low,
                        action: Action::DeleteDir,
                        reason: Some("Python 虚拟环境，可按依赖文件重建".to_string()),
                        group: inherited.group.clone(),
                    });
                } else if is_build_low_dir(name_lower) {
                    chosen = Some(ClassInfo {
                        owner_type: OwnerType::Project,
                        owner: inherited.owner.clone(),
                        part: Part::Build,
                        risk: Risk::Low,
                        action: Action::DeleteDir,
                        reason: Some("项目过程/构建缓存目录，可自动重建".to_string()),
                        group: inherited.group.clone(),
                    });
                } else if is_build_review_dir(name_lower) {
                    chosen = Some(ClassInfo {
                        owner_type: OwnerType::Project,
                        owner: inherited.owner.clone(),
                        part: Part::Build,
                        risk: Risk::Review,
                        action: Action::ReviewManually,
                        reason: Some("项目构建输出目录，请人工确认后再决定是否保留".to_string()),
                        group: inherited.group.clone(),
                    });
                }
            }

            // 3: automatic project detection for directories carrying project marker files.
            if chosen.is_none() && node.kind == NODE_DIR {
                let forbidden = matches!(inherited.owner_type, OwnerType::System | OwnerType::Software | OwnerType::Game | OwnerType::Ark | OwnerType::Project);
                let in_excluded_path = lrefs.iter().any(|s| matches!(*s, "node_modules" | "site-packages" | ".cargo" | "envs"));
                let markers = node.markers & !(MARKER_PYVENV_CFG | MARKER_APPMANIFEST_ACF);
                if markers != 0 && !forbidden && !in_excluded_path {
                    let generic = is_generic_project_name(name_lower) || is_version_like_name(name_lower);
                    let owner = if generic && p != 0 {
                        format!("{} / {}", tree.nodes[p].name, node.name)
                    } else {
                        node.name.to_string()
                    };
                    chosen = Some(ClassInfo {
                        owner_type: OwnerType::Project,
                        owner,
                        part: Part::Other,
                        risk: Risk::Review,
                        action: Action::None,
                        reason: Some("检测到项目标记文件，识别为开发项目目录".to_string()),
                        group: None,
                    });
                }
            }

            // 5: extension fallbacks for files whose inherited class is unknown or user_files.
            if chosen.is_none() && node.kind == NODE_FILE && matches!(inherited.owner_type, OwnerType::Unknown | OwnerType::UserFiles) {
                if name_lower.ends_with(".safetensors") || name_lower.ends_with(".gguf") || name_lower.ends_with(".ckpt") || name_lower.ends_with(".pth") || name_lower.ends_with(".onnx") {
                    chosen = Some(ClassInfo {
                        owner_type: OwnerType::AiModel,
                        owner: "AI 模型权重文件".to_string(),
                        part: Part::Model,
                        risk: Risk::Review,
                        action: Action::ReviewManually,
                        reason: Some("模型权重文件，体积较大且可重新获取，请人工确认".to_string()),
                        group: None,
                    });
                } else if inherited.part == Part::Download && [".iso", ".exe", ".msi", ".zip", ".7z", ".rar"].iter().any(|ext| name_lower.ends_with(ext)) {
                    chosen = Some(ClassInfo {
                        owner_type: inherited.owner_type,
                        owner: inherited.owner.clone(),
                        part: Part::Download,
                        risk: Risk::Review,
                        action: Action::ReviewManually,
                        reason: Some("下载目录中的安装包或压缩包，建议人工核对后清理".to_string()),
                        group: inherited.group.clone(),
                    });
                } else if name_lower.ends_with(".vhdx") {
                    chosen = Some(ClassInfo {
                        owner_type: OwnerType::Software,
                        owner: "虚拟磁盘镜像 (VHDX)".to_string(),
                        part: Part::Data,
                        risk: Risk::Review,
                        action: Action::ReviewManually,
                        reason: Some("虚拟磁盘镜像（WSL/Docker/虚拟机），请通过对应管理工具压缩或删除".to_string()),
                        group: None,
                    });
                }
            }

            // 6: unmatched fallback / inheritance.
            if chosen.is_none() {
                if p == 0 && inherited.owner_type == OwnerType::Unknown && inherited.owner == tree.root_path {
                    // Top-level unmatched entry: owner is the full path of that entry itself.
                    chosen = Some(ClassInfo {
                        owner_type: OwnerType::Unknown,
                        owner: full_path_of(&tree.root_path, &orig),
                        part: Part::Other,
                        risk: Risk::Review,
                        action: Action::None,
                        reason: Some("未识别内容，本软件不提供清理建议".to_string()),
                        group: None,
                    });
                } else {
                    chosen = Some(inherited.clone());
                }
            }
        }
        }

        let ci = chosen.unwrap_or(inherited);
        let id = intern(&mut map, &mut classes, ci);
        node_class.push(id);
    }

    Classification { classes, node_class }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{combine_with_registry, load_rule_set};
    use std::sync::atomic::{AtomicBool, AtomicU64};

    fn fixture_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("sandbox/MA-fixture")
    }

    struct NodeSpec {
        name: &'static str,
        parent: u32,
        kind: u8,
        markers: u32,
        files: u32,
        logical: u64,
        alloc: u64,
    }

    fn build(specs: &[NodeSpec], root: &str) -> ScanTree {
        let mut t = ScanTree::new(root);
        for s in specs {
            t.push(Node {
                name: s.name.into(),
                parent: s.parent,
                kind: s.kind,
                markers: s.markers,
                own_files: s.files,
                own_logical: s.logical,
                own_alloc_unique: s.alloc,
                own_alloc_path: s.alloc,
                last_write: 0,
                os_code: None,
            });
        }
        t
    }

    fn rules() -> Vec<CompiledRule> {
        let set = load_rule_set(None).expect("builtin rules");
        combine_with_registry(&set, &[]).0
    }

    fn dir(name: &'static str, parent: u32) -> NodeSpec {
        NodeSpec { name, parent, kind: NODE_DIR, markers: 0, files: 0, logical: 0, alloc: 0 }
    }

    /// Propagates marker bits from direct child names to parents the same way the scanner does.
    fn apply_markers(tree: &mut ScanTree) {
        fn walk(tree: &mut ScanTree, idx: usize) {
            let children: Vec<usize> = (0..tree.nodes.len()).filter(|&j| tree.nodes[j].parent == idx as u32).collect();
            let mut bits = 0u32;
            for c in children {
                bits |= markers_for_name(std::ffi::OsStr::new(&*tree.nodes[c].name));
                walk(tree, c);
            }
            tree.nodes[idx].markers |= bits;
        }
        walk(tree, 0);
    }

    #[test]
    fn tree_classification_is_inherited_sticky_and_deduped() {
        // Synthetic tree mirroring MA-fixture shape. Index = spec position + 1 (root is 0).
        let specs = vec![
            dir("proj-node", 0),                                                                       // 1
            NodeSpec { name: "package.json", parent: 1, kind: NODE_FILE, markers: 0, files: 1, logical: 50, alloc: 64 }, // 2
            dir("node_modules", 1),                                                                    // 3
            dir("x", 3),                                                                               // 4
            NodeSpec { name: "a.js", parent: 4, kind: NODE_FILE, markers: 0, files: 1, logical: 100, alloc: 128 },      // 5
            dir("node_modules", 4),                                                                    // 6
            dir("y", 6),                                                                               // 7
            NodeSpec { name: "b.js", parent: 7, kind: NODE_FILE, markers: 0, files: 1, logical: 200, alloc: 256 },      // 8
            dir("proj-rust", 0),                                                                       // 9
            NodeSpec { name: "Cargo.toml", parent: 9, kind: NODE_FILE, markers: 0, files: 1, logical: 30, alloc: 64 },  // 10
            dir("target", 9),                                                                          // 11
            dir("debug", 11),                                                                          // 12
            NodeSpec { name: "a.bin", parent: 12, kind: NODE_FILE, markers: 0, files: 1, logical: 1000, alloc: 4096 },  // 13
            dir("fake-target", 0),                                                                     // 14
            dir("target", 14),                                                                         // 15
            NodeSpec { name: "a.bin", parent: 15, kind: NODE_FILE, markers: 0, files: 1, logical: 1000, alloc: 4096 },  // 16
            dir("lib", 0),                                                                             // 17
            dir("steamapps", 17),                                                                      // 18
            dir("common", 18),                                                                         // 19
            dir("GameX", 19),                                                                          // 20
            NodeSpec { name: "g.bin", parent: 20, kind: NODE_FILE, markers: 0, files: 1, logical: 5000, alloc: 8192 },  // 21
            dir("venvproj", 0),                                                                        // 22
            NodeSpec { name: "pyproject.toml", parent: 22, kind: NODE_FILE, markers: 0, files: 1, logical: 20, alloc: 64 }, // 23
            dir(".venv", 22),                                                                          // 24
            NodeSpec { name: "pyvenv.cfg", parent: 24, kind: NODE_FILE, markers: 0, files: 1, logical: 10, alloc: 64 },   // 25
            NodeSpec { name: "lib.bin", parent: 24, kind: NODE_FILE, markers: 0, files: 1, logical: 500, alloc: 512 },   // 26
            dir("models", 0),                                                                          // 27
            NodeSpec { name: "m.gguf", parent: 27, kind: NODE_FILE, markers: 0, files: 1, logical: 9000, alloc: 8192 },  // 28
            dir("Windows", 0),                                                                         // 29
            dir("System32", 29),                                                                       // 30
            NodeSpec { name: "kernel.dll", parent: 30, kind: NODE_FILE, markers: 0, files: 1, logical: 100, alloc: 4096 }, // 31
            dir("node_modules", 0),                                                                    // 32 (stray top-level)
        ];
        let mut tree = build(&specs, r"D:\");
        // Marker bits are computed from the entry names like the real scanner does.
        fn walk_marks(tree: &mut ScanTree, idx: usize) {
            let children: Vec<usize> = (0..tree.nodes.len()).filter(|&j| tree.nodes[j].parent == idx as u32).collect();
            let mut bits = 0u32;
            for c in children {
                bits |= markers_for_name(std::ffi::OsStr::new(&*tree.nodes[c].name));
                walk_marks(tree, c);
            }
            tree.nodes[idx].markers |= bits;
        }
        walk_marks(&mut tree, 0);

        let c = classify_tree(&tree, &rules());
        let cls = |i: usize| -> &ClassInfo { &c.classes[c.node_class[i] as usize] };

        // proj-node detected as project from package.json; package.json file inherits project.
        assert_eq!(cls(1).owner_type, OwnerType::Project);
        assert_eq!(cls(1).owner, "proj-node");
        assert_eq!(cls(2).owner_type, OwnerType::Project);
        // node_modules -> build/low/delete_dir owner=project name, inherited by x and nested node_modules.
        assert_eq!(cls(3).part, Part::Build);
        assert_eq!(cls(3).risk, Risk::Low);
        assert_eq!(cls(3).action, Action::DeleteDir);
        assert_eq!(cls(3).owner, "proj-node");
        assert_eq!(c.node_class[3], c.node_class[4]);
        assert_eq!(c.node_class[3], c.node_class[7], "nested node_modules shares the same class as outer");
        assert_eq!(c.node_class[3], c.node_class[8]);
        assert_eq!(cls(5).risk, Risk::Low);
        // proj-rust\target with Cargo.toml in parent is build; fake-target\target is NOT build.
        assert_eq!(cls(11).part, Part::Build);
        assert_eq!(cls(11).action, Action::DeleteDir);
        assert_eq!(cls(11).reason.as_deref(), Some("Rust 编译产物，可通过 cargo build 重建"));
        assert_eq!(cls(15).owner_type, OwnerType::Unknown, "target without Cargo.toml must not be build");
        assert_eq!(cls(15).part, Part::Other);
        assert_eq!(cls(15).action, Action::None);
        // Steam game.
        assert_eq!(cls(20).owner_type, OwnerType::Game);
        assert_eq!(cls(20).owner, "GameX");
        assert_eq!(cls(20).risk, Risk::High);
        assert_eq!(cls(20).action, Action::Uninstall);
        assert_eq!(c.node_class[20], c.node_class[21], "children inherit the game class");
        // Python venv.
        assert_eq!(cls(24).part, Part::Build);
        assert_eq!(cls(24).action, Action::DeleteDir);
        assert_eq!(cls(24).reason.as_deref(), Some("Python 虚拟环境，可按依赖文件重建"));
        // Model file fallback.
        assert_eq!(cls(28).owner_type, OwnerType::AiModel);
        assert_eq!(cls(28).part, Part::Model);
        assert_eq!(cls(28).action, Action::ReviewManually);
        // Protected Windows subtree is sticky.
        assert_eq!(cls(30).risk, Risk::Protected);
        assert_eq!(cls(31).risk, Risk::Protected);
        assert_eq!(cls(31).owner, "Windows 系统");
        // A stray second node_modules (index 32) at top level is not project-related.
        assert_eq!(cls(32).owner_type, OwnerType::Unknown);
    }

    #[test]
    fn ma_fixture_tree_classifies_expected_owners() {
        let fixture = fixture_root();
        if !fixture.is_dir() {
            eprintln!("MA-fixture not generated yet; skipping classification check");
            return;
        }
        let cancel = AtomicBool::new(false);
        let counter = AtomicU64::new(0);
        let r = crate::fastscan::fast_scan_root(&fixture, crate::fastscan::FastScanOptions { file_node_bytes: 0, ..Default::default() }, &cancel, &counter);
        assert!(r.fatal_error.is_none());
        let c = classify_tree(&r.tree, &rules());
        let mut by_path: HashMap<String, ClassInfo> = HashMap::new();
        let root_lower = r.tree.root_path.to_lowercase();
        for i in 1..r.tree.nodes.len() {
            let fp = r.tree.full_path(i).to_lowercase();
            let rel = fp.strip_prefix(&root_lower).unwrap_or(&fp).trim_start_matches('\\').to_string();
            by_path.insert(rel, c.classes[c.node_class[i] as usize].clone());
        }
        let get = |rel: &str| by_path.get(&rel.to_lowercase()).unwrap_or_else(|| panic!("missing node {rel}; have {:?}", by_path.keys().collect::<Vec<_>>()));
        let nm = get(r"proj-node\node_modules");
        assert_eq!((nm.owner.as_str(), nm.part, nm.risk, nm.action), ("proj-node", Part::Build, Risk::Low, Action::DeleteDir));
        let inner = get(r"proj-node\node_modules\x\node_modules");
        assert_eq!(inner.part, Part::Build);
        assert_ne!(inner.action, Action::None);
        let tgt = get(r"proj-rust\target");
        assert_eq!((tgt.part, tgt.risk, tgt.action), (Part::Build, Risk::Low, Action::DeleteDir));
        let fake = get(r"fake-target\target");
        assert_eq!(fake.owner_type, OwnerType::Unknown);
        assert_eq!(fake.action, Action::None);
        let game = get(r"lib\steamapps\common\GameX");
        assert_eq!((game.owner_type, game.risk, game.action), (OwnerType::Game, Risk::High, Action::Uninstall));
        assert_eq!(game.owner, "GameX");
        let venv = get(r"venvproj\.venv");
        assert_eq!((venv.part, venv.risk, venv.action), (Part::Build, Risk::Low, Action::DeleteDir));
        let model = get(r"models\m.gguf");
        assert_eq!((model.owner_type, model.part, model.risk, model.action), (OwnerType::AiModel, Part::Model, Risk::Review, Action::ReviewManually));
    }

    #[test]
    fn docker_wsl_and_vhdx_rules_classify_expected() {
        // D:\Docker\ext4.vhdx, D:\Docker\wsl\data\..., D:\WSL\Ubuntu, D:\_WSL-Backup and a standalone disk.vhdx.
        let specs = vec![
            dir("Docker", 0),                                                                                  // 1
            NodeSpec { name: "ext4.vhdx", parent: 1, kind: NODE_FILE, markers: 0, files: 1, logical: 4096, alloc: 4096 }, // 2
            dir("wsl", 1),                                                                                     // 3
            dir("data", 3),                                                                                    // 4
            NodeSpec { name: "ext4.vhdx", parent: 4, kind: NODE_FILE, markers: 0, files: 1, logical: 4096, alloc: 4096 }, // 5
            dir("vm", 0),                                                                                      // 6
            NodeSpec { name: "disk.vhdx", parent: 6, kind: NODE_FILE, markers: 0, files: 1, logical: 2048, alloc: 4096 }, // 7
            dir("_WSL-Backup", 0),                                                                             // 8
            dir("WSL", 0),                                                                                     // 9
            dir("Ubuntu", 9),                                                                                  // 10
        ];
        let tree = build(&specs, r"D:\");
        let c = classify_tree(&tree, &rules());
        let cls = |i: usize| -> &ClassInfo { &c.classes[c.node_class[i] as usize] };
        assert_eq!((cls(1).owner_type, cls(1).owner.as_str(), cls(1).part, cls(1).risk, cls(1).action), (OwnerType::Software, "Docker", Part::Data, Risk::Review, Action::ReviewManually));
        assert_eq!(cls(1).group.as_deref(), Some("Docker"));
        assert_eq!(cls(2).owner, "Docker", "ext4.vhdx under D:\\Docker inherits Docker classification");
        assert_eq!(cls(2).part, Part::Data);
        assert_eq!((cls(3).owner_type, cls(3).owner.as_str(), cls(3).part, cls(3).risk, cls(3).action), (OwnerType::Software, "Docker", Part::Data, Risk::Review, Action::ReviewManually));
        assert_eq!(cls(3).group.as_deref(), Some("Docker"));
        // D:\Docker\wsl\data\... must stay Docker even though a WSL-shaped rule also matches it (Docker rules precede WSL rules).
        assert_eq!(cls(4).owner, "Docker");
        assert_eq!(cls(5).owner, "Docker");
        assert_eq!(cls(5).part, Part::Data);
        assert_eq!(cls(5).group.as_deref(), Some("Docker"));
        // Standalone .vhdx outside Docker/WSL: dedicated fallback classification instead of Unknown.
        assert_eq!((cls(7).owner_type, cls(7).owner.as_str(), cls(7).part, cls(7).risk, cls(7).action), (OwnerType::Software, "虚拟磁盘镜像 (VHDX)", Part::Data, Risk::Review, Action::ReviewManually));
        // WSL distribution / backup directories.
        assert_eq!(cls(8).owner, "WSL 虚拟环境");
        assert_eq!(cls(8).group.as_deref(), Some("WSL"));
        assert_eq!(cls(10).owner, "WSL 虚拟环境");
        assert_eq!(cls(10).group.as_deref(), Some("WSL"));
    }

    #[test]
    fn generic_and_version_like_project_names_combine_with_parent() {
        let pkg = |parent: u32| NodeSpec { name: "package.json", parent, kind: NODE_FILE, markers: 0, files: 1, logical: 10, alloc: 64 };
        let specs = vec![
            dir("vendor", 0), // 1
            dir("app", 1),    // 2 generic project name under a non-root parent
            pkg(2),           // 3
            dir("release", 0), // 4
            dir("2.0.0-beta.1", 4), // 5 version-like project name under a non-root parent
            pkg(5),           // 6
            dir("MyProject", 0), // 7 normal project name
            pkg(7),           // 8
            dir("dist", 0),   // 9 generic name directly under the drive root
            pkg(9),           // 10
        ];
        let mut tree = build(&specs, r"D:\");
        apply_markers(&mut tree);
        let c = classify_tree(&tree, &rules());
        let cls = |i: usize| -> &ClassInfo { &c.classes[c.node_class[i] as usize] };
        assert_eq!((cls(2).owner_type, cls(2).owner.as_str()), (OwnerType::Project, "vendor / app"));
        assert_eq!((cls(5).owner_type, cls(5).owner.as_str()), (OwnerType::Project, "release / 2.0.0-beta.1"));
        assert_eq!(cls(7).owner, "MyProject");
        assert_eq!((cls(9).owner_type, cls(9).owner.as_str()), (OwnerType::Project, "dist"), "top-level generic dir keeps its own name");
        assert!(is_generic_project_name("dist") && is_generic_project_name("app.asar.unpacked"));
        assert!(is_version_like_name("1.0.0") && is_version_like_name("0.2.1-rc.2") && is_version_like_name("1.0.0-beta.2"));
        assert!(!is_version_like_name("app") && !is_version_like_name("v1.0") && !is_version_like_name("project-2"));
    }

    #[test]
    fn build_outputs_inside_project_dependencies_stay_inherited() {
        // node_modules\pkg\dist must inherit the node_modules DeleteDir class and never re-trigger a review "dist" classification.
        let specs = vec![
            dir("proj", 0), // 1
            NodeSpec { name: "package.json", parent: 1, kind: NODE_FILE, markers: 0, files: 1, logical: 10, alloc: 64 }, // 2
            dir("node_modules", 1), // 3
            dir("pkg", 3),          // 4
            dir("dist", 4),         // 5
            NodeSpec { name: "index.js", parent: 5, kind: NODE_FILE, markers: 0, files: 1, logical: 100, alloc: 128 }, // 6
            dir("build", 4),        // 7
        ];
        let mut tree = build(&specs, r"D:\");
        apply_markers(&mut tree);
        let c = classify_tree(&tree, &rules());
        let cls = |i: usize| -> &ClassInfo { &c.classes[c.node_class[i] as usize] };
        assert_eq!((cls(3).part, cls(3).risk, cls(3).action, cls(3).owner.as_str()), (Part::Build, Risk::Low, Action::DeleteDir, "proj"));
        assert_eq!(c.node_class[3], c.node_class[5], "dist inside node_modules inherits node_modules class");
        assert_eq!((cls(5).part, cls(5).risk, cls(5).action), (Part::Build, Risk::Low, Action::DeleteDir));
        assert_ne!(cls(5).action, Action::ReviewManually, "no review action inside node_modules");
        assert_eq!(c.node_class[3], c.node_class[7], "build inside node_modules inherits node_modules class");
        assert_eq!(c.node_class[3], c.node_class[6], "files inherit too");
    }

    #[test]
    fn subroot_scan_root_matches_rules_by_full_path() {
        // Scanning D:\Docker directly: the root node itself (and WSL-looking children inside it) must classify as Docker.
        let tree = build(&[dir("wsl", 0), dir("disk", 1)], r"D:\Docker");
        let c = classify_tree(&tree, &rules());
        let cls = |i: usize| -> &ClassInfo { &c.classes[c.node_class[i] as usize] };
        assert_eq!((cls(0).owner_type, cls(0).owner.as_str(), cls(0).part, cls(0).risk, cls(0).action), (OwnerType::Software, "Docker", Part::Data, Risk::Review, Action::ReviewManually));
        assert_eq!(cls(0).group.as_deref(), Some("Docker"));
        assert_eq!(cls(1).owner, "Docker");
        assert_eq!(cls(2).owner, "Docker");
        // Scanning E:\DownLoad directly: root is 自定义下载目录 (user_files/download/review/review_manually).
        let tree2 = build(&[], r"E:\DownLoad");
        let c2 = classify_tree(&tree2, &rules());
        let r = &c2.classes[c2.node_class[0] as usize];
        assert_eq!((r.owner_type, r.owner.as_str(), r.part, r.risk, r.action), (OwnerType::UserFiles, "自定义下载目录", Part::Download, Risk::Review, Action::ReviewManually));
        // Scanning a whole drive root keeps the Unknown default for the root node.
        let tree3 = build(&[], r"D:\");
        let c3 = classify_tree(&tree3, &rules());
        assert_eq!(c3.classes[c3.node_class[0] as usize].owner_type, OwnerType::Unknown);
    }
}