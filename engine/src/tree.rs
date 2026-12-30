// Compact directory tree and subtree aggregation for fast read-only scans.
use serde::Serialize;
use std::{ffi::OsStr, path::Path};

pub const NODE_DIR: u8 = 0;
pub const NODE_FILE: u8 = 1;
pub const NODE_REPARSE: u8 = 2;
pub const NODE_INACCESSIBLE: u8 = 3;

pub const MARKER_GIT: u32 = 1 << 0;
pub const MARKER_PACKAGE_JSON: u32 = 1 << 1;
pub const MARKER_CARGO_TOML: u32 = 1 << 2;
pub const MARKER_PYPROJECT_TOML: u32 = 1 << 3;
pub const MARKER_REQUIREMENTS_TXT: u32 = 1 << 4;
pub const MARKER_SETUP_PY: u32 = 1 << 5;
pub const MARKER_SLN: u32 = 1 << 6;
pub const MARKER_CSPROJ: u32 = 1 << 7;
pub const MARKER_POM_XML: u32 = 1 << 8;
pub const MARKER_BUILD_GRADLE: u32 = 1 << 9;
pub const MARKER_BUILD_GRADLE_KTS: u32 = 1 << 10;
pub const MARKER_GO_MOD: u32 = 1 << 11;
pub const MARKER_CMAKE_LISTS: u32 = 1 << 12;
pub const MARKER_ENVIRONMENT_YML: u32 = 1 << 13;
pub const MARKER_RPROJ: u32 = 1 << 14;
pub const MARKER_SNAKEFILE: u32 = 1 << 15;
pub const MARKER_NEXTFLOW_CONFIG: u32 = 1 << 16;
pub const MARKER_PYVENV_CFG: u32 = 1 << 17;
pub const MARKER_APPMANIFEST_ACF: u32 = 1 << 18;

/// Case-insensitive (Unicode `.to_lowercase()`) project/environment marker bits for one entry name.
pub fn markers_for_name(name: &OsStr) -> u32 {
    let lower = name.to_string_lossy().to_lowercase();
    let mut bits = 0u32;
    match lower.as_str() {
        ".git" => bits |= MARKER_GIT,
        "package.json" => bits |= MARKER_PACKAGE_JSON,
        "cargo.toml" => bits |= MARKER_CARGO_TOML,
        "pyproject.toml" => bits |= MARKER_PYPROJECT_TOML,
        "requirements.txt" => bits |= MARKER_REQUIREMENTS_TXT,
        "setup.py" => bits |= MARKER_SETUP_PY,
        "pom.xml" => bits |= MARKER_POM_XML,
        "build.gradle" => bits |= MARKER_BUILD_GRADLE,
        "build.gradle.kts" => bits |= MARKER_BUILD_GRADLE_KTS,
        "go.mod" => bits |= MARKER_GO_MOD,
        "cmakelists.txt" => bits |= MARKER_CMAKE_LISTS,
        "environment.yml" => bits |= MARKER_ENVIRONMENT_YML,
        "snakefile" => bits |= MARKER_SNAKEFILE,
        "nextflow.config" => bits |= MARKER_NEXTFLOW_CONFIG,
        "pyvenv.cfg" => bits |= MARKER_PYVENV_CFG,
        _ => {}
    }
    if lower.len() > 4 && lower.ends_with(".sln") {
        bits |= MARKER_SLN;
    }
    if lower.len() > 7 && lower.ends_with(".csproj") {
        bits |= MARKER_CSPROJ;
    }
    if lower.len() > 6 && lower.ends_with(".rproj") {
        bits |= MARKER_RPROJ;
    }
    if lower.starts_with("appmanifest_") && lower.len() > "appmanifest_".len() + 4 && lower.ends_with(".acf") {
        bits |= MARKER_APPMANIFEST_ACF;
    }
    bits
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Node {
    pub name: Box<str>,
    /// Parent node index; `u32::MAX` marks the root node.
    pub parent: u32,
    pub kind: u8,
    pub markers: u32,
    pub own_files: u32,
    pub own_logical: u64,
    pub own_alloc_unique: u64,
    pub own_alloc_path: u64,
    pub last_write: i64,
    pub os_code: Option<i32>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct NodeTotals {
    pub files: u64,
    pub dirs: u64,
    pub logical: u64,
    pub alloc_unique: u64,
    pub alloc_path: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanTree {
    pub root_path: String,
    /// DFS preorder: every child index is greater than its parent index.
    pub nodes: Vec<Node>,
}

impl ScanTree {
    /// Creates a tree with the root directory node at index 0.
    pub fn new(root_path: impl Into<String>) -> Self {
        let root_path = root_path.into();
        let root = Node {
            name: root_path.clone().into_boxed_str(),
            parent: u32::MAX,
            kind: NODE_DIR,
            markers: 0,
            own_files: 0,
            own_logical: 0,
            own_alloc_unique: 0,
            own_alloc_path: 0,
            last_write: 0,
            os_code: None,
        };
        Self { root_path, nodes: vec![root] }
    }

    pub fn push(&mut self, node: Node) -> usize {
        let idx = self.nodes.len();
        self.nodes.push(node);
        idx
    }

    /// Full display path rebuilt from the parent chain. Returns an empty string for an invalid index.
    pub fn full_path(&self, idx: usize) -> String {
        let Some(start) = self.nodes.get(idx) else { return String::new() };
        if start.parent == u32::MAX {
            return self.root_path.clone();
        }
        let mut parts: Vec<&str> = vec![&start.name];
        let mut cur = start.parent;
        loop {
            if cur == u32::MAX {
                break;
            }
            let Some(n) = self.nodes.get(cur as usize) else { return String::new() };
            if n.parent == u32::MAX {
                // The root node's name is the root path itself, not a child component.
                break;
            }
            parts.push(&n.name);
            cur = n.parent;
        }
        let mut s = self.root_path.clone();
        for part in parts.iter().rev() {
            if !s.ends_with('\\') {
                s.push('\\');
            }
            s.push_str(part);
        }
        s
    }

    /// Half-open node index range `[start, end)` of the preorder subtree rooted at `idx`.
    /// Because children always follow their parent contiguously (DFS preorder), the subtree ends at the first
    /// later node whose parent index is smaller than `idx`. Returns `None` for an out-of-range index.
    pub fn subtree_range(&self, idx: usize) -> Option<(usize, usize)> {
        if idx >= self.nodes.len() {
            return None;
        }
        let mut end = idx + 1;
        while end < self.nodes.len() {
            let p = self.nodes[end].parent;
            if p == u32::MAX || (p as usize) < idx {
                break;
            }
            end += 1;
        }
        Some((idx, end))
    }

    /// Exact subtree totals for `idx` (own increments summed over the contiguous preorder range).
    /// Equivalent to `rollup()[idx]`, without scanning unrelated parts of the tree.
    pub fn subtree_totals(&self, idx: usize) -> Option<NodeTotals> {
        let (start, end) = self.subtree_range(idx)?;
        let mut t = NodeTotals::default();
        for n in &self.nodes[start..end] {
            t.files = t.files.saturating_add(n.own_files as u64);
            if n.kind == NODE_DIR {
                t.dirs = t.dirs.saturating_add(1);
            }
            t.logical = t.logical.saturating_add(n.own_logical);
            t.alloc_unique = t.alloc_unique.saturating_add(n.own_alloc_unique);
            t.alloc_path = t.alloc_path.saturating_add(n.own_alloc_path);
        }
        Some(t)
    }

    /// Direct child node indices of `idx`, in preorder order.
    pub fn children_of(&self, idx: usize) -> Vec<usize> {
        if idx >= self.nodes.len() {
            return Vec::new();
        }
        let Some((_, end)) = self.subtree_range(idx) else { return Vec::new() };
        let mut out = Vec::new();
        for j in (idx + 1)..end {
            if self.nodes[j].parent == idx as u32 {
                out.push(j);
            }
        }
        out
    }

    /// Finds a direct child of `parent` by name (ASCII case-insensitive, matching NTFS display lookup).
    pub fn find_child_named(&self, parent: usize, name: &str) -> Option<usize> {
        self.children_of(parent).into_iter().find(|&j| self.nodes[j].name.eq_ignore_ascii_case(name))
    }

    /// Replaces the subtree rooted at `idx` with `replacement` (a `ScanTree` whose node 0 is the directory itself).
    /// The existing node's name and parent link are preserved; every other field of node `idx` (kind, markers,
    /// own aggregates, last_write, os_code) comes from the replacement root. Trailing nodes keep their order and
    /// have parent links re-based when they pointed past the replaced range. Returns the node-count delta.
    /// All validation happens before any mutation, so an `Err` leaves the tree untouched.
    pub fn replace_subtree(&mut self, idx: usize, mut replacement: ScanTree) -> Result<isize, String> {
        if idx >= self.nodes.len() {
            return Err(format!("替换失败：节点索引 {idx} 超出范围（共 {} 个节点）", self.nodes.len()));
        }
        if replacement.nodes.is_empty() || replacement.nodes[0].parent != u32::MAX {
            return Err("替换失败：替换树必须以位于索引 0 的根节点开始".to_string());
        }
        let Some((_, end)) = self.subtree_range(idx) else {
            return Err(format!("替换失败：节点索引 {idx} 无效"));
        };
        let old_len = end - idx;
        let new_len = replacement.nodes.len();
        for j in 1..new_len {
            let p = replacement.nodes[j].parent;
            if p == u32::MAX || p as usize >= j {
                return Err(format!("替换失败：替换树第 {j} 个节点破坏了前序父索引约束"));
            }
            replacement.nodes[j].parent = (idx + p as usize) as u32;
        }
        let existing = &self.nodes[idx];
        replacement.nodes[0].name = existing.name.clone();
        replacement.nodes[0].parent = existing.parent;
        let delta = new_len as isize - old_len as isize;
        for node in self.nodes[end..].iter_mut() {
            let p = node.parent;
            if p != u32::MAX && p as usize >= end {
                node.parent = ((p as isize) + delta) as u32;
            }
        }
        self.nodes.splice(idx..end, replacement.nodes);
        Ok(delta)
    }

    /// Removes the subtree rooted at `idx` (that node and all descendants). The root node (index 0) cannot be
    /// removed; callers that must clear a whole tree rebuild `ScanTree::new(root_path)` instead. Trailing nodes
    /// have parent links re-based. Returns the number of removed nodes. An `Err` leaves the tree untouched.
    pub fn remove_subtree(&mut self, idx: usize) -> Result<usize, String> {
        if idx == 0 {
            return Err("删除失败：不能删除根节点（索引 0）".to_string());
        }
        if idx >= self.nodes.len() {
            return Err(format!("删除失败：节点索引 {idx} 超出范围（共 {} 个节点）", self.nodes.len()));
        }
        let Some((_, end)) = self.subtree_range(idx) else {
            return Err(format!("删除失败：节点索引 {idx} 无效"));
        };
        let removed = end - idx;
        let delta = -(removed as isize);
        for node in self.nodes[end..].iter_mut() {
            let p = node.parent;
            if p != u32::MAX && p as usize >= end {
                node.parent = ((p as isize) + delta) as u32;
            }
        }
        self.nodes.drain(idx..end);
        Ok(removed)
    }

    /// One reverse pass computing subtree totals for every node. Rank 0 is the whole tree.
    pub fn rollup(&self) -> Vec<NodeTotals> {
        let mut totals: Vec<NodeTotals> = self
            .nodes
            .iter()
            .map(|n| NodeTotals {
                files: n.own_files as u64,
                dirs: if n.kind == NODE_DIR { 1 } else { 0 },
                logical: n.own_logical,
                alloc_unique: n.own_alloc_unique,
                alloc_path: n.own_alloc_path,
            })
            .collect();
        for i in (0..self.nodes.len()).rev() {
            let p = self.nodes[i].parent;
            if p != u32::MAX && (p as usize) < totals.len() {
                let child = totals[i];
                let parent = &mut totals[p as usize];
                parent.files = parent.files.saturating_add(child.files);
                parent.dirs = parent.dirs.saturating_add(child.dirs);
                parent.logical = parent.logical.saturating_add(child.logical);
                parent.alloc_unique = parent.alloc_unique.saturating_add(child.alloc_unique);
                parent.alloc_path = parent.alloc_path.saturating_add(child.alloc_path);
            }
        }
        totals
    }
}

/// Convenience: returns true when `path` equals `ancestor` or lies beneath it (case-insensitive, display paths).
pub fn is_same_or_nested(ancestor: &str, path: &str) -> bool {
    let a = ancestor.trim_end_matches('\\').to_lowercase();
    let p = path.trim_end_matches('\\').to_lowercase();
    if p == a {
        return true;
    }
    let Some(rest) = p.strip_prefix(&a) else { return false };
    rest.starts_with('\\')
}

/// Kept for callers that only have a `Path`.
pub fn is_same_or_nested_path(ancestor: &str, path: &Path) -> bool {
    is_same_or_nested(ancestor, &path.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, parent: u32, kind: u8, own_files: u32, own_logical: u64, own_unique: u64, own_path: u64) -> Node {
        Node {
            name: name.into(),
            parent,
            kind,
            markers: 0,
            own_files,
            own_logical,
            own_alloc_unique: own_unique,
            own_alloc_path: own_path,
            last_write: 0,
            os_code: None,
        }
    }

    #[test]
    fn preorder_tree_full_path_and_rollup() {
        let mut t = ScanTree::new(r"C:\data");
        let a = t.push(node("alpha", 0, NODE_DIR, 1, 10, 10, 10));
        let f1 = t.push(node("one.bin", a as u32, NODE_FILE, 1, 100, 100, 100));
        let b = t.push(node("beta", a as u32, NODE_DIR, 0, 0, 0, 0));
        let f2 = t.push(node("two.bin", b as u32, NODE_FILE, 1, 200, 0, 200)); // hard link duplicate path
        let f3 = t.push(node("big.bin", 0, NODE_FILE, 1, 4096, 4096, 4096));
        let _reparse = t.push(node("junction", 0, NODE_REPARSE, 0, 0, 0, 0));
        let _denied = t.push(node("secret", 0, NODE_INACCESSIBLE, 0, 0, 0, 0));
        // Preorder invariant: child index > parent index.
        for (i, n) in t.nodes.iter().enumerate() {
            assert!(n.parent == u32::MAX || (n.parent as usize) < i, "node {i} breaks preorder");
        }
        assert_eq!(t.full_path(0), r"C:\data");
        assert_eq!(t.full_path(a), r"C:\data\alpha");
        assert_eq!(t.full_path(f1), r"C:\data\alpha\one.bin");
        assert_eq!(t.full_path(f2), r"C:\data\alpha\beta\two.bin");
        assert_eq!(t.full_path(f3), r"C:\data\big.bin");
        assert_eq!(t.full_path(999), "");
        let r = t.rollup();
        // Root subtree: dirs alpha+beta+root = 3, files = 4 (one, two, big + alpha's aggregated small file).
        assert_eq!(r[0], NodeTotals { files: 4, dirs: 3, logical: 10 + 100 + 200 + 4096, alloc_unique: 10 + 100 + 4096, alloc_path: 10 + 100 + 200 + 4096 });
        assert_eq!(r[a], NodeTotals { files: 3, dirs: 2, logical: 310, alloc_unique: 110, alloc_path: 310 });
        assert_eq!(r[b], NodeTotals { files: 1, dirs: 1, logical: 200, alloc_unique: 0, alloc_path: 200 });
        assert_eq!(r[f2], NodeTotals { files: 1, dirs: 0, logical: 200, alloc_unique: 0, alloc_path: 200 });
        // Reparse (index 6) and inaccessible (index 7) nodes contribute nothing.
        assert_eq!(r[6], NodeTotals::default());
        assert_eq!(r[7], NodeTotals::default());
    }

    #[test]
    fn full_path_trims_trailing_separator_on_drive_root() {
        let mut t = ScanTree::new(r"D:\");
        let d = t.push(node("Users", 0, NODE_DIR, 0, 0, 0, 0));
        let f = t.push(node("a.txt", d as u32, NODE_FILE, 1, 5, 5, 8));
        assert_eq!(t.full_path(0), r"D:\");
        assert_eq!(t.full_path(d), r"D:\Users");
        assert_eq!(t.full_path(f), r"D:\Users\a.txt");
    }

    #[test]
    fn project_markers_are_case_insensitive_and_support_wildcards() {
        assert_eq!(markers_for_name(OsStr::new(".GIT")), MARKER_GIT);
        assert_eq!(markers_for_name(OsStr::new("Cargo.Toml")), MARKER_CARGO_TOML);
        assert_eq!(markers_for_name(OsStr::new("PACKAGE.JSON")), MARKER_PACKAGE_JSON);
        assert_eq!(markers_for_name(OsStr::new("App.sln")), MARKER_SLN);
        assert_eq!(markers_for_name(OsStr::new("APP.SLN")).count_ones(), 1);
        assert_eq!(markers_for_name(OsStr::new("MyProj.CsProj")), MARKER_CSPROJ);
        assert_eq!(markers_for_name(OsStr::new("analysis.Rproj")), MARKER_RPROJ);
        assert_eq!(markers_for_name(OsStr::new("appmanifest_730.acf")), MARKER_APPMANIFEST_ACF);
        assert_eq!(markers_for_name(OsStr::new("APPMANIFEST_123456.ACF")).count_ones(), 1);
        assert_eq!(markers_for_name(OsStr::new("build.gradle.kts")), MARKER_BUILD_GRADLE_KTS);
        assert_eq!(markers_for_name(OsStr::new("build.gradle")).count_ones(), 1);
        assert_eq!(markers_for_name(OsStr::new("CMakeLists.txt")), MARKER_CMAKE_LISTS);
        assert_eq!(markers_for_name(OsStr::new("Snakefile")), MARKER_SNAKEFILE);
        assert_eq!(markers_for_name(OsStr::new("nextflow.config")), MARKER_NEXTFLOW_CONFIG);
        assert_eq!(markers_for_name(OsStr::new("pyvenv.cfg")), MARKER_PYVENV_CFG);
        assert_eq!(markers_for_name(OsStr::new("environment.yml")), MARKER_ENVIRONMENT_YML);
        assert_eq!(markers_for_name(OsStr::new("go.mod")), MARKER_GO_MOD);
        assert_eq!(markers_for_name(OsStr::new("pom.xml")), MARKER_POM_XML);
        assert_eq!(markers_for_name(OsStr::new("requirements.txt")), MARKER_REQUIREMENTS_TXT);
        assert_eq!(markers_for_name(OsStr::new("setup.py")), MARKER_SETUP_PY);
        assert_eq!(markers_for_name(OsStr::new("pyproject.toml")), MARKER_PYPROJECT_TOML);
        // Non-markers and degenerate names.
        assert_eq!(markers_for_name(OsStr::new("readme.md")), 0);
        assert_eq!(markers_for_name(OsStr::new(".sln")), 0);
        assert_eq!(markers_for_name(OsStr::new("appmanifest_.acf")), 0);
    }

    fn named_file(t: &mut ScanTree, name: &str, parent: u32, logical: u64, unique: u64, path: u64) -> usize {
        t.push(node(name, parent, NODE_FILE, 1, logical, unique, path))
    }

    /// T002: subtree splice / removal must keep rollup totals of the root and all ancestors exact,
    /// and child lookups must resolve to the shifted nodes after later indices move.
    #[test]
    fn subtree_splice_and_removal_propagate_ancestor_totals_exactly() {
        // C:\data
        //   a\                (idx 1)
        //     a1\             (idx 2; aggregates 2 small files)
        //       deep.bin      (idx 3)
        //     big.bin         (idx 4)
        //   b\                (idx 5; aggregates 1 small file)
        //   c.bin             (idx 6; root-level file)
        //   junction          (idx 7; reparse contributes zero)
        let mut t = ScanTree::new(r"C:\data");
        t.nodes[0].own_files = 1;
        t.nodes[0].own_logical = 10;
        t.nodes[0].own_alloc_unique = 10;
        t.nodes[0].own_alloc_path = 10;
        let a = t.push(node("a", 0, NODE_DIR, 0, 0, 0, 0));
        let a1 = t.push(node("a1", a as u32, NODE_DIR, 2, 300, 200, 300));
        let _deep = named_file(&mut t, "deep.bin", a1 as u32, 50, 50, 50);
        let _big = named_file(&mut t, "big.bin", a as u32, 600, 600, 600);
        let b = t.push(node("b", 0, NODE_DIR, 1, 700, 600, 700));
        let c = named_file(&mut t, "c.bin", 0, 5000, 5000, 5000);
        let _junction = t.push(node("junction", 0, NODE_REPARSE, 0, 0, 0, 0));

        // Initial invariants: subtree_totals agrees with rollup() for every node.
        let rollup = t.rollup();
        for i in 0..t.nodes.len() {
            assert_eq!(t.subtree_totals(i), Some(rollup[i]), "initial subtree totals mismatch at {i}");
        }
        assert_eq!(t.subtree_range(a), Some((1, 5)));
        assert_eq!(t.children_of(0), vec![a, b, c, 7]);
        assert_eq!(t.find_child_named(0, "A"), Some(a));
        assert_eq!(t.find_child_named(0, "missing"), None);
        let old_sub_a = t.subtree_totals(a).unwrap();
        assert_eq!(old_sub_a, NodeTotals { files: 4, dirs: 2, logical: 950, alloc_unique: 850, alloc_path: 950 });

        // Replacement scan for "a": changed own totals, one new file node and one nested subdir.
        //   a\
        //     fresh.bin      (file)
        //     nested\        (dir)
        //       leaf.bin     (file)
        let mut repl = ScanTree::new(r"C:\data\a");
        repl.nodes[0].markers = MARKER_GIT | MARKER_CARGO_TOML;
        repl.nodes[0].own_files = 1;
        repl.nodes[0].own_logical = 70;
        repl.nodes[0].own_alloc_unique = 70;
        repl.nodes[0].own_alloc_path = 70;
        let _fresh = named_file(&mut repl, "fresh.bin", 0, 111, 111, 111);
        let nested = repl.push(node("nested", 0, NODE_DIR, 0, 0, 0, 0));
        let _leaf = named_file(&mut repl, "leaf.bin", nested as u32, 222, 222, 222);
        assert_eq!(repl.rollup()[0], NodeTotals { files: 3, dirs: 2, logical: 403, alloc_unique: 403, alloc_path: 403 });

        let delta = t.replace_subtree(a, repl).expect("replace subtree");
        // Old subtree "a" had 4 nodes (a, a1, deep.bin, big.bin); replacement has 4 nodes (a, fresh, nested, leaf).
        assert_eq!(delta, 0);
        let b2 = b;
        let c2 = c;
        let j2 = 7;
        assert_eq!(t.nodes.len(), 8);
        // Replaced node keeps name/parent, adopts replacement root data (markers + own aggregates).
        assert_eq!(&*t.nodes[a].name, "a");
        assert_eq!(t.nodes[a].parent, 0);
        assert_eq!(t.nodes[a].kind, NODE_DIR);
        assert_eq!(t.nodes[a].markers, MARKER_GIT | MARKER_CARGO_TOML);
        assert_eq!(t.nodes[a].own_logical, 70);
        // Children lookup uses the shifted indices and still resolves paths through the parent chain.
        assert_eq!(t.children_of(0), vec![a, b2, c2, j2]);
        assert_eq!(t.find_child_named(0, "B"), Some(b2));
        assert_eq!(t.find_child_named(0, "a"), Some(a));
        let sub_names: Vec<String> = t.children_of(a).iter().map(|&i| t.nodes[i].name.to_string()).collect();
        assert_eq!(sub_names, vec!["fresh.bin".to_string(), "nested".to_string()]);
        let fresh_idx = t.find_child_named(a, "FRESH.BIN").expect("fresh child after splice");
        assert_eq!(t.full_path(fresh_idx), r"C:\data\a\fresh.bin");
        let nested_idx = t.find_child_named(a, "nested").expect("nested child");
        let leaf_idx = t.find_child_named(nested_idx, "leaf.bin").expect("leaf child");
        assert_eq!(t.full_path(leaf_idx), r"C:\data\a\nested\leaf.bin");
        assert_eq!(t.full_path(b2), r"C:\data\b");
        assert_eq!(t.full_path(c2), r"C:\data\c.bin");
        assert_eq!(fresh_idx + 1, nested_idx, "preorder: fresh.bin immediately before nested");
        assert_eq!(leaf_idx, nested_idx + 1, "preorder: leaf.bin is nested's only child");
        assert_eq!(_fresh, 1);
        assert_eq!(_leaf, 3);
        // Ancestor totals propagate exactly: root = root own + new a subtree + b + c + junction(0).
        let new_sub_a = t.subtree_totals(a).unwrap();
        assert_eq!(new_sub_a, NodeTotals { files: 3, dirs: 2, logical: 403, alloc_unique: 403, alloc_path: 403 });
        let rollup2 = t.rollup();
        assert_eq!(rollup2[a], new_sub_a);
        assert_eq!(rollup2[b2], NodeTotals { files: 1, dirs: 1, logical: 700, alloc_unique: 600, alloc_path: 700 });
        assert_eq!(
            rollup2[0],
            NodeTotals {
                files: 1 + new_sub_a.files + 1 + 1,
                dirs: 1 + new_sub_a.dirs + 1,
                logical: 10 + new_sub_a.logical + 700 + 5000,
                alloc_unique: 10 + new_sub_a.alloc_unique + 600 + 5000,
                alloc_path: 10 + new_sub_a.alloc_path + 700 + 5000,
            }
        );
        for i in 0..t.nodes.len() {
            assert_eq!(t.subtree_totals(i), Some(rollup2[i]), "post-splice subtree totals mismatch at {i}");
        }
        assert_eq!(t.subtree_range(b2), Some((b2, b2 + 1)));

        // Removal: delete subdir "b" -> its node disappears, trailing nodes shift left, totals subtract exactly.
        let removed = t.remove_subtree(b2).expect("remove b");
        assert_eq!(removed, 1);
        let c3 = c2 - 1;
        let j3 = j2 - 1;
        assert_eq!(t.nodes.len(), 7);
        let root_children: Vec<String> = t.children_of(0).iter().map(|&i| t.nodes[i].name.to_string()).collect();
        assert_eq!(root_children, vec!["a".to_string(), "c.bin".to_string(), "junction".to_string()]);
        assert_eq!(t.find_child_named(0, "b"), None);
        assert_eq!(t.find_child_named(0, "c.bin"), Some(c3));
        assert_eq!(t.full_path(c3), r"C:\data\c.bin");
        let rollup3 = t.rollup();
        assert_eq!(
            rollup3[0],
            NodeTotals {
                files: 1 + new_sub_a.files + 1,
                dirs: 1 + new_sub_a.dirs,
                logical: 10 + new_sub_a.logical + 5000,
                alloc_unique: 10 + new_sub_a.alloc_unique + 5000,
                alloc_path: 10 + new_sub_a.alloc_path + 5000,
            }
        );
        for i in 0..t.nodes.len() {
            assert_eq!(t.subtree_totals(i), Some(rollup3[i]), "post-removal subtree totals mismatch at {i}");
        }
        assert_eq!(t.subtree_range(j3).map(|(s, e)| e - s), Some(1));

        // Removal of the whole "a" subtree (idx 1) leaves root own + c.bin + junction only (4 nodes removed).
        let removed_a = t.remove_subtree(a).expect("remove a");
        assert_eq!(removed_a, 4, "subtree a = a + fresh.bin + nested + leaf.bin");
        // Guard rails: root and out-of-range indices are rejected without mutating the tree.
        let snapshot_len = t.nodes.len();
        assert!(t.remove_subtree(0).is_err());
        assert!(t.remove_subtree(999).is_err());
        assert!(t.replace_subtree(999, ScanTree::new(r"C:\x")).is_err());
        assert_eq!(t.nodes.len(), snapshot_len);
        assert_eq!(
            t.rollup()[0],
            NodeTotals { files: 1 + 1, dirs: 1, logical: 10 + 5000, alloc_unique: 10 + 5000, alloc_path: 10 + 5000 }
        );
    }

    #[test]
    fn nesting_helper() {
        assert!(is_same_or_nested(r"E:\", r"E:\Users"));
        assert!(is_same_or_nested(r"D:\Projects", r"D:\Projects"));
        assert!(is_same_or_nested(r"D:\Projects", r"d:\projects\App"));
        assert!(!is_same_or_nested(r"D:\Projects", r"D:\Projects-App"));
        assert!(!is_same_or_nested(r"D:\Projects\sub", r"D:\Projects"));
    }
}