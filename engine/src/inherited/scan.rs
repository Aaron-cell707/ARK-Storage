// MIT: extracted frozen NcduWin scan.rs; see SOURCE_MAP.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    File,
    Directory,
    Drive,
    Symlink,
    Other,
}

pub(crate) struct RawNode {
    pub(crate) name: String,
    pub(crate) kind: NodeKind,
    pub(crate) size: u64,
    pub(crate) file_count: u32,
    pub(crate) dir_count: u32,
    pub(crate) is_hidden: bool,
    pub(crate) skipped: bool,
    pub(crate) error: Option<String>,
    pub(crate) children: Vec<RawNode>,
}

pub(crate) fn aggregate(node: &mut RawNode) {
    if node.skipped {
        return;
    }
    let mut size = 0u64;
    let mut files = 0u32;
    let mut dirs = 0u32;
    for child in &node.children {
        size += child.size;
        match child.kind {
            NodeKind::Directory | NodeKind::Drive => {
                dirs += 1 + child.dir_count;
                files += child.file_count;
            }
            NodeKind::File => files += 1,
            _ => {}
        }
    }
    node.size = size;
    node.file_count = files;
    node.dir_count = dirs;
}
