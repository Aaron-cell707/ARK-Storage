use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all="snake_case")]
pub enum Kind { File, Directory, Reparse, Unknown }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all="snake_case")]
pub enum Status { Complete, Partial, Cancelled, Failed }
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Identity { pub volume_serial_hex: String, pub file_id_hex: String }
#[derive(Debug, Clone, Serialize)]
pub struct Meta {
    pub kind: Kind,
    pub attributes: Option<u32>,
    pub reparse_tag: Option<u32>,
    pub identity: Option<Identity>,
    pub legacy_id: Option<String>,
    pub logical_bytes: Option<u64>,
    pub allocation_bytes: Option<u64>,
    pub hard_links: Option<u32>,
    pub metadata_errors: Vec<String>,
}
impl Meta {
    pub fn unknown(kind:Kind) -> Self {
        Self{kind,attributes:None,reparse_tag:None,identity:None,legacy_id:None,logical_bytes:None,allocation_bytes:None,hard_links:None,metadata_errors:vec![]}
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub path: String,
    pub path_utf16: Vec<u16>,
    pub parent: Option<usize>,
    #[serde(flatten)] pub metadata: Meta,
    pub skipped: bool,
    pub error: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Issue {pub path:String,pub stage:String,pub kind:String,pub os_code:Option<i32>,pub message:String}
#[derive(Debug, Clone, Default, Serialize)]
pub struct PathTotals {
    pub file_paths:u64,
    pub known_logical_bytes:u128,
    pub known_path_allocation_bytes:u128,
    pub unknown_logical_paths:u64,
    pub unknown_allocation_paths:u64,
    pub unknown_identity_paths:u64,
    pub multi_link_paths:u64,
}
impl PathTotals {
    pub fn add_file(&mut self,m:&Meta) {
        self.file_paths+=1;
        match m.logical_bytes {Some(n)=>self.known_logical_bytes=self.known_logical_bytes.saturating_add(n as u128),None=>self.unknown_logical_paths+=1}
        match m.allocation_bytes {Some(n)=>self.known_path_allocation_bytes=self.known_path_allocation_bytes.saturating_add(n as u128),None=>self.unknown_allocation_paths+=1}
        if m.identity.is_none(){self.unknown_identity_paths+=1}
        if m.hard_links.is_some_and(|n|n>1){self.multi_link_paths+=1}
    }
    pub fn merge(&mut self,o:&Self){
        self.file_paths+=o.file_paths;
        self.known_logical_bytes=self.known_logical_bytes.saturating_add(o.known_logical_bytes);
        self.known_path_allocation_bytes=self.known_path_allocation_bytes.saturating_add(o.known_path_allocation_bytes);
        self.unknown_logical_paths+=o.unknown_logical_paths; self.unknown_allocation_paths+=o.unknown_allocation_paths;
        self.unknown_identity_paths+=o.unknown_identity_paths; self.multi_link_paths+=o.multi_link_paths;
    }
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct UniqueTotals {
    pub known_unique_files:u64,
    pub known_unique_logical_bytes:u128,
    pub known_unique_allocation_bytes:u128,
    pub unknown_identity_paths:u64,
    pub unknown_unique_logical_files:u64,
    pub unknown_unique_allocation_files:u64,
    pub inconsistent_identity_count:u64,
}
#[derive(Debug, Clone, Serialize)]
pub struct DirectoryRank {pub path:String,pub path_totals:PathTotals}
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version:u32,pub backend:String,pub status:Status,pub root:String,
    pub elapsed_ms:u64,pub entries:Vec<Entry>,pub errors:Vec<Issue>,
    pub skipped_reparse:u64,pub unknown_kind_paths:u64,pub paths:PathTotals,pub unique:UniqueTotals,
    pub directories:Vec<DirectoryRank>,pub file_types:BTreeMap<String,PathTotals>,
    pub complete_coverage:bool,pub notes:Vec<String>
}