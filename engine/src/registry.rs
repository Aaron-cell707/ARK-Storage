// Read-only installed-software detection from Uninstall registry keys (KEY_READ only, no writes).
use crate::rules::{expand_env_vars_lenient, Action, OwnerType, Part, Risk, RuleDef};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, path::Path, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS},
    System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ,
        REG_SZ, REG_VALUE_TYPE,
    },
};

/// (root hive, subkey, source label)
const UNINSTALL_KEYS: [(HKEY, &str, &str); 3] = [
    (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM"),
    (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM\\WOW6432Node"),
    (HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU"),
];

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Read-only key open that keeps "missing" separate from "unreadable" (e.g. access denied).
fn open_subkey_status(parent: HKEY, name: &str) -> Result<Option<Key>, u32> {
    let w = wide(name);
    let mut h: HKEY = ptr::null_mut();
    let r = unsafe { RegOpenKeyExW(parent, w.as_ptr(), 0, KEY_READ, &mut h) };
    if r == ERROR_SUCCESS && !h.is_null() {
        Ok(Some(Key(h)))
    } else if r == ERROR_FILE_NOT_FOUND || r == ERROR_PATH_NOT_FOUND {
        Ok(None)
    } else {
        Err(r)
    }
}

fn open_subkey(parent: HKEY, name: &str) -> Option<Key> {
    open_subkey_status(parent, name).ok().flatten()
}

fn enum_subkeys(key: &Key) -> Vec<String> {
    let mut names = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut buf = [0u16; 256];
        let mut len: u32 = (buf.len() - 1) as u32;
        let r = unsafe {
            RegEnumKeyExW(key.0, index, buf.as_mut_ptr(), &mut len, ptr::null(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut())
        };
        if r == ERROR_NO_MORE_ITEMS || r != ERROR_SUCCESS {
            break;
        }
        names.push(String::from_utf16_lossy(&buf[..len as usize]));
        index += 1;
        if index > 100_000 {
            break;
        }
    }
    names
}

/// Same read-only enumeration as `enum_subkeys`, but reports a failure so callers can mark results incomplete.
fn enum_subkeys_checked(key: &Key) -> Result<Vec<String>, u32> {
    let mut names = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut buf = [0u16; 256];
        let mut len: u32 = (buf.len() - 1) as u32;
        let r = unsafe {
            RegEnumKeyExW(key.0, index, buf.as_mut_ptr(), &mut len, ptr::null(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut())
        };
        if r == ERROR_NO_MORE_ITEMS {
            return Ok(names);
        }
        if r != ERROR_SUCCESS {
            return Err(r);
        }
        names.push(String::from_utf16_lossy(&buf[..len as usize]));
        index += 1;
        if index > 100_000 {
            return Err(u32::MAX);
        }
    }
}

fn query_raw(h: HKEY, name: &str) -> Option<(Vec<u8>, REG_VALUE_TYPE)> {
    let w = wide(name);
    let mut ty: REG_VALUE_TYPE = 0;
    let mut size: u32 = 0;
    let r = unsafe { RegQueryValueExW(h, w.as_ptr(), ptr::null(), &mut ty, ptr::null_mut(), &mut size) };
    if r != ERROR_SUCCESS || size == 0 || size > 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; size as usize + 2];
    let mut sz = size;
    let r = unsafe { RegQueryValueExW(h, w.as_ptr(), ptr::null(), &mut ty, buf.as_mut_ptr(), &mut sz) };
    if r != ERROR_SUCCESS {
        return None;
    }
    buf.truncate(sz as usize);
    Some((buf, ty))
}

fn query_string(h: HKEY, name: &str) -> Option<String> {
    let (buf, ty) = query_raw(h, name)?;
    if ty != REG_SZ && ty != REG_EXPAND_SZ {
        return None;
    }
    if buf.len() % 2 != 0 {
        return None;
    }
    let chars: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let end = chars.iter().position(|&c| c == 0).unwrap_or(chars.len());
    Some(String::from_utf16_lossy(&chars[..end]))
}

fn query_dword(h: HKEY, name: &str) -> Option<u32> {
    let (buf, ty) = query_raw(h, name)?;
    if ty != REG_DWORD || buf.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
}

/// HKCU WSL distribution registration key (values read with KEY_READ only, never written).
pub const LXSS_REGISTRY_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Lxss";

/// Result of the read-only HKCU Lxss probe.
/// - `Available`: the key was enumerated completely; `registrations` is the full list (may be empty).
/// - `Absent`: the key does not exist (no WSL registration for this user).
/// - `Unreadable`: the key exists but at least part of it could not be read; `registrations` may be partial.
/// - `Unknown`: injected / not probed (tests, callers that did not read the registry).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WslRegistryStatus {
    Available,
    Absent,
    Unreadable,
    Unknown,
}

/// One WSL distribution registration (read-only; `base_path` is the raw BasePath value).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WslRegistration {
    pub distro: String,
    pub base_path: String,
}

/// Injectable snapshot of HKCU Lxss registrations. Tests build this directly instead of calling the registry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WslRegistrySnapshot {
    pub status: WslRegistryStatus,
    #[serde(default)]
    pub registrations: Vec<WslRegistration>,
}

impl WslRegistrySnapshot {
    pub fn unknown() -> Self {
        Self { status: WslRegistryStatus::Unknown, registrations: Vec::new() }
    }
}

/// Read-only enumeration of HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss subkeys.
/// Reuses the same KEY_READ helpers as the Uninstall scan; never writes and never panics.
pub fn read_wsl_registrations() -> WslRegistrySnapshot {
    read_wsl_registrations_from(HKEY_CURRENT_USER, LXSS_REGISTRY_SUBKEY)
}

fn read_wsl_registrations_from(root: HKEY, subkey: &str) -> WslRegistrySnapshot {
    let parent = match open_subkey_status(root, subkey) {
        Ok(Some(k)) => k,
        Ok(None) => return WslRegistrySnapshot { status: WslRegistryStatus::Absent, registrations: Vec::new() },
        Err(_) => return WslRegistrySnapshot { status: WslRegistryStatus::Unreadable, registrations: Vec::new() },
    };
    let names = match enum_subkeys_checked(&parent) {
        Ok(n) => n,
        Err(_) => return WslRegistrySnapshot { status: WslRegistryStatus::Unreadable, registrations: Vec::new() },
    };
    let mut registrations = Vec::new();
    let mut incomplete = false;
    for name in names {
        let Some(k) = open_subkey(parent.0, &name) else {
            incomplete = true;
            continue;
        };
        let Some(raw_base) = query_string(k.0, "BasePath") else {
            incomplete = true;
            continue;
        };
        let base_path = raw_base.trim().trim_matches('"').trim().to_string();
        if base_path.is_empty() {
            incomplete = true;
            continue;
        }
        let distro = query_string(k.0, "DistributionName")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| name.clone());
        registrations.push(WslRegistration { distro, base_path });
    }
    WslRegistrySnapshot { status: if incomplete { WslRegistryStatus::Unreadable } else { WslRegistryStatus::Available }, registrations }
}

/// Lowercase Windows path components for component-boundary comparisons.
/// Accepts both `/` and `\`, trims surrounding whitespace/quotes and trailing separators, strips extended
/// prefixes (`\\?\`, `\\.\`, `\??\`, `\\?\UNC\`), and rejects relative paths, wildcards and `.`/`..` segments.
pub fn windows_path_components(raw: &str) -> Option<Vec<String>> {
    let mut s = raw.trim().trim_matches('"').trim().to_string();
    if s.is_empty() {
        return None;
    }
    s = s.replace('/', "\\");
    let lower_prefix = s.to_ascii_lowercase();
    if lower_prefix.starts_with(r"\\?\unc\") {
        s = format!(r"\\{}", &s[8..]);
    } else if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") || s.starts_with(r"\??\") {
        s = s[4..].to_string();
    }
    if s.contains('*') || s.contains('?') {
        return None;
    }
    if s.starts_with(r"\\") {
        let parts: Vec<String> = s[2..].split('\\').filter(|p| !p.is_empty()).map(|p| p.to_lowercase()).collect();
        if parts.len() < 2 || parts.iter().any(|p| p == "." || p == "..") {
            return None;
        }
        let mut out = Vec::with_capacity(parts.len() + 1);
        out.push(r"\\".to_string());
        out.extend(parts);
        return Some(out);
    }
    let parts: Vec<&str> = s.split('\\').filter(|p| !p.is_empty()).collect();
    let first = *parts.first()?;
    let fb = first.as_bytes();
    if fb.len() != 2 || !fb[0].is_ascii_alphabetic() || fb[1] != b':' {
        return None;
    }
    let mut out = Vec::with_capacity(parts.len());
    out.push(first.to_ascii_lowercase());
    for p in &parts[1..] {
        if *p == "." || *p == ".." {
            return None;
        }
        // Windows ignores trailing spaces/dots in path components (e.g. "Ubuntu." == "Ubuntu").
        let normalized = p.trim_end_matches([' ', '.']).to_lowercase();
        if normalized.is_empty() {
            return None;
        }
        out.push(normalized);
    }
    Some(out)
}

/// True when `child` is equal to `base` or lies beneath it on a Windows component boundary.
pub fn windows_path_within_or_equal(child: &str, base: &str) -> bool {
    match (windows_path_components(child), windows_path_components(base)) {
        (Some(c), Some(b)) => b.len() <= c.len() && b.iter().zip(c.iter()).all(|(x, y)| x == y),
        _ => false,
    }
}

/// True when two paths are equal or one contains the other on a Windows component boundary.
pub fn windows_paths_intersect(a: &str, b: &str) -> bool {
    windows_path_within_or_equal(a, b) || windows_path_within_or_equal(b, a)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct InstalledApp {
    pub display_name: String,
    pub owner: String,
    pub install_location: String,
    pub publisher: Option<String>,
    pub is_game: bool,
    pub source: String,
}

fn strip_suffix_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    if s.len() < suffix.len() || !s.is_char_boundary(s.len() - suffix.len()) {
        return None;
    }
    let tail = &s[s.len() - suffix.len()..];
    if tail.eq_ignore_ascii_case(suffix) {
        Some(&s[..s.len() - suffix.len()])
    } else {
        None
    }
}

fn is_version_token(tok: &str) -> bool {
    let t = tok.strip_prefix(['v', 'V']).unwrap_or(tok);
    if t.is_empty() || t.len() > 24 {
        return false;
    }
    let core = t.split(['-', '_', '+']).next().unwrap_or("");
    if core.is_empty() {
        return false;
    }
    let mut parts = 0;
    for seg in core.split('.') {
        if seg.is_empty() || !seg.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        parts += 1;
    }
    parts >= 1
}

const ARCH_SUFFIXES: [&str; 22] = [
    " (x64)",
    " (64-bit)",
    " (64 bit)",
    " (x86)",
    " (32-bit)",
    " (32 bit)",
    " (arm64)",
    " (amd64)",
    "(x64)",
    "(64-bit)",
    "(64 bit)",
    "(x86)",
    "(32-bit)",
    "(32 bit)",
    "(arm64)",
    " 64-bit",
    " 32-bit",
    " 64 bit",
    " 32 bit",
    " x64",
    " x86",
    " - 64-bit",
];

fn strip_one_suffix(s: &str) -> String {
    for suf in ARCH_SUFFIXES {
        if let Some(head) = strip_suffix_ci(s, suf) {
            let t = head.trim_end();
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    // Trailing version/edition/language words: "Ollama version", "Foo 版本", "Office 2021 - zh-cn".
    const WORD_SUFFIXES: [&str; 5] = [" version", " 版本", " - zh-cn", " (zh-cn)", " zh-cn"];
    for suf in WORD_SUFFIXES {
        if let Some(head) = strip_suffix_ci(s, suf) {
            let t = head.trim_end();
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    // Trailing parenthesised version: "(v1.2.3)" / "(1.2)".
    if let Some(stripped) = s.strip_suffix(')') {
        if let Some(open) = stripped.rfind('(') {
            let inner = stripped[open + 1..].trim();
            if is_version_token(inner) {
                let head = s[..open].trim_end();
                if !head.is_empty() {
                    return head.to_string();
                }
            }
        }
    }
    // Trailing whitespace-separated version token: "1.2.3", "v2.0", "2024".
    if let Some(pos) = s.rfind(char::is_whitespace) {
        let (head, tail) = s.split_at(pos);
        if is_version_token(tail.trim()) {
            let h = head.trim_end();
            if !h.is_empty() {
                return h.to_string();
            }
        }
    }
    s.to_string()
}

/// Strips trailing version numbers and architecture suffixes (e.g. "Python 3.12.1 (64-bit)" -> "Python").
pub fn normalize_owner_name(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    loop {
        let next = strip_one_suffix(&s);
        if next == s {
            break;
        }
        s = next;
    }
    let t = s.trim().trim_end_matches(['-', '_', ',', ';', ':', '(', ' ']).trim();
    if t.is_empty() {
        raw.trim().to_string()
    } else {
        t.to_string()
    }
}

/// Cleans an InstallLocation value: strips quotes/whitespace and trailing separators, expands env vars.
/// Returns `None` for empty, non-absolute or unknown-variable paths.
pub fn clean_install_location(raw: &str) -> Option<String> {
    let mut s = raw.trim().trim_matches(['"', ' ', '\t']).to_string();
    if s.is_empty() {
        return None;
    }
    if s.contains('%') {
        s = expand_env_vars_lenient(&s)?;
    }
    s = s.replace('/', "\\");
    let mut s = s.trim().trim_matches('"').trim().to_string();
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    let b = s.as_bytes();
    if s.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    if s.contains('*') {
        return None;
    }
    Some(s)
}

fn env_norm(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim_end_matches('\\').replace('/', "\\").to_lowercase()).filter(|v| !v.is_empty())
}

/// Directory names that are never a legitimate application install root, regardless of depth.
pub const DOWNLOAD_LIKE_DIRS: [&str; 12] = ["download", "downloads", "下载", "desktop", "桌面", "documents", "文档", "temp", "tmp", "临时文件夹", "backup", "backups"];

/// Lowercased final path segment (without trailing separators).
fn last_segment_lower(path: &str) -> String {
    path.trim().trim_end_matches(['\\', '/']).rsplit(['\\', '/']).next().unwrap_or("").to_lowercase()
}

/// True when the final path segment is a download/desktop/documents/temp/backup-style directory name.
pub fn has_download_like_tail(path: &str) -> bool {
    let last = last_segment_lower(path);
    DOWNLOAD_LIKE_DIRS.contains(&last.as_str())
}

/// True when `loc` is exactly one directory directly under a drive root (e.g. `E:\Foo`) that is not a
/// standard program top-level directory (Program Files / Program Files (x86) / XboxGames), and the directory
/// name neither contains nor is contained by the normalized app name, nor shares a >= 3-character word with it.
pub fn is_suspicious_one_level_install(loc: &str, display_name: &str) -> bool {
    let n = loc.trim().trim_end_matches('\\').replace('/', "\\").to_lowercase();
    let b = n.as_bytes();
    if n.len() < 4 || b[1] != b':' || b[2] != b'\\' {
        return false;
    }
    let rest = &n[3..];
    if rest.is_empty() || rest.contains('\\') {
        return false;
    }
    if matches!(rest, "program files" | "program files (x86)" | "xboxgames") {
        return false;
    }
    let owner = normalize_owner_name(display_name).to_lowercase();
    let alnum = |s: &str| -> String { s.chars().filter(|c| c.is_alphanumeric()).collect() };
    let owner_key = alnum(&owner);
    let dir_key = alnum(rest);
    if dir_key.is_empty() || owner_key.is_empty() {
        return true;
    }
    if dir_key.contains(&owner_key) || owner_key.contains(&dir_key) {
        return false;
    }
    let words = |s: &str| -> Vec<String> { s.split(|c: char| !c.is_alphanumeric()).filter(|t| t.chars().count() >= 3).map(|t| t.to_string()).collect() };
    let owner_words = words(&owner);
    let dir_words = words(rest);
    !owner_words.iter().any(|w| dir_words.contains(w))
}

/// Guard against obviously over-broad InstallLocation values (drive roots, top-level system/public dirs
/// such as `C:\Program Files`, `C:\Windows`, `%USERPROFILE%`, `%LOCALAPPDATA%`, `%APPDATA%`, `%PROGRAMDATA%`),
/// and directories whose final segment is a download/desktop/documents/temp/backup-style name.
pub fn is_broad_install_path(path: &str) -> bool {
    let n = path.trim().trim_end_matches('\\').replace('/', "\\").to_lowercase();
    if n.is_empty() {
        return true;
    }
    let b = n.as_bytes();
    // Drive root: "c:" or "c:\"
    if (b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':') || (b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
        return true;
    }
    if n.len() < 3 || b[1] != b':' || b[2] != b'\\' {
        return true;
    }
    if has_download_like_tail(&n) {
        return true;
    }
    let rest = &n[2..]; // starts with '\'
    const TOP_LEVEL: [&str; 9] = [
        "\\windows",
        "\\program files",
        "\\program files (x86)",
        "\\programdata",
        "\\users",
        "\\program files\\common files",
        "\\program files (x86)\\common files",
        "\\system volume information",
        "\\recovery",
    ];
    if TOP_LEVEL.contains(&rest) {
        return true;
    }
    for key in ["WINDIR", "SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "PUBLIC", "ALLUSERSPROFILE"] {
        if let Some(v) = env_norm(key) {
            if n == v {
                return true;
            }
        }
    }
    if let Some(up) = env_norm("USERPROFILE") {
        let up = up.trim_end_matches('\\');
        for suf in ["", "\\appdata", "\\appdata\\local", "\\appdata\\roaming", "\\appdata\\locallow"] {
            if n == format!("{up}{suf}") {
                return true;
            }
        }
    }
    // Any profile root directly under <drive>:\users is too broad too (e.g. C:\Users\Tester).
    if let Some(after_users) = rest.strip_prefix("\\users\\") {
        if !after_users.is_empty() && !after_users.contains('\\') {
            return true;
        }
    }
    false
}

/// Known game-library directory patterns (used to label registry entries as games).
pub fn looks_like_game_path(lower: &str) -> bool {
    const NEEDLES: [&str; 8] = ["\\steamapps\\common\\", "\\epic games\\", "\\wegameapps\\", "\\riot games\\", "\\xboxgames\\", "\\hoyoplay\\games\\", "\\mihoyo\\", "\\battle.net\\"];
    NEEDLES.iter().any(|n| lower.contains(n))
}

/// Scans the three Uninstall keys read-only and returns valid, de-duplicated installed apps.
/// Never panics; missing keys are normal. Invalid/broad/missing install paths are skipped.
pub fn scan_installed_apps() -> (Vec<InstalledApp>, Vec<String>) {
    let mut apps: Vec<InstalledApp> = Vec::new();
    let mut seen_locations: HashSet<String> = HashSet::new();
    let mut skipped_broad = 0u64;
    let mut skipped_suspicious = 0u64;
    let mut warnings: Vec<String> = Vec::new();
    for (root, subkey, source) in UNINSTALL_KEYS {
        let Some(parent) = open_subkey(root, subkey) else { continue };
        for name in enum_subkeys(&parent) {
            let Some(k) = open_subkey(parent.0, &name) else { continue };
            if query_dword(k.0, "SystemComponent").unwrap_or(0) == 1 {
                continue;
            }
            let Some(display_name) = query_string(k.0, "DisplayName").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else { continue };
            let Some(raw_loc) = query_string(k.0, "InstallLocation") else { continue };
            let Some(loc) = clean_install_location(&raw_loc) else { continue };
            let owner = normalize_owner_name(&display_name);
            if is_broad_install_path(&loc) {
                if has_download_like_tail(&loc) || is_suspicious_one_level_install(&loc, &display_name) {
                    warnings.push(format!("忽略可疑安装目录: {display_name} -> {loc}"));
                }
                skipped_broad += 1;
                continue;
            }
            if is_suspicious_one_level_install(&loc, &display_name) {
                warnings.push(format!("忽略可疑安装目录: {display_name} -> {loc}"));
                skipped_suspicious += 1;
                continue;
            }
            if !Path::new(&loc).is_dir() {
                continue;
            }
            let key = loc.to_lowercase();
            if !seen_locations.insert(key) {
                continue;
            }
            let is_game = looks_like_game_path(&loc.to_lowercase());
            let publisher = query_string(k.0, "Publisher").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            apps.push(InstalledApp { display_name, owner, install_location: loc, publisher, is_game, source: source.to_string() });
        }
    }
    if skipped_broad > 0 {
        warnings.push(format!("注册表中有 {skipped_broad} 条安装记录的 InstallLocation 因路径过于宽泛（盘符根、系统/公共顶层目录或下载/桌面/临时/备份类目录）被忽略"));
    }
    if skipped_suspicious > 0 {
        warnings.push(format!("注册表中有 {skipped_suspicious} 条安装记录的 InstallLocation 位于盘符根下一级且与软件名无关，已按可疑安装目录忽略"));
    }
    (apps, warnings)
}

/// Builds dynamic priority-500 rules for installed apps (exact install directory match, inherited by subtree).
pub fn registry_rule_defs(apps: &[InstalledApp]) -> Vec<RuleDef> {
    apps.iter()
        .map(|a| RuleDef {
            pattern: a.install_location.clone(),
            owner_type: if a.is_game { OwnerType::Game } else { OwnerType::Software },
            owner: a.owner.clone(),
            part: Part::Body,
            risk: Risk::High,
            action: Action::Uninstall,
            group: None,
            reason: Some("已安装软件本体，请使用卸载功能（后续版本）".to_string()),
            requires_marker: None,
            requires_parent_marker: None,
            priority: 500,
            override_protected: false,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_name_strips_versions_and_arch_suffixes() {
        assert_eq!(normalize_owner_name("Python 3.12.1 (64-bit)"), "Python");
        assert_eq!(normalize_owner_name("Python 3.12.1 (32-bit)"), "Python");
        assert_eq!(normalize_owner_name("7-Zip 24.08 (x64)"), "7-Zip");
        assert_eq!(normalize_owner_name("Notepad++ 8.6.9"), "Notepad++");
        assert_eq!(normalize_owner_name("Steam"), "Steam");
        assert_eq!(normalize_owner_name("Google Chrome"), "Google Chrome");
        assert_eq!(normalize_owner_name("WPS Office"), "WPS Office");
        assert_eq!(normalize_owner_name("AutoCAD 2024 (x86)"), "AutoCAD");
        assert_eq!(normalize_owner_name("Foo v2.0"), "Foo");
        assert_eq!(normalize_owner_name("Bar 1.2.3-beta"), "Bar");
        assert_eq!(normalize_owner_name("Baz (v1.5)"), "Baz");
        assert_eq!(normalize_owner_name("Quux 64-bit"), "Quux");
        assert_eq!(normalize_owner_name("  Trimmed Name  "), "Trimmed Name");
        assert_eq!(normalize_owner_name("123"), "123", "pure digits must not become empty");
    }

    #[test]
    fn owner_name_strips_version_words_and_language_suffixes() {
        assert_eq!(normalize_owner_name("Ollama version"), "Ollama");
        assert_eq!(normalize_owner_name("Ollama Version 0.5.4"), "Ollama");
        assert_eq!(normalize_owner_name("某软件 版本"), "某软件");
        assert_eq!(normalize_owner_name("Microsoft Office 家庭和学生版 2021 - zh-cn"), "Microsoft Office 家庭和学生版");
        assert_eq!(normalize_owner_name("Foo App (zh-cn)"), "Foo App");
        assert_eq!(normalize_owner_name("Bar 2024 zh-cn"), "Bar");
        assert_eq!(normalize_owner_name("Baz 1.2 version"), "Baz");
    }

    #[test]
    fn magpie_download_folder_install_location_is_blocked() {
        // Real-world offending entry from the A-milestone scan: magpie claimed InstallLocation = E:\DownLoad.
        let loc = r"E:\DownLoad";
        assert!(is_broad_install_path(loc), "E:\\DownLoad must be rejected as download-like");
        assert!(has_download_like_tail(loc));
        assert!(is_suspicious_one_level_install(loc, "magpie"), "unrelated one-level install dir must be suspicious");
        assert_eq!(clean_install_location(loc), Some(loc.to_string()));
        // Case and separator variants are blocked the same way.
        assert!(has_download_like_tail(r"E:\DOWNLOAD/"));
        assert!(is_suspicious_one_level_install(r"e:\download", "magpie"));
        assert!(is_broad_install_path(r"E:\DownLoad\"));
        // A real app directory for the same app name is not blocked.
        assert!(!is_broad_install_path(r"E:\Magpie"));
        assert!(!is_suspicious_one_level_install(r"E:\Magpie", "magpie"));
    }

    #[test]
    fn download_like_and_suspicious_one_level_install_locations_are_rejected() {
        for p in [r"E:\DownLoad", r"D:\Downloads", r"E:\下载", r"C:\Users\Tester\Desktop", r"E:\桌面", r"D:\Documents", r"E:\文档", r"C:\Temp", r"D:\tmp", r"E:\临时文件夹", r"D:\Backup", r"E:\backups", r"D:\Apps\Download", r"C:\Program Files\SomeApp\Desktop"] {
            assert!(is_broad_install_path(p), "{p} must be rejected as broad/download-like");
            assert!(has_download_like_tail(p), "{p} must be detected as download-like tail");
        }
        // Legitimate install dirs are unaffected.
        for p in [r"C:\Program Files\7-Zip", r"D:\SteamLibrary\steamapps\common\GameX", r"C:\Users\SomeUser\AppData\Local\Programs\MyApp", r"E:\Games\Hades"] {
            assert!(!is_broad_install_path(p), "{p} should stay accepted");
        }
        // One-level drive-root folders that have nothing to do with the app name are suspicious.
        assert!(is_suspicious_one_level_install(r"E:\DownLoad", "magpie"));
        assert!(is_suspicious_one_level_install(r"E:\Foo", "BarApp"));
        assert!(is_suspicious_one_level_install(r"E:\Downloads", "magpie"));
        // Matching names, standard top-level program dirs and deeper paths are fine.
        assert!(!is_suspicious_one_level_install(r"E:\SteamLibrary", "Steam"));
        assert!(!is_suspicious_one_level_install(r"E:\PyCharm 2024", "PyCharm"));
        assert!(!is_suspicious_one_level_install(r"E:\WeChat", "WeChat"));
        assert!(!is_suspicious_one_level_install(r"D:\Program Files\Magpie", "magpie"));
        assert!(!is_suspicious_one_level_install(r"C:\XboxGames", "Some Game"));
        assert!(!is_suspicious_one_level_install(r"E:\Apps\Magpie", "magpie"));
        assert!(!is_suspicious_one_level_install(r"C:\", "magpie"));
        assert!(!is_suspicious_one_level_install(r"E:\FOO Tools", "Foo"));
    }

    #[test]
    fn broad_install_paths_are_rejected() {
        for p in ["C:\\", "c:\\", "C:", "C:\\Program Files", "c:\\program files (x86)", "C:\\Windows", "C:\\ProgramData", "C:\\Users", "C:\\Program Files\\Common Files"] {
            assert!(is_broad_install_path(p), "{p} must be rejected as broad");
        }
        for key in ["LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "USERPROFILE", "WINDIR"] {
            if let Ok(v) = std::env::var(key) {
                assert!(is_broad_install_path(&v), "{key}={v} must be rejected as broad");
            }
        }
        if let Ok(up) = std::env::var("USERPROFILE") {
            assert!(is_broad_install_path(&format!("{up}\\AppData")));
            assert!(is_broad_install_path(&format!("{up}\\AppData\\Local")));
        }
        // Legitimate specific install directories must be accepted.
        for p in [r"C:\Program Files\7-Zip", r"C:\Program Files (x86)\Steam", r"D:\SteamLibrary\steamapps\common\GameX", r"C:\Users\SomeUser\AppData\Local\Programs\MyApp", r"E:\Games\Hades"] {
            assert!(!is_broad_install_path(p), "{p} should be accepted");
        }
    }

    #[test]
    fn install_location_cleaning() {
        assert_eq!(clean_install_location(r#""C:\Program Files\7-Zip""#), Some(r"C:\Program Files\7-Zip".to_string()));
        assert_eq!(clean_install_location(r"C:\Program Files\Foo\\\"), Some(r"C:\Program Files\Foo".to_string()));
        assert_eq!(clean_install_location("   "), None);
        assert_eq!(clean_install_location(r"C:"), None);
        assert_eq!(clean_install_location(r"relative\path"), None);
        assert_eq!(clean_install_location(r"\\server\share\app"), None);
        assert_eq!(clean_install_location(r"C:\Wild*Path"), None);
        assert_eq!(clean_install_location(r"NoSuchVar_%ARK_DEFINITELY_UNSET_VAR%"), None);
        assert_eq!(clean_install_location(r"D:\Apps\Game/"), Some(r"D:\Apps\Game".to_string()));
    }

    #[test]
    fn game_path_detection() {
        assert!(looks_like_game_path(r"d:\steamlibrary\steamapps\common\hades"));
        assert!(looks_like_game_path(r"c:\program files\epic games\rocketleague"));
        assert!(looks_like_game_path(r"e:\xboxgames\forza"));
        assert!(!looks_like_game_path(r"c:\program files\7-zip"));
        assert!(!looks_like_game_path(r"d:\steamlibrary\steamapps\shadercache"));
    }

    #[test]
    fn registry_rule_defs_are_priority_500_and_exact_paths() {
        let apps = vec![InstalledApp {
            display_name: "Python 3.12.1 (64-bit)".into(),
            owner: "Python".into(),
            install_location: r"C:\Users\Tester\AppData\Local\Programs\Python\Python312".into(),
            publisher: Some("Python Software Foundation".into()),
            is_game: false,
            source: "HKCU".into(),
        }];
        let defs = registry_rule_defs(&apps);
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].priority, 500);
        assert_eq!(defs[0].owner, "Python");
        assert_eq!(defs[0].owner_type, OwnerType::Software);
        assert_eq!(defs[0].risk, Risk::High);
        assert_eq!(defs[0].action, Action::Uninstall);
        assert!(!defs[0].override_protected);
        assert_eq!(defs[0].part, Part::Body);
    }

    #[test]
    fn live_registry_scan_is_read_only_and_sane() {
        // Only reads KEY_READ values; must never panic even if keys are missing.
        let (apps, _warnings) = scan_installed_apps();
        println!("installed apps with valid InstallLocation: {}", apps.len());
        for a in &apps {
            assert!(!is_broad_install_path(&a.install_location), "broad path slipped through: {}", a.install_location);
            assert!(!has_download_like_tail(&a.install_location), "download-like tail slipped through: {}", a.install_location);
            assert!(!is_suspicious_one_level_install(&a.install_location, &a.display_name), "suspicious one-level dir slipped through: {} -> {}", a.display_name, a.install_location);
            assert!(Path::new(&a.install_location).is_dir());
            assert!(!a.owner.is_empty());
        }
    }

    #[test]
    fn windows_path_components_handle_case_separators_and_extended_prefixes() {
        assert_eq!(windows_path_components(r"\\?\D:\WSL\Ubuntu"), Some(vec!["d:".into(), "wsl".into(), "ubuntu".into()]));
        assert_eq!(windows_path_components(r"\\?\D:\WSL\Ubuntu"), windows_path_components(r"d:/WSL/ubuntu/"));
        assert_eq!(windows_path_components(r"\\.\C:\Foo\Bar"), windows_path_components(r"C:\FOO\BAR"));
        assert_eq!(windows_path_components(r"\??\E:\Docker\wsl\data"), windows_path_components(r"E:\Docker\wsl\data"));
        assert_eq!(windows_path_components(r"\\?\UNC\Server\Share\Dir"), Some(vec![r"\\".into(), "server".into(), "share".into(), "dir".into()]));
        assert_eq!(windows_path_components(r"\\server\share\dir"), windows_path_components(r"\\?\UNC\server\share\dir"));
        assert_eq!(windows_path_components(r"D:\"), Some(vec!["d:".into()]));
        assert_eq!(windows_path_components(r"C:\Foo\..\Bar"), None);
        assert_eq!(windows_path_components(r"relative\path"), None);
        assert_eq!(windows_path_components(r"D:\Wild*Path"), None);
        assert_eq!(windows_path_components(r"\\?\D:\WSL\.\Ubuntu"), None);
    }

    #[test]
    fn windows_path_containment_uses_component_boundaries() {
        // Equal, nested, case/separator/extended variants all match.
        assert!(windows_path_within_or_equal(r"D:\WSL\Ubuntu\ext4.vhdx", r"D:\WSL\Ubuntu"));
        assert!(windows_path_within_or_equal(r"\\?\d:/wsl/UBUNTU/ext4.vhdx", r"D:\WSL\Ubuntu"));
        assert!(windows_path_within_or_equal(r"D:\WSL\Ubuntu", r"\\?\d:\wsl\ubuntu\"));
        assert!(windows_path_within_or_equal(r"D:\WSL\Ubuntu\ext4.vhdx", r"\\?\D:\WSL\Ubuntu"));
        assert!(windows_path_within_or_equal(r"D:\anything", r"D:\"));
        // Component boundary: Ubuntu-Backup / Ubuntu2 are NOT inside Ubuntu.
        assert!(!windows_path_within_or_equal(r"D:\WSL\Ubuntu-Backup\ext4.vhdx", r"D:\WSL\Ubuntu"));
        assert!(!windows_path_within_or_equal(r"D:\WSL\Ubuntu2", r"D:\WSL\Ubuntu"));
        assert!(!windows_path_within_or_equal(r"D:\WSL\Ubuntu", r"D:\WSL\Ubuntu\ext4.vhdx"));
        assert!(!windows_path_within_or_equal(r"E:\WSL\Ubuntu\ext4.vhdx", r"D:\WSL\Ubuntu"));
        // Intersection covers both ancestor directions.
        assert!(windows_paths_intersect(r"D:\WSL", r"D:\WSL\Ubuntu\ext4.vhdx"));
        assert!(windows_paths_intersect(r"D:\WSL\Ubuntu\ext4.vhdx", r"D:\WSL"));
        assert!(!windows_paths_intersect(r"D:\WSL\Ubuntu2", r"D:\WSL\Ubuntu"));
    }

    #[test]
    fn wsl_snapshot_mock_roundtrip_and_unknown_status() {
        let snap = WslRegistrySnapshot {
            status: WslRegistryStatus::Available,
            registrations: vec![WslRegistration { distro: "Ubuntu".into(), base_path: r"\\?\D:\WSL\Ubuntu".into() }],
        };
        let encoded = serde_json::to_string(&snap).expect("serialize snapshot");
        assert!(encoded.contains("\"status\":\"available\""));
        assert!(encoded.contains("ubuntu") || encoded.contains("Ubuntu"));
        let decoded: WslRegistrySnapshot = serde_json::from_str(&encoded).expect("deserialize snapshot");
        assert_eq!(decoded, snap);
        // Optional registrations field defaults to empty for forward/backward compatibility.
        let minimal: WslRegistrySnapshot = serde_json::from_str(r#"{"status":"unknown"}"#).expect("minimal snapshot");
        assert_eq!(minimal, WslRegistrySnapshot::unknown());
        assert_eq!(minimal.registrations.len(), 0);
    }
}