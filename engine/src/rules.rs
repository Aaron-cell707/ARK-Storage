// Offline classification rules: schema, environment expansion, path pattern matcher, builtin/user loading.
use crate::tree::*;
use serde::{Deserialize, Deserializer, Serialize};
use std::{ffi::OsStr, fmt, io::Write, path::{Path, PathBuf}};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerType {
    System,
    Game,
    Software,
    Project,
    AiModel,
    UserFiles,
    RecycleBin,
    Ark,
    Unknown,
}
impl OwnerType {
    pub const ALL: [OwnerType; 9] = [
        OwnerType::System,
        OwnerType::Game,
        OwnerType::Software,
        OwnerType::Project,
        OwnerType::AiModel,
        OwnerType::UserFiles,
        OwnerType::RecycleBin,
        OwnerType::Ark,
        OwnerType::Unknown,
    ];
    pub fn key(self) -> &'static str {
        match self {
            OwnerType::System => "system",
            OwnerType::Game => "game",
            OwnerType::Software => "software",
            OwnerType::Project => "project",
            OwnerType::AiModel => "ai_model",
            OwnerType::UserFiles => "user_files",
            OwnerType::RecycleBin => "recycle_bin",
            OwnerType::Ark => "ark",
            OwnerType::Unknown => "unknown",
        }
    }
    pub fn label_zh(self) -> &'static str {
        match self {
            OwnerType::System => "Windows 系统与受保护文件",
            OwnerType::Game => "游戏",
            OwnerType::Software => "软件",
            OwnerType::Project => "开发项目",
            OwnerType::AiModel => "AI 模型",
            OwnerType::UserFiles => "用户个人文件",
            OwnerType::RecycleBin => "回收站",
            OwnerType::Ark => "ARK 开发环境",
            OwnerType::Unknown => "未识别内容",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Body,
    Data,
    Cache,
    Build,
    Download,
    Model,
    Other,
}
impl Part {
    pub fn key(self) -> &'static str {
        match self {
            Part::Body => "body",
            Part::Data => "data",
            Part::Cache => "cache",
            Part::Build => "build",
            Part::Download => "download",
            Part::Model => "model",
            Part::Other => "other",
        }
    }
}

/// Ordering is severity: Low < Review < High < Protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Low,
    Review,
    High,
    Protected,
}
impl Risk {
    pub fn severity(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    None,
    DeleteContents,
    DeleteDir,
    DeleteFile,
    ReviewManually,
    Uninstall,
    EmptyRecycleBin,
    SystemTool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    pub pattern: String,
    pub owner_type: OwnerType,
    pub owner: String,
    pub part: Part,
    pub risk: Risk,
    pub action: Action,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string_list")]
    pub requires_marker: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_opt_string_list")]
    pub requires_parent_marker: Option<Vec<String>>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub override_protected: bool,
}

/// Accepts a single string or a list of strings (null/absent -> None).
fn de_opt_string_list<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
        None,
    }
    Ok(match Option::<OneOrMany>::deserialize(d)? {
        None | Some(OneOrMany::None) => None,
        Some(OneOrMany::One(s)) => Some(vec![s]),
        Some(OneOrMany::Many(v)) => Some(v),
    })
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    #[serde(default, rename = "_comment")]
    pub comment: Option<String>,
    #[serde(default)]
    pub protected_paths: Vec<String>,
    #[serde(default)]
    pub rules: Vec<RuleDef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSource {
    Builtin,
    User,
    Registry,
}

#[derive(Debug, Clone)]
pub enum Seg {
    DriveWildcard,
    DoubleStar,
    Capture,
    Glob(String),
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub pattern_original: String,
    pub expanded: String,
    pub segments: Vec<Seg>,
    pub owner_type: OwnerType,
    pub owner: String,
    pub part: Part,
    pub risk: Risk,
    pub action: Action,
    pub group: Option<String>,
    pub reason: Option<String>,
    pub requires_marker: u32,
    pub requires_parent_marker: u32,
    pub priority: i32,
    pub override_protected: bool,
    pub source: RuleSource,
    pub index: usize,
}

impl fmt::Display for CompiledRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[p{} {:?}] {}", self.priority, self.source, self.expanded)
    }
}

/// Maps a marker token (English key or literal file name) to the tree marker bit.
pub fn marker_bit(name: &str) -> Option<u32> {
    let n = name.trim().to_lowercase();
    Some(match n.as_str() {
        "git" | ".git" => MARKER_GIT,
        "package_json" | "package.json" => MARKER_PACKAGE_JSON,
        "cargo_toml" | "cargo.toml" => MARKER_CARGO_TOML,
        "pyproject_toml" | "pyproject.toml" => MARKER_PYPROJECT_TOML,
        "requirements_txt" | "requirements.txt" => MARKER_REQUIREMENTS_TXT,
        "setup_py" | "setup.py" => MARKER_SETUP_PY,
        "sln" | "*.sln" => MARKER_SLN,
        "csproj" | "*.csproj" => MARKER_CSPROJ,
        "pom_xml" | "pom.xml" => MARKER_POM_XML,
        "build_gradle" | "build.gradle" => MARKER_BUILD_GRADLE,
        "build_gradle_kts" | "build.gradle.kts" => MARKER_BUILD_GRADLE_KTS,
        "go_mod" | "go.mod" => MARKER_GO_MOD,
        "cmake_lists" | "cmakelists.txt" => MARKER_CMAKE_LISTS,
        "environment_yml" | "environment.yml" => MARKER_ENVIRONMENT_YML,
        "rproj" | "*.rproj" => MARKER_RPROJ,
        "snakefile" => MARKER_SNAKEFILE,
        "nextflow_config" | "nextflow.config" => MARKER_NEXTFLOW_CONFIG,
        "pyvenv_cfg" | "pyvenv.cfg" => MARKER_PYVENV_CFG,
        "appmanifest_acf" | "appmanifest_*.acf" => MARKER_APPMANIFEST_ACF,
        _ => return None,
    })
}

/// Expands `%VAR%` placeholders (case-insensitive via the lookup). Missing/empty variable -> Err (rule should be skipped).
pub fn expand_pattern(pattern: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = pattern;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let var = &after[..end];
                if var.is_empty() {
                    out.push('%');
                    rest = &after[end + 1..];
                    continue;
                }
                match lookup(var) {
                    Some(v) if !v.is_empty() => out.push_str(&v),
                    _ => return Err(format!("环境变量 %{var}% 未设置，已跳过规则: {pattern}")),
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    Ok(out.replace('/', "\\"))
}

fn env_lookup(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Expands `%VAR%` occurrences using the current process environment; returns `None` if any variable is unset.
pub fn expand_env_vars_lenient(s: &str) -> Option<String> {
    expand_pattern(s, &env_lookup).ok()
}

fn parse_marker_list(list: &Option<Vec<String>>, which: &str) -> Result<u32, String> {
    let mut bits = 0u32;
    if let Some(items) = list {
        for item in items {
            match marker_bit(item) {
                Some(b) => bits |= b,
                None => return Err(format!("未知的 {which} 标记名 '{item}'")),
            }
        }
    }
    Ok(bits)
}

/// Compiles one rule def. Missing env var -> `Ok(None)` plus a warning. Returns `Err` for malformed patterns/markers.
#[allow(clippy::too_many_arguments)]
pub fn compile_with_env(
    def: &RuleDef,
    source: RuleSource,
    index: usize,
    priority: i32,
    lookup: &dyn Fn(&str) -> Option<String>,
    warnings: &mut Vec<String>,
) -> Result<Option<CompiledRule>, String> {
    let expanded = match expand_pattern(&def.pattern, lookup) {
        Ok(e) => e,
        Err(msg) => {
            warnings.push(msg);
            return Ok(None);
        }
    };
    let trimmed = expanded.trim().trim_end_matches('\\');
    if trimmed.is_empty() {
        return Err(format!("空模式: {:?}", def.pattern));
    }
    let mut segments = Vec::new();
    for raw in trimmed.split(['\\', '/']) {
        if raw.is_empty() {
            continue;
        }
        let lower = raw.to_lowercase();
        if raw == "?:" {
            segments.push(Seg::DriveWildcard);
        } else if raw == "**" {
            segments.push(Seg::DoubleStar);
        } else if raw == "*" {
            segments.push(Seg::Capture);
        } else if raw.contains("**") {
            return Err(format!("'**' 必须是独立的路径分量: {}", def.pattern));
        } else {
            segments.push(Seg::Glob(lower));
        }
    }
    if segments.is_empty() {
        return Err(format!("空模式: {:?}", def.pattern));
    }
    let requires_marker = parse_marker_list(&def.requires_marker, "requires_marker")?;
    let requires_parent_marker = parse_marker_list(&def.requires_parent_marker, "requires_parent_marker")?;
    Ok(Some(CompiledRule {
        pattern_original: def.pattern.clone(),
        expanded: trimmed.to_string(),
        segments,
        owner_type: def.owner_type,
        owner: def.owner.clone(),
        part: def.part,
        risk: def.risk,
        action: def.action,
        group: def.group.clone(),
        reason: def.reason.clone(),
        requires_marker,
        requires_parent_marker,
        priority,
        override_protected: def.override_protected,
        source,
        index,
    }))
}

fn is_drive_segment(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Single-component glob: `*` matches any sequence (including empty). Both inputs are lowercase.
pub fn glob_component(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_segments(pat: &[Seg], lower: &[&str], orig: &[&str], pi: usize, si: usize, caps: &mut Vec<String>) -> bool {
    if pi == pat.len() {
        return si == lower.len();
    }
    match &pat[pi] {
        Seg::DoubleStar => {
            for k in si..=lower.len() {
                let saved = caps.len();
                if match_segments(pat, lower, orig, pi + 1, k, caps) {
                    return true;
                }
                caps.truncate(saved);
            }
            false
        }
        Seg::DriveWildcard => si < lower.len() && is_drive_segment(lower[si]) && match_segments(pat, lower, orig, pi + 1, si + 1, caps),
        Seg::Capture => {
            if si >= lower.len() {
                return false;
            }
            caps.push(orig[si].to_string());
            let ok = match_segments(pat, lower, orig, pi + 1, si + 1, caps);
            if !ok {
                caps.pop();
            }
            ok
        }
        Seg::Glob(g) => si < lower.len() && glob_component(g, lower[si]) && match_segments(pat, lower, orig, pi + 1, si + 1, caps),
    }
}

impl CompiledRule {
    /// Full-path match against lowercase path segments (`lower`) and original-case segments (`orig`).
    /// Returns capture strings in `{1}`, `{2}`, ... order (original case preserved).
    pub fn matches(&self, lower: &[&str], orig: &[&str]) -> Option<Vec<String>> {
        debug_assert_eq!(lower.len(), orig.len());
        let mut caps = Vec::new();
        if match_segments(&self.segments, lower, orig, 0, 0, &mut caps) {
            Some(caps)
        } else {
            None
        }
    }
    pub fn markers_ok(&self, own_markers: u32, parent_markers: u32) -> bool {
        (own_markers & self.requires_marker) == self.requires_marker && (parent_markers & self.requires_parent_marker) == self.requires_parent_marker
    }
}

/// Replaces `{1}`, `{2}`, ... in the owner template with captured segments (missing captures become empty).
pub fn expand_owner(template: &str, caps: &[String]) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('}') {
            Some(end) => {
                let idx = &after[..end];
                if let Ok(n) = idx.parse::<usize>() {
                    if n >= 1 {
                        if let Some(v) = caps.get(n - 1) {
                            out.push_str(v);
                        }
                        rest = &after[end + 1..];
                        continue;
                    }
                }
                out.push('{');
                rest = after;
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Convenience: converts an OS entry name into an owned glob test string (for `glob_component` callers/tests).
pub fn lower_os(name: &OsStr) -> String {
    name.to_string_lossy().to_lowercase()
}

pub struct RuleSet {
    pub rules: Vec<CompiledRule>,
    pub builtin_count: usize,
    pub user_count: usize,
    pub warnings: Vec<String>,
}

pub fn builtin_rule_file() -> &'static str {
    include_str!("../rules/builtin-rules.json")
}

/// Candidate user-rule files in auto-load order: `<exe dir>\ark-data\user-rules.json` first,
/// then `%LOCALAPPDATA%\ARK-Storage\user-rules.json`.
fn user_rule_candidates() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("ark-data").join("user-rules.json"));
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let p = PathBuf::from(local).join("ARK-Storage").join("user-rules.json");
        if !out.iter().any(|x| x == &p) {
            out.push(p);
        }
    }
    out
}

/// Default writable user-rule path: prefer an existing `<exe dir>\ark-data\user-rules.json`,
/// otherwise `%LOCALAPPDATA%\ARK-Storage\user-rules.json` (falling back to exe dir / temp when env is absent).
pub fn default_user_rules_path() -> PathBuf {
    let candidates = user_rule_candidates();
    if let Some(existing) = candidates.iter().find(|p| p.is_file()) {
        return existing.clone();
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("ARK-Storage").join("user-rules.json");
    }
    candidates
        .into_iter()
        .next()
        .unwrap_or_else(|| std::env::temp_dir().join("ARK-Storage").join("user-rules.json"))
}

/// Shape of a user rules file (same JSON schema as `RuleFile`, with `Serialize` for atomic write-back).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserRulesFile {
    #[serde(default, rename = "_comment", skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default)]
    pub protected_paths: Vec<String>,
    #[serde(default)]
    pub rules: Vec<RuleDef>,
}

/// Request body for `POST /api/rules/user/add` / `rules::add_user_rule`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddUserRuleRequest {
    pub mode: String,
    pub path: String,
    #[serde(default)]
    pub owner_type: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub part: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

fn validate_user_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.trim() != raw {
        return Err("路径不能为空或包含首尾空白".to_string());
    }
    if raw.contains('"') || raw.chars().any(|c| c.is_control()) {
        return Err("路径不能包含双引号或控制字符".to_string());
    }
    let norm = crate::windows::local_display_path(Path::new(raw))
        .map_err(|e| format!("路径不合法（仅允许本地绝对盘符路径，禁止 UNC/设备/相对/..）: {e}"))?;
    if norm.len() == 3 && norm.as_bytes()[1] == b':' && norm.ends_with(":\\") {
        return Err("不允许把整个驱动器根目录设为自定义规则（如 C:\\）".to_string());
    }
    Ok(norm)
}

/// Dynamically resolved self-protection roots (no compiled-in personal paths):
/// - the directory containing the currently running `ark-storage.exe` (`current_exe`);
/// - when running from a dev/test build inside `...\engine\target\...`, the workspace root
///   ancestor that contains `engine\Cargo.toml`;
/// - `%LOCALAPPDATA%\ARK-Storage` when the environment variable is available.
///
/// Used by both `cleanup.rs` (execution safety gate) and user-rule validation here.
pub fn self_protection_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push_root = |p: PathBuf| {
        let key = |x: &Path| x.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase();
        let k = key(&p);
        if !k.is_empty() && !roots.iter().any(|x| key(x) == k) {
            roots.push(p);
        }
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            push_root(dir.to_path_buf());
            for anc in dir.ancestors() {
                if anc.join("engine").join("Cargo.toml").is_file() {
                    push_root(anc.to_path_buf());
                    break;
                }
            }
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        if !local.is_empty() {
            push_root(PathBuf::from(local).join("ARK-Storage"));
        }
    }
    roots
}

fn is_hardcoded_protected_path(norm: &str) -> bool {
    let lower = norm.trim_end_matches('\\').to_ascii_lowercase();
    let under = |root: &str| {
        lower == root || (lower.starts_with(root) && lower.as_bytes().get(root.len()) == Some(&b'\\'))
    };
    if under(r"c:\windows") {
        return true;
    }
    // Any `<Drive>:\ARK-Storage-Quarantine` root and its descendants.
    let bytes = lower.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = lower[2..].trim_start_matches('\\');
        let first = rest.split('\\').next().unwrap_or("");
        if first == "ark-storage-quarantine" {
            return true;
        }
    }
    for root in self_protection_roots() {
        if let Ok(rn) = crate::windows::local_display_path(&root) {
            let rl = rn.trim_end_matches('\\').to_ascii_lowercase();
            if !rl.is_empty() && under(&rl) {
                return true;
            }
        }
    }
    false
}

fn compile_user_file_for_validation(file: &UserRulesFile) -> Result<(), String> {
    let mut warnings: Vec<String> = Vec::new();
    for (n, pat) in file.protected_paths.iter().enumerate() {
        let def = protected_path_def(pat);
        compile_with_env(&def, RuleSource::User, n, 1, &env_lookup, &mut warnings)
            .map_err(|e| format!("protected_paths[{n}] 格式错误: {e}"))?;
    }
    for (n, def) in file.rules.iter().enumerate() {
        let priority = def.priority.max(1);
        compile_with_env(def, RuleSource::User, n, priority, &env_lookup, &mut warnings)
            .map_err(|e| format!("用户规则 #{} ({}) 格式错误: {e}", n + 1, def.pattern))?;
    }
    Ok(())
}

/// Reads a user-rules file; a missing file returns an empty structure.
pub fn read_user_rules_file(path: &Path) -> Result<UserRulesFile, String> {
    if !path.is_file() {
        return Ok(UserRulesFile::default());
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("无法读取自定义规则文件 {}: {e}", path.display()))?;
    serde_json::from_str::<UserRulesFile>(&text).map_err(|e| format!("自定义规则文件 {} JSON 格式错误: {e}", path.display()))
}

fn write_user_rules_atomic(path: &Path, file: &UserRulesFile) -> Result<(), String> {
    compile_user_file_for_validation(file)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建规则目录失败 {}: {e}", parent.display()))?;
        }
    }
    let text = serde_json::to_string_pretty(file).map_err(|e| format!("序列化自定义规则失败: {e}"))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "user-rules.json".to_string());
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{}-{nonce}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp).map_err(|e| format!("创建临时规则文件失败 {}: {e}", tmp.display()))?;
        if let Err(e) = f.write_all(text.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("写入临时规则文件失败 {}: {e}", tmp.display()));
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("原子替换规则文件失败 {}: {e}", path.display()));
    }
    Ok(())
}

/// Adds a protected path or a custom classification rule, then atomically writes the user-rules file.
pub fn add_user_rule(path: &Path, req: AddUserRuleRequest) -> Result<UserRulesFile, String> {
    let norm = validate_user_path(&req.path)?;
    let mut file = read_user_rules_file(path)?;
    match req.mode.as_str() {
        "protect" => {
            if !file.protected_paths.iter().any(|p| p.eq_ignore_ascii_case(&norm)) {
                file.protected_paths.push(norm);
            }
        }
        "classify" => {
            if is_hardcoded_protected_path(&norm) {
                return Err("该路径属于系统或程序内置受保护根目录，禁止用自定义分类覆盖".to_string());
            }
            let owner_type = match req.owner_type.as_deref().unwrap_or("") {
                "project" => OwnerType::Project,
                "game" => OwnerType::Game,
                "software" => OwnerType::Software,
                "ai_model" => OwnerType::AiModel,
                "user_files" => OwnerType::UserFiles,
                other => return Err(format!("owner_type 不支持: {other}（仅允许 project/game/software/ai_model/user_files）")),
            };
            let raw_owner = req.owner.as_deref().unwrap_or("");
            if raw_owner.chars().any(|c| c.is_control()) {
                return Err("归属名称不能包含控制字符".to_string());
            }
            let owner = raw_owner.trim();
            let owner_len = owner.chars().count();
            if owner_len == 0 || owner_len > 100 {
                return Err("归属名称必须为 1..=100 个字符".to_string());
            }
            let part = match req.part.as_deref().unwrap_or("").trim() {
                "" | "other" => Part::Other,
                "body" => Part::Body,
                "data" => Part::Data,
                "model" => Part::Model,
                "download" => Part::Download,
                other => return Err(format!("part 不支持: {other}（仅允许 body/data/model/download/other）")),
            };
            let reason = match req.reason.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(r) => {
                    if r.chars().any(|c| c.is_control()) {
                        return Err("备注不能包含控制字符".to_string());
                    }
                    if r.chars().count() > 200 {
                        return Err("备注不能超过 200 个字符".to_string());
                    }
                    Some(r.to_string())
                }
                None => None,
            };
            let def = RuleDef {
                pattern: norm.clone(),
                owner_type,
                owner: owner.to_string(),
                part,
                risk: Risk::Review,
                action: Action::None,
                group: None,
                reason,
                requires_marker: None,
                requires_parent_marker: None,
                priority: 50,
                override_protected: false,
            };
            if let Some(pos) = file.rules.iter().position(|r| r.pattern.eq_ignore_ascii_case(&norm)) {
                file.rules[pos] = def;
            } else {
                file.rules.push(def);
            }
        }
        other => return Err(format!("mode 不支持: {other}（仅允许 protect/classify）")),
    }
    write_user_rules_atomic(path, &file)?;
    Ok(file)
}

/// Deletes one protected path (`kind="protected_path"`) or custom rule (`kind="rule"`) by index.
pub fn delete_user_rule(path: &Path, kind: &str, index: usize) -> Result<UserRulesFile, String> {
    let mut file = read_user_rules_file(path)?;
    match kind {
        "protected_path" => {
            if index >= file.protected_paths.len() {
                return Err(format!("受保护路径索引越界: {index}（当前共 {} 条）", file.protected_paths.len()));
            }
            file.protected_paths.remove(index);
        }
        "rule" => {
            if index >= file.rules.len() {
                return Err(format!("自定义规则索引越界: {index}（当前共 {} 条）", file.rules.len()));
            }
            file.rules.remove(index);
        }
        other => return Err(format!("kind 不支持: {other}（仅允许 protected_path/rule）")),
    }
    write_user_rules_atomic(path, &file)?;
    Ok(file)
}

fn protected_path_def(pattern: &str) -> RuleDef {
    let trimmed = pattern.trim().trim_end_matches(['\\', '/']);
    let mut parts: Vec<&str> = trimmed.rsplit(['\\', '/']).filter(|s| !s.is_empty()).collect();
    if parts.first() == Some(&"*") && parts.len() > 1 {
        parts.remove(0);
    }
    let owner = parts.first().copied().filter(|s| !s.is_empty() && *s != "?:").unwrap_or(trimmed).to_string();
    RuleDef {
        pattern: pattern.trim().to_string(),
        owner_type: OwnerType::UserFiles,
        owner,
        part: Part::Other,
        risk: Risk::Protected,
        action: Action::None,
        group: None,
        reason: Some("用户自定义保护路径，禁止任何清理操作".to_string()),
        requires_marker: None,
        requires_parent_marker: None,
        priority: 1,
        override_protected: false,
    }
}

fn parse_rule_file(text: &str, label: &str) -> Result<RuleFile, String> {
    let file: RuleFile = serde_json::from_str(text).map_err(|e| format!("{label} JSON 格式错误: {e}"))?;
    Ok(file)
}

/// Compiles builtin rules plus optional user rules. Any syntax/marker error is returned as `Err` (CLI exit 2).
pub fn load_rule_set(user_path: Option<&Path>) -> Result<RuleSet, String> {
    let mut warnings: Vec<String> = Vec::new();
    let mut rules: Vec<CompiledRule> = Vec::new();

    let builtin = parse_rule_file(builtin_rule_file(), "内置规则")?;
    if !builtin.protected_paths.is_empty() {
        return Err("内置规则文件不允许使用 protected_paths".to_string());
    }
    for (i, def) in builtin.rules.iter().enumerate() {
        if def.override_protected {
            return Err(format!("内置规则 #{i} 不允许设置 override_protected=true: {}", def.pattern));
        }
        match compile_with_env(def, RuleSource::Builtin, rules.len(), def.priority, &env_lookup, &mut warnings).map_err(|e| format!("内置规则 #{i} ({}) 格式错误: {e}", def.pattern))? {
            Some(c) => rules.push(c),
            None => {}
        }
    }
    let builtin_count = rules.len();
    let mut user_count = 0usize;

    let auto_path: Option<PathBuf> = match user_path {
        Some(p) => Some(p.to_path_buf()),
        None => {
            let candidate = default_user_rules_path();
            if candidate.is_file() {
                Some(candidate)
            } else {
                None
            }
        }
    };
    if let Some(path) = auto_path.as_deref() {
        let text = std::fs::read_to_string(path).map_err(|e| format!("无法读取用户规则文件 {}: {e}", path.display()))?;
        let file = serde_json::from_str::<UserRulesFile>(&text)
            .map_err(|e| format!("用户规则 {} JSON 格式错误: {e}", path.display()))?;
        for (n, pat) in file.protected_paths.iter().enumerate() {
            let def = protected_path_def(pat);
            match compile_with_env(&def, RuleSource::User, rules.len(), 1, &env_lookup, &mut warnings).map_err(|e| format!("protected_paths[{n}] 格式错误: {e}"))? {
                Some(c) => {
                    rules.push(c);
                    user_count += 1;
                }
                None => {}
            }
        }
        for (n, def) in file.rules.iter().enumerate() {
            let priority = def.priority.max(1);
            match compile_with_env(def, RuleSource::User, rules.len(), priority, &env_lookup, &mut warnings).map_err(|e| format!("用户规则 #{} ({}) 格式错误: {e}", n + 1, def.pattern))? {
                Some(c) => {
                    rules.push(c);
                    user_count += 1;
                }
                None => {}
            }
        }
    }
    rules.sort_by_key(|r| (r.priority, r.index));
    Ok(RuleSet { rules, builtin_count, user_count, warnings })
}

/// Combines the base rule set with dynamic registry rules (priority 500, appended after user rules).
/// Invalid registry patterns are skipped with a warning instead of failing the analysis.
pub fn combine_with_registry(set: &RuleSet, defs: &[RuleDef]) -> (Vec<CompiledRule>, usize, Vec<String>) {
    let mut all = set.rules.clone();
    let mut warnings = Vec::new();
    let mut count = 0usize;
    for def in defs {
        match compile_with_env(def, RuleSource::Registry, all.len(), 500, &env_lookup, &mut warnings) {
            Ok(Some(c)) => {
                all.push(c);
                count += 1;
            }
            Ok(None) => {}
            Err(e) => warnings.push(format!("注册表规则已跳过（{}）: {e}", def.pattern)),
        }
    }
    all.sort_by_key(|r| (r.priority, r.index));
    (all, count, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn compile(def: &RuleDef, env: &HashMap<&str, &str>) -> (Option<CompiledRule>, Vec<String>) {
        let lookup = |name: &str| env.get(name.to_lowercase().as_str()).map(|s| s.to_string());
        let mut warnings = Vec::new();
        let r = compile_with_env(def, RuleSource::User, 0, def.priority, &lookup, &mut warnings).expect("compile failed");
        (r, warnings)
    }

    fn rule(pattern: &str, owner: &str) -> RuleDef {
        RuleDef {
            pattern: pattern.to_string(),
            owner_type: OwnerType::Software,
            owner: owner.to_string(),
            part: Part::Body,
            risk: Risk::Review,
            action: Action::ReviewManually,
            group: None,
            reason: None,
            requires_marker: None,
            requires_parent_marker: None,
            priority: 100,
            override_protected: false,
        }
    }

    fn base_env() -> HashMap<&'static str, &'static str> {
        let mut m = HashMap::new();
        m.insert("userprofile", r"C:\Users\Tester");
        m.insert("localappdata", r"C:\Users\Tester\AppData\Local");
        m.insert("appdata", r"C:\Users\Tester\AppData\Roaming");
        m.insert("temp", r"C:\Users\Tester\AppData\Local\Temp");
        m
    }

    /// Helper: lowercase + original segment vectors for a full path.
    fn segs(path: &str) -> (Vec<String>, Vec<String>) {
        let orig: Vec<String> = path.replace('/', "\\").split('\\').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
        let lower: Vec<String> = orig.iter().map(|s| s.to_lowercase()).collect();
        (lower, orig)
    }
    fn matches(rule: &CompiledRule, path: &str) -> Option<Vec<String>> {
        let (lower, orig) = segs(path);
        let lr: Vec<&str> = lower.iter().map(|s| s.as_str()).collect();
        let or: Vec<&str> = orig.iter().map(|s| s.as_str()).collect();
        rule.matches(&lr, &or)
    }

    #[test]
    fn drive_wildcard_is_case_insensitive_and_full_path_only() {
        let env = base_env();
        let (r, _) = compile(&rule(r"?:\Windows", "win"), &env);
        let r = r.unwrap();
        assert!(matches(&r, r"C:\Windows").is_some());
        assert!(matches(&r, r"d:\WINDOWS").is_some());
        assert!(matches(&r, r"C:\Windows\System32").is_none(), "full path match only");
        assert!(matches(&r, r"CC:\Windows").is_none());
        assert!(matches(&r, r"C:\Windows.old").is_none());
    }

    #[test]
    fn single_star_captures_exactly_one_component() {
        let env = base_env();
        let (r, _) = compile(&rule(r"%LOCALAPPDATA%\Google\Chrome\User Data\*\Cache", "Google Chrome"), &env);
        let r = r.unwrap();
        assert_eq!(matches(&r, r"C:\Users\Tester\AppData\Local\Google\Chrome\User Data\Default\Cache"), Some(vec!["Default".to_string()]));
        assert!(matches(&r, r"C:\Users\Tester\AppData\Local\Google\Chrome\User Data\Profile 1\Code Cache").is_none());
        assert!(matches(&r, r"C:\Users\Tester\AppData\Local\Google\Chrome\User Data\A\B\Cache").is_none(), "* must match exactly one level");
    }

    #[test]
    fn multiple_captures_numbered_in_order() {
        let env = base_env();
        let (r, _) = compile(&rule(r"E:\Data\*\Builds\*", "{2}-{1}"), &env);
        let r = r.unwrap();
        let caps = matches(&r, r"e:\data\Alpha\builds\Beta").expect("should match");
        assert_eq!(caps, vec!["Alpha".to_string(), "Beta".to_string()]);
        assert_eq!(expand_owner(&r.owner, &caps), "Beta-Alpha");
    }

    #[test]
    fn double_star_matches_zero_one_or_many_levels() {
        let env = base_env();
        let (r, _) = compile(&rule(r"**\steamapps\shadercache", "shader"), &env);
        let r = r.unwrap();
        assert!(matches(&r, r"D:\steamapps\shadercache").is_some(), "zero levels");
        assert!(matches(&r, r"D:\SteamLibrary\steamapps\shadercache").is_some(), "one level");
        assert!(matches(&r, r"E:\Games\Steam\Library\steamapps\shadercache").is_some(), "many levels");
        assert!(matches(&r, r"D:\steamapps\shadercache2").is_none());
    }

    #[test]
    fn double_star_after_drive_wildcard_with_capture() {
        let env = base_env();
        let (r, _) = compile(&rule(r"?:\**\Epic Games\*", "Epic"), &env);
        let r = r.unwrap();
        assert_eq!(matches(&r, r"D:\Program Files\Epic Games\Hades"), Some(vec!["Hades".to_string()]));
        assert_eq!(matches(&r, r"E:\Epic Games\RocketLeague"), Some(vec!["RocketLeague".to_string()]));
    }

    #[test]
    fn steam_common_captures_game_name() {
        let env = base_env();
        let (r, _) = compile(&rule(r"**\steamapps\common\*", "{1}"), &env);
        let r = r.unwrap();
        assert_eq!(matches(&r, r"D:\SteamLibrary\steamapps\common\Stardew Valley"), Some(vec!["Stardew Valley".to_string()]));
        assert_eq!(expand_owner(&r.owner, &matches(&r, r"D:\SteamLibrary\steamapps\common\Stardew Valley").unwrap()), "Stardew Valley");
    }

    #[test]
    fn component_glob_matches_within_single_component() {
        let env = base_env();
        let (r, _) = compile(&rule(r"%LOCALAPPDATA%\Packages\CanonicalGroupLimited*", "WSL"), &env);
        let r = r.unwrap();
        assert!(matches(&r, r"C:\Users\Tester\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc").is_some());
        assert!(matches(&r, r"C:\Users\Tester\AppData\Local\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe").is_none());
        assert!(matches(&r, r"C:\Users\Tester\AppData\Local\Packages").is_none());
    }

    #[test]
    fn chinese_paths_and_case_preserving_captures() {
        let env = base_env();
        let (r, _) = compile(&rule(r"E:\资料\*", "{1}"), &env);
        let r = r.unwrap();
        let caps = matches(&r, r"e:\资料\备份 2026").expect("chinese match");
        assert_eq!(expand_owner(&r.owner, &caps), "备份 2026", "original case preserved");
        let (r2, _) = compile(&rule(r"E:\DATA\*", "{1}"), &env);
        let r2 = r2.unwrap();
        let caps2 = matches(&r2, r"E:\Data\MyFolder").expect("case-insensitive match");
        assert_eq!(caps2, vec!["MyFolder".to_string()], "capture keeps original case");
    }

    #[test]
    fn env_expansion_is_case_insensitive_and_unset_var_skips_with_warning() {
        let mut env = base_env();
        env.insert("temp", r"D:\Temp");
        let (r, w) = compile(&rule(r"%temp%\*", "tmp"), &env);
        assert!(w.is_empty());
        assert_eq!(r.unwrap().expanded, r"D:\Temp\*");
        let (r, _w) = compile(&rule(r"%LOCALAPPDATA%\pip\cache", "pip"), &env);
        assert!(r.is_some());
        let empty: HashMap<&str, &str> = HashMap::new();
        let (r, w) = compile(&rule(r"%USERPROFILE%\Downloads", "下载"), &empty);
        assert!(r.is_none(), "rule with missing env var must be skipped");
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("USERPROFILE"));
    }

    #[test]
    fn expanded_literal_segments_match_and_regex_meta_chars_are_literal() {
        let mut env = base_env();
        env.insert("programfiles(x86)", r"C:\Program Files (x86)");
        let (r, _) = compile(&rule(r"%ProgramFiles(x86)%\*", "{1}"), &env);
        let r = r.unwrap();
        assert_eq!(matches(&r, r"c:\program files (x86)\7-Zip"), Some(vec!["7-Zip".to_string()]));
        assert!(matches(&r, r"C:\Program Files\7-Zip").is_none());
    }

    #[test]
    fn requires_marker_bits_are_enforced() {
        let env = base_env();
        let mut def = rule(r"E:\work\*\target", "target");
        def.requires_parent_marker = Some(vec!["Cargo.toml".to_string()]);
        let (r, _) = compile(&def, &env);
        let r = r.unwrap();
        let caps = matches(&r, r"E:\work\proj\target").unwrap();
        assert_eq!(r.markers_ok(0, MARKER_CARGO_TOML), true);
        assert_eq!(r.markers_ok(0, MARKER_PACKAGE_JSON), false);
        assert_eq!(r.markers_ok(MARKER_PACKAGE_JSON, MARKER_CARGO_TOML), true);
        let _ = caps;
    }

    #[test]
    fn invalid_patterns_and_markers_are_rejected() {
        let env = base_env();
        let mut bad = rule(r"E:\a\**b", "x");
        let lookup = |name: &str| env.get(name.to_lowercase().as_str()).map(|s| s.to_string());
        let mut w = Vec::new();
        assert!(compile_with_env(&bad, RuleSource::User, 0, 100, &lookup, &mut w).is_err());
        bad.pattern = r"E:\ok\*".to_string();
        bad.requires_marker = Some(vec!["definitely_not_a_marker".to_string()]);
        assert!(compile_with_env(&bad, RuleSource::User, 0, 100, &lookup, &mut w).is_err());
        bad.requires_marker = None;
        assert!(compile_with_env(&bad, RuleSource::User, 0, 100, &lookup, &mut w).unwrap().is_some());
    }

    #[test]
    fn user_rule_files_load_and_report_errors() {
        let dir = std::env::temp_dir().join(format!("ark-rules-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.json");
        std::fs::write(
            &good,
            r#"{
              "protected_paths": ["D:\\MyImportant\\*"],
              "rules": [
                {"pattern": "D:\\Projects\\*", "owner_type": "project", "owner": "{1}", "part": "other", "risk": "review", "action": "none", "priority": 0, "reason": "自定义项目目录"}
              ]
            }"#,
        )
        .unwrap();
        let set = load_rule_set(Some(&good)).expect("valid user rules should load");
        assert_eq!(set.user_count, 2, "protected_paths + rules");
        let p1 = set.rules.iter().find(|r| r.risk == Risk::Protected && r.source == RuleSource::User).expect("protected rule");
        assert_eq!(p1.priority, 1, "protected_paths priority is 1");
        assert_eq!(p1.owner, "MyImportant");
        let proj = set.rules.iter().find(|r| r.owner_type == OwnerType::Project).unwrap();
        assert_eq!(proj.priority, 1, "user priority clamped up to 1");
        assert!(set.builtin_count >= 80, "builtin rule count {}", set.builtin_count);

        let bad_json = dir.join("bad.json");
        std::fs::write(&bad_json, "{ not json").unwrap();
        let e = load_rule_set(Some(&bad_json)).err().expect("bad JSON must fail");
        assert!(e.contains("JSON"), "{e}");

        let bad_pattern = dir.join("bad-pattern.json");
        std::fs::write(&bad_pattern, r#"{"rules":[{"pattern":"E:\\a\\**b","owner_type":"software","owner":"x","part":"body","risk":"low","action":"none"}]}"#).unwrap();
        assert!(load_rule_set(Some(&bad_pattern)).is_err());

        let bad_field = dir.join("bad-field.json");
        std::fs::write(&bad_field, r#"{"rules":[{"pattern":"E:\\x","owner_type":"software","owner":"x","part":"body","risk":"low","action":"none","pattrn":"typo"}]}"#).unwrap();
        assert!(load_rule_set(Some(&bad_field)).is_err(), "unknown field must be rejected");

        let missing = dir.join("__missing__.json");
        assert!(load_rule_set(Some(&missing)).is_err());

        // The shipped example must be directly usable.
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/user-rules.example.json");
        let set = load_rule_set(Some(&example)).expect("user-rules.example.json should load");
        assert_eq!(set.user_count, 5, "2 protected_paths + 3 rules");
    }

    #[test]
    fn builtin_rules_cover_required_anchors() {
        let set = load_rule_set(None).expect("builtin rules must load on this host");
        let has = |pat_suffix: &str, ot: OwnerType, risk: Risk, action: Action| {
            set.rules.iter().any(|r| r.expanded.to_lowercase().ends_with(pat_suffix) && r.owner_type == ot && r.risk == risk && r.action == action)
        };
        assert!(has(r"?:\windows", OwnerType::System, Risk::Protected, Action::None));
        assert!(has(r"?:\hiberfil.sys", OwnerType::System, Risk::Protected, Action::SystemTool));
        assert!(has(r"?:\windows.old", OwnerType::System, Risk::Review, Action::SystemTool));
        assert!(has(r"?:\$recycle.bin", OwnerType::RecycleBin, Risk::Low, Action::EmptyRecycleBin));
        assert!(has(r"\temp", OwnerType::Software, Risk::Low, Action::DeleteContents));
        assert!(has(r"\steamapps\shadercache", OwnerType::Software, Risk::Low, Action::DeleteContents));
        assert!(has(r"\.m2\repository", OwnerType::Software, Risk::Review, Action::DeleteContents));
        assert!(has(r"\.conda\envs\*", OwnerType::Software, Risk::Review, Action::ReviewManually));
        assert!(has(r"\.cache\huggingface", OwnerType::AiModel, Risk::Review, Action::ReviewManually));
        assert!(has(r"\steamapps\common\*", OwnerType::Game, Risk::High, Action::Uninstall));
        assert!(has(r"?:\**\steam", OwnerType::Software, Risk::High, Action::Uninstall));
        assert!(has(r"\documents\wechat files", OwnerType::Software, Risk::Review, Action::ReviewManually));
        assert!(set.rules.iter().any(|r| r.priority == 700 && r.part == Part::Download && r.action == Action::ReviewManually && r.owner_type == OwnerType::UserFiles));
        assert!(has(r"?:\program files\*", OwnerType::Software, Risk::High, Action::Uninstall));
        assert!(has(r"?:\programdata\*", OwnerType::Software, Risk::High, Action::None));
        // Priority tiering
        assert!(set.rules.iter().all(|r| r.priority >= 1));
        let prio_of = |pat: &str| set.rules.iter().find(|r| r.expanded.eq_ignore_ascii_case(pat)).map(|r| r.priority);
        assert_eq!(prio_of(r"?:\Windows"), Some(10));
        assert_eq!(prio_of(r"?:\pagefile.sys"), Some(10));
    }

    #[test]
    fn self_protection_roots_are_dynamic_and_reject_generic_protected_paths() {
        let roots = self_protection_roots();
        let exe = std::env::current_exe().expect("current exe");
        let exe_dir = exe.parent().expect("exe dir");
        assert!(roots.iter().any(|r| r == exe_dir), "running exe dir must be protected: {roots:?}");
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("repo root");
        assert!(roots.iter().any(|r| r == repo), "workspace root containing engine/Cargo.toml must be protected: {roots:?}");
        assert!(is_hardcoded_protected_path(r"C:\Windows"));
        assert!(is_hardcoded_protected_path(r"C:\Windows\System32"));
        assert!(is_hardcoded_protected_path(r"D:\ARK-Storage-Quarantine"));
        assert!(is_hardcoded_protected_path(r"D:\ARK-Storage-Quarantine\plan-1\sub"));
        assert!(is_hardcoded_protected_path(&format!(r"{}\engine", repo.display())));
        assert!(is_hardcoded_protected_path(&format!(r"{}\target\debug\ark-storage.exe", exe_dir.display())));
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let target = Path::new(&local).join("ARK-Storage").join("user-rules.json");
            assert!(is_hardcoded_protected_path(&target.to_string_lossy()), "LOCALAPPDATA app dir must be protected");
        }
        assert!(!is_hardcoded_protected_path(r"D:\Projects\RawData"));
        assert!(!is_hardcoded_protected_path(r"C:\Data\Temp"));
        assert!(!is_hardcoded_protected_path(r"D:\ARK-Storage-Test\work"));
    }

    fn mf_temp_dir(tag: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("ark-storage-mf-rules-{tag}-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn req(mode: &str, path: &str) -> AddUserRuleRequest {
        AddUserRuleRequest {
            mode: mode.to_string(),
            path: path.to_string(),
            owner_type: None,
            owner: None,
            part: None,
            reason: None,
        }
    }

    #[test]
    fn user_rule_add_protect_classify_and_delete_roundtrip_atomic() {
        let dir = mf_temp_dir("roundtrip");
        let path = dir.join("nested").join("user-rules.json");
        let empty = read_user_rules_file(&path).expect("missing file is empty");
        assert!(empty.protected_paths.is_empty() && empty.rules.is_empty());

        let f = add_user_rule(&path, req("protect", "d:/MyDocs/")).expect("add protect");
        assert_eq!(f.protected_paths, vec![r"D:\MyDocs".to_string()]);
        let f = add_user_rule(&path, req("protect", r"d:\mydocs")).expect("dedup protect");
        assert_eq!(f.protected_paths.len(), 1, "case-insensitive de-dup");

        let mut classify = req("classify", r"e:\MyGame");
        classify.owner_type = Some("game".to_string());
        classify.owner = Some(" 我的游戏 ".to_string());
        classify.part = Some("body".to_string());
        classify.reason = Some(" 单机游戏目录 ".to_string());
        let f = add_user_rule(&path, classify.clone()).expect("add classify");
        assert_eq!(f.rules.len(), 1);
        let r = &f.rules[0];
        assert_eq!(r.pattern, r"E:\MyGame");
        assert_eq!(r.owner_type, OwnerType::Game);
        assert_eq!(r.owner, "我的游戏");
        assert_eq!(r.part, Part::Body);
        assert_eq!(r.risk, Risk::Review);
        assert_eq!(r.action, Action::None);
        assert!(!r.override_protected);
        assert_eq!(r.priority, 50);
        assert_eq!(r.reason.as_deref(), Some("单机游戏目录"));
        assert!(r.requires_marker.is_none() && r.requires_parent_marker.is_none());

        // 同一路径再次归类应就地更新而非重复堆积
        classify.owner = Some("改名游戏".to_string());
        let f = add_user_rule(&path, classify).expect("update classify");
        assert_eq!(f.rules.len(), 1);
        assert_eq!(f.rules[0].owner, "改名游戏");

        let on_disk = read_user_rules_file(&path).expect("read back");
        assert_eq!(on_disk.protected_paths.len(), 1);
        assert_eq!(on_disk.rules.len(), 1);
        let entries: Vec<_> = std::fs::read_dir(path.parent().unwrap()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(entries, vec!["user-rules.json".to_string()], "no leftover temp files: {entries:?}");

        let set = load_rule_set(Some(&path)).expect("saved rules compile");
        assert_eq!(set.user_count, 2);

        let f = delete_user_rule(&path, "protected_path", 0).expect("delete protected");
        assert!(f.protected_paths.is_empty() && f.rules.len() == 1);
        let f = delete_user_rule(&path, "rule", 0).expect("delete rule");
        assert!(f.rules.is_empty());
        assert!(delete_user_rule(&path, "rule", 0).is_err(), "out-of-bounds delete rejected");
        assert!(delete_user_rule(&path, "protected_path", 0).is_err());
        assert!(delete_user_rule(&path, "unknown", 0).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_rule_add_rejects_drive_roots_hardcoded_protected_and_invalid_fields() {
        let dir = mf_temp_dir("reject");
        let path = dir.join("user-rules.json");
        for bad in [r"C:\", "c:/", r"\\server\share\docs", r"E:\Data\..\Windows", "E:\\A\"B", "E:\\A\nB", r"relative\path"] {
            let e = add_user_rule(&path, req("protect", bad)).err().unwrap_or_else(|| panic!("protect must reject {bad:?}"));
            assert!(!e.is_empty());
        }
        let mut protected: Vec<String> = vec![
            r"C:\Windows".to_string(),
            r"c:\windows\system32".to_string(),
            r"D:\ARK-Storage-Quarantine".to_string(),
            r"D:\ARK-Storage-Quarantine\plan-1\sub".to_string(),
        ];
        for root in self_protection_roots() {
            let s = root.to_string_lossy().into_owned();
            if !s.is_empty() {
                protected.push(s.clone());
                protected.push(format!("{s}\\nested"));
            }
        }
        for bad in protected {
            let mut c = req("classify", &bad);
            c.owner_type = Some("project".to_string());
            c.owner = Some("测试项目".to_string());
            assert!(add_user_rule(&path, c).is_err(), "classify must reject hardcoded protected {bad}");
        }
        let base = |mode: &str| AddUserRuleRequest {
            mode: mode.to_string(),
            path: r"D:\SafeArea\Demo".to_string(),
            owner_type: Some("project".to_string()),
            owner: Some("Demo".to_string()),
            part: Some("other".to_string()),
            reason: None,
        };
        let mut c = base("classify");
        c.owner_type = Some("system".to_string());
        assert!(add_user_rule(&path, c).is_err());
        let mut c = base("classify");
        c.owner = Some("   ".to_string());
        assert!(add_user_rule(&path, c).is_err());
        let mut c = base("classify");
        c.owner = Some("a".repeat(101));
        assert!(add_user_rule(&path, c).is_err());
        let mut c = base("classify");
        c.owner = Some("bad\nname".to_string());
        assert!(add_user_rule(&path, c).is_err());
        let mut c = base("classify");
        c.part = Some("cache".to_string());
        assert!(add_user_rule(&path, c).is_err());
        let mut c = base("classify");
        c.reason = Some("bad\treason".to_string());
        assert!(add_user_rule(&path, c).is_err());
        assert!(add_user_rule(&path, base("other")).is_err());
        assert!(!path.exists(), "rejected requests must never create/modify the rules file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rule_set_none_auto_loads_localappdata_user_rules() {
        struct LocalAppDataGuard(Option<std::ffi::OsString>);
        impl Drop for LocalAppDataGuard {
            fn drop(&mut self) {
                match &self.0 {
                    Some(v) => std::env::set_var("LOCALAPPDATA", v),
                    None => std::env::remove_var("LOCALAPPDATA"),
                }
            }
        }
        let dir = mf_temp_dir("auto");
        let rules_path = dir.join("ARK-Storage").join("user-rules.json");
        add_user_rule(&rules_path, req("protect", r"D:\AutoProtected")).expect("write protect");
        let mut c = req("classify", r"D:\AutoClassified");
        c.owner_type = Some("ai_model".to_string());
        c.owner = Some("自动加载模型".to_string());
        c.part = Some("model".to_string());
        add_user_rule(&rules_path, c).expect("write classify");

        let _guard = LocalAppDataGuard(std::env::var_os("LOCALAPPDATA"));
        std::env::set_var("LOCALAPPDATA", &dir);
        let set = load_rule_set(None).expect("auto load");
        assert_eq!(set.user_count, 2, "auto-loaded protected_path + rule");
        assert!(set.rules.iter().any(|r| r.risk == Risk::Protected && r.source == RuleSource::User && r.expanded.eq_ignore_ascii_case(r"D:\AutoProtected")));
        let cls = set.rules.iter().find(|r| r.owner == "自动加载模型").expect("custom classify rule loaded");
        assert_eq!(cls.owner_type, OwnerType::AiModel);
        assert_eq!(cls.part, Part::Model);
        assert_eq!(cls.priority, 50);
        assert_eq!(cls.risk, Risk::Review);
        assert_eq!(cls.action, Action::None);

        drop(_guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glob_component_basics() {
        assert!(glob_component("canonicalgrouplimited*", "canonicalgrouplimited.ubuntu_123"));
        assert!(glob_component("*cache*", "mycachefiles"));
        assert!(glob_component("abc*", "abc"));
        assert!(!glob_component("abc*def", "abcxdefx"));
        assert!(glob_component("abc*def", "abcxxdef"));
        assert!(!glob_component("abc", "abcd"));
    }
}