// End-to-end CLI tests for `ark-storage analyze` against sandbox/MA-fixture.
// The fixture must be created first via engine/make-ma-fixture.ps1 (create-only).
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_ark-storage")
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("sandbox").join("MA-fixture")
}

fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ark-ma-it-{}-{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).expect("create temp dir");
    d
}

fn run_analyze(args: &[&str]) -> std::process::Output {
    Command::new(exe()).arg("analyze").args(args).output().expect("spawn ark-storage")
}

#[test]
fn ma_fixture_analyze_reports_expected_classification_and_invariants() {
    let fx = fixture();
    assert!(fx.is_dir(), "MA-fixture missing: run engine/make-ma-fixture.ps1 first ({})", fx.display());
    let tmp = tmp_dir("ok");
    let out = tmp.join("analyze.json");
    let out_str = out.to_string_lossy().into_owned();
    let fx_str = fx.to_string_lossy().into_owned();
    let res = run_analyze(&[&fx_str, "--out", &out_str, "--min-suggest-mb", "0", "--file-node-mb", "0", "--top", "50"]);
    let stderr = String::from_utf8_lossy(&res.stderr).into_owned();
    assert_eq!(res.status.code(), Some(0), "analyze should exit 0; stderr={stderr}");
    assert!(out.is_file(), "output JSON must exist");
    let json: Value = serde_json::from_str(&fs::read_to_string(&out).expect("read output")).expect("valid JSON");

    assert_eq!(json["schema"], "ark-analysis");
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["engine_version"], env!("CARGO_PKG_VERSION"));

    // Roots: single complete root with fixture file/dir counts (dirs exclude the synthetic root node).
    let roots = json["roots"].as_array().unwrap();
    assert_eq!(roots.len(), 1);
    let root = &roots[0];
    assert_eq!(root["status"], "complete");
    assert_eq!(root["files"], 11);
    assert_eq!(root["dirs"], 17);
    assert_eq!(root["inaccessible_dirs"], 0);
    assert_eq!(root["unaccounted"], 0, "non-drive root has no unaccounted value");
    let scanned_unique = root["scanned_unique_alloc"].as_u64().unwrap();
    assert!(scanned_unique > 0);

    // owner_types: fixed 9 types in order + unaccounted pseudo row; invariant sum == scanned unique allocation.
    let ots = json["owner_types"].as_array().unwrap();
    assert_eq!(ots.len(), 10);
    let expected_order = ["system", "game", "software", "project", "ai_model", "user_files", "recycle_bin", "ark", "unknown", "unaccounted"];
    for (row, key) in ots.iter().zip(expected_order.iter()) {
        assert_eq!(row["type"], *key);
    }
    assert!(ots[9]["label_zh"].as_str().unwrap().contains("未统计"));
    let sum: u64 = ots[..9].iter().map(|r| r["unique_alloc"].as_u64().unwrap()).sum();
    assert_eq!(sum, scanned_unique, "owner_types sum must equal scanned_unique_alloc exactly");
    let unknown_alloc = ots[8]["unique_alloc"].as_u64().unwrap();
    assert!(unknown_alloc > 0, "fake-target and models dir belong to unknown");
    assert_eq!(ots[3]["unique_alloc"].as_u64().unwrap() > 0, true, "project allocations exist");
    assert_eq!(ots[1]["unique_alloc"].as_u64().unwrap() > 0, true, "game allocations exist");
    assert_eq!(ots[4]["unique_alloc"].as_u64().unwrap() > 0, true, "ai_model allocations exist");

    // assets: everything is listed (small fixture < top 50), so asset sums must also match scanned_unique_alloc.
    let assets = json["assets"].as_array().unwrap();
    let asset_sum: u64 = assets.iter().map(|a| a["unique_alloc"].as_u64().unwrap()).sum();
    assert_eq!(asset_sum, scanned_unique, "assets sum must equal scanned_unique_alloc exactly");
    let asset = |owner: &str| -> &Value { assets.iter().find(|a| a["owner"] == owner).unwrap_or_else(|| panic!("asset {owner} missing: {assets:?}")) };
    let parts = |a: &Value, k: &str| a["parts"][k].as_u64().unwrap();
    let sum_parts = |a: &Value| -> u64 { ["body", "data", "cache", "build", "download", "model", "other"].iter().map(|k| parts(a, k)).sum() };

    // Python project with node_modules: one asset, parts split into build (node_modules) and other (package.json).
    let pn = asset("proj-node");
    assert_eq!(pn["owner_type"], "project");
    assert_eq!(pn["risk_max"], "review", "project class itself is review; node_modules is low");
    assert!(parts(pn, "build") > 0, "node_modules goes to build part");
    assert!(parts(pn, "other") > 0, "package.json goes to other part");
    assert_eq!(sum_parts(pn), pn["unique_alloc"].as_u64().unwrap());
    assert!(!pn["locations"].as_array().unwrap().is_empty() && pn["locations"].as_array().unwrap().len() <= 8);

    let pr = asset("proj-rust");
    assert_eq!(pr["owner_type"], "project");
    assert_eq!(pr["risk_max"], "review");
    assert!(parts(pr, "build") > 0);
    assert!(parts(pr, "other") > 0);
    assert_eq!(sum_parts(pr), pr["unique_alloc"].as_u64().unwrap());

    let vp = asset("venvproj");
    assert_eq!(vp["owner_type"], "project");
    assert!(parts(vp, "build") > 0, ".venv is build");
    assert!(parts(vp, "other") > 0, "pyproject.toml is other");

    let gx = asset("GameX");
    assert_eq!(gx["owner_type"], "game");
    assert_eq!(gx["group"], "Steam 游戏");
    assert_eq!(gx["risk_max"], "high");
    assert_eq!(parts(gx, "body"), gx["unique_alloc"].as_u64().unwrap());

    let mdl = asset("AI 模型权重文件");
    assert_eq!(mdl["owner_type"], "ai_model");
    assert_eq!(mdl["risk_max"], "review");
    assert_eq!(parts(mdl, "model"), mdl["unique_alloc"].as_u64().unwrap());
    assert_eq!(mdl["unique_alloc"].as_u64().unwrap(), 65536, "m.gguf allocation");

    // fake-target\target must stay unknown (no Cargo.toml -> not build): its asset owner is the top-level dir path.
    let fake = assets
        .iter()
        .find(|a| a["owner"].as_str().unwrap_or("").to_lowercase().ends_with("\\fake-target"))
        .unwrap_or_else(|| panic!("fake-target asset missing: {assets:?}"));
    assert_eq!(fake["owner_type"], "unknown");
    assert_eq!(parts(fake, "build"), 0, "target without Cargo.toml must not be classified as build");
    assert!(parts(fake, "other") > 0);

    // suggestions: expectations on content, dedup and order.
    let sugg = json["suggestions"].as_array().unwrap();
    let paths: Vec<String> = sugg.iter().map(|s| s["path"].as_str().unwrap().replace('/', "\\").to_lowercase()).collect();
    let find = |needle: &str| -> Vec<&Value> {
        sugg.iter().filter(|s| s["path"].as_str().unwrap().to_lowercase().contains(needle)).collect()
    };
    let nm = find(r"proj-node\node_modules");
    assert_eq!(nm.len(), 1, "only the outermost node_modules is suggested; got {:?}", paths);
    assert_eq!(sugg.iter().filter(|s| s["path"].as_str().unwrap().to_lowercase().contains("node_modules")).count(), 1, "only the outermost node_modules is suggested: {:?}", paths);
    assert_eq!(nm[0]["risk"], "low");
    assert_eq!(nm[0]["action"], "delete_dir");
    assert_eq!(nm[0]["owner"], "proj-node");
    assert_eq!(nm[0]["owner_type"], "project");
    assert_eq!(nm[0]["part"], "build");
    assert!(nm[0]["estimated_reclaim_bytes"].as_u64().unwrap() > 0);
    assert!(nm[0]["reason"].as_str().unwrap().contains("npm/pnpm install"));
    // estimated reclaim of node_modules includes nested x + y files.
    let rust: Vec<_> = sugg.iter().filter(|s| s["path"].as_str().unwrap().to_lowercase().ends_with(r"proj-rust\target")).collect();
    assert_eq!(rust.len(), 1);
    assert_eq!(rust[0]["risk"], "low");
    assert_eq!(rust[0]["action"], "delete_dir");
    assert!(rust[0]["reason"].as_str().unwrap().contains("cargo build"));
    assert!(rust[0]["estimated_reclaim_bytes"].as_u64().unwrap() >= 4096);
    let venv: Vec<_> = sugg.iter().filter(|s| s["path"].as_str().unwrap().to_lowercase().ends_with(r"venvproj\.venv")).collect();
    assert_eq!(venv.len(), 1);
    assert_eq!(venv[0]["action"], "delete_dir");
    assert!(venv[0]["reason"].as_str().unwrap().contains("依赖文件重建"));
    let model: Vec<_> = sugg.iter().filter(|s| s["path"].as_str().unwrap().to_lowercase().ends_with(r"models\m.gguf")).collect();
    assert_eq!(model.len(), 1);
    assert_eq!(model[0]["risk"], "review");
    assert_eq!(model[0]["action"], "review_manually");
    assert_eq!(model[0]["owner_type"], "ai_model");
    assert_eq!(model[0]["part"], "model");
    // Not suggested: fake-target anywhere, GameX (high/uninstall), project dirs themselves (review/none).
    assert!(sugg.iter().all(|s| !s["path"].as_str().unwrap().to_lowercase().contains("fake-target")), "fake-target must not be suggested: {:?}", paths);
    assert!(sugg.iter().all(|s| !s["path"].as_str().unwrap().to_lowercase().contains("gamex")), "game is high/uninstall, not a suggestion");
    assert!(sugg.iter().all(|s| !s["path"].as_str().unwrap().to_lowercase().ends_with(r"\proj-node") && !s["path"].as_str().unwrap().to_lowercase().ends_with(r"\proj-rust") && !s["path"].as_str().unwrap().to_lowercase().ends_with(r"\venvproj")));
    // Ordering: all low before all review; within the same risk estimated_reclaim_bytes descending.
    let mut seen_review = false;
    let mut last_est_low = u64::MAX;
    let mut last_est_review = u64::MAX;
    for s in sugg {
        let risk = s["risk"].as_str().unwrap();
        let est = s["estimated_reclaim_bytes"].as_u64().unwrap();
        match risk {
            "low" => {
                assert!(!seen_review, "low suggestions must come before review");
                assert!(est <= last_est_low, "low suggestions sorted by estimated desc");
                last_est_low = est;
            }
            "review" => {
                seen_review = true;
                assert!(est <= last_est_review, "review suggestions sorted by estimated desc");
                last_est_review = est;
            }
            other => panic!("unexpected suggestion risk {other}"),
        }
        assert!(!s["note"].as_str().unwrap().is_empty());
    }
    assert_eq!(sugg.len(), 4, "expected exactly 4 suggestions: node_modules, target, .venv, m.gguf; got {:?}", paths);

    // top_dirs / top_files use subtree totals; top_files only standalone NODE_FILE nodes (threshold 0 => all).
    let dirs = json["top_dirs"].as_array().unwrap();
    assert!(!dirs.is_empty());
    assert!(dirs.iter().all(|d| !Path::new(d["path"].as_str().unwrap()).parent().is_none()), "synthetic root excluded from top_dirs");
    let top_alloc: Vec<u64> = dirs.iter().map(|d| d["unique_alloc"].as_u64().unwrap()).collect();
    assert!(top_alloc.windows(2).all(|w| w[0] >= w[1]), "top_dirs sorted desc");
    let files = json["top_files"].as_array().unwrap();
    assert_eq!(files[0]["path"].as_str().unwrap().to_lowercase().rsplit('\\').next().unwrap(), "m.gguf", "largest file is m.gguf");
    assert_eq!(files[0]["owner_type"], "ai_model");
    assert_eq!(files[0]["unique_alloc"].as_u64().unwrap(), 65536);
    assert!(files.iter().all(|f| f["unique_alloc"].as_u64().unwrap() > 0));

    assert_eq!(json["errors_sample"].as_array().unwrap().len(), 0);
    let notes = json["notes"].as_array().unwrap();
    assert!(notes.len() >= 5);
    assert!(json["rules"]["builtin_count"].as_u64().unwrap() >= 80);
    assert!(json["rules"]["user_count"].as_u64().unwrap() == 0);
}

#[test]
fn bad_or_missing_rules_file_exits_2_without_touching_output() {
    let fx = fixture();
    assert!(fx.is_dir(), "MA-fixture missing: run engine/make-ma-fixture.ps1 first");
    let tmp = tmp_dir("badrules");
    let fx_str = fx.to_string_lossy().into_owned();

    let bad = tmp.join("bad.json");
    fs::write(&bad, "{ this is not valid json").unwrap();
    let out = tmp.join("out-bad.json");
    let res = run_analyze(&[&fx_str, "--rules", &bad.to_string_lossy(), "--out", &out.to_string_lossy(), "--quiet"]);
    let stderr = String::from_utf8_lossy(&res.stderr).into_owned();
    assert_eq!(res.status.code(), Some(2), "bad --rules must exit 2; stderr={stderr}");
    assert!(!out.exists(), "no output file may be created on argument errors");
    assert!(stderr.contains("JSON") || stderr.contains("规则"), "stderr should explain the rule error: {stderr}");

    // Semantically invalid rule (unknown marker) also exits 2.
    let bad2 = tmp.join("bad-marker.json");
    fs::write(&bad2, r#"{"rules":[{"pattern":"D:\\X","owner_type":"software","owner":"x","part":"body","risk":"low","action":"none","requires_marker":["no_such_marker"]}]}"#).unwrap();
    let out2 = tmp.join("out-bad2.json");
    let res2 = run_analyze(&[&fx_str, "--rules", &bad2.to_string_lossy(), "--out", &out2.to_string_lossy(), "--quiet"]);
    assert_eq!(res2.status.code(), Some(2), "unknown marker must exit 2: {}", String::from_utf8_lossy(&res2.stderr));
    assert!(!out2.exists());

    // Missing explicit rules file exits 2.
    let missing = tmp.join("does-not-exist.json");
    let out3 = tmp.join("out-missing.json");
    let res3 = run_analyze(&[&fx_str, "--rules", &missing.to_string_lossy(), "--out", &out3.to_string_lossy(), "--quiet"]);
    assert_eq!(res3.status.code(), Some(2), "missing --rules file must exit 2: {}", String::from_utf8_lossy(&res3.stderr));
    assert!(!out3.exists());

    // Invalid arguments: no roots, unknown option.
    let res4 = run_analyze(&["--quiet"]);
    assert_eq!(res4.status.code(), Some(2));
    let res5 = run_analyze(&[&fx_str, "--nonexistent-flag"]);
    assert_eq!(res5.status.code(), Some(2));
}

#[test]
fn existing_out_file_is_refused_with_exit_2_and_left_untouched() {
    let fx = fixture();
    assert!(fx.is_dir(), "MA-fixture missing: run engine/make-ma-fixture.ps1 first");
    let tmp = tmp_dir("existing");
    let out = tmp.join("already.json");
    fs::write(&out, b"KEEP-ME").unwrap();
    let res = run_analyze(&[&fx.to_string_lossy(), "--out", &out.to_string_lossy(), "--quiet"]);
    let stderr = String::from_utf8_lossy(&res.stderr).into_owned();
    assert_eq!(res.status.code(), Some(2), "existing --out must be refused with exit 2; stderr={stderr}");
    assert_eq!(fs::read(&out).unwrap(), b"KEEP-ME", "existing output file must not be modified");
}

#[test]
fn partial_scan_exits_3_and_marks_root_partial() {
    let fx = fixture();
    assert!(fx.is_dir(), "MA-fixture missing: run engine/make-ma-fixture.ps1 first");
    let tmp = tmp_dir("partial");
    let out = tmp.join("partial.json");
    let res = run_analyze(&[&fx.to_string_lossy(), "--out", &out.to_string_lossy(), "--max-entries", "3", "--quiet"]);
    let stderr = String::from_utf8_lossy(&res.stderr).into_owned();
    assert_eq!(res.status.code(), Some(3), "entry-limited scan must exit 3; stderr={stderr}");
    let json: Value = serde_json::from_str(&fs::read_to_string(&out).expect("output written even on partial")).expect("valid JSON");
    assert_eq!(json["roots"][0]["status"], "partial");
    // The invariant still holds on partial scans (everything scanned is accounted for).
    let scanned = json["roots"][0]["scanned_unique_alloc"].as_u64().unwrap();
    let sum: u64 = json["owner_types"].as_array().unwrap()[..9].iter().map(|r| r["unique_alloc"].as_u64().unwrap()).sum();
    assert_eq!(sum, scanned);
}

#[test]
fn user_rules_example_loads_and_reports_user_count() {
    let fx = fixture();
    assert!(fx.is_dir(), "MA-fixture missing: run engine/make-ma-fixture.ps1 first");
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules").join("user-rules.example.json");
    let tmp = tmp_dir("userrules");
    let out = tmp.join("user.json");
    let res = run_analyze(&[&fx.to_string_lossy(), "--rules", &example.to_string_lossy(), "--out", &out.to_string_lossy(), "--quiet", "--min-suggest-mb", "0", "--file-node-mb", "0"]);
    let stderr = String::from_utf8_lossy(&res.stderr).into_owned();
    assert_eq!(res.status.code(), Some(0), "example rules should load; stderr={stderr}");
    let json: Value = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(json["rules"]["user_count"], 5, "2 protected_paths + 3 example rules");
    let scanned = json["roots"][0]["scanned_unique_alloc"].as_u64().unwrap();
    let sum: u64 = json["owner_types"].as_array().unwrap()[..9].iter().map(|r| r["unique_alloc"].as_u64().unwrap()).sum();
    assert_eq!(sum, scanned);
}