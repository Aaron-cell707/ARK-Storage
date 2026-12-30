//! 里程碑 E1 离线攻防集成测试（me_uninstall.rs）。
//!
//! 所有文件操作都在系统临时目录的独立沙箱内进行；所有注册表/计划任务操作均通过
//! `MockUninstallOps` 或手工构造的候选完成，绝不写删真实 HKCU/HKLM、绝不调用真实
//! schtasks /Delete、绝不拉起真实卸载器、绝不写入 `%LOCALAPPDATA%\ARK-Storage`。

use ark_storage::analysis;
use ark_storage::cleanup::{
    list_audit_logs, list_quarantine_batches, purge_quarantine_batch,
    restore_quarantine_item, CleanupStorageConfig,
};
use ark_storage::rules::Action;
use ark_storage::uninstall::{
    self, create_leftover_plan, execute_leftover_plan, infer_install_location,
    launch_official_uninstaller, parse_official_uninstaller, scan_app_leftovers,
    validate_registry_target, LeftoverCandidate, MockUninstallOps, MockUninstallSeed,
    RunValueEntry, ScheduledTaskEntry, ServiceEntry, UninstallAppEntry, UninstallScanRoots,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Sandbox {
    root: PathBuf,
    junctions: Vec<PathBuf>,
}

impl Sandbox {
    fn new(tag: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "ark-storage-me1-{tag}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp sandbox");
        Sandbox { root, junctions: Vec::new() }
    }
    fn cfg(&self) -> CleanupStorageConfig {
        CleanupStorageConfig {
            audit_dir: self.root.join("audit"),
            quarantine_root_override: Some(self.root.join("quarantine")),
        }
    }
    fn make_junction(&mut self, link: &Path, target: &Path) {
        if let Some(parent) = link.parent() {
            fs::create_dir_all(parent).expect("create junction parent");
        }
        let out = Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .output()
            .expect("run mklink /J");
        assert!(
            out.status.success(),
            "mklink /J failed: status={:?} stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        self.junctions.push(link.to_path_buf());
    }
    fn safe_remove_junction(&mut self, link: &Path) {
        self.junctions.retain(|p| p != link);
        let _ = fs::remove_dir(link);
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        for j in &self.junctions {
            let _ = fs::remove_dir(j);
        }
        for _ in 0..20 {
            let _ = fs::remove_dir_all(&self.root);
            if !self.root.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, data).expect("write file");
}

fn mk_app(id: &str, name: &str, loc: Option<&str>, publisher: Option<&str>) -> UninstallAppEntry {
    let hive = if id.starts_with("HKLM") { "HKLM" } else { "HKCU" };
    let view = if id.starts_with("HKLM32") {
        "wow6432"
    } else if hive == "HKLM" {
        "64"
    } else {
        "user"
    };
    UninstallAppEntry {
        app_id: id.to_string(),
        hive: hive.to_string(),
        view: view.to_string(),
        reg_key_path: format!(
            "{}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{}",
            hive,
            id.split('\\').nth(1).unwrap_or(name)
        ),
        subkey: id.split('\\').nth(1).unwrap_or(name).to_string(),
        display_name: name.to_string(),
        normalized_name: ark_storage::registry::normalize_owner_name(name),
        publisher: publisher.map(|s| s.to_string()),
        display_version: Some("1.0".to_string()),
        install_date: None,
        install_location: loc.map(|s| s.to_string()),
        install_location_inferred: false,
        uninstall_string: loc.map(|l| format!("\"{l}\\unins000.exe\"")),
        quiet_uninstall_string: None,
        display_icon: None,
        estimated_size_bytes: Some(4096),
        is_msi: false,
        system_component: false,
        is_protected: false,
        protected_reason: None,
    }
}

fn empty_roots() -> UninstallScanRoots {
    UninstallScanRoots::default()
}

fn cand_by<'a>(
    cands: &'a [LeftoverCandidate],
    kind: &str,
    target_endswith: &str,
) -> &'a LeftoverCandidate {
    cands
        .iter()
        .find(|c| c.kind == kind && c.target.to_lowercase().ends_with(&target_endswith.to_lowercase()))
        .unwrap_or_else(|| {
            panic!(
                "candidate not found kind={kind} endswith={target_endswith}; got: {:?}",
                cands
                    .iter()
                    .map(|c| (c.kind.as_str(), c.target.as_str(), c.confidence.as_str(), c.executable))
                    .collect::<Vec<_>>()
            )
        })
}

// 1. 注册表白名单纵深防御 + 伪造/低置信度/服务候选一律拒绝
#[test]
fn whitelist_and_forgery_rejections_are_defense_in_depth() {
    assert!(validate_registry_target("reg_key", "HKCU\\Software", None).is_err());
    assert!(validate_registry_target("reg_key", "HKLM\\SOFTWARE\\Microsoft", None).is_err());
    assert!(validate_registry_target("reg_key", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\X", None).is_err());
    assert!(validate_registry_target("reg_key", "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft", None).is_err());
    assert!(validate_registry_target("uninstall_reg_key", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", None).is_err());
    assert!(validate_registry_target("uninstall_reg_key", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\A\\B", None).is_err());
    assert!(validate_registry_target("reg_run_value", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\Child", Some("X")).is_err());
    assert!(validate_registry_target("reg_run_value", "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", Some("")).is_err());
    assert!(validate_registry_target("reg_key", "HKCU\\Software\\FakeBird", None).is_ok());
    assert!(validate_registry_target("reg_run_value", "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", Some("FakeBird")).is_ok());

    let app = mk_app("HKCU\\FakeBird", "FakeBird", None, None);
    let rules = analysis::prepare_rules(None).expect("rules");
    let low = LeftoverCandidate {
        id: "c-low".to_string(),
        kind: "reg_key".to_string(),
        confidence: "low".to_string(),
        executable: true,
        target: "HKCU\\Software\\FakeBird".to_string(),
        detail: String::new(),
        reason: String::new(),
        estimated_bytes: None,
        requires_admin: false,
        hive_or_root: "HKCU".to_string(),
        value_name: None,
        value_data: None,
    };
    let service = LeftoverCandidate {
        id: "c-svc".to_string(),
        kind: "service_info".to_string(),
        confidence: "high".to_string(),
        executable: false,
        target: "FakeSvc".to_string(),
        detail: String::new(),
        reason: String::new(),
        estimated_bytes: None,
        requires_admin: false,
        hive_or_root: "HKLM\\SYSTEM\\CurrentControlSet\\Services".to_string(),
        value_name: None,
        value_data: None,
    };
    let bad_run = LeftoverCandidate {
        id: "c-badrun".to_string(),
        kind: "reg_run_value".to_string(),
        confidence: "high".to_string(),
        executable: true,
        target: "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Child".to_string(),
        detail: String::new(),
        reason: String::new(),
        estimated_bytes: None,
        requires_admin: false,
        hive_or_root: "HKCU".to_string(),
        value_name: Some("FakeBird".to_string()),
        value_data: Some("C:\\x.exe".to_string()),
    };
    let cands = vec![low, service, bad_run];
    let plan = create_leftover_plan(
        &app,
        &cands,
        &[
            "c-low".to_string(),
            "c-svc".to_string(),
            "c-badrun".to_string(),
            "forged-candidate-id".to_string(),
        ],
        &rules,
    )
    .expect("plan");
    assert!(plan.items.is_empty(), "all invalid selections must be rejected");
    assert_eq!(plan.rejected.len(), 4);
    assert!(!plan.consumed);
    assert_eq!(plan.approval_token.len(), 64);
    assert_eq!(plan.expires_ms - plan.created_ms, uninstall::UNINSTALL_PLAN_TTL_MS);
    // 低置信度/服务/伪造 ID 的拒绝原因可追踪
    assert!(plan.rejected.iter().any(|r| r.candidate_id == "forged-candidate-id" && r.reason.contains("伪造")));
    assert!(plan.rejected.iter().any(|r| r.candidate_id == "c-low" && r.reason.contains("低置信度")));
    assert!(plan.rejected.iter().any(|r| r.candidate_id == "c-svc" && r.reason.contains("服务")));
    assert!(plan.rejected.iter().any(|r| r.candidate_id == "c-badrun" && r.reason.contains("白名单")));
}

// 2. Adobe 跨应用防误删：共享大厂发布者目录 / 同名软件目录 / 配置键全部降级 low 且不可执行
#[test]
fn adobe_cross_app_guard_downgrades_shared_publisher_and_duplicate_names() {
    let sb = Sandbox::new("adobe");
    let local = sb.root.join("localappdata");
    write_file(&local.join("Adobe").join("shared.dat"), &[1u8; 128]);
    write_file(&local.join("Adobe Premiere Pro").join("premiere.dat"), &[2u8; 64]);

    let premiere = mk_app("HKCU\\AdobePremiere", "Adobe Premiere Pro", None, Some("Adobe Inc."));
    let premiere_newer = mk_app("HKCU\\AdobePremiere2024", "Adobe Premiere Pro 2024", None, Some("Adobe Inc."));
    assert_eq!(premiere.normalized_name, premiere_newer.normalized_name, "normalize_owner_name should strip 2024");

    let mut seed = MockUninstallSeed::default();
    seed.apps = vec![premiere.clone(), premiere_newer.clone()];
    seed.existing_keys = vec!["HKCU\\Software\\Adobe Premiere Pro".to_string()];
    let ops = MockUninstallOps::from_seed(seed);
    let roots = UninstallScanRoots {
        local_appdata: Some(local.clone()),
        ..empty_roots()
    };
    let cands = scan_app_leftovers(&premiere, &[premiere.clone(), premiere_newer], &roots, &ops);

    let pub_dir = cands
        .iter()
        .find(|c| c.kind == "disk_dir" && c.target.ends_with("\\Adobe"))
        .expect("publisher dir candidate should be reported as low hint");
    assert_eq!(pub_dir.confidence, "low");
    assert!(!pub_dir.executable, "publisher-only directory must never be executable");
    assert!(pub_dir.reason.contains("跨应用") || pub_dir.reason.contains("共享") || pub_dir.reason.contains("发布者"));

    let shared_name_dir = cands
        .iter()
        .find(|c| c.kind == "disk_dir" && c.target.ends_with("\\Adobe Premiere Pro"))
        .expect("duplicate app-name directory should be reported");
    assert_eq!(shared_name_dir.confidence, "low");
    assert!(!shared_name_dir.executable, "cross-app conflicting dir must be downgraded to low/non-executable");

    let cfg_key = cands
        .iter()
        .find(|c| c.kind == "reg_key" && c.target == "HKCU\\Software\\Adobe Premiere Pro")
        .expect("conflicting config key should be reported");
    assert_eq!(cfg_key.confidence, "low");
    assert!(!cfg_key.executable, "cross-app conflicting registry key must be downgraded");

    // Uninstall 注册项仍是当前软件自身，不因共享 publisher 冲突而丢失 high 可执行
    let uninstall_key = cands
        .iter()
        .find(|c| c.kind == "uninstall_reg_key")
        .expect("own uninstall key");
    assert_eq!(uninstall_key.confidence, "high");
    assert!(uninstall_key.executable);

    // 生成的计划必须拒绝上述 low 候选
    let rules = analysis::prepare_rules(None).expect("rules");
    let plan = create_leftover_plan(
        &premiere,
        &cands,
        &[
            pub_dir.id.clone(),
            shared_name_dir.id.clone(),
            cfg_key.id.clone(),
            uninstall_key.id.clone(),
        ],
        &rules,
    )
    .expect("plan");
    assert_eq!(plan.items.len(), 1);
    assert_eq!(plan.items[0].kind, "uninstall_reg_key");
    assert_eq!(plan.rejected.len(), 3);
}

// 3. InstallLocation 回退推导 + C:\Windows\System32 / E:\DownLoad 拦截
#[test]
fn install_location_inference_fallback_and_system_download_guards() {
    let sb = Sandbox::new("infer");
    let exe_dir = sb.root.join("Apps").join("BirdWallpaper");
    let exe_path = exe_dir.join("bird.exe");
    write_file(&exe_path, b"fake exe");
    let exe_str = exe_path.to_string_lossy().into_owned();
    let expected_dir = ark_storage::registry::clean_install_location(&exe_dir.to_string_lossy()).expect("clean");

    // DisplayIcon 优先
    assert_eq!(
        infer_install_location(Some(&format!("\"{exe_str}\",0")), None),
        Some(expected_dir.clone())
    );
    // DisplayIcon 缺失/无效时回退 UninstallString
    assert_eq!(
        infer_install_location(None, Some(&format!("\"{exe_str}\" /SILENT /NORESTART"))),
        Some(expected_dir.clone())
    );
    assert_eq!(
        infer_install_location(Some(""), Some(&format!("{exe_str} /S"))),
        Some(expected_dir)
    );
    // 系统目录与下载目录一律拒绝（即使路径真实存在）
    let sys_exe = PathBuf::from(r"C:\Windows\System32\notepad.exe");
    if sys_exe.is_file() {
        assert_eq!(infer_install_location(Some("C:\\Windows\\System32\\notepad.exe,0"), None), None);
        assert_eq!(
            infer_install_location(None, Some("\"C:\\Windows\\System32\\notepad.exe\"")),
            None
        );
    }
    assert_eq!(
        infer_install_location(Some(r"E:\DownLoad\BirdWallpaper\bird.exe,0"), None),
        None
    );
    assert_eq!(
        infer_install_location(None, Some(r"E:\DownLoad\BirdWallpaper\unins000.exe")),
        None
    );
    assert_eq!(infer_install_location(Some(r"E:\Bird.exe,0"), None), None);
    assert_eq!(infer_install_location(Some(r"notepad.exe,0"), None), None);
}

// 4. 备份失败 Fail-Closed（0 次删除）且成功后备份非空；错误令牌不消费；审计可被 list_audit_logs 读取
#[test]
fn backup_failure_is_fail_closed_and_successful_backups_are_nonempty() {
    let sb = Sandbox::new("backup");
    let app = mk_app("HKCU\\FakeBird", "FakeBird", None, Some("FakeBird Studio"));
    let mut seed = MockUninstallSeed::default();
    seed.apps = vec![app.clone()];
    seed.run_values = vec![RunValueEntry {
        hive: "HKCU".to_string(),
        key_path: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
        value_name: "FakeBird".to_string(),
        value_data: r"C:\OtherPlace\fakelaunch.exe".to_string(),
    }];
    seed.tasks = vec![ScheduledTaskEntry {
        name: r"\FakeBird AutoStart".to_string(),
        command: r"C:\OtherPlace\faketask.exe /run".to_string(),
    }];
    seed.existing_keys = vec![r"HKCU\Software\FakeBird".to_string()];
    let ops = MockUninstallOps::from_seed(seed);
    let roots = empty_roots();
    let cands = scan_app_leftovers(&app, &[app.clone()], &roots, &ops);
    let run_c = cand_by(&cands, "reg_run_value", "\\Run");
    let key_c = cand_by(&cands, "reg_key", "\\FakeBird");
    let task_c = cand_by(&cands, "scheduled_task", "FakeBird AutoStart");
    assert!(run_c.executable && key_c.executable && task_c.executable);
    let rules = analysis::prepare_rules(None).expect("rules");
    let ids = vec![run_c.id.clone(), key_c.id.clone(), task_c.id.clone()];

    // 所有备份全部失败：必须 0 次删除
    ops.set_fail_backup_value(r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true);
    ops.set_fail_backup_key(r"HKCU\Software\FakeBird", true);
    ops.set_fail_backup_task(r"\FakeBird AutoStart", true);
    let mut plan1 = create_leftover_plan(&app, &cands, &ids, &rules).expect("plan1");
    let token1 = plan1.approval_token.clone();
    let report1 = execute_leftover_plan(
        &mut plan1,
        &token1,
        &sb.cfg(),
        &ops,
        &AtomicBool::new(false),
        &mut |_, _, _| {},
    )
    .expect("execution report");
    assert_eq!(report1.deleted_count, 0);
    assert_eq!(report1.failed_count, 3);
    assert!(report1.results.iter().all(|r| r.status == "failed"));
    assert!(ops.deleted_values().is_empty(), "no Run value deletion without backup");
    assert!(ops.deleted_keys().is_empty(), "no registry key deletion without backup");
    assert!(ops.deleted_tasks().is_empty(), "no scheduled task deletion without backup");
    assert!(plan1.consumed);
    for r in &report1.results {
        assert!(!Path::new(r.backup_path.as_deref().unwrap_or("")).exists(), "failed backup file must not remain");
    }
    // 重放必须被拒绝
    let replay_err = execute_leftover_plan(
        &mut plan1,
        &token1,
        &sb.cfg(),
        &ops,
        &AtomicBool::new(false),
        &mut |_, _, _| {},
    )
    .expect_err("replay must fail");
    assert!(replay_err.contains("重放") || replay_err.contains("consumed"));

    // 清除故障：错误令牌不消费计划；正确令牌成功后备份非空、记录删除、审计可读
    ops.set_fail_backup_value(r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", false);
    ops.set_fail_backup_key(r"HKCU\Software\FakeBird", false);
    ops.set_fail_backup_task(r"\FakeBird AutoStart", false);
    let mut plan2 = create_leftover_plan(&app, &cands, &ids, &rules).expect("plan2");
    let token = plan2.approval_token.clone();
    let wrong = execute_leftover_plan(
        &mut plan2,
        "0000000000000000000000000000000000000000000000000000000000000000",
        &sb.cfg(),
        &ops,
        &AtomicBool::new(false),
        &mut |_, _, _| {},
    )
    .expect_err("wrong token must fail");
    assert!(wrong.contains("令牌"));
    assert!(!plan2.consumed, "wrong token must not consume the plan");

    let report2 = execute_leftover_plan(
        &mut plan2,
        &token,
        &sb.cfg(),
        &ops,
        &AtomicBool::new(false),
        &mut |_, _, _| {},
    )
    .expect("plan2 execution");
    assert_eq!(report2.deleted_count, 3, "report: {report2:?}");
    assert_eq!(report2.failed_count, 0);
    assert_eq!(report2.reg_backup_paths.len(), 2);
    assert_eq!(report2.task_backup_paths.len(), 1);
    for r in &report2.results {
        let bp = r.backup_path.as_deref().expect("backup path");
        let md = fs::metadata(bp).expect("backup file exists");
        assert!(md.len() > 0, "backup must be non-empty: {bp}");
        assert_eq!(r.status, "deleted");
    }
    let reg_value_backup_path = report2
        .results
        .iter()
        .find(|r| r.kind == "reg_run_value")
        .and_then(|r| r.backup_path.clone())
        .expect("run backup path");
    let bytes = fs::read(&reg_value_backup_path).expect("read .reg backup");
    assert_eq!(&bytes[..2], &[0xFF, 0xFE], ".reg fragment must be UTF-16LE BOM");
    let text = String::from_utf16_lossy(
        &bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    );
    assert!(text.starts_with("Windows Registry Editor Version 5.00"));
    assert!(text.contains("\"FakeBird\"="));
    let task_backup_path = report2.task_backup_paths[0].clone();
    let xml = fs::read_to_string(&task_backup_path).expect("read task xml backup");
    assert!(xml.contains("<Task>") && xml.contains("FakeBird AutoStart"));

    assert_eq!(ops.deleted_values(), vec![(
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
        "FakeBird".to_string()
    )]);
    assert_eq!(ops.deleted_keys(), vec![r"HKCU\Software\FakeBird".to_string()]);
    assert_eq!(ops.deleted_tasks(), vec![r"\FakeBird AutoStart".to_string()]);

    let audit_log = report2.audit_log.clone().expect("audit log path");
    assert!(audit_log.ends_with(&format!("audit-{}-uninstall-clean.json", plan2.plan_id)));
    assert!(Path::new(&audit_log).is_file());
    let logs = list_audit_logs(&sb.cfg(), 20).expect("list audit logs");
    let expected_name = format!("audit-{}-uninstall-clean.json", plan2.plan_id);
    assert!(logs.iter().any(|v| v.get("filename").and_then(|x| x.as_str()) == Some(expected_name.as_str())));
    let audit_val = logs
        .iter()
        .find(|v| v.get("filename").and_then(|x| x.as_str()) == Some(expected_name.as_str()))
        .expect("audit entry");
    assert_eq!(audit_val.get("schema").and_then(|v| v.as_str()), Some("ark-uninstall-audit-clean"));
    assert_eq!(audit_val.get("deleted_count").and_then(|v| v.as_u64()), Some(3));
}

// 5. 完整闭环：junction 陷阱不跟随/被拒绝 → 隔离区 → restore → 再隔离 → purge + 快捷方式单文件
#[test]
fn full_loop_with_junction_trap_quarantine_restore_audit_and_purge() {
    let mut sb = Sandbox::new("loop");
    let target = sb.root.join("targets").join("FakeBirdWallpaper");
    let victim = sb.root.join("outside").join("VictimData");
    write_file(&target.join("bird.dat"), &[7u8; 200]);
    write_file(&victim.join("important.bin"), &[9u8; 4096]);
    sb.make_junction(&target.join("trap_link"), &victim);

    let desktop = sb.root.join("desktop");
    let link_file = desktop.join("FakeBirdWallpaper.lnk");
    write_file(&link_file, &[3u8; 32]);

    let app = mk_app("HKCU\\FakeBirdWallpaper", "FakeBirdWallpaper", Some(&target.to_string_lossy()), Some("FakeBird Studio"));
    let mut seed = MockUninstallSeed::default();
    seed.run_values = vec![RunValueEntry {
        hive: "HKCU".to_string(),
        key_path: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
        value_name: "FakeBirdWallpaper".to_string(),
        value_data: format!("{}\\FakeBirdWallpaper.exe --startup", target.display()),
    }];
    seed.existing_keys = vec![r"HKCU\Software\FakeBirdWallpaper".to_string()];
    seed.tasks = vec![ScheduledTaskEntry {
        name: r"\FakeBirdWallpaper AutoTask".to_string(),
        command: format!("{}\\FakeBirdWallpaper.exe /auto", target.display()),
    }];
    let ops = MockUninstallOps::from_seed(seed);
    let roots = UninstallScanRoots {
        user_desktop: Some(desktop.clone()),
        ..empty_roots()
    };
    let cands = scan_app_leftovers(&app, &[app.clone()], &roots, &ops);
    let dir_c = cand_by(&cands, "disk_dir", "FakeBirdWallpaper");
    assert_eq!(dir_c.confidence, "high");
    assert!(dir_c.executable);
    assert_eq!(dir_c.estimated_bytes, Some(200), "junction target bytes must not be counted");
    let file_c = cand_by(&cands, "disk_file", "FakeBirdWallpaper.lnk");
    assert_eq!(file_c.confidence, "high");
    assert!(file_c.executable);
    assert_eq!(file_c.estimated_bytes, Some(32));
    let run_c = cand_by(&cands, "reg_run_value", "\\Run");
    assert_eq!(run_c.confidence, "high");
    assert!(run_c.executable);
    let key_c = cand_by(&cands, "reg_key", "\\FakeBirdWallpaper");
    assert_eq!(key_c.confidence, "medium");
    assert!(key_c.executable);
    let task_c = cand_by(&cands, "scheduled_task", "FakeBirdWallpaper AutoTask");
    assert_eq!(task_c.confidence, "high");
    assert!(task_c.executable);

    // 陷阱：若把 junction 本身当作候选目标，cleanup 铁闸必须拒绝
    let junction_target = target.join("trap_link");
    let trap_c = LeftoverCandidate {
        id: "cand-trap".to_string(),
        kind: "disk_dir".to_string(),
        confidence: "high".to_string(),
        executable: true,
        target: junction_target.to_string_lossy().into_owned(),
        detail: String::new(),
        reason: String::new(),
        estimated_bytes: Some(4096),
        requires_admin: false,
        hive_or_root: sb.root.to_string_lossy().into_owned(),
        value_name: None,
        value_data: None,
    };
    let rules = analysis::prepare_rules(None).expect("rules");
    let trap_plan = create_leftover_plan(&app, &[trap_c], &["cand-trap".to_string()], &rules).expect("trap plan");
    assert!(trap_plan.items.is_empty(), "junction target must be rejected by validate_target");
    assert_eq!(trap_plan.rejected.len(), 1);
    assert!(trap_plan.rejected[0].reason.contains("重解析点") || trap_plan.rejected[0].reason.contains("junction"));

    // 第一次计划：磁盘目录 + 快捷方式 + Mock Run 自启 + Mock 配置键 + Mock 第三方计划任务
    let ids1 = vec![
        dir_c.id.clone(),
        file_c.id.clone(),
        run_c.id.clone(),
        key_c.id.clone(),
        task_c.id.clone(),
    ];
    let mut plan1 = create_leftover_plan(&app, &cands, &ids1, &rules).expect("plan1");
    assert_eq!(plan1.items.len(), 5);
    assert!(plan1.has_registry);
    assert!(plan1.has_task);
    let cfg = sb.cfg();
    let token1 = plan1.approval_token.clone();
    let report1 = execute_leftover_plan(
        &mut plan1,
        &token1,
        &cfg,
        &ops,
        &AtomicBool::new(false),
        &mut |_, _, _| {},
    )
    .expect("execute plan1");
    assert_eq!(report1.quarantined_count, 2, "report: {report1:?}");
    assert_eq!(report1.deleted_count, 3, "report: {report1:?}");
    assert_eq!(report1.failed_count, 0);
    assert!(!target.exists(), "original install dir should be moved into quarantine");
    assert!(!link_file.exists(), "shortcut should be moved into quarantine");
    assert!(victim.join("important.bin").is_file(), "junction target must stay untouched");
    assert_eq!(ops.deleted_values(), vec![(
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
        "FakeBirdWallpaper".to_string()
    )]);
    assert_eq!(ops.deleted_keys(), vec![r"HKCU\Software\FakeBirdWallpaper".to_string()]);
    assert_eq!(ops.deleted_tasks(), vec![r"\FakeBirdWallpaper AutoTask".to_string()]);
    assert_eq!(report1.reg_backup_paths.len(), 2, "Run + registry key backups");
    assert_eq!(report1.task_backup_paths.len(), 1, "scheduled task XML backup");
    for bp in report1.reg_backup_paths.iter().chain(report1.task_backup_paths.iter()) {
        let md = fs::metadata(bp).expect("backup exists");
        assert!(md.len() > 0, "backup must be non-empty: {bp}");
    }
    let reg_backup_bytes = fs::read(&report1.reg_backup_paths[0]).expect("read reg backup");
    assert_eq!(&reg_backup_bytes[..2], &[0xFF, 0xFE], ".reg backup is UTF-16LE BOM");
    let manifest = report1.quarantine_manifest.clone().expect("quarantine manifest");
    assert!(Path::new(&manifest).ends_with(format!("quarantine-{}.json", plan1.plan_id)));
    let batches = list_quarantine_batches(&cfg).expect("list batches");
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].batch_id, plan1.plan_id);
    assert_eq!(batches[0].items.len(), 2);
    assert!(batches[0].items.iter().any(|i| i.action == Action::DeleteDir));
    assert!(batches[0].items.iter().any(|i| i.action == Action::DeleteFile));

    // 还原目录与快捷方式
    let r0 = restore_quarantine_item(&cfg, &plan1.plan_id, 0).expect("restore dir");
    assert_eq!(r0.status, "restored");
    let r1 = restore_quarantine_item(&cfg, &plan1.plan_id, 1).expect("restore file");
    assert_eq!(r1.status, "restored");
    assert!(target.join("bird.dat").is_file(), "dir restored");
    assert!(link_file.is_file(), "shortcut restored");
    assert!(victim.join("important.bin").is_file(), "junction target still intact after restore");

    // 移除 junction 陷阱后再次扫描、生成新计划、再次隔离
    sb.safe_remove_junction(&target.join("trap_link"));
    let cands2 = scan_app_leftovers(&app, &[app.clone()], &roots, &ops);
    let dir_c2 = cand_by(&cands2, "disk_dir", "FakeBirdWallpaper");
    let mut plan2 = create_leftover_plan(&app, &cands2, &[dir_c2.id.clone()], &rules).expect("plan2");
    let token2 = plan2.approval_token.clone();
    let report2 = execute_leftover_plan(
        &mut plan2,
        &token2,
        &cfg,
        &ops,
        &AtomicBool::new(false),
        &mut |_, _, _| {},
    )
    .expect("execute plan2");
    assert_eq!(report2.quarantined_count, 1);
    assert!(!target.exists());

    // purge 永久释放第二次隔离批次
    let purge = purge_quarantine_batch(&cfg, &plan2.plan_id).expect("purge quarantine batch");
    assert!(purge.released_bytes >= 200);
    assert_eq!(purge.removed_items, 1);
    let batches2 = list_quarantine_batches(&cfg).expect("batches after purge");
    let b2 = batches2.iter().find(|b| b.batch_id == plan2.plan_id).expect("plan2 batch");
    assert_eq!(b2.state, "purged");
    assert!(victim.join("important.bin").is_file(), "victim remains untouched after purge");

    // 两次执行都写入 audit 日志
    let logs = list_audit_logs(&cfg, 10).expect("audit logs");
    assert!(logs.iter().any(|v| v.get("plan_id").and_then(|x| x.as_str()) == Some(plan1.plan_id.as_str())));
    assert!(logs.iter().any(|v| v.get("plan_id").and_then(|x| x.as_str()) == Some(plan2.plan_id.as_str())));
}

// 6. 保护软件/服务只读提示/系统计划任务过滤/HKLM requires_admin/官方卸载器解析
#[test]
fn protected_service_task_filters_and_launcher_guards() {
    let sb = Sandbox::new("filters");
    let install_dir = sb.root.join("targets").join("FakeBird");
    write_file(&install_dir.join("FakeBird.exe"), b"fake");
    let app = mk_app("HKCU\\FakeBird", "FakeBird", Some(&install_dir.to_string_lossy()), Some("FakeBird Studio"));

    let mut seed = MockUninstallSeed::default();
    seed.apps = vec![app.clone()];
    seed.services = vec![
        ServiceEntry {
            name: "FakeBirdSvc".to_string(),
            display_name: "FakeBird Background Service".to_string(),
            image_path: format!("\"{}\\FakeBird.exe\" --svc", install_dir.display()),
            start: Some(2),
        },
        ServiceEntry {
            name: "OtherSvc".to_string(),
            display_name: "Other".to_string(),
            image_path: r"C:\Other\other.exe".to_string(),
            start: Some(3),
        },
    ];
    seed.tasks = vec![
        ScheduledTaskEntry {
            name: r"\Microsoft\Windows\FakeBirdSystemTask".to_string(),
            command: format!("{}\\FakeBird.exe", install_dir.display()),
        },
        ScheduledTaskEntry {
            name: "ARK-Storage-SmartProbe".to_string(),
            command: format!("{}\\FakeBird.exe", install_dir.display()),
        },
        ScheduledTaskEntry {
            name: r"\FakeBird AutoTask".to_string(),
            command: format!("{}\\FakeBird.exe /auto", install_dir.display()),
        },
        ScheduledTaskEntry {
            name: r"\FakeBird NameOnly".to_string(),
            command: r"C:\Other\otherwise.exe".to_string(),
        },
    ];
    seed.run_values = vec![
        RunValueEntry {
            hive: "HKLM".to_string(),
            key_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
            value_name: "FakeBirdAuto".to_string(),
            value_data: format!("{}\\FakeBird.exe --startup", install_dir.display()),
        },
        RunValueEntry {
            hive: "HKCU".to_string(),
            key_path: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
            value_name: "FakeBird".to_string(),
            value_data: r"C:\Other\fakelaunch.exe".to_string(),
        },
    ];
    let ops = MockUninstallOps::from_seed(seed);
    let cands = scan_app_leftovers(&app, &[app.clone()], &empty_roots(), &ops);

    // 服务只读提示 high 但 executable=false，且绝不自动处理
    let svc = cands
        .iter()
        .find(|c| c.kind == "service_info" && c.target == "FakeBirdSvc")
        .expect("service candidate");
    assert_eq!(svc.confidence, "high");
    assert!(!svc.executable);
    assert!(cands.iter().all(|c| !(c.kind == "service_info" && c.target == "OtherSvc")));

    // \Microsoft\* 与 ARK-Storage-SmartProbe 硬过滤
    assert!(cands
        .iter()
        .filter(|c| c.kind == "scheduled_task")
        .all(|c| !c.target.to_lowercase().contains("microsoft\\windows")));
    assert!(cands.iter().all(|c| !c.target.contains("ARK-Storage-SmartProbe")));

    let task_auto = cands
        .iter()
        .find(|c| c.kind == "scheduled_task" && c.target.contains("FakeBird AutoTask"))
        .expect("third-party task high");
    assert_eq!(task_auto.confidence, "high");
    assert!(task_auto.executable);
    assert!(task_auto.requires_admin);
    let task_name = cands
        .iter()
        .find(|c| c.kind == "scheduled_task" && c.target.contains("FakeBird NameOnly"))
        .expect("third-party task medium");
    assert_eq!(task_name.confidence, "medium");
    assert!(task_name.executable);

    let hklm_run = cands
        .iter()
        .find(|c| c.kind == "reg_run_value" && c.hive_or_root == "HKLM")
        .expect("HKLM run");
    assert_eq!(hklm_run.confidence, "high");
    assert!(hklm_run.requires_admin);
    let hkcu_run = cands
        .iter()
        .find(|c| c.kind == "reg_run_value" && c.hive_or_root == "HKCU")
        .expect("HKCU run");
    assert_eq!(hkcu_run.confidence, "medium");
    assert!(!hkcu_run.requires_admin);

    // 服务候选不能进入计划
    let rules = analysis::prepare_rules(None).expect("rules");
    let plan = create_leftover_plan(&app, &cands, &[svc.id.clone()], &rules).expect("plan");
    assert!(plan.items.is_empty());
    assert!(plan.rejected[0].reason.contains("服务"));

    // 受保护软件：不可启动卸载器、不可生成计划
    let mut protected = mk_app("HKLM64\\FakeCritical", "Microsoft Visual C++ 2015 Redistributable", None, Some("Microsoft Corporation"));
    protected.system_component = true;
    protected.is_protected = true;
    protected.protected_reason = Some("系统组件".to_string());
    assert!(launch_official_uninstaller(&protected, &ops).is_err());
    assert!(ops.launched().is_empty());
    let pcands = scan_app_leftovers(&protected, &[protected.clone()], &empty_roots(), &ops);
    assert!(pcands.iter().all(|c| !c.executable));
    let pplan = create_leftover_plan(
        &protected,
        &pcands,
        &pcands.iter().map(|c| c.id.clone()).collect::<Vec<_>>(),
        &rules,
    )
    .expect("protected plan");
    assert!(pplan.items.is_empty());
    assert!(pplan.rejected.iter().all(|r| r.reason.contains("受保护")));
    // 直接构造的可执行候选也会因 app 受保护被拒
    let forced = LeftoverCandidate {
        id: "c-forced".to_string(),
        kind: "disk_dir".to_string(),
        confidence: "high".to_string(),
        executable: true,
        target: r"C:\Windows\System32".to_string(),
        detail: String::new(),
        reason: String::new(),
        estimated_bytes: None,
        requires_admin: true,
        hive_or_root: "C:\\".to_string(),
        value_name: None,
        value_data: None,
    };
    let forced_plan = create_leftover_plan(&protected, &[forced], &["c-forced".to_string()], &rules).expect("forced");
    assert!(forced_plan.items.is_empty());

    // 官方卸载器：非受保护 exe 解析 + mock 记录且不阻塞；MSI 规范化不带 /quiet /S
    let mut exe_app = mk_app("HKCU\\FakeBirdExe", "FakeBirdExe", Some(&install_dir.to_string_lossy()), None);
    exe_app.uninstall_string = Some(format!("\"{}\\FakeBird.exe\" /SILENT /NORESTART", install_dir.display()));
    let parsed = parse_official_uninstaller(&exe_app).expect("parse exe");
    assert!(!parsed.is_msi);
    assert_eq!(parsed.program, format!("{}\\FakeBird.exe", install_dir.display()));
    assert_eq!(parsed.args, vec!["/SILENT".to_string(), "/NORESTART".to_string()]);
    let launched = launch_official_uninstaller(&exe_app, &ops).expect("mock launch");
    assert_eq!(launched.program, parsed.program);
    assert_eq!(ops.launched().len(), 1);
    assert_eq!(ops.launched()[0].0, parsed.program);

    let mut msi_app = mk_app("HKLM64\\FakeMsi", "FakeMsi", Some(&install_dir.to_string_lossy()), None);
    msi_app.is_msi = true;
    msi_app.uninstall_string = Some("MsiExec.exe /I{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string());
    let parsed_msi = parse_official_uninstaller(&msi_app).expect("parse msi");
    assert!(parsed_msi.is_msi);
    assert_eq!(parsed_msi.program, "msiexec.exe");
    assert_eq!(parsed_msi.args, vec!["/x".to_string(), "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string()]);
    assert!(parsed_msi.args.iter().all(|a| !a.eq_ignore_ascii_case("/quiet") && !a.eq_ignore_ascii_case("/s")));

    // 只有清理内核使用到的磁盘目标确实存在时才会产生 high 安装目录候选；此处验证 executable 与保护一致
}