//! 里程碑 C1 隔离沙箱攻防测试（`mc_cleanup.rs`）。
//!
//! 所有测试只在 `sandbox/MC-fixture/run-<pid>-<nonce>-<seq>` 内创建/移动/还原/释放文件，
//! 测试结束时由 `TestRun::drop` 清理本次 run 目录；绝不触碰真实用户文件、真实 Windows 回收站、
//! 真实分析报告或 `%LOCALAPPDATA%\ARK-Storage`。

use ark_storage::analysis::{PreparedRules, RulesInfo, SuggestionRow};
use ark_storage::cleanup::{
    create_plan, execute_plan, list_audit_logs, list_quarantine_batches, purge_quarantine_batch,
    remove_tree_no_reparse, restore_quarantine_item, validate_target, CleanupStorageConfig,
    MockRecycleBin, PlannedItem,
};
use ark_storage::rules::{
    load_rule_set, Action, OwnerType, Part, Risk,
};
use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// 沙箱与辅助函数
// ---------------------------------------------------------------------------

struct TestRun {
    dir: PathBuf,
    targets: PathBuf,
    quarantine: PathBuf,
    audit: PathBuf,
    outside: PathBuf,
}

impl TestRun {
    fn new() -> Self {
        // 仅集成测试进程设置：允许本进程自己的 sandbox/MC-fixture/run-<pid>-* 子目录进入清理闭环，
        // 其它所有工作区子树仍被动态自保护与内置规则拒绝（路径运行时解析，不含硬编码个人路径）。
        std::env::set_var("ARK_STORAGE_MC_TEST_SANDBOX", "1");
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("engine parent")
            .join("sandbox")
            .join("MC-fixture");
        fs::create_dir_all(&root).expect("create MC-fixture");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = root.join(format!("run-{}-{}-{}", std::process::id(), nonce, seq));
        let targets = dir.join("targets");
        let quarantine = dir.join("quarantine");
        let audit = dir.join("audit");
        let outside = dir.join("outside");
        for d in [&targets, &quarantine, &audit, &outside] {
            fs::create_dir_all(d).expect("create sandbox subdir");
        }
        TestRun {
            dir,
            targets,
            quarantine,
            audit,
            outside,
        }
    }

    fn cfg(&self) -> CleanupStorageConfig {
        CleanupStorageConfig {
            audit_dir: self.audit.clone(),
            quarantine_root_override: Some(self.quarantine.clone()),
        }
    }
}

impl Drop for TestRun {
    fn drop(&mut self) {
        // 只清理由本测试创建的 run 目录；即使测试断言失败也尽量回收。
        // 跨盘 subst 测试卸载映射后 Windows 子目录删除可能有短暂 pending-delete，短暂重试确保顶层空目录也被清理。
        for _ in 0..40 {
            let _ = fs::remove_dir_all(&self.dir);
            if !self.dir.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

fn builtin_rules() -> PreparedRules {
    let set = load_rule_set(None).expect("load builtin rules");
    PreparedRules {
        rules: set.rules,
        info: RulesInfo {
            builtin_count: set.builtin_count,
            registry_count: 0,
            user_count: set.user_count,
            warnings: set.warnings,
        },
        apps: Vec::new(),
    }
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, data).expect("write file");
}

fn sugg(
    path: &Path,
    owner_type: OwnerType,
    risk: Risk,
    action: Action,
    bytes: u64,
) -> SuggestionRow {
    SuggestionRow {
        path: path.to_string_lossy().into_owned(),
        owner: "MC-Sandbox".to_string(),
        owner_type,
        part: Part::Build,
        risk,
        action,
        reason: Some("沙箱测试建议".to_string()),
        estimated_reclaim_bytes: bytes,
        note: "mc_cleanup sandbox".to_string(),
    }
}

fn mklink_junction(link: &Path, target: &Path) {
    let out = Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(link)
        .arg(target)
        .output()
        .expect("run cmd mklink /J");
    assert!(
        out.status.success(),
        "mklink /J failed: status={:?} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        fs::symlink_metadata(link).is_ok(),
        "junction was not created: {}",
        link.display()
    );
}

fn has_audit_prefix(dir: &Path, prefix: &str) -> bool {
    fs::read_dir(dir)
        .expect("read audit dir")
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with(prefix))
}

fn norm_key(path: &Path) -> String {
    path.to_string_lossy().replace('/', "\\").to_lowercase()
}

// ---------------------------------------------------------------------------
// 1. 安全铁闸：系统/环境/受保护根、未知资产、非白名单动作、高风险、伪造路径、非法回收站路径
// ---------------------------------------------------------------------------

#[test]
fn safety_gate_rejects_protected_unknown_actions_risk_forged_and_bad_recycle() {
    let run = TestRun::new();
    let rules = builtin_rules();

    // 1.1 模拟被污染的报告建议：即使报告强烈建议清理，也必须被安全铁闸拒绝。
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("engine parent")
        .to_path_buf();
    let exe_path = std::env::current_exe().expect("current exe");
    let exe_dir = exe_path.parent().expect("exe parent").to_path_buf();
    let mut sys_suggestions = vec![
        sugg(Path::new(r"C:\Windows"), OwnerType::Software, Risk::Low, Action::DeleteDir, 100),
        sugg(Path::new(r"C:\Windows\System32"), OwnerType::Software, Risk::Low, Action::DeleteDir, 100),
        // 动态自保护：工作区根、engine、运行中的 exe 及其目录。
        sugg(&repo_root, OwnerType::Ark, Risk::Low, Action::DeleteDir, 100),
        sugg(&repo_root.join("engine"), OwnerType::Ark, Risk::Low, Action::DeleteDir, 100),
        sugg(&exe_dir, OwnerType::Ark, Risk::Low, Action::DeleteDir, 100),
        sugg(&exe_path, OwnerType::Ark, Risk::Low, Action::DeleteDir, 100),
        sugg(Path::new(r"C:\Program Files"), OwnerType::Software, Risk::Low, Action::DeleteDir, 100),
        sugg(Path::new(r"C:\Program Files (x86)\Foo"), OwnerType::Software, Risk::Low, Action::DeleteDir, 100),
        sugg(Path::new(r"C:\ProgramData"), OwnerType::Software, Risk::Low, Action::DeleteDir, 100),
        sugg(Path::new(r"C:\Users"), OwnerType::UserFiles, Risk::Low, Action::DeleteDir, 100),
        sugg(&repo_root.join("sandbox").join("P1-R1-fixture").join("scan"), OwnerType::Ark, Risk::Low, Action::DeleteDir, 100),
        sugg(&repo_root.join("sandbox").join("MC-fixture"), OwnerType::Ark, Risk::Low, Action::DeleteDir, 100),
        sugg(&repo_root.join("sandbox").join("MC-fixture").join("run-0-not-this-pid").join("targets"), OwnerType::Ark, Risk::Low, Action::DeleteDir, 100),
        sugg(Path::new(r"D:\ARK-Storage-Quarantine"), OwnerType::Ark, Risk::Low, Action::DeleteDir, 100),
        sugg(Path::new(r"D:\ARK-Storage-Quarantine\plan-1\item-0"), OwnerType::Ark, Risk::Low, Action::DeleteDir, 100),
    ];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if local.len() >= 3 {
            sys_suggestions.push(sugg(
                Path::new(&local),
                OwnerType::Software,
                Risk::Low,
                Action::DeleteDir,
                100,
            ));
            if !local.is_empty() {
                let app_dir = Path::new(&local).join("ARK-Storage");
                sys_suggestions.push(sugg(&app_dir, OwnerType::Software, Risk::Low, Action::DeleteDir, 100));
                sys_suggestions.push(sugg(&app_dir.join("user-rules.json"), OwnerType::Software, Risk::Low, Action::DeleteFile, 100));
            }
        }
    }
    let selected: Vec<String> = sys_suggestions.iter().map(|s| s.path.clone()).collect();
    let plan = create_plan(&sys_suggestions, &selected, &rules, None).expect("create plan");
    assert!(
        plan.items.is_empty(),
        "system/protected paths must never enter plan items: {:?}",
        plan.items
    );
    assert_eq!(
        plan.rejected.len(),
        sys_suggestions.len(),
        "all protected suggestions must be rejected: {:?}",
        plan.rejected
    );
    for rej in &plan.rejected {
        assert!(
            rej.reason.contains("禁止")
                || rej.reason.contains("受保护")
                || rej.reason.contains("保护"),
            "unexpected rejection reason for {}: {}",
            rej.path,
            rej.reason
        );
    }

    // 1.2 owner_type = Unknown 拒绝
    let unknown_dir = run.targets.join("unknown_case");
    fs::create_dir_all(&unknown_dir).unwrap();
    let s_unknown = vec![sugg(&unknown_dir, OwnerType::Unknown, Risk::Low, Action::DeleteDir, 10)];
    let p = create_plan(&s_unknown, &[s_unknown[0].path.clone()], &rules, None).unwrap();
    assert!(p.items.is_empty());
    assert!(p.rejected[0].reason.contains("未知资产"), "{}", p.rejected[0].reason);

    // 1.3 非白名单动作：Uninstall / ReviewManually / SystemTool / None 全部拒绝
    let action_dir = run.targets.join("action_case");
    fs::create_dir_all(&action_dir).unwrap();
    for action in [
        Action::Uninstall,
        Action::ReviewManually,
        Action::SystemTool,
        Action::None,
    ] {
        let s = vec![sugg(&action_dir, OwnerType::Software, Risk::Low, action, 10)];
        let p = create_plan(&s, &[s[0].path.clone()], &rules, None).unwrap();
        assert!(p.items.is_empty(), "action {action:?} should be rejected");
        assert_eq!(p.rejected.len(), 1);
        assert!(
            p.rejected[0].reason.contains("白名单"),
            "action {action:?}: {}",
            p.rejected[0].reason
        );
    }

    // 1.4 Risk::High / Risk::Protected 拒绝
    let risk_dir = run.targets.join("risk_case");
    fs::create_dir_all(&risk_dir).unwrap();
    for risk in [Risk::High, Risk::Protected] {
        let s = vec![sugg(&risk_dir, OwnerType::Software, risk, Action::DeleteDir, 10)];
        let p = create_plan(&s, &[s[0].path.clone()], &rules, None).unwrap();
        assert!(p.items.is_empty(), "risk {risk:?} should be rejected");
        assert!(
            p.rejected[0].reason.contains("风险级别"),
            "risk {risk:?}: {}",
            p.rejected[0].reason
        );
    }

    // 1.5 伪造路径：不在当前报告建议清单中（即使目录真实存在且未受保护）
    let forged_dir = run.targets.join("forged_dir");
    fs::create_dir_all(&forged_dir).unwrap();
    let legit_dir = run.targets.join("legit_dir");
    fs::create_dir_all(&legit_dir).unwrap();
    let report = vec![sugg(&legit_dir, OwnerType::Software, Risk::Low, Action::DeleteDir, 10)];
    let forged_str = forged_dir.to_string_lossy().into_owned();
    let p = create_plan(&report, &[forged_str.clone()], &rules, None).unwrap();
    assert!(p.items.is_empty());
    assert_eq!(p.rejected.len(), 1);
    assert_eq!(p.rejected[0].path, forged_str);
    assert!(
        p.rejected[0].reason.contains("不在当前分析报告的建议清单中"),
        "{}",
        p.rejected[0].reason
    );
    assert!(forged_dir.is_dir());

    // 1.6 EmptyRecycleBin 路径必须严格为 <Drive>:\$Recycle.Bin
    let not_recycle = run.targets.join("not_recycle");
    fs::create_dir_all(&not_recycle).unwrap();
    let s_bad_recycle = vec![sugg(&not_recycle, OwnerType::RecycleBin, Risk::Low, Action::EmptyRecycleBin, 10)];
    let p = create_plan(&s_bad_recycle, &[s_bad_recycle[0].path.clone()], &rules, None).unwrap();
    assert!(p.items.is_empty());
    assert!(
        p.rejected[0].reason.contains("$Recycle.Bin"),
        "{}",
        p.rejected[0].reason
    );
    let s_bad_recycle2 = vec![sugg(
        Path::new(r"C:\$Recycle.Bin\sub"),
        OwnerType::RecycleBin,
        Risk::Low,
        Action::EmptyRecycleBin,
        10,
    )];
    let p = create_plan(&s_bad_recycle2, &[s_bad_recycle2[0].path.clone()], &rules, None).unwrap();
    assert!(p.items.is_empty());
    assert!(p.rejected[0].reason.contains("$Recycle.Bin"));
}

// ---------------------------------------------------------------------------
// 2. 重解析点（junction）攻防：直接目标拒绝；DeleteContents 跳过 junction 且哨兵完好
// ---------------------------------------------------------------------------

#[test]
fn reparse_junction_rejected_and_delete_contents_skips_junction_preserving_sentinel() {
    let run = TestRun::new();
    let rules = builtin_rules();
    let cfg = run.cfg();

    let outside_target = run.outside.join("outside_target");
    let sentinel = outside_target.join("sentinel.txt");
    write_file(&sentinel, b"OUTSIDE-KEEP-100%");

    // 2.1 DeleteDir 目标本身是 junction：validate_target / create_plan 直接拒绝
    let junction = run.targets.join("junction_link");
    mklink_junction(&junction, &outside_target);
    let s = vec![sugg(&junction, OwnerType::Software, Risk::Low, Action::DeleteDir, 4096)];
    let plan = create_plan(&s, &[s[0].path.clone()], &rules, None).unwrap();
    assert!(plan.items.is_empty(), "junction target must be rejected: {:?}", plan.items);
    assert_eq!(plan.rejected.len(), 1);
    assert!(
        plan.rejected[0].reason.contains("重解析"),
        "unexpected reason: {}",
        plan.rejected[0].reason
    );
    // 直接调用公开 validate_target 同样拒绝
    let direct_item = PlannedItem {
        index: 0,
        path: junction.to_string_lossy().into_owned(),
        owner: "MC-Sandbox".into(),
        owner_type: OwnerType::Software,
        part: Part::Build,
        risk: Risk::Low,
        action: Action::DeleteDir,
        reason: None,
        estimated_reclaim_bytes: 0,
        recoverable: true,
        identity_snapshot: None,
    };
    let direct = validate_target(&direct_item, &rules);
    assert!(direct.is_err(), "validate_target must reject junction directly");
    assert_eq!(fs::read(&sentinel).unwrap(), b"OUTSIDE-KEEP-100%");

    // 2.2 DeleteContents 目录内含 junction + 普通文件：普通文件隔离，junction 跳过，哨兵完好
    let contents = run.targets.join("contents_dir");
    write_file(&contents.join("normal.txt"), b"MOVEME");
    let inner_junction = contents.join("inner_link");
    mklink_junction(&inner_junction, &outside_target);
    let s2 = vec![sugg(&contents, OwnerType::Software, Risk::Low, Action::DeleteContents, 100)];
    let mut plan2 = create_plan(&s2, &[s2[0].path.clone()], &rules, None).unwrap();
    assert_eq!(plan2.items.len(), 1, "rejected: {:?}", plan2.rejected);

    let mock = MockRecycleBin::new();
    let cancel = AtomicBool::new(false);
    let token = plan2.approval_token.clone();
    let rep = execute_plan(
        &mut plan2,
        &token,
        false,
        &cfg,
        &mock,
        &cancel,
        &mut |_, _, _| {},
    )
    .expect("execute delete_contents");
    assert_eq!(rep.results.len(), 1);
    let r = &rep.results[0];
    assert_eq!(r.status, "partial", "junction skipped should be partial: {r:?}");
    assert_eq!(r.skipped_reparse, 1);
    assert_eq!(r.moved_children, vec!["normal.txt".to_string()]);
    assert!(!r.moved_children.contains(&"inner_link".to_string()));

    // 原目录保留，正常文件被移走，junction 仍在原位（未移动/未跟随），外部哨兵 100% 完好
    assert!(contents.is_dir(), "DeleteContents must not remove the parent dir");
    assert!(!contents.join("normal.txt").exists());
    assert!(fs::symlink_metadata(&inner_junction).is_ok(), "junction must remain untouched");
    assert_eq!(fs::read(&sentinel).unwrap(), b"OUTSIDE-KEEP-100%");
    assert!(outside_target.join("sentinel.txt").is_file());

    let qdir = PathBuf::from(r.quarantine_path.clone().expect("quarantine path"));
    assert_eq!(fs::read(qdir.join("normal.txt")).unwrap(), b"MOVEME");
    assert!(fs::symlink_metadata(qdir.join("inner_link")).is_err());
    assert_eq!(rep.total_quarantined_bytes, 6);

    // 清理 junction 本身（仅删链接，不进入外部目标），再交给 TestRun::drop 清理 run 目录
    let _ = fs::remove_dir(&inner_junction);
    let _ = fs::remove_dir(&junction);
    assert_eq!(fs::read(&sentinel).unwrap(), b"OUTSIDE-KEEP-100%");
}

// ---------------------------------------------------------------------------
// 3. 令牌 / 过期 / 防重放 / 不可逆回收站 Mock 授权
// ---------------------------------------------------------------------------

#[test]
fn plan_token_expiry_replay_and_irreversible_recycle_mock() {
    let run = TestRun::new();
    let rules = builtin_rules();
    let cfg = run.cfg();
    let mock = MockRecycleBin::new();
    let cancel = AtomicBool::new(false);

    let dir = run.targets.join("token_dir");
    write_file(&dir.join("a.txt"), b"AAA");
    let s = vec![sugg(&dir, OwnerType::Software, Risk::Low, Action::DeleteDir, 3)];
    let mut plan = create_plan(
        &s,
        &[s[0].path.clone()],
        &rules,
        Some("file:test-report.json".to_string()),
    )
    .unwrap();
    assert_eq!(plan.items.len(), 1);
    assert_eq!(plan.approval_token.len(), 64);
    assert!(!plan.has_irreversible);
    assert_eq!(plan.total_estimated_bytes, 3);
    assert_eq!(plan.recoverable_bytes, 3);
    assert_eq!(plan.irreversible_bytes, 0);
    assert_eq!(plan.expires_ms, plan.created_ms + 600_000);
    let token = plan.approval_token.clone();

    // 3.1 错误令牌：拒绝且不消费、不移动
    let err = execute_plan(&mut plan, "deadbeef", false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect_err("wrong token must fail");
    assert!(err.contains("令牌"), "{err}");
    assert!(!plan.consumed);
    assert!(dir.is_dir());

    // 3.2 过期：拒绝且不消费、不移动
    let saved_exp = plan.expires_ms;
    plan.expires_ms = 1; // 1970 年，必定过期
    let err = execute_plan(&mut plan, &token, false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect_err("expired plan must fail");
    assert!(err.contains("过期"), "{err}");
    assert!(!plan.consumed);
    assert!(dir.is_dir());
    plan.expires_ms = saved_exp;

    // 3.3 正确令牌执行成功 -> consumed=true
    let rep = execute_plan(&mut plan, &token, false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect("valid execution");
    assert_eq!(rep.results[0].status, "quarantined");
    assert!(plan.consumed);
    assert!(!dir.exists());
    assert_eq!(rep.quarantined_count, 1);
    assert_eq!(rep.total_quarantined_bytes, 3);
    assert!(rep.audit_log.as_ref().is_some_and(|p| Path::new(p).is_file()));
    assert!(rep.quarantine_manifest.as_ref().is_some_and(|p| Path::new(p).is_file()));

    // 3.4 重放：consumed=true 再次执行必须拒绝
    let err = execute_plan(&mut plan, &token, false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect_err("replay must fail");
    assert!(err.contains("重放") || err.contains("已执行"), "{err}");
    assert!(rep.quarantine_manifest.as_ref().is_some_and(|p| Path::new(p).is_file()));

    // 3.5 EmptyRecycleBin：未显式授权拒绝；授权后只调用 MockRecycleBin，不触碰真实回收站
    let recycle_sugg = vec![sugg(
        Path::new(r"C:\$Recycle.Bin"),
        OwnerType::RecycleBin,
        Risk::Low,
        Action::EmptyRecycleBin,
        12345,
    )];
    let mut p2 = create_plan(
        &recycle_sugg,
        &[recycle_sugg[0].path.clone()],
        &rules,
        None,
    )
    .unwrap();
    assert_eq!(p2.items.len(), 1, "rejected: {:?}", p2.rejected);
    assert!(p2.has_irreversible);
    assert_eq!(p2.irreversible_bytes, 12345);
    assert_eq!(p2.recoverable_bytes, 0);
    assert!(p2.items[0].identity_snapshot.is_none());
    assert!(!p2.items[0].recoverable);
    let tok2 = p2.approval_token.clone();

    let err = execute_plan(&mut p2, &tok2, false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect_err("irreversible needs explicit allow");
    assert!(err.contains("不可逆"), "{err}");
    assert!(!p2.consumed);
    assert!(mock.calls().is_empty(), "recycle mock must not be called when denied");

    let rep2 = execute_plan(&mut p2, &tok2, true, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect("irreversible allowed");
    assert_eq!(rep2.results[0].status, "emptied");
    assert_eq!(mock.calls(), vec!["C:\\".to_string()]);
    assert_eq!(rep2.total_direct_released_bytes, 12345);
    assert_eq!(rep2.emptied_count, 1);
    assert!(p2.consumed);
    let batches = list_quarantine_batches(&cfg).unwrap();
    assert!(batches.iter().all(|b| b.plan_id != p2.plan_id), "recycle action must not create quarantine batch");
}

// ---------------------------------------------------------------------------
// 4. TOCTOU：身份二次复核，目标被并发替换后拒绝移动
// ---------------------------------------------------------------------------

#[test]
fn toctou_identity_change_skips_move_and_preserves_replacement() {
    let run = TestRun::new();
    let rules = builtin_rules();
    let cfg = run.cfg();

    let dir = run.targets.join("toctou_dir");
    write_file(&dir.join("old.txt"), b"OLD");
    let s = vec![sugg(&dir, OwnerType::Software, Risk::Low, Action::DeleteDir, 3)];
    let mut plan = create_plan(&s, &[s[0].path.clone()], &rules, None).unwrap();
    assert_eq!(plan.items.len(), 1);
    let old_snapshot = plan.items[0].identity_snapshot.clone().expect("identity snapshot");
    assert!(!old_snapshot.file_id_hex.is_empty());

    // 计划生成后：把原目录改名到备份位置，再在同一路径创建全新目录（不同 FileId）
    let backup = run.targets.join("toctou_old_backup");
    fs::rename(&dir, &backup).expect("rename old dir away");
    fs::create_dir(&dir).expect("create replacement dir");
    write_file(&dir.join("new.txt"), b"NEW");

    let mock = MockRecycleBin::new();
    let cancel = AtomicBool::new(false);
    let token = plan.approval_token.clone();
    let rep = execute_plan(&mut plan, &token, false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect("execute toctou plan");
    assert_eq!(rep.results.len(), 1);
    let r = &rep.results[0];
    assert_eq!(r.status, "identity_changed", "result: {r:?}");
    assert!(r.error.as_deref().unwrap_or("").contains("身份"));
    assert_eq!(rep.identity_changed_count, 1);
    assert_eq!(rep.total_quarantined_bytes, 0);

    // 新目录完好且未进入隔离区；旧目录备份完好
    assert_eq!(fs::read(dir.join("new.txt")).unwrap(), b"NEW");
    assert_eq!(fs::read(backup.join("old.txt")).unwrap(), b"OLD");
    assert!(list_quarantine_batches(&cfg).unwrap().is_empty());
    assert!(!run.quarantine.join(&plan.plan_id).exists());
}

// ---------------------------------------------------------------------------
// 5. DeleteDir 闭环：隔离 -> 还原 -> 再次隔离 -> 彻底释放
// ---------------------------------------------------------------------------

#[test]
fn delete_dir_quarantine_restore_purge_cycle() {
    let run = TestRun::new();
    let rules = builtin_rules();
    let cfg = run.cfg();
    let mock = MockRecycleBin::new();
    let cancel = AtomicBool::new(false);

    let dir = run.targets.join("dir_cycle");
    write_file(&dir.join("a.bin"), b"ALPHA");
    write_file(&dir.join("sub").join("b.txt"), b"BETA");
    let s = vec![sugg(&dir, OwnerType::Software, Risk::Low, Action::DeleteDir, 100)];
    let mut plan = create_plan(
        &s,
        &[s[0].path.clone()],
        &rules,
        Some("file:cycle-report.json".to_string()),
    )
    .unwrap();
    assert_eq!(plan.items.len(), 1);
    assert_eq!(plan.recoverable_bytes, 100);
    assert_eq!(plan.irreversible_bytes, 0);
    assert!(!plan.has_irreversible);
    assert!(plan.items[0].recoverable);
    assert!(plan.items[0].identity_snapshot.is_some());
    let batch_id = plan.plan_id.clone();
    let token = plan.approval_token.clone();

    // 执行隔离
    let rep = execute_plan(&mut plan, &token, false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect("execute cycle plan");
    let r = &rep.results[0];
    assert_eq!(r.status, "quarantined", "result: {r:?}");
    assert_eq!(r.moved_bytes, 9, "ALPHA(5) + BETA(4)");
    assert_eq!(rep.total_quarantined_bytes, 9);
    assert_eq!(rep.quarantined_count, 1);
    assert!(!dir.exists(), "original dir must be moved into quarantine");
    let qpath = PathBuf::from(r.quarantine_path.clone().expect("quarantine path"));
    assert_eq!(fs::read(qpath.join("a.bin")).unwrap(), b"ALPHA");
    assert_eq!(fs::read(qpath.join("sub").join("b.txt")).unwrap(), b"BETA");

    // 审计与隔离清单存在
    let exec_audit = cfg.audit_dir.join(format!("audit-{batch_id}-execute.json"));
    assert!(exec_audit.is_file());
    let audit_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&exec_audit).unwrap()).unwrap();
    assert_eq!(audit_json["plan_id"], batch_id);
    assert_eq!(audit_json["results"][0]["status"], "quarantined");
    let batches = list_quarantine_batches(&cfg).unwrap();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].batch_id, batch_id);
    assert_eq!(batches[0].plan_id, batch_id);
    assert_eq!(batches[0].state, "active");
    assert_eq!(batches[0].quarantine_root, run.quarantine.to_string_lossy());
    assert_eq!(batches[0].items.len(), 1);
    assert_eq!(batches[0].items[0].state, "active");
    assert_eq!(batches[0].items[0].action, Action::DeleteDir);
    assert_eq!(batches[0].items[0].moved_bytes, 9);

    // 还原：冲突检查通过，原路径不存在 -> 整体移回，字节 100% 一致
    let rr = restore_quarantine_item(&cfg, &batch_id, 0).expect("restore dir");
    assert_eq!(rr.status, "restored");
    assert_eq!(rr.conflicts.len(), 0);
    assert!(rr.restored_children.contains(&"dir_cycle".to_string()));
    assert!(dir.is_dir());
    assert_eq!(fs::read(dir.join("a.bin")).unwrap(), b"ALPHA");
    assert_eq!(fs::read(dir.join("sub").join("b.txt")).unwrap(), b"BETA");
    assert!(!qpath.exists());
    assert!(
        has_audit_prefix(&cfg.audit_dir, &format!("audit-{batch_id}-restore-")),
        "restore audit log must exist"
    );
    let batches = list_quarantine_batches(&cfg).unwrap();
    assert_eq!(batches[0].state, "restored");
    assert_eq!(batches[0].items[0].state, "restored");
    assert_eq!(batches[0].items[0].conflicts.len(), 0);

    // 再次隔离并彻底释放
    let mut plan2 = create_plan(&s, &[s[0].path.clone()], &rules, None).unwrap();
    assert_eq!(plan2.items.len(), 1);
    let batch2 = plan2.plan_id.clone();
    let tok2 = plan2.approval_token.clone();
    let rep2 = execute_plan(&mut plan2, &tok2, false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect("execute second cycle plan");
    assert_eq!(rep2.results[0].status, "quarantined");
    assert!(!dir.exists());
    let batch2_dir = run.quarantine.join(&batch2);
    assert!(batch2_dir.is_dir(), "batch dir should exist before purge");

    let pr = purge_quarantine_batch(&cfg, &batch2).expect("purge batch");
    assert_eq!(pr.released_bytes, 9);
    assert_eq!(pr.removed_items, 1);
    assert!(pr.batch_dir_removed);
    assert!(!batch2_dir.exists(), "quarantine batch dir must be fully deleted");
    assert!(
        has_audit_prefix(&cfg.audit_dir, &format!("audit-{batch2}-purge-")),
        "purge audit log must exist"
    );
    let batches = list_quarantine_batches(&cfg).unwrap();
    let b2 = batches.iter().find(|b| b.batch_id == batch2).expect("batch2 manifest");
    assert_eq!(b2.state, "purged");
    assert_eq!(b2.items[0].state, "purged");
    let purge_audit = fs::read_dir(&cfg.audit_dir)
        .unwrap()
        .flatten()
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("audit-{batch2}-purge-"))
        })
        .expect("purge audit file");
    let pj: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(purge_audit.path()).unwrap()).unwrap();
    assert_eq!(pj["released_bytes"], 9);
    assert_eq!(pj["batch_id"], batch2);
}

// ---------------------------------------------------------------------------
// 6. DeleteContents 还原冲突保护 + 剩余隔离内容释放
// ---------------------------------------------------------------------------

#[test]
fn delete_contents_restore_conflict_preserves_new_file_and_restores_others() {
    let run = TestRun::new();
    let rules = builtin_rules();
    let cfg = run.cfg();
    let mock = MockRecycleBin::new();
    let cancel = AtomicBool::new(false);

    let dir = run.targets.join("contents_cycle");
    write_file(&dir.join("keep.txt"), b"KEEP");
    write_file(&dir.join("move.txt"), b"MOVE");
    write_file(&dir.join("sub").join("inner.txt"), b"INNER");
    let s = vec![sugg(&dir, OwnerType::Software, Risk::Low, Action::DeleteContents, 50)];
    let mut plan = create_plan(&s, &[s[0].path.clone()], &rules, None).unwrap();
    assert_eq!(plan.items.len(), 1, "rejected: {:?}", plan.rejected);
    let batch_id = plan.plan_id.clone();
    let token = plan.approval_token.clone();

    let rep = execute_plan(&mut plan, &token, false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect("execute delete_contents");
    let r = &rep.results[0];
    assert_eq!(r.status, "quarantined", "result: {r:?}");
    assert_eq!(r.moved_bytes, 4 + 4 + 5, "KEEP + MOVE + INNER");
    let mut moved = r.moved_children.clone();
    moved.sort();
    assert_eq!(
        moved,
        vec!["keep.txt".to_string(), "move.txt".to_string(), "sub".to_string()]
    );
    // 父目录保留且被清空；隔离目录包含全部子项
    assert!(dir.is_dir());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    let qdir = PathBuf::from(r.quarantine_path.clone().expect("quarantine dir"));
    assert_eq!(fs::read(qdir.join("keep.txt")).unwrap(), b"KEEP");
    assert_eq!(fs::read(qdir.join("move.txt")).unwrap(), b"MOVE");
    assert_eq!(fs::read(qdir.join("sub").join("inner.txt")).unwrap(), b"INNER");

    // 原目录新建同名冲突文件，再还原：冲突文件不被覆盖，其余子项正常还原
    write_file(&dir.join("keep.txt"), b"NEW-CONFLICT");
    let rr = restore_quarantine_item(&cfg, &batch_id, 0).expect("restore with conflict");
    assert_eq!(rr.status, "partial_restored");
    assert_eq!(rr.conflicts, vec!["keep.txt".to_string()]);
    assert!(rr.restored_children.contains(&"move.txt".to_string()));
    assert!(rr.restored_children.contains(&"sub".to_string()));
    assert!(!rr.restored_children.contains(&"keep.txt".to_string()));
    assert_eq!(fs::read(dir.join("keep.txt")).unwrap(), b"NEW-CONFLICT");
    assert_eq!(fs::read(dir.join("move.txt")).unwrap(), b"MOVE");
    assert_eq!(fs::read(dir.join("sub").join("inner.txt")).unwrap(), b"INNER");
    assert_eq!(fs::read(qdir.join("keep.txt")).unwrap(), b"KEEP");
    assert!(!qdir.join("move.txt").exists());
    assert!(!qdir.join("sub").exists());

    let batches = list_quarantine_batches(&cfg).unwrap();
    assert_eq!(batches[0].items[0].state, "partial_restored");
    assert_eq!(batches[0].items[0].conflicts, vec!["keep.txt".to_string()]);
    assert_eq!(batches[0].state, "partially_restored");
    assert!(has_audit_prefix(&cfg.audit_dir, &format!("audit-{batch_id}-restore-")));

    // 释放剩余隔离内容：只删除隔离区内原 keep.txt，不触碰原目录的新冲突文件
    let pr = purge_quarantine_batch(&cfg, &batch_id).expect("purge partial batch");
    assert_eq!(pr.released_bytes, 4, "only quarantined original keep.txt remains");
    assert!(pr.batch_dir_removed);
    assert!(!run.quarantine.join(&batch_id).exists());
    assert_eq!(fs::read(dir.join("keep.txt")).unwrap(), b"NEW-CONFLICT");
    let batches = list_quarantine_batches(&cfg).unwrap();
    assert_eq!(batches[0].state, "purged");
    assert_eq!(batches[0].items[0].state, "purged");
    assert!(has_audit_prefix(&cfg.audit_dir, &format!("audit-{batch_id}-purge-")));
}

// ---------------------------------------------------------------------------
// 7. 取消：execute_plan 前 cancel=true -> 全部 cancelled，不移动任何文件
// ---------------------------------------------------------------------------

#[test]
fn cancel_before_execute_marks_all_items_cancelled_without_moves() {
    let run = TestRun::new();
    let rules = builtin_rules();
    let cfg = run.cfg();
    let mock = MockRecycleBin::new();

    let d1 = run.targets.join("cancel1");
    let d2 = run.targets.join("cancel2");
    write_file(&d1.join("a.txt"), b"AAAA");
    write_file(&d2.join("b.txt"), b"BBBB");
    let s = vec![
        sugg(&d1, OwnerType::Software, Risk::Low, Action::DeleteDir, 4),
        sugg(&d2, OwnerType::Software, Risk::Low, Action::DeleteDir, 4),
    ];
    let mut plan = create_plan(&s, &[s[0].path.clone(), s[1].path.clone()], &rules, None).unwrap();
    assert_eq!(plan.items.len(), 2);
    let token = plan.approval_token.clone();
    let cancel = AtomicBool::new(true);

    let rep = execute_plan(&mut plan, &token, false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect("execute cancelled plan");
    assert_eq!(rep.results.len(), 2);
    assert!(rep.results.iter().all(|r| r.status == "cancelled"));
    assert_eq!(rep.cancelled_count, 2);
    assert!(rep.cancelled);
    assert_eq!(rep.total_quarantined_bytes, 0);
    assert!(rep.quarantine_manifest.is_none());
    assert!(d1.is_dir() && d2.is_dir());
    assert_eq!(fs::read(d1.join("a.txt")).unwrap(), b"AAAA");
    assert_eq!(fs::read(d2.join("b.txt")).unwrap(), b"BBBB");
    assert!(!run.quarantine.join(&plan.plan_id).exists());
    assert!(list_quarantine_batches(&cfg).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// 8. 嵌套选中拒绝子路径 + 用户 protected_paths 拦截
// ---------------------------------------------------------------------------

#[test]
fn nested_selected_paths_reject_child_and_user_protected_paths_blocked() {
    let run = TestRun::new();
    let rules = builtin_rules();

    let parent = run.targets.join("parent");
    let child = parent.join("child");
    write_file(&child.join("f.txt"), b"X");
    let s = vec![
        sugg(&parent, OwnerType::Project, Risk::Low, Action::DeleteDir, 10),
        sugg(&child, OwnerType::Project, Risk::Low, Action::DeleteDir, 5),
    ];
    let plan = create_plan(
        &s,
        &[s[0].path.clone(), s[1].path.clone(), s[0].path.clone(), s[0].path.clone()],
        &rules,
        None,
    )
    .unwrap();
    assert_eq!(plan.items.len(), 1, "only parent should remain: {:?}", plan.items);
    assert_eq!(norm_key(Path::new(&plan.items[0].path)), norm_key(&parent));
    assert_eq!(plan.items[0].index, 0);
    assert_eq!(plan.total_estimated_bytes, 10);
    assert_eq!(plan.rejected.len(), 1, "rejected: {:?}", plan.rejected);
    assert_eq!(norm_key(Path::new(&plan.rejected[0].path)), norm_key(&child));
    assert!(
        plan.rejected[0].reason.contains("嵌套"),
        "{}",
        plan.rejected[0].reason
    );
    assert!(child.join("f.txt").is_file());

    // 用户 user-rules.json 的 protected_paths：目标自身/子路径/父级均拒绝
    let protected_root = run.targets.join("user_protected");
    let protected_sub = protected_root.join("sub");
    write_file(&protected_sub.join("keep.txt"), b"KEEP");
    let rules_file = run.dir.join("user-rules.json");
    let pat = format!("{}\\*", protected_root.display());
    let json = serde_json::json!({ "protected_paths": [pat] }).to_string();
    fs::write(&rules_file, json).unwrap();
    let set = load_rule_set(Some(&rules_file)).expect("load user rules");
    let user_rules = PreparedRules {
        rules: set.rules,
        info: RulesInfo {
            builtin_count: set.builtin_count,
            registry_count: 0,
            user_count: set.user_count,
            warnings: set.warnings,
        },
        apps: Vec::new(),
    };
    assert!(user_rules.info.user_count >= 1);

    let s_sub = vec![sugg(&protected_sub, OwnerType::UserFiles, Risk::Review, Action::DeleteContents, 4)];
    let p_sub = create_plan(&s_sub, &[s_sub[0].path.clone()], &user_rules, None).unwrap();
    assert!(p_sub.items.is_empty(), "user protected child must be rejected: {:?}", p_sub.items);
    assert_eq!(p_sub.rejected.len(), 1);
    assert!(
        p_sub.rejected[0].reason.contains("受保护") || p_sub.rejected[0].reason.contains("保护"),
        "unexpected reason: {}",
        p_sub.rejected[0].reason
    );

    let s_root = vec![sugg(&protected_root, OwnerType::UserFiles, Risk::Review, Action::DeleteDir, 4)];
    let p_root = create_plan(&s_root, &[s_root[0].path.clone()], &user_rules, None).unwrap();
    assert!(
        p_root.items.is_empty(),
        "parent of user protected path must be rejected: {:?}",
        p_root.items
    );
    assert_eq!(p_root.rejected.len(), 1);
    assert!(protected_sub.join("keep.txt").is_file());
}

// ---------------------------------------------------------------------------
// 9. remove_tree_no_reparse：树内嵌套 junction 时拒绝递归且外部哨兵完好
// ---------------------------------------------------------------------------

#[test]
fn remove_tree_no_reparse_refuses_nested_junction() {
    let run = TestRun::new();
    let outside = run.outside.join("outside_guard");
    let sentinel = outside.join("sentinel.txt");
    write_file(&sentinel, b"SAFE");

    let tree = run.targets.join("purge_tree");
    write_file(&tree.join("keep.txt"), b"KEEP");
    let j = tree.join("jlink");
    mklink_junction(&j, &outside);

    // 顶层就是 junction：直接拒绝
    let err_top = remove_tree_no_reparse(&j).expect_err("top-level junction must be refused");
    assert!(err_top.contains("重解析"), "{err_top}");

    // 树内嵌套 junction：整树预检失败，不删除任何内容，外部哨兵 100% 完好
    let err = remove_tree_no_reparse(&tree).expect_err("nested junction must be refused");
    assert!(err.contains("重解析"), "{err}");
    assert_eq!(fs::read(&sentinel).unwrap(), b"SAFE");
    assert!(
        tree.join("keep.txt").is_file(),
        "pre-scan should reject before deleting files"
    );
    assert!(fs::symlink_metadata(&j).is_ok());

    // 清理 junction 后在普通目录上验证可删除（含只读文件）
    let ro_file = tree.join("readonly.txt");
    write_file(&ro_file, b"RO");
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();
    let _ = fs::remove_dir(&j);
    let freed = remove_tree_no_reparse(&tree).expect("plain tree removal");
    assert_eq!(freed, 4 + 2, "KEEP(4) + RO(2)");
    assert!(!tree.exists());
    assert_eq!(fs::read(&sentinel).unwrap(), b"SAFE");
}

// ---------------------------------------------------------------------------
// 10. 跨盘/多隔离根混合批次：subst 虚拟盘映射到沙箱内，执行/还原/释放按条目自身根校验
// ---------------------------------------------------------------------------

struct SubstGuard {
    letters: Vec<char>,
}

impl Drop for SubstGuard {
    fn drop(&mut self) {
        for c in &self.letters {
            let _ = Command::new("subst")
                .arg(format!("{c}:"))
                .arg("/D")
                .output();
        }
    }
}

#[test]
fn cross_root_mixed_batch_restores_and_purges_by_item_root() {
    let run = TestRun::new();
    // 仅使用未被占用的盘符，映射到本测试 run 目录内部（物理上仍在 MC-fixture 沙箱内）。
    let letters: Vec<char> = ('Q'..='Z')
        .filter(|c| !Path::new(&format!("{c}:\\")).exists())
        .take(2)
        .collect();
    assert_eq!(letters.len(), 2, "need two free drive letters for subst sandbox");
    let mut mapped = Vec::new();
    for (i, c) in letters.iter().enumerate() {
        let backing = run.dir.join(format!("subst-{}", i));
        fs::create_dir_all(&backing).expect("create subst backing dir");
        let out = Command::new("subst")
            .arg(format!("{c}:"))
            .arg(&backing)
            .output()
            .expect("run subst");
        assert!(
            out.status.success(),
            "subst {}: failed: {}",
            c,
            String::from_utf8_lossy(&out.stderr)
        );
        mapped.push(*c);
    }
    let _subs = SubstGuard { letters: mapped };
    let (x, y) = (letters[0], letters[1]);
    let px = format!("{x}:\\work_cross_x");
    let py = format!("{y}:\\work_cross_y");
    write_file(&Path::new(&px).join("x.bin"), &[b'X'; 12]);
    write_file(&Path::new(&py).join("y.bin"), &[b'Y'; 7]);

    // override=None：每个条目按其所在盘计算 `<Drive>:\ARK-Storage-Quarantine`，物理位置均在沙箱内。
    let cfg = CleanupStorageConfig {
        audit_dir: run.audit.clone(),
        quarantine_root_override: None,
    };
    let rules = builtin_rules();
    let suggestions = vec![
        sugg(Path::new(&px), OwnerType::Project, Risk::Low, Action::DeleteDir, 12),
        sugg(Path::new(&py), OwnerType::Project, Risk::Low, Action::DeleteDir, 7),
    ];
    let mut plan = create_plan(
        &suggestions,
        &[px.clone(), py.clone()],
        &rules,
        Some("cross-root-test".to_string()),
    )
    .expect("create cross-root plan");
    assert_eq!(plan.items.len(), 2, "rejected: {:?}", plan.rejected);
    let token = plan.approval_token.clone();
    let mock = MockRecycleBin::new();
    let cancel = AtomicBool::new(false);
    let rep = execute_plan(&mut plan, &token, false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect("execute cross-root plan");
    assert_eq!(rep.quarantined_count, 2, "report: {rep:?}");
    let batch_id = plan.plan_id.clone();

    let batches = list_quarantine_batches(&cfg).unwrap();
    assert_eq!(batches.len(), 1);
    let batch = &batches[0];
    assert_eq!(batch.items.len(), 2);
    assert_eq!(batch.quarantine_roots.len(), 2, "must record both roots: {:?}", batch.quarantine_roots);
    let root_x = format!("{x}:\\ARK-Storage-Quarantine");
    let root_y = format!("{y}:\\ARK-Storage-Quarantine");
    assert!(batch.quarantine_roots.iter().any(|r| r.eq_ignore_ascii_case(&root_x)));
    assert!(batch.quarantine_roots.iter().any(|r| r.eq_ignore_ascii_case(&root_y)));
    assert_eq!(batch.items[0].quarantine_root.to_lowercase(), root_x.to_lowercase());
    assert_eq!(batch.items[1].quarantine_root.to_lowercase(), root_y.to_lowercase());
    assert!(!Path::new(&px).exists() && !Path::new(&py).exists());

    // 仅还原第二个条目（Y 盘根）：必须按条目自身根定位隔离内容并成功还原。
    let rr = restore_quarantine_item(&cfg, &batch_id, 1).expect("restore second item across root");
    assert_eq!(rr.status, "restored");
    assert!(Path::new(&py).join("y.bin").is_file(), "Y item must be restored to Y drive");

    // 永久释放：逐项按自身根清理 item-0（X 盘仍隔离），并清理两个根下的批次目录。
    let pr = purge_quarantine_batch(&cfg, &batch_id).expect("purge mixed-root batch");
    assert_eq!(pr.released_bytes, 12, "only X item remains quarantined");
    assert!(!Path::new(&px).exists(), "X item must stay purged");
    assert!(Path::new(&py).join("y.bin").is_file(), "restored Y item must remain");
    assert!(!Path::new(&format!("{root_x}\\{batch_id}")).exists());
    assert!(!Path::new(&format!("{root_y}\\{batch_id}")).exists());
    let batches = list_quarantine_batches(&cfg).unwrap();
    assert_eq!(batches[0].state, "purged");
    assert!(batches[0].items.iter().all(|it| it.state == "purged"));

    // list_audit_logs 只读列出执行/还原/释放 3 类审计记录并附带 filename。
    let logs = list_audit_logs(&cfg, 50).expect("list audit logs");
    assert!(logs.len() >= 3, "expected execute+restore+purge logs, got {logs:?}");
    assert!(logs.iter().all(|l| l.get("filename").and_then(|v| v.as_str()).is_some()));
    for schema in [
        "ark-cleanup-audit-execute",
        "ark-cleanup-audit-restore",
        "ark-cleanup-audit-purge",
    ] {
        assert!(
            logs.iter().any(|l| l.get("schema").and_then(|v| v.as_str()) == Some(schema)),
            "missing audit schema {schema}: {logs:?}"
        );
    }
}
// ---------------------------------------------------------------------------
// D1: cleanup progress 前移 —— 每条 item 必须先回调 "running" 再回调最终结果状态
// ---------------------------------------------------------------------------

#[test]
fn execute_plan_emits_running_progress_before_final_status_for_each_item() {
    let run = TestRun::new();
    let rules = builtin_rules();
    let cfg = run.cfg();
    let d1 = run.targets.join("progress_dir_a");
    let d2 = run.targets.join("progress_dir_b");
    write_file(&d1.join("a.txt"), b"AAAA");
    write_file(&d2.join("b.txt"), b"BBBBBB");
    let s = vec![
        sugg(&d1, OwnerType::Software, Risk::Low, Action::DeleteDir, 4),
        sugg(&d2, OwnerType::Software, Risk::Low, Action::DeleteDir, 6),
    ];
    let mut plan = create_plan(&s, &[s[0].path.clone(), s[1].path.clone()], &rules, None).unwrap();
    assert_eq!(plan.items.len(), 2, "rejected: {:?}", plan.rejected);
    let mock = MockRecycleBin::new();
    let cancel = AtomicBool::new(false);
    let token = plan.approval_token.clone();
    let mut events: Vec<(usize, String, String)> = Vec::new();
    let rep = execute_plan(&mut plan, &token, false, &cfg, &mock, &cancel, &mut |idx, path, status| {
        events.push((idx, path.to_string(), status.to_string()));
    })
    .expect("execute plan with progress capture");
    assert_eq!(rep.results.len(), 2);
    assert!(rep.results.iter().all(|r| r.status == "quarantined"), "results: {:?}", rep.results);
    for item in &plan.items {
        let seq: Vec<&str> = events.iter().filter(|(idx, _, _)| *idx == item.index).map(|(_, _, s)| s.as_str()).collect();
        assert_eq!(seq.first().copied(), Some("running"), "item {} must emit running first: {:?}", item.index, seq);
        assert_eq!(seq.last().copied(), Some("quarantined"), "item {} must still emit final status: {:?}", item.index, seq);
        let running_pos = events.iter().position(|(i, _, s)| *i == item.index && s == "running").unwrap();
        let final_pos = events.iter().rposition(|(i, _, s)| *i == item.index && s == "quarantined").unwrap();
        assert!(running_pos < final_pos, "running must precede final status for item {}", item.index);
        assert_eq!(events[running_pos].1.to_ascii_lowercase(), item.path.to_ascii_lowercase(), "running event must carry item path");
        assert!(events.iter().all(|(i, _, s)| *i != item.index || s != "skipped"), "no premature skipped status: {:?}", events);
    }
    // 事件顺序：item0 running -> item0 quarantined -> item1 running -> item1 quarantined
    let compact: Vec<(usize, &str)> = events.iter().map(|(i, _, s)| (*i, s.as_str())).collect();
    assert_eq!(compact, vec![(0, "running"), (0, "quarantined"), (1, "running"), (1, "quarantined")], "event order");
}

// ---------------------------------------------------------------------------
// #13: 永久释放断点容错 —— 单项被独占锁占用时继续释放同批其余项，解锁后重试清仓
// ---------------------------------------------------------------------------

#[test]
fn purge_best_effort_continues_past_locked_item_and_retries_cleanly() {
    let run = TestRun::new();
    let rules = builtin_rules();
    let cfg = run.cfg();
    let mock = MockRecycleBin::new();
    let cancel = AtomicBool::new(false);

    let dir0 = run.targets.join("locked_item");
    let dir1 = run.targets.join("free_item");
    write_file(&dir0.join("locked.bin"), b"LOCKED-DATA"); // 11 bytes
    write_file(&dir0.join("free-a.txt"), b"FREE0"); // 5 bytes
    write_file(&dir1.join("free-b.bin"), b"FREE1-DATA"); // 10 bytes
    let s = vec![
        sugg(&dir0, OwnerType::Software, Risk::Low, Action::DeleteDir, 16),
        sugg(&dir1, OwnerType::Software, Risk::Low, Action::DeleteDir, 10),
    ];
    let mut plan = create_plan(
        &s,
        &[s[0].path.clone(), s[1].path.clone()],
        &rules,
        None,
    )
    .expect("create plan");
    assert_eq!(plan.items.len(), 2, "rejected: {:?}", plan.rejected);
    let batch_id = plan.plan_id.clone();
    let token = plan.approval_token.clone();
    let rep = execute_plan(&mut plan, &token, false, &cfg, &mock, &cancel, &mut |_, _, _| {})
        .expect("execute plan");
    assert_eq!(rep.quarantined_count, 2, "report: {rep:?}");

    let batches = list_quarantine_batches(&cfg).unwrap();
    assert_eq!(batches.len(), 1);
    let qroot0 = PathBuf::from(
        &batches[0]
            .items
            .iter()
            .find(|it| it.index == 0)
            .expect("item-0")
            .quarantine_path,
    );
    let qroot1 = PathBuf::from(
        &batches[0]
            .items
            .iter()
            .find(|it| it.index == 1)
            .expect("item-1")
            .quarantine_path,
    );
    assert!(qroot0.is_dir() && qroot1.is_dir());
    let locked_path = qroot0.join("locked.bin");
    assert!(locked_path.is_file());

    // Windows 独占方式打开（share_mode=0），制造真实的 os error 32 锁占用。
    let locked_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked_path)
        .expect("open locked file exclusively");

    let pr = purge_quarantine_batch(&cfg, &batch_id).expect("best-effort purge must succeed");
    assert!(!qroot1.exists(), "item-1 must be fully purged despite item-0 lock");
    assert_eq!(pr.released_bytes, 5 + 10, "item-0 unlocked file + item-1 all bytes");
    assert!(pr.skipped_count >= 1, "locked file must be counted as skipped");
    assert_eq!(pr.remaining_bytes, 11, "locked file remains");
    assert_eq!(pr.status, "partial_purged");
    assert!(!pr.batch_dir_removed, "batch dir must remain while locked residue exists");
    assert!(locked_path.is_file(), "locked file must remain untouched");

    let batches = list_quarantine_batches(&cfg).unwrap();
    let b = &batches[0];
    assert_eq!(b.state, "partial_purged");
    let it0 = b.items.iter().find(|it| it.index == 0).expect("item-0");
    let it1 = b.items.iter().find(|it| it.index == 1).expect("item-1");
    assert_eq!(it0.state, "partial_purged");
    assert_eq!(it0.moved_bytes, 11);
    assert!(!it0.purge_skipped.is_empty(), "skipped samples must be recorded");
    assert_eq!(it1.state, "purged");
    assert_eq!(it1.moved_bytes, 0);
    assert!(it1.purge_skipped.is_empty());
    assert!(
        has_audit_prefix(&cfg.audit_dir, &format!("audit-{batch_id}-purge-")),
        "partial purge audit log must be written"
    );
    let audit_file = fs::read_dir(&cfg.audit_dir)
        .unwrap()
        .flatten()
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("audit-{batch_id}-purge-"))
        })
        .expect("partial purge audit file");
    let aj: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(audit_file.path()).unwrap()).unwrap();
    assert_eq!(aj["status"], "partial_purged");
    assert_eq!(aj["released_bytes"], 15);
    assert_eq!(aj["remaining_bytes"], 11);
    assert!(aj["skipped_count"].as_u64().unwrap_or(0) >= 1);

    // 释放独占锁后重试：剩余锁定文件与批次目录全部彻底清仓。
    drop(locked_handle);
    let pr2 = purge_quarantine_batch(&cfg, &batch_id).expect("retry purge after unlock");
    assert_eq!(pr2.released_bytes, 11);
    assert_eq!(pr2.skipped_count, 0);
    assert_eq!(pr2.remaining_bytes, 0);
    assert_eq!(pr2.status, "purged");
    assert!(pr2.batch_dir_removed);
    assert!(!locked_path.exists());
    assert!(!run.quarantine.join(&batch_id).exists(), "batch dir must be fully removed");

    let batches = list_quarantine_batches(&cfg).unwrap();
    let b = &batches[0];
    assert_eq!(b.state, "purged");
    assert!(b.items.iter().all(|it| it.state == "purged"), "all items purged: {:?}", b.items);
    assert!(b.items.iter().all(|it| it.moved_bytes == 0 && it.purge_skipped.is_empty()));
}