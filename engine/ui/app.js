/* ARK-Storage 离线桌面客户端（里程碑 C2）
 * 纯原生 JS，无任何外部依赖与外部资源；所有动态文本一律通过 textContent 写入 DOM。
 * 本地安全模式：扫描/分析只读；安全清理必须先在弹窗预览计划并显式确认；永不默认勾选，永不静默永久删除。
 */
(function () {
  "use strict";

  var TOKEN = window.__ARK_TOKEN__ || "";

  // ---------------------------------------------------------------------------
  // Constants
  // ---------------------------------------------------------------------------
  var OWNER_TYPES = ["system", "game", "software", "project", "ai_model", "user_files", "recycle_bin", "ark", "unknown", "unaccounted"];
  var TYPE_LABELS = {
    system: "系统", game: "游戏", software: "软件", project: "开发项目", ai_model: "AI 模型",
    user_files: "用户文件", recycle_bin: "回收站", ark: "ARK 开发环境", unknown: "未识别", unaccounted: "未统计"
  };
  var TYPE_COLORS = {
    system: "#64748b", game: "#7c6fd6", software: "#4f8ef7", project: "#0ea5e9", ai_model: "#6366f1",
    user_files: "#d99a2b", recycle_bin: "#2fb37a", ark: "#0f8a80", unknown: "#94a3b8", unaccounted: "#cbd5e1"
  };
  var RISK_META = {
    protected: { label: "S 级保护", color: "#6b7280", rank: 0 },
    high: { label: "高风险", color: "#b91c1c", rank: 1 },
    review: { label: "需复核", color: "#b45309", rank: 2 },
    low: { label: "低风险", color: "#15803d", rank: 3 }
  };
  var RISK_FILTER_OPTIONS = [
    ["all", "全部"], ["protected", "protected（S 级保护）"], ["high", "high（高风险）"],
    ["review", "review（需人工复核）"], ["low", "low（低风险）"]
  ];
  var PARTS = ["body", "data", "cache", "build", "download", "model", "other"];
  var PART_LABELS = { body: "本体", data: "数据", cache: "缓存", build: "过程/构建", download: "下载", model: "模型", other: "其他" };
  var PART_COLORS = { body: "#4f8ef7", data: "#0ea5e9", cache: "#d99a2b", build: "#8b7bd8", download: "#db6b97", model: "#6366f1", other: "#94a3b8" };
  var ACTION_LABELS = {
    none: "不处理", delete_contents: "清空目录内容", delete_dir: "删除可重建目录", review_manually: "人工核对",
    uninstall: "卸载（人工）", empty_recycle_bin: "清空回收站", system_tool: "系统工具"
  };
  var SMART_ALERT_LABELS = { ok: "健康安全", warn: "写入偏高/注意", danger: "危险预警" };
  var SMART_TASK_ENABLED_TEXT = "已开启：每日 09:30 自动静默采样 1 秒";
  var RUNNING_ACTION_TEXT = {
    empty_recycle_bin: "正在清空回收站：",
    delete_dir: "正在移入同卷隔离区：",
    delete_contents: "正在移入同卷隔离区："
  };

  // ---------------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------------
  var state = {
    health: null,
    report: null,
    reportSource: "",
    recentFiles: [],
    drives: [],
    userRulesCount: null,
    view: "dashboard",
    treemap: {
      mode: "assets",
      color: "type",
      showUnaccounted: false,
      level: 0,
      ownerType: null,
      assetKey: null,
      blocks: [],
      rects: [],
      levelTotal: 0,
      hoverKey: null,
      emptyMsg: "暂无可显示的树状图数据",
      tree: { rootIdx: 0, nodeIdx: 0, loadedRoot: null, loading: false, breadcrumbs: [], current: null, children: [] }
    },
    rankings: { tab: "assets", q: "", type: "all", risk: "all", expanded: {} },
    cleanup: {
      risk: "all", q: "", selected: {}, doneBadges: {}, hideDone: false, modalPlan: null, pollTimer: null, running: false,
      stopwatchTimer: null, serverElapsedMs: 0, elapsedCalibratedAt: 0,
      externalDeleted: {}, externalDeletedPaths: {}, verifying: false
    },
    quarantine: { batches: [], logs: [], loaded: false, expandedLogs: {} },
    trends: {
      loaded: false,
      overview: null,
      overviewLoading: false,
      probing: false,
      scheduleBusy: false,
      snapshots: [],
      snapshotsLoaded: false,
      savingSnapshot: false,
      diff: null,
      diffLoading: false,
      diffMode: "assets",
      diffFrom: "",
      diffTo: "",
      smartDiskKey: "",
      smartMetric: "write",
      savingTbwKey: ""
    },
    uninstall: {
      loaded: false,
      loading: false,
      apps: [],
      total: 0,
      protectedCount: 0,
      q: "",
      hideProtected: true,
      sort: "name",
      tab: "apps",
      scanningAppId: "",
      leftover: {
        visible: false,
        appId: "",
        displayName: "",
        installLocation: "",
        candidates: [],
        total: 0,
        executableCount: 0,
        confidenceCounts: { high: 0, medium: 0, low: 0 },
        elapsedMs: 0,
        dim: "all",
        selected: {}
      },
      modal: {
        plan: null,
        running: false,
        pollTimer: null,
        stopwatchTimer: null,
        startedAt: 0,
        elapsedMs: 0,
        calibratedAt: 0
      },
      startup: { loaded: false, loading: false, items: [], q: "" }
    },
    lowSpace: { pct: 15, gb: 30 },
    userRule: { path: "", busy: false },
    rulesManager: { loading: false, data: null }
  };

  var EXECUTABLE_ACTIONS = { delete_dir: true, delete_contents: true, empty_recycle_bin: true };
  var PURGE_WARNING = "此操作将永久删除隔离区文件并释放磁盘空间，无法恢复。\n请确认已不再需要还原这些文件。";

  // ---------------------------------------------------------------------------
  // DOM & formatting helpers
  // ---------------------------------------------------------------------------
  function $(id) { return document.getElementById(id); }

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function td(content, cls) {
    var c = document.createElement("td");
    if (cls) c.className = cls;
    if (content === null || content === undefined) {
      c.textContent = "-";
    } else if (content instanceof Node) {
      c.appendChild(content);
    } else {
      c.textContent = String(content);
    }
    return c;
  }

  function makeTable(headers) {
    var table = el("table", "data-table");
    var thead = document.createElement("thead");
    var tr = document.createElement("tr");
    headers.forEach(function (h) {
      var th = document.createElement("th");
      if (h.cls) th.className = h.cls;
      th.textContent = h.label;
      tr.appendChild(th);
    });
    thead.appendChild(tr);
    table.appendChild(thead);
    var tbody = document.createElement("tbody");
    table.appendChild(tbody);
    return { table: table, tbody: tbody };
  }

  function emptyState(msg) {
    return el("div", "empty-state", msg);
  }

  function sumBy(arr, key) {
    var t = 0;
    for (var i = 0; i < arr.length; i++) t += Number(arr[i][key] || 0);
    return t;
  }

  // 热力分级：按当前列/榜单最大值归一化，低占比保持中性，高占比温和琥珀强调。
  function heatClass(val, maxVal) {
    var m = Number(maxVal || 0);
    var ratio = m > 0 ? Number(val || 0) / m : 0;
    if (!isFinite(ratio) || ratio < 0.15) return "";
    if (ratio < 0.40) return "heat-1";
    if (ratio < 0.70) return "heat-2";
    return "heat-3";
  }

  function fmtBytes(n) {
    if (n === null || n === undefined || !isFinite(Number(n))) return "-";
    var v = Number(n);
    var neg = v < 0;
    v = Math.abs(v);
    var units = ["B", "KB", "MB", "GB", "TB", "PB"];
    var i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    var s = i === 0 ? String(Math.round(v)) : v.toFixed(2);
    return (neg ? "-" : "") + s + " " + units[i];
  }

  function fmtGB(n) {
    if (n === null || n === undefined || !isFinite(Number(n))) return "-";
    return (Number(n) / 1073741824).toFixed(2) + " GB";
  }

  function fmtInt(n) {
    var v = Number(n || 0);
    if (!isFinite(v)) return "-";
    return Math.round(v).toLocaleString("zh-CN");
  }

  function fmtPct(part, total) {
    if (!total) return "0.00%";
    return (Number(part || 0) / Number(total) * 100).toFixed(2) + "%";
  }

  function baseName(p) {
    if (!p) return "";
    var s = String(p).replace(/[\\/]+$/, "");
    if (!s) return String(p);
    var segs = s.split(/[\\/]/);
    return segs[segs.length - 1] || s;
  }

  function typeLabel(type) {
    var rep = state.report;
    if (rep && rep.owner_types) {
      for (var i = 0; i < rep.owner_types.length; i++) {
        if (rep.owner_types[i].type === type && rep.owner_types[i].label_zh) return rep.owner_types[i].label_zh;
      }
    }
    return TYPE_LABELS[type] || type || "未分类";
  }

  function typeTag(type) {
    if (!type) return el("span", "tag", "-");
    return el("span", "tag type-badge", typeLabel(type));
  }

  function riskTag(risk, withCode) {
    if (!risk) return el("span", "tag", "-");
    var m = RISK_META[risk];
    var text = m ? m.label : risk;
    if (withCode) text += " (" + risk + ")";
    return el("span", "tag risk-" + risk, text);
  }

  function actionTag(action) {
    if (!action) return el("span", "tag", "-");
    return el("span", "tag", ACTION_LABELS[action] || action);
  }

  function maxRiskOf(risks) {
    var best = null;
    risks.forEach(function (r) {
      if (!r || !RISK_META[r]) return;
      if (!best || RISK_META[r].rank < RISK_META[best].rank) best = r;
    });
    return best;
  }

  var toastTimer = null;
  function showToast(msg, ms) {
    var t = $("toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.add("hidden"); }, ms || 2200);
  }

  function copyText(text, okMsg) {
    function done(ok) { showToast(ok ? (okMsg || "已复制") : "复制失败，请手动选择文本复制", 1800); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, function () { fallbackCopy(text, done); });
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, done) {
    try {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "readonly");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand("copy");
      document.body.removeChild(ta);
      done(!!ok);
    } catch (e) {
      done(false);
    }
  }

  function makeCopyBtn(text) {
    var b = el("button", "btn btn-small", "复制路径");
    b.type = "button";
    b.title = text;
    b.addEventListener("click", function (e) {
      e.stopPropagation();
      copyText(text, "已复制路径");
    });
    return b;
  }

  // ---------------------------------------------------------------------------
  // Milestone F: reveal in Explorer + custom classification/protection rules
  // ---------------------------------------------------------------------------
  // MG UX #1: reveal 404 -> read-only check-paths confirmation before marking 已外部删除.
  // 只有后端只读核验返回 status === "missing" 才标记；unknown / reparse_blocked 一律保持原状态。
  function revealPath(path) {
    if (!path) {
      showToast("没有可定位的路径", 2000);
      return Promise.resolve(null);
    }
    return api("/api/system/reveal", { method: "POST", body: { path: path } }).then(function (res) {
      showToast("已在资源管理器中定位", 2200);
      return res;
    }).catch(function (err) {
      if (err && err.status === 404) {
        return api("/api/system/check-paths", { method: "POST", body: { paths: [path] } }).then(function (res) {
          var r = res && res.results && res.results[0];
          if (r && r.status === "missing") {
            markPathExternallyDeleted(path);
            renderCleanup();
            if (state.view === "rankings") renderRankings();
            if (state.view === "treemap") renderTreemap();
            showToast("文件已不存在，已标记为「已外部删除」", 3200);
            return { ok: false, missing: true, path: r.normalized_path || path };
          }
          var why = (r && r.error) ? r.error : ("状态：" + (r ? r.status : "未知"));
          showToast("打开所在位置失败：路径可能已不存在，但只读核验无法确认（" + why + "），未标记为已删除", 4400);
          return null;
        }).catch(function (e2) {
          showToast("打开所在位置失败：" + err.message + "（只读核验失败：" + e2.message + "）", 4400);
          return null;
        });
      }
      showToast("打开所在位置失败：" + err.message, 4200);
      return null;
    });
  }

  function makeRevealBtn(text, label) {
    var b = el("button", "btn btn-small btn-reveal", label || "打开位置");
    b.type = "button";
    b.title = "在资源管理器中定位：" + (text || "");
    b.addEventListener("click", function (e) {
      e.stopPropagation();
      revealPath(text || "");
    });
    return b;
  }

  // 通用受保护根检查（不再包含任何个人化硬编码路径）；
  // 其余动态自保护路径（运行 exe 目录、工作区根、%LOCALAPPDATA%\ARK-Storage 等）由后端校验拒绝，
  // 报告中的 risk === "protected" 项也不会提供「归类/保护」入口。
  function isHardcodedProtectedPath(path) {
    var s = String(path || "").replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
    if (/^[a-z]:\\windows(?:$|\\)/.test(s)) return true;
    if (/^[a-z]:\\ark-storage-quarantine(?:$|\\)/.test(s)) return true;
    return false;
  }

  function canOfferRuleForPath(path, risk) {
    if (!path || risk === "protected") return false;
    return !isHardcodedProtectedPath(path);
  }

  function makeRuleBtn(path) {
    var b = el("button", "btn btn-small btn-rule", "归类/保护");
    b.type = "button";
    b.title = "为这个路径设置自定义归类或永久保护：" + (path || "");
    b.addEventListener("click", function (e) {
      e.stopPropagation();
      openUserRuleModal(path);
    });
    return b;
  }

  function openUserRuleModal(path) {
    if (!path) return;
    state.userRule.path = path;
    state.userRule.busy = false;
    $("user-rule-target-path").textContent = path;
    $("user-rule-owner").value = baseName(path) || "";
    $("user-rule-owner-type").value = "project";
    $("user-rule-part").value = "other";
    $("user-rule-reason").value = "";
    $("user-rule-mode-classify").checked = true;
    $("user-rule-mode-protect").checked = false;
    $("user-rule-error").classList.add("hidden");
    $("user-rule-error").textContent = "";
    $("btn-user-rule-save").disabled = false;
    updateUserRuleModalMode();
    $("user-rule-modal").classList.remove("hidden");
  }

  function closeUserRuleModal() {
    if (state.userRule.busy) return;
    $("user-rule-modal").classList.add("hidden");
    state.userRule.path = "";
  }

  function userRuleMode() {
    return $("user-rule-mode-protect").checked ? "protect" : "classify";
  }

  function updateUserRuleModalMode() {
    var mode = userRuleMode();
    $("user-rule-classify-fields").classList.toggle("hidden", mode !== "classify");
    $("user-rule-protect-hint").classList.toggle("hidden", mode !== "protect");
    $("user-rule-error").classList.add("hidden");
  }

  function showUserRuleError(msg) {
    var box = $("user-rule-error");
    box.textContent = msg || "";
    box.classList.toggle("hidden", !msg);
  }

  function saveUserRule() {
    if (state.userRule.busy) return;
    var path = state.userRule.path;
    var mode = userRuleMode();
    var body = { mode: mode, path: path };
    if (mode === "classify") {
      var owner = ($("user-rule-owner").value || "").trim();
      if (!owner) {
        showUserRuleError("请填写归属名称（1~100 个字符）");
        $("user-rule-owner").focus();
        return;
      }
      body.owner_type = $("user-rule-owner-type").value;
      body.owner = owner;
      body.part = $("user-rule-part").value;
      var reason = ($("user-rule-reason").value || "").trim();
      if (reason) body.reason = reason;
    }
    state.userRule.busy = true;
    $("btn-user-rule-save").disabled = true;
    showUserRuleError("");
    api("/api/rules/user/add", { method: "POST", body: body }).then(function (data) {
      state.userRule.busy = false;
      $("btn-user-rule-save").disabled = false;
      applyUserRulesCount(data);
      $("user-rule-modal").classList.add("hidden");
      state.userRule.path = "";
      showToast("规则已保存，点击『新建扫描』即可按新规则重新归类", 3600);
      if (!$("rules-manager-modal").classList.contains("hidden")) loadRulesManager();
    }).catch(function (err) {
      state.userRule.busy = false;
      $("btn-user-rule-save").disabled = false;
      showUserRuleError("保存规则失败：" + err.message);
    });
  }

  function openRulesManager() {
    $("rules-manager-modal").classList.remove("hidden");
    loadRulesManager();
  }

  function closeRulesManager() {
    $("rules-manager-modal").classList.add("hidden");
  }

  function showRulesManagerError(msg) {
    var box = $("rules-manager-error");
    box.textContent = msg || "";
    box.classList.toggle("hidden", !msg);
  }

  function loadRulesManager() {
    if (state.rulesManager.loading) return;
    state.rulesManager.loading = true;
    showRulesManagerError("");
    $("rules-manager-path").textContent = "正在读取用户规则文件…";
    var content = $("rules-manager-content");
    clear(content);
    content.appendChild(el("div", "cleanup-empty", "正在加载自定义规则…"));
    api("/api/rules/user").then(function (data) {
      state.rulesManager.loading = false;
      state.rulesManager.data = data || null;
      renderRulesManager(data || {});
    }).catch(function (err) {
      state.rulesManager.loading = false;
      $("rules-manager-path").textContent = "";
      clear(content);
      showRulesManagerError("读取自定义规则失败：" + err.message);
    });
  }

  function rulesOwnerTypeLabel(t) {
    return TYPE_LABELS[t] || t || "-";
  }

  function rulesPartLabel(p) {
    return PART_LABELS[p] || p || "-";
  }

  function deleteUserRule(kind, index) {
    showRulesManagerError("");
    api("/api/rules/user/delete", { method: "POST", body: { kind: kind, index: index } }).then(function (data) {
      state.rulesManager.data = data || null;
      renderRulesManager(data || {});
      showToast("已删除规则", 2000);
    }).catch(function (err) {
      showRulesManagerError("删除规则失败：" + err.message);
    });
  }

  function renderRulesManager(data) {
    applyUserRulesCount(data);
    $("rules-manager-path").textContent = "规则文件：" + (data.path || "-");
    var content = $("rules-manager-content");
    clear(content);
    var protectedPaths = data.protected_paths || [];
    var rules = data.rules || [];

    content.appendChild(el("h3", "rules-section-title", "受保护路径（" + protectedPaths.length + "）"));
    if (!protectedPaths.length) {
      content.appendChild(el("div", "rules-empty", "尚未添加永久保护路径。可在存储排行榜或树状面积图中点击「归类/保护」添加。"));
    } else {
      var pList = el("div", "rules-list");
      protectedPaths.forEach(function (p, idx) {
        var row = el("div", "rules-item");
        var main = el("div", "rules-item-main");
        main.appendChild(el("div", "rules-item-path", p));
        main.appendChild(el("div", "rules-item-meta", "S 级永久保护 · 永不进入清理建议"));
        row.appendChild(main);
        var ops = el("div", "rules-item-ops");
        ops.appendChild(makeRevealBtn(p));
        var del = el("button", "btn btn-small btn-danger", "删除");
        del.type = "button";
        del.addEventListener("click", function () { deleteUserRule("protected_path", idx); });
        ops.appendChild(del);
        row.appendChild(ops);
        pList.appendChild(row);
      });
      content.appendChild(pList);
    }

    content.appendChild(el("h3", "rules-section-title", "自定义分类规则（" + rules.length + "）"));
    if (!rules.length) {
      content.appendChild(el("div", "rules-empty", "尚未添加自定义分类规则。"));
    } else {
      var rList = el("div", "rules-list");
      rules.forEach(function (r, idx) {
        var row = el("div", "rules-item");
        var main = el("div", "rules-item-main");
        main.appendChild(el("div", "rules-item-path", r.pattern || "-"));
        var meta = "类别：" + rulesOwnerTypeLabel(r.owner_type) + " · 归属：" + (r.owner || "-") +
          " · 内容：" + rulesPartLabel(r.part) + " · 风险：" + (RISK_META[r.risk] ? RISK_META[r.risk].label : (r.risk || "-")) +
          " · 动作：" + (ACTION_LABELS[r.action] || r.action || "-") + " · 优先级 " + (r.priority || "-");
        if (r.reason) meta += " · 备注：" + r.reason;
        main.appendChild(el("div", "rules-item-meta", meta));
        row.appendChild(main);
        var ops = el("div", "rules-item-ops");
        ops.appendChild(makeRevealBtn(r.pattern || ""));
        var del = el("button", "btn btn-small btn-danger", "删除");
        del.type = "button";
        del.addEventListener("click", function () { deleteUserRule("rule", idx); });
        ops.appendChild(del);
        row.appendChild(ops);
        rList.appendChild(row);
      });
      content.appendChild(rList);
    }
  }

  // ---------------------------------------------------------------------------
  // Milestone F: low disk space warning
  // ---------------------------------------------------------------------------
  var LOW_SPACE_CFG_KEY = "ark-storage-low-space-cfg";
  var GIB = 1073741824;

  function loadLowSpaceCfg() {
    var cfg = { pct: 15, gb: 30 };
    try {
      var raw = localStorage.getItem(LOW_SPACE_CFG_KEY);
      if (raw) {
        var parsed = JSON.parse(raw);
        if (parsed && isFinite(Number(parsed.pct))) cfg.pct = Math.max(0, Math.min(100, Number(parsed.pct)));
        if (parsed && isFinite(Number(parsed.gb))) cfg.gb = Math.max(0, Number(parsed.gb));
      }
    } catch (e) { /* ignore corrupted localStorage */ }
    state.lowSpace = cfg;
    $("low-space-pct").value = String(cfg.pct);
    $("low-space-gb").value = String(cfg.gb);
  }

  function saveLowSpaceCfg() {
    var pct = Number($("low-space-pct").value);
    var gb = Number($("low-space-gb").value);
    if (!isFinite(pct) || pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    if (!isFinite(gb) || gb < 0) gb = 0;
    state.lowSpace = { pct: pct, gb: gb };
    try { localStorage.setItem(LOW_SPACE_CFG_KEY, JSON.stringify(state.lowSpace)); } catch (e) { /* ignore */ }
    renderLowSpaceBanner();
  }

  function fetchFixedDrives() {
    return api("/api/drives").then(function (list) {
      if (!Array.isArray(list)) return [];
      return list.filter(function (d) { return d && d.is_subst === false && d.drive_type === "fixed"; });
    }).catch(function () { return state.drives || []; });
  }

  function renderLowSpaceBanner() {
    var banner = $("low-space-banner");
    if (!banner) return;
    clear(banner);
    var cfg = state.lowSpace || { pct: 15, gb: 30 };
    var alerts = [];
    (state.drives || []).forEach(function (d) {
      if (!d || d.is_subst !== false || d.drive_type !== "fixed") return;
      var total = Number(d.total_bytes || 0);
      var free = d.free_bytes === null || d.free_bytes === undefined ? null : Number(d.free_bytes);
      if (!total || free === null || !isFinite(free)) return;
      var freePct = free / total * 100;
      var lowPct = freePct < Number(cfg.pct || 0);
      var lowGb = free < Number(cfg.gb || 0) * GIB;
      if (lowPct || lowGb) {
        var letter = d.letter || "?";
        if (letter.charAt(letter.length - 1) !== "\\") letter += "\\";
        alerts.push(letter + " 仅剩 " + (free / GIB).toFixed(1) + " GB (" + freePct.toFixed(1) + "%)");
      }
    });
    if (!alerts.length) {
      banner.className = "low-space-banner hidden";
      return;
    }
    banner.className = "low-space-banner";
    banner.appendChild(el("span", "low-space-banner-icon", "⚠"));
    banner.appendChild(el("span", "low-space-banner-text", "低空间预警：" + alerts.join(" ｜ ") + " · 建议及时清理"));
    var btn = el("button", "btn btn-small btn-low-space-go", "立即前往清理工作台");
    btn.type = "button";
    btn.addEventListener("click", function () { setView("cleanup"); });
    banner.appendChild(btn);
  }

  // ---------------------------------------------------------------------------
  // API
  // ---------------------------------------------------------------------------
  function api(path, opts) {
    opts = opts || {};
    var headers = { "X-ARK-Token": TOKEN };
    var init = { method: opts.method || "GET", headers: headers, cache: "no-store" };
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }
    return fetch(path, init).then(function (resp) {
      return resp.text().then(function (txt) {
        var data = null;
        try { data = txt ? JSON.parse(txt) : null; } catch (e) { data = null; }
        if (!resp.ok) {
          var msg = data && data.error ? data.error : ("HTTP " + resp.status);
          var err = new Error(msg);
          err.status = resp.status;
          throw err;
        }
        return data;
      });
    });
  }

  // ---------------------------------------------------------------------------
  // Top-level refresh / navigation / theme / report select
  // ---------------------------------------------------------------------------
  function fetchRecent() {
    return api("/api/reports/recent").then(function (r) { return (r && r.files) || []; });
  }

  function populateReportSelect(files) {
    state.recentFiles = files || [];
    var sel = $("report-select");
    var current = "";
    if (state.reportSource && state.reportSource.indexOf("file:") === 0) current = baseName(state.reportSource);
    clear(sel);
    var live = state.reportSource === "live_scan";
    if (live) {
      var liveOpt = document.createElement("option");
      liveOpt.value = "__live__";
      liveOpt.textContent = "当前：实时扫描结果";
      sel.appendChild(liveOpt);
    }
    var matched = false;
    state.recentFiles.forEach(function (f) {
      var opt = document.createElement("option");
      opt.value = f.name;
      opt.textContent = f.name + "  (" + fmtBytes(f.size_bytes) + ")";
      if (f.name === current) { opt.selected = true; matched = true; }
      sel.appendChild(opt);
    });
    if (!state.recentFiles.length && !live) {
      var ph = document.createElement("option");
      ph.value = "";
      ph.textContent = "（output 目录暂无报告）";
      sel.appendChild(ph);
    }
    if (live) sel.value = "__live__";
    else if (matched) sel.value = current;
    else if (state.recentFiles.length) sel.value = state.recentFiles[0].name;
    else sel.value = "";
    sel.setAttribute("data-current", sel.value);
  }

  function updateSourceStatus() {
    var src = state.reportSource || "";
    var text = "尚未加载报告";
    if (src === "live_scan") text = "当前：实时扫描结果";
    else if (src.indexOf("file:") === 0) text = "报告：" + baseName(src);
    var sel = $("report-select");
    if (sel) sel.title = src || text;
  }

  function fetchUserRulesCount() {
    return api("/api/rules/user").then(function (data) {
      applyUserRulesCount(data);
      return state.userRulesCount;
    }).catch(function () { return state.userRulesCount; });
  }

  function applyUserRulesCount(data) {
    if (!data) return;
    if (!data.protected_paths && !data.rules) return;
    state.userRulesCount = ((data.protected_paths || []).length) + ((data.rules || []).length);
    updateStatusBar();
  }

  function updateStatusBar() {
    var verEl = $("sb-version");
    var statsEl = $("sb-stats");
    if (!verEl || !statsEl) return;
    var rep = state.report;
    var health = state.health;
    var ver = (rep && rep.engine_version) || (health && health.engine_version) || "0.2.0";
    verEl.textContent = "v" + String(ver).replace(/^v/i, "");
    if (!rep) {
      statsEl.textContent = "文件 — · 目录 — · 规则 —";
      statsEl.title = "";
      return;
    }
    var files = 0, dirs = 0;
    (rep.roots || []).forEach(function (r) {
      files += Number(r.files || 0);
      dirs += Number(r.dirs || 0);
    });
    var rules = rep.rules || {};
    var builtinCount = Number(rules.builtin_count || 0);
    var registryCount = Number(rules.registry_count || 0);
    var userCount = state.userRulesCount !== null && state.userRulesCount !== undefined
      ? Number(state.userRulesCount)
      : Number(rules.user_count || 0);
    var ruleText = builtinCount + "+" + registryCount + (userCount > 0 ? "+" + userCount : "");
    statsEl.textContent = "文件 " + fmtInt(files) + " · 目录 " + fmtInt(dirs) + " · 规则 " + ruleText;
    statsEl.title = "规则合计 " + fmtInt(builtinCount + registryCount + userCount) + " 条（内置 " + builtinCount + " + 注册表 " + registryCount + " + 用户 " + userCount + "）";
  }

  function refreshAll() {
    return Promise.all([
      api("/api/health"),
      fetchRecent().catch(function () { return []; }),
      fetchFixedDrives(),
      fetchUserRulesCount()
    ]).then(function (res) {
      state.health = res[0];
      state.reportSource = (res[0] && res[0].report_source) || "";
      state.drives = res[2] || [];
      populateReportSelect(res[1]);
      return api("/api/report").catch(function (err) {
        if (err.status === 404) return null;
        throw err;
      });
    }).then(function (rep) {
      var changed = state.report !== rep;
      state.report = rep;
      if (changed) {
        state.cleanup.selected = {};
        state.cleanup.doneBadges = {};
        state.cleanup.externalDeleted = {};
        state.cleanup.externalDeletedPaths = {};
        state.cleanup.verifying = false;
        state.rankings.expanded = {};
        resetTreemapForReport();
      }
      renderAll();
      if (state.view === "trends") refreshHistorySnapshots(true);
    }).catch(function (err) {
      showToast("加载数据失败：" + err.message, 4200);
    });
  }

  function renderAll() {
    updateSourceStatus();
    updateStatusBar();
    renderDashboard();
    renderTreemap();
    renderRankings();
    renderCleanup();
    updateQuarantineBadge();
    updateSnapshotSaveButton();
  }

  function setView(name) {
    state.view = name;
    var views = document.querySelectorAll(".view");
    for (var i = 0; i < views.length; i++) views[i].classList.toggle("active", views[i].id === "view-" + name);
    var tabs = document.querySelectorAll(".tab-btn");
    for (var j = 0; j < tabs.length; j++) tabs[j].classList.toggle("active", tabs[j].getAttribute("data-view") === name);
    if (name === "treemap") {
      renderTreemap();
      setTimeout(function () { drawTreemapCanvas(); }, 0);
    }
    if (name === "cleanup") renderCleanup();
    if (name === "rankings") renderRankings();
    if (name === "dashboard") renderDashboard();
    if (name === "quarantine") loadQuarantineView();
    if (name === "trends") loadTrendsView();
    if (name === "uninstall") loadUninstallView();
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme === "dark" ? "dark" : "light");
    $("btn-theme").textContent = theme === "dark" ? "浅色主题" : "深色主题";
  }

  function initTheme() {
    var t = "light";
    try { t = localStorage.getItem("ark-storage-theme") || "light"; } catch (e) { t = "light"; }
    applyTheme(t);
  }

  // ---------------------------------------------------------------------------
  // View 1: Dashboard
  // ---------------------------------------------------------------------------
  function addKpi(container, label, value, sub, color, onClick) {
    var card = el("div", "kpi-card" + (onClick ? " clickable" : ""));
    var head = el("div", "kpi-head");
    var dot = el("span", "kpi-dot");
    dot.style.background = color;
    head.appendChild(dot);
    head.appendChild(el("span", "kpi-label", label));
    card.appendChild(head);
    var v = el("div", "kpi-value", value);
    // 低风险/需复核两类保留克制语义色，其余主数值统一使用高对比正文色。
    if (color && (label.indexOf("低风险") >= 0 || label.indexOf("复核") >= 0)) v.style.color = color;
    card.appendChild(v);
    card.appendChild(el("div", "kpi-sub", sub));
    if (onClick) card.addEventListener("click", onClick);
    container.appendChild(card);
  }

  function renderDashboard() {
    renderLowSpaceBanner();
    var kpi = $("kpi-cards"), disks = $("disk-health"), bar = $("owner-stack-bar"), tableWrap = $("owner-table"), notes = $("notes-content");
    clear(kpi); clear(disks); clear(bar); clear(tableWrap); clear(notes);
    var rep = state.report;
    if (!rep) {
      kpi.appendChild(emptyState("尚未加载分析报告。点击右上角“新建扫描”对磁盘或目录执行一次只读扫描。"));
      return;
    }
    var roots = rep.roots || [];
    var sugg = rep.suggestions || [];
    var ots = rep.owner_types || [];

    var scanned = 0, used = 0, unaccounted = 0, files = 0, dirs = 0;
    roots.forEach(function (r) {
      scanned += Number(r.scanned_unique_alloc || 0);
      used += Number(r.used || 0);
      unaccounted += Number(r.unaccounted || 0);
      files += Number(r.files || 0);
      dirs += Number(r.dirs || 0);
    });
    var lowItems = sugg.filter(function (s) { return s.risk === "low"; });
    var revItems = sugg.filter(function (s) { return s.risk === "review"; });
    var lowBytes = sumBy(lowItems, "estimated_reclaim_bytes");
    var revBytes = sumBy(revItems, "estimated_reclaim_bytes");
    var protectedBytes = 0;
    ots.forEach(function (o) { if (o.type === "system" || o.type === "ark") protectedBytes += Number(o.unique_alloc || 0); });

    addKpi(kpi, "已扫总占盘", fmtBytes(scanned), fmtInt(files) + " 个文件 · " + fmtInt(dirs) + " 个目录", "#0284c7");
    addKpi(kpi, "磁盘总已用 / 未统计", fmtBytes(used), "未统计 " + fmtBytes(unaccounted) + "（占已用 " + (used ? (unaccounted / used * 100).toFixed(1) + "%" : "-") + "）", "#64748b");
    addKpi(kpi, "低风险可清理预估", fmtBytes(lowBytes), lowItems.length + " 条低风险建议 · 点击查看", "#15803d", function () { gotoCleanup("low"); });
    addKpi(kpi, "需人工复核预估", fmtBytes(revBytes), revItems.length + " 条需复核建议 · 点击查看", "#b45309", function () { gotoCleanup("review"); });
    addKpi(kpi, "保护与系统占用", fmtBytes(protectedBytes), "system + ark 合计 · S 级保护禁删", "#6b7280");

    // Disk health cards
    if (!roots.length) {
      disks.appendChild(emptyState("当前报告不包含任何扫描根信息。"));
    } else {
      roots.forEach(function (r) {
        var card = el("div", "disk-card");
        var head = el("div", "disk-head");
        head.appendChild(el("span", "disk-path", r.path || "(未知根)"));
        var badge = el("span", "status-badge disk-badge status-" + (r.status || "unknown"), r.status || "unknown");
        head.appendChild(badge);
        // MG UX #2: 单盘快速重扫（merge_roots），仅重扫本根，其余根保留上次结果。
        var fastBtn = el("button", "btn btn-small btn-fast-rescan", "快速重扫");
        fastBtn.type = "button";
        var liveNow = hasLiveTree();
        fastBtn.disabled = !liveNow;
        fastBtn.title = liveNow
          ? ("快速重扫此根（单盘合并重扫），其余盘保留上次结果：" + (r.path || ""))
          : "需要先完成一次实时扫描后才能对单盘快速重扫";
        fastBtn.addEventListener("click", function (e) {
          e.stopPropagation();
          if (fastBtn.disabled) return;
          startRescan([r.path], "merge_roots", "快速重扫");
        });
        head.appendChild(fastBtn);
        card.appendChild(head);

        var total = Number(r.total || 0), usedB = Number(r.used || 0);
        var usedPct = total > 0 ? Math.min(100, Math.max(0, usedB / total * 100)) : 0;
        var bar2 = el("div", "disk-bar");
        var fill = el("div", "disk-bar-fill");
        fill.style.width = usedPct.toFixed(1) + "%";
        bar2.appendChild(fill);
        card.appendChild(bar2);

        var cap = el("div", "disk-bar-caption");
        cap.appendChild(el("span", "", "已用 " + fmtBytes(usedB) + " / 共 " + fmtBytes(total) + "（" + usedPct.toFixed(1) + "%）"));
        cap.appendChild(el("span", "", "文件系统：" + (r.fs || "-")));
        card.appendChild(cap);

        var stats = el("div", "disk-stats");
        function stat(k, v) {
          var row = el("div", "row");
          row.appendChild(el("span", "k", k));
          row.appendChild(el("span", "v", v));
          stats.appendChild(row);
        }
        stat("已扫覆盖率", usedB > 0 ? fmtPct(r.scanned_unique_alloc, usedB) : "-");
        stat("已扫唯一分配", fmtBytes(r.scanned_unique_alloc));
        stat("未统计量", fmtBytes(r.unaccounted));
        stat("文件 / 目录", fmtInt(r.files) + " / " + fmtInt(r.dirs));
        stat("无权限目录", fmtInt(r.inaccessible_dirs));
        stat("跳过重解析点", fmtInt(r.skipped_reparse));
        card.appendChild(stats);
        disks.appendChild(card);
      });
    }

    // Owner type composition
    var totalAll = sumBy(ots, "unique_alloc");
    if (!ots.length) {
      bar.appendChild(emptyState("当前报告不包含分类占比信息。"));
    } else {
      var ordered = OWNER_TYPES.map(function (t) {
        for (var i = 0; i < ots.length; i++) if (ots[i].type === t) return ots[i];
        return { type: t, label_zh: TYPE_LABELS[t], unique_alloc: 0, path_logical: 0, files: 0 };
      });
      ots.forEach(function (o) {
        if (OWNER_TYPES.indexOf(o.type) < 0) ordered.push(o);
      });
      ordered.forEach(function (o) {
        var alloc = Number(o.unique_alloc || 0);
        if (alloc <= 0 || totalAll <= 0) return;
        var seg = el("div", "stack-seg" + (o.type === "unaccounted" ? " striped" : ""));
        seg.style.width = (alloc / totalAll * 100).toFixed(3) + "%";
        if (o.type !== "unaccounted") seg.style.background = TYPE_COLORS[o.type] || "#94a3b8";
        seg.title = (o.label_zh || TYPE_LABELS[o.type] || o.type) + "：" + fmtBytes(alloc) + "（" + fmtPct(alloc, totalAll) + "）";
        bar.appendChild(seg);
      });

      var built = makeTable([
        { label: "分类" }, { label: "实际占盘", cls: "right" }, { label: "逻辑大小", cls: "right" },
        { label: "占比", cls: "right" }, { label: "文件数", cls: "right" }
      ]);
      ordered.forEach(function (o) {
        var type = o.type;
        var tr = document.createElement("tr");
        tr.className = "clickable-row";
        tr.title = "点击跳转到存储排行榜并按「" + typeLabel(type) + "」筛选";
        tr.addEventListener("click", function () { jumpToRankingType(type); });
        var nameTd = td("");
        var dot = el("span", "color-dot");
        if (type !== "unaccounted") dot.style.background = TYPE_COLORS[type] || "#94a3b8";
        dot.style.marginRight = "6px";
        nameTd.appendChild(dot);
        nameTd.appendChild(el("span", "", o.label_zh || TYPE_LABELS[type] || type));
        nameTd.appendChild(el("span", "", "  " + (type || "")));
        nameTd.lastChild.style.color = "var(--text-muted)";
        nameTd.lastChild.style.fontSize = "11.5px";
        tr.appendChild(nameTd);
        var ownerHeat = heatClass(o.unique_alloc, totalAll);
        tr.appendChild(td(fmtGB(o.unique_alloc), "right num " + ownerHeat));
        tr.appendChild(td(fmtGB(o.path_logical), "right num"));
        tr.appendChild(td(fmtPct(o.unique_alloc, totalAll), "right num " + ownerHeat));
        tr.appendChild(td(fmtInt(o.files), "right num"));
        built.tbody.appendChild(tr);
      });
      tableWrap.appendChild(built.table);
    }

    // Notes / rules / errors
    var rules = rep.rules || {};
    notes.appendChild(el("h4", "", "规则统计"));
    notes.appendChild(el("div", "", "内置规则 " + fmtInt(rules.builtin_count) + " 条 · 注册表规则 " + fmtInt(rules.registry_count) + " 条 · 用户规则 " + fmtInt(rules.user_count) + " 条"));
    if (rules.warnings && rules.warnings.length) {
      notes.appendChild(el("h4", "", "规则警告 (" + rules.warnings.length + ")"));
      var wul = document.createElement("ul");
      rules.warnings.forEach(function (w) { wul.appendChild(el("li", "", w)); });
      notes.appendChild(wul);
    }
    if (rep.notes && rep.notes.length) {
      notes.appendChild(el("h4", "", "分析说明"));
      var nul = document.createElement("ul");
      rep.notes.forEach(function (n) { nul.appendChild(el("li", "", n)); });
      notes.appendChild(nul);
    }
    notes.appendChild(el("h4", "", "错误样本"));
    var errs = rep.errors_sample || [];
    if (!errs.length) {
      notes.appendChild(el("div", "", "无错误样本（errors_sample 为空）。"));
    } else {
      var eul = document.createElement("ul");
      errs.slice(0, 10).forEach(function (e) {
        eul.appendChild(el("li", "", (e.root ? "[" + e.root + "] " : "") + (e.path || "") + " · " + (e.stage || "") + " · " + (e.message || "")));
      });
      if (errs.length > 10) eul.appendChild(el("li", "", "…… 其余 " + (errs.length - 10) + " 条错误样本已省略"));
      notes.appendChild(eul);
    }
  }

  function gotoCleanup(risk) {
    state.cleanup.risk = risk || "all";
    $("cleanup-risk").value = state.cleanup.risk;
    setView("cleanup");
  }

  function jumpToRankingType(type) {
    state.rankings.tab = "assets";
    state.rankings.type = type || "all";
    state.rankings.risk = "all";
    state.rankings.q = "";
    $("rank-search").value = "";
    $("rank-type").value = state.rankings.type;
    $("rank-risk").value = "all";
    setView("rankings");
  }

  // ---------------------------------------------------------------------------
  // View 2: Treemap (squarified canvas)
  // ---------------------------------------------------------------------------
  function resetTreemapForReport() {
    state.treemap.level = 0;
    state.treemap.ownerType = null;
    state.treemap.assetKey = null;
    state.treemap.blocks = [];
    state.treemap.rects = [];
    state.treemap.hoverKey = null;
    state.treemap.tree = { rootIdx: 0, nodeIdx: 0, loadedRoot: null, loading: false, breadcrumbs: [], current: null, children: [] };
  }

  function squarify(items, x, y, w, h) {
    var result = [];
    if (!items.length || w <= 0 || h <= 0) return result;
    var total = 0;
    items.forEach(function (it) { total += it.value; });
    if (total <= 0) return result;
    var scale = (w * h) / total;
    var work = items.map(function (it) { return { item: it.item, area: it.value * scale }; });

    function worst(row, side) {
      var sum = 0, max = 0, min = Infinity;
      for (var i = 0; i < row.length; i++) {
        var a = row[i].area;
        sum += a;
        if (a > max) max = a;
        if (a < min) min = a;
      }
      if (sum <= 0 || side <= 0) return Infinity;
      return Math.max((side * side * max) / (sum * sum), (sum * sum) / (side * side * min));
    }

    function layoutRow(row, rx, ry, rw, rh) {
      var sum = 0;
      for (var k = 0; k < row.length; k++) sum += row[k].area;
      if (sum <= 0) return { x: rx, y: ry, w: rw, h: rh };
      if (rw >= rh) {
        var colW = sum / rh;
        var yy = ry;
        for (var i = 0; i < row.length; i++) {
          var hh = row[i].area / colW;
          result.push({ item: row[i].item, x: rx, y: yy, w: colW, h: hh });
          yy += hh;
        }
        return { x: rx + colW, y: ry, w: Math.max(0, rw - colW), h: rh };
      } else {
        var rowH = sum / rw;
        var xx = rx;
        for (var j = 0; j < row.length; j++) {
          var ww = row[j].area / rowH;
          result.push({ item: row[j].item, x: xx, y: ry, w: ww, h: rowH });
          xx += ww;
        }
        return { x: rx, y: ry + rowH, w: rw, h: Math.max(0, rh - rowH) };
      }
    }

    var idx = 0;
    var rx = x, ry = y, rw = w, rh = h;
    while (idx < work.length && rw > 0.01 && rh > 0.01) {
      var side = Math.min(rw, rh);
      var row = [work[idx]];
      idx++;
      while (idx < work.length) {
        var cand = row.concat([work[idx]]);
        if (worst(cand, side) <= worst(row, side)) {
          row = cand;
          idx++;
        } else {
          break;
        }
      }
      var next = layoutRow(row, rx, ry, rw, rh);
      rx = next.x; ry = next.y; rw = next.w; rh = next.h;
    }
    return result;
  }

  function contrastText(hex) {
    var m = /^#([0-9a-f]{6})$/i.exec(hex || "");
    if (!m) return "#0f172a";
    var n = parseInt(m[1], 16);
    var r = (n >> 16) & 255, g = (n >> 8) & 255, b = n & 255;
    var lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
    return lum > 0.62 ? "#0f172a" : "#ffffff";
  }

  function blockColor(block) {
    if (state.treemap.color === "risk") {
      if (block.risk && RISK_META[block.risk]) return RISK_META[block.risk].color;
      return "#94a3b8";
    }
    if (block.owner_type && TYPE_COLORS[block.owner_type]) return TYPE_COLORS[block.owner_type];
    return "#94a3b8";
  }

  function truncateText(ctx, text, maxWidth) {
    if (ctx.measureText(text).width <= maxWidth) return text;
    var s = text;
    while (s.length > 1 && ctx.measureText(s + "…").width > maxWidth) s = s.slice(0, -1);
    return s + "…";
  }

  function drawTreemapCell(ctx, r, hovered) {
    var b = r.item;
    var x = r.x, y = r.y, w = Math.max(1, r.w - 1.5), h = Math.max(1, r.h - 1.5);
    var color = blockColor(b);
    var striped = state.treemap.color === "type" && b.owner_type === "unaccounted";
    ctx.save();
    ctx.beginPath();
    ctx.rect(x, y, w, h);
    ctx.clip();
    var darkTheme = document.documentElement.getAttribute("data-theme") === "dark";
    if (striped) {
      ctx.fillStyle = darkTheme ? "#334155" : "#e2e8f0";
      ctx.fillRect(x, y, w, h);
      ctx.strokeStyle = darkTheme ? "#64748b" : "#94a3b8";
      ctx.lineWidth = 1;
      for (var d = -h; d < w; d += 8) {
        ctx.beginPath();
        ctx.moveTo(x + d, y + h);
        ctx.lineTo(x + d + h, y);
        ctx.stroke();
      }
    } else {
      ctx.fillStyle = color;
      ctx.fillRect(x, y, w, h);
    }
    // separators：保留 1.5px 柔和间隔，使用低对比细边框区分相邻块
    ctx.strokeStyle = darkTheme ? "rgba(255,255,255,0.16)" : "rgba(15,23,42,0.10)";
    ctx.lineWidth = 1;
    ctx.strokeRect(x + 0.5, y + 0.5, Math.max(0, w - 1), Math.max(0, h - 1));
    if (hovered) {
      ctx.strokeStyle = darkTheme ? "#f8fafc" : "#0284c7";
      ctx.lineWidth = 2.5;
      ctx.strokeRect(x + 1.25, y + 1.25, Math.max(0, w - 2.5), Math.max(0, h - 2.5));
    }
    if (w >= 62 && h >= 28) {
      var textColor = striped ? (darkTheme ? "#e2e8f0" : "#0f172a") : contrastText(color);
      ctx.fillStyle = textColor;
      ctx.textBaseline = "alphabetic";
      ctx.textAlign = "left";
      ctx.font = "600 12px \"Microsoft YaHei UI\", \"Segoe UI\", sans-serif";
      var label = truncateText(ctx, b.name || "", w - 12);
      ctx.fillText(label, x + 6, y + 17);
      if (h >= 46) {
        ctx.font = "11px \"Microsoft YaHei UI\", \"Segoe UI\", sans-serif";
        ctx.globalAlpha = 0.92;
        ctx.fillText(fmtBytes(b.alloc), x + 6, y + 32);
        ctx.globalAlpha = 1;
      }
    }
    ctx.restore();
  }

  function drawTreemapCanvas() {
    var canvas = $("treemap-canvas");
    var wrap = $("tm-canvas-wrap");
    if (!canvas || !wrap || wrap.classList.contains("hidden")) return;
    var cssW = wrap.clientWidth || 800;
    var cssH = wrap.clientHeight || 400;
    var dpr = window.devicePixelRatio || 1;
    canvas.width = Math.max(1, Math.floor(cssW * dpr));
    canvas.height = Math.max(1, Math.floor(cssH * dpr));
    var ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);
    var blocks = state.treemap.blocks || [];
    var items = blocks.filter(function (b) { return b.alloc > 0; }).map(function (b) { return { item: b, value: b.alloc }; });
    state.treemap.levelTotal = items.reduce(function (a, it) { return a + it.value; }, 0);
    state.treemap.rects = [];
    if (!items.length) {
      ctx.fillStyle = document.documentElement.getAttribute("data-theme") === "dark" ? "#a8b6ca" : "#64748b";
      ctx.font = "14px \"Microsoft YaHei UI\", \"Segoe UI\", sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(state.treemap.emptyMsg || "暂无可显示的数据", cssW / 2, cssH / 2);
      ctx.textAlign = "left";
      ctx.textBaseline = "alphabetic";
      return;
    }
    var pad = 2;
    var rects = squarify(items, pad, pad, Math.max(1, cssW - pad * 2), Math.max(1, cssH - pad * 2));
    state.treemap.rects = rects;
    rects.forEach(function (r) {
      drawTreemapCell(ctx, r, state.treemap.hoverKey === r.item.key);
    });
  }

  function ttRow(tip, k, v) {
    var row = el("div", "tt-row");
    row.appendChild(el("span", "k", k));
    row.appendChild(el("span", "v", v));
    tip.appendChild(row);
  }

  function showTreemapTooltip(block, clientX, clientY) {
    var tip = $("treemap-tooltip");
    clear(tip);
    tip.appendChild(el("div", "tt-title", block.name || "-"));
    if (block.path) tip.appendChild(el("div", "tt-path", block.path));
    ttRow(tip, "实际占盘", fmtBytes(block.alloc) + "（" + fmtPct(block.alloc, state.treemap.levelTotal) + "）");
    ttRow(tip, "逻辑大小", block.logical !== null && block.logical !== undefined ? fmtBytes(block.logical) : "-");
    if (block.files !== null && block.files !== undefined) ttRow(tip, "文件数", fmtInt(block.files) + (block.dirs ? " / 目录 " + fmtInt(block.dirs) : ""));
    ttRow(tip, "归属资产", block.owner || (block.kind === "owner_type" ? "（类别汇总）" : "-"));
    ttRow(tip, "类别", block.owner_type ? typeLabel(block.owner_type) : "-");
    ttRow(tip, "部分", block.part ? (PART_LABELS[block.part] || block.part) : "-");
    ttRow(tip, "风险", block.risk && RISK_META[block.risk] ? RISK_META[block.risk].label : "-");
    tip.appendChild(el("div", "tt-hint", block.canDrill ? "点击下钻" : "叶子节点"));
    tip.classList.remove("hidden");
    var tw = tip.offsetWidth, th = tip.offsetHeight;
    var left = clientX + 14, top = clientY + 14;
    if (left + tw > window.innerWidth - 8) left = clientX - tw - 14;
    if (top + th > window.innerHeight - 8) top = clientY - th - 14;
    tip.style.left = Math.max(4, left) + "px";
    tip.style.top = Math.max(4, top) + "px";
  }

  function hideTreemapTooltip() {
    $("treemap-tooltip").classList.add("hidden");
  }

  function rectAt(canvas, clientX, clientY) {
    var box = canvas.getBoundingClientRect();
    var x = clientX - box.left;
    var y = clientY - box.top;
    var rects = state.treemap.rects || [];
    for (var i = 0; i < rects.length; i++) {
      var r = rects[i];
      if (x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h) return r;
    }
    return null;
  }

  function computeAssetBlocks() {
    var rep = state.report;
    var tm = state.treemap;
    if (!rep) { tm.blocks = []; tm.emptyMsg = "尚未加载分析报告"; return; }
    var ots = rep.owner_types || [];
    var assets = rep.assets || [];
    if (tm.level === 0) {
      var maxRiskByType = {};
      assets.forEach(function (a) {
        if (!a.owner_type) return;
        var prev = maxRiskByType[a.owner_type];
        if (a.risk_max && RISK_META[a.risk_max] && (!prev || RISK_META[a.risk_max].rank < RISK_META[prev].rank)) maxRiskByType[a.owner_type] = a.risk_max;
      });
      tm.blocks = ots.filter(function (o) {
        if (!o.unique_alloc || o.unique_alloc <= 0) return false;
        if (o.type === "unaccounted" && !tm.showUnaccounted) return false;
        return true;
      }).map(function (o) {
        return {
          kind: "owner_type", key: "type:" + o.type, name: o.label_zh || TYPE_LABELS[o.type] || o.type,
          path: null, owner: "", owner_type: o.type, part: "", risk: maxRiskByType[o.type] || null,
          alloc: Number(o.unique_alloc || 0), logical: Number(o.path_logical || 0), files: Number(o.files || 0),
          dirs: null, canDrill: true
        };
      }).sort(function (a, b) { return b.alloc - a.alloc; });
      tm.emptyMsg = "当前报告没有可显示的分类数据";
      return;
    }
    if (tm.level === 1) {
      tm.blocks = assets.filter(function (a) {
        return a.owner_type === tm.ownerType && Number(a.unique_alloc || 0) > 0;
      }).map(function (a) {
        var partsSum = 0;
        PARTS.forEach(function (p) { partsSum += Number((a.parts && a.parts[p]) || 0); });
        var domPart = "";
        var domVal = -1;
        PARTS.forEach(function (p) {
          var v = Number((a.parts && a.parts[p]) || 0);
          if (v > domVal) { domVal = v; domPart = p; }
        });
        var locs = a.locations || [];
        return {
          kind: "asset", key: "asset:" + a.owner_type + "|" + a.owner, name: a.owner, group: a.group || "",
          path: locs.length ? locs[0].path : "", owner: a.owner, owner_type: a.owner_type, part: domPart,
          risk: a.risk_max || null, alloc: Number(a.unique_alloc || 0), logical: partsSum, files: null, dirs: null,
          canDrill: locs.length > 0, asset: a
        };
      }).sort(function (a, b) { return b.alloc - a.alloc; });
      tm.emptyMsg = "该分类下没有资产数据";
      return;
    }
    var target = null;
    for (var i = 0; i < assets.length; i++) {
      if ("asset:" + assets[i].owner_type + "|" + assets[i].owner === tm.assetKey) { target = assets[i]; break; }
    }
    if (!target) { tm.blocks = []; tm.emptyMsg = "未找到该资产"; return; }
    tm.blocks = (target.locations || []).filter(function (loc) {
      return Number(loc.unique_alloc || 0) > 0;
    }).map(function (loc, idx) {
      return {
        kind: "location", key: "loc:" + idx + ":" + loc.path + "|" + loc.part, name: baseName(loc.path) || loc.path, path: loc.path,
        owner: target.owner, owner_type: target.owner_type, part: loc.part, risk: target.risk_max || null,
        alloc: Number(loc.unique_alloc || 0), logical: null, files: null, dirs: null, canDrill: false
      };
    }).sort(function (a, b) { return b.alloc - a.alloc; });
    tm.emptyMsg = "该资产没有独立位置记录";
  }

  function computeTreeBlocks() {
    var tm = state.treemap;
    var kids = tm.tree.children || [];
    tm.blocks = kids.filter(function (c) { return Number(c.alloc_unique || 0) > 0; }).map(function (c) {
      return {
        kind: c.kind, node: c.node, key: "tree:" + (c.node !== null && c.node !== undefined ? c.node : c.kind + ":" + c.name),
        name: c.name, path: c.path || "", owner: c.owner || "", owner_type: c.owner_type || "", part: c.part || "",
        risk: c.risk || "", action: c.action || "", alloc: Number(c.alloc_unique || 0), logical: Number(c.logical || 0),
        files: Number(c.files || 0), dirs: Number(c.dirs || 0), canDrill: c.kind === "dir" && c.node !== null && c.node !== undefined
      };
    });
    tm.emptyMsg = "当前目录为空或无可显示的占用数据";
  }

  function renderTreemap() {
    var tm = state.treemap;
    $("tm-mode-assets").classList.toggle("active", tm.mode === "assets");
    $("tm-mode-tree").classList.toggle("active", tm.mode === "tree");
    $("tm-color-type").classList.toggle("active", tm.color === "type");
    $("tm-color-risk").classList.toggle("active", tm.color === "risk");
    $("tm-show-unaccounted").checked = !!tm.showUnaccounted;
    var live = !!(state.health && state.health.has_live_tree);
    var isTree = tm.mode === "tree";
    $("tm-root-wrap").classList.toggle("hidden", !isTree);
    $("tm-unaccounted-wrap").classList.toggle("hidden", isTree);

    var canvasWrap = $("tm-canvas-wrap"), nolive = $("tm-nolive"), detailWrap = $("tm-detail-wrap");
    hideTreemapTooltip();

    if (isTree && !live) {
      canvasWrap.classList.add("hidden");
      detailWrap.classList.add("hidden");
      nolive.classList.remove("hidden");
      clear($("tm-breadcrumbs"));
      clear($("tm-legend"));
      tm.blocks = [];
      return;
    }
    nolive.classList.add("hidden");
    canvasWrap.classList.remove("hidden");
    detailWrap.classList.remove("hidden");

    if (isTree) {
      var rep = state.report;
      var roots = (rep && rep.roots) || [];
      var sel = $("tm-root-select");
      var prevVal = sel.value;
      clear(sel);
      if (roots.length) {
        roots.forEach(function (r, idx) {
          var opt = document.createElement("option");
          opt.value = String(idx);
          opt.textContent = r.path;
          sel.appendChild(opt);
        });
        sel.value = String(Math.min(tm.tree.rootIdx, roots.length - 1));
        if (tm.tree.rootIdx >= roots.length) tm.tree.rootIdx = roots.length - 1;
      } else if (state.health && state.health.has_live_tree) {
        var opt2 = document.createElement("option");
        opt2.value = "0";
        opt2.textContent = "扫描根 #0";
        sel.appendChild(opt2);
      }
      if (tm.tree.loading) {
        tm.blocks = [];
        tm.emptyMsg = "正在读取目录…";
        renderTreeBreadcrumbs();
        renderLegend();
        drawTreemapCanvas();
        renderTreemapDetailTable();
        return;
      }
      if (tm.tree.loadedRoot !== tm.tree.rootIdx || !tm.tree.current) {
        tm.blocks = [];
        tm.emptyMsg = "正在读取目录…";
        renderTreeBreadcrumbs();
        renderLegend();
        drawTreemapCanvas();
        renderTreemapDetailTable();
        fetchTree(tm.tree.rootIdx, tm.tree.nodeIdx);
        return;
      }
      computeTreeBlocks();
      renderTreeBreadcrumbs();
      renderLegend();
      drawTreemapCanvas();
      renderTreemapDetailTable();
      return;
    }

    computeAssetBlocks();
    renderAssetBreadcrumbs();
    renderLegend();
    drawTreemapCanvas();
    renderTreemapDetailTable();
  }

  function crumbButton(label, title, onClick) {
    var b = el("button", "crumb-btn", label);
    b.type = "button";
    if (title) b.title = title;
    b.addEventListener("click", onClick);
    return b;
  }

  function renderAssetBreadcrumbs() {
    var box = $("tm-breadcrumbs");
    clear(box);
    var tm = state.treemap;
    box.appendChild(crumbButton("全部空间", "返回分类总览", function () { tm.level = 0; tm.ownerType = null; tm.assetKey = null; tm.hoverKey = null; renderTreemap(); }));
    if (tm.level >= 1 && tm.ownerType) {
      box.appendChild(el("span", "crumb-sep", ">"));
      if (tm.level === 1) {
        box.appendChild(el("span", "crumb-current", typeLabel(tm.ownerType)));
      } else {
        box.appendChild(crumbButton(typeLabel(tm.ownerType), "返回该分类下资产列表", function () { tm.level = 1; tm.assetKey = null; tm.hoverKey = null; renderTreemap(); }));
      }
    }
    if (tm.level >= 2) {
      box.appendChild(el("span", "crumb-sep", ">"));
      var curAsset = null;
      var assets = (state.report && state.report.assets) || [];
      for (var i = 0; i < assets.length; i++) if ("asset:" + assets[i].owner_type + "|" + assets[i].owner === tm.assetKey) { curAsset = assets[i]; break; }
      box.appendChild(el("span", "crumb-current", curAsset ? curAsset.owner : (tm.assetKey || "")));
    }
  }

  function renderTreeBreadcrumbs() {
    var box = $("tm-breadcrumbs");
    clear(box);
    var tm = state.treemap;
    var crumbs = tm.tree.breadcrumbs || [];
    if (!crumbs.length) return;
    crumbs.forEach(function (c, idx) {
      if (idx > 0) box.appendChild(el("span", "crumb-sep", ">"));
      if (idx === crumbs.length - 1) {
        box.appendChild(el("span", "crumb-current", c.name));
      } else {
        box.appendChild(crumbButton(c.name, c.path, function () {
          tm.tree.nodeIdx = c.node;
          tm.tree.loadedRoot = null;
          tm.tree.current = null;
          tm.hoverKey = null;
          renderTreemap();
        }));
      }
    });
    // MG UX #2: 当前钻取目录栏上的「重扫此目录」（refresh_subdir，仅重扫当前目录并更新报告）。
    if (tm.mode === "tree" && tm.tree.current && tm.tree.current.path) {
      box.appendChild(el("span", "crumb-spacer"));
      box.appendChild(makeDirRescanBtn(tm.tree.current.path));
    }
  }

  function renderLegend() {
    var box = $("tm-legend");
    clear(box);
    function item(color, label) {
      var wrap = el("span", "legend-item");
      var sw = el("span", "legend-swatch");
      sw.style.background = color;
      wrap.appendChild(sw);
      wrap.appendChild(el("span", "", label));
      box.appendChild(wrap);
    }
    if (state.treemap.color === "risk") {
      ["protected", "high", "review", "low"].forEach(function (r) { item(RISK_META[r].color, RISK_META[r].label); });
      item("#94a3b8", "无风险标注");
    } else {
      OWNER_TYPES.forEach(function (t) { item(TYPE_COLORS[t], typeLabel(t)); });
    }
  }

  function renderTreemapDetailTable() {
    var wrap = $("tm-detail-table");
    var title = $("tm-detail-title");
    clear(wrap);
    var tm = state.treemap;
    var blocks = tm.blocks || [];
    var levelTotal = blocks.reduce(function (a, b) { return a + b.alloc; }, 0);
    if (tm.mode === "tree" && tm.tree.current) {
      title.textContent = "当前目录子项明细：" + (tm.tree.current.path || tm.tree.current.name || "") + "（共 " + (tm.tree.current.files || 0) + " 文件 / " + (tm.tree.current.dirs || 0) + " 目录）";
    } else if (tm.mode === "assets") {
      var names = ["分类总览（L0）", "资产列表（L1）· " + typeLabel(tm.ownerType), "位置分布（L2）"];
      title.textContent = "当前层级明细：" + (names[tm.level] || "");
    }
    var built = makeTable([
      { label: "名称 / 路径" }, { label: "类别" }, { label: "归属资产" },
      { label: "实际占盘", cls: "right" }, { label: "逻辑大小", cls: "right" }, { label: "占比", cls: "right" },
      { label: "风险" }, { label: "操作" }
    ]);
    if (!blocks.length) {
      var tr0 = document.createElement("tr");
      tr0.appendChild(td(tm.emptyMsg || "暂无明细", "")).colSpan = 8;
      built.tbody.appendChild(tr0);
      wrap.appendChild(built.table);
      return;
    }
    blocks.forEach(function (b) {
      var tr = document.createElement("tr");
      if (b.canDrill) {
        tr.className = "clickable-row";
        tr.addEventListener("click", function () { handleBlockClick(b); });
      }
      var nameTd = td("");
      var nameBox = el("div", "");
      nameBox.appendChild(el("div", "", b.name + (b.group ? "（" + b.group + "）" : "")));
      if (b.path) {
        var p = el("div", "path-text", b.path);
        p.style.color = "var(--text-muted)";
        nameBox.appendChild(p);
        if (isExternallyDeletedPath(b.path)) {
          var extMark = el("span", "tag tag-ext-del", "已外部删除");
          extMark.title = "本次会话已通过只读路径核验确认该路径不存在（未执行任何删除）";
          nameBox.appendChild(extMark);
        }
      }
      nameTd.appendChild(nameBox);
      tr.appendChild(nameTd);
      tr.appendChild(td(typeTag(b.owner_type || "")));
      tr.appendChild(td(b.owner || (b.kind === "owner_type" ? "（类别汇总）" : "-")));
      tr.appendChild(td(fmtGB(b.alloc), "right num"));
      tr.appendChild(td(b.logical !== null && b.logical !== undefined ? fmtGB(b.logical) : "-", "right num"));
      tr.appendChild(td(fmtPct(b.alloc, levelTotal), "right num"));
      tr.appendChild(td(b.risk ? riskTag(b.risk) : el("span", "tag", "-")));
      var ops = td("");
      if (b.canDrill) {
        var btn = el("button", "btn btn-small", "下钻");
        btn.type = "button";
        btn.addEventListener("click", function (e) { e.stopPropagation(); handleBlockClick(b); });
        ops.appendChild(btn);
      }
      if (b.path) {
        ops.appendChild(document.createTextNode(" "));
        ops.appendChild(makeCopyBtn(b.path));
        ops.appendChild(document.createTextNode(" "));
        ops.appendChild(makeRevealBtn(b.path));
        if (canOfferRuleForPath(b.path, b.risk)) {
          ops.appendChild(document.createTextNode(" "));
          ops.appendChild(makeRuleBtn(b.path));
        }
      }
      if (!b.canDrill && !b.path) ops.textContent = "-";
      tr.appendChild(ops);
      built.tbody.appendChild(tr);
    });
    wrap.appendChild(built.table);
  }

  function fetchTree(rootIdx, nodeIdx) {
    var tm = state.treemap;
    tm.tree.loading = true;
    return api("/api/tree/children?root=" + encodeURIComponent(rootIdx) + "&node=" + encodeURIComponent(nodeIdx) + "&limit=80").then(function (res) {
      tm.tree.loading = false;
      tm.tree.loadedRoot = res.root;
      tm.tree.rootIdx = res.root;
      tm.tree.nodeIdx = res.node;
      tm.tree.breadcrumbs = res.breadcrumbs || [];
      tm.tree.current = res.current || null;
      tm.tree.children = res.children || [];
      if (tm.mode === "tree") renderTreemap();
    }).catch(function (err) {
      tm.tree.loading = false;
      tm.tree.loadedRoot = null;
      showToast("读取目录失败：" + err.message, 4200);
      if (tm.mode === "tree") renderTreemap();
    });
  }

  function handleBlockClick(block) {
    var tm = state.treemap;
    if (tm.mode === "tree") {
      if (block.kind === "dir" && block.node !== null && block.node !== undefined) {
        tm.hoverKey = null;
        tm.tree.nodeIdx = block.node;
        tm.tree.loadedRoot = null;
        tm.tree.current = null;
        renderTreemap();
      } else if (block.kind === "own_files") {
        showToast("当前目录直属小文件聚合项，无法继续下钻；可复制路径后人工查看", 2600);
      } else if (block.kind === "aggregate") {
        showToast("其余项已合并显示，未单独展开；可进入更具体目录或调整文件节点阈值后重新扫描", 3000);
      } else {
        showToast("叶子节点：" + (block.name || ""), 1800);
      }
      return;
    }
    if (block.kind === "owner_type") {
      tm.level = 1;
      tm.ownerType = block.owner_type;
      tm.assetKey = null;
      tm.hoverKey = null;
      renderTreemap();
    } else if (block.kind === "asset") {
      if (block.canDrill) {
        tm.level = 2;
        tm.assetKey = block.key;
        tm.hoverKey = null;
        renderTreemap();
      } else {
        showToast("该资产暂无独立位置明细（其占用直接位于扫描根区域）", 2400);
      }
    }
  }

  // ---------------------------------------------------------------------------
  // View 3: Rankings
  // ---------------------------------------------------------------------------
  function initRankControls() {
    var selType = $("rank-type");
    clear(selType);
    var allOpt = document.createElement("option");
    allOpt.value = "all";
    allOpt.textContent = "全部类别";
    selType.appendChild(allOpt);
    OWNER_TYPES.forEach(function (t) {
      var o = document.createElement("option");
      o.value = t;
      o.textContent = typeLabel(t) + " (" + t + ")";
      selType.appendChild(o);
    });
    var selRisk = $("rank-risk");
    clear(selRisk);
    RISK_FILTER_OPTIONS.forEach(function (pair) {
      var o = document.createElement("option");
      o.value = pair[0];
      o.textContent = pair[1];
      selRisk.appendChild(o);
    });
  }

  function compBar(parts, totalAlloc) {
    var bar = el("div", "comp-bar");
    var total = 0;
    PARTS.forEach(function (p) { total += Number((parts && parts[p]) || 0); });
    if (total <= 0) total = Number(totalAlloc || 0);
    if (total <= 0) return bar;
    PARTS.forEach(function (p) {
      var v = Number((parts && parts[p]) || 0);
      if (v <= 0) return;
      var seg = el("div", "comp-seg part-" + p);
      seg.style.width = (v / total * 100).toFixed(3) + "%";
      seg.title = (PART_LABELS[p] || p) + "：" + fmtGB(v) + "（" + fmtPct(v, total) + "）";
      bar.appendChild(seg);
    });
    return bar;
  }

  function matchesQuery(q, fields) {
    if (!q) return true;
    for (var i = 0; i < fields.length; i++) {
      if (String(fields[i] || "").toLowerCase().indexOf(q) >= 0) return true;
    }
    return false;
  }

  function renderRankings() {
    var rankState = state.rankings;
    var subtabs = document.querySelectorAll(".subtab");
    for (var i = 0; i < subtabs.length; i++) subtabs[i].classList.toggle("active", subtabs[i].getAttribute("data-rank") === rankState.tab);
    $("rank-type").value = rankState.type;
    $("rank-risk").value = rankState.risk;
    var content = $("rank-content");
    var note = $("rank-note");
    clear(content);
    note.classList.add("hidden");
    note.textContent = "";
    var rep = state.report;
    if (!rep) {
      content.appendChild(emptyState("尚未加载分析报告。"));
      return;
    }
    var q = (rankState.q || "").trim().toLowerCase();

    if (rankState.tab === "assets") {
      var assets = (rep.assets || []).filter(function (a) {
        if (rankState.type !== "all" && a.owner_type !== rankState.type) return false;
        if (rankState.risk !== "all" && a.risk_max !== rankState.risk) return false;
        var paths = (a.locations || []).map(function (l) { return l.path; }).join(" ");
        return matchesQuery(q, [a.owner, a.group, a.owner_type, paths]);
      }).sort(function (a, b) { return Number(b.unique_alloc || 0) - Number(a.unique_alloc || 0); });

      var maxAssetBytes = 0;
      assets.forEach(function (a) { if (Number(a.unique_alloc || 0) > maxAssetBytes) maxAssetBytes = Number(a.unique_alloc || 0); });
      var built = makeTable([
        { label: "排名", cls: "right" }, { label: "资产名" }, { label: "类别" }, { label: "最高风险" },
        { label: "实际占盘", cls: "right" }, { label: "成分构成" }, { label: "位置数", cls: "right" }
      ]);
      if (!assets.length) {
        var trEmpty = document.createElement("tr");
        var tdE = td("无匹配的资产");
        tdE.colSpan = 7;
        trEmpty.appendChild(tdE);
        built.tbody.appendChild(trEmpty);
      }
      assets.forEach(function (a, idx) {
        var key = a.owner_type + "|" + a.owner;
        var expanded = !!rankState.expanded[key];
        var tr = document.createElement("tr");
        tr.className = "clickable-row";
        tr.addEventListener("click", function () {
          rankState.expanded[key] = !rankState.expanded[key];
          renderRankings();
        });
        tr.appendChild(td(String(idx + 1), "right num"));
        var nameTd = td("");
        var nameWrap = el("div", "");
        nameWrap.appendChild(el("strong", "", a.owner));
        if (a.group) {
          nameWrap.appendChild(document.createTextNode(" "));
          nameWrap.appendChild(el("span", "tag", "组: " + a.group));
        }
        if (a.publisher) {
          nameWrap.appendChild(document.createTextNode(" "));
          nameWrap.appendChild(el("span", "tag", "发行商: " + a.publisher));
        }
        nameTd.appendChild(nameWrap);
        tr.appendChild(nameTd);
        tr.appendChild(td(typeTag(a.owner_type)));
        tr.appendChild(td(riskTag(a.risk_max)));
        tr.appendChild(td(fmtGB(a.unique_alloc), "right num " + heatClass(a.unique_alloc, maxAssetBytes)));
        tr.appendChild(td(compBar(a.parts, a.unique_alloc)));
        tr.appendChild(td(String((a.locations || []).length), "right num"));
        built.tbody.appendChild(tr);

        if (expanded) {
          var dtr = document.createElement("tr");
          dtr.className = "row-expanded";
          var dtd = td("");
          dtd.colSpan = 7;
          var detail = el("div", "asset-detail");
          detail.appendChild(el("h4", "", "成分构成（parts）"));
          var grid = el("div", "parts-grid");
          var totalParts = 0;
          PARTS.forEach(function (p) { totalParts += Number((a.parts && a.parts[p]) || 0); });
          PARTS.forEach(function (p) {
            var v = Number((a.parts && a.parts[p]) || 0);
            var item = el("div", "part-item");
            var sw = el("span", "part-swatch part-" + p);
            sw.style.background = PART_COLORS[p];
            item.appendChild(sw);
            item.appendChild(el("span", "", PART_LABELS[p] + "：" + fmtGB(v) + "（" + fmtInt(v) + " 字节 · " + fmtPct(v, totalParts) + "）"));
            grid.appendChild(item);
          });
          detail.appendChild(grid);
          detail.appendChild(el("h4", "", "跨磁盘位置明细（" + (a.locations || []).length + " 处）"));
          if (!a.locations || !a.locations.length) {
            detail.appendChild(el("div", "", "无独立位置记录（该资产占用直接位于扫描根区域）。"));
          } else {
            var list = el("div", "loc-list");
            a.locations.forEach(function (loc) {
              var row = el("div", "loc-row");
              row.appendChild(el("span", "loc-path", loc.path));
              if (isExternallyDeletedPath(loc.path)) row.appendChild(makeExtDeletedTag());
              row.appendChild(el("span", "tag", PART_LABELS[loc.part] || loc.part || "-"));
              row.appendChild(el("span", "loc-size", fmtGB(loc.unique_alloc)));
              row.appendChild(makeCopyBtn(loc.path));
              row.appendChild(makeRevealBtn(loc.path));
              row.appendChild(makeDirRescanBtn(loc.path));
              if (a.owner_type === "unknown" && canOfferRuleForPath(loc.path, a.risk_max)) {
                row.appendChild(makeRuleBtn(loc.path));
              }
              list.appendChild(row);
            });
            detail.appendChild(list);
          }
          dtd.appendChild(detail);
          dtr.appendChild(dtd);
          built.tbody.appendChild(dtr);
        }
      });
      content.appendChild(built.table);
      return;
    }

    if (rankState.tab === "dirs") {
      var dirs = (rep.top_dirs || []).filter(function (d) {
        if (rankState.type !== "all" && d.owner_type !== rankState.type) return false;
        if (rankState.risk !== "all" && d.risk !== rankState.risk) return false;
        return matchesQuery(q, [d.path, d.owner, d.part, d.owner_type]);
      }).sort(function (a, b) { return Number(b.unique_alloc || 0) - Number(a.unique_alloc || 0); });
      var maxDirBytes = 0;
      dirs.forEach(function (d) { if (Number(d.unique_alloc || 0) > maxDirBytes) maxDirBytes = Number(d.unique_alloc || 0); });
      var builtD = makeTable([
        { label: "排名", cls: "right" }, { label: "路径" }, { label: "实际占盘", cls: "right" },
        { label: "逻辑大小", cls: "right" }, { label: "归属资产" }, { label: "类别" }, { label: "风险" }
      ]);
      if (!dirs.length) {
        var trD = document.createElement("tr");
        var tdD = td("无匹配的大目录");
        tdD.colSpan = 7;
        trD.appendChild(tdD);
        builtD.tbody.appendChild(trD);
      }
      dirs.forEach(function (d, idx) {
        var tr = document.createElement("tr");
        tr.appendChild(td(String(idx + 1), "right num"));
        var pcell = td("");
        var pbox = el("div", "path-cell");
        pbox.appendChild(el("span", "path-text grow", d.path));
        if (isExternallyDeletedPath(d.path)) pbox.appendChild(makeExtDeletedTag());
        pbox.appendChild(makeCopyBtn(d.path));
        pbox.appendChild(makeRevealBtn(d.path));
        pbox.appendChild(makeDirRescanBtn(d.path));
        if (canOfferRuleForPath(d.path, d.risk)) pbox.appendChild(makeRuleBtn(d.path));
        pcell.appendChild(pbox);
        tr.appendChild(pcell);
        tr.appendChild(td(fmtGB(d.unique_alloc), "right num " + heatClass(d.unique_alloc, maxDirBytes)));
        tr.appendChild(td(fmtGB(d.path_logical), "right num"));
        tr.appendChild(td(d.owner || "-"));
        tr.appendChild(td(typeTag(d.owner_type)));
        tr.appendChild(td(riskTag(d.risk)));
        builtD.tbody.appendChild(tr);
      });
      content.appendChild(builtD.table);
      return;
    }

    // files
    note.classList.remove("hidden");
    note.textContent = "大文件榜仅列出分配大小 ≥ 当前 file_node_mb 阈值（默认 16 MB）的独立文件节点；更小的文件已聚合到所在目录节点（可在“新建扫描”中调整文件节点阈值）。";
    var files = (rep.top_files || []).filter(function (f) {
      if (rankState.type !== "all" && f.owner_type !== rankState.type) return false;
      if (rankState.risk !== "all" && f.risk !== rankState.risk) return false;
      return matchesQuery(q, [f.path, f.owner, f.part, f.owner_type]);
    }).sort(function (a, b) { return Number(b.unique_alloc || 0) - Number(a.unique_alloc || 0); });
    var maxFileBytes = 0;
    files.forEach(function (f) { if (Number(f.unique_alloc || 0) > maxFileBytes) maxFileBytes = Number(f.unique_alloc || 0); });
    var builtF = makeTable([
      { label: "排名", cls: "right" }, { label: "路径" }, { label: "实际占盘", cls: "right" },
      { label: "逻辑大小", cls: "right" }, { label: "归属资产" }, { label: "类别" }, { label: "风险" }
    ]);
    if (!files.length) {
      var trF = document.createElement("tr");
      var tdF = td("无匹配的大文件");
      tdF.colSpan = 7;
      trF.appendChild(tdF);
      builtF.tbody.appendChild(trF);
    }
    files.forEach(function (f, idx) {
      var tr = document.createElement("tr");
      tr.appendChild(td(String(idx + 1), "right num"));
      var pcell = td("");
      var pbox = el("div", "path-cell");
      pbox.appendChild(el("span", "path-text grow", f.path));
      if (isExternallyDeletedPath(f.path)) pbox.appendChild(makeExtDeletedTag());
      pbox.appendChild(makeCopyBtn(f.path));
      pbox.appendChild(makeRevealBtn(f.path));
      pcell.appendChild(pbox);
      tr.appendChild(pcell);
      tr.appendChild(td(fmtGB(f.unique_alloc), "right num " + heatClass(f.unique_alloc, maxFileBytes)));
      tr.appendChild(td(fmtGB(f.path_logical), "right num"));
      tr.appendChild(td(f.owner || "-"));
      tr.appendChild(td(typeTag(f.owner_type)));
      tr.appendChild(td(riskTag(f.risk)));
      builtF.tbody.appendChild(tr);
    });
    content.appendChild(builtF.table);
  }

  // ---------------------------------------------------------------------------
  // View 4: Cleanup workbench
  // ---------------------------------------------------------------------------
  function suggestionKey(s) {
    return (s.path || "") + "\u0000" + (s.action || "");
  }

  function isExecutableAction(action) {
    return !!EXECUTABLE_ACTIONS[action];
  }

  // ---------------------------------------------------------------------------
  // MG UX #1/#3: 外部删除标记、只读路径核验与 VHDX/WSL/Docker 只读引导
  // ---------------------------------------------------------------------------
  var CHECK_PATHS_MAX = 200;

  function normPathKey(p) {
    return String(p || "").trim().replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
  }

  function isExternallyDeletedPath(path) {
    var norm = normPathKey(path);
    return !!(norm && state.cleanup.externalDeletedPaths[norm]);
  }

  function pathKeyFromSuggestionKey(key) {
    var s = String(key || "");
    var i = s.indexOf("\u0000");
    return normPathKey(i >= 0 ? s.slice(0, i) : s);
  }

  function isPathCompleted(rawPath) {
    var norm = normPathKey(rawPath);
    if (!norm) return false;
    if (state.cleanup.externalDeletedPaths[norm]) return true;
    var badges = state.cleanup.doneBadges || {};
    var keys = Object.keys(badges);
    for (var i = 0; i < keys.length; i++) {
      if (!badges[keys[i]]) continue;
      if (pathKeyFromSuggestionKey(keys[i]) === norm) return true;
    }
    return false;
  }

  function isSuggestionDone(s) {
    if (!s) return false;
    var key = suggestionKey(s);
    return !!(state.cleanup.doneBadges[key] || state.cleanup.externalDeleted[key] || isExternallyDeletedPath(s.path) || isPathCompleted(s.path));
  }

  function dropSelectedForPath(rawPath) {
    var norm = normPathKey(rawPath);
    if (!norm) return 0;
    var sel = state.cleanup.selected || {};
    var removed = 0;
    Object.keys(sel).forEach(function (k) {
      if (pathKeyFromSuggestionKey(k) === norm) {
        delete sel[k];
        removed++;
      }
    });
    return removed;
  }

  // 已完成（已清空 / 已隔离 / 已外部删除）的条目绝不保留在勾选集合中。
  function sanitizeCleanupSelection() {
    var sel = state.cleanup.selected || {};
    Object.keys(sel).forEach(function (k) {
      var norm = pathKeyFromSuggestionKey(k);
      if (!norm || isPathCompleted(norm)) delete sel[k];
    });
  }

  function makeExtDeletedTag() {
    var t = el("span", "tag tag-ext-del", "已外部删除");
    t.title = "本次会话已通过只读路径核验确认该路径不存在（仅标记，未执行任何删除）";
    return t;
  }

  function makeManualFlag() {
    var flag = el("span", "manual-flag", "人工");
    flag.title = "仅人工核对，请点击右侧「打开位置」手动处理";
    flag.setAttribute("role", "img");
    flag.setAttribute("aria-label", "仅人工核对，请点击右侧「打开位置」手动处理");
    return flag;
  }

  // 只有 check-paths 返回 status === "missing" 才会走到这里；unknown / reparse_blocked 绝不调用。
  function markPathExternallyDeleted(rawPath) {
    var norm = normPathKey(rawPath);
    if (!norm) return 0;
    state.cleanup.externalDeletedPaths[norm] = true;
    var rep = state.report;
    var marked = 0;
    if (rep && rep.suggestions) {
      rep.suggestions.forEach(function (s) {
        if (normPathKey(s.path) === norm) {
          var key = suggestionKey(s);
          state.cleanup.externalDeleted[key] = { path: s.path || "", normalized: norm };
          delete state.cleanup.selected[key];
          marked++;
        }
      });
    }
    // 无论建议 key 的 path/action 与选中 key 是否完全一致，按归一化路径立即移除勾选。
    dropSelectedForPath(rawPath);
    return marked;
  }

  function pathSyntaxAcceptable(p) {
    if (typeof p !== "string" || !p || p.trim() !== p) return false;
    if (p.indexOf("\"") >= 0) return false;
    for (var i = 0; i < p.length; i++) {
      var c = p.charCodeAt(i);
      if (c < 32 || c === 127) return false;
    }
    return true;
  }

  function chunkArray(arr, size) {
    var out = [];
    for (var i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
    return out;
  }

  // 只读批量核验（每批最多 200 条）：仅 status === "missing" 才标记「已外部删除」。
  function checkPathsBatched(paths) {
    var chunks = chunkArray(paths, CHECK_PATHS_MAX);
    var results = [];
    var failures = [];
    var chain = Promise.resolve();
    chunks.forEach(function (chunk) {
      chain = chain.then(function () {
        return api("/api/system/check-paths", { method: "POST", body: { paths: chunk } }).then(function (res) {
          var list = (res && res.results) || [];
          list.forEach(function (r) { results.push(r); });
        }).catch(function (err) {
          if (!err || err.status !== 400) {
            chunk.forEach(function (p) { failures.push({ path: p, message: (err && err.message) || "核验请求失败" }); });
            return null;
          }
          // 整批 400（例如个别路径非法）时逐个降级核验，失败项保持原状态。
          var seq = Promise.resolve();
          chunk.forEach(function (p) {
            seq = seq.then(function () {
              return api("/api/system/check-paths", { method: "POST", body: { paths: [p] } }).then(function (res) {
                var r = res && res.results && res.results[0];
                if (r) results.push(r);
              }).catch(function (e1) {
                failures.push({ path: p, message: (e1 && e1.message) || "核验失败" });
              });
            });
          });
          return seq;
        });
      });
    });
    return chain.then(function () { return { results: results, failures: failures }; });
  }

  function verifyCurrentList() {
    if (state.cleanup.verifying) return;
    var rep = state.report;
    if (!rep) { showToast("尚未加载分析报告", 1800); return; }
    var items = getFilteredSuggestions();
    var seen = {};
    var paths = [];
    items.forEach(function (s) {
      var key = suggestionKey(s);
      if (state.cleanup.externalDeleted[key]) return;
      var p = s.path;
      if (!pathSyntaxAcceptable(p)) return;
      var k = normPathKey(p);
      if (!k || seen[k]) return;
      seen[k] = true;
      paths.push(p);
    });
    if (!paths.length) {
      showToast("当前列表中已没有可核验的路径", 2000);
      return;
    }
    state.cleanup.verifying = true;
    renderCleanup();
    checkPathsBatched(paths).then(function (out) {
      var present = 0, missing = 0, unknown = 0, blocked = 0;
      var markedItems = 0;
      (out.results || []).forEach(function (r) {
        if (!r) return;
        if (r.status === "missing") {
          missing++;
          markedItems += markPathExternallyDeleted(r.path);
        } else if (r.status === "present") {
          present++;
        } else if (r.status === "reparse_blocked") {
          blocked++;
        } else {
          unknown++;
        }
      });
      state.cleanup.verifying = false;
      renderCleanup();
      if (state.view === "rankings") renderRankings();
      if (state.view === "treemap") renderTreemap();
      var msg = "只读核验完成：存在 " + present + " 项";
      if (missing > 0) msg += " · 确认缺失 " + missing + " 项（已标记 " + markedItems + " 条建议为「已外部删除」）";
      else msg += " · 未发现被外部删除的路径";
      if (unknown + blocked > 0) msg += " · 无法确认 " + (unknown + blocked) + " 项（保持原状态）";
      if (out.failures && out.failures.length) msg += " · 核验失败 " + out.failures.length + " 项（保持原状态）";
      showToast(msg, 5200);
    }).catch(function (err) {
      state.cleanup.verifying = false;
      renderCleanup();
      showToast("核验路径失败：" + ((err && err.message) || "未知错误"), 4200);
    });
  }

  function guideStatusClass(status) {
    if (status === "suspected_wsl_orphan") return "guide-orphan";
    if (status === "wsl_registered") return "guide-registered";
    if (status === "docker_managed") return "guide-docker";
    if (status === "registry_unknown") return "guide-unknown";
    return "guide-generic";
  }

  function guideStatusGlyph(status) {
    if (status === "suspected_wsl_orphan") return "⚠";
    if (status === "wsl_registered") return "ℹ";
    if (status === "docker_managed") return "ℹ";
    if (status === "registry_unknown") return "?";
    return "ℹ";
  }

  function wslRegistryStatusLabel(status) {
    if (status === "available") return "已只读读取";
    if (status === "absent") return "未发现 WSL 注册项";
    if (status === "unreadable") return "部分不可读";
    return "未知";
  }

  function buildGuideMap(rep) {
    var byExact = {};
    var byNorm = {};
    var list = (rep && rep.workbench_guidance) || [];
    list.forEach(function (g) {
      if (!g || !g.path) return;
      byExact[g.path] = g;
      byNorm[normPathKey(g.path)] = g;
    });
    return { byExact: byExact, byNorm: byNorm };
  }

  function lookupGuide(map, path) {
    if (!map || !path) return null;
    if (map.byExact[path]) return map.byExact[path];
    return map.byNorm[normPathKey(path)] || null;
  }

  // 只读引导块：仅展示后端结构化提示与命令字符串；「复制命令」只写剪贴板，绝不调用任何执行接口。
  function renderGuideBlock(g) {
    var status = g.status || "";
    var cls = guideStatusClass(status);
    var box = el("div", "guide-block " + cls);
    var head = el("div", "guide-head");
    var badge = el("span", "guide-badge " + cls, guideStatusGlyph(status) + " " + (g.title || "磁盘管理提示"));
    badge.title = "只读引导提示：由只读分析生成，不会自动执行任何命令或删除";
    badge.setAttribute("data-guide-status", status);
    head.appendChild(badge);
    if (g.kind) {
      var kindText = g.kind === "wsl" ? "WSL" : (g.kind === "docker" ? "Docker" : (g.kind === "vhdx" ? "VHDX" : String(g.kind)));
      head.appendChild(el("span", "tag guide-kind", kindText));
    }
    if (g.registry_status) {
      var reg = el("span", "guide-registry", "WSL 注册表：" + wslRegistryStatusLabel(g.registry_status));
      reg.title = "只读注册表探测状态：" + String(g.registry_status);
      head.appendChild(reg);
    }
    box.appendChild(head);
    if (g.message) box.appendChild(el("div", "guide-message", g.message));
    if (g.matched_base_path) {
      var baseRow = el("div", "guide-base");
      baseRow.appendChild(el("span", "guide-base-label", "登记目录: "));
      baseRow.appendChild(el("code", "guide-code", g.matched_base_path));
      box.appendChild(baseRow);
    }
    var cmdList = el("div", "guide-cmds");
    (g.commands || []).forEach(function (c) {
      if (!c || !c.command) return;
      var row = el("div", "guide-cmd-row");
      if (c.label) row.appendChild(el("span", "guide-cmd-label", c.label));
      var chip = el("code", "guide-code guide-cmd-chip", c.command);
      chip.title = c.description || ("只读命令提示（不会自动执行）：" + c.command);
      row.appendChild(chip);
      var copyBtn = el("button", "btn btn-small guide-copy-btn", "复制命令");
      copyBtn.type = "button";
      copyBtn.title = c.description || ("复制命令到剪贴板，不会自动执行：" + c.command);
      copyBtn.addEventListener("click", function (e) {
        e.stopPropagation();
        copyText(c.command, "已复制命令");
      });
      row.appendChild(copyBtn);
      cmdList.appendChild(row);
    });
    if (cmdList.childNodes.length) box.appendChild(cmdList);
    return box;
  }

  function setNavBadgeCount(id, n) {
    var b = $(id);
    if (!b) return;
    b.textContent = String(n);
    b.classList.toggle("has-items", Number(n) > 0);
  }

  function updateCleanupBadge() {
    var rep = state.report;
    var sugg = (rep && rep.suggestions) || [];
    var n = 0;
    sugg.forEach(function (s) { if (!state.cleanup.externalDeleted[suggestionKey(s)]) n++; });
    setNavBadgeCount("cleanup-badge", n);
  }

  function getFilteredSuggestions() {
    var rep = state.report;
    if (!rep) return [];
    var q = (state.cleanup.q || "").trim().toLowerCase();
    var risk = state.cleanup.risk;
    return (rep.suggestions || []).filter(function (s) {
      if (risk !== "all" && s.risk !== risk) return false;
      return matchesQuery(q, [s.path, s.owner, s.reason, s.note, s.action, s.part, s.owner_type]);
    });
  }

  function updateCleanupFooter() {
    var rep = state.report;
    var items = rep ? (rep.suggestions || []) : [];
    var selected = state.cleanup.selected;
    var count = 0, lowBytes = 0, revBytes = 0, totalBytes = 0;
    var hasIrrev = false;
    items.forEach(function (s) {
      if (!isExecutableAction(s.action)) return;
      var key = suggestionKey(s);
      if (isSuggestionDone(s)) return;
      if (!selected[key]) return;
      count++;
      var b = Number(s.estimated_reclaim_bytes || 0);
      totalBytes += b;
      if (s.risk === "low") lowBytes += b;
      else if (s.risk === "review") revBytes += b;
      if (s.action === "empty_recycle_bin") hasIrrev = true;
    });
    $("cleanup-stats").textContent = "已勾选 " + count + " 项 · 低风险 " + fmtGB(lowBytes) + " + 复核 " + fmtGB(revBytes) + " = 预计总计 " + fmtGB(totalBytes) + (hasIrrev ? "（含不可逆清空回收站）" : "");
    $("btn-export").disabled = count === 0;
    $("btn-cleanup-preview").disabled = count === 0;
  }

  function renderCleanup() {
    sanitizeCleanupSelection();
    updateCleanupBadge();
    $("cleanup-risk").value = state.cleanup.risk;
    $("cleanup-hide-done").checked = !!state.cleanup.hideDone;
    var verifyBtn = $("btn-verify-paths");
    if (verifyBtn) {
      verifyBtn.disabled = !!state.cleanup.verifying;
      verifyBtn.textContent = state.cleanup.verifying ? "正在核验…" : "核验当前列表";
    }
    var list = $("cleanup-list");
    clear(list);
    var rep = state.report;
    if (!rep) {
      list.appendChild(el("div", "cleanup-empty", "尚未加载分析报告。"));
      updateCleanupFooter();
      return;
    }
    var guideMap = buildGuideMap(rep);
    var items = getFilteredSuggestions();
    if (state.cleanup.hideDone) {
      items = items.filter(function (s) {
        var k = suggestionKey(s);
        return !state.cleanup.doneBadges[k] && !state.cleanup.externalDeleted[k];
      });
    }
    if (!items.length) {
      list.appendChild(el("div", "cleanup-empty", state.cleanup.hideDone ? "当前筛选条件下没有待处理项（已隐藏已完成项）。" : "当前筛选条件下没有清理建议。"));
      updateCleanupFooter();
      return;
    }
    items.forEach(function (s) {
      var key = suggestionKey(s);
      var exec = isExecutableAction(s.action);
      var ext = !!state.cleanup.externalDeleted[key];
      var done = !!state.cleanup.doneBadges[key];
      var locked = ext || done || isSuggestionDone(s);
      var checked = exec && !locked && !!state.cleanup.selected[key];
      var card = el("div", "cleanup-item" + (checked ? " checked" : "") + (exec ? "" : " disabled-manual") + (ext ? " external-deleted" : ""));
      var cb = null;
      if (exec) {
        cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = checked;
        cb.disabled = locked;
        cb.setAttribute("aria-label", (ext ? "已外部删除，不可勾选：" : (locked ? "已完成，不可勾选：" : "勾选：")) + s.path);
        cb.addEventListener("change", function () {
          if (locked) { cb.checked = false; return; }
          if (cb.checked) state.cleanup.selected[key] = true;
          else delete state.cleanup.selected[key];
          card.classList.toggle("checked", cb.checked);
          updateCleanupFooter();
        });
        card.appendChild(cb);
      } else {
        // 非自动清理项：不渲染禁用复选框，改为只读「人工」徽标（仅人工核对）。
        card.appendChild(makeManualFlag());
      }
      var main = el("div", "cleanup-item-main");
      var head = el("div", "cleanup-item-head");
      head.appendChild(riskTag(s.risk));
      head.appendChild(actionTag(s.action));
      if (!exec) head.appendChild(el("span", "tag tag-manual", "仅人工核对（不自动删除）"));
      var doneBadge = state.cleanup.doneBadges[key];
      if (doneBadge) head.appendChild(el("span", "tag tag-done", doneBadge));
      if (ext) head.appendChild(makeExtDeletedTag());
      head.appendChild(el("span", "tag", "资产: " + (s.owner || "-")));
      head.appendChild(el("span", "tag", typeLabel(s.owner_type)));
      head.appendChild(el("span", "cleanup-size", fmtGB(s.estimated_reclaim_bytes) + "（" + fmtInt(s.estimated_reclaim_bytes) + " 字节）"));
      main.appendChild(head);
      var pathRow = el("div", "path-cell");
      pathRow.appendChild(el("span", "path-text grow", s.path || ""));
      pathRow.appendChild(makeCopyBtn(s.path || ""));
      pathRow.appendChild(makeRevealBtn(s.path || ""));
      main.appendChild(pathRow);
      main.appendChild(el("div", "cleanup-reason", "原因：" + (s.reason || "（无说明）")));
      main.appendChild(el("div", "cleanup-note", "说明：" + (s.note || "-") + " · 动作：" + (ACTION_LABELS[s.action] || s.action || "-") + " · 部分：" + (PART_LABELS[s.part] || s.part || "-")));
      var guide = lookupGuide(guideMap, s.path);
      if (guide) main.appendChild(renderGuideBlock(guide));
      card.appendChild(main);
      if (exec) {
        card.addEventListener("click", function (e) {
          if (locked) return;
          if (e.target === cb) return;
          if (e.target && e.target.closest && e.target.closest("button")) return;
          cb.checked = !cb.checked;
          if (cb.checked) state.cleanup.selected[key] = true;
          else delete state.cleanup.selected[key];
          card.classList.toggle("checked", cb.checked);
          updateCleanupFooter();
        });
      }
      list.appendChild(card);
    });
    updateCleanupFooter();
  }

  function selectAllLowRisk() {
    var items = getFilteredSuggestions();
    var n = 0;
    items.forEach(function (s) {
      var key = suggestionKey(s);
      // 无论「隐藏已完成项」是否勾选，已完成（已清空/已隔离/已外部删除）条目一律跳过。
      if (isSuggestionDone(s)) return;
      if (s.risk === "low" && isExecutableAction(s.action)) {
        state.cleanup.selected[key] = true;
        n++;
      }
    });
    renderCleanup();
    showToast(n ? ("已显式勾选当前列表中的 " + n + " 条可执行低风险建议") : "当前筛选列表中没有可自动执行的低风险建议", 2200);
  }

  function clearSelection() {
    state.cleanup.selected = {};
    renderCleanup();
    showToast("已清空勾选", 1600);
  }

  function pad2(n) { return n < 10 ? "0" + n : String(n); }

  function fmtTime(ms) {
    var v = Number(ms || 0);
    if (!isFinite(v) || v <= 0) return "-";
    var d = new Date(v);
    return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + " " + pad2(d.getHours()) + ":" + pad2(d.getMinutes()) + ":" + pad2(d.getSeconds());
  }

  function exportCleanupPlan() {
    var rep = state.report;
    if (!rep) return;
    var selected = state.cleanup.selected;
    var chosen = (rep.suggestions || []).filter(function (s) { return isExecutableAction(s.action) && !!selected[suggestionKey(s)]; });
    if (!chosen.length) { showToast("请先勾选至少 1 项可自动执行的建议", 1800); return; }
    var total = 0;
    var items = chosen.map(function (s) {
      var b = Number(s.estimated_reclaim_bytes || 0);
      total += b;
      return {
        path: s.path || "",
        owner: s.owner || "",
        owner_type: s.owner_type || "",
        part: s.part || "",
        risk: s.risk || "",
        action: s.action || "",
        reason: s.reason || "",
        estimated_reclaim_bytes: b
      };
    });
    var now = new Date();
    var plan = {
      schema: "ark-cleanup-plan",
      schema_version: 1,
      generated_at: now.toISOString(),
      mode: "dry_run_preview",
      report_source: state.reportSource || "",
      total_estimated_bytes: total,
      items: items
    };
    var fileName = "ark-cleanup-plan-" + now.getFullYear() + pad2(now.getMonth() + 1) + pad2(now.getDate()) + "-" + pad2(now.getHours()) + pad2(now.getMinutes()) + pad2(now.getSeconds()) + ".json";
    var blob = new Blob([JSON.stringify(plan, null, 2)], { type: "application/json;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
    showToast("已导出 " + items.length + " 项预览清单（仅导出预览，未执行任何清理）", 3200);
  }

  // ---------------------------------------------------------------------------
  // Safe cleanup preview / execute modal
  // ---------------------------------------------------------------------------
  function cleanupPlanIrreversibleItems(plan) {
    var items = (plan && plan.items) || [];
    return items.filter(function (it) { return !it.recoverable || it.action === "empty_recycle_bin"; });
  }

  function cleanupPlanRecoverableItems(plan) {
    var items = (plan && plan.items) || [];
    return items.filter(function (it) { return it.recoverable && it.action !== "empty_recycle_bin"; });
  }

  function renderPlanItemList(container, arr) {
    clear(container);
    if (!arr.length) {
      container.appendChild(el("div", "cleanup-empty", "（无）"));
      return;
    }
    arr.forEach(function (it) {
      var box = el("div", "cleanup-plan-item");
      var head = el("div", "cleanup-plan-item-head");
      head.appendChild(riskTag(it.risk));
      head.appendChild(actionTag(it.action));
      head.appendChild(el("span", "tag", "资产: " + (it.owner || "-")));
      head.appendChild(el("span", "cleanup-size", fmtBytes(it.estimated_reclaim_bytes)));
      box.appendChild(head);
      box.appendChild(el("div", "cleanup-plan-item-path", it.path || ""));
      if (it.reason) box.appendChild(el("div", "cleanup-plan-item-reason", "原因：" + it.reason));
      container.appendChild(box);
    });
  }

  function renderPlanPreview(plan) {
    state.cleanup.modalPlan = plan;
    var items = plan.items || [];
    var rec = cleanupPlanRecoverableItems(plan);
    var irrev = cleanupPlanIrreversibleItems(plan);
    var rejected = plan.rejected || [];
    $("cleanup-plan-summary").textContent =
      "计划 " + (plan.plan_id || "-") + " · 可执行 " + items.length + " 项 · 预计总计 " + fmtBytes(plan.total_estimated_bytes || 0) +
      " · 可恢复隔离 " + rec.length + " 项（" + fmtBytes(plan.recoverable_bytes || 0) + "）" +
      " · 不可逆 " + irrev.length + " 项（" + fmtBytes(plan.irreversible_bytes || 0) + "）" +
      " · 拦截 " + rejected.length + " 项";
    renderPlanItemList($("cleanup-recoverable-list"), rec);
    renderPlanItemList($("cleanup-irreversible-list"), irrev);
    $("cleanup-irreversible-box").classList.toggle("hidden", irrev.length === 0);
    $("chk-confirm-irreversible").checked = false;

    var rejWrap = $("cleanup-rejected-wrap");
    clear($("cleanup-rejected-list"));
    if (rejected.length) {
      rejWrap.classList.remove("hidden");
      rejWrap.open = true;
      $("cleanup-rejected-summary").textContent = "被安全铁闸拦截的条目（" + rejected.length + " 项，未包含在可执行计划内）";
      rejected.forEach(function (r) {
        var box = el("div", "cleanup-plan-item");
        box.appendChild(el("div", "cleanup-plan-item-path", r.path || ""));
        box.appendChild(el("div", "cleanup-plan-item-reason", "拦截原因：" + (r.reason || "未说明")));
        $("cleanup-rejected-list").appendChild(box);
      });
    } else {
      rejWrap.classList.add("hidden");
    }
    $("cleanup-modal-error").classList.add("hidden");
    $("cleanup-modal-error").textContent = "";
    $("cleanup-modal-loading").classList.add("hidden");
    $("cleanup-progress-view").classList.add("hidden");
    $("cleanup-result-view").classList.add("hidden");
    $("cleanup-plan-view").classList.remove("hidden");
    $("cleanup-modal-foot").classList.remove("hidden");
    $("btn-cleanup-cancel-step").classList.remove("hidden");
    $("btn-cleanup-cancel-step").disabled = false;
    $("btn-cleanup-confirm").classList.remove("hidden");
    $("btn-goto-quarantine").classList.add("hidden");
    $("btn-cleanup-done").classList.add("hidden");
    $("cleanup-progress-current").textContent = "";
    $("cleanup-progress-fill").classList.remove("flowing");
    $("cleanup-recycle-hint").classList.add("hidden");
    $("btn-cleanup-close").disabled = false;
    updateCleanupConfirmState();
  }

  function updateCleanupConfirmState() {
    var plan = state.cleanup.modalPlan;
    if (!plan) {
      $("btn-cleanup-confirm").disabled = true;
      return;
    }
    var items = plan.items || [];
    var irrev = cleanupPlanIrreversibleItems(plan);
    var ok = items.length > 0 && (irrev.length === 0 || $("chk-confirm-irreversible").checked);
    $("btn-cleanup-confirm").disabled = !ok || state.cleanup.running;
  }

  function showCleanupModalError(msg) {
    var box = $("cleanup-modal-error");
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  function openCleanupPreview() {
    var rep = state.report;
    if (!rep) { showToast("尚未加载分析报告", 1800); return; }
    var selected = state.cleanup.selected;
    var chosen = (rep.suggestions || []).filter(function (s) { return isExecutableAction(s.action) && !!selected[suggestionKey(s)]; });
    if (!chosen.length) { showToast("请先勾选至少 1 项可自动执行的建议", 1800); return; }
    state.cleanup.modalPlan = null;
    state.cleanup.running = false;
    $("cleanup-modal").classList.remove("hidden");
    $("cleanup-modal-loading").classList.remove("hidden");
    $("cleanup-plan-view").classList.add("hidden");
    $("cleanup-progress-view").classList.add("hidden");
    $("cleanup-result-view").classList.add("hidden");
    $("cleanup-modal-foot").classList.remove("hidden");
    $("btn-cleanup-cancel-step").classList.remove("hidden");
    $("btn-cleanup-cancel-step").disabled = false;
    $("btn-cleanup-confirm").classList.remove("hidden");
    $("btn-cleanup-confirm").disabled = true;
    $("btn-goto-quarantine").classList.add("hidden");
    $("btn-cleanup-done").classList.add("hidden");
    stopCleanupStopwatch();
    state.cleanup.serverElapsedMs = 0;
    $("cleanup-progress-stopwatch").textContent = "已耗时 00:00";
    $("cleanup-progress-current").textContent = "";
    $("cleanup-progress-fill").classList.remove("flowing");
    $("cleanup-recycle-hint").classList.add("hidden");
    $("btn-cleanup-close").disabled = false;
    $("cleanup-modal-error").classList.add("hidden");
    api("/api/cleanup/plan", { method: "POST", body: { paths: chosen.map(function (s) { return s.path || ""; }) } }).then(function (plan) {
      renderPlanPreview(plan);
    }).catch(function (err) {
      state.cleanup.modalPlan = null;
      $("cleanup-modal-loading").classList.add("hidden");
      $("cleanup-plan-view").classList.remove("hidden");
      $("cleanup-plan-summary").textContent = "生成清理计划失败";
      clear($("cleanup-recoverable-list"));
      clear($("cleanup-irreversible-list"));
      clear($("cleanup-rejected-list"));
      $("cleanup-irreversible-box").classList.add("hidden");
      $("cleanup-rejected-wrap").classList.add("hidden");
      $("btn-cleanup-confirm").disabled = true;
      showCleanupModalError("生成清理计划失败：" + err.message);
    });
  }

  function stopCleanupPolling() {
    if (state.cleanup.pollTimer !== null) {
      clearInterval(state.cleanup.pollTimer);
      state.cleanup.pollTimer = null;
    }
  }

  function confirmCleanupExecution() {
    var plan = state.cleanup.modalPlan;
    if (!plan) return;
    var irrev = cleanupPlanIrreversibleItems(plan);
    if ((plan.items || []).length === 0) { showCleanupModalError("计划中没有可执行项"); return; }
    var allow = irrev.length > 0 && $("chk-confirm-irreversible").checked;
    if (irrev.length > 0 && !allow) { showCleanupModalError("请先勾选“我确认永久清空上述磁盘回收站（不可恢复）”"); return; }
    $("btn-cleanup-confirm").disabled = true;
    $("cleanup-modal-error").classList.add("hidden");
    api("/api/cleanup/execute", {
      method: "POST",
      body: { plan_id: plan.plan_id, approval_token: plan.approval_token, allow_irreversible: allow }
    }).then(function () {
      state.cleanup.running = true;
      $("cleanup-plan-view").classList.add("hidden");
      $("cleanup-progress-view").classList.remove("hidden");
      $("cleanup-result-view").classList.add("hidden");
      $("btn-cleanup-cancel-step").classList.add("hidden");
      $("btn-cleanup-confirm").classList.add("hidden");
      $("btn-cleanup-done").classList.add("hidden");
      $("btn-goto-quarantine").classList.add("hidden");
      $("btn-cleanup-close").disabled = true;
      $("btn-cleanup-abort").disabled = false;
      $("btn-cleanup-abort").textContent = "取消执行";
      $("cleanup-progress-text").textContent = "正在执行安全清理…";
      $("cleanup-progress-current").textContent = "正在启动清理任务…";
      $("cleanup-progress-fill").style.width = "0%";
      $("cleanup-progress-fill").classList.remove("flowing");
      $("cleanup-recycle-hint").classList.add("hidden");
      $("cleanup-progress-detail").textContent = "";
      startCleanupStopwatch();
      startCleanupPolling();
    }).catch(function (err) {
      showCleanupModalError("执行请求被拒绝：" + err.message);
      updateCleanupConfirmState();
    });
  }

  function fmtStopwatch(ms) {
    var total = Math.max(0, Math.floor(Number(ms || 0) / 1000));
    var s = total % 60;
    var m = Math.floor(total / 60) % 60;
    var h = Math.floor(total / 3600);
    if (h > 0) return pad2(h) + ":" + pad2(m) + ":" + pad2(s);
    return pad2(m) + ":" + pad2(s);
  }

  function stopCleanupStopwatch() {
    if (state.cleanup.stopwatchTimer !== null) {
      clearInterval(state.cleanup.stopwatchTimer);
      state.cleanup.stopwatchTimer = null;
    }
  }

  function cleanupElapsedNow() {
    return state.cleanup.serverElapsedMs + Math.max(0, Date.now() - state.cleanup.elapsedCalibratedAt);
  }

  function renderCleanupStopwatch() {
    var node = $("cleanup-progress-stopwatch");
    if (node) node.textContent = "已耗时 " + fmtStopwatch(cleanupElapsedNow());
  }

  function startCleanupStopwatch() {
    stopCleanupStopwatch();
    state.cleanup.serverElapsedMs = 0;
    state.cleanup.elapsedCalibratedAt = Date.now();
    renderCleanupStopwatch();
    state.cleanup.stopwatchTimer = setInterval(renderCleanupStopwatch, 250);
  }

  function syncCleanupStopwatch(ms) {
    state.cleanup.serverElapsedMs = Math.max(0, Number(ms || 0));
    state.cleanup.elapsedCalibratedAt = Date.now();
    renderCleanupStopwatch();
  }

  function startCleanupPolling() {
    stopCleanupPolling();
    pollCleanupOnce();
    state.cleanup.pollTimer = setInterval(pollCleanupOnce, 250);
  }

  function cleanupRunningLine(action, path) {
    if (path) return (RUNNING_ACTION_TEXT[action] || "正在处理：") + path;
    if (action && RUNNING_ACTION_TEXT[action]) return RUNNING_ACTION_TEXT[action].replace("：", "…");
    if (action) return "正在执行：" + (ACTION_LABELS[action] || action);
    return "";
  }

  function pollCleanupOnce() {
    api("/api/cleanup/status").then(function (s) {
      if (s.state === "running") {
        var total = Number(s.total || 0);
        var done = Number(s.done || 0);
        var pct = total > 0 ? Math.min(100, Math.max(0, done / total * 100)) : 0;
        var fill = $("cleanup-progress-fill");
        fill.style.width = pct.toFixed(1) + "%";
        if (done < total) fill.classList.add("flowing");
        else fill.classList.remove("flowing");
        $("cleanup-progress-text").textContent = "正在执行安全清理… " + done + " / " + total + " 项";
        syncCleanupStopwatch(s.elapsed_ms);
        var action = s.current_action || "";
        var curPath = s.current_path || "";
        var line = cleanupRunningLine(action, curPath);
        if (!line) line = total > 0 ? ("正在准备第 " + Math.min(done + 1, total) + " 项…") : "正在准备清理任务…";
        $("cleanup-progress-current").textContent = line;
        $("cleanup-recycle-hint").classList.toggle("hidden", action !== "empty_recycle_bin");
        $("cleanup-progress-detail").textContent = "目标 " + total + " 项 · 已完成 " + done + " 项" + (action ? " · 当前动作：" + (ACTION_LABELS[action] || action) : "");
        return;
      }
      stopCleanupPolling();
      stopCleanupStopwatch();
      state.cleanup.running = false;
      $("cleanup-progress-fill").classList.remove("flowing");
      $("cleanup-recycle-hint").classList.add("hidden");
      if (s.state === "completed") {
        renderCleanupResult(s.report || {});
        return;
      }
      if (s.state === "failed") {
        $("cleanup-progress-view").classList.add("hidden");
        $("cleanup-plan-view").classList.remove("hidden");
        $("cleanup-modal-foot").classList.remove("hidden");
        $("btn-cleanup-cancel-step").classList.remove("hidden");
        $("btn-cleanup-cancel-step").disabled = false;
        $("btn-cleanup-close").disabled = false;
        $("btn-cleanup-confirm").disabled = true;
        $("btn-cleanup-done").classList.add("hidden");
        showCleanupModalError("清理任务失败：" + (s.error || "未知错误"));
        return;
      }
      $("cleanup-progress-view").classList.add("hidden");
      $("cleanup-plan-view").classList.remove("hidden");
      $("btn-cleanup-close").disabled = false;
      $("btn-cleanup-done").classList.add("hidden");
      showCleanupModalError("清理任务已重置或未在运行");
    }).catch(function (err) {
      stopCleanupPolling();
      stopCleanupStopwatch();
      state.cleanup.running = false;
      $("cleanup-progress-fill").classList.remove("flowing");
      $("btn-cleanup-close").disabled = false;
      showCleanupModalError("无法获取清理状态：" + err.message);
    });
  }

  function resultStatusLabel(status) {
    if (status === "quarantined") return "已隔离";
    if (status === "emptied") return "已清空";
    if (status === "partial") return "部分隔离";
    if (status === "identity_changed") return "身份变化跳过";
    if (status === "cancelled") return "已取消";
    if (status === "failed") return "失败";
    return status || "-";
  }

  function renderCleanupResult(report) {
    var results = report.results || [];
    var skipInUse = 0;
    results.forEach(function (r) { skipInUse += Number(r.skipped_in_use || 0); });
    var line = "已隔离 " + Number(report.quarantined_count || 0) + " 项 · 直接释放 " + fmtGB(report.total_direct_released_bytes || 0) +
      " · 占用跳过 " + skipInUse + " 项 · 身份变化跳过 " + Number(report.identity_changed_count || 0) + " 项";
    var extra = [];
    if (Number(report.partial_count || 0) > 0) extra.push("部分隔离 " + Number(report.partial_count) + " 项");
    if (Number(report.failed_count || 0) > 0) extra.push("失败 " + Number(report.failed_count) + " 项");
    if (Number(report.cancelled_count || 0) > 0) extra.push("取消 " + Number(report.cancelled_count) + " 项");
    $("cleanup-result-summary").textContent = line + (extra.length ? "\n" + extra.join(" · ") : "");
    var list = $("cleanup-result-list");
    clear(list);
    results.forEach(function (r) {
      var box = el("div", "cleanup-plan-item");
      var head = el("div", "cleanup-plan-item-head");
      head.appendChild(el("span", "tag tag-done", resultStatusLabel(r.status)));
      head.appendChild(actionTag(r.action));
      var bytes = Number(r.moved_bytes || 0) + Number(r.released_bytes || 0);
      head.appendChild(el("span", "cleanup-size", fmtBytes(bytes)));
      box.appendChild(head);
      box.appendChild(el("div", "cleanup-plan-item-path", r.path || ""));
      var resOps = el("div", "row-ops");
      if (r.path) resOps.appendChild(makeRevealBtn(r.path));
      if (resOps.childNodes.length) box.appendChild(resOps);
      if (r.error) box.appendChild(el("div", "cleanup-plan-item-reason", r.error));
      if (r.quarantine_path) {
        var qrow = el("div", "cleanup-plan-item-reason");
        qrow.appendChild(document.createTextNode("隔离位置：" + r.quarantine_path + " "));
        qrow.appendChild(makeRevealBtn(r.quarantine_path));
        box.appendChild(qrow);
      }
      list.appendChild(box);
      var badge = null;
      if (r.status === "quarantined" || r.status === "partial") badge = "已隔离";
      else if (r.status === "emptied") badge = "已清空";
      if (badge) {
        var key = (r.path || "") + "\u0000" + (r.action || "");
        state.cleanup.doneBadges[key] = badge;
        // 同一路径的所有建议行（忽略大小写/斜杠/尾斜杠差异）都同步绑定完成徽标，
        // 并从勾选集合移除，确保底部汇总立即扣减已清理项。
        var norm = normPathKey(r.path);
        var rep = state.report;
        if (rep && rep.suggestions && norm) {
          rep.suggestions.forEach(function (s) {
            if (normPathKey(s.path) === norm) state.cleanup.doneBadges[suggestionKey(s)] = badge;
          });
        }
        delete state.cleanup.selected[key];
        dropSelectedForPath(r.path);
      }
    });
    sanitizeCleanupSelection();
    $("cleanup-progress-view").classList.add("hidden");
    $("cleanup-plan-view").classList.add("hidden");
    $("cleanup-result-view").classList.remove("hidden");
    $("cleanup-modal-foot").classList.remove("hidden");
    $("btn-cleanup-cancel-step").classList.add("hidden");
    $("btn-cleanup-confirm").classList.add("hidden");
    $("btn-cleanup-done").classList.remove("hidden");
    $("btn-goto-quarantine").classList.remove("hidden");
    $("btn-goto-quarantine").className = "btn btn-primary";
    $("btn-cleanup-close").disabled = false;
    stopCleanupStopwatch();
    $("cleanup-progress-fill").classList.remove("flowing");
    $("cleanup-recycle-hint").classList.add("hidden");
    renderCleanup();
    loadQuarantineBadgeOnly();
  }

  function cancelCleanupExecution() {
    $("btn-cleanup-abort").disabled = true;
    $("btn-cleanup-abort").textContent = "正在取消…";
    api("/api/cleanup/cancel", { method: "POST", body: {} }).then(function () {
      $("cleanup-progress-detail").textContent = "已发送取消请求，等待当前项处理结束…";
    }).catch(function (err) {
      $("btn-cleanup-abort").disabled = false;
      $("btn-cleanup-abort").textContent = "取消执行";
      showCleanupModalError("取消执行失败：" + err.message);
    });
  }

  function closeCleanupModal() {
    if (state.cleanup.running) return;
    stopCleanupPolling();
    stopCleanupStopwatch();
    $("cleanup-progress-fill").classList.remove("flowing");
    $("cleanup-recycle-hint").classList.add("hidden");
    $("cleanup-modal").classList.add("hidden");
  }

  // ---------------------------------------------------------------------------
  // View 5: Quarantine management & audit logs
  // ---------------------------------------------------------------------------
  function updateQuarantineBadge() {
    var batches = state.quarantine.batches || [];
    var activeCount = batches.filter(function (b) {
      return (b.items || []).some(function (it) { return it.state === "active"; });
    }).length;
    setNavBadgeCount("quarantine-badge", activeCount);
  }

  function loadQuarantineBadgeOnly() {
    return api("/api/quarantine/list").then(function (r) {
      state.quarantine.batches = (r && r.batches) || [];
      updateQuarantineBadge();
    }).catch(function () { /* ignore badge refresh errors */ });
  }

  function loadQuarantineView() {
    return Promise.all([api("/api/quarantine/list"), api("/api/audit/list")]).then(function (res) {
      state.quarantine.batches = (res[0] && res[0].batches) || [];
      state.quarantine.logs = (res[1] && res[1].logs) || [];
      state.quarantine.loaded = true;
      updateQuarantineBadge();
      renderQuarantineView();
    }).catch(function (err) {
      showToast("加载隔离区与审计日志失败：" + err.message, 3600);
    });
  }

  function batchStateLabel(st) {
    if (st === "active") return "隔离中";
    if (st === "partially_restored") return "部分还原";
    if (st === "restored") return "已还原";
    if (st === "purged") return "已释放";
    if (st === "partial_purged") return "部分释放";
    return st || "-";
  }

  function itemStateLabel(st) {
    if (st === "active") return "隔离中";
    if (st === "restored") return "已还原";
    if (st === "partial_restored") return "部分还原";
    if (st === "purged") return "已释放";
    if (st === "partial_purged") return "部分释放";
    return st || "-";
  }

  function batchStateClass(st) {
    if (st === "active") return "status-quarantined";
    if (st === "partially_restored") return "status-partial_restored";
    if (st === "restored") return "status-restored";
    if (st === "purged") return "status-purged";
    if (st === "partial_purged") return "status-partial_purged badge-warn";
    return "status-partial";
  }

  function renderQuarantineSummary() {
    var box = $("q-summary");
    clear(box);
    var batches = state.quarantine.batches || [];
    var logs = state.quarantine.logs || [];
    var occupied = 0;
    var activeBatches = 0;
    batches.forEach(function (b) {
      var anyActive = false;
      (b.items || []).forEach(function (it) {
        if (it.state === "active" || it.state === "partial_purged") {
          anyActive = true;
          occupied += Number(it.moved_bytes || 0);
        }
      });
      if (anyActive) activeBatches++;
    });
    var released = 0;
    logs.forEach(function (l) {
      if (l.schema === "ark-cleanup-audit-purge") released += Number(l.released_bytes || 0);
      else if (l.schema === "ark-cleanup-audit-execute") released += Number(l.total_direct_released_bytes || 0);
    });
    addKpi(box, "当前隔离区总占盘", fmtBytes(occupied), batches.length + " 个历史隔离批次", "#0284c7", null);
    addKpi(box, "活跃批次数", String(activeBatches), "仍含可还原条目的批次", "#15803d", null);
    addKpi(box, "已释放空间累计", fmtBytes(released), "含清空回收站直接释放 + 隔离区永久释放", "#64748b", null);
  }

  function askRestoreItem(batch, item) {
    var msg = "确认将隔离条目还原到原路径？\n\n批次：" + batch.batch_id + "\n原路径：" + item.original_path + "\n\n还原不会覆盖原路径已存在的新文件；同名冲突会跳过并列出。";
    var itemIndex = Number(item.index || 0);
    openConfirmModal("确认一键还原", msg, "确认还原", false, function () {
      api("/api/quarantine/restore", { method: "POST", body: { batch_id: batch.batch_id, item_index: itemIndex } }).then(function (res) {
        var conflicts = res.conflicts || [];
        if (conflicts.length) {
          showToast("还原完成，但有 " + conflicts.length + " 个同名冲突已跳过：" + conflicts.join("、"), 5200);
        } else {
          showToast("已还原 " + (res.original_path || item.original_path) + "（" + itemStateLabel(res.status) + "）", 3000);
        }
        loadQuarantineView();
      }).catch(function (err) {
        showToast("还原失败：" + err.message, 4200);
      });
    });
  }

  function askPurgeBatch(batch) {
    var msg = PURGE_WARNING + "\n\n批次：" + batch.batch_id + "\n该批次尚有未释放的隔离内容，确认后将真正腾出硬盘空间。\n提示：文件较多时可能需要数十秒至数分钟，期间请勿关闭窗口或退出程序。";
    openConfirmModal("永久释放空间（不可恢复）", msg, "永久释放", true, function () {
      return api("/api/quarantine/purge", { method: "POST", body: { batch_id: batch.batch_id, confirm_batch_id: batch.batch_id } }).then(function (res) {
        var released = Number(res.released_bytes || 0);
        var skipped = Number(res.skipped_count || 0);
        if (skipped > 0) {
          showToast("已永久释放 " + fmtBytes(released) + "；另有 " + skipped + " 项因占用或需管理员权限暂留（剩余 " + fmtBytes(res.remaining_bytes || 0) + "）", 5600);
        } else {
          showToast("已永久释放 " + fmtBytes(released) + " 空间", 3600);
        }
        return loadQuarantineView();
      }).catch(function (err) {
        return Promise.reject(new Error("永久释放失败：" + err.message));
      });
    });
  }

  function renderQuarantineView() {
    renderQuarantineSummary();
    var list = $("q-batches");
    clear(list);
    var batches = state.quarantine.batches || [];
    if (!batches.length) {
      list.appendChild(el("div", "cleanup-empty", "当前没有隔离批次。完成一次可恢复清理后，被移入同卷隔离区的条目会显示在这里。"));
    }
    batches.forEach(function (b) {
      var card = el("div", "q-batch-card");
      var head = el("div", "q-batch-head");
      head.appendChild(el("span", "q-batch-id", "批次 " + (b.batch_id || "-")));
      head.appendChild(el("span", "status-badge " + batchStateClass(b.state), batchStateLabel(b.state)));
      head.appendChild(el("span", "q-batch-time", "创建于 " + fmtTime(b.created_ms)));
      head.appendChild(el("span", "spacer"));
      var items = b.items || [];
      var hasUnpurged = items.some(function (it) { return it.state !== "purged"; });
      var hasPartialPurged = b.state === "partial_purged" || items.some(function (it) { return it.state === "partial_purged"; });
      if (hasUnpurged) {
        var purgeBtn = el("button", "btn btn-small btn-danger", hasPartialPurged ? "继续释放残留" : "永久释放空间");
        purgeBtn.type = "button";
        purgeBtn.addEventListener("click", function () { askPurgeBatch(b); });
        head.appendChild(purgeBtn);
      }
      card.appendChild(head);
      if (!items.length) {
        card.appendChild(el("div", "q-batch-empty", "该批次清单没有条目。"));
      }
      items.forEach(function (it) {
        var row = el("div", "q-item");
        var main = el("div", "q-item-main");
        var ih = el("div", "q-item-head");
        ih.appendChild(el("span", "status-badge " + batchStateClass(it.state), itemStateLabel(it.state)));
        ih.appendChild(actionTag(it.action));
        var sizeText = fmtBytes(it.moved_bytes || it.estimated_bytes || 0);
        if (it.state === "purged") sizeText = fmtBytes(0);
        else if (it.state === "partial_purged") sizeText = "剩余 " + fmtBytes(it.moved_bytes || 0);
        ih.appendChild(el("span", "q-item-size", sizeText));
        main.appendChild(ih);
        var pathRow = el("div", "path-cell");
        pathRow.appendChild(el("span", "path-text grow", it.original_path || ""));
        pathRow.appendChild(makeCopyBtn(it.original_path || ""));
        pathRow.appendChild(makeRevealBtn(it.original_path || ""));
        main.appendChild(pathRow);
        var qmeta = el("div", "q-item-meta");
        qmeta.appendChild(document.createTextNode("动作：" + (ACTION_LABELS[it.action] || it.action || "-") + " · 隔离位置：" + (it.quarantine_path || "-")));
        if (it.quarantine_path) {
          qmeta.appendChild(document.createTextNode(" "));
          qmeta.appendChild(makeRevealBtn(it.quarantine_path));
        }
        main.appendChild(qmeta);
        var conflicts = it.conflicts || [];
        if (conflicts.length) {
          main.appendChild(el("div", "q-conflicts", "同名冲突已跳过（" + conflicts.length + "）：" + conflicts.join("、")));
        }
        var restored = it.restored_children || [];
        if (restored.length) {
          main.appendChild(el("div", "q-item-meta", "已还原：" + restored.join("、")));
        }
        var purgeSkipped = it.purge_skipped || [];
        if (purgeSkipped.length) {
          var skipMsg = "暂留（占用或需管理员权限）" + purgeSkipped.length + " 处：" + purgeSkipped.join("、");
          if (it.state === "partial_purged") skipMsg += " · 剩余 " + fmtBytes(it.moved_bytes || 0);
          main.appendChild(el("div", "q-skipped", skipMsg));
        }
        row.appendChild(main);
        if (it.state === "active") {
          var actions = el("div", "q-item-actions");
          var rb = el("button", "btn btn-small btn-primary", "一键还原");
          rb.type = "button";
          rb.addEventListener("click", function () { askRestoreItem(b, it); });
          actions.appendChild(rb);
          row.appendChild(actions);
        }
        card.appendChild(row);
      });
      list.appendChild(card);
    });
    renderAuditLogs();
  }

  function auditLogMeta(log) {
    var schema = log.schema || "";
    var actionLabel = schema;
    var count = 0;
    var bytes = 0;
    var status = "-";
    var time = log.finished_ms || log.restored_ms || log.purged_ms || log.started_ms || log.created_ms || 0;
    var bid = log.batch_id || log.plan_id || "-";
    if (schema === "ark-cleanup-audit-execute") {
      actionLabel = "执行清理";
      count = (log.results || []).length;
      bytes = Number(log.total_quarantined_bytes || 0) + Number(log.total_direct_released_bytes || 0);
      if (log.cancelled) status = "已取消";
      else if (Number(log.failed_count || 0) > 0) status = "部分失败";
      else status = "完成";
    } else if (schema === "ark-cleanup-audit-restore") {
      actionLabel = "一键还原";
      count = 1;
      bytes = 0;
      status = log.status === "partial_restored" ? "部分还原（有冲突）" : (log.status === "restored" ? "已还原" : (log.status || "-"));
    } else if (schema === "ark-cleanup-audit-purge") {
      actionLabel = "永久释放";
      count = Number(log.removed_items || 0);
      bytes = Number(log.released_bytes || 0);
      status = log.status === "partial_purged" ? "部分释放（有暂留项）" : "已释放";
    }
    return { actionLabel: actionLabel, count: count, bytes: bytes, status: status, time: time, batchId: bid };
  }

  function renderAuditLogs() {
    var box = $("audit-logs");
    clear(box);
    var logs = state.quarantine.logs || [];
    if (!logs.length) {
      box.appendChild(el("div", "cleanup-empty", "暂无操作审计日志。执行、还原或永久释放后会记录在审计目录。"));
      return;
    }
    logs.forEach(function (log, idx) {
      var meta = auditLogMeta(log);
      var row = el("div", "audit-row");
      var head = el("div", "audit-row-head");
      head.appendChild(el("span", "audit-time", fmtTime(meta.time)));
      head.appendChild(el("span", "tag", meta.actionLabel));
      head.appendChild(el("span", "tag", meta.status));
      head.appendChild(el("span", "audit-batch", "批次：" + meta.batchId));
      head.appendChild(el("span", "audit-meta", "条数 " + meta.count + " · 容量 " + fmtBytes(meta.bytes)));
      head.title = "精确容量：" + fmtInt(meta.bytes) + " 字节";
      var key = log.filename || ("log-" + idx);
      var pre = el("pre", "audit-json hidden");
      pre.textContent = "精确容量：" + fmtInt(meta.bytes) + " 字节\n" + JSON.stringify(log, null, 2);
      var toggle = el("span", "audit-expand", state.quarantine.expandedLogs[key] ? "收起明细 ▲" : "展开明细 ▼");
      head.appendChild(toggle);
      if (state.quarantine.expandedLogs[key]) pre.classList.remove("hidden");
      head.addEventListener("click", function () {
        if (state.quarantine.expandedLogs[key]) delete state.quarantine.expandedLogs[key];
        else state.quarantine.expandedLogs[key] = true;
        pre.classList.toggle("hidden");
        toggle.textContent = state.quarantine.expandedLogs[key] ? "收起明细 ▲" : "展开明细 ▼";
      });
      row.appendChild(head);
      row.appendChild(pre);
      box.appendChild(row);
    });
  }

  // ---------------------------------------------------------------------------
  // Independent confirm modal (restore / permanent purge)
  // ---------------------------------------------------------------------------
  var confirmCallback = null;
  var confirmBusy = false;
  var confirmIdleLabel = "确认";
  function resetConfirmButtons() {
    confirmBusy = false;
    $("btn-confirm-ok").disabled = false;
    $("btn-confirm-cancel").disabled = false;
    $("btn-confirm-close").disabled = false;
    $("btn-confirm-ok").textContent = confirmIdleLabel;
  }
  function openConfirmModal(title, message, okLabel, danger, onOk) {
    confirmCallback = onOk;
    confirmIdleLabel = okLabel || "确认";
    confirmBusy = false;
    $("confirm-modal-title").textContent = title;
    $("confirm-modal-message").textContent = message;
    $("btn-confirm-ok").textContent = confirmIdleLabel;
    $("btn-confirm-ok").className = danger ? "btn btn-danger" : "btn btn-primary";
    $("btn-confirm-ok").disabled = false;
    $("btn-confirm-cancel").disabled = false;
    $("btn-confirm-close").disabled = false;
    $("confirm-modal").classList.remove("hidden");
  }
  function closeConfirmModal() {
    if (confirmBusy) return;
    confirmCallback = null;
    $("confirm-modal").classList.add("hidden");
  }
  function confirmModalOk() {
    if (confirmBusy) return;
    var cb = confirmCallback;
    if (!cb) { closeConfirmModal(); return; }
    var result = null;
    try { result = cb(); } catch (e) {
      showToast("操作失败：" + e.message, 4200);
      closeConfirmModal();
      return;
    }
    if (result && typeof result.then === "function") {
      confirmBusy = true;
      $("btn-confirm-ok").disabled = true;
      $("btn-confirm-cancel").disabled = true;
      $("btn-confirm-close").disabled = true;
      $("btn-confirm-ok").textContent = confirmIdleLabel === "永久释放" ? "正在释放…" : "处理中…";
      result.then(function () {
        confirmBusy = false;
        closeConfirmModal();
        resetConfirmButtons();
      }, function (err) {
        resetConfirmButtons();
        showToast((err && err.message) ? err.message : "操作失败", 4600);
      });
      return;
    }
    closeConfirmModal();
  }

  // ---------------------------------------------------------------------------
  // View 6: Trends & Disk Health (capacity snapshots + NVMe SMART)
  // ---------------------------------------------------------------------------
  function fmtSmartGB(bytes) {
    var v = Number(bytes || 0) / 1000000000;
    return v.toFixed(1) + " GB";
  }

  function fmtSmartGB0(gb) {
    var v = Number(gb || 0);
    return String(Math.round(v));
  }

  function fmtSafeWeek(gb) {
    var v = Number(gb || 0);
    return v >= 1000 ? (v / 1000).toFixed(2) + " TB" : Math.round(v) + " GB";
  }

  function fmtSafeMonth(gb) {
    var v = Number(gb || 0);
    return v >= 1000 ? (v / 1000).toFixed(1) + " TB" : Math.round(v) + " GB";
  }

  function fmtTbwValue(v) {
    var n = Number(v || 0);
    return Math.abs(n - Math.round(n)) < 1e-9 ? String(Math.round(n)) : n.toFixed(1);
  }

  function signedGB(bytes) {
    var v = Number(bytes || 0) / 1073741824;
    var s = Math.abs(v).toFixed(2);
    if (v > 0) return "+" + s + " GB";
    if (v < 0) return "-" + s + " GB";
    return "0.00 GB";
  }

  function deltaClass(v) {
    var n = Number(v || 0);
    if (n > 0) return "diff-pos";
    if (n < 0) return "diff-neg";
    return "diff-flat";
  }

  function fmtDateTime(ms) {
    var d = new Date(Number(ms || 0));
    if (isNaN(d.getTime())) return "-";
    return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + " " + pad2(d.getHours()) + ":" + pad2(d.getMinutes());
  }

  function fmtShortTime(ms) {
    var d = new Date(Number(ms || 0));
    if (isNaN(d.getTime())) return "-";
    return pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + " " + pad2(d.getHours()) + ":" + pad2(d.getMinutes());
  }

  function cssVarColor(name, fallback) {
    try {
      var v = getComputedStyle(document.documentElement).getPropertyValue(name);
      return v ? v.trim() : fallback;
    } catch (e) { return fallback; }
  }

  function setChartEmpty(canvas, emptyNode, msg) {
    if (msg) {
      emptyNode.textContent = msg;
      emptyNode.classList.remove("hidden");
      canvas.style.visibility = "hidden";
    } else {
      emptyNode.textContent = "";
      emptyNode.classList.add("hidden");
      canvas.style.visibility = "visible";
    }
  }

  function drawTrendLineChart(canvas, seriesList, opts) {
    var wrap = canvas.parentElement;
    var W = Math.max(120, wrap.clientWidth);
    var H = Math.max(120, wrap.clientHeight);
    var dpr = window.devicePixelRatio || 1;
    var pw = Math.round(W * dpr);
    var ph = Math.round(H * dpr);
    if (canvas.width !== pw) canvas.width = pw;
    if (canvas.height !== ph) canvas.height = ph;
    var ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    var pts = [];
    seriesList.forEach(function (s) {
      (s.points || []).forEach(function (p) {
        if (isFinite(p.x) && isFinite(p.y)) pts.push(p);
      });
    });
    if (!pts.length) return;
    var xMin = pts[0].x, xMax = pts[0].x, yMin = pts[0].y, yMax = pts[0].y;
    pts.forEach(function (p) {
      if (p.x < xMin) xMin = p.x;
      if (p.x > xMax) xMax = p.x;
      if (p.y < yMin) yMin = p.y;
      if (p.y > yMax) yMax = p.y;
    });
    if (xMax === xMin) { xMin -= 1; xMax += 1; }
    if (yMax === yMin) {
      var padFlat = Math.max(Math.abs(yMax) * 0.05, 1);
      yMin -= padFlat; yMax += padFlat;
    } else {
      var padY = (yMax - yMin) * 0.14;
      yMin -= padY; yMax += padY;
    }
    if (yMin < 0 && opts && opts.zeroFloor) yMin = 0;
    var padL = 70, padR = 26, padT = (opts && opts.legend) ? 32 : 18, padB = 28;
    var plotW = W - padL - padR;
    var plotH = H - padT - padB;
    if (plotW < 30 || plotH < 30) return;
    function sx(x) { return padL + (x - xMin) / (xMax - xMin) * plotW; }
    function sy(y) { return padT + (yMax - y) / (yMax - yMin) * plotH; }
    var darkChartTheme = document.documentElement.getAttribute("data-theme") === "dark";
    var textColor = cssVarColor("--text-secondary", darkChartTheme ? "#a8b1c2" : "#4b5563");
    var gridColor = darkChartTheme ? "rgba(255, 255, 255, 0.06)" : "rgba(15, 23, 42, 0.06)";
    var mainColor = cssVarColor("--accent", darkChartTheme ? "#38bdf8" : "#0284c7");
    var secondColor = darkChartTheme ? "#a78bfa" : "#8b5cf6";
    var baseY = padT + plotH;
    ctx.font = "11px 'Microsoft YaHei UI', 'Segoe UI', sans-serif";
    ctx.lineWidth = 1;
    var yTicks = 4;
    for (var i = 0; i <= yTicks; i++) {
      var gy = padT + plotH * i / yTicks;
      var val = yMax - (yMax - yMin) * i / yTicks;
      ctx.strokeStyle = gridColor;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(padL, gy);
      ctx.lineTo(W - padR, gy);
      ctx.stroke();
      ctx.fillStyle = textColor;
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      ctx.fillText(opts.yFmt(val), padL - 8, gy);
    }
    var xTicks = Math.min(5, Math.max(2, Math.floor(plotW / 120)));
    ctx.textBaseline = "top";
    for (var k = 0; k < xTicks; k++) {
      var tx = xMin + (xMax - xMin) * k / (xTicks - 1);
      var xp = sx(tx);
      ctx.strokeStyle = gridColor;
      ctx.globalAlpha = 0.55;
      ctx.beginPath();
      ctx.moveTo(xp, padT);
      ctx.lineTo(xp, padT + plotH);
      ctx.stroke();
      ctx.globalAlpha = 1;
      ctx.fillStyle = textColor;
      ctx.textAlign = (k === 0 ? "left" : (k === xTicks - 1 ? "right" : "center"));
      ctx.fillText(opts.xFmt(tx), xp, padT + plotH + 7);
    }
    var elevBg = cssVarColor("--bg-elevated", darkChartTheme ? "#1b1e25" : "#ffffff");
    seriesList.forEach(function (s, sIdx) {
      var sp = (s.points || []).filter(function (p) { return isFinite(p.x) && isFinite(p.y); }).sort(function (a, b) { return a.x - b.x; });
      if (!sp.length) return;
      var strokeColor = sIdx === 0 ? mainColor : secondColor;
      // 面积渐变：主折线浅/暗主题分别使用冷静蓝渐变，第二条使用柔和紫无冲突叠加。
      ctx.save();
      ctx.beginPath();
      sp.forEach(function (p, idx) {
        var ax = sx(p.x), ay = sy(p.y);
        if (idx === 0) ctx.moveTo(ax, ay);
        else ctx.lineTo(ax, ay);
      });
      ctx.lineTo(sx(sp[sp.length - 1].x), baseY);
      ctx.lineTo(sx(sp[0].x), baseY);
      ctx.closePath();
      var areaGrad = ctx.createLinearGradient(0, padT, 0, baseY);
      if (sIdx === 0) {
        if (darkChartTheme) {
          areaGrad.addColorStop(0, "rgba(56, 189, 248, 0.22)");
          areaGrad.addColorStop(1, "rgba(56, 189, 248, 0.01)");
        } else {
          areaGrad.addColorStop(0, "rgba(2, 132, 199, 0.16)");
          areaGrad.addColorStop(1, "rgba(2, 132, 199, 0.01)");
        }
      } else {
        if (darkChartTheme) {
          areaGrad.addColorStop(0, "rgba(167, 139, 250, 0.14)");
          areaGrad.addColorStop(1, "rgba(167, 139, 250, 0.01)");
        } else {
          areaGrad.addColorStop(0, "rgba(139, 92, 246, 0.09)");
          areaGrad.addColorStop(1, "rgba(139, 92, 246, 0.01)");
        }
      }
      ctx.fillStyle = areaGrad;
      ctx.fill();
      ctx.restore();
      // 主折线：1.75px 圆角连接
      ctx.strokeStyle = strokeColor;
      ctx.lineWidth = 1.75;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.beginPath();
      sp.forEach(function (p, idx) {
        var px = sx(p.x), py = sy(p.y);
        if (idx === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      });
      ctx.stroke();
      if (sp.length <= 45) {
        ctx.fillStyle = strokeColor;
        ctx.globalAlpha = 0.72;
        sp.forEach(function (p) {
          ctx.beginPath();
          ctx.arc(sx(p.x), sy(p.y), 2.1, 0, Math.PI * 2);
          ctx.fill();
        });
        ctx.globalAlpha = 1;
      }
      var last = sp[sp.length - 1];
      var lx = sx(last.x), ly = sy(last.y);
      // 末点外圈高光 + 内点
      ctx.beginPath();
      ctx.arc(lx, ly, 8, 0, Math.PI * 2);
      ctx.fillStyle = sIdx === 0
        ? (darkChartTheme ? "rgba(56,189,248,0.16)" : "rgba(2,132,199,0.14)")
        : (darkChartTheme ? "rgba(167,139,250,0.16)" : "rgba(139,92,246,0.12)");
      ctx.fill();
      ctx.beginPath();
      ctx.arc(lx, ly, 4.4, 0, Math.PI * 2);
      ctx.fillStyle = elevBg;
      ctx.fill();
      ctx.beginPath();
      ctx.arc(lx, ly, 3.0, 0, Math.PI * 2);
      ctx.fillStyle = strokeColor;
      ctx.fill();
      ctx.strokeStyle = elevBg;
      ctx.lineWidth = 1;
      ctx.stroke();
      var label = opts.valueLabel(last, s);
      if (label) {
        ctx.font = "600 11.5px 'Microsoft YaHei UI', 'Segoe UI', sans-serif";
        ctx.textBaseline = "bottom";
        ctx.textAlign = lx > W - padR - 96 ? "right" : "left";
        var labelX = lx + (ctx.textAlign === "right" ? -6 : 6);
        var labelY = Math.max(padT + 13, ly - 6);
        ctx.strokeStyle = elevBg;
        ctx.lineWidth = 3;
        ctx.strokeText(label, labelX, labelY);
        ctx.fillStyle = strokeColor;
        ctx.fillText(label, labelX, labelY);
      }
    });
    if (opts && opts.legend) {
      var legendX = padL;
      var legendY = 15;
      ctx.font = "11.5px 'Microsoft YaHei UI', 'Segoe UI', sans-serif";
      ctx.textBaseline = "middle";
      ctx.textAlign = "left";
      seriesList.forEach(function (s, sIdx) {
        var legendColor = sIdx === 0 ? mainColor : secondColor;
        ctx.strokeStyle = legendColor;
        ctx.lineWidth = 3;
        ctx.lineCap = "round";
        ctx.beginPath();
        ctx.moveTo(legendX, legendY);
        ctx.lineTo(legendX + 16, legendY);
        ctx.stroke();
        ctx.fillStyle = textColor;
        ctx.fillText(s.name, legendX + 21, legendY);
        legendX += 21 + ctx.measureText(s.name).width + 18;
      });
    }
  }

  function updateSnapshotSaveButton() {
    var btn = $("btn-snapshot-save");
    if (!btn) return;
    btn.disabled = !state.report || state.trends.savingSnapshot;
    btn.textContent = state.trends.savingSnapshot ? "正在保存快照…" : "将当前报告存为快照";
  }

  function setSmartInlineMsg(msg, kind) {
    var box = $("smart-inline-msg");
    if (!box) return;
    if (!msg) {
      box.textContent = "";
      box.className = "smart-inline-msg hidden";
      return;
    }
    box.textContent = msg;
    box.className = "smart-inline-msg" + (kind ? " " + kind : "");
  }

  function fetchSmartOverview() {
    return api("/api/smart/overview").then(function (r) {
      state.trends.overview = (r && r.overview) ? r.overview : null;
      setSmartInlineMsg("", "");
      renderSmartSection();
      drawSmartChart();
    }).catch(function (err) {
      setSmartInlineMsg("加载硬盘健康数据失败：" + err.message, "warn");
      state.trends.overview = null;
      renderSmartSection();
      drawSmartChart();
    });
  }

  function loadTrendsView() {
    updateSnapshotSaveButton();
    return Promise.all([fetchSmartOverview(), refreshHistorySnapshots(true)]);
  }

  function renderSmartSchedule(ov) {
    var st = ov && ov.scheduled_task ? ov.scheduled_task : null;
    var statusNode = $("smart-schedule-status");
    var toggleBtn = $("btn-smart-schedule-toggle");
    if (!st) {
      statusNode.textContent = "尚未读取计划任务状态";
      toggleBtn.textContent = "开启每日自动采样";
      toggleBtn.disabled = true;
      toggleBtn.title = "";
      return;
    }
    statusNode.textContent = st.enabled ? SMART_TASK_ENABLED_TEXT : "未开启";
    toggleBtn.textContent = st.enabled ? "关闭每日自动采样" : "开启每日自动采样";
    toggleBtn.disabled = !st.supported || state.trends.scheduleBusy;
    toggleBtn.title = st.detail || "";
  }

  function renderSmartSection() {
    var ov = state.trends.overview;
    renderSmartSchedule(ov);
    var grid = $("smart-disk-grid");
    clear(grid);
    var disks = (ov && ov.disks) || [];
    if (!disks.length) {
      grid.appendChild(el("div", "smart-guide", "暂未读取到物理磁盘信息。点击右上角『采集硬件 SMART（单次 UAC）』或检查本地服务状态。"));
    }
    disks.forEach(function (d) {
      var lvl = d.alert_level === "danger" ? "danger" : (d.alert_level === "warn" ? "warn" : "ok");
      var card = el("div", "smart-card alert-" + lvl);
      var head = el("div", "smart-card-head");
      head.appendChild(el("span", "smart-model", d.model || ("物理磁盘 " + (d.physical_drive === null || d.physical_drive === undefined ? "-" : d.physical_drive))));
      head.appendChild(el("span", "smart-badge bus", d.bus_type || "未知总线"));
      (d.drives || []).forEach(function (dr) { head.appendChild(el("span", "smart-badge drive", dr)); });
      head.appendChild(el("span", "smart-badge smart-alert-badge " + lvl, SMART_ALERT_LABELS[lvl] || lvl));
      card.appendChild(head);

      if (!d.has_smart || !d.latest) {
        var guide = el("div", "smart-guide");
        guide.appendChild(el("strong", "", "尚未采集硬件 SMART 数据"));
        guide.appendChild(document.createTextNode("，点击右上角『采集硬件 SMART（单次 UAC）』读取温度、剩余寿命与累计写入量。"));
        if (d.requires_admin) {
          guide.appendChild(el("div", "", "提示：读取 NVMe 健康日志需要管理员权限（单次 UAC），不会常驻后台。"));
        }
        card.appendChild(guide);
      } else {
        var m = d.latest;
        var health = Number(m.health_remaining_pct || 0);
        var hCls = health <= 10 ? "danger" : (health <= 20 ? "warn" : "ok");
        var metrics = el("div", "smart-metrics");

        var mc1 = el("div", "smart-metric");
        mc1.appendChild(el("div", "smart-metric-label", "健康度 / 剩余寿命"));
        mc1.appendChild(el("div", "smart-metric-value", health + " %"));
        mc1.appendChild(el("div", "smart-metric-sub", "寿命损耗 " + Number(m.percentage_used || 0) + "%"));
        var meter1 = el("div", "smart-meter");
        var fill1 = el("div", "smart-meter-fill" + (hCls === "ok" ? "" : " " + hCls));
        fill1.style.width = Math.max(0, Math.min(100, health)) + "%";
        meter1.appendChild(fill1);
        mc1.appendChild(meter1);
        metrics.appendChild(mc1);

        var tempC = (m.temperature_c === null || m.temperature_c === undefined) ? null : Number(m.temperature_c);
        var mc2 = el("div", "smart-metric");
        mc2.appendChild(el("div", "smart-metric-label", "当前温度"));
        var tempVal = el("div", "smart-metric-value", tempC === null ? "-" : (tempC + " °C"));
        if (tempC !== null) tempVal.style.color = tempC >= 75 ? "var(--danger)" : (tempC >= 65 ? "var(--warn)" : "var(--ok)");
        mc2.appendChild(tempVal);
        mc2.appendChild(el("div", "smart-metric-sub", tempC === null ? "未返回有效温度" : ("原始 " + fmtInt(m.temperature_kelvin) + " K")));
        metrics.appendChild(mc2);

        var writeTb = Number(m.host_write_bytes || 0) / 1000000000000;
        var mc3 = el("div", "smart-metric");
        mc3.appendChild(el("div", "smart-metric-label", "累计主机写入"));
        mc3.appendChild(el("div", "smart-metric-value", writeTb.toFixed(2) + " TB"));
        mc3.appendChild(el("div", "smart-metric-sub", "约 " + fmtSmartGB(m.host_write_bytes) + "（主机写入总量）"));
        metrics.appendChild(mc3);

        var mediaErr = Number(m.media_errors || 0);
        var mc4 = el("div", "smart-metric");
        mc4.appendChild(el("div", "smart-metric-label", "通电时间 / 媒体错误数"));
        mc4.appendChild(el("div", "smart-metric-value", fmtInt(m.power_on_hours) + " 小时"));
        var errVal = el("div", "smart-metric-sub", "媒体错误数 " + fmtInt(mediaErr) + " 次");
        if (mediaErr > 0) errVal.style.color = "var(--danger)";
        mc4.appendChild(errVal);
        metrics.appendChild(mc4);

        card.appendChild(metrics);

        var safeWeekly = Number(d.safe_weekly_gb || 0);
        var safeMonthly = Number(d.safe_monthly_gb || 0);
        card.appendChild(smartWriteMeter("近 7 天写入量", d.write_7d_gb, safeWeekly, "周安全线", "7 天"));
        card.appendChild(smartWriteMeter("近 30 天写入量", d.write_30d_gb, safeMonthly, "月安全线", "30 天"));

        if (d.write_since_prev_bytes !== null && d.write_since_prev_bytes !== undefined) {
          var deltaBox = el("div", "smart-delta-hi" + (d.write_counter_regressed ? " regressed" : ""));
          if (d.write_counter_regressed) {
            deltaBox.textContent = "硬件写入计数器较上次采样出现倒退（可能固件重置或统计口径变化），已按 0 截断，避免误报。";
          } else {
            var hrs = d.hours_since_prev;
            var when = (hrs !== null && hrs !== undefined) ? ("距上次采样（" + Number(hrs).toFixed(1) + " 小时前）") : "距上次采样";
            deltaBox.textContent = when + "新增写入：+" + fmtSmartGB(d.write_since_prev_bytes);
          }
          card.appendChild(deltaBox);
        }

        var alerts = d.alerts || [];
        if (alerts.length) {
          var ul = el("ul", "smart-alerts" + (lvl === "warn" ? " warn" : ""));
          alerts.forEach(function (a) { ul.appendChild(el("li", "", a)); });
          card.appendChild(ul);
        }

        var tbwRow = el("div", "smart-tbw-row");
        var tbwText = el("div", "smart-tbw-text",
          "参考寿命：" + fmtTbwValue(d.rated_tbw_tb) + " TBW" +
          (d.tbw_overridden ? "（已自定义）" : "") +
          "（" + Math.round(Number(d.lifespan_years || 5)) + " 年折算：日均 " + Math.round(Number(d.safe_daily_gb || 0)) +
          " GB / 周 " + fmtSafeWeek(safeWeekly) + " / 月 " + fmtSafeMonth(safeMonthly) + "）");
        tbwRow.appendChild(tbwText);
        var tbwInput = document.createElement("input");
        tbwInput.type = "number";
        tbwInput.className = "input smart-tbw-input";
        tbwInput.min = "20";
        tbwInput.max = "50000";
        tbwInput.step = "10";
        tbwInput.value = String(d.rated_tbw_tb);
        tbwInput.title = "标称寿命 TBW（TB），允许范围 20～50000";
        var tbwBtn = el("button", "btn btn-small btn-primary", "保存 TBW");
        tbwBtn.type = "button";
        tbwBtn.addEventListener("click", function () { saveTbwOverride(d.disk_key, tbwInput, tbwBtn); });
        tbwRow.appendChild(tbwInput);
        tbwRow.appendChild(tbwBtn);
        card.appendChild(tbwRow);
      }
      grid.appendChild(card);
    });

    // smart chart disk selector
    var sel = $("smart-chart-disk");
    var prevKey = state.trends.smartDiskKey;
    clear(sel);
    disks.forEach(function (d) {
      var opt = document.createElement("option");
      opt.value = d.disk_key;
      var drivesText = (d.drives || []).join(" ") || "未映射盘符";
      opt.textContent = (d.model || d.disk_key) + " · " + drivesText;
      sel.appendChild(opt);
    });
    if (!disks.length) {
      state.trends.smartDiskKey = "";
    } else {
      var exists = disks.some(function (d) { return d.disk_key === prevKey; });
      if (!exists) {
        var withSmart = null;
        disks.forEach(function (d) { if (!withSmart && d.has_smart) withSmart = d; });
        state.trends.smartDiskKey = withSmart ? withSmart.disk_key : disks[0].disk_key;
      }
      sel.value = state.trends.smartDiskKey;
    }
    drawSmartChart();
  }

  function smartWriteMeter(title, gbValue, safeGb, safeLabel, windowLabel) {
    var row = el("div", "smart-write-row");
    var titleRow = el("div", "smart-write-title");
    titleRow.appendChild(el("span", "", title));
    if (gbValue === null || gbValue === undefined || !isFinite(Number(gbValue))) {
      titleRow.appendChild(el("span", "smart-write-value", "已记录基准点，下次采样后自动计算 " + windowLabel + " 写入量"));
      row.appendChild(titleRow);
      return row;
    }
    var gb = Number(gbValue);
    var safe = Number(safeGb || 0);
    var pct = safe > 0 ? gb / safe * 100 : 0;
    var cls = pct >= 150 ? "danger" : (pct >= 100 ? "warn" : "ok");
    titleRow.appendChild(el("span", "smart-write-value",
      "已写 " + gb.toFixed(1) + " GB / " + safeLabel + " " + fmtSmartGB0(safe) + " GB（" + Math.round(pct) + "%）"));
    row.appendChild(titleRow);
    var bar = el("div", "smart-meter smart-write-bar");
    var fill = el("div", "smart-meter-fill" + (cls === "ok" ? "" : " " + cls));
    fill.style.width = Math.max(gb > 0 ? 2 : 0, Math.min(100, pct)) + "%";
    bar.appendChild(fill);
    row.appendChild(bar);
    return row;
  }

  function drawSmartChart() {
    var canvas = $("smart-chart-canvas");
    var emptyNode = $("smart-chart-empty");
    var ov = state.trends.overview;
    var disk = null;
    if (ov && ov.disks) {
      ov.disks.forEach(function (d) { if (d.disk_key === state.trends.smartDiskKey) disk = d; });
    }
    if (!disk) {
      setChartEmpty(canvas, emptyNode, "已有 0 个采样点，至少需要 2 次采样后才会绘制趋势曲线");
      return;
    }
    var pts = (disk.history_points || []).slice().sort(function (a, b) { return Number(a.timestamp_ms) - Number(b.timestamp_ms); });
    if (state.trends.smartMetric === "temp") {
      var tpts = [];
      pts.forEach(function (p) {
        if (p.temperature_c !== null && p.temperature_c !== undefined && isFinite(Number(p.temperature_c))) {
          tpts.push({ x: Number(p.timestamp_ms), y: Number(p.temperature_c) });
        }
      });
      if (tpts.length < 2) {
        setChartEmpty(canvas, emptyNode, pts.length < 2
          ? ("已有 " + pts.length + " 个采样点，至少需要 2 次采样后才会绘制趋势曲线")
          : ("有效温度点不足 2 个（当前 " + tpts.length + " 个），等待后续采样"));
        return;
      }
      setChartEmpty(canvas, emptyNode, "");
      drawTrendLineChart(canvas, [{ name: "温度 (°C)", color: "#ea580c", points: tpts }], {
        yFmt: function (v) { return v.toFixed(0) + " °C"; },
        valueLabel: function (p) { return p.y.toFixed(1) + " °C"; },
        xFmt: fmtShortTime
      });
    } else {
      var wpts = [];
      pts.forEach(function (p) { wpts.push({ x: Number(p.timestamp_ms), y: Number(p.host_write_bytes || 0) / 1000000000000 }); });
      if (wpts.length < 2) {
        setChartEmpty(canvas, emptyNode, "已有 " + wpts.length + " 个采样点，至少需要 2 次采样后才会绘制趋势曲线");
        return;
      }
      setChartEmpty(canvas, emptyNode, "");
      drawTrendLineChart(canvas, [{ name: "累计写入 (TB)", color: "#2563eb", points: wpts }], {
        zeroFloor: true,
        yFmt: function (v) { return v.toFixed(2) + " TB"; },
        valueLabel: function (p) { return p.y.toFixed(2) + " TB"; },
        xFmt: fmtShortTime
      });
    }
  }

  function runSmartProbeFromUi() {
    if (state.trends.probing) return;
    state.trends.probing = true;
    var btn = $("btn-smart-probe");
    btn.disabled = true;
    btn.textContent = "等待管理员授权与采样中…";
    setSmartInlineMsg("", "");
    api("/api/smart/probe", { method: "POST", body: {} }).then(function (res) {
      var data = (res && res.overview) ? res.overview : res;
      if (data && data.disks) state.trends.overview = data;
      renderSmartSection();
      drawSmartChart();
      showToast("硬件 SMART 采样完成，已刷新健康度与写入量预警", 3200);
    }).catch(function (err) {
      setSmartInlineMsg("采集硬件 SMART 失败：" + err.message, "warn");
      showToast("采集硬件 SMART 失败：" + err.message, 5200);
    }).then(function () {
      state.trends.probing = false;
      btn.disabled = false;
      btn.textContent = "采集硬件 SMART（单次 UAC）";
    });
  }

  function toggleSmartScheduleFromUi() {
    var ov = state.trends.overview;
    if (!ov || state.trends.scheduleBusy) return;
    var curEnabled = !!(ov.scheduled_task && ov.scheduled_task.enabled);
    var next = !curEnabled;
    var title = next ? "开启每日自动采样" : "关闭每日自动采样";
    var msg = next
      ? "将通过单次 UAC 创建 Windows 计划任务 ARK-Storage-SmartProbe：\n每日 09:30 以最高权限静默运行一次 smart-probe 采样（约 1 秒），零常驻后台内存。\n\n确认继续？"
      : "将通过单次 UAC 删除 Windows 计划任务 ARK-Storage-SmartProbe：\n删除后不再每日自动采样，已保存的历史 SMART 数据不受影响。\n\n确认继续？";
    openConfirmModal(title, msg, next ? "确认开启" : "确认关闭", false, function () {
      state.trends.scheduleBusy = true;
      renderSmartSchedule(state.trends.overview);
      return api("/api/smart/schedule", { method: "POST", body: { enabled: next } }).then(function (st) {
        if (state.trends.overview) state.trends.overview.scheduled_task = st;
        showToast(next ? "已开启每日自动采样（计划任务 ARK-Storage-SmartProbe）" : "已关闭每日自动采样", 3400);
        return fetchSmartOverview();
      }).catch(function (err) {
        return Promise.reject(new Error("设置每日自动采样失败：" + err.message));
      }).then(function () {
        state.trends.scheduleBusy = false;
        renderSmartSchedule(state.trends.overview);
      }, function (e) {
        state.trends.scheduleBusy = false;
        renderSmartSchedule(state.trends.overview);
        throw e;
      });
    });
  }

  function saveTbwOverride(diskKey, inputEl, btnEl) {
    if (state.trends.savingTbwKey) return;
    var val = Number(inputEl.value);
    if (!isFinite(val) || val < 20 || val > 50000) {
      showToast("参考寿命 TBW 必须为 20～50000 之间的数字", 3400);
      return;
    }
    state.trends.savingTbwKey = diskKey;
    btnEl.disabled = true;
    btnEl.textContent = "保存中…";
    api("/api/smart/config", { method: "POST", body: { disk_key: diskKey, rated_tbw_tb: val } }).then(function (res) {
      var data = (res && res.overview) ? res.overview : res;
      if (data && data.disks) state.trends.overview = data;
      state.trends.savingTbwKey = "";
      renderSmartSection();
      drawSmartChart();
      showToast("已保存参考寿命 " + fmtTbwValue(val) + " TBW，并即时重算安全线与预警级别", 3600);
    }).catch(function (err) {
      state.trends.savingTbwKey = "";
      btnEl.disabled = false;
      btnEl.textContent = "保存 TBW";
      showToast("保存 TBW 失败：" + err.message, 4600);
    });
  }

  function populateSnapshotSelect(sel, list, selectedId) {
    clear(sel);
    if (!list.length) {
      var emptyOpt = document.createElement("option");
      emptyOpt.value = "";
      emptyOpt.textContent = "（暂无快照）";
      sel.appendChild(emptyOpt);
      return;
    }
    list.forEach(function (s) {
      var opt = document.createElement("option");
      opt.value = s.snapshot_id;
      var srcLabel = s.source === "live_scan" ? "实时扫描" : "导入报告";
      var noteText = s.note ? (" · " + s.note) : "";
      opt.textContent = fmtDateTime(s.timestamp_ms) + " · " + srcLabel + noteText + " · " + (s.roots_summary || "") + " · 已用 " + fmtBytes(s.total_used_bytes || 0);
      sel.appendChild(opt);
    });
    if (selectedId && list.some(function (s) { return s.snapshot_id === selectedId; })) sel.value = selectedId;
    else sel.value = list[0].snapshot_id;
  }

  function refreshHistorySnapshots(autoDiff) {
    return api("/api/history/snapshots").then(function (r) {
      state.trends.snapshots = (r && r.snapshots) || [];
      state.trends.snapshotsLoaded = true;
      renderHistorySection(autoDiff !== false);
    }).catch(function (err) {
      showToast("加载容量快照失败：" + err.message, 3800);
    });
  }

  function renderHistorySection(autoDiff) {
    var list = state.trends.snapshots || [];
    $("snapshot-count-badge").textContent = String(list.length);
    var fromSel = $("diff-from-select");
    var toSel = $("diff-to-select");
    var prevFrom = state.trends.diffFrom || fromSel.value;
    var prevTo = state.trends.diffTo || toSel.value;
    var fromId = prevFrom, toId = prevTo;
    if (list.length >= 2) {
      var validFrom = list.some(function (s) { return s.snapshot_id === prevFrom; });
      var validTo = list.some(function (s) { return s.snapshot_id === prevTo; });
      if (!validFrom) fromId = list[1].snapshot_id;
      if (!validTo) toId = list[0].snapshot_id;
    } else if (list.length === 1) {
      fromId = list[0].snapshot_id;
      toId = list[0].snapshot_id;
    } else {
      fromId = "";
      toId = "";
    }
    populateSnapshotSelect(fromSel, list, fromId);
    populateSnapshotSelect(toSel, list, toId);
    state.trends.diffFrom = fromSel.value;
    state.trends.diffTo = toSel.value;
    drawHistoryChart();
    if (list.length >= 2 && autoDiff) {
      runHistoryDiff(true);
    } else if (list.length < 2) {
      state.trends.diff = null;
      renderDiffSummary();
      renderDiffLists();
    }
  }

  function drawHistoryChart() {
    var canvas = $("history-chart-canvas");
    var emptyNode = $("history-chart-empty");
    var list = (state.trends.snapshots || []).slice().reverse();
    if (list.length < 2) {
      setChartEmpty(canvas, emptyNode, "已有 " + list.length + " 份快照，下次扫描或保存新快照后即可展示容量变化曲线");
      return;
    }
    var used = [], scanned = [];
    list.forEach(function (s) {
      var x = Number(s.timestamp_ms || 0);
      used.push({ x: x, y: Number(s.total_used_bytes || 0) / 1073741824 });
      scanned.push({ x: x, y: Number(s.total_scanned_bytes || 0) / 1073741824 });
    });
    setChartEmpty(canvas, emptyNode, "");
    drawTrendLineChart(canvas, [
      { name: "全机已用空间 (GB)", color: "#2563eb", points: used },
      { name: "已扫占盘 (GB)", color: "#0891b2", points: scanned }
    ], {
      legend: true,
      yFmt: function (v) { return v.toFixed(1) + " GB"; },
      valueLabel: function (p) { return p.y.toFixed(2) + " GB"; },
      xFmt: fmtShortTime
    });
  }

  function saveSnapshotFromCurrentReport() {
    if (!state.report) { showToast("尚未加载分析报告，无法保存快照", 2600); return; }
    if (state.trends.savingSnapshot) return;
    var input = $("snapshot-note-input");
    var note = (input && input.value ? input.value : "").trim();
    state.trends.savingSnapshot = true;
    updateSnapshotSaveButton();
    var body = note ? { note: note } : {};
    api("/api/history/snapshot/save", { method: "POST", body: body }).then(function (summary) {
      state.trends.savingSnapshot = false;
      updateSnapshotSaveButton();
      if (input) input.value = "";
      state.trends.diffFrom = "";
      state.trends.diffTo = "";
      $("diff-from-select").value = "";
      $("diff-to-select").value = "";
      var srcLabel = summary && summary.source === "live_scan" ? "实时扫描" : "导入报告";
      showToast("已保存容量快照 " + ((summary && summary.snapshot_id) || "") + "（" + srcLabel + "）", 3200);
      return refreshHistorySnapshots(true);
    }).catch(function (err) {
      state.trends.savingSnapshot = false;
      updateSnapshotSaveButton();
      showToast("保存快照失败：" + err.message, 4600);
    });
  }

  function runHistoryDiff(auto) {
    var fromSel = $("diff-from-select");
    var toSel = $("diff-to-select");
    var from = fromSel.value;
    var to = toSel.value;
    if (!from || !to) {
      if (!auto) showToast("请先保存至少两份快照后再进行对比", 2600);
      return Promise.resolve();
    }
    if (from === to) {
      state.trends.diff = null;
      state.trends.diffFrom = from;
      state.trends.diffTo = to;
      renderDiffSummary();
      renderDiffLists();
      if (!auto) showToast("基准快照与对比快照为同一份，请选择不同的两份快照", 2800);
      return Promise.resolve();
    }
    state.trends.diffFrom = from;
    state.trends.diffTo = to;
    state.trends.diffLoading = true;
    var btn = $("btn-diff-run");
    if (btn) { btn.disabled = true; btn.textContent = "对比中…"; }
    return api("/api/history/diff?from=" + encodeURIComponent(from) + "&to=" + encodeURIComponent(to)).then(function (diff) {
      state.trends.diff = diff;
      renderDiffSummary();
      renderDiffLists();
    }).catch(function (err) {
      state.trends.diff = null;
      renderDiffSummary();
      renderDiffLists();
      if (!auto) showToast("快照对比失败：" + err.message, 4200);
      else showToast("加载快照对比失败：" + err.message, 4200);
    }).then(function () {
      state.trends.diffLoading = false;
      if (btn) { btn.disabled = false; btn.textContent = "对比分析"; }
    });
  }

  function renderDiffSummary() {
    var box = $("diff-summary");
    clear(box);
    var diff = state.trends.diff;
    if (!diff) {
      var list = state.trends.snapshots || [];
      var msg = list.length >= 2
        ? (state.trends.diffLoading ? "正在对比快照…" : "请选择基准快照与对比快照后点击“对比分析”")
        : "保存至少 2 份快照后，即可对比容量变化并定位空间暴涨资产与目录";
      box.appendChild(el("div", "diff-empty", msg));
      return;
    }
    var topRow = el("div", "diff-total-row");
    topRow.appendChild(el("span", "diff-total-pill", "间隔 " + Number(diff.elapsed_hours || 0).toFixed(1) + " 小时"));
    var usedPill = el("span", "diff-total-pill " + (diff.total_used_delta > 0 ? "up" : (diff.total_used_delta < 0 ? "down" : "flat")),
      "总已用变化 " + signedGB(diff.total_used_delta));
    topRow.appendChild(usedPill);
    var scanPill = el("span", "diff-total-pill " + (diff.total_scanned_delta > 0 ? "up" : (diff.total_scanned_delta < 0 ? "down" : "flat")),
      "已扫占盘变化 " + signedGB(diff.total_scanned_delta));
    topRow.appendChild(scanPill);
    topRow.appendChild(el("span", "control-label", fmtDateTime(diff.from_ts_ms) + " → " + fmtDateTime(diff.to_ts_ms)));
    box.appendChild(topRow);

    var roots = diff.roots_delta || [];
    if (roots.length) {
      var rootWrap = el("div", "diff-root-cards");
      roots.forEach(function (r) {
        var card = el("div", "diff-root-card");
        card.appendChild(el("div", "diff-root-path", r.path || "-"));
        var d1 = el("div", "diff-root-delta " + deltaClass(r.used_delta), "已用 " + signedGB(r.used_delta));
        card.appendChild(d1);
        card.appendChild(el("div", "control-label", "已扫 " + signedGB(r.scanned_delta) + " · 由 " + fmtBytes(r.from_used) + " 至 " + fmtBytes(r.to_used)));
        rootWrap.appendChild(card);
      });
      box.appendChild(rootWrap);
    }

    var types = (diff.owner_types_delta || []).filter(function (t) { return Number(t.delta_bytes || 0) !== 0; });
    if (types.length) {
      var tags = el("div", "diff-owner-tags");
      types.forEach(function (t) {
        var tag = el("span", "diff-owner-tag " + deltaClass(t.delta_bytes),
          (t.label_zh || typeLabel(t.kind) || t.kind || "-") + " " + signedGB(t.delta_bytes));
        tags.appendChild(tag);
      });
      box.appendChild(tags);
    }
  }

  function topGrowingPart(partsDelta) {
    if (!partsDelta) return null;
    var best = null;
    PARTS.forEach(function (key) {
      var d = Number(partsDelta[key] || 0);
      if (d > 0 && (!best || d > best.delta)) best = { key: key, delta: d };
    });
    return best;
  }

  function topShrinkingPart(partsDelta) {
    if (!partsDelta) return null;
    var best = null;
    PARTS.forEach(function (key) {
      var d = Number(partsDelta[key] || 0);
      if (d < 0 && (!best || d < best.delta)) best = { key: key, delta: d };
    });
    return best;
  }

  function renderDiffLists() {
    var growingBox = $("diff-growing-list");
    var shrinkingBox = $("diff-shrinking-list");
    clear(growingBox);
    clear(shrinkingBox);
    var diff = state.trends.diff;
    if (!diff) {
      growingBox.appendChild(el("div", "diff-empty", "暂无对比结果"));
      shrinkingBox.appendChild(el("div", "diff-empty", "暂无对比结果"));
      return;
    }
    if (state.trends.diffMode === "dirs") {
      var dirs = diff.top_growing_dirs || [];
      if (!dirs.length) {
        growingBox.appendChild(el("div", "diff-empty", "本次对比没有增长的目录（或两次快照的 top_dirs 均未覆盖增长目录）"));
      }
      dirs.forEach(function (d) {
        var box = el("div", "diff-item");
        var main = el("div", "diff-item-main");
        main.appendChild(el("span", "diff-item-name", baseName(d.path) || d.path || "-"));
        main.appendChild(typeTag(d.owner_type));
        main.appendChild(el("span", "diff-item-delta diff-pos", signedGB(d.delta_bytes)));
        box.appendChild(main);
        var sub = el("div", "diff-item-sub");
        var pathText = el("span", "path-text", d.path || "");
        sub.appendChild(pathText);
        sub.appendChild(makeCopyBtn(d.path || ""));
        sub.appendChild(makeRevealBtn(d.path || ""));
        sub.appendChild(el("span", "", "资产 " + (d.owner || "-") + " · 由 " + fmtBytes(d.from_bytes) + " 增至 " + fmtBytes(d.to_bytes)));
        box.appendChild(sub);
        growingBox.appendChild(box);
      });
    } else {
      var assets = diff.top_growing_assets || [];
      if (!assets.length) {
        growingBox.appendChild(el("div", "diff-empty", "本次对比没有空间增长的资产"));
      }
      assets.forEach(function (a) {
        var box = el("div", "diff-item");
        var main = el("div", "diff-item-main");
        main.appendChild(el("span", "diff-item-name", a.owner || "(未知资产)"));
        main.appendChild(typeTag(a.owner_type));
        main.appendChild(el("span", "diff-item-delta diff-pos", signedGB(a.delta_bytes)));
        box.appendChild(main);
        var sub = el("div", "diff-item-sub");
        var part = topGrowingPart(a.parts_delta);
        if (part) sub.appendChild(el("span", "diff-part-tag", (PART_LABELS[part.key] || part.key) + " " + signedGB(part.delta)));
        sub.appendChild(el("span", "", "由 " + fmtBytes(a.from_bytes) + " 增至 " + fmtBytes(a.to_bytes)));
        box.appendChild(sub);
        growingBox.appendChild(box);
      });
    }

    var shrinking = diff.top_shrinking_assets || [];
    if (!shrinking.length) {
      shrinkingBox.appendChild(el("div", "diff-empty", "本次对比没有空间减少的资产；历次清理释放的大头会在这里呈现"));
    }
    shrinking.forEach(function (a) {
      var box = el("div", "diff-item");
      var main = el("div", "diff-item-main");
      main.appendChild(el("span", "diff-item-name", a.owner || "(未知资产)"));
      main.appendChild(typeTag(a.owner_type));
      main.appendChild(el("span", "diff-item-delta diff-neg", signedGB(a.delta_bytes)));
      box.appendChild(main);
      var sub = el("div", "diff-item-sub");
      var part = topShrinkingPart(a.parts_delta);
      if (part) sub.appendChild(el("span", "diff-part-tag down", (PART_LABELS[part.key] || part.key) + " " + signedGB(part.delta)));
      sub.appendChild(el("span", "", "由 " + fmtBytes(a.from_bytes) + " 降至 " + fmtBytes(a.to_bytes)));
      box.appendChild(sub);
      shrinkingBox.appendChild(box);
    });
  }

  // ---------------------------------------------------------------------------
  // Scan modal & progress polling
  // ---------------------------------------------------------------------------
  var scanPollTimer = null;
  var progressHideTimer = null;
  var pendingScanMode = null;

  function hasLiveTree() {
    return !!(state.health && state.health.has_live_tree);
  }

  // MG UX #2: 局部重扫 / 单盘合并重扫的进度文案（依据后端 mode / mode_applied）。
  function scanRunningText(reqMode, appliedMode) {
    if (reqMode === "refresh_subdir") {
      return appliedMode === "replace" ? "独立只读扫描中…（无实时基线，将整体替换当前报告）" : "局部重扫中…";
    }
    if (reqMode === "merge_roots") {
      return appliedMode === "replace" ? "全量只读扫描中…（无实时基线，将整体替换当前报告）" : "单盘合并重扫中…";
    }
    return "正在扫描…";
  }

  function scanDoneText(appliedMode) {
    if (appliedMode === "refresh_subdir") return "局部重扫完成";
    if (appliedMode === "merge_roots") return "单盘合并重扫完成";
    return "扫描完成";
  }

  function hideProgressAfter(ms) {
    if (progressHideTimer) clearTimeout(progressHideTimer);
    progressHideTimer = setTimeout(function () {
      if (scanPollTimer === null) $("scan-progress").classList.add("hidden");
    }, ms);
  }

  function showProgress(stateName, text, detail) {
    if (progressHideTimer) { clearTimeout(progressHideTimer); progressHideTimer = null; }
    var box = $("scan-progress");
    box.className = "scan-progress " + stateName;
    box.classList.remove("hidden");
    $("scan-progress-text").textContent = text;
    $("scan-progress-detail").textContent = detail || "";
  }

  function stopScanPolling() {
    if (scanPollTimer !== null) {
      clearInterval(scanPollTimer);
      scanPollTimer = null;
    }
  }

  function showModalError(msg) {
    var box = $("scan-modal-error");
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  function applyScanModalMode() {
    var live = hasLiveTree();
    var mergeWrap = $("scan-mode-merge-wrap");
    var mergeRadio = $("scan-mode-merge");
    mergeRadio.disabled = !live;
    mergeWrap.classList.toggle("disabled", !live);
    if (!live) $("scan-mode-replace").checked = true;
    $("scan-mode-hint").textContent = live
      ? "已存在实时扫描结果：可选择「仅重扫所选盘符（合并保留其余盘）」，仅重扫所选根，其余盘保留上次结果。"
      : "当前没有实时扫描结果：局部合并重扫不可用，只能执行全量重扫（merge_roots 会自动退化为 replace）。";
  }

  function openScanModal() {
    var modal = $("scan-modal");
    modal.classList.remove("hidden");
    $("scan-modal-error").classList.add("hidden");
    $("scan-modal-error").textContent = "";
    $("btn-scan-start").disabled = false;
    applyScanModalMode();
    loadScanDrives();
    api("/api/health").then(function (h) {
      if (h) state.health = h;
      applyScanModalMode();
    }).catch(function () { applyScanModalMode(); });
  }

  function closeScanModal() {
    $("scan-modal").classList.add("hidden");
  }

  function loadScanDrives() {
    var box = $("scan-drives");
    clear(box);
    box.textContent = "正在读取驱动器…";
    api("/api/drives").then(function (drives) {
      clear(box);
      drives = drives || [];
      if (!drives.length) {
        box.textContent = "未发现本地固定/可移动驱动器，请使用下方自定义目录路径。";
        return;
      }
      drives.forEach(function (d) {
        var label = el("label", "drive-option" + (d.is_subst ? " disabled" : ""));
        var cb = document.createElement("input");
        cb.type = "checkbox";
        cb.className = "scan-drive-check";
        cb.value = d.letter;
        cb.checked = (!d.is_subst && d.drive_type === "fixed");
        label.appendChild(cb);
        label.appendChild(el("span", "drive-name", d.letter));
        var typeZh = d.drive_type === "fixed" ? "固定盘" : (d.drive_type === "removable" ? "可移动盘" : d.drive_type);
        var meta = typeZh + " · " + (d.fs_name || "文件系统未知") + " · 已用 " + fmtBytes(d.used_bytes) + " / 共 " + fmtBytes(d.total_bytes);
        label.appendChild(el("span", "drive-meta", meta));
        if (d.is_subst) label.appendChild(el("span", "tag risk-review", "映射盘，默认跳过"));
        box.appendChild(label);
      });
    }).catch(function (err) {
      clear(box);
      box.textContent = "读取驱动器失败：" + err.message;
    });
  }

  function startScanFromModal() {
    $("scan-modal-error").classList.add("hidden");
    var roots = [];
    var checks = document.querySelectorAll(".scan-drive-check");
    for (var i = 0; i < checks.length; i++) {
      if (checks[i].checked) roots.push(checks[i].value);
    }
    var customLines = $("scan-custom-paths").value.split(/\r?\n/);
    customLines.forEach(function (line) {
      var p = line.trim();
      if (!p) return;
      var dup = roots.some(function (r) { return r.toLowerCase() === p.toLowerCase(); });
      if (!dup) roots.push(p);
    });
    if (!roots.length) {
      showModalError("请至少勾选一个驱动器，或填写一个自定义目录路径。");
      return;
    }
    var minMb = Number($("scan-min-suggest").value);
    var fileMb = Number($("scan-file-node").value);
    if (!isFinite(minMb) || minMb < 0 || Math.floor(minMb) !== minMb || minMb > 1000000) {
      showModalError("“最小建议阈值 (MB)”必须为 0–1000000 的整数。");
      return;
    }
    if (!isFinite(fileMb) || fileMb < 0 || Math.floor(fileMb) !== fileMb || fileMb > 1000000) {
      showModalError("“文件节点阈值 (MB)”必须为 0–1000000 的整数。");
      return;
    }
    var mode = "replace";
    if ($("scan-mode-merge").checked && !$("scan-mode-merge").disabled) mode = "merge_roots";
    $("btn-scan-start").disabled = true;
    pendingScanMode = mode;
    api("/api/scan/start", {
      method: "POST",
      body: { roots: roots, mode: mode, top: 50, min_suggest_mb: minMb, file_node_mb: fileMb }
    }).then(function (res) {
      $("btn-scan-start").disabled = false;
      closeScanModal();
      var applied = (res && res.mode_applied) || mode;
      var startedMsg = mode === "merge_roots"
        ? (applied === "merge_roots" ? "已启动单盘合并重扫（其余盘保留上次结果）：" : "当前无实时基线，已启动全量只读扫描：")
        : "已启动只读扫描：";
      showToast(startedMsg + (res.roots || roots).join("、"), 3000);
      beginScanPolling();
    }).catch(function (err) {
      pendingScanMode = null;
      $("btn-scan-start").disabled = false;
      showModalError("启动扫描失败：" + err.message);
    });
  }

  function beginScanPolling() {
    stopScanPolling();
    $("btn-cancel-scan").classList.remove("hidden");
    $("btn-cancel-scan").disabled = false;
    $("btn-cancel-scan").textContent = "取消扫描";
    showProgress("running", scanRunningText(pendingScanMode, null), "");
    pollScanOnce();
    scanPollTimer = setInterval(pollScanOnce, 600);
  }

  function pollScanOnce() {
    api("/api/scan/status").then(function (s) {
      var secs = (Number(s.elapsed_ms || 0) / 1000).toFixed(1);
      var detail = (s.roots || []).map(function (r) { return (r.path || "") + ": " + fmtInt(r.scanned_entries); }).join(" | ");
      var reqMode = s.mode || pendingScanMode || "replace";
      if (s.state === "running") {
        showProgress("running", scanRunningText(reqMode, s.mode_applied || null) + " 已用 " + secs + " s · 总条目 " + fmtInt(s.total_entries), detail);
        return;
      }
      if (s.state === "idle") {
        stopScanPolling();
        pendingScanMode = null;
        $("scan-progress").classList.add("hidden");
        return;
      }
      if (s.state === "completed") {
        stopScanPolling();
        pendingScanMode = null;
        $("btn-cancel-scan").classList.add("hidden");
        showProgress("completed", scanDoneText(s.mode_applied) + " · 用时 " + secs + " s · 共 " + fmtInt(s.total_entries) + " 条 · 正在刷新视图…", detail);
        refreshAll().then(function () {
          hideProgressAfter(2500);
          if (state.treemap.mode === "tree") {
            state.treemap.tree = { rootIdx: 0, nodeIdx: 0, loadedRoot: null, loading: false, breadcrumbs: [], current: null, children: [] };
            renderTreemap();
          }
        });
        return;
      }
      if (s.state === "cancelled") {
        stopScanPolling();
        pendingScanMode = null;
        $("btn-cancel-scan").classList.add("hidden");
        showProgress("cancelled", "扫描已取消 · 未载入部分结果 · 已扫 " + fmtInt(s.total_entries) + " 条", detail);
        hideProgressAfter(2600);
        return;
      }
      if (s.state === "failed") {
        stopScanPolling();
        pendingScanMode = null;
        $("btn-cancel-scan").classList.add("hidden");
        showProgress("failed", "扫描失败：" + (s.error || "未知错误"), detail);
        hideProgressAfter(8000);
        return;
      }
    }).catch(function (err) {
      stopScanPolling();
      pendingScanMode = null;
      $("btn-cancel-scan").classList.add("hidden");
      showProgress("failed", "无法获取扫描状态：" + err.message, "");
      hideProgressAfter(5000);
    });
  }

  function cancelScan() {
    $("btn-cancel-scan").disabled = true;
    $("btn-cancel-scan").textContent = "正在取消…";
    api("/api/scan/cancel", { method: "POST", body: {} }).then(function () {
      showToast("已发送取消请求，等待扫描线程响应…", 2200);
    }).catch(function (err) {
      $("btn-cancel-scan").disabled = false;
      $("btn-cancel-scan").textContent = "取消扫描";
      showToast("取消扫描失败：" + err.message, 3000);
    });
  }

  // MG UX #2: 单盘合并重扫（merge_roots）/ 定向目录重扫（refresh_subdir）。
  // 错误 400/404/409 均直接展示后端返回的中文 error 消息；完成后沿用 /api/scan/status 轮询与 refreshAll。
  function startRescan(roots, mode, label) {
    if (!roots || !roots.length) return;
    if (scanPollTimer !== null) {
      showToast("已有扫描或重扫正在进行，请等待完成或先取消", 2800);
      return;
    }
    pendingScanMode = mode;
    api("/api/scan/start", { method: "POST", body: { roots: roots, mode: mode } }).then(function (res) {
      var applied = (res && res.mode_applied) || mode;
      var listText = (res && res.roots ? res.roots : roots).join("、");
      var msg;
      if (mode === "refresh_subdir") {
        msg = applied === "refresh_subdir"
          ? ("已启动局部目录重扫：" + listText)
          : ("当前无实时扫描覆盖，已按独立只读扫描处理：" + listText);
      } else {
        msg = applied === "merge_roots"
          ? ("已启动单盘合并重扫（其余盘保留上次结果）：" + listText)
          : ("当前无实时基线，已按全量只读扫描处理：" + listText);
      }
      showToast(msg, 3200);
      beginScanPolling();
    }).catch(function (err) {
      pendingScanMode = null;
      showToast((label || "重扫") + "失败：" + ((err && err.message) || "未知错误"), 4800);
    });
  }

  function makeDirRescanBtn(path) {
    var live = hasLiveTree();
    var b = el("button", "btn btn-small btn-rescan-dir", "重扫此目录");
    b.type = "button";
    b.disabled = !live;
    b.title = live
      ? ("仅重扫该目录并更新当前报告（局部重扫 refresh_subdir）：" + path)
      : "需要先完成一次实时扫描后才能局部重扫目录（离线报告不提供局部重扫）";
    b.addEventListener("click", function (e) {
      e.stopPropagation();
      if (b.disabled) return;
      startRescan([path], "refresh_subdir", "重扫此目录");
    });
    return b;
  }

  // ---------------------------------------------------------------------------
  // View 7: Deep Uninstall & Leftover Cleanup (Milestone E2)
  // ---------------------------------------------------------------------------
  var UNINSTALL_KIND_LABELS = {
    disk_dir: "磁盘目录",
    disk_file: "快捷方式",
    reg_run_value: "开机自启",
    reg_key: "注册表键",
    uninstall_reg_key: "卸载残留键",
    scheduled_task: "计划任务",
    service_info: "Windows 服务"
  };
  var UNINSTALL_CONF_LABELS = { high: "高置信度", medium: "中置信度", low: "低置信度" };
  var UNINSTALL_RESULT_LABELS = {
    quarantined: "已隔离",
    deleted: "已删除(已备份)",
    requires_admin: "需管理员权限",
    identity_changed: "身份变化跳过",
    failed: "失败",
    cancelled: "已取消"
  };

  function fmtInstallDate(raw) {
    var s = String(raw || "").trim();
    if (!s) return "-";
    var digits = s.replace(/[^0-9]/g, "");
    if (digits.length === 8) return digits.slice(0, 4) + "-" + digits.slice(4, 6) + "-" + digits.slice(6, 8);
    return s;
  }

  function uninstallKindLabel(kind) {
    return UNINSTALL_KIND_LABELS[kind] || kind || "-";
  }

  function uninstallDimOf(kind) {
    if (kind === "disk_dir" || kind === "disk_file") return "disk";
    if (kind === "reg_run_value") return "startup";
    if (kind === "reg_key" || kind === "uninstall_reg_key") return "registry";
    if (kind === "scheduled_task") return "task";
    if (kind === "service_info") return "service";
    return "all";
  }

  function uninstallCanSelect(c) {
    return !!c && c.executable === true && c.kind !== "service_info";
  }

  function makeSmallCopyBtn(text, label, okMsg) {
    var b = el("button", "btn btn-small", label || "复制");
    b.type = "button";
    b.title = text;
    b.addEventListener("click", function (e) {
      e.stopPropagation();
      copyText(text, okMsg || "已复制");
    });
    return b;
  }

  function loadUninstallView() {
    switchUninstallTab(state.uninstall.tab || "apps");
    loadUninstallApps(false);
    loadStartupItems(false);
  }

  function switchUninstallTab(name) {
    var tab = name === "startup" ? "startup" : "apps";
    state.uninstall.tab = tab;
    var btns = document.querySelectorAll("#view-uninstall .subtab");
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle("active", btns[i].getAttribute("data-utab") === tab);
    }
    var apps = $("uninstall-apps-view");
    var startup = $("uninstall-startup-view");
    if (apps) apps.classList.toggle("hidden", tab !== "apps");
    if (startup) startup.classList.toggle("hidden", tab !== "startup");
    if (tab === "startup") loadStartupItems(false);
    else {
      renderUninstallApps();
      if (state.uninstall.leftover.visible) renderUninstallLeftovers();
    }
  }

  function loadUninstallApps(force) {
    var u = state.uninstall;
    if (u.loading) return;
    if (u.loaded && !force) { renderUninstallApps(); return; }
    u.loading = true;
    $("btn-uninstall-refresh").disabled = true;
    api("/api/uninstall/apps").then(function (res) {
      u.apps = (res && res.apps) || [];
      u.total = Number((res && res.total) || u.apps.length);
      u.protectedCount = Number((res && res.protected_count) || 0);
      u.loaded = true;
      u.loading = false;
      $("btn-uninstall-refresh").disabled = false;
      renderUninstallApps();
    }).catch(function (err) {
      u.loading = false;
      $("btn-uninstall-refresh").disabled = false;
      showToast("加载已安装软件列表失败：" + err.message, 4200);
    });
  }

  function matchesUninstallQuery(app, q) {
    if (!q) return true;
    var l = q.toLowerCase();
    var fields = [app.display_name || "", app.publisher || "", app.install_location || ""];
    for (var i = 0; i < fields.length; i++) {
      if (String(fields[i]).toLowerCase().indexOf(l) >= 0) return true;
    }
    return false;
  }

  function filteredUninstallApps() {
    var u = state.uninstall;
    var q = (u.q || "").trim();
    var list = u.apps.filter(function (a) {
      if (u.hideProtected && a.is_protected) return false;
      return matchesUninstallQuery(a, q);
    });
    list.sort(function (a, b) {
      if (u.sort === "size") {
        var sa = Number(a.estimated_size_bytes || 0);
        var sb = Number(b.estimated_size_bytes || 0);
        if (sb !== sa) return sb - sa;
      } else if (u.sort === "date") {
        var da = String(a.install_date || "").replace(/[^0-9]/g, "");
        var db = String(b.install_date || "").replace(/[^0-9]/g, "");
        if (db !== da) return db < da ? -1 : 1;
      }
      return String(a.display_name || "").localeCompare(String(b.display_name || ""), "zh-CN") || String(a.app_id || "").localeCompare(String(b.app_id || ""));
    });
    return list;
  }

  function renderUninstallApps() {
    var u = state.uninstall;
    if (!u.loaded) return;
    var list = filteredUninstallApps();
    var countText = "";
    if (u.hideProtected) {
      countText = "显示 " + list.length + " 款第三方软件 · 共 " + u.total + " 款（已保护 " + u.protectedCount + " 款）";
    } else {
      var third = 0;
      for (var n = 0; n < list.length; n++) if (!list[n].is_protected) third++;
      countText = "显示 " + list.length + " 款软件（其中第三方 " + third + " 款）· 共 " + u.total + " 款（已保护 " + u.protectedCount + " 款）";
    }
    $("uninstall-count").textContent = countText;
    var wrap = $("uninstall-apps-list");
    clear(wrap);
    if (!list.length) {
      wrap.appendChild(emptyState(u.apps.length ? "没有匹配当前搜索或筛选条件的软件" : "未枚举到已安装软件（仅只读读取 Uninstall 注册表，不执行任何卸载）"));
      return;
    }
    var maxEstimated = 0;
    list.forEach(function (app) {
      var est = Number(app.estimated_size_bytes || 0);
      if (isFinite(est) && est > maxEstimated) maxEstimated = est;
    });
    var tbl = makeTable([
      { label: "软件名称 / 版本" },
      { label: "发布者" },
      { label: "安装位置" },
      { label: "估算体积", cls: "right" },
      { label: "安装日期" },
      { label: "操作" }
    ]);
    list.forEach(function (app) {
      var tr = document.createElement("tr");
      // Name + version + protected badge
      var nameTd = document.createElement("td");
      var nameLine = el("div", "uninstall-app-name", app.display_name || "(未命名软件)");
      nameTd.appendChild(nameLine);
      var subParts = [];
      if (app.display_version) subParts.push("版本 " + app.display_version);
      if (app.is_msi) subParts.push("MSI");
      if (subParts.length) nameTd.appendChild(el("div", "uninstall-app-sub", subParts.join(" · ")));
      if (app.is_protected) {
        var pb = el("span", "tag protected-badge", "系统/受保护");
        pb.title = app.protected_reason || "系统或受保护组件";
        nameTd.appendChild(pb);
      }
      tr.appendChild(nameTd);
      // Publisher
      tr.appendChild(td(app.publisher || "-"));
      // Install location
      var locTd = document.createElement("td");
      if (app.install_location) {
        var locRow = el("div", "uninstall-loc-cell");
        locRow.appendChild(el("span", "uninstall-loc-path", app.install_location));
        if (app.install_location_inferred === true) {
          var inf = el("span", "tag inferred-badge", "推导路径");
          inf.title = "InstallLocation 缺失，由 DisplayIcon 或 UninstallString 推导，仅供参考";
          locRow.appendChild(inf);
        }
        var copyBtn = el("button", "btn btn-small", "复制路径");
        copyBtn.type = "button";
        copyBtn.title = app.install_location;
        copyBtn.addEventListener("click", function () { copyText(app.install_location, "已复制安装路径"); });
        locRow.appendChild(copyBtn);
        locRow.appendChild(makeRevealBtn(app.install_location));
        locTd.appendChild(locRow);
      } else {
        locTd.textContent = "-";
      }
      tr.appendChild(locTd);
      // Estimated size
      var sizeText = app.estimated_size_bytes === null || app.estimated_size_bytes === undefined ? "-" : fmtBytes(app.estimated_size_bytes);
      var sizeHeat = app.estimated_size_bytes === null || app.estimated_size_bytes === undefined ? "" : heatClass(app.estimated_size_bytes, maxEstimated);
      tr.appendChild(td(sizeText, "right num " + sizeHeat));
      // Install date
      tr.appendChild(td(fmtInstallDate(app.install_date), "num"));
      // Actions
      var actionTd = document.createElement("td");
      var actions = el("div", "uninstall-actions");
      var launchBtn = el("button", "btn btn-small", "官方卸载");
      launchBtn.type = "button";
      if (app.is_protected) {
        launchBtn.disabled = true;
        launchBtn.title = app.protected_reason || "系统/受保护组件禁止自动拉起卸载器";
      } else {
        launchBtn.title = "非阻塞拉起软件自带官方卸载向导（不追加 /quiet 或 /S 等静默参数）";
        launchBtn.addEventListener("click", function () { askLaunchOfficialUninstaller(app); });
      }
      var scanBusy = u.scanningAppId === app.app_id;
      var scanBtn = el("button", "btn btn-primary btn-small", scanBusy ? "扫描中…" : "深度扫描残留");
      scanBtn.type = "button";
      if (app.is_protected) {
        scanBtn.disabled = true;
        scanBtn.title = app.protected_reason || "系统/受保护组件默认受保护禁删，不进入残留清理流程";
      } else if (scanBusy) {
        scanBtn.disabled = true;
      } else {
        scanBtn.title = "只读扫描磁盘目录、快捷方式、开机自启、注册表键、第三方计划任务与服务";
        scanBtn.addEventListener("click", function () { runLeftoverScan(app); });
      }
      actions.appendChild(launchBtn);
      actions.appendChild(scanBtn);
      actionTd.appendChild(actions);
      tr.appendChild(actionTd);
      tbl.tbody.appendChild(tr);
    });
    wrap.appendChild(tbl.table);
  }

  function askLaunchOfficialUninstaller(app) {
    var msg = "即将打开「" + (app.display_name || app.app_id) + "」自带的官方卸载向导。\n\n" +
      "安全说明：ARK-Storage 只负责非阻塞拉起官方卸载程序，绝不追加 /quiet、/S 等静默参数，" +
      "也不会自动删除任何软件文件或注册表项；后续卸载操作请在弹出的官方向导中人工确认。\n\n是否继续？";
    openConfirmModal("官方卸载确认", msg, "打开官方卸载向导", false, function () {
      return api("/api/uninstall/launch", { method: "POST", body: { app_id: app.app_id } }).then(function (res) {
        var text = (res && res.message) ? res.message : "已请求拉起官方卸载器";
        showToast(text, 4200);
      });
    });
  }

  function runLeftoverScan(app) {
    var u = state.uninstall;
    if (u.scanningAppId) return;
    u.scanningAppId = app.app_id;
    renderUninstallApps();
    api("/api/uninstall/scan-leftovers", { method: "POST", body: { app_id: app.app_id } }).then(function (res) {
      var lf = u.leftover;
      lf.appId = (res && res.app_id) || app.app_id;
      lf.displayName = (res && res.display_name) || app.display_name || "";
      lf.installLocation = (res && res.app && res.app.install_location) || app.install_location || "";
      lf.candidates = (res && res.candidates) || [];
      lf.total = Number((res && res.total) || lf.candidates.length);
      lf.executableCount = Number((res && res.executable_count) || 0);
      lf.confidenceCounts = (res && res.confidence_counts) || { high: 0, medium: 0, low: 0 };
      lf.elapsedMs = Number((res && res.elapsed_ms) || 0);
      lf.dim = "all";
      lf.selected = {};
      lf.visible = true;
      u.scanningAppId = "";
      renderUninstallApps();
      renderUninstallLeftovers();
      var panel = $("uninstall-leftover-panel");
      panel.classList.remove("hidden");
      if (panel.scrollIntoView) panel.scrollIntoView({ behavior: "smooth", block: "start" });
      showToast("已完成「" + lf.displayName + "」的只读残留扫描，共发现 " + lf.total + " 项候选", 2800);
    }).catch(function (err) {
      u.scanningAppId = "";
      renderUninstallApps();
      showToast("残留扫描失败：" + err.message, 4600);
    });
  }

  function closeLeftoverPanel() {
    state.uninstall.leftover.visible = false;
    state.uninstall.leftover.selected = {};
    $("uninstall-leftover-panel").classList.add("hidden");
    renderUninstallApps();
  }

  function filteredLeftoverCandidates() {
    var lf = state.uninstall.leftover;
    var dim = lf.dim || "all";
    return lf.candidates.filter(function (c) {
      return dim === "all" || uninstallDimOf(c.kind) === dim;
    });
  }

  function renderUninstallLeftovers() {
    var lf = state.uninstall.leftover;
    if (!lf.visible) return;
    $("uninstall-leftover-panel").classList.remove("hidden");
    $("leftover-title").textContent = "深度残留扫描：" + (lf.displayName || "-");
    var metaText = "安装目录：" + (lf.installLocation || "（注册表未记录安装目录）") + " · 只读扫描耗时 " + Number(lf.elapsedMs || 0) + " ms";
    $("leftover-meta").textContent = metaText;
    var cc = lf.confidenceCounts || { high: 0, medium: 0, low: 0 };
    $("leftover-conf-summary").textContent =
      "共 " + lf.total + " 项候选（高置信度 " + Number(cc.high || 0) + " · 中置信度 " + Number(cc.medium || 0) +
      " · 低置信度 " + Number(cc.low || 0) + "）· 可自动执行 " + lf.executableCount + " 项 · 默认全部不勾选";
    var dimBtns = document.querySelectorAll("#leftover-dim-tabs .seg-btn");
    for (var i = 0; i < dimBtns.length; i++) {
      dimBtns[i].classList.toggle("active", dimBtns[i].getAttribute("data-dim") === (lf.dim || "all"));
    }
    var box = $("leftover-candidates");
    clear(box);
    var list = filteredLeftoverCandidates();
    if (!lf.candidates.length) {
      box.appendChild(emptyState("未在磁盘、注册表、开机自启或第三方计划任务中发现该软件的残留候选"));
    } else if (!list.length) {
      box.appendChild(emptyState("当前维度下没有残留候选，可切换上方维度筛选查看其他类型"));
    } else {
      list.forEach(function (c) {
        var can = uninstallCanSelect(c);
        var checked = can && !!lf.selected[c.id];
        var item = el("div", "leftover-item" + (checked ? " checked" : "") + (!can ? " unselectable" : ""));
        var cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = checked;
        cb.disabled = !can;
        cb.title = can ? "勾选后将进入清理计划预览（仍需二次确认）" : "该项低置信度或仅只读服务信息，不自动删除，请人工核对";
        cb.addEventListener("change", function () {
          if (!uninstallCanSelect(c)) { cb.checked = false; return; }
          if (cb.checked) lf.selected[c.id] = true;
          else delete lf.selected[c.id];
          item.classList.toggle("checked", cb.checked);
          updateLeftoverActionbar();
        });
        item.appendChild(cb);
        var main = el("div", "leftover-main");
        var badges = el("div", "leftover-badges");
        badges.appendChild(el("span", "tag badge-kind", uninstallKindLabel(c.kind)));
        var confCls = c.confidence === "high" ? "badge-high" : (c.confidence === "medium" ? "badge-medium" : "badge-low");
        badges.appendChild(el("span", "tag " + confCls, UNINSTALL_CONF_LABELS[c.confidence] || (c.confidence || "-")));
        if (c.requires_admin) {
          var adm = el("span", "tag badge-admin", "需管理员");
          adm.title = "该项位于 HKLM 或第三方计划任务，普通权限下若被拒绝会跳过并如实标记";
          badges.appendChild(adm);
        }
        if (!can) {
          badges.appendChild(el("span", "tag badge-manual", "仅人工核对（不自动删除）"));
        }
        main.appendChild(badges);
        var targetRow = el("div", "leftover-target-row");
        var targetText = el("span", "leftover-target", c.target || "-");
        targetRow.appendChild(targetText);
        targetRow.appendChild(makeSmallCopyBtn(c.target || "", "复制", "已复制目标路径"));
        if (c.kind === "disk_dir" || c.kind === "disk_file") {
          if (c.target) targetRow.appendChild(makeRevealBtn(c.target));
          if (c.estimated_bytes !== null && c.estimated_bytes !== undefined) {
            targetRow.appendChild(el("span", "leftover-size", "约 " + fmtBytes(c.estimated_bytes)));
          }
        }
        main.appendChild(targetRow);
        if (c.detail) main.appendChild(el("div", "leftover-detail", c.detail));
        if (c.reason) main.appendChild(el("div", "leftover-reason", "原因：" + c.reason));
        item.appendChild(main);
        box.appendChild(item);
      });
    }
    updateLeftoverActionbar();
  }

  function updateLeftoverActionbar() {
    var lf = state.uninstall.leftover;
    var n = 0;
    var disk = 0;
    var reg = 0;
    var task = 0;
    var bytes = 0;
    var ids = Object.keys(lf.selected || {});
    for (var i = 0; i < lf.candidates.length; i++) {
      var c = lf.candidates[i];
      if (!lf.selected[c.id] || !uninstallCanSelect(c)) continue;
      n++;
      var dim = uninstallDimOf(c.kind);
      if (dim === "disk") {
        disk++;
        bytes += Number(c.estimated_bytes || 0);
      } else if (dim === "startup" || dim === "registry") {
        reg++;
      } else if (dim === "task") {
        task++;
      }
    }
    // 清理已不存在或不可选的残留勾选
    for (var k = 0; k < ids.length; k++) {
      var found = false;
      for (var j = 0; j < lf.candidates.length; j++) {
        if (lf.candidates[j].id === ids[k] && uninstallCanSelect(lf.candidates[j])) { found = true; break; }
      }
      if (!found) delete lf.selected[ids[k]];
    }
    $("leftover-stats").textContent =
      "已选 " + n + " 项 · 磁盘 " + disk + " 项（预计隔离 " + fmtBytes(bytes) + "）· 注册表 " + reg + " 项 · 计划任务 " + task + " 项";
    $("btn-leftover-preview").disabled = n === 0 || state.uninstall.modal.running;
  }

  function selectAllHighConfidenceLeftovers() {
    var lf = state.uninstall.leftover;
    lf.selected = {};
    for (var i = 0; i < lf.candidates.length; i++) {
      var c = lf.candidates[i];
      if (c.confidence === "high" && c.executable === true && c.kind !== "service_info") lf.selected[c.id] = true;
    }
    renderUninstallLeftovers();
    if (!Object.keys(lf.selected).length) showToast("当前没有可自动执行的高置信度候选", 2200);
  }

  function clearLeftoverSelection() {
    state.uninstall.leftover.selected = {};
    renderUninstallLeftovers();
  }

  function openLeftoverPlan() {
    var lf = state.uninstall.leftover;
    var ids = [];
    for (var i = 0; i < lf.candidates.length; i++) {
      var c = lf.candidates[i];
      if (lf.selected[c.id] && uninstallCanSelect(c)) ids.push(c.id);
    }
    if (!ids.length) { showToast("请先勾选至少 1 项可自动执行的残留候选", 2200); return; }
    var modal = state.uninstall.modal;
    modal.plan = null;
    modal.running = false;
    $("uninstall-modal").classList.remove("hidden");
    $("uninstall-modal-loading").classList.remove("hidden");
    $("uninstall-plan-view").classList.add("hidden");
    $("uninstall-progress-view").classList.add("hidden");
    $("uninstall-result-view").classList.add("hidden");
    $("uninstall-modal-foot").classList.remove("hidden");
    $("btn-uninstall-cancel-step").classList.remove("hidden");
    $("btn-uninstall-cancel-step").disabled = false;
    $("btn-uninstall-confirm").classList.remove("hidden");
    $("btn-uninstall-confirm").disabled = true;
    $("btn-uninstall-done").classList.add("hidden");
    $("btn-uninstall-goto-quarantine").classList.add("hidden");
    $("btn-uninstall-modal-close").disabled = false;
    $("uninstall-modal-error").classList.add("hidden");
    stopUninstallStopwatch();
    stopUninstallPolling();
    $("uninstall-plan-summary").textContent = "";
    $("uninstall-plan-extra").textContent = "";
    $("uninstall-admin-hint").classList.add("hidden");
    clear($("uninstall-plan-quarantine-list"));
    clear($("uninstall-plan-registry-list"));
    clear($("uninstall-plan-task-list"));
    clear($("uninstall-rejected-list"));
    $("uninstall-rejected-wrap").classList.add("hidden");
    api("/api/uninstall/plan", { method: "POST", body: { app_id: lf.appId, candidate_ids: ids } }).then(function (plan) {
      renderUninstallPlanPreview(plan);
    }).catch(function (err) {
      modal.plan = null;
      $("uninstall-modal-loading").classList.add("hidden");
      $("uninstall-plan-view").classList.remove("hidden");
      $("uninstall-plan-summary").textContent = "生成残留清理计划失败";
      $("btn-uninstall-confirm").disabled = true;
      showUninstallModalError("生成残留清理计划失败：" + err.message);
    });
  }

  function showUninstallModalError(msg) {
    var box = $("uninstall-modal-error");
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  function renderUninstallPlanItem(container, item) {
    var box = el("div", "cleanup-plan-item");
    var head = el("div", "cleanup-plan-item-head");
    head.appendChild(el("span", "tag badge-kind", uninstallKindLabel(item.kind)));
    var confCls = item.confidence === "high" ? "badge-high" : (item.confidence === "medium" ? "badge-medium" : "badge-low");
    if (item.confidence) head.appendChild(el("span", "tag " + confCls, UNINSTALL_CONF_LABELS[item.confidence] || item.confidence));
    if (item.requires_admin) head.appendChild(el("span", "tag badge-admin", "需管理员"));
    if (item.estimated_bytes !== undefined && item.estimated_bytes !== null && Number(item.estimated_bytes) > 0) {
      head.appendChild(el("span", "cleanup-size", fmtBytes(item.estimated_bytes)));
    }
    box.appendChild(head);
    box.appendChild(el("div", "cleanup-plan-item-path", item.target || ""));
    if (item.value_name) box.appendChild(el("div", "cleanup-plan-item-reason", "值名：" + item.value_name + (item.value_data ? " → " + item.value_data : "")));
    if (item.detail) box.appendChild(el("div", "cleanup-plan-item-reason", item.detail));
    container.appendChild(box);
  }

  function renderPlanListOrEmpty(container, arr, renderer) {
    clear(container);
    if (!arr.length) {
      container.appendChild(el("div", "cleanup-empty", "（无）"));
      return;
    }
    arr.forEach(function (it) { renderer(container, it); });
  }

  function renderUninstallPlanPreview(plan) {
    state.uninstall.modal.plan = plan;
    var items = (plan && plan.items) || [];
    var rejected = (plan && plan.rejected) || [];
    $("uninstall-plan-summary").textContent =
      "计划 " + (plan.plan_id || "-") + " · 可执行 " + items.length + " 项 · 被安全铁闸拦截 " + rejected.length + " 项";
    var qItems = items.filter(function (it) { return it.kind === "disk_dir" || it.kind === "disk_file"; });
    var rItems = items.filter(function (it) { return it.kind === "reg_key" || it.kind === "uninstall_reg_key" || it.kind === "reg_run_value"; });
    var tItems = items.filter(function (it) { return it.kind === "scheduled_task"; });
    $("uninstall-plan-extra").textContent =
      "磁盘隔离 " + qItems.length + " 项（预计隔离 " + fmtBytes(plan.total_estimated_bytes || 0) + "）· 注册表 " + rItems.length +
      " 项（将导出 .reg 备份）· 计划任务 " + tItems.length + " 项（将导出 XML 备份）";
    $("uninstall-admin-hint").classList.toggle("hidden", plan.requires_admin !== true);
    renderPlanListOrEmpty($("uninstall-plan-quarantine-list"), qItems, renderUninstallPlanItem);
    renderPlanListOrEmpty($("uninstall-plan-registry-list"), rItems, renderUninstallPlanItem);
    renderPlanListOrEmpty($("uninstall-plan-task-list"), tItems, renderUninstallPlanItem);
    var rejWrap = $("uninstall-rejected-wrap");
    clear($("uninstall-rejected-list"));
    if (rejected.length) {
      rejWrap.classList.remove("hidden");
      rejWrap.open = true;
      $("uninstall-rejected-summary").textContent = "被安全铁闸拦截的条目（" + rejected.length + " 项，未包含在可执行计划内）";
      rejected.forEach(function (r) {
        var box = el("div", "cleanup-plan-item");
        box.appendChild(el("div", "cleanup-plan-item-path", r.target || ""));
        box.appendChild(el("div", "cleanup-plan-item-reason", "拦截原因：" + (r.reason || "未说明")));
        $("uninstall-rejected-list").appendChild(box);
      });
    } else {
      rejWrap.classList.add("hidden");
    }
    $("uninstall-modal-error").classList.add("hidden");
    $("uninstall-modal-loading").classList.add("hidden");
    $("uninstall-progress-view").classList.add("hidden");
    $("uninstall-result-view").classList.add("hidden");
    $("uninstall-plan-view").classList.remove("hidden");
    $("uninstall-modal-foot").classList.remove("hidden");
    $("btn-uninstall-cancel-step").classList.remove("hidden");
    $("btn-uninstall-cancel-step").disabled = false;
    $("btn-uninstall-confirm").classList.remove("hidden");
    $("btn-uninstall-confirm").disabled = items.length === 0;
    $("btn-uninstall-done").classList.add("hidden");
    $("btn-uninstall-goto-quarantine").classList.add("hidden");
    $("btn-uninstall-modal-close").disabled = false;
  }

  function closeUninstallModal() {
    if (state.uninstall.modal.running) return;
    stopUninstallPolling();
    stopUninstallStopwatch();
    $("uninstall-modal").classList.add("hidden");
    $("btn-uninstall-modal-close").disabled = false;
  }

  function confirmUninstallExecution() {
    var modal = state.uninstall.modal;
    var plan = modal.plan;
    if (!plan || modal.running) return;
    if (!(plan.items || []).length) { showUninstallModalError("计划中没有可执行项"); return; }
    $("btn-uninstall-confirm").disabled = true;
    $("uninstall-modal-error").classList.add("hidden");
    api("/api/uninstall/execute", {
      method: "POST",
      body: { plan_id: plan.plan_id, approval_token: plan.approval_token }
    }).then(function () {
      modal.running = true;
      $("uninstall-plan-view").classList.add("hidden");
      $("uninstall-progress-view").classList.remove("hidden");
      $("uninstall-result-view").classList.add("hidden");
      $("uninstall-modal-foot").classList.add("hidden");
      $("btn-uninstall-modal-close").disabled = true;
      $("btn-uninstall-abort").disabled = false;
      $("btn-uninstall-abort").textContent = "取消执行";
      $("uninstall-progress-text").textContent = "正在执行深度清理…";
      $("uninstall-progress-current").textContent = "正在启动残留清理任务…";
      var fill = $("uninstall-progress-fill");
      fill.style.width = "0%";
      fill.classList.add("flowing");
      $("uninstall-progress-detail").textContent = "";
      startUninstallStopwatch();
      startUninstallPolling();
    }).catch(function (err) {
      showUninstallModalError("执行请求被拒绝：" + err.message);
      $("btn-uninstall-confirm").disabled = false;
    });
  }

  function stopUninstallPolling() {
    var modal = state.uninstall.modal;
    if (modal.pollTimer !== null) {
      clearInterval(modal.pollTimer);
      modal.pollTimer = null;
    }
  }

  function stopUninstallStopwatch() {
    var modal = state.uninstall.modal;
    if (modal.stopwatchTimer !== null) {
      clearInterval(modal.stopwatchTimer);
      modal.stopwatchTimer = null;
    }
  }

  function renderUninstallStopwatch() {
    var node = $("uninstall-progress-stopwatch");
    if (node) node.textContent = "已耗时 " + fmtStopwatch(Date.now() - state.uninstall.modal.startedAt);
  }

  function startUninstallStopwatch() {
    var modal = state.uninstall.modal;
    stopUninstallStopwatch();
    modal.startedAt = Date.now();
    renderUninstallStopwatch();
    modal.stopwatchTimer = setInterval(renderUninstallStopwatch, 250);
  }

  function startUninstallPolling() {
    stopUninstallPolling();
    pollUninstallOnce();
    state.uninstall.modal.pollTimer = setInterval(pollUninstallOnce, 250);
  }

  function pollUninstallOnce() {
    var modal = state.uninstall.modal;
    api("/api/uninstall/status").then(function (s) {
      if (s && s.state === "running") {
        var total = Number(s.total || 0);
        var done = Number(s.done || 0);
        var pct = total > 0 ? Math.min(100, Math.max(0, done / total * 100)) : 0;
        var fill = $("uninstall-progress-fill");
        fill.style.width = pct.toFixed(1) + "%";
        fill.classList.toggle("flowing", done < total);
        $("uninstall-progress-text").textContent = "正在执行深度清理… " + done + " / " + total + " 项";
        var cur = String(s.current_target || "");
        $("uninstall-progress-current").textContent = cur ? ("正在处理：" + cur) : (total > 0 ? ("正在准备第 " + Math.min(done + 1, total) + " 项…") : "正在准备清理任务…");
        $("uninstall-progress-detail").textContent = "目标 " + total + " 项 · 已完成 " + done + " 项" + (cur ? " · 当前目标：" + cur : "");
        return;
      }
      stopUninstallPolling();
      stopUninstallStopwatch();
      modal.running = false;
      $("uninstall-progress-fill").classList.remove("flowing");
      $("btn-uninstall-modal-close").disabled = false;
      if (s && s.state === "completed") {
        $("uninstall-progress-view").classList.add("hidden");
        renderUninstallResult(s.report || {});
        return;
      }
      if (s && s.state === "failed") {
        modal.running = false;
        $("uninstall-progress-view").classList.add("hidden");
        $("uninstall-plan-view").classList.remove("hidden");
        $("uninstall-modal-foot").classList.remove("hidden");
        $("btn-uninstall-cancel-step").classList.remove("hidden");
        $("btn-uninstall-cancel-step").disabled = false;
        $("btn-uninstall-confirm").disabled = true;
        $("btn-uninstall-done").classList.add("hidden");
        $("btn-uninstall-goto-quarantine").classList.add("hidden");
        showUninstallModalError("残留清理任务失败：" + (s.error || "未知错误"));
        return;
      }
      $("uninstall-progress-view").classList.add("hidden");
      $("uninstall-plan-view").classList.remove("hidden");
      $("uninstall-modal-foot").classList.remove("hidden");
      $("btn-uninstall-cancel-step").classList.remove("hidden");
      $("btn-uninstall-cancel-step").disabled = false;
      $("btn-uninstall-confirm").disabled = true;
      $("btn-uninstall-done").classList.add("hidden");
      $("btn-uninstall-goto-quarantine").classList.add("hidden");
      showUninstallModalError("残留清理任务已重置或未在运行");
    }).catch(function (err) {
      stopUninstallPolling();
      stopUninstallStopwatch();
      modal.running = false;
      $("uninstall-progress-fill").classList.remove("flowing");
      $("uninstall-progress-view").classList.add("hidden");
      $("uninstall-plan-view").classList.remove("hidden");
      $("uninstall-modal-foot").classList.remove("hidden");
      $("btn-uninstall-cancel-step").classList.remove("hidden");
      $("btn-uninstall-cancel-step").disabled = false;
      $("btn-uninstall-confirm").disabled = true;
      $("btn-uninstall-done").classList.add("hidden");
      $("btn-uninstall-goto-quarantine").classList.add("hidden");
      $("btn-uninstall-modal-close").disabled = false;
      showUninstallModalError("无法获取残留清理状态：" + err.message);
    });
  }

  function cancelUninstallExecution() {
    $("btn-uninstall-abort").disabled = true;
    $("btn-uninstall-abort").textContent = "正在取消…";
    $("uninstall-progress-text").textContent = "已发送取消请求，等待当前项结束后停止…";
    api("/api/uninstall/cancel", { method: "POST", body: {} }).then(function () {
      showToast("已发送取消请求，当前项结束后停止后续残留清理", 2600);
    }).catch(function (err) {
      $("btn-uninstall-abort").disabled = false;
      $("btn-uninstall-abort").textContent = "取消执行";
      showToast("取消残留清理失败：" + err.message, 3200);
    });
  }

  function uninstallResultLabel(status) {
    return UNINSTALL_RESULT_LABELS[status] || status || "-";
  }

  function renderUninstallResult(report) {
    var results = (report && report.results) || [];
    var w = Number(report.failed_count || 0) + Number(report.identity_changed_count || 0) + Number(report.cancelled_count || 0);
    $("uninstall-result-summary").textContent =
      "已隔离磁盘 " + Number(report.quarantined_count || 0) + " 项 · 已备份并清除注册表/任务 " + Number(report.deleted_count || 0) +
      " 项 · 需管理员跳过 " + Number(report.requires_admin_count || 0) + " 项 · 失败/跳过 " + w + " 项";
    var list = $("uninstall-result-list");
    clear(list);
    if (!results.length) {
      list.appendChild(el("div", "cleanup-empty", "（无逐项执行结果）"));
    }
    results.forEach(function (r) {
      var box = el("div", "cleanup-plan-item");
      var head = el("div", "cleanup-plan-item-head");
      var st = r.status || "";
      head.appendChild(el("span", "tag u-status-" + st, uninstallResultLabel(st)));
      head.appendChild(el("span", "tag badge-kind", uninstallKindLabel(r.kind)));
      if (r.value_name) head.appendChild(el("span", "tag", "值名: " + r.value_name));
      if (Number(r.moved_bytes || 0) > 0) head.appendChild(el("span", "cleanup-size", fmtBytes(r.moved_bytes)));
      box.appendChild(head);
      box.appendChild(el("div", "cleanup-plan-item-path", r.target || ""));
      if (r.backup_path) {
        var bRow = el("div", "u-backup-row");
        bRow.appendChild(el("span", "u-backup-path", "备份文件：" + r.backup_path));
        bRow.appendChild(makeSmallCopyBtn(r.backup_path, "复制", "已复制备份路径"));
        bRow.appendChild(makeRevealBtn(r.backup_path));
        box.appendChild(bRow);
      }
      if (r.quarantine_path) {
        var qRow = el("div", "u-backup-row");
        qRow.appendChild(el("span", "u-backup-path", "隔离位置：" + r.quarantine_path));
        qRow.appendChild(makeSmallCopyBtn(r.quarantine_path, "复制", "已复制隔离路径"));
        qRow.appendChild(makeRevealBtn(r.quarantine_path));
        box.appendChild(qRow);
      }
      if (r.error) box.appendChild(el("div", "cleanup-plan-item-reason", "说明：" + r.error));
      list.appendChild(box);
    });
    $("uninstall-progress-view").classList.add("hidden");
    $("uninstall-plan-view").classList.add("hidden");
    $("uninstall-result-view").classList.remove("hidden");
    $("uninstall-modal-foot").classList.remove("hidden");
    $("btn-uninstall-cancel-step").classList.add("hidden");
    $("btn-uninstall-confirm").classList.add("hidden");
    $("btn-uninstall-done").classList.remove("hidden");
    $("btn-uninstall-done").disabled = false;
    $("btn-uninstall-goto-quarantine").classList.remove("hidden");
  }

  function startupSourceLabel(it) {
    if (!it) return "-";
    if (it.source === "startup_folder" || it.path) return "启动文件夹";
    var key = String(it.key_path || "").toLowerCase();
    var hive = String(it.hive || "").toUpperCase();
    var runOnce = key.indexOf("runonce") >= 0;
    if (key.indexOf("wow6432node") >= 0) return runOnce ? "WOW6432 RunOnce" : "WOW6432 Run";
    if (hive === "HKCU") return runOnce ? "HKCU RunOnce" : "HKCU Run";
    if (hive === "HKLM") return runOnce ? "HKLM RunOnce" : "HKLM Run";
    return (hive || "Run") + (runOnce ? " RunOnce" : " Run");
  }

  function loadStartupItems(force) {
    var su = state.uninstall.startup;
    if (su.loading) return;
    if (su.loaded && !force) { renderStartupItems(); return; }
    su.loading = true;
    $("btn-startup-refresh").disabled = true;
    api("/api/uninstall/startup").then(function (res) {
      su.items = (res && res.items) || [];
      su.loaded = true;
      su.loading = false;
      $("btn-startup-refresh").disabled = false;
      renderStartupItems();
    }).catch(function (err) {
      su.loading = false;
      $("btn-startup-refresh").disabled = false;
      showToast("加载全局开机自启项失败：" + err.message, 4200);
    });
  }

  function renderStartupItems() {
    var su = state.uninstall.startup;
    setNavBadgeCount("startup-count-badge", su.items.length);
    var wrap = $("uninstall-startup-list");
    clear(wrap);
    if (!su.loaded) return;
    var q = (su.q || "").trim().toLowerCase();
    var list = su.items.filter(function (it) {
      if (!q) return true;
      var f = [it.name || "", it.command || "", it.path || "", it.key_path || ""];
      for (var i = 0; i < f.length; i++) if (String(f[i]).toLowerCase().indexOf(q) >= 0) return true;
      return false;
    });
    if (!list.length) {
      wrap.appendChild(emptyState(su.items.length ? "没有匹配当前搜索条件的开机自启项" : "未发现开机自启项（已只读检查 HKCU/HKLM Run、RunOnce、WOW6432 与启动文件夹）"));
      return;
    }
    var tbl = makeTable([
      { label: "来源" },
      { label: "自启名称" },
      { label: "命令行 / 目标路径" }
    ]);
    list.forEach(function (it) {
      var tr = document.createElement("tr");
      var srcTd = document.createElement("td");
      var sb = el("span", "tag startup-source-badge", startupSourceLabel(it));
      if (it.key_path) sb.title = it.key_path;
      srcTd.appendChild(sb);
      if (it.requires_admin) {
        srcTd.appendChild(el("span", "tag badge-admin", "需管理员"));
      }
      tr.appendChild(srcTd);
      tr.appendChild(td(it.name || "-"));
      var cmdTd = document.createElement("td");
      var row = el("div", "startup-cmd-cell");
      row.appendChild(el("span", "startup-cmd-text", it.command || "-"));
      row.appendChild(makeSmallCopyBtn(it.command || "", "复制", "已复制命令行"));
      cmdTd.appendChild(row);
      tr.appendChild(cmdTd);
      tbl.tbody.appendChild(tr);
    });
    wrap.appendChild(tbl.table);
  }

  // ---------------------------------------------------------------------------
  // Event bindings & init
  // ---------------------------------------------------------------------------
  function bindEvents() {
    var tabs = document.querySelectorAll(".tab-btn");
    for (var i = 0; i < tabs.length; i++) {
      (function (btn) {
        btn.addEventListener("click", function () { setView(btn.getAttribute("data-view")); });
      })(tabs[i]);
    }

    $("btn-theme").addEventListener("click", function () {
      var cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
      var next = cur === "dark" ? "light" : "dark";
      try { localStorage.setItem("ark-storage-theme", next); } catch (e) { /* ignore */ }
      applyTheme(next);
      if (state.view === "treemap") drawTreemapCanvas();
      if (state.view === "trends") { drawSmartChart(); drawHistoryChart(); }
    });

    $("report-select").addEventListener("change", function () {
      var sel = this;
      var name = sel.value;
      if (!name || name === "__live__") return;
      var prev = sel.getAttribute("data-current") || "";
      api("/api/report/load", { method: "POST", body: { filename: name } }).then(function () {
        showToast("已加载报告：" + name, 2200);
        return refreshAll();
      }).catch(function (err) {
        showToast("加载报告失败：" + err.message, 4200);
        sel.value = prev;
      });
    });

    $("btn-new-scan").addEventListener("click", openScanModal);

    // Milestone F: rules manager, user-rule modal, low-space threshold, cleanup hide-done
    $("btn-rules-manager").addEventListener("click", openRulesManager);
    $("btn-rules-manager-close").addEventListener("click", closeRulesManager);
    $("btn-rules-manager-close2").addEventListener("click", closeRulesManager);
    $("rules-manager-modal").addEventListener("click", function (e) {
      if (e.target === $("rules-manager-modal")) closeRulesManager();
    });
    $("btn-user-rule-close").addEventListener("click", closeUserRuleModal);
    $("btn-user-rule-cancel").addEventListener("click", closeUserRuleModal);
    $("btn-user-rule-save").addEventListener("click", saveUserRule);
    $("user-rule-mode-classify").addEventListener("change", updateUserRuleModalMode);
    $("user-rule-mode-protect").addEventListener("change", updateUserRuleModalMode);
    $("user-rule-modal").addEventListener("click", function (e) {
      if (e.target === $("user-rule-modal")) closeUserRuleModal();
    });
    $("low-space-pct").addEventListener("input", saveLowSpaceCfg);
    $("low-space-gb").addEventListener("input", saveLowSpaceCfg);
    $("cleanup-hide-done").addEventListener("change", function () {
      state.cleanup.hideDone = !!this.checked;
      renderCleanup();
    });
    $("btn-nolive-scan").addEventListener("click", openScanModal);
    $("btn-scan-close").addEventListener("click", closeScanModal);
    $("btn-scan-cancel").addEventListener("click", closeScanModal);
    $("btn-scan-start").addEventListener("click", startScanFromModal);
    $("scan-modal").addEventListener("click", function (e) {
      if (e.target === $("scan-modal")) closeScanModal();
    });

    $("btn-cancel-scan").addEventListener("click", cancelScan);

    $("btn-exit").addEventListener("click", function () {
      if (!window.confirm("确定要退出 ARK-Storage 桌面端本地服务吗？退出后请直接关闭窗口。")) return;
      stopScanPolling();
      api("/api/shutdown", { method: "POST", body: {} }).then(function () {
        $("exit-overlay").classList.remove("hidden");
      }).catch(function (err) {
        showToast("退出失败：" + err.message, 3500);
      });
    });

    // Dashboard / cleanup jump filters
    $("cleanup-risk").addEventListener("change", function () { state.cleanup.risk = this.value; renderCleanup(); });
    $("cleanup-search").addEventListener("input", function () { state.cleanup.q = this.value; renderCleanup(); });
    $("btn-verify-paths").addEventListener("click", verifyCurrentList);
    $("btn-select-low").addEventListener("click", selectAllLowRisk);
    $("btn-clear-select").addEventListener("click", clearSelection);
    $("btn-export").addEventListener("click", exportCleanupPlan);
    $("btn-cleanup-preview").addEventListener("click", openCleanupPreview);
    $("chk-confirm-irreversible").addEventListener("change", updateCleanupConfirmState);
    $("btn-cleanup-confirm").addEventListener("click", confirmCleanupExecution);
    $("btn-cleanup-cancel-step").addEventListener("click", closeCleanupModal);
    $("btn-cleanup-close").addEventListener("click", closeCleanupModal);
    $("btn-cleanup-done").addEventListener("click", closeCleanupModal);
    $("btn-cleanup-abort").addEventListener("click", cancelCleanupExecution);
    $("btn-goto-quarantine").addEventListener("click", function () {
      state.cleanup.running = false;
      $("cleanup-modal").classList.add("hidden");
      setView("quarantine");
    });

    // Deep uninstall controls
    var utabs = document.querySelectorAll("#view-uninstall .subtab");
    for (var ui = 0; ui < utabs.length; ui++) {
      (function (btn) {
        btn.addEventListener("click", function () { switchUninstallTab(btn.getAttribute("data-utab")); });
      })(utabs[ui]);
    }
    $("uninstall-search").addEventListener("input", function () { state.uninstall.q = this.value; renderUninstallApps(); });
    $("uninstall-hide-protected").addEventListener("change", function () { state.uninstall.hideProtected = this.checked; renderUninstallApps(); });
    $("uninstall-sort").addEventListener("change", function () { state.uninstall.sort = this.value; renderUninstallApps(); });
    $("btn-uninstall-refresh").addEventListener("click", function () { loadUninstallApps(true); });
    $("btn-startup-refresh").addEventListener("click", function () { loadStartupItems(true); });
    $("startup-search").addEventListener("input", function () { state.uninstall.startup.q = this.value; renderStartupItems(); });
    var dimBtns = document.querySelectorAll("#leftover-dim-tabs .seg-btn");
    for (var di = 0; di < dimBtns.length; di++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          state.uninstall.leftover.dim = btn.getAttribute("data-dim") || "all";
          renderUninstallLeftovers();
        });
      })(dimBtns[di]);
    }
    $("btn-leftover-select-high").addEventListener("click", selectAllHighConfidenceLeftovers);
    $("btn-leftover-clear").addEventListener("click", clearLeftoverSelection);
    $("btn-leftover-close").addEventListener("click", closeLeftoverPanel);
    $("btn-leftover-rescan").addEventListener("click", function () {
      var lf = state.uninstall.leftover;
      var app = null;
      for (var i = 0; i < state.uninstall.apps.length; i++) {
        if (state.uninstall.apps[i].app_id === lf.appId) { app = state.uninstall.apps[i]; break; }
      }
      if (!app) { showToast("找不到当前残留面板对应的软件，请刷新列表后重新选择", 2600); return; }
      runLeftoverScan(app);
    });
    $("btn-leftover-preview").addEventListener("click", openLeftoverPlan);
    $("btn-uninstall-confirm").addEventListener("click", confirmUninstallExecution);
    $("btn-uninstall-cancel-step").addEventListener("click", closeUninstallModal);
    $("btn-uninstall-modal-close").addEventListener("click", closeUninstallModal);
    $("btn-uninstall-abort").addEventListener("click", cancelUninstallExecution);
    $("btn-uninstall-done").addEventListener("click", function () {
      state.uninstall.modal.running = false;
      $("uninstall-modal").classList.add("hidden");
      state.uninstall.leftover.visible = false;
      state.uninstall.leftover.selected = {};
      $("uninstall-leftover-panel").classList.add("hidden");
      loadUninstallApps(true);
      showToast("已关闭结果并刷新已安装软件列表", 2400);
    });
    $("btn-uninstall-goto-quarantine").addEventListener("click", function () {
      state.uninstall.modal.running = false;
      $("uninstall-modal").classList.add("hidden");
      setView("quarantine");
    });
    $("uninstall-modal").addEventListener("click", function (e) {
      if (e.target === $("uninstall-modal")) closeUninstallModal();
    });

    // Trends & disk health controls
    $("btn-smart-probe").addEventListener("click", runSmartProbeFromUi);
    $("btn-smart-schedule-toggle").addEventListener("click", toggleSmartScheduleFromUi);
    $("smart-chart-disk").addEventListener("change", function () {
      state.trends.smartDiskKey = this.value;
      drawSmartChart();
    });
    $("smart-chart-metric-write").addEventListener("click", function () {
      state.trends.smartMetric = "write";
      $("smart-chart-metric-write").classList.add("active");
      $("smart-chart-metric-temp").classList.remove("active");
      drawSmartChart();
    });
    $("smart-chart-metric-temp").addEventListener("click", function () {
      state.trends.smartMetric = "temp";
      $("smart-chart-metric-write").classList.remove("active");
      $("smart-chart-metric-temp").classList.add("active");
      drawSmartChart();
    });
    $("btn-snapshot-save").addEventListener("click", saveSnapshotFromCurrentReport);
    $("btn-diff-run").addEventListener("click", function () { runHistoryDiff(false); });
    $("diff-from-select").addEventListener("change", function () { state.trends.diffFrom = this.value; });
    $("diff-to-select").addEventListener("change", function () { state.trends.diffTo = this.value; });
    $("diff-mode-assets").addEventListener("click", function () {
      state.trends.diffMode = "assets";
      $("diff-mode-assets").classList.add("active");
      $("diff-mode-dirs").classList.remove("active");
      renderDiffLists();
    });
    $("diff-mode-dirs").addEventListener("click", function () {
      state.trends.diffMode = "dirs";
      $("diff-mode-assets").classList.remove("active");
      $("diff-mode-dirs").classList.add("active");
      renderDiffLists();
    });

    $("btn-confirm-ok").addEventListener("click", confirmModalOk);
    $("btn-confirm-cancel").addEventListener("click", closeConfirmModal);
    $("btn-confirm-close").addEventListener("click", closeConfirmModal);
    $("confirm-modal").addEventListener("click", function (e) {
      if (e.target === $("confirm-modal")) closeConfirmModal();
    });

    // Treemap controls
    $("tm-mode-assets").addEventListener("click", function () { state.treemap.mode = "assets"; state.treemap.hoverKey = null; renderTreemap(); });
    $("tm-mode-tree").addEventListener("click", function () { state.treemap.mode = "tree"; state.treemap.hoverKey = null; renderTreemap(); });
    $("tm-color-type").addEventListener("click", function () { state.treemap.color = "type"; renderTreemap(); });
    $("tm-color-risk").addEventListener("click", function () { state.treemap.color = "risk"; renderTreemap(); });
    $("tm-show-unaccounted").addEventListener("change", function () { state.treemap.showUnaccounted = this.checked; renderTreemap(); });
    $("tm-root-select").addEventListener("change", function () {
      var tm = state.treemap;
      tm.tree.rootIdx = Number(this.value) || 0;
      tm.tree.nodeIdx = 0;
      tm.tree.loadedRoot = null;
      tm.tree.current = null;
      tm.tree.children = [];
      tm.tree.breadcrumbs = [];
      tm.hoverKey = null;
      renderTreemap();
    });

    var canvas = $("treemap-canvas");
    canvas.addEventListener("mousemove", function (e) {
      var hit = rectAt(canvas, e.clientX, e.clientY);
      var key = hit ? hit.item.key : null;
      if (key !== state.treemap.hoverKey) {
        state.treemap.hoverKey = key;
        drawTreemapCanvas();
      }
      if (hit) showTreemapTooltip(hit.item, e.clientX, e.clientY);
      else hideTreemapTooltip();
    });
    canvas.addEventListener("mouseleave", function () {
      state.treemap.hoverKey = null;
      hideTreemapTooltip();
      drawTreemapCanvas();
    });
    canvas.addEventListener("click", function (e) {
      var hit = rectAt(canvas, e.clientX, e.clientY);
      if (hit) handleBlockClick(hit.item);
    });

    // Rankings controls
    var subtabs = document.querySelectorAll(".subtab");
    for (var k = 0; k < subtabs.length; k++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          state.rankings.tab = btn.getAttribute("data-rank");
          renderRankings();
        });
      })(subtabs[k]);
    }
    $("rank-search").addEventListener("input", function () { state.rankings.q = this.value; renderRankings(); });
    $("rank-type").addEventListener("change", function () { state.rankings.type = this.value; renderRankings(); });
    $("rank-risk").addEventListener("change", function () { state.rankings.risk = this.value; renderRankings(); });

    if (window.ResizeObserver) {
      var ro = new ResizeObserver(function () {
        if (state.view === "treemap" && !$("tm-canvas-wrap").classList.contains("hidden")) drawTreemapCanvas();
        if (state.view === "trends") { drawSmartChart(); drawHistoryChart(); }
      });
      ro.observe($("tm-canvas-wrap"));
      ro.observe($("smart-chart-wrap"));
      ro.observe($("history-chart-wrap"));
    }
    window.addEventListener("resize", function () {
      if (state.view === "treemap" && !$("tm-canvas-wrap").classList.contains("hidden")) drawTreemapCanvas();
      if (state.view === "trends") { drawSmartChart(); drawHistoryChart(); }
    });
  }

  function init() {
    initTheme();
    loadLowSpaceCfg();
    initRankControls();
    bindEvents();
    refreshAll().then(function () {
      // Resume progress display if a scan is already running in the backend (e.g. page refreshed mid-scan).
      api("/api/scan/status").then(function (s) {
        if (s && s.state === "running") beginScanPolling();
      }).catch(function () { /* ignore */ });
      loadQuarantineBadgeOnly();
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();