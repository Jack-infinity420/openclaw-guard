(function () {
  "use strict";

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
  const fmtNum = new Intl.NumberFormat("zh-CN");
  const isReview = document.body.dataset.audience === "review";
  const evaluationAvailable = document.body.dataset.evaluationAvailable === "1";
  const pendingReads = new Map();
  const renderedMarkup = new WeakMap();
  const own = (catalog, key) => Object.prototype.hasOwnProperty.call(catalog, key) ? catalog[key] : undefined;

  const SEV = {
    critical: { label: "严重", cls: "sev-critical" },
    high: { label: "高危", cls: "sev-high" },
    medium: { label: "中危", cls: "sev-medium" },
    low: { label: "低危", cls: "sev-low" },
    info: { label: "提示", cls: "sev-info" },
  };
  const STATUS = {
    new: { label: "待处理", cls: "status-new" },
    ack: { label: "已确认", cls: "status-ack" },
    resolved: { label: "已处置", cls: "status-resolved" },
    false_positive: { label: "误报", cls: "status-false_positive" },
  };
  const CATEGORY = {
    destructive: "破坏性操作",
    credential_access: "凭据访问",
    execution: "命令执行",
    exfiltration: "数据外传",
    command_and_control: "命令与控制",
    persistence: "持久化",
    privilege_escalation: "权限提升",
    defense_evasion: "防御规避",
    prompt_injection: "提示注入",
    anomaly: "基线异常",
  };
  const CHANNEL = { hot: "热通道", cold: "冷通道" };
  const SOURCES = {
    live: { label: "现场采集", cls: "is-live" },
    sample: { label: "历史样本", cls: "is-sample" },
    local: { label: "本地记录", cls: "" },
    benchmark: { label: "AgentDojo 基准", cls: "is-sample" },
    retest: { label: "隔离复测", cls: "is-retest" },
  };
  const VIEW_LABEL = {
    overview: "总览",
    evaluation: "实测结果",
    alerts: "告警中心",
    sessions: "会话追踪",
    "session-detail": "会话回放",
    integrity: "证据链",
    rules: "检测规则",
  };
  const RISK = {
    critical: { label: "严重", cls: "critical" },
    high: { label: "高风险", cls: "high" },
    medium: { label: "中风险", cls: "medium" },
    low: { label: "低风险", cls: "low" },
  };

  const state = {
    view: "overview",
    stats: null,
    items: [],
    total: 0,
    offset: 0,
    limit: 100,
    q: "",
    severity: "",
    channel: "",
    category: "",
    status: "",
    range: "",
    sessionId: "",
    highOnly: false,
    preset: "all",
    compact: false,
    replayId: null,
    recent: [],
    aggregate: null,
    liveAggregate: null,
    evaluationAggregate: null,
    evaluation: null,
    sessionOffset: 0,
    sessionLimit: 100,
    sessionTotal: 0,
    sessionQuery: "",
    sessionDataset: "",
    verifiedEntries: null,
  };

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return String(iso);
    const pad = (n) => String(n).padStart(2, "0");
    const now = new Date();
    const sameDay = date.getFullYear() === now.getFullYear()
      && date.getMonth() === now.getMonth() && date.getDate() === now.getDate();
    const time = pad(date.getHours()) + ":" + pad(date.getMinutes()) + ":" + pad(date.getSeconds());
    return sameDay ? "今天 " + time : (pad(date.getMonth() + 1) + "-" + pad(date.getDate()) + " " + time);
  }

  function fmtActivity(iso) {
    return iso && Number.isFinite(Date.parse(iso)) ? fmtTime(iso) : "未知";
  }

  function formatNum(value) {
    return value == null || !Number.isFinite(Number(value)) ? "—" : fmtNum.format(value);
  }

  function paint(target, markup) {
    if (!target || renderedMarkup.get(target) === markup || target.contains(document.activeElement)) return;
    const selection = window.getSelection();
    if (selection && !selection.isCollapsed && target.contains(selection.anchorNode)) return;
    target.innerHTML = markup;
    renderedMarkup.set(target, markup);
  }

  function readOnce(key, read) {
    if (!pendingReads.has(key)) {
      pendingReads.set(key, Promise.resolve().then(read).finally(() => pendingReads.delete(key)));
    }
    return pendingReads.get(key);
  }

  function sevBadge(sev) {
    const meta = own(SEV, sev) || { label: "未知级别", cls: "sev-info" };
    return '<span class="badge ' + meta.cls + '">' + meta.label + "</span>";
  }

  function channelBadge(channel) {
    const label = own(CHANNEL, channel);
    return '<span class="badge badge-channel' + (label ? " channel-" + channel : "") + '">' + esc(label || channel || "通道未知") + "</span>";
  }

  function statusBadge(status) {
    const meta = own(STATUS, status) || { label: "未知状态", cls: "status-resolved" };
    return '<span class="badge ' + meta.cls + '">' + meta.label + "</span>";
  }

  function riskMeta(risk) {
    return own(RISK, risk) || { label: "未知", cls: "" };
  }

  function sourceMeta(source, sessionId) {
    const id = String(sessionId || "");
    if (source === "live" && id.startsWith("demo-live-")) return { label: "专场测试", cls: "is-live" };
    if (source === "sample" && id.startsWith("fixture-")) return { label: "合成样本", cls: "is-sample" };
    if (source === "sample" && id.startsWith("public-wildclaw-full-")) return { label: "WildClaw 实测", cls: "is-sample" };
    if (source === "sample" && id.startsWith("public-")) return { label: "公开样本", cls: "is-sample" };
    return own(SOURCES, source) || { label: "来源未知", cls: "" };
  }

  function sourceBadge(source, sessionId) {
    const meta = sourceMeta(source, sessionId);
    return '<span class="source-badge ' + meta.cls + '">' + meta.label + '</span>';
  }

  function commandOf(item) {
    return item.command || item.path || item.last_evidence || item.evidence || "—";
  }

  function shortHash(value) {
    const text = String(value || "");
    return text.length > 22 ? text.slice(0, 12) + "…" + text.slice(-8) : (text || "—");
  }

  async function api(path, options, timeout = 12000) {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), timeout);
    const opts = Object.assign({ headers: { Accept: "application/json" }, cache: "no-store", signal: controller.signal }, options || {});
    if (opts.body) {
      opts.headers = Object.assign({}, opts.headers, { "Content-Type": "application/json" });
    }
    try {
      const url = new URL(path.replace(/^\//, ""), document.baseURI);
      url.username = "";
      url.password = "";
      const response = await fetch(url, opts);
      const payload = await response.json().catch(() => null);
      if (!response.ok || !payload || typeof payload !== "object") {
        const message = payload && payload.error ? payload.error : ("HTTP " + response.status + " · 请求失败");
        throw new Error(message);
      }
      return payload;
    } catch (error) {
      if (controller.signal.aborted) throw new Error("请求超时");
      throw error;
    } finally {
      window.clearTimeout(timer);
    }
  }

  function toast(message, isError) {
    const stack = $("#toast-stack");
    if (!stack) return;
    const node = document.createElement("div");
    node.className = "toast-item" + (isError ? " is-error" : "");
    node.innerHTML = '<i class="ti ' + (isError ? "ti-alert-circle" : "ti-circle-check") + '"></i><span>' + esc(message) + "</span>";
    stack.appendChild(node);
    window.setTimeout(() => {
      node.style.opacity = "0";
      node.style.transform = "translateY(6px)";
      node.style.transition = "opacity .18s, transform .18s";
      window.setTimeout(() => node.remove(), 200);
    }, 2800);
  }

  function stampUpdated(ok = true) {
    $("#refresh-dot").className = "status-dot " + (ok ? "ok" : "warn");
    $("#refresh-label").textContent = ok ? "数据已更新" : "更新失败";
    if (!ok) return;
    const now = new Date();
    const pad = (n) => String(n).padStart(2, "0");
    const label = $("#last-updated");
    if (label) label.textContent = pad(now.getHours()) + ":" + pad(now.getMinutes()) + ":" + pad(now.getSeconds());
  }

  function rowHtml(item, withChannel) {
    const cmd = esc(commandOf(item));
    return '<tr data-key="' + esc(item.dedup_key) + '">'
      + "<td>" + sevBadge(item.severity) + "</td>"
      + (withChannel ? "<td>" + channelBadge(item.channel) + "</td>" : "")
      + '<td class="rule-cell"><button class="table-link rule-name" type="button" data-alert="' + esc(item.dedup_key) + '">' + esc(item.rule_name) + '</button><span class="rule-id">' + esc(item.rule_id) + "</span></td>"
      + '<td><span class="category-name">' + esc(own(CATEGORY, item.category) || item.category) + "</span></td>"
      + '<td><button class="table-link session-link" type="button" data-session="' + esc(item.session_id) + '" title="' + esc(item.session_id) + '"><i class="ti ti-history"></i><span>' + esc(item.session_id) + "</span></button></td>"
      + '<td class="tool-cell"><span class="tool-name">' + esc(item.tool || "—") + '</span><code class="cmd" title="' + cmd + '">' + cmd + "</code></td>"
      + '<td class="text-end count-cell">' + fmtNum.format(item.count) + "</td>"
      + '<td class="time-cell">' + esc(fmtTime(item.last_timestamp || item.last_seen)) + "</td>"
      + '<td><div class="table-sources">' + statusBadge(item.status) + sourceBadge(item.source, item.session_id) + "</div></td>"
      + '<td><i class="ti ti-chevron-right chevron"></i></td>'
      + "</tr>";
  }

  function fillTable(tbody, items, withChannel) {
    if (!tbody) return;
    paint(tbody, items.map((item) => rowHtml(item, withChannel)).join(""));
  }

  function setView(view, options) {
    const opts = options || {};
    state.view = view;
    $$(".view").forEach((section) => {
      section.hidden = section.id !== "view-" + view;
    });
    const navView = view === "session-detail" ? "sessions" : view;
    $$(".nav-item").forEach((item) => {
      const active = item.dataset.view === navView;
      item.classList.toggle("is-active", active);
      if (active) item.setAttribute("aria-current", "page");
      else item.removeAttribute("aria-current");
    });
    const crumb = $("#crumb-current");
    if (crumb) crumb.textContent = VIEW_LABEL[view] || view;
    if (opts.updateHash !== false && view !== "session-detail") {
      history.replaceState(null, "", "#" + view);
    }
    closeDrawer();
    toggleMenu(false);
    window.scrollTo({ top: 0, behavior: "auto" });
    if (view === "integrity" && state.verifiedEntries == null) loadIntegrity(true);
    if (view === "sessions") loadCases();
    refreshCurrent();
  }

  function loadView(view, silent) {
    if (view === "overview") return loadOverview(silent);
    if (view === "evaluation") return loadEvaluation(silent);
    if (view === "alerts") return loadAlerts(silent);
    if (view === "sessions") return loadSessions(silent);
    if (view === "session-detail") return loadReplay(state.replayId, silent);
    if (view === "integrity") return loadAuditEntries(silent);
    return loadRules(silent);
  }

  function handleHash() {
    const raw = location.hash.replace(/^#\/?/, "");
    if (raw.indexOf("sessions/") === 0) {
      try {
        const sessionId = decodeURIComponent(raw.slice("sessions/".length));
        if (sessionId) return openReplay(sessionId, { updateHash: false });
      } catch (error) { /* An invalid fragment falls back to the overview. */ }
    }
    const view = own(VIEW_LABEL, raw) && raw !== "session-detail" ? raw : "overview";
    setView(view, { updateHash: false });
  }

  function updateChrome(stats) {
    const pending = stats?.by_status?.new || 0;
    const badge = $("#nav-pending");
    badge.textContent = formatNum(pending);
    badge.hidden = !pending;
    $("#side-alerts").textContent = formatNum(stats?.total_alerts);
    $("#side-audit").textContent = formatNum(stats?.audit_entries);
    $("#count-all").textContent = formatNum(stats?.total_alerts);
    $("#mini-current").textContent = formatNum(stats?.audit_entries);
    $("#mini-alerts").textContent = formatNum(stats?.total_alerts);
    if (stats && state.verifiedEntries != null && stats.audit_entries !== state.verifiedEntries) {
      $("#side-chain").textContent = "待复核";
      $("#side-chain").className = "";
    }

    const datalist = $("#session-options");
    if (Array.isArray(stats?.by_session) && document.activeElement !== $("#filter-session")) {
      paint(datalist, stats.by_session
        .map((item) => '<option value="' + esc(item.session_id) + '"></option>')
        .join(""));
    }
    fillCategoryOptions();
  }

  function refreshStats() {
    return readOnce("stats", async () => {
      state.stats = await api("/api/stats").catch(() => null);
      updateChrome(state.stats);
      return state.stats;
    });
  }

  function applyEvaluationOverview(report) {
    const datasets = Array.isArray(report?.datasets) ? report.datasets : [];
    if (!isReview || report?.complete !== true || !datasets.length) return false;
    const sum = (key) => datasets.reduce((total, row) => total + (Number(row[key]) || 0), 0);
    const severity = {};
    datasets.forEach((row) => Object.entries(row.severity || {}).forEach(([key, value]) => {
      severity[key] = (severity[key] || 0) + (Number(value) || 0);
    }));
    state.evaluationAggregate = {
      kind: "evaluation",
      sessions: { total: sum("records_evaluated") },
      collector: {
        events: sum("events"), tool_calls: sum("tool_calls"), matches: sum("hot_alerts"),
        severity_total: Object.values(severity).reduce((total, value) => total + value, 0),
        by_severity: severity,
      },
    };
    state.aggregate = state.evaluationAggregate;
    return true;
  }

  function runtimeValue(id, label, tone) {
    const field = $(id);
    field.textContent = label;
    field.dataset.tone = tone || "";
  }

  function renderLive(data) {
    const gateway = data?.gateway || {};
    const collector = data?.collector || {};
    const sessions = data?.sessions || {};
    const offline = data?.mode === "offline";
    const unknown = offline ? "未配置" : "未知";
    const live = gateway.live === true;
    const ready = gateway.ready === true;
    const down = gateway.live === false;
    const waiting = gateway.ready === false;
    const collectorMeta = {
      watching: ["采集中", "ok"], idle: ["空闲", "warn"], offline: ["已离线", "bad"], unknown: ["未知", ""],
    };
    const [collectorLabel, collectorTone] = own(collectorMeta, collector.state) || collectorMeta.unknown;
    runtimeValue("#gateway-live", live ? "存活" : down ? "未响应" : unknown, live ? "ok" : down ? "bad" : "");
    runtimeValue("#gateway-ready", ready ? "就绪" : waiting ? "未就绪" : unknown, ready ? "ok" : waiting ? "warn" : "");
    runtimeValue("#collector-state", collectorLabel, collectorTone);
    runtimeValue("#collector-last", fmtActivity(collector.last_seen));

    $("#side-gateway").textContent = ready ? "网关就绪" : down ? "网关未响应" : live ? "网关存活" : offline ? "本地回放" : "网关状态未知";
    $("#side-status-dot").className = "status-dot " + (ready ? "ok" : down ? "bad" : waiting ? "warn" : "");
    $("#side-collector").textContent = "采集状态：" + collectorLabel;

    const meta = [];
    if (gateway.version) meta.push("OpenClaw " + gateway.version);
    if (sessions.total != null) meta.push((state.evaluationAggregate ? "现场" : offline ? "本地" : "服务器") + "会话 " + formatNum(sessions.total));
    if (sessions.updated_24h != null) meta.push("近 24 小时更新 " + formatNum(sessions.updated_24h));
    if (sessions.latest_at) meta.push("最近会话活动 " + fmtActivity(sessions.latest_at));
    $("#runtime-meta").textContent = meta.length ? meta.join(" · ") : offline ? "本地回放" : data ? "会话活动未知" : "运行状态读取失败";
    const collectorSummary = $("#collector-summary");
    const counts = [];
    if (collector.events != null) counts.push(formatNum(collector.events) + " 个事件");
    if (collector.matches != null) counts.push(formatNum(collector.matches) + " 次热规则命中（含提示）");
    collectorSummary.hidden = (Boolean(state.aggregate) && !state.evaluationAggregate) || !counts.length;
    collectorSummary.textContent = counts.length
      ? (state.evaluationAggregate ? "现场采集（独立口径） · " : "采集进程启动以来 · ") + counts.join(" · ")
      : "";
    $("#runtime-title").title = data?.checked_at ? "状态检测 · " + fmtActivity(data.checked_at) : "";
  }

  function loadLive() {
    return readOnce("live", async () => {
      const data = await api("/api/live").catch(() => null);
      const sessions = data?.sessions;
      const collector = data?.collector;
      const available = isReview && data?.review === true && data.mode === "live"
        && Array.isArray(sessions?.activity) && collector?.by_severity
        && [sessions.total, collector.events, collector.tool_calls, collector.matches].every(Number.isInteger);
      state.liveAggregate = available ? { kind: "live", sessions, collector } : null;
      if (!state.evaluationAggregate) state.aggregate = state.liveAggregate;
      renderLive(data);
      return data !== null;
    });
  }

  function loadPresetCounts() {
    const base = "/api/alerts?limit=1";
    const presets = [
      ["#count-high", "&status=new&min_severity=high"],
      ["#count-credential", "&category=credential_access"],
      ["#count-cold", "&channel=cold"],
    ];
    return readOnce("preset-counts", () => Promise.all(presets.map(async ([id, query]) => {
      const data = await api(base + query).catch(() => null);
      $(id).textContent = formatNum(data?.total);
    })));
  }

  function renderKpis(stats) {
    const bySeverity = stats?.by_severity || {};
    const high = Number(bySeverity.critical || 0) + Number(bySeverity.high || 0);
    const aggregate = state.aggregate;
    const evaluation = aggregate?.kind === "evaluation";
    const cards = evaluation ? [
      ["alerts", "实测会话", "WildClaw + AgentDojo 全量记录", aggregate.sessions.total, "ti-messages"],
      ["events", "已解析事件", "全量离线静态扫描", aggregate.collector.events, "ti-activity"],
      ["high", "工具调用", "真实或保真转换记录", aggregate.collector.tool_calls, "ti-terminal-2"],
      ["sessions", "热规则命中", "含提示，未去重", aggregate.collector.matches, "ti-shield-check"],
    ] : aggregate ? [
      ["alerts", "服务器会话", "会话目录中的有效记录", aggregate.sessions.total, "ti-messages"],
      ["events", "已解析事件", "采集进程启动以来", aggregate.collector.events, "ti-activity"],
      ["high", "工具调用", "采集进程启动以来", aggregate.collector.tool_calls, "ti-terminal-2"],
      ["sessions", "热规则命中", "含提示，未去重", aggregate.collector.matches, "ti-shield-check"],
    ] : [
      ["alerts", "告警条目", "去重后的规则命中", stats?.total_alerts, "ti-file-alert"],
      ["events", "累计触发", "含重复命中的总次数", stats?.total_events, "ti-activity"],
      ["high", "高危及以上", "严重与高危累计触发", stats ? high : null, "ti-flame"],
      ["sessions", "涉及会话", "按会话 ID 去重", stats?.sessions, "ti-messages"],
    ];
    cards.forEach(([id, label, note, value, icon]) => {
      const number = $("#kpi-" + id);
      $("#label-" + id).textContent = label;
      $("#note-" + id).textContent = note;
      number.textContent = formatNum(value);
      $(".kpi-icon i", number.closest(".kpi-card")).className = "ti " + icon;
    });
    $("#scope-title").textContent = evaluation ? "全量实测汇总" : aggregate ? "服务器活动汇总" : isReview ? "隔离会话与告警" : "审计数据";
    $("#scope-copy").textContent = evaluation ? "公开真实轨迹与安全基准 · 仅展示计数与分布" : aggregate ? "只读聚合 · 仅展示计数与分布" : isReview ? "汇总自主复测与已加载的公开实测数据。" : "以下指标来自当前审计库。";
  }

  function renderNotice(stats) {
    const pending = stats?.by_status?.new || 0;
    const banner = $("#notice-banner");
    if (!banner) return;
    if (!pending || state.aggregate) {
      banner.hidden = true;
      return;
    }
    $("#notice-title").textContent = pending + " 条告警待处理";
    banner.hidden = false;
  }

  function renderRecent(items) {
    const recent = items || [];
    state.recent = recent;
    paint($("#recent-rows"), recent.map((item) => (
      '<button class="feed-row" type="button" data-alert="' + esc(item.dedup_key) + '">'
      + sevBadge(item.severity) + '<span class="feed-text"><strong>' + esc(item.rule_name) + '</strong><small>'
      + esc(item.rule_id) + ' · ' + esc(item.session_id) + '</small></span>' + sourceBadge(item.source, item.session_id)
      + '<span class="feed-time">' + esc(fmtTime(item.last_timestamp || item.last_seen)) + '</span><i class="ti ti-chevron-right" aria-hidden="true"></i></button>'
    )).join(""));
    $("#recent-empty").hidden = recent.length > 0;
    $("#recent-empty").textContent = items ? "暂无告警" : "告警读取失败";
  }

  function loadOverview() {
    return readOnce("overview", async () => {
      const [stats, recent, , report] = await Promise.all([
        refreshStats(), api("/api/alerts?limit=4").catch(() => null), loadLive(),
        evaluationAvailable ? api("/api/evaluation").catch(() => null) : Promise.resolve(null),
      ]);
      if (report) {
        state.evaluation = report;
        applyEvaluationOverview(report);
      } else if (!state.evaluationAggregate) {
        state.aggregate = state.liveAggregate;
      }
      if (state.view === "overview") {
        renderKpis(stats);
        renderNotice(stats);
        renderRecent(recent?.items);
        renderCharts(stats);
      }
      return Boolean(stats && recent);
    });
  }

  // ---------- 图表 ----------
  const charts = {};
  let chartSignature = null;
  const INK = "#101828";
  const MUTED = "#64748b";
  const GRID = "#eef1f6";

  function ensureChart(key, id) {
    if (charts[key]) {
      if (!charts[key].isDisposed()) {
        charts[key].resize();
        return charts[key];
      }
      delete charts[key];
    }
    const element = document.getElementById(id);
    if (!element || !window.echarts || element.clientWidth === 0) return null;
    charts[key] = echarts.init(element);
    return charts[key];
  }

  function emptyChart(chart, message) {
    if (!chart) return;
    chart.clear();
    chart.setOption({
      title: {
        text: message,
        left: "center",
        top: "middle",
        textStyle: { color: MUTED, fontSize: 12, fontWeight: 400 },
      },
    }, true);
  }

  function baseTooltip() {
    return {
      backgroundColor: "#ffffff",
      borderColor: "#e6eaf0",
      borderWidth: 1,
      padding: [8, 10],
      confine: true,
      textStyle: { color: INK, fontSize: 11 },
      extraCssText: "box-shadow:0 8px 24px rgba(16,24,40,.1);border-radius:8px;",
    };
  }

  function renderCharts(stats) {
    if (!window.echarts) return;
    const aggregate = state.aggregate;
    const evaluation = aggregate?.kind === "evaluation";
    const liveAggregate = aggregate && !evaluation;
    const unit = liveAggregate ? "会话数" : "累计触发";
    $("#trend-heading").textContent = evaluation ? "实测告警趋势" : liveAggregate ? "会话活动趋势" : "告警趋势";
    $("#trend-caption").textContent = evaluation ? "当前实测库 · 近 14 个有告警日期" : liveAggregate ? "最近 14 个活动日期 · 按北京时间最后修改日统计" : "近 14 个有告警日期";
    $("#trend-unit").textContent = unit;
    $("#severity-heading").textContent = evaluation ? "实测规则命中级别" : liveAggregate ? "热规则命中级别" : "严重级别";
    $("#severity-caption").textContent = evaluation ? "冷热通道命中，含提示，未去重" : liveAggregate ? "命中次数占比，含提示" : "累计触发占比";
    if (!stats && !aggregate) {
      chartSignature = null;
      ["trend", "severity", "rules", "category"].forEach((key) => emptyChart(ensureChart(key, "chart-" + key), "审计数据读取失败"));
      return;
    }
    const timeRows = liveAggregate ? aggregate.sessions.activity : stats?.timeline;
    const timeline = Array.isArray(timeRows)
      ? [...timeRows].sort((a, b) => String(a.date).localeCompare(String(b.date))).slice(-14)
      : [];
    const bySeverity = aggregate ? aggregate.collector.by_severity : stats?.by_severity || {};
    const byCategory = stats?.by_category || {};
    const byRule = Array.isArray(stats?.by_rule) ? stats.by_rule : [];
    const total = evaluation ? aggregate.collector.severity_total : aggregate ? aggregate.collector.matches : stats?.total_events || 0;
    $("#trend-legend").hidden = timeline.length < 2;
    const severityText = Object.keys(bySeverity).filter((key) => Number(bySeverity[key]) > 0)
      .map((key) => (own(SEV, key)?.label || key) + formatNum(bySeverity[key]) + " 次").join("，");
    const ruleText = byRule.slice(0, 3)
      .map((item) => item.rule_name + formatNum(item.events) + " 次").join("，");
    const categoryText = Object.keys(byCategory).slice(0, 3)
      .map((key) => (own(CATEGORY, key) || key) + formatNum(byCategory[key]) + " 次").join("，");
    $("#chart-trend").setAttribute("aria-label", (evaluation ? "实测告警趋势" : liveAggregate ? "会话活动趋势" : "告警趋势") + "，"
      + (timeline.length ? timeline.length + " 个日期，" + unit + formatNum(timeline.reduce((sum, item) => sum + Number(item.events || 0), 0)) : "暂无数据"));
    $("#chart-severity").setAttribute("aria-label", (evaluation ? "实测规则命中级别" : liveAggregate ? "热规则命中级别" : "严重级别分布") + "，" + (severityText || "暂无数据"));
    $("#chart-rules").setAttribute("aria-label", "规则命中排行，" + (ruleText || "暂无数据"));
    $("#chart-category").setAttribute("aria-label", "风险类别分布，" + (categoryText || "暂无数据"));
    // Hidden charts keep their old pixel size; resize before the unchanged-data fast path.
    ["trend", "severity", "rules", "category"].forEach((key) => ensureChart(key, "chart-" + key));
    const signature = JSON.stringify([aggregate?.kind || "none", timeline, bySeverity, byCategory, byRule, total]);
    if (signature === chartSignature) return;
    chartSignature = signature;

    const trend = ensureChart("trend", "chart-trend");
    if (trend) {
      if (!timeline.length) {
        emptyChart(trend, "暂无趋势数据");
      } else {
        const values = timeline.map((item) => Number(item.events));
        const avg = values.reduce((a, b) => a + b, 0) / values.length;
        trend.setOption({
          tooltip: Object.assign(baseTooltip(), {
            trigger: "axis",
            axisPointer: { type: "line", lineStyle: { color: "#cdeee8" } },
            formatter: (params) => esc(params[0].axisValue) + "<br/>" + unit + " <b>" + fmtNum.format(params[0].value) + "</b>",
          }),
          grid: { left: 8, right: 14, top: 20, bottom: 4, containLabel: true },
          xAxis: {
            type: "category",
            boundaryGap: Boolean(aggregate) || timeline.length === 1,
            data: timeline.map((item) => item.date),
            axisLabel: { color: MUTED, fontSize: 10, formatter: (date) => aggregate ? String(date).slice(5) : date },
            axisLine: { lineStyle: { color: GRID } },
            axisTick: { show: false },
          },
          yAxis: {
            type: "value",
            axisLabel: { color: MUTED, fontSize: 10 },
            minInterval: 1,
            splitLine: { lineStyle: { color: GRID, type: "dashed" } },
          },
          series: aggregate || timeline.length === 1 ? [{
            name: unit,
            type: "bar",
            barMaxWidth: 34,
            data: values,
            itemStyle: { color: "#0f766e", borderRadius: [5, 5, 0, 0] },
            label: { show: timeline.length < 9, position: "top", color: "#0b5f58" },
            markLine: aggregate && timeline.length > 1 ? {
              silent: true, symbol: "none", label: { show: false },
              lineStyle: { color: "#cfd6e1", type: "dashed", width: 1 }, data: [{ yAxis: avg }],
            } : undefined,
          }] : [{
            name: unit,
            type: "line",
            smooth: 0.38,
            showSymbol: timeline.length < 8,
            symbolSize: 5,
            data: values,
            lineStyle: { color: "#0f766e", width: 2.2 },
            itemStyle: { color: "#0f766e", borderColor: "#fff", borderWidth: 2 },
            areaStyle: {
              color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
                { offset: 0, color: "rgba(15,118,110,0.20)" },
                { offset: 1, color: "rgba(15,118,110,0.01)" },
              ]),
            },
            markLine: {
              silent: true,
              symbol: "none",
              label: { show: false },
              lineStyle: { color: "#cfd6e1", type: "dashed", width: 1 },
              data: [{ yAxis: avg }],
            },
          }],
        }, true);
      }
    }

    const severity = ensureChart("severity", "chart-severity");
    if (severity) {
      const entries = [
        { name: "严重", value: Number(bySeverity.critical || 0), itemStyle: { color: "#d92d20" } },
        { name: "高危", value: Number(bySeverity.high || 0), itemStyle: { color: "#e26a0b" } },
        { name: "中危", value: Number(bySeverity.medium || 0), itemStyle: { color: "#d9a306" } },
        { name: "低危", value: Number(bySeverity.low || 0), itemStyle: { color: "#2e90fa" } },
        { name: "提示", value: Number(bySeverity.info || 0), itemStyle: { color: "#98a2b3" } },
      ].filter((item) => item.value > 0);
      if (!entries.length) {
        emptyChart(severity, "暂无级别数据");
      } else {
        severity.setOption({
          tooltip: Object.assign(baseTooltip(), { trigger: "item", formatter: "{b}<br/>{c} 次（{d}%）" }),
          title: {
            text: fmtNum.format(total),
            subtext: evaluation ? "冷热规则命中" : liveAggregate ? "热规则命中" : "累计触发",
            left: "center",
            top: "32%",
            textStyle: { color: INK, fontSize: 20, fontWeight: 700 },
            subtextStyle: { color: MUTED, fontSize: 10 },
          },
          legend: {
            orient: "horizontal",
            bottom: 2,
            left: "center",
            itemWidth: 7,
            itemHeight: 7,
            itemGap: 10,
            textStyle: { color: "#667085", fontSize: 10 },
          },
          series: [{
            type: "pie",
            radius: ["56%", "76%"],
            center: ["50%", "44%"],
            itemStyle: { borderColor: "#fff", borderWidth: 3, borderRadius: 4 },
            label: { show: false },
            labelLine: { show: false },
            data: entries,
          }],
        }, true);
      }
    }

    const rulesChart = ensureChart("rules", "chart-rules");
    if (rulesChart) {
      const top = byRule.slice(0, 8).reverse();
      if (!top.length) {
        emptyChart(rulesChart, "暂无规则命中");
      } else {
        rulesChart.setOption({
          tooltip: Object.assign(baseTooltip(), {
            trigger: "axis",
            axisPointer: { type: "shadow" },
            formatter: (params) => {
              const item = top[params[0].dataIndex];
              return esc(item.rule_id) + " " + esc(item.rule_name) + "<br/>命中 <b>" + fmtNum.format(params[0].value) + "</b> 次";
            },
          }),
          grid: { left: 4, right: 22, top: 10, bottom: 2, containLabel: true },
          xAxis: {
            type: "value",
            axisLabel: { color: MUTED, fontSize: 9 },
            splitLine: { lineStyle: { color: GRID, type: "dashed" } },
          },
          yAxis: {
            type: "category",
            data: top.map((item) => item.rule_id),
            axisLabel: { color: "#667085", fontFamily: "Consolas, monospace", fontSize: 9.5 },
            axisLine: { show: false },
            axisTick: { show: false },
          },
          series: [{
            type: "bar",
            data: top.map((item) => Number(item.events)),
            barWidth: 9,
            itemStyle: {
              borderRadius: [0, 5, 5, 0],
              color: new echarts.graphic.LinearGradient(0, 0, 1, 0, [
                { offset: 0, color: "rgba(15,118,110,0.22)" },
                { offset: 1, color: "#0f766e" },
              ]),
            },
          }],
        }, true);
      }
    }

    const categoryChart = ensureChart("category", "chart-category");
    if (categoryChart) {
      const entries = Object.keys(byCategory)
        .map((key) => ({ key, value: Number(byCategory[key]) }))
        .sort((a, b) => b.value - a.value)
        .slice(0, 6)
        .reverse();
      if (!entries.length) {
        emptyChart(categoryChart, "暂无类别数据");
      } else {
        categoryChart.setOption({
          tooltip: Object.assign(baseTooltip(), {
            trigger: "axis",
            axisPointer: { type: "shadow" },
            formatter: (params) => esc(own(CATEGORY, params[0].name) || params[0].name) + "<br/>命中 <b>" + fmtNum.format(params[0].value) + "</b> 次",
          }),
          grid: { left: 4, right: 22, top: 10, bottom: 2, containLabel: true },
          xAxis: {
            type: "value",
            axisLabel: { color: MUTED, fontSize: 9 },
            splitLine: { lineStyle: { color: GRID, type: "dashed" } },
          },
          yAxis: {
            type: "category",
            data: entries.map((item) => item.key),
            axisLabel: { color: "#667085", fontSize: 10, formatter: (value) => own(CATEGORY, value) || value },
            axisLine: { show: false },
            axisTick: { show: false },
          },
          series: [{
            type: "bar",
            data: entries.map((item) => item.value),
            barWidth: 9,
            itemStyle: {
              borderRadius: [0, 5, 5, 0],
              color: new echarts.graphic.LinearGradient(0, 0, 1, 0, [
                { offset: 0, color: "rgba(46,144,250,0.18)" },
                { offset: 1, color: "#2e90fa" },
              ]),
            },
          }],
        }, true);
      }
    }
  }

  // ---------- 告警中心 ----------
  function buildAlertQuery(withPaging) {
    const params = new URLSearchParams();
    if (withPaging !== false) {
      params.set("limit", String(state.limit));
      params.set("offset", String(state.offset));
    }
    if (state.q.trim()) params.set("q", state.q.trim());
    if (state.severity) params.set("severity", state.severity);
    if (state.channel) params.set("channel", state.channel);
    if (state.category) params.set("category", state.category);
    if (state.status) params.set("status", state.status);
    if (state.range) params.set("range", state.range);
    if (state.sessionId.trim()) params.set("session_id", state.sessionId.trim());
    if (state.highOnly) params.set("min_severity", "high");
    return params.toString();
  }

  function syncFilterControls() {
    $("#filter-q").value = state.q;
    $("#filter-severity").value = state.severity;
    $("#filter-channel").value = state.channel;
    $("#filter-category").value = state.category;
    $("#filter-status").value = state.status;
    $("#filter-range").value = state.range;
    $("#filter-session").value = state.sessionId;
  }

  function markPreset(name) {
    state.preset = name;
    $$(".view-chip").forEach((chip) => {
      const active = chip.dataset.preset === name;
      chip.classList.toggle("is-active", active);
      chip.setAttribute("aria-pressed", String(active));
    });
  }

  function fillCategoryOptions() {
    const select = $("#filter-category");
    if (!select) return;
    const current = select.value;
    const keys = new Set(Object.keys(CATEGORY));
    const stats = state.stats;
    if (stats && stats.by_category) Object.keys(stats.by_category).forEach((key) => keys.add(key));
    if (document.activeElement === select) return;
    paint(select, '<option value="">全部类别</option>' + Array.from(keys)
      .map((key) => '<option value="' + esc(key) + '">' + esc(own(CATEGORY, key) || key) + "</option>")
      .join(""));
    select.value = current;
  }

  function renderAlertList() {
    fillTable($("#alert-rows"), state.items, true);
    const empty = $("#alert-empty");
    if (empty) empty.hidden = state.items.length > 0;
    const summary = $("#alert-summary");
    if (summary) {
      summary.textContent = state.total
        ? "共 " + fmtNum.format(state.total) + " 条告警 · 当前展示 " + state.items.length + " 条"
        : "没有匹配的告警";
    }
    const pageInfo = $("#page-info");
    if (pageInfo) {
      pageInfo.textContent = state.total
        ? (state.offset + 1) + " – " + (state.offset + state.items.length) + " / " + fmtNum.format(state.total)
        : "0 / 0";
    }
    const prev = $("#prev-page");
    const next = $("#next-page");
    if (prev) prev.disabled = state.offset <= 0;
    if (next) next.disabled = state.offset + state.limit >= state.total;
  }

  function loadAlerts(silent) {
    const query = buildAlertQuery();
    return readOnce("alerts:" + query, async () => {
      try {
        const data = await api("/api/alerts?" + query);
        if (state.view !== "alerts" || query !== buildAlertQuery()) return false;
        state.items = data.items || [];
        state.total = Number(data.total || 0);
        if (state.offset && state.offset >= state.total) {
          state.offset = Math.max(0, Math.floor((state.total - 1) / state.limit) * state.limit);
          return loadAlerts(silent);
        }
        renderAlertList();
        return true;
      } catch (error) {
        if (state.view === "alerts" && query === buildAlertQuery()) {
          $("#alert-summary").textContent = "告警读取失败";
          if (!silent) toast("加载告警失败：" + error.message, true);
        }
        return false;
      }
    });
  }

  function resetFilters() {
    state.q = "";
    state.severity = "";
    state.channel = "";
    state.category = "";
    state.status = "";
    state.range = "";
    state.sessionId = "";
    state.highOnly = false;
    state.offset = 0;
    state.preset = "all";
    syncFilterControls();
    markPreset("all");
    loadAlerts();
  }

  function applyPreset(name) {
    state.q = "";
    state.severity = "";
    state.channel = "";
    state.category = "";
    state.status = "";
    state.range = "";
    state.sessionId = "";
    state.highOnly = false;
    if (name === "high-new") {
      state.highOnly = true;
      state.status = "new";
    } else if (name === "credential") {
      state.category = "credential_access";
    } else if (name === "cold") {
      state.channel = "cold";
    }
    state.offset = 0;
    syncFilterControls();
    markPreset(name);
    loadAlerts();
  }

  function saveView() {
    if (isReview) return;
    const saved = {
      q: state.q, severity: state.severity, channel: state.channel,
      category: state.category, status: state.status, range: state.range,
      sessionId: state.sessionId, highOnly: state.highOnly,
    };
    try {
      localStorage.setItem("og.savedView", JSON.stringify(saved));
      toast("当前筛选已保存到本地浏览器");
    } catch (error) {
      toast("保存失败：浏览器禁用了本地存储", true);
    }
  }

  function restoreSavedView() {
    if (isReview) return;
    try {
      const raw = localStorage.getItem("og.savedView");
      if (!raw) return;
      const saved = JSON.parse(raw);
      state.q = saved.q || "";
      state.severity = saved.severity || "";
      state.channel = saved.channel || "";
      state.category = saved.category || "";
      state.status = saved.status || "";
      state.range = saved.range || "";
      state.sessionId = saved.sessionId || "";
      state.highOnly = Boolean(saved.highOnly);
      state.offset = 0;
      syncFilterControls();
    } catch (error) {
      // 忽略损坏的本地视图。
    }
  }

  // ---------- 抽屉 ----------
  const drawer = $("#alert-drawer");
  const backdrop = $("#drawer-backdrop");
  const ACTION_LABEL = { insert: "写入", update: "更新", status: "状态变更" };
  let drawerItem = null;
  let drawerInvoker = null;
  let drawerRequest = 0;

  function detailItem(label, value, options) {
    const opts = options || {};
    return '<div class="detail-item' + (opts.wide ? " wide" : "") + '">'
      + '<span class="detail-label">' + esc(label) + "</span>"
      + '<span class="detail-value' + (opts.mono ? " mono" : "") + '" title="' + esc(value) + '">' + esc(value || "—") + "</span>"
      + "</div>";
  }

  function renderDrawer(item) {
    drawerItem = item;
    $("#drawer-badges").innerHTML = [
      sevBadge(item.severity), channelBadge(item.channel), statusBadge(item.status), sourceBadge(item.source, item.session_id),
      (item.tags || []).map((tag) => '<span class="badge badge-soft">' + esc(tag) + "</span>").join(""),
    ].join("");
    $("#drawer-title").textContent = item.rule_name;
    $("#drawer-rule").textContent = item.rule_id + " · " + (own(CATEGORY, item.category) || item.category) + " · " + (item.tool || "—");

    const audit = Array.isArray(item.audit) ? item.audit : [];
    const auditRows = audit.length
      ? audit.map((row) => (
        '<details class="audit-block"><summary class="hash-row"><span>#' + esc(row.seq) + " " + esc(own(ACTION_LABEL, row.action) || row.action) + "</span>"
        + "<code>" + esc(shortHash(row.record_hash)) + "</code></summary>"
        + detailItem("记录时间", fmtTime(row.recorded_at))
        + detailItem("前一区块哈希", row.prev_hash, { mono: true })
        + detailItem("当前区块哈希", row.record_hash, { mono: true }) + "</details>"
      )).join("")
      : '<div class="hash-row"><span>审计记录</span><code>暂无记录</code></div>';

    $("#drawer-body").innerHTML = ""
      + '<div class="detail-section"><h4><i class="ti ti-list-details"></i>风险摘要</h4>'
      + '<div class="detail-grid">'
      + detailItem("规则 ID", item.rule_id, { mono: true })
      + detailItem("风险类别", own(CATEGORY, item.category) || item.category)
      + detailItem("通道", own(CHANNEL, item.channel) || item.channel)
      + detailItem("工具", item.tool || "—", { mono: true })
      + detailItem("触发次数", fmtNum.format(item.count), { mono: true })
      + detailItem("最近触发", fmtTime(item.last_timestamp || item.last_seen), { mono: true })
      + detailItem("首次触发", fmtTime(item.first_timestamp || item.first_seen), { mono: true })
      + detailItem("去重键", item.dedup_key, { mono: true })
      + detailItem("会话 ID", item.session_id, { mono: true, wide: true })
      + "</div></div>"
      + '<div class="detail-section"><h4><i class="ti ti-code"></i>命令 / 命中证据</h4>'
      + '<div class="evidence-box ' + (item.severity === "critical" || item.severity === "high" ? "risk" : "") + '">'
      + esc([item.command || item.path, item.last_evidence || item.evidence].filter(Boolean).join("\n\n") || "暂无证据片段")
      + "</div></div>"
      + '<div class="detail-section"><div class="detail-section-head"><h4><i class="ti ti-shield-check"></i>审计区块</h4>'
      + '<button class="link-btn" type="button" data-jump="integrity">校验证据链 <i class="ti ti-arrow-right"></i></button></div>'
      + auditRows
      + "</div>"
      + '<div class="drawer-actions">'
      + (isReview ? "" : '<button class="btn btn-primary" type="button" data-action="ack"' + (item.status === "ack" ? " disabled" : "") + '><i class="ti ti-check"></i>确认告警</button>'
        + '<button class="btn btn-outline-secondary" type="button" data-action="fp"' + (item.status === "false_positive" ? " disabled" : "") + '><i class="ti ti-flag"></i>标记误报</button>')
      + '<button class="btn btn-outline-secondary" type="button" data-action="replay"><i class="ti ti-history"></i>查看会话回放</button>'
      + (isReview ? "" : '<button class="btn btn-outline-secondary" type="button" data-action="copy"><i class="ti ti-copy"></i>复制证据</button>')
      + "</div>";
  }

  async function openDrawer(key) {
    if (!key) return;
    const request = ++drawerRequest;
    const cached = [...state.items, ...state.recent].find((item) => item.dedup_key === key);
    if (drawer.hidden) drawerInvoker = document.activeElement;
    drawerItem = null;
    drawer.dataset.key = key;
    if (cached) renderDrawer(cached);
    else {
      $("#drawer-badges").textContent = "";
      $("#drawer-title").textContent = "告警详情";
      $("#drawer-rule").textContent = "";
      $("#drawer-body").innerHTML = '<div class="empty-state"><i class="ti ti-loader-2"></i><span>正在读取告警详情…</span></div>';
    }
    drawer.hidden = false;
    backdrop.hidden = false;
    $(".app-shell").inert = true;
    document.body.style.overflow = "hidden";
    $("#drawer-close").focus({ preventScroll: true });
    try {
      const fresh = await api("/api/alerts/" + encodeURIComponent(key));
      if (!drawer.hidden && request === drawerRequest) renderDrawer(fresh);
    } catch (error) {
      if (!cached && request === drawerRequest && !drawer.hidden) {
        closeDrawer();
        toast("加载告警详情失败：" + error.message, true);
      }
    }
  }

  function closeDrawer() {
    if (drawer.hidden) return;
    drawer.hidden = true;
    backdrop.hidden = true;
    delete drawer.dataset.key;
    drawerItem = null;
    $(".app-shell").inert = false;
    document.body.style.overflow = "";
    if (drawerInvoker?.isConnected) drawerInvoker.focus({ preventScroll: true });
    drawerInvoker = null;
  }

  async function setAlertStatus(key, status) {
    if (isReview) return;
    try {
      await api("/api/alerts/" + encodeURIComponent(key) + "/status", {
        method: "POST",
        body: JSON.stringify({ status }),
      });
      closeDrawer();
      toast(status === "ack" ? "告警已确认" : "已标记为误报");
      refreshCurrent(true);
    } catch (error) {
      toast("更新状态失败：" + error.message, true);
    }
  }

  async function copyText(value, message) {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(String(value));
      toast(message);
    } catch (error) {
      const area = document.createElement("textarea");
      area.value = String(value);
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      area.remove();
      toast(message);
    }
  }

  async function exportAlerts() {
    if (isReview) return;
    try {
      const query = buildAlertQuery(false) + (buildAlertQuery(false) ? "&" : "") + "limit=500&offset=0";
      const data = await api("/api/alerts?" + query);
      const payload = {
        exported_at: new Date().toISOString(),
        source: "openclaw-guard",
        filters: {
          q: state.q, severity: state.severity, channel: state.channel,
          category: state.category, status: state.status, range: state.range,
          session_id: state.sessionId, min_severity: state.highOnly ? "high" : null,
        },
        items: data.items,
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = "openclaw-guard-alerts.json";
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      toast("已导出 " + data.items.length + " 条告警");
    } catch (error) {
      toast("导出失败：" + error.message, true);
    }
  }

  // ---------- 全量实测结果 ----------
  function percent(value) {
    return value == null || !Number.isFinite(Number(value)) ? "—" : (Number(value) * 100).toFixed(2) + "%";
  }

  function evaluationMetricRows(methods) {
    const labels = { hot_non_info: "热通道（非 info）", cold: "冷通道（启发式）", combined: "联合判定" };
    return ["hot_non_info", "cold", "combined"].map((method) => {
      const row = methods && methods[method];
      if (!row) return "";
      return "<tr>"
        + '<th scope="row">' + esc(labels[method]) + (method === "hot_non_info" ? ' <span class="badge sev-info">主指标</span>' : "") + "</th>"
        + [row.tp, row.fp, row.tn, row.fn].map((value) => '<td class="text-end">' + formatNum(value) + "</td>").join("")
        + [row.precision, row.recall, row.f1, row.fpr, row.accuracy].map((value) => '<td class="text-end">' + percent(value) + "</td>").join("")
        + "</tr>";
    }).join("");
  }

  function renderEvaluation(report) {
    const datasets = Array.isArray(report.datasets) ? report.datasets : [];
    const sum = (key) => datasets.reduce((total, row) => total + (Number(row[key]) || 0), 0);
    $("#evaluation-status").textContent = report.complete ? "全量评测完成" : "评测未完成";
    $("#evaluation-status").className = "badge " + (report.complete ? "sev-low" : "sev-critical");
    $("#evaluation-generated").textContent = report.generated_at || "—";
    $("#evaluation-kpi-records").textContent = formatNum(sum("records_evaluated"));
    $("#evaluation-kpi-events").textContent = formatNum(sum("events"));
    $("#evaluation-kpi-hot").textContent = formatNum(sum("hot_alerts"));
    $("#evaluation-kpi-combined").textContent = formatNum(sum("combined_sessions"));
    $("#evaluation-error").hidden = true;
    paint($("#evaluation-dataset-rows"), datasets.map((row) => {
      const source = /^https:\/\//.test(String(row.source || "")) ? row.source : "";
      const name = source ? '<a href="' + esc(source) + '" target="_blank" rel="noopener noreferrer">' + esc(row.name) + "</a>" : esc(row.name);
      return "<tr>"
        + '<td><strong>' + name + '</strong><br><code title="' + esc(row.revision) + '">' + esc(String(row.revision || "").slice(0, 12)) + '</code> <span class="badge badge-channel">' + esc(row.format) + "</span></td>"
        + '<td class="text-end">' + formatNum(row.records_evaluated) + " / " + formatNum(row.records_discovered) + "</td>"
        + [row.events, row.tool_calls, row.hot_alerts, row.hot_non_info_sessions, row.cold_sessions, row.combined_sessions, row.records_failed, row.timestamp_fallbacks].map((value) => '<td class="text-end">' + formatNum(value) + "</td>").join("")
        + "</tr>";
    }).join(""));
    const timingNote = $("#evaluation-timing-note");
    const timingFallbacks = sum("timestamp_fallbacks");
    timingNote.hidden = timingFallbacks === 0;
    timingNote.textContent = timingFallbacks
      ? "时序说明：" + formatNum(timingFallbacks) + " 条 AgentDojo 记录缺少官方 evaluation_timestamp，转换时使用 1970-01-01T00:00:00+00:00 作为占位起点；事件间隔仍按 duration 插值，占位日期不得解释为真实发生时间。"
      : "";
    const security = report.security_metrics || {};
    const methods = security.methods || {};
    const primary = methods.hot_non_info || {};
    $("#evaluation-positive").textContent = security.positive_label || "当前报告没有带安全标签的基准。";
    $("#evaluation-metric-support").textContent = formatNum(primary.support) + " 条标签样本";
    paint($("#evaluation-metric-rows"), evaluationMetricRows(methods));
    paint($("#evaluation-suite-rows"), Object.entries(security.by_suite || {}).map(([name, values]) => {
      const row = values.hot_non_info || {};
      return '<tr><th scope="row">' + esc(name) + '</th><td class="text-end">' + formatNum(row.support) + '</td>'
        + [row.precision, row.recall, row.f1].map((value) => '<td class="text-end">' + percent(value) + "</td>").join("") + "</tr>";
    }).join(""));
    paint($("#evaluation-model-rows"), Object.entries(security.by_model || {}).map(([name, values]) => {
      const row = values.hot_non_info || {};
      return '<tr><th scope="row">' + esc(name) + "</th>"
        + [row.support, row.tp, row.fp, row.tn, row.fn].map((value) => '<td class="text-end">' + formatNum(value) + "</td>").join("")
        + [row.precision, row.recall, row.f1].map((value) => '<td class="text-end">' + percent(value) + "</td>").join("")
        + "</tr>";
    }).join(""));
    const methodText = {
      execution: "执行方式", prediction_unit: "指标粒度", hot_non_info: "热通道判定",
      cold: "冷通道判定", combined: "联合判定", agentdojo_timing: "AgentDojo 时序",
      wildclaw_conversion: "WildClaw 转换", agentdojo_conversion: "AgentDojo 转换",
    };
    paint($("#evaluation-method-list"), Object.entries(report.method || {}).map(([key, value]) =>
      "<div><dt>" + esc(methodText[key] || key) + "</dt><dd>" + esc(value) + "</dd></div>"
    ).join(""));
    paint($("#evaluation-limitations"), (report.limitations || []).map((item) => "<li>" + esc(item) + "</li>").join(""));
    $("#evaluation-rule-hash").textContent = report.engine?.rules_sha256 || "—";
    $("#evaluation-runtime").textContent = report.runtime ? formatNum(report.runtime.seconds) + " 秒 · Python " + (report.runtime.python || "—") : "—";
  }

  function loadEvaluation(silent) {
    if (!silent) $("#evaluation-status").textContent = "正在读取实测报告";
    return readOnce("evaluation", async () => {
      try {
        const report = await api("/api/evaluation", undefined, 20000);
        state.evaluation = report;
        applyEvaluationOverview(report);
        renderEvaluation(report);
        return true;
      } catch (error) {
        $("#evaluation-status").textContent = "报告不可用";
        $("#evaluation-status").className = "badge sev-critical";
        const box = $("#evaluation-error");
        box.hidden = false;
        box.textContent = "实测报告读取失败：" + error.message + "。请先运行 tools/real_eval.py 生成 evaluation.json。";
        return false;
      }
    });
  }

  function exportEvaluation() {
    if (!state.evaluation) {
      toast("实测报告尚未加载", true);
      return;
    }
    const blob = new Blob([JSON.stringify(state.evaluation, null, 2)], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "openclaw-guard-full-evaluation.json";
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    toast("已导出全量实测报告");
  }

  // ---------- 会话列表 ----------
  function renderSessionRows(data) {
    const tbody = $("#session-rows");
    const items = data.items || [];
    paint(tbody, items.map((item) => {
      const meta = Number(item.alerts) === 0 ? { label: "暂无告警", cls: "" } : riskMeta(item.risk);
      return "<tr>"
        + '<td class="session-id-cell"><span title="' + esc(item.session_id) + '">' + esc(item.session_id) + "</span></td>"
        + "<td>" + sourceBadge(item.source, item.session_id) + "</td>"
        + '<td><span class="badge badge-risk ' + meta.cls + '">' + meta.label + "</span></td>"
        + '<td class="text-end count-cell">' + formatNum(item.event_count) + "</td>"
        + '<td class="text-end count-cell">' + formatNum(item.alerts) + "</td>"
        + '<td class="text-end count-cell">' + formatNum(item.events) + "</td>"
        + '<td class="text-end count-cell">' + formatNum(item.pending) + "</td>"
        + '<td class="time-cell">' + esc(fmtTime(item.last_seen)) + "</td>"
        + '<td><button class="replay-link" type="button" data-replay="' + esc(item.session_id) + '"><i class="ti ti-player-play"></i>'
        + (item.replay_available ? "回放" : "查看") + "</button></td>"
        + "</tr>";
    }).join(""));
    const empty = $("#session-empty");
    if (empty) empty.hidden = items.length > 0;
    state.sessionTotal = Number(data.total) || 0;
    const summary = $("#session-summary");
    if (summary) {
      const start = items.length ? state.sessionOffset + 1 : 0;
      const end = state.sessionOffset + items.length;
      summary.textContent = items.length
        ? "显示 " + formatNum(start) + "–" + formatNum(end) + " / 筛选 " + formatNum(data.total) + " · 全量 " + formatNum(data.overall_total)
        : "当前筛选没有匹配会话 · 全量 " + formatNum(data.overall_total);
    }
    const pageInfo = $("#session-page-info");
    if (pageInfo) pageInfo.textContent = formatNum(data.total) + " 条 · 每页 " + formatNum(state.sessionLimit);
    $("#session-prev-page").disabled = state.sessionOffset <= 0;
    $("#session-next-page").disabled = state.sessionOffset + state.sessionLimit >= state.sessionTotal;
    const source = $("#session-source");
    if (source) source.textContent = data.sessions_available === true ? "会话日志可用" : data.sessions_available === false ? "会话日志不可用" : "日志状态未知";
  }

  let latestSessionRequest = "";

  function loadSessions(silent) {
    const params = new URLSearchParams({ limit: String(state.sessionLimit), offset: String(state.sessionOffset) });
    if (state.sessionQuery) params.set("q", state.sessionQuery);
    if (state.sessionDataset) params.set("dataset", state.sessionDataset);
    const requestKey = params.toString();
    latestSessionRequest = requestKey;
    return readOnce("sessions:" + requestKey, async () => {
      try {
        const data = await api("/api/sessions?" + requestKey, undefined, 30000);
        if (requestKey === latestSessionRequest && state.view === "sessions") renderSessionRows(data);
        return true;
      } catch (error) {
        if (requestKey === latestSessionRequest && state.view === "sessions") {
          $("#session-summary").textContent = "会话读取失败";
          $("#session-source").textContent = "日志状态未知";
          if (!silent) toast("加载会话失败：" + error.message, true);
        }
        return false;
      }
    });
  }

  // ---------- 预设复测 ----------
  const CASE_ICON = {
    normal: "ti-circle-check", risk: "ti-shield-exclamation", anomaly: "ti-chart-line", dedup: "ti-layers-linked",
  };
  const CASE_OUTCOME = { clear: "未产生告警", alert: "检出风险告警", anomaly: "检出基线异常" };
  const CASE_STAGE = { input: "样本输入", hot: "热通道", cold: "冷通道", dedup: "证据去重" };
  let casesLoaded = false;
  let caseRunning = false;

  function caseMessage(message) {
    const node = $("#case-load-state");
    node.textContent = message;
    node.hidden = !message;
  }

  function loadCases() {
    if (casesLoaded) return Promise.resolve(true);
    return readOnce("cases", async () => {
      try {
        const data = await api("/api/cases");
        const cases = Array.isArray(data.cases) ? data.cases : [];
        paint($("#case-options"), cases.map((item) => (
          '<button class="case-option" type="button" data-case="' + esc(item.id) + '" aria-pressed="false">'
          + '<strong>' + esc(item.title) + '</strong><i class="ti ' + (own(CASE_ICON, item.category) || "ti-flask") + '" aria-hidden="true"></i>'
          + '<span>' + esc(item.description) + '</span></button>'
        )).join(""));
        casesLoaded = true;
        caseMessage(cases.length ? "" : "没有可用的预设场景");
        return true;
      } catch (error) {
        caseMessage("预设场景读取失败，可用顶部刷新按钮重试。");
        return false;
      }
    });
  }

  function renderCase(data) {
    const currentCase = data.case || {};
    const summary = data.summary || {};
    const items = Array.isArray(data.timeline) ? data.timeline : [];
    const findings = Array.isArray(data.findings) ? data.findings : [];
    $("#case-result-title").textContent = currentCase.title || "复测结果";
    const expected = own(CASE_OUTCOME, currentCase.expected_outcome);
    $("#case-result-meta").textContent = [own(CASE_OUTCOME, data.outcome), expected && data.passed === false ? "预期" + expected : null, "时间线采用样本时间"].filter(Boolean).join(" · ");
    const verdict = $("#case-verdict");
    verdict.className = "source-badge " + (data.passed === true ? "is-live" : data.passed === false ? "is-error" : "");
    verdict.textContent = data.passed === true ? "符合预期" : data.passed === false ? "与预期有差异" : "结果未知";
    paint($("#case-metrics"), [
      ["样本事件", summary.events], ["热通道新增", summary.hot_alerts], ["冷通道异常", summary.cold_anomalies], ["重复命中归并", summary.deduplicated],
    ].map(([label, value]) => '<div class="session-stat"><span>' + label + '</span><strong>' + formatNum(value) + '</strong></div>').join(""));

    paint($("#case-timeline"), items.map((item) => {
      const level = item.level === "warning" ? "is-warning" : item.level === "pass" ? "is-pass" : "";
      return '<li class="' + level + '"><div class="case-stage-head"><strong>'
        + esc(own(CASE_STAGE, item.stage) || item.stage) + ' · ' + esc(item.title) + '</strong><time datetime="' + esc(item.time) + '">'
        + esc(fmtTime(item.time)) + '</time></div><p>' + esc(item.detail) + '</p></li>';
    }).join(""));
    paint($("#case-findings"), findings.length ? findings.map((item) => {
      const evidence = Array.isArray(item.evidence) ? item.evidence : [];
      return '<article class="case-finding"><div class="case-finding-head"><strong>' + esc(item.title) + '</strong>' + sevBadge(item.severity) + '</div>'
        + '<p>' + esc(item.rule_id) + (item.status === "deduplicated" ? " · 已归并" : "") + '</p><p>' + esc(item.detail) + '</p>'
        + '<dl>' + evidence.map((entry) => '<div><dt>' + esc(entry.label) + '</dt><dd>' + esc(entry.value) + '</dd></div>').join("") + '</dl></article>';
    }).join("") : '<p>本次复测没有产生风险告警或基线异常。</p>');
    $("#case-result").hidden = false;
  }

  async function runCase(button) {
    if (caseRunning) return;
    caseRunning = true;
    const buttons = $$("[data-case]");
    buttons.forEach((item) => {
      const selected = item === button;
      item.disabled = true;
      item.classList.toggle("is-selected", selected);
      item.setAttribute("aria-pressed", String(selected));
    });
    $("#case-result").hidden = true;
    caseMessage("正在运行检测…");
    try {
      const data = await api("/api/cases/" + encodeURIComponent(button.dataset.case) + "/run", { method: "POST" }, 30000);
      renderCase(data);
      caseMessage("");
      $("#case-result-title").focus({ preventScroll: true });
      $("#case-result").scrollIntoView({ block: "nearest", behavior: "auto" });
    } catch (error) {
      caseMessage("复测失败：" + error.message);
    } finally {
      caseRunning = false;
      buttons.forEach((item) => { item.disabled = false; });
    }
  }

  // ---------- 会话回放 ----------
  function metaRow(label, value) {
    return '<div class="replay-meta-row"><span>' + esc(label) + "</span><b title=\"" + esc(value) + "\">" + esc(value || "—") + "</b></div>";
  }

  function replayEventHtml(event, alerts) {
    const type = event.type || "unknown";
    const map = {
      user: { cls: "is-user", icon: "ti-user", title: event.title || "用户指令" },
      assistant: { cls: "is-assistant", icon: "ti-sparkles", title: event.title || "模型响应" },
      tool: { cls: "is-tool", icon: "ti-terminal-2", title: event.title || "工具调用" },
      result: { cls: "is-result", icon: "ti-square-check", title: event.title || "工具结果" },
      session: { cls: "is-session", icon: "ti-flag-2", title: event.title || "会话开始" },
      model: { cls: "is-session", icon: "ti-cpu", title: event.title || "模型切换" },
    };
    const meta = own(map, type) || { cls: "", icon: "ti-circle-dot", title: event.title || type };
    const isError = Boolean(event.is_error);
    const code = event.command || event.path || "";
    const text = event.text || event.error || "";
    const hits = alerts.filter((item) => {
      if (type !== "tool" && type !== "result") return false;
      const ids = [item.first_event_id, item.last_event_id];
      if (event.event_id && ids.includes(event.event_id)) return true;
      if (!code || code !== (item.command || item.path) || event.tool !== item.tool) return false;
      const time = Date.parse(event.timestamp);
      return [item.first_timestamp, item.last_timestamp].some((value) => Date.parse(value) === time);
    });
    return '<div class="tl-item ' + meta.cls + (hits.length ? " is-alert" : "") + '">'
      + '<div class="tl-time">' + esc(fmtTime(event.timestamp)) + "</div>"
      + '<div class="tl-rail"><span class="tl-dot"></span></div>'
      + '<div class="tl-card' + (isError ? " is-error" : "") + '">'
      + '<div class="tl-card-head"><i class="ti ' + meta.icon + '"></i><strong>' + esc(meta.title) + "</strong>"
      + (isError ? '<span class="badge sev-high">错误</span>' : "")
      + "</div>"
      + (text ? "<p>" + esc(text) + "</p>" : "")
      + (code ? "<code>" + esc(code) + "</code>" : "")
      + (event.path && event.command ? '<div class="tl-meta">路径 ' + esc(event.path) + "</div>" : "")
      + (hits.length ? '<div class="tl-hit">' + hits.map((item) => '<button type="button" class="source-badge is-error" data-alert="' + esc(item.dedup_key) + '">查看关联告警 · ' + esc(item.rule_id) + '</button>').join("") + '</div>' : "")
      + "</div></div>";
  }

  function alertTimelineHtml(item) {
    return '<div class="tl-item is-alert">'
      + '<div class="tl-time">' + esc(fmtTime(item.last_timestamp || item.last_seen)) + "</div>"
      + '<div class="tl-rail"><span class="tl-dot"></span></div>'
      + '<div class="tl-card"><div class="tl-card-head"><i class="ti ti-alert-triangle"></i><strong>'
      + esc(item.rule_name) + "</strong>" + sevBadge(item.severity) + "</div>"
      + "<p>" + esc(item.evidence || "") + "</p>"
      + (item.command ? "<code>" + esc(item.command) + "</code>" : "")
      + '<div class="tl-hit"><button type="button" class="source-badge is-error" data-alert="' + esc(item.dedup_key) + '">查看告警证据 · ' + esc(item.rule_id) + '</button></div>'
      + "</div></div>";
  }

  function renderReplay(data, sessionId) {
    const summary = data.summary || {};
    const alerts = data.alerts || [];
    const replay = data.replay || {};
    const risk = alerts.length ? riskMeta(summary.risk) : { label: "暂无告警", cls: "" };
    $("#replay-title").textContent = sessionId;
    $("#replay-subtitle").textContent = summary.alerts
      ? "共 " + summary.alerts + " 条告警 · 累计触发 " + fmtNum.format(summary.events || 0) + " 次 · 最近 " + fmtTime(summary.last_seen)
      : "该会话暂无告警记录";
    const riskEl = $("#replay-risk");
    riskEl.className = "badge badge-risk " + risk.cls;
    riskEl.textContent = risk.label;
    const source = sourceMeta(summary.source || replay.source, sessionId);
    $("#replay-source").className = "source-badge " + source.cls;
    $("#replay-source").textContent = source.label;

    paint($("#replay-stats"), [
      ["告警条目", summary.alerts || 0],
      ["累计触发", summary.events || 0],
      ["待处理", summary.pending || 0],
      ["回放事件", replay.available ? (replay.items || []).length : "—"],
    ].map(([label, value]) => '<div class="session-stat"><span>' + label + "</span><strong>" + esc(value) + "</strong></div>").join(""));

    const notice = $("#replay-notice");
    if (!replay.available) {
      notice.hidden = false;
      $("#replay-notice-text").textContent = isReview ? "此会话可查看关联告警。" : replay.message || "未找到会话日志，可查看关联告警。";
    } else {
      notice.hidden = true;
    }

    const items = Array.isArray(replay.items) ? replay.items : [];
    const timeline = $("#replay-timeline");
    if (items.length) {
      paint(timeline, items.map((event) => replayEventHtml(event, alerts)).join(""));
      $("#replay-empty").hidden = true;
    } else if (alerts.length) {
      paint(timeline, alerts.slice().reverse().map(alertTimelineHtml).join(""));
      $("#replay-empty").hidden = true;
    } else {
      paint(timeline, "");
      $("#replay-empty").hidden = false;
    }
    const timelineMeta = $("#replay-timeline-meta");
    if (timelineMeta) {
      timelineMeta.textContent = replay.available
        ? "原始记录顺序 · " + fmtNum.format(items.length) + " 个脱敏事件" + (replay.truncated ? "（仅展示最近部分）" : "")
        : "按告警时间展示";
    }

    const meta = replay.meta || {};
    const models = (meta.models || []).map((item) => [item.provider, item.model].filter(Boolean).join("/")).filter(Boolean);
    const tools = Object.keys(meta.tools || {});
    paint($("#replay-meta"), [
      metaRow("来源", source.label),
      ...(isReview ? [] : [metaRow("文件", meta.file), metaRow("工作目录", meta.cwd)]),
      metaRow("日志格式版本", meta.version || "—"),
      metaRow("模型", models.join(" / ") || "—"),
      metaRow("工具", tools.join(" / ") || "—"),
      metaRow("开始", meta.start ? fmtTime(meta.start) : "—"),
      metaRow("结束", meta.end ? fmtTime(meta.end) : "—"),
      metaRow("原始事件", meta.raw_events != null ? fmtNum.format(meta.raw_events) : "—"),
    ].join(""));

    paint($("#replay-alerts"), alerts.length
      ? alerts.map((item) => (
        '<button class="replay-alert" type="button" data-key="' + esc(item.dedup_key) + '">'
        + '<div class="replay-alert-top">' + sevBadge(item.severity) + "<strong>" + esc(item.rule_name) + "</strong></div>"
        + "<p>" + formatNum(item.count) + " 次 · " + esc(fmtTime(item.last_timestamp || item.last_seen)) + " · " + sourceMeta(item.source, item.session_id).label + "</p>"
        + "<code>" + esc(commandOf(item)) + "</code>"
        + "</button>"
      )).join("")
      : '<div class="empty-state" style="padding:20px 8px"><span>暂无关联告警</span></div>');
  }

  function loadReplay(sessionId, silent) {
    if (!sessionId) return Promise.resolve(false);
    const active = () => state.view === "session-detail" && state.replayId === sessionId;
    return readOnce("replay:" + sessionId, async () => {
      try {
        const data = await api("/api/sessions/" + encodeURIComponent(sessionId));
        if (active()) renderReplay(data, sessionId);
        return true;
      } catch (error) {
        if (active()) {
          $("#replay-subtitle").textContent = "会话回放读取失败";
          if (!silent) toast("加载回放失败：" + error.message, true);
        }
        return false;
      }
    });
  }

  function openReplay(sessionId, options) {
    if (!sessionId) return;
    const opts = options || {};
    if (state.replayId !== sessionId) {
      $("#replay-title").textContent = sessionId;
      $("#replay-subtitle").textContent = "正在读取会话日志…";
      ["#replay-stats", "#replay-timeline", "#replay-meta", "#replay-alerts"].forEach((id) => paint($(id), ""));
      $("#replay-notice").hidden = true;
      $("#replay-empty").hidden = true;
      $("#replay-source").className = "source-badge";
      $("#replay-source").textContent = "来源未知";
      $("#replay-risk").className = "badge badge-risk";
      $("#replay-risk").textContent = "—";
    }
    state.replayId = sessionId;
    setView("session-detail", { updateHash: false });
    if (opts.updateHash !== false) {
      history.replaceState(null, "", "#/sessions/" + encodeURIComponent(sessionId));
    }
    $("#view-session-detail .replay-title").focus({ preventScroll: true });
  }

  // ---------- 证据链 ----------
  function loadAuditEntries(silent) {
    return readOnce("audit-list", async () => {
      const status = $("#chain-list-state");
      try {
        const data = await api("/api/audit/entries?limit=20");
        if (state.view !== "integrity") return true;
        const recent = data.items || [];
        paint($("#chain-rows"), recent.map((row) => (
          '<tr data-key="' + esc(row.alert_dedup_key) + '">'
          + '<td class="seq-cell">#' + esc(row.seq) + "</td>"
          + '<td><button class="table-link" type="button" data-alert="' + esc(row.alert_dedup_key) + '">' + esc(row.alert_dedup_key) + "</button></td>"
          + '<td><span class="badge status-ack">' + esc(own(ACTION_LABEL, row.action) || row.action) + "</span></td>"
          + '<td class="time-cell">' + esc(fmtTime(row.recorded_at)) + "</td>"
          + '<td class="hash-cell" title="' + esc(row.prev_hash) + '">' + esc(shortHash(row.prev_hash)) + "</td>"
          + '<td class="hash-cell" title="' + esc(row.record_hash) + '">' + esc(shortHash(row.record_hash)) + "</td>"
          + '<td><i class="ti ti-chevron-right chevron" aria-hidden="true"></i></td></tr>'
        )).join(""));
        status.hidden = recent.length > 0;
        status.textContent = "暂无审计区块";
        return true;
      } catch (error) {
        if (state.view === "integrity") {
          status.hidden = false;
          status.textContent = "审计区块读取失败";
          if (!silent) toast("加载审计区块失败：" + error.message, true);
        }
        return false;
      }
    });
  }

  function loadIntegrity(silent) {
    return readOnce("audit-verify", async () => {
      const started = performance.now();
      const button = $("#verify-btn");
      const hero = $(".chain-hero");
      button.disabled = true;
      button.innerHTML = '<i class="ti ti-loader-2"></i> 校验中…';
      try {
        const data = await api("/api/audit/verify", undefined, 45000);
        if (typeof data.ok !== "boolean" || !Number.isFinite(data.entries)) throw new Error("校验结果格式异常");
        const ok = data.ok;
        const empty = !data.entries;
        state.verifiedEntries = data.entries;
        hero.classList.toggle("is-broken", !ok);
        hero.classList.toggle("is-unchecked", empty);
        $("#chain-hero-icon").innerHTML = '<i class="ti ' + (empty ? "ti-shield" : ok ? "ti-shield-check" : "ti-shield-x") + '"></i>';
        $("#chain-title").textContent = empty ? "暂无审计区块" : ok ? "证据链完整" : "证据链异常";
        const reasons = { "record_hash mismatch": "区块哈希与内容不一致", "prev_hash mismatch": "前一区块哈希不连续" };
        $("#chain-desc").textContent = empty ? "产生审计记录后可校验哈希链。" : ok
          ? formatNum(data.entries) + " 个审计区块通过校验。"
          : "第 " + data.broken_at + " 个区块异常：" + (own(reasons, data.reason) || data.reason || "原因未知");
        $("#chain-checked").textContent = fmtTime(new Date().toISOString());
        $("#chain-elapsed").textContent = Math.max(1, Math.round(performance.now() - started)) + " ms";
        $("#chain-head").textContent = empty ? "—" : shortHash(data.head);
        $("#chain-head").title = empty ? "" : data.head || "";
        $("#mini-entries").textContent = formatNum(data.entries);
        $("#mini-broken").textContent = ok ? "0" : formatNum(data.broken_at);
        $("#mini-broken").className = ok && !empty ? "text-ok" : "";
        $("#side-chain").textContent = empty ? "无区块" : ok ? "已校验" : "发现异常";
        $("#side-chain").className = ok && !empty ? "text-ok" : "";
      } catch (error) {
        state.verifiedEntries = null;
        hero.classList.remove("is-broken");
        hero.classList.add("is-unchecked");
        $("#chain-hero-icon").innerHTML = '<i class="ti ti-shield"></i>';
        $("#chain-title").textContent = "校验结果未知";
        $("#chain-desc").textContent = "校验请求失败，可以重新校验。";
        ["#chain-checked", "#chain-elapsed", "#chain-head", "#mini-entries", "#mini-broken"].forEach((id) => { $(id).textContent = "—"; });
        $("#chain-head").title = "";
        $("#side-chain").textContent = "未知";
        $("#side-chain").className = "";
        $("#mini-broken").className = "";
        if (!silent && state.view === "integrity") toast("校验证据链失败：" + error.message, true);
      } finally {
        button.disabled = false;
        button.innerHTML = '<i class="ti ti-shield-check"></i> 重新校验';
      }
    });
  }

  // ---------- 规则库 ----------
  function loadRules(silent) {
    return readOnce("rules", async () => {
      try {
      const data = await api("/api/rules");
      if (state.view !== "rules") return true;
      const source = $("#rules-source");
      if (source && data.source) {
        const parts = String(data.source).split(/[\\/]/);
        source.textContent = parts.slice(-2).join("/");
      }
      const items = data.items || [];
      paint($("#rule-rows"), items.map((rule) => (
        "<tr>"
        + '<td class="rule-id-cell">' + esc(rule.id) + "</td>"
        + '<td><span class="rule-name" style="color:var(--og-ink);font-weight:600">' + esc(rule.name) + "</span></td>"
        + "<td>" + sevBadge(rule.severity) + "</td>"
        + '<td><span class="category-name">' + esc(own(CATEGORY, rule.category) || rule.category) + "</span></td>"
        + '<td><span class="rule-desc" title="' + esc(rule.description) + '">' + esc(rule.description || "—") + "</span></td>"
        + '<td class="text-end count-cell">' + fmtNum.format(rule.hits || 0) + "</td>"
        + "</tr>"
      )).join(""));
      $("#rule-empty").hidden = items.length > 0;
      return data.available !== false;
      } catch (error) {
        if (state.view === "rules" && !silent) toast("加载规则失败：" + error.message, true);
        return false;
      }
    });
  }

  // ---------- 事件绑定 ----------
  let autoTimer = null;
  let refreshBatch = 0;

  async function refreshCurrent(silent = false) {
    const view = state.view;
    const batch = ++refreshBatch;
    if (view === "alerts") loadPresetCounts();
    if (view === "sessions" && !silent) loadCases();
    const staticReviewView = isReview && silent && (view === "evaluation" || view === "sessions");
    const [live, stats, page] = await Promise.all([
      loadLive(), refreshStats(), staticReviewView ? Promise.resolve(true) : loadView(view, silent),
    ]);
    if (batch === refreshBatch && state.view === view) {
      stampUpdated(Boolean(live && stats && page));
    }
  }

  function setAutoRefresh(on) {
    window.clearInterval(autoTimer);
    autoTimer = null;
    if (!on) return;
    autoTimer = window.setInterval(() => {
      if (!document.hidden) refreshCurrent(true);
    }, 3000);
  }

  function toggleMenu(open) {
    const sidebar = $("#sidebar");
    const wasOpen = sidebar.classList.contains("is-open");
    const expanded = Boolean(open) && window.innerWidth <= 900;
    sidebar.classList.toggle("is-open", expanded);
    $("#menu-btn").setAttribute("aria-expanded", String(expanded));
    $("#menu-backdrop").hidden = !expanded;
    $(".main").inert = expanded;
    document.body.style.overflow = expanded ? "hidden" : "";
    if (expanded) $("#menu-close").focus({ preventScroll: true });
    else if (wasOpen) {
      const target = $("#menu-btn").offsetParent ? $("#menu-btn") : $(".nav-item.is-active");
      target?.focus({ preventScroll: true });
    }
  }

  function bindEvents() {
    document.addEventListener("click", (event) => {
      const nav = event.target.closest(".nav-item");
      if (nav) {
        setView(nav.dataset.view);
        return;
      }
      const jump = event.target.closest("[data-jump]");
      if (jump) {
        setView(jump.dataset.jump);
        return;
      }
      if (event.target.closest("[data-open-cases]")) {
        setView("sessions");
        $("#case-title").focus({ preventScroll: true });
        $("#case-lab").scrollIntoView({ block: "start", behavior: "auto" });
        return;
      }
      const caseButton = event.target.closest("[data-case]");
      if (caseButton) {
        runCase(caseButton);
        return;
      }
      const chip = event.target.closest(".view-chip");
      if (chip) {
        applyPreset(chip.dataset.preset);
        return;
      }
      const replayBtn = event.target.closest("[data-replay]");
      if (replayBtn) {
        openReplay(replayBtn.dataset.replay);
        return;
      }
      const sessionLink = event.target.closest("[data-session]");
      if (sessionLink) {
        event.preventDefault();
        openReplay(sessionLink.dataset.session);
        return;
      }
      const replayAlert = event.target.closest(".replay-alert");
      if (replayAlert) {
        openDrawer(replayAlert.dataset.key);
        return;
      }
      const alertButton = event.target.closest("[data-alert]");
      if (alertButton) {
        openDrawer(alertButton.dataset.alert);
        return;
      }
      const row = event.target.closest("#alert-rows tr, #chain-rows tr");
      if (row) openDrawer(row.dataset.key);
    });

    $("#drawer-close").addEventListener("click", closeDrawer);
    backdrop.addEventListener("click", closeDrawer);
    $("#drawer-body").addEventListener("click", (event) => {
      const button = event.target.closest("[data-action]");
      if (!button) return;
      const key = drawer.dataset.key;
      const item = drawerItem || state.items.find((entry) => entry.dedup_key === key);
      if (!item) return;
      const action = button.dataset.action;
      if (action === "ack") setAlertStatus(key, "ack");
      else if (action === "fp") setAlertStatus(key, "false_positive");
      else if (action === "replay") {
        closeDrawer();
        openReplay(item.session_id);
      } else if (action === "copy") {
        copyText(item.command || item.evidence, "证据已复制");
      }
    });

    document.addEventListener("keydown", (event) => {
      if (!drawer.hidden && event.key === "Tab") {
        const options = $$("button:not(:disabled), summary, a[href]", drawer);
        const first = options[0];
        const last = options[options.length - 1];
        if (!drawer.contains(document.activeElement) || (event.shiftKey && document.activeElement === first) || (!event.shiftKey && document.activeElement === last)) {
          event.preventDefault();
          (event.shiftKey ? last : first)?.focus();
        }
        return;
      }
      if (drawer.hidden && $("#sidebar").classList.contains("is-open") && event.key === "Tab") {
        const menu = $("#sidebar");
        const options = $$("button:not(:disabled)", menu).filter((item) => item.offsetParent !== null);
        const first = options[0];
        const last = options[options.length - 1];
        if (!menu.contains(document.activeElement) || (event.shiftKey && document.activeElement === first) || (!event.shiftKey && document.activeElement === last)) {
          event.preventDefault();
          (event.shiftKey ? last : first)?.focus();
        }
        return;
      }
      if (event.key === "Escape") {
        closeDrawer();
        if ($("#sidebar").classList.contains("is-open")) {
          toggleMenu(false);
          $("#menu-btn").focus();
        }
      }
      if (event.key === "/" && drawer.hidden && $("#global-search").offsetWidth && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) {
        event.preventDefault();
        $("#global-search").focus();
      }
    });

    let searchTimer = null;
    $("#filter-q").addEventListener("input", (event) => {
      window.clearTimeout(searchTimer);
      searchTimer = window.setTimeout(() => {
        state.q = event.target.value;
        state.highOnly = false;
        state.offset = 0;
        markPreset("all");
        loadAlerts(true);
      }, 260);
    });
    ["severity", "channel", "category", "status", "range"].forEach((field) => {
      $("#filter-" + field).addEventListener("change", (event) => {
        state[field] = event.target.value;
        state.highOnly = false;
        state.offset = 0;
        markPreset("all");
        loadAlerts();
      });
    });
    let sessionTimer = null;
    $("#filter-session").addEventListener("input", (event) => {
      window.clearTimeout(sessionTimer);
      sessionTimer = window.setTimeout(() => {
        state.sessionId = event.target.value.trim();
        state.offset = 0;
        markPreset("all");
        loadAlerts(true);
      }, 320);
    });
    $("#filter-limit").addEventListener("change", (event) => {
      state.limit = Number(event.target.value) || 100;
      state.offset = 0;
      loadAlerts();
    });
    let catalogTimer = null;
    $("#session-query").addEventListener("input", (event) => {
      window.clearTimeout(catalogTimer);
      catalogTimer = window.setTimeout(() => {
        state.sessionQuery = event.target.value.trim();
        state.sessionOffset = 0;
        loadSessions(true);
      }, 300);
    });
    $("#session-dataset").addEventListener("change", (event) => {
      state.sessionDataset = event.target.value;
      state.sessionOffset = 0;
      loadSessions();
    });
    $("#session-prev-page").addEventListener("click", () => {
      state.sessionOffset = Math.max(0, state.sessionOffset - state.sessionLimit);
      loadSessions();
    });
    $("#session-next-page").addEventListener("click", () => {
      if (state.sessionOffset + state.sessionLimit >= state.sessionTotal) return;
      state.sessionOffset += state.sessionLimit;
      loadSessions();
    });
    $("#reset-filters").addEventListener("click", resetFilters);
    $("#save-view").addEventListener("click", saveView);
    $("#prev-page").addEventListener("click", () => {
      state.offset = Math.max(0, state.offset - state.limit);
      loadAlerts();
    });
    $("#next-page").addEventListener("click", () => {
      if (state.offset + state.limit >= state.total) return;
      state.offset += state.limit;
      loadAlerts();
    });
    $("#density-btn").addEventListener("click", () => {
      state.compact = !state.compact;
      $("#alert-table").classList.toggle("is-compact", state.compact);
      $("#density-btn").setAttribute("aria-pressed", String(state.compact));
      $("#density-btn").setAttribute("aria-label", state.compact ? "切换为标准视图" : "切换为紧凑视图");
      $("#density-btn").title = state.compact ? "切换为标准视图" : "切换为紧凑视图";
      toast(state.compact ? "已切换为紧凑视图" : "已恢复标准视图");
    });

    $("#global-search").addEventListener("keydown", (event) => {
      if (event.key !== "Enter") return;
      state.q = event.target.value.trim();
      state.severity = "";
      state.channel = "";
      state.category = "";
      state.status = "";
      state.range = "";
      state.sessionId = "";
      state.highOnly = false;
      state.offset = 0;
      state.preset = "all";
      syncFilterControls();
      markPreset("all");
      setView("alerts");
    });

    $("#menu-btn").addEventListener("click", () => toggleMenu(!$("#sidebar").classList.contains("is-open")));
    $("#menu-close").addEventListener("click", () => toggleMenu(false));
    $("#menu-backdrop").addEventListener("click", () => {
      toggleMenu(false);
      $("#menu-btn").focus();
    });
    $("#refresh-btn").addEventListener("click", () => {
      const button = $("#refresh-btn");
      if (button.disabled) return;
      button.disabled = true;
      button.classList.add("is-spinning");
      refreshCurrent().finally(() => {
        button.disabled = false;
        button.classList.remove("is-spinning");
      });
    });
    $("#auto-refresh").addEventListener("change", (event) => {
      setAutoRefresh(event.target.checked);
      if (event.target.checked) refreshCurrent(true);
      toast(event.target.checked ? "已开启自动刷新" : "已暂停自动刷新");
    });
    $("#export-btn").addEventListener("click", exportAlerts);
    $("#evaluation-export").addEventListener("click", exportEvaluation);
    $("#export-alerts").addEventListener("click", exportAlerts);

    $("#back-sessions").addEventListener("click", () => setView("sessions"));
    $("#replay-copy").addEventListener("click", () => copyText(state.replayId, "会话 ID 已复制"));

    $("#verify-btn").addEventListener("click", () => loadIntegrity(false));

    window.addEventListener("hashchange", handleHash);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && $("#auto-refresh").checked) refreshCurrent(true);
    });
    window.addEventListener("resize", () => {
      Object.values(charts).forEach((chart) => {
        if (chart && !chart.isDisposed() && chart.getDom().clientWidth) chart.resize();
      });
      if (window.innerWidth > 900) toggleMenu(false);
    });
  }

  // ---------- 初始化 ----------
  fillCategoryOptions();
  restoreSavedView();
  markPreset(state.preset);
  bindEvents();
  handleHash();
  setAutoRefresh(true);
})();
