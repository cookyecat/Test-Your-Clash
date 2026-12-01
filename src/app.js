import { createDemo, demoSample } from "./demo.js";
import { targets, escape as e, scopeSummary, healthBucket, classify, leaves, nextDue, csv, filterNodeNames, batchSelect, probeStats, helperRow, supportsLiveHelper, compareNodes } from "./model.js";
import { dnsTopology } from "./dns-view.js";
import { history, save } from "./store.js";
let lang = localStorage.getItem("net-lang") || (navigator.language.startsWith("zh") ? "zh" : "en");
const t = (zh, en) => lang === "zh" ? zh : en, $ = (id) => document.getElementById(id);
let releaseLock = null;
let resultTimer = null, persistTimer = null;
const pendingSaves = /* @__PURE__ */ new Map();
let routeIndex = 0, historySearch = "", historyKind = "all";
let helperVersion = null, helperRead = 0, helperSavedAt = 0;
let helperPolling = false, syncedAt = null, pollError = "";
const defaultDraft = { mode: "https", target: "cloudflare", duration: 1800, interval: 15, timeout: 5e3, workers: 16 };
const draft = {...defaultDraft};
function httpsWorkers() {
  return conn?.kind === "helper" && !supportsLiveHelper(helperVersion) ? [2,4,8] : [2,4,8,16,32];
}
const fingerprint = (p, c) => JSON.stringify({ mode: c.mode, tun: c.tun, port: c["mixed-port"], nodes: Object.entries(p).map(([n, v]) => [n, v.type, v.now, v.all]).sort() });
let page = "monitor", tab = "continuous", conn = null, proxies = {}, config = {}, connections = [], snapshot = null, selected = /* @__PURE__ */ new Set(), scope = "", search = "", sort = "best", sortDirection = 1, filter = "all", run = null, records = [], error = "", detailName = "", timer = null, inflight = /* @__PURE__ */ new Map(), busy = false, helperHistory = [];
const stateText = (s) => ({ ok: t("响应", "Responding"), fail: t("探测失败", "Probe failed"), error: t("采集错误", "Collection error"), skipped: t("缺测", "Gap"), running: t("监测中", "Running"), paused: t("已暂停", "Paused"), done: t("已完成", "Completed"), cancelled: t("已停止", "Stopped"), interrupted: t("已中断", "Interrupted") })[s] || t("待测", "Pending");
const dateFormats = Object.fromEntries([["zh","zh-CN"],["en","en-GB"]].map(([key,locale]) =>
  [key, new Intl.DateTimeFormat(locale,{dateStyle:"short", timeStyle:"medium"})]));
const ms = n => Number.isFinite(n) ? Math.round(n) + " ms" : "—";
const time = n => n && Number.isFinite(new Date(n).getTime()) ? dateFormats[lang].format(new Date(n)) : "—";
function toast(s) {
  $("toast").textContent = s;
  $("toast").style.display = "block";
  setTimeout(() => $("toast").style.display = "none", 5e3);
}
const active = () => Boolean(conn && !viewingRecord && run && ["running", "paused"].includes(run.state));
const emptySamples = [];
function samples(name) {
  return rowIndex.get(name)?.samples || emptySamples;
}
const helperMetrics = new WeakMap();
function stats(name) {
  if (!metricsIndex.has(name)) {
    const row = rowIndex.get(name);
    const measured = helperMetrics.get(row) || probeStats(row);
    if (row && run?.executor === "helper") helperMetrics.set(row,measured);
    metricsIndex.set(name,measured);
  }
  return metricsIndex.get(name);
}
function probeMode() { return run?.options.mode || draft.mode; }
function lossLabel() { return probeMode() === "icmp" ? t("ICMP 丢包率", "ICMP loss") : t("HTTPS 失败率", "HTTPS failure"); }
const pct = n => Number.isFinite(n) ? n.toFixed(1) + "%" : "—";

const trendCache = new WeakMap();
function trend(ss) {
  const cached = trendCache.get(ss);
  if (cached && cached.lang === lang && cached.last === ss.at(-1)) return cached.html;
  const recent = ss.slice(-24);
  const a = [...Array(24 - recent.length).fill({state:"pending"}), ...recent];
  const html = `<div class="trend" aria-label="${t("近期探测时间条", "Recent probe history")}">${a.map((s) => `<span class="tick ${s.state === "ok" && s.ms >= 250 ? "slow" : e(s.state)}" title="${e(time(s.at) + " · " + stateText(s.state) + " " + ms(s.ms))}"></span>`).join("")}</div>`;
  trendCache.set(ss, {lang, last:ss.at(-1), html});
  return html;
}
function options(items, value) {
  return items.map(([v, label]) => `<option value="${e(v)}" ${String(v) === String(value) ? "selected" : ""}>${e(label)}</option>`).join("");
}
const healthLabels = () => ({
  all: t("全部", "All"), stable: t("稳定", "Stable"), jitter: t("抖动", "Jitter"),
  abnormal: t("异常", "Abnormal"), pending: t("待测", "Pending")
});
const clock = n => n ? new Date(n).toTimeString().slice(0, 8) : "—";
const elapsed = n => Math.floor(n / 60000) + ":" + String(Math.floor(n / 1000) % 60).padStart(2, "0");
const hint = msg => `<span class="hint" tabindex="0" title="${e(msg)}" aria-label="${e(msg)}">?</span>`;
const demoLabel = () => t("体验实时演示（156 节点）", "Try live demo (156 nodes)");
const demoMode = () => conn?.kind === "demo";
let demoRows = new Map(), rowIndex = new Map(), metricsIndex = new Map();
let viewingRecord = false, advanced = false;
function indexRows() {
  rowIndex = new Map(demoRows);
  for (const row of run?.rows || []) rowIndex.set(row.name, row);
  metricsIndex.clear();
}
function landing() {
  const marks = [
    '<div class="mini-ticks" aria-hidden="true">' + Array.from({length:24}, (_,i) => `<i class="${i === 8 ? "fail" : i === 17 ? "slow" : "ok"}"></i>`).join("") + '</div>',
    '<svg viewBox="0 0 180 32" aria-hidden="true"><path d="M1 25H15L23 19L33 24L46 18L55 22L66 6L73 21L85 20L97 24L111 13L120 20L134 4L143 18L155 15L167 20H179" fill="none" stroke="currentColor" stroke-width="2"/></svg>',
    '<div class="mini-route" aria-hidden="true"><i></i><span></span><i></i><span></span><i></i></div>'
  ];
  const cards = [
    [t("长时丢包与心跳条", "Loss over time"), t("从连续采样中定位失败与缺测。", "Spot failures and gaps across consecutive probes.")],
    [t("P50 / P95 延迟波形", "P50 / P95 latency"), t("比较典型延迟与最慢的那批请求。", "Compare typical response times with the slow tail.")],
    [t("DNS 与代理链路拓扑", "DNS & proxy paths"), t("查看解析上游、策略组与活动连接。", "Trace resolvers, proxy groups and active connections.")]
  ];
  return `<section class="welcome"><div class="welcome-intro"><h1>${page === "topology" ? t("看清每一条网络路径", "Follow your network paths") : t("找到最稳、最快的节点", "Find your most reliable nodes")}</h1>
    <p>${t("在同一个工作台比较 Clash / Mihomo 节点，追踪延迟、失败与流量去向。", "Compare Clash / Mihomo nodes, track latency and failures, and see where your traffic goes.")}</p>
    <div class="welcome-actions"><button class="primary" data-demo>▶ ${demoLabel()}</button><button data-connect>${t("连接本机 Clash / Mihomo", "Connect local Clash / Mihomo")}</button></div></div>
    <div class="features">${cards.map(([title, copy], i) => `<article>${marks[i]}<h2>${title}</h2><p>${copy}</p></article>`).join("")}</div>
    <small class="privacy">◈ ${t("纯本地运行 · 不上传订阅与密钥", "Runs locally · Subscriptions and secrets stay on your device")}</small></section>`;
}
function render() {
  const scroll = $("nodeScroll")?.scrollTop || 0;
  indexRows();
  document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
  const nav = [["monitor", t("节点稳定性", "Node stability")], ["topology", t("网络拓扑", "Network map")],
    ...demoMode() ? [] : [["history", t("历史记录", "History")]]];
  $("app").innerHTML = `<header class="mast"><div class="brand"><i class="brand-mark" aria-hidden="true">▥</i>${t("网络状态台", "Network Observatory")}</div>
    <nav>${nav.map(([id,label]) => `<button class="nav" data-page="${id}" aria-current="${page === id ? "page" : "false"}">${label}</button>`).join("")}</nav>
    <div class="header-actions">${conn && !demoMode() ? `<small>${conn.kind === "helper" ? t("本机助手", "Local helper") : t("控制器直连", "Direct controller")}</small><button id="refresh" title="${t("刷新", "Refresh")}">↻</button>` : ""}
    <button id="language">${lang === "zh" ? "EN" : "中文"}</button>${demoMode() ? "" : `<button id="connectButton">${conn ? t("连接管理", "Connection") : t("连接本机", "Connect")}</button>`}</div></header>
    ${demoMode() ? `<div class="demo-banner"><b>${t("实时演示", "Live demo")}</b><span>${t("156 节点模拟数据 · 未访问本机网络", "156 simulated nodes · No local network access")}</span><button data-connect>${t("连接我的本机", "Connect my device")}</button><button id="exitDemo">${t("退出演示", "Exit demo")}</button></div>` : ""}
    <main class="page">${conn?.kind === "helper" && helperVersion && !supportsLiveHelper(helperVersion) ? `<div class="notice" role="status">${t("检测到旧版 Mac 助手","Older Mac helper detected")} (v${e(helperVersion.replace(/^v/,""))}) · ${t("部分心跳数据可能缺失，请更新至 5.2.0 或以上并重启助手。","Some heartbeats may be missing. Update to 5.2.0 or later and restart the helper.")}</div>` : ""}${error ? `<div class="notice" role="alert">${e(error)}</div>` : ""}
    ${page === "history" ? historyView() : page === "topology" ? topology() : conn || run ? workspace() : landing()}</main>`;
  wire();
  if ($("nodeScroll")) {
    refreshTable();
    $("nodeScroll").scrollTop = scroll;
  }
}
function selectableNames() {
  if (viewingRecord || !conn) return (run?.rows || []).map(r => r.name);
  const names = leaves(proxies, scope);
  if (scope || !run || demoMode()) return names;
  return [...new Set([...names, ...run.rows.map(row => row.name)])];
}
function filteredNames() {
  return filterNodeNames(selectableNames(), search, filter, stats)
    .sort((a, b) => compareNodes(a, b, sort, sortDirection, stats));
}
function changeSelection(names, mode = "add") {
  if (active()) return;
  try {
    selected = batchSelect(selected, names, mode);
    refreshTable();
  } catch {
    toast(t("每次最多选择 500 个节点，请缩小筛选范围。", "Select up to 500 nodes. Narrow the filter to select this batch."));
  }
}
function taskTiming() {
  if (!run) return t("等待开始监测", "Awaiting first probe");
  if (viewingRecord) return t("记录时状态 · ", "Recorded status · ") + stateText(run.state);
  const duration = Math.max(0, (run.finished || Date.now()) - run.started);
  let progress = elapsed(duration);
  if (active() && run.quick && run.options.rounds) {
    const round = run.round ?? Math.min(...run.rows.map(row => row.samples.filter(s => s.state !== "skipped").length));
    progress += " · " + round + "/" + run.options.rounds + t(" 轮", " rounds");
  } else if (active() && run.options.duration) {
    progress += " / " + elapsed(run.options.duration * 1000);
  }
  let completed = run.roundsCompleted, fastest = run.round;
  if (!run.quick && run.executor === "browser" && run.rows.length) {
    const counts = run.rows.map(row => (row.totals?.tested || 0) + (row.totals?.error || 0));
    completed = Math.min(...counts);
    fastest = Math.max(...counts);
  }
  if (!run.quick && Number.isInteger(completed)) {
    progress += " · " + t("全体完成 ", "All nodes completed ") + completed + t(" 轮", completed === 1 ? " round" : " rounds");
    if (fastest > completed) progress += t("，最快 ", ", fastest ") + fastest + t(" 轮", fastest === 1 ? " round" : " rounds");
  }
  return progress + " · " + t("更新于 ", "Updated ") + clock(active() ? syncedAt || run.started : run.finished || syncedAt);
}
function summary() {
  const {counts, best, tested, loss} = scopeSummary(selectableNames(), stats);
  const labels = healthLabels();
  return `<div class="metric best"><small>${t("当前最佳节点", "Best node")}</small>${best ? `<button data-detail="${e(best.name)}"><strong>${e(best.name)}</strong><span>${ms(best.mean)} ↗</span></button>` : `<strong>—</strong>`}
    </div><div class="metric"><small>${t("节点健康分布", "Node health")} ${hint(t("失败率达到 20% 或连挂 2 次为异常。点击数字筛选。","At least 20% failures or two consecutive failures is abnormal. Select a count to filter."))}</small><div class="distribution">${Object.entries(counts).map(([key,n]) =>
      `<button data-filter="${key}" class="${key}" aria-pressed="${filter === key}"><b>${n}</b>${labels[key]}</button>`).join("")}</div></div>
    <div class="metric"><small>${lossLabel()} ${hint(t("成功与失败计入有效样本，采集错误与缺测除外。", "Valid samples include responses and probe failures. Errors and gaps are excluded."))}</small><strong>${pct(loss)}</strong><span>${tested.toLocaleString(lang)} ${t("个有效样本", "valid samples")}</span></div>
    <div class="metric task"><small>${t("任务状态", "Session status")}</small><strong>${active() && run.state === "running" ? '<i class="pulse"></i>' : ""}${viewingRecord ? t("历史快照", "Saved observation") : run ? stateText(run.state) : t("就绪", "Ready")}</strong><span id="taskTiming">${taskTiming()}</span></div>`;
}
function advancedFields() {
  const icmp = draft.mode === "icmp";
  const field = (id, label, values, disabled = false) => `<label class="field">${label}<select id="${id}" ${disabled ? "disabled" : ""}>${options(values, draft[id])}</select></label>`;
  return `<div id="advancedPanel" class="advanced" ${advanced ? "" : "hidden"}>
    ${field("target", t("HTTPS 目标", "HTTPS target"), Object.keys(targets).map(n => [n,n]), icmp)}
    ${field("interval", t("采样间隔", "Interval"), (demoMode() ? [1] : icmp ? [1,2,5,10,15,30,60,300] : [15,30,60,300]).map(n => [n,n+" s"]), demoMode())}
    ${field("timeout", t("超时", "Timeout"), (icmp ? [1000,2000,3000,5000,8000] : [3000,5000,8000]).map(n => [n,n/1000+" s"]))}
    ${field("workers", t("并发", "Concurrency"), (icmp ? [2,4,8,16,32,64,128] : httpsWorkers()).map(n => [n,n]))}
    ${conn?.kind === "helper" ? field("duration", t("观察时长", "Duration"), [[1800,"30 min"],[7200,"2 h"],[28800,"8 h"],[86400,"24 h"],[0,t("直到停止", "Until stopped")]], tab === "quick") : `<label class="field">${t("自定义时长（秒，0 为不限）","Duration (seconds, 0 for unlimited)")}<input id="duration" type="number" min="0" step="1" value="${draft.duration}" ${tab === "quick" ? "disabled" : ""}></label>`}
    ${run && !demoMode() ? `<button id="new">${t("新建监测","New session")}</button>` : ""}</div>`;
}
function continuousLabel() {
  const seconds = draft.duration;
  const duration = seconds % 60 ? seconds + " s" : seconds / 60 + t(" 分", " min");
  return t("持续监测", "Monitor") + " · " + (seconds ? duration : "∞");
}
function workspace() {
  const running = active(), labels = healthLabels(), disabled = running ? "disabled" : "";
  const presets = [["quick", t("⚡ 快速体检 3轮", "⚡ Quick · 3 rounds")], ["continuous", continuousLabel()],
    ...conn?.kind === "helper" ? [["icmp", t("入口 ICMP", "Ingress ICMP")]] : []];
  const sortOptions = [["best",t("最稳最快","Most reliable")],["issues",t("异常优先","Issues first")],["mean",t("延迟从低到高","Lowest latency")],["name",t("节点名称","Node name")]];
  const headers = [["name",t("节点","Node")],["loss",t("失败率","Failure")],["lastMs",t("延迟","Latency")],["recentLoss",t("近期心跳 · 24 次","Uptime · last 24")],["status",t("状态","Status")]];
  return `<section class="metrics" id="summary">${summary()}</section><section class="panel monitor-panel">
    <div class="command"><label class="scope">${t("范围","Scope")} <select id="scope" ${disabled} ${viewingRecord && !conn ? "disabled" : ""}>${options([["",t("全部节点","All nodes")], ...Object.entries(proxies).filter(([,p]) => p.all).map(([n]) => [n,n])],scope)}</select></label>
    <div class="segments">${presets.map(([id,label]) => `<button data-preset="${id}" aria-pressed="${id === (draft.mode === "icmp" ? "icmp" : tab)}" ${disabled} title="${id === "icmp" ? t("通过助手探测节点入口", "Probe node ingress through the helper") : label}">${label}</button>`).join("")}</div>
    <div class="actions">${running ? `${run.executor === "browser" ? `<button id="pause">${run.state === "paused" ? t("继续","Resume") : t("暂停","Pause")}</button>` : ""}<button id="stop">■ ${t("停止","Stop")}</button>` :
    `<button class="primary" id="start" title="${demoMode() ? t("每秒生成一轮本地样本","Generate one local round per second") : t("按所选方式开始探测","Send probes using the selected mode")}"></button><button id="advanced" aria-controls="advancedPanel" aria-expanded="${advanced}">⚙ ${t("高级","Advanced")}</button>`}
    <button id="export" ${run ? "" : "disabled"}>${t("导出","Export")}</button>${!running && run && conn ? `<button id="retry">${t("复测异常","Retry issues")}</button>` : ""}</div></div>
    ${running ? "" : advancedFields()}<div id="pollError" role="status" ${pollError ? "" : "hidden"}>${e(pollError)}</div>
    <div class="list-tools"><input type="search" id="search" aria-label="${t("搜索节点","Search nodes")}" placeholder="${t("搜索节点…","Search nodes…")}" value="${e(search)}">
    <div class="chips">${Object.entries(labels).map(([key,label]) => `<button data-filter="${key}" aria-pressed="${key === filter}" ${key === "pending" && filter !== key ? "hidden" : ""}>${label}</button>`).join("")}</div>
    <select id="order" aria-label="${t("快捷排序","Sort nodes")}">${options(sortOptions,sort)}</select></div>
    <div class="bulk-selection" id="bulk" hidden><strong></strong><button id="selectAll">${t("全选当前筛选","Select matches")}</button><button id="invert">${t("反选","Invert")}</button><button id="clear">${t("清空","Clear")}</button></div>
    <div class="table-wrap" id="nodeScroll"><table class="nodes"><thead><tr><th><input id="selectMatches" type="checkbox" aria-label="${t("全选当前筛选","Select all matches")}"></th>
    ${headers.map(([key,label]) => `<th><button class="sort-heading" data-sort="${key}">${label} <span></span></button></th>`).join("")}</tr></thead><tbody id="nodeRows"></tbody></table></div></section>`;
}
const renderedCells = new WeakMap();
function refreshTable() {
  const shown = filteredNames(), running = active();
  const count = shown.filter(n => selected.has(n)).length;
  const header = $("selectMatches");
  header.checked = shown.length > 0 && count === shown.length;
  header.indeterminate = count > 0 && count < shown.length;
  header.disabled = running || !shown.length;
  $("bulk").hidden = !selected.size || running;
  $("bulk").querySelector("strong").textContent = t("已选 ", "Selected ") + selected.size + " / 500";
  if ($("start")) {
    const n = selected.size || shown.length;
    $("start").disabled = !conn || !n;
    $("start").textContent = !selected.size && n > 500 ? t("▶ 监测前 500 个节点", "▶ Monitor first 500 nodes") :
      t("▶ 开始监测", "▶ Start monitoring") + " (" + (selected.size ? t("已选 ", "Selected ") : t("当前 ", "Current ")) + n + t(" 节点"," nodes") + ")";
  }
  if ($("retry")) $("retry").disabled = !run.rows.some(r => stats(r.name).fail || stats(r.name).error);
  document.querySelectorAll("[data-filter]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.filter === filter));
    if (b.closest(".chips") && b.dataset.filter === "pending") b.hidden = filter !== "pending";
  });
  const noResults = !selectableNames().some(n => stats(n).tested);
  const displaySort = sort === "best" && noResults ? "name" : sort;
  const order = $("order");
  order.querySelector('[value="custom"]')?.remove();
  if (![...order.options].some(o => o.value === displaySort) || sortDirection < 0) order.add(new Option(t("表头排序","Column order"),"custom"));
  order.value = order.querySelector('[value="custom"]') ? "custom" : displaySort;
  document.querySelectorAll("[data-sort]").forEach(b => {
    const current = b.dataset.sort === displaySort;
    b.parentElement.setAttribute("aria-sort", current ? sortDirection === 1 ? "ascending" : "descending" : "none");
    b.querySelector("span").textContent = current ? sortDirection === 1 ? "↑" : "↓" : "↕";
  });
  const body = $("nodeRows"), existing = new Map([...body.rows].map(tr => [tr.dataset.name,tr]));
  let cursor = body.firstElementChild;
  for (const name of shown) {
    const s = stats(name), bucket = healthBucket(s), state = s.lastState || "pending";
    const audit = t("成功 / 失败 / 错误 / 缺测","OK / failed / errors / gaps") + ": " + [s.ok,s.fail,s.error,s.skipped].join(" / ");
    const cells = [
      `<input type="checkbox" data-select="${e(name)}" aria-label="${e(name)}" ${selected.has(name) ? "checked" : ""} ${running ? "disabled" : ""}>`,
      `<button class="node-name" data-detail="${e(name)}">${e(name)}</button> <small class="protocol">${e(proxies[name]?.type || run?.options.mode?.toUpperCase() || "HTTPS")}</small>${s.streak ? ` <small class="streak">${t("连挂","Fails")}×${s.streak}</small>` : ""}`,
      `<b class="${bucket}" title="${audit}">${pct(s.loss)}</b><small title="${audit}">${t("近20次","Last 20")} ${pct(s.recentLoss)} · ${s.ok}/${s.tested}</small>`,
      `<b>${ms(s.lastMs)}</b><small>${t("均值","Mean")} ${ms(s.mean)}</small>`,
      trend(samples(name)),
      `<span class="status ${e(state)}">${stateText(state)}</span><small title="${e(time(s.lastAt))}">${clock(s.lastAt)}</small>`
    ];
    const tr = existing.get(name) || document.createElement("tr");
    existing.delete(name);
    tr.dataset.name = name;
    const previous = renderedCells.get(tr) || [];
    cells.forEach((html, i) => {
      if (previous[i] !== html) (tr.cells[i] || tr.insertCell()).innerHTML = html;
    });
    renderedCells.set(tr,cells);
    if (tr !== cursor) body.insertBefore(tr,cursor);
    cursor = tr.nextElementSibling;
  }
  existing.forEach(tr => tr.remove());
  if (!shown.length) body.innerHTML = `<tr><td colspan="6" class="empty">${t("没有匹配的节点","No matching nodes")}</td></tr>`;
}
function historyView() {
  return `<section class="panel"><div class="panel-head"><h2>${t("本机观察记录", "Local observations")}</h2><button id="import">${t("导入 JSON", "Import JSON")}</button></div><div class="list-tools"><input id="historySearch" value="${e(historySearch)}" placeholder="${t("节点 / 目标 / 日期", "Node / target / date")}"><select id="historyKind">${options([["all", t("全部任务", "All sessions")], ["quick", t("快速测试", "Quick tests")], ["continuous", t("持续监测", "Monitoring")]], historyKind)}</select></div>${records.filter((r) => (historyKind === "all" || historyKind === "quick" === !!r.quick) && [r.options.target, time(r.started), ...r.rows.map((row) => row.name)].some((v) => String(v).toLowerCase().includes(historySearch.toLowerCase()))).map((r) => `<div class="history-row"><div><b>${e(r.options.target)} · ${r.rows.length} ${t("节点", "nodes")}</b><small>${time(r.started)} · ${stateText(r.state)} · ${e(r.executor)}</small></div><button data-history="${e(r.id)}">${t("查看", "Open")}</button></div>`).join("")}${helperHistory.map((r) => `<div class="history-row"><div>${e(r.options.target)} · ${time(r.started_at)}<small>${t("助手记录", "Helper history")}</small></div><button data-helper-history="${e(r.id)}">${t("查看", "Open")}</button></div>`).join("")}${!records.length && !helperHistory.length ? `<div class="empty">${t("还没有记录。完成第一次观察后会保存在这里。", "Your observations will appear here after your first session.")}</div>` : ""}</section>`;
}
function topology() {
  if (!conn && !snapshot) return landing();
  const groups = Object.entries(proxies).filter(([, p]) => p.all), c = connections[routeIndex] || connections[0], chain = c?.chains ? [...c.chains].reverse() : c?.chain || [];
  return `${dnsTopology(snapshot, config, t)}<section class="panel"><div class="panel-head"><h2>${t("业务流量路径", "Traffic path")}</h2><select id="routeConnection" aria-label="${t("选择连接", "Choose connection")}">${options(connections.map((c2, i) => [i, c2.metadata?.host || c2.host || c2.metadata?.destinationIP || c2.ip || String(i)]), routeIndex)}</select><span class="badge">${c ? t("连接记录", "Connection record") : t("暂无活动连接", "No active connection")}</span></div><div class="route-board">${[[t("来源", "Source"), c?.metadata?.process || c?.process || t("本机", "This device")], [t("处理", "Processing"), "Clash · " + (config.mode || "—")], ...chain.map((n) => [t("连接链", "Chain"), n]), [t("目标", "Destination"), c?.metadata?.host || c?.metadata?.destinationIP || c?.host || c?.ip || "—"]].map(([l, v], i) => `${i ? '<span class="arrow">→</span>' : ""}<button class="route-node" data-route-detail="${e(l + ": " + v)}"><small>${l}</small><strong>${e(v)}</strong></button>`).join("")}</div></section><section class="panel"><div class="panel-head"><h2>${t("策略组", "Proxy groups")}</h2><span class="badge">${groups.length}</span></div><div class="panel-body"><dl class="kv">${groups.map(([n, p]) => `<dt>${e(n)}</dt><dd>${e(p.now || "—")}</dd>`).join("")}</dl></div></section><section class="panel"><div class="panel-head"><h2>${t("活动连接", "Active connections")}</h2><span class="badge">${connections.length}</span></div><div class="table-wrap"><table><thead><tr><th>${t("目标", "Destination")}</th><th>${t("命中规则", "Matched rule")}</th><th>${t("实际链路", "Observed chain")}</th><th>↑ / ↓</th></tr></thead><tbody>${connections.slice(0, 200).map((c2) => `<tr><td>${e(c2.metadata?.host || c2.metadata?.destinationIP || c2.host)}</td><td>${e(c2.rule || "—")}</td><td>${e((c2.chains ? [...c2.chains].reverse() : c2.chain || []).join(" → "))}</td><td>${Math.round((c2.upload || 0) / 1024)} / ${Math.round((c2.download || 0) / 1024)} KB</td></tr>`).join("")}</tbody></table></div></section>`;
}
async function request(path, { method = "GET", body, signal, timeout = 1e4, connection = conn } = {}) {
  const c = connection;
  if (!c || c.kind === "demo") throw Error(t("请先连接", "Connect first"));
  const r = await fetch(c.url + path, { method, headers: { ...c.kind === "helper" ? { "X-Netdash-Token": c.secret } : c.secret ? { Authorization: "Bearer " + c.secret } : {}, ...body ? { "Content-Type": "application/json" } : {} }, body: body ? JSON.stringify(body) : void 0, signal: signal || AbortSignal.timeout(timeout), cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer", targetAddressSpace: "loopback" });
  let data;
  try {
    data = await r.json();
  } catch {
    throw Error(t("接口返回无效 JSON", "Invalid JSON from controller"));
  }
  return { status: r.status, data };
}
async function api(path, opts) {
  const r = await request(path, opts);
  if (r.status >= 400) throw Error(r.data.error || r.data.message || "HTTP " + r.status);
  return r.data;
}
async function refresh() {
  const source = conn;
  if (!source || demoMode()) return;
  try {
    if (conn.kind === "helper") {
      const [cat, snap, health] = await Promise.all([api("/api/nodes"), api("/api/snapshot"), api("/health").catch(() => null)]);
      if (source !== conn) return;
      helperVersion = typeof health?.version === "string" ? health.version : null;
      if (draft.mode === "https" && !httpsWorkers().includes(draft.workers)) draft.workers = 4;
      proxies = Object.fromEntries(cat.nodes.map((n) => [n.name, { type: n.type }]));
      for (const [n, g] of Object.entries(cat.groups)) proxies[n] = { all: g.members, now: g.selected, type: g.type };
      snapshot = snap;
      config = snap.clash;
      connections = snap.connections || [];
      await pollHelper();
      if (run?.executor === "helper" && run.state === "running") viewingRecord = false;
    } else {
      const [p, c, k] = await Promise.all([api("/proxies"), api("/configs"), api("/connections")]);
      if (source !== conn) return;
      proxies = p.proxies;
      config = c;
      connections = k.connections || [];
    }
    error = "";
    render();
  } catch (err) {
    if (source !== conn) return;
    error = t("连接读取失败：", "Connection read failed: ") + err.message;
    render();
  }
}
function resetWorkspace() {
  clearTimeout(timer);
  clearTimeout(resultTimer);
  resultTimer = null;
  conn = null;
  snapshot = null;
  proxies = {};
  config = {};
  connections = [];
  run = null;
  demoRows.clear();
  selected.clear();
  helperHistory = [];
  helperVersion = null;
  helperSavedAt = 0;
  helperRead++;
  syncedAt = null;
  pollError = error = detailName = search = scope = "";
  routeIndex = 0;
  viewingRecord = advanced = false;
  filter = "all";
  sort = "best";
  sortDirection = 1;
  tab = "continuous";
  Object.assign(draft, defaultDraft);
  sessionStorage.removeItem("net-connection");
}
function removeDemoParam() {
  const url = new URL(location.href);
  url.searchParams.delete("demo");
  if (url.href !== location.href) window.history.replaceState(null, "", url);
}
function enterDemo() {
  if (busy || (active() && !demoMode())) return;
  if ($("connect").open) $("connect").close();
  if (demoMode()) return;
  resetWorkspace();
  const now = Date.now(), data = createDemo(now);
  conn = {kind: "demo"};
  proxies = data.proxies;
  snapshot = data.snapshot;
  config = snapshot.clash;
  connections = snapshot.connections;
  demoRows = new Map(data.rows.map(row => [row.name, row]));
  run = {id: "demo-preview", executor: "demo", started: now - 23 * 15000, finished: now,
    state: "done", options: {mode:"https", interval:15, target:"cloudflare"}, rows:data.rows};
  syncedAt = now;
  if (page === "history") page = "monitor";
  render();
}
function exitDemo() {
  resetWorkspace();
  removeDemoParam();
  render();
}
function startDemo(names, opts) {
  const now = Date.now(), rows = names.map(name => demoRows.get(name));
  const session = {id: "demo-" + now, executor: "demo", started: now, round: 0, quick: tab === "quick",
    options: {...opts, interval:1}, state: "running", rows};
  run = session;
  function tick() {
    if (run !== session || !demoMode() || !active()) return;
    const at = Date.now();
    for (const row of rows) {
      row.nextStep ??= 24;
      append(row, demoSample(row.index, row.nextStep++, at));
    }
    syncedAt = at;
    session.round++;
    if ((opts.rounds && session.round >= opts.rounds) || (opts.duration && at - now >= opts.duration * 1000)) {
      stop("done");
    } else {
      updateResults();
      timer = setTimeout(tick, 1000);
    }
  }
  timer = setTimeout(tick, 1000);
}
function connectDialog() {
  if (busy || (active() && conn.kind === "direct")) {
    toast(t("请先停止当前任务再管理连接", "Stop the current session before changing connections"));
    return;
  }
  const dialog = $("connect");
  const origin = location.origin;
  const preferHelper = origin === "http://127.0.0.1:17890" || run?.executor === "helper";
  const controller = conn?.kind === "direct" ? conn.url : "http://127.0.0.1:9090";
  dialog.innerHTML = `<button class="close" data-close aria-label="${t("关闭","Close")}">✕</button><h2>${t("连接我的本机", "Connect my device")}</h2>
    <details class="connection-card" name="method" ${preferHelper ? "" : "open"}><summary>${t("网页直连 Clash / Mihomo", "Direct Clash / Mihomo connection")}</summary>
    <form id="connectForm"><label class="field">${t("控制器地址", "Controller URL")}<input id="url" required value="${e(controller)}"></label>
    <div class="port-chips">${[9090,9097].map(port => `<button type="button" data-port="${port}">127.0.0.1:${port}</button>`).join("")}</div>
    <label class="field">Secret <input id="secret" type="password" autocomplete="off" placeholder="${t("可选","Optional")}"></label>
    <button class="primary">${t("连接并验证","Connect & verify")}</button></form>
    <details class="cors"><summary>${t("配置 CORS 权限", "Configure CORS")}</summary><pre id="yaml"></pre><button id="copyYaml">${t("一键复制 YAML", "Copy YAML")}</button></details></details>
    <details class="connection-card" name="method" ${preferHelper ? "open" : ""}><summary>${t("Mac 本地助手", "Mac local helper")} <small>${t("推荐长时监测", "For long sessions")}</small></summary>
    <p>${t("后台持续监测、入口 ICMP 与系统 DNS。需要 Python 3.9+。", "Background monitoring, ingress ICMP and system DNS. Requires Python 3.9+.")}</p>
    <a href="https://github.com/cookyecat/Test-Your-Clash/releases/latest" target="_blank" rel="noreferrer">${t("下载助手", "Download helper")}</a> <button id="pair">${t("启动并授权", "Launch & authorize")}</button></details>
    <details class="connection-card" name="method"><summary>${t("零 CORS 本机模式", "Same-origin local mode")} <small>external-ui</small></summary>
    <p>${t("将构建好的 index.html 放入 Mihomo 的 external-ui 目录，打开控制器地址的 /ui/，再用同一地址直连。", "Place the built index.html in Mihomo’s external-ui directory. Open /ui/ on the controller and connect using that same origin.")}</p></details>
    <p id="connectionError" role="status"></p><button class="demo-link" data-demo>${t("暂不配置，先进入 156 节点实时演示 →","Try live demo (156 nodes) →")}</button>
    ${conn && !demoMode() ? `<button id="disconnect">${t("断开连接","Disconnect")}</button>` : ""}`;
  const attempt = new AbortController();
  dialog.onclose = () => attempt.abort();
  dialog.showModal();
  dialog.querySelector("[data-close]").onclick = () => dialog.close();
  dialog.querySelector("[data-demo]").onclick = enterDemo;
  const updateYaml = () => {
    let port = 9090;
    try {
      const url = new URL($("url").value);
      port = url.port || (url.protocol === "https:" ? 443 : 80);
    } catch {}
    $("yaml").textContent = 'external-controller: 127.0.0.1:' + port + '\nexternal-controller-cors:\n  allow-origins:\n    - "' + origin + '"\n  allow-private-network: true';
  };
  updateYaml();
  $("url").oninput = updateYaml;
  dialog.querySelectorAll("[data-port]").forEach(b => b.onclick = () => {
    $("url").value = "http://127.0.0.1:" + b.dataset.port;
    updateYaml();
  });
  $("copyYaml").onclick = async () => {
    try {
      await navigator.clipboard.writeText($("yaml").textContent);
      $("copyYaml").textContent = t("已复制","Copied");
    } catch {
      const range = document.createRange();
      range.selectNodeContents($("yaml"));
      getSelection().removeAllRanges();
      getSelection().addRange(range);
      $("connectionError").textContent = t("已选中 YAML，可按复制快捷键。","YAML selected. Use your copy shortcut.");
    }
  };
  function switchToLocal() {
    if (demoMode()) exitDemo();
    $("connectForm").querySelector(".primary").disabled = $("pair").disabled = true;
    $("connectionError").textContent = "";
  }
  function unlock() {
    if (!attempt.signal.aborted) $("connectForm").querySelector(".primary").disabled = $("pair").disabled = false;
  }
  async function accept(candidate) {
    if (attempt.signal.aborted) return;
    resetWorkspace();
    conn = candidate;
    sessionStorage.setItem("net-connection", JSON.stringify(candidate));
    dialog.close();
    render();
    await refresh();
  }
  $("connectForm").onsubmit = async ev => {
    ev.preventDefault();
    try {
      const u = new URL($("url").value);
      if (!["http:", "https:"].includes(u.protocol) || u.username || u.password || u.search || u.hash) throw Error(t("控制器地址无效","Invalid controller URL"));
      const candidate = {kind:"direct", url:u.href.replace(/\/$/, ""), secret:$("secret").value};
      switchToLocal();
      const opts = {connection:candidate, signal:AbortSignal.any([attempt.signal,AbortSignal.timeout(10000)])};
      await api("/version", opts);
      const p = await api("/proxies", opts);
      if (!p.proxies) throw Error(t("缺少节点列表","Missing proxies"));
      await accept(candidate);
    } catch (err) {
      if (!attempt.signal.aborted) $("connectionError").textContent = err.message + " · " + t("检查地址、Secret、CORS 和本地网络权限。", "Check URL, secret, CORS and local-network permissions.");
    } finally { unlock(); }
  };
  $("pair").onclick = async () => {
    switchToLocal();
    try { await pair(attempt.signal, accept); } finally { unlock(); }
  };
  if ($("disconnect")) $("disconnect").onclick = () => {
    resetWorkspace();
    dialog.close();
    render();
  };
}
async function pair(signal, accept) {
  if (location.protocol !== "https:") {
    location.href = "netstatus://open";
    $("connectionError").textContent = t("助手将在新窗口打开已授权的本机面板。","The helper will open an authorized local dashboard in a new window.");
    return;
  }
  const challenge = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  location.href = "netstatus://connect?origin=" + encodeURIComponent(location.origin) + "&challenge=" + challenge;
  $("connectionError").textContent = t("请在 Mac 上核对来源并授权…", "Confirm the website origin on your Mac…");
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    if (signal.aborted) return;
    try {
      const r = await fetch("http://127.0.0.1:17890/api/pair", { headers: { "X-Netdash-Challenge": challenge }, signal: AbortSignal.any([signal,AbortSignal.timeout(2000)]) }), d = await r.json();
      if (r.ok && d.token) {
        await accept({kind:"helper", url:"http://127.0.0.1:17890", secret:d.token});
        return;
      }
    } catch {
    }
  }
  $("connectionError").textContent = t("连接超时，请检查助手和浏览器权限。", "Connection timed out. Check the helper and browser permissions.");
}
function persist(flush = false) {
  if (!run || run.executor === "demo") return;
  pendingSaves.set(run.id, run);
  if (persistTimer && !flush) return;
  clearTimeout(persistTimer);
  const commit = () => {
    persistTimer = null;
    const jobs = [...pendingSaves.values()];
    pendingSaves.clear();
    Promise.all(jobs.map(save)).then(() => history()).then((h) => records = h).catch(() => {
      error = t("无法保存历史，请导出当前结果。", "History storage unavailable. Export the current results.");
    });
  };
  if (flush) commit();
  else persistTimer = setTimeout(commit, 500);
}
async function start() {
  if (busy || active()) return;
  if (!conn) return toast(t("请先连接", "Connect first"));
  const candidates = selected.size ? [...selected] : filteredNames();
  if (!candidates.length) return;
  const names = candidates.slice(0, 500);
  if (candidates.length > 500) toast(t("按当前排序监测前 500 个节点", "Monitoring the first 500 nodes in this order"));
  const opts = { mode: tab === "quick" || conn.kind !== "helper" ? "https" : draft.mode, target: $("target").value, interval: +$("interval").value, timeout: +$("timeout").value, workers: +$("workers").value, duration: tab === "quick" ? 0 : +$("duration").value, rounds: tab === "quick" ? 3 : 0 };
  if (!Number.isSafeInteger(opts.duration) || opts.duration < 0) return toast(t("时长须为非负整数秒","Enter a duration in whole seconds, zero or greater"));
  busy = true;
  if (conn.kind === "direct" && navigator.locks) {
    const granted = await new Promise((resolve) => {
      navigator.locks.request("net-monitor:" + conn.url, { ifAvailable: true }, (lock) => {
        resolve(!!lock);
        if (lock) return new Promise((r) => releaseLock = r);
      });
    });
    if (!granted) {
      busy = false;
      return toast(t("其他标签页正在测试此控制器", "Another tab is testing this controller"));
    }
  }
  try {
    if (conn.kind === "demo") {
      startDemo(names, opts);
    } else if (conn.kind === "helper") {
      const body = { consent: true, nodes: names, source: "nodes", mode: opts.mode, target: opts.target, timeout_ms: opts.timeout, concurrency: opts.workers, interval_seconds: opts.interval, duration_seconds: opts.duration, rounds: 3, group: "", purpose: "custom" };
      await api(tab === "quick" ? "/api/stability/start" : "/api/monitor/start", { method: "POST", body });
      await pollHelper(tab === "quick");
    } else {
      run = { id: crypto.randomUUID(), started: Date.now(), executor: "browser", quick: tab === "quick", fingerprint: fingerprint(proxies, config), state: "running", options: opts, rows: names.map((name) => ({ name, due: Date.now(), samples: [], totals: { ok: 0, fail: 0, error: 0, skipped: 0, tested: 0 } })) };
      persist();
      schedule();
    }
    viewingRecord = false;
    render();
  } catch (err) {
    releaseLock?.();
    releaseLock = null;
    toast(err.message);
  } finally {
    busy = false;
  }
}
function schedule() {
  clearTimeout(timer);
  if (!run || run.executor !== "browser" || run.state !== "running") return;
  const r = run, now = Date.now(), o = r.options;
  if (o.duration && now - r.started >= o.duration * 1e3) {
    stop("done");
    return;
  }
  if (o.rounds && r.rows.every((row) => (row.totals.tested + row.totals.error) >= o.rounds)) {
    stop("done");
    return;
  }
  const due = r.rows.filter((row) => !inflight.has(row.name) && row.due <= now && (!o.rounds || (row.totals.tested + row.totals.error) < o.rounds)).sort((a, b) => a.due - b.due);
  while (inflight.size < o.workers && due.length) {
    const row = due.shift(), control = new AbortController();
    inflight.set(row.name, control);
    if (now - row.due >= o.interval * 1e3) append(row, { state: "skipped", at: now, reason: "Missed interval" });
    measure(r, row, control);
  }
  const waiting = r.rows.filter(row => !inflight.has(row.name) && (!o.rounds || row.totals.tested + row.totals.error < o.rounds));
  const next = Math.min(...waiting.map(row => row.due), o.duration ? r.started + o.duration * 1000 : Infinity);
  if (Number.isFinite(next) && (inflight.size < o.workers || o.duration)) {
    const wake = inflight.size < o.workers ? next : r.started + o.duration * 1000;
    timer = setTimeout(schedule, Math.min(2147483647,Math.max(0,wake-Date.now())));
  }
}
function append(row, s) {
  row.samples.push(s);
  if (row.totals) {
    row.totals[s.state]++;
    if (["ok", "fail"].includes(s.state)) row.totals.tested++;
  }
  const limit = Math.max(1, Math.floor(1e5 / (run?.rows.length || 1)));
  row.samples = row.samples.filter((s2) => s2.at > Date.now() - 864e5).slice(-limit);
}
async function measure(r, row, control) {
  let sample;
  try {
    const p = targets[r.options.target], q = new URLSearchParams({ url: p.url, expected: p.expected, timeout: r.options.timeout });
    const result = await request("/proxies/" + encodeURIComponent(row.name) + "/delay?" + q, { signal: AbortSignal.any([control.signal, AbortSignal.timeout(r.options.timeout + 3e3)]) });
    sample = classify(result.status, result.data);
  } catch (err) {
    sample = { state: control.signal.aborted ? "skipped" : "error", reason: err.message };
  } finally {
    if (run === r) {
      append(row, { ...sample, at: Date.now() });
      row.due = nextDue(row.due, Date.now(), r.options.interval * 1e3);
      persist();
      if (sample.state === "error" && r.state === "running") {
        error = t("控制接口异常，任务已中断；未计为节点失败。", "Controller error interrupted this session; not counted as a node failure.");
        stop("interrupted");
      }
      syncedAt = Date.now();
      updateResults();
    }
    if (inflight.get(row.name) === control) inflight.delete(row.name);
    if (run === r && r.state === "running") {
      clearTimeout(timer);
      timer = setTimeout(schedule,0);
    }
  }
}
function updateResults() {
  if (resultTimer) return;
  resultTimer = setTimeout(() => {
    resultTimer = null;
    if (!$("nodeRows")) return;
    if (Boolean($("stop")) !== Boolean(active())) return render();
    indexRows();
    $("summary").innerHTML = summary();
    $("pollError").textContent = pollError;
    $("pollError").hidden = !pollError;
    refreshTable();
  }, run?.executor === "helper" ? 0 : 500);
}
async function stop(state = "cancelled") {
  clearTimeout(timer);
  for (const c of inflight.values()) c.abort();
  if (run?.executor === "helper" && active()) {
    try {
      await api(run.quick ? "/api/stability/stop" : "/api/monitor/stop", { method: "POST", body: { id: run.id } });
      await pollHelper(run.quick);
      render();
      return;
    } catch (err) {
      toast(err.message);
      return;
    }
  }
  releaseLock?.();
  releaseLock = null;
  if (run) {
    run.state = state;
    run.finished = Date.now();
    syncedAt = run.finished;
    persist(true);
  }
  render();
}
function pause() {
  if (run?.executor !== "browser" || !active()) return;
  if (run.state === "running") {
    run.state = "paused";
    clearTimeout(timer);
    for (const c of inflight.values()) c.abort();
  } else {
    run.state = "running";
    for (const row of run.rows) {
      append(row, { state: "skipped", at: Date.now(), reason: "Resumed after pause" });
      row.due = Date.now();
    }
    schedule();
  }
  persist();
  render();
}
async function pollHelper(quick = run?.quick || false, id, incremental = false) {
  const source = conn;
  if (source?.kind !== "helper") return;
  const requestId = ++helperRead;
  const query = new URLSearchParams();
  if (!quick) {
    query.set("view","live");
    if (id) query.set("id",id);
    if (id && detailName) query.set("node",detailName);
    else if (incremental && !id && run?.executor === "helper" && run.cursor) query.set("since",run.cursor);
  }
  const pollingQuick = quick && run?.quick && run.state === "running";
  const data = await api(quick ? pollingQuick ? "/api/stability?history=0" : "/api/stability" : "/api/monitor?" + query);
  if (source !== conn || requestId !== helperRead) return false;
  const recovered = Boolean(pollError);
  pollError = "";
  if (data.unchanged) return recovered;
  if (data.changed_rows) {
    const changed = new Map(data.changed_rows.map(row => [row.name,row]));
    const metric = run.options.mode === "icmp" ? "icmp" : "https";
    run = {...run, cursor:data.cursor, round:data.round, roundsCompleted:data.rounds_completed,
      rows:run.rows.map(row => changed.has(row.name) ? helperRow(changed.get(row.name),metric,row) : row)};
  } else {
    const j = quick ? data.job : data.monitor;
    if (data.history_included !== false) helperHistory = data.history || [];
    if (!j) return recovered;
    const metric = j.options.mode === "icmp" ? "icmp" : "https";
    const previous = run?.executor === "helper" && j.id === run.id ? new Map(run.rows.map(row => [row.name,row])) : new Map();
    run = {id:j.id, executor:"helper", quick, cursor:j.cursor, round:j.round, roundsCompleted:j.rounds_completed,
      state:j.state, started:Date.parse(j.started_at), finished:j.finished_at ? Date.parse(j.finished_at) : null,
      options:{mode:j.options.mode, target:j.options.target, interval:j.options.interval_seconds, timeout:j.options.timeout_ms,
        duration:j.options.duration_seconds, rounds:j.options.rounds},
      rows:j.rows.map(row => helperRow(row,metric,previous.get(row.name)))};
    if (!previous.size) helperSavedAt = 0;
  }
  syncedAt = Date.now();
  if (run.state !== "running" || syncedAt-helperSavedAt >= 15000) {
    persist();
    helperSavedAt = syncedAt;
  }
  return true;
}
async function showDetail(name) {
  detailName = name;
  if (conn?.kind === "helper" && run?.executor === "helper" && !viewingRecord && rowIndex.has(name)) {
    try {
      await pollHelper(run.quick, run.id);
      indexRows();
    } catch {
    }
  }
  const s = stats(name), ss = samples(name), lat = ss.filter((s2) => s2.state === "ok" && Number.isFinite(s2.ms)), max = Math.max(100, ...lat.map((s2) => s2.ms)), x = (i) => 20 + i * 500 / Math.max(1, ss.length - 1), y = (v) => 145 - 125 * v / max;
  let parts = [], part = [];
  ss.forEach((s2, i) => {
    if (s2.state === "ok" && Number.isFinite(s2.ms)) part.push(x(i) + "," + y(s2.ms));
    else {
      if (part.length) parts.push(part);
      part = [];
    }
  });
  if (part.length) parts.push(part);
  $("detail").innerHTML = `<button class="close" data-close aria-label="${t("关闭","Close")}">✕</button><div class="eyebrow">${t("节点详情","Node detail")}</div><h2>${e(name)}</h2><p>${t("可查询窗口内的成功延迟，失败和缺测处断开。", "Successful latency within the available window. Failures and gaps break the line.")}</p><div class="metrics"><div class="metric"><small>${t("探测成功率", "Probe success")}</small><strong>${s.rate === null ? "—" : s.rate.toFixed(1) + "%"}</strong><p>${s.ok}/${s.tested}</p></div><div class="metric"><small>P50 / P95</small><strong style="font-size:18px">${ms(s.p50)} / ${ms(s.p95)}</strong></div></div><svg class="chart" viewBox="0 0 540 170" role="img" aria-label="${t("延迟波形","Latency chart")}"><path d="M20 20V145H520" fill="none" stroke="#dbe4db"/><text x="25" y="15">${Math.round(max)} ms</text>${[["P50",s.p50],["P95",s.p95]].filter(([,v]) => Number.isFinite(v)).map(([label,v]) => `<line x1="20" x2="510" y1="${y(v)}" y2="${y(v)}" stroke="${label === "P95" ? "#a76b13" : "#547e94"}" stroke-dasharray="4 4"><title>${label} · ${ms(v)}</title></line>`).join("")}${parts.map((p) => `<polyline points="${p.join(" ")}" fill="none" stroke="#138365" stroke-width="2"/>`).join("")}${ss.map((s2, i) => s2.state === "ok" ? `<circle cx="${x(i)}" cy="${y(s2.ms)}" r="2" fill="#138365"/>` : `<text x="${x(i)}" y="155">${s2.state === "fail" ? "×" : "·"}</text>`).join("")}</svg>${trend(ss)}<p>${t("最近采样", "Recent samples")}</p><div class="table-wrap"><table><tbody>${ss.slice(-30).reverse().map((s2) => `<tr><td>${time(s2.at)}</td><td>${stateText(s2.state)}</td><td>${ms(s2.ms)}</td><td>${e(s2.reason || "")}</td></tr>`).join("")}</tbody></table></div>`;
  $("detail").onclose = () => { detailName = ""; };
  $("detail").querySelector("[data-close]").onclick = () => $("detail").close();
  if (!$("detail").open) $("detail").showModal();
}
function download(name, data, type) {
  const a = document.createElement("a"), u = URL.createObjectURL(new Blob([data], { type }));
  a.href = u;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(u), 2e3);
}
function wire() {
  $("app").onclick = ev => {
    const button = ev.target.closest("button");
    if (!button) return;
    if (button.dataset.detail) showDetail(button.dataset.detail);
    if (button.dataset.filter) {
      filter = button.dataset.filter;
      refreshTable();
      $("nodeScroll").scrollTop = 0;
    }
  };
  if ($("nodeRows")) $("nodeRows").onchange = ev => {
    if (ev.target.matches("[data-select]")) {
      changeSelection([ev.target.dataset.select], ev.target.checked ? "add" : "remove");
      ev.target.checked = selected.has(ev.target.dataset.select);
    }
  };
  if ($("selectMatches")) $("selectMatches").onchange = ev => {
    changeSelection(filteredNames(), ev.target.checked ? "add" : "remove");
    refreshTable();
  };
  document.querySelectorAll("[data-sort]").forEach(button => button.onclick = () => {
    const key = button.dataset.sort;
    sortDirection = sort === key ? -sortDirection : ["status","recentLoss","loss"].includes(key) ? -1 : 1;
    sort = key;
    refreshTable();
  });
  if ($("order")) $("order").onchange = ev => {
    sort = ev.target.value;
    sortDirection = 1;
    refreshTable();
  };
  document.querySelectorAll("[data-dns-detail]").forEach((b) => b.onclick = () => {
    const d = JSON.parse(b.dataset.dnsDetail);
    $("detail").innerHTML = `<button class="close" aria-label="${t("关闭", "Close")}">✕</button><div class="eyebrow">${t("DNS 配置","DNS configuration")}</div><h2>${e(d.title)}</h2><pre>${e(d.detail)}</pre>`;
    $("detail").querySelector("button").onclick = () => $("detail").close();
    $("detail").showModal();
  });
  if ($("routeConnection")) $("routeConnection").onchange = (ev) => {
    routeIndex = +ev.target.value;
    render();
  };
  document.querySelectorAll("[data-route-detail]").forEach((b) => b.onclick = () => {
    $("detail").innerHTML = '<button class="close">✕</button><h2>' + e(b.dataset.routeDetail) + "</h2><p>" + t("来源：控制器活动连接记录", "Source: controller active connection record") + "</p>";
    $("detail").querySelector("button").onclick = () => $("detail").close();
    $("detail").showModal();
  });
  if ($("historySearch")) $("historySearch").oninput = (ev) => {
    historySearch = ev.target.value;
    const pos = ev.target.selectionStart;
    render();
    $("historySearch").focus();
    $("historySearch").setSelectionRange(pos, pos);
  };
  if ($("historyKind")) $("historyKind").onchange = (ev) => {
    historyKind = ev.target.value;
    render();
  };
  for (const id of ["target", "duration", "interval", "timeout", "workers"]) if ($(id)) $(id).onchange = (ev) => {
    draft[id] = id === "target" ? ev.target.value : +ev.target.value;
    if (id === "duration") {
      const button = document.querySelector('[data-preset="continuous"]');
      button.textContent = continuousLabel();
    }
  };
  document.querySelectorAll("[data-page]").forEach(b => b.onclick = async () => {
    page = b.dataset.page;
    if (page === "history" && !historyLoaded) await readHistory();
    render();
  });
  document.querySelectorAll("[data-preset]").forEach(b => b.onclick = () => {
    const preset = b.dataset.preset, mode = preset === "icmp" ? "icmp" : "https";
    if (draft.mode !== mode) Object.assign(draft, mode === "icmp" ? {interval:1,timeout:1000,workers:32} : {interval:15,timeout:5000,workers:httpsWorkers().includes(16) ? 16 : 4});
    draft.mode = mode;
    tab = preset === "quick" ? "quick" : "continuous";
    render();
  });
  document.querySelectorAll("[data-connect]").forEach(b => b.onclick = connectDialog);
  document.querySelectorAll("[data-demo]").forEach(b => b.onclick = enterDemo);
  if ($("exitDemo")) $("exitDemo").onclick = exitDemo;
  if ($("connectButton")) $("connectButton").onclick = connectDialog;
  if ($("advanced")) $("advanced").onclick = () => {
    advanced = !advanced;
    $("advancedPanel").hidden = !advanced;
    $("advanced").setAttribute("aria-expanded", String(advanced));
  };
  $("language").onclick = () => {
    lang = lang === "zh" ? "en" : "zh";
    localStorage.setItem("net-lang", lang);
    render();
  };
  if ($("refresh")) $("refresh").onclick = refresh;
  const actions = {
    start,
    stop: () => stop(),
    pause,
    new: () => {
      if (active()) return;
      run = null;
      advanced = false;
      viewingRecord = false;
      selected.clear();
      render();
    },
    retry: () => {
      const issues = run.rows.filter(r => stats(r.name).fail > 0 || stats(r.name).error > 0);
      if (!issues.length) return;
      selected = new Set(issues.map(r => r.name));
      start();
    },
    selectAll: () => changeSelection(filteredNames()),
    invert: () => changeSelection(filteredNames(), "invert"),
    clear: () => {
      if (active()) return;
      selected.clear();
      render();
    },
    export: () => {
      if (!run) return;
      download("observation-" + run.id + ".json", JSON.stringify(run, null, 2), "application/json");
      download("summary-" + run.id + ".csv", csv([["node","mode","valid","ok","failed","failure_pct","recent_20_failure_pct","errors","gaps","current_failure_streak"], ...run.rows.map(r => {const s=stats(r.name);return [r.name,run.options.mode || "https",s.tested,s.ok,s.fail,s.loss,s.recentLoss,s.error,s.skipped,s.streak];})]), "text/csv");
      download("samples-" + run.id + ".csv", csv([["node", "timestamp", "state", "latency_ms", "reason"], ...run.rows.flatMap((r) => r.samples.map((s) => [r.name, new Date(s.at).toISOString(), s.state, s.ms, s.reason]))]), "text/csv");
    }
  };
  for (const [id, fn] of Object.entries(actions)) if ($(id)) $(id).onclick = fn;
  if ($("search")) $("search").oninput = (ev) => {
    search = ev.target.value;
    refreshTable();
    $("nodeScroll").scrollTop = 0;
  };
  if ($("scope")) $("scope").onchange = ev => {
    scope = ev.target.value;
    viewingRecord = false;
    render();
  };
  document.querySelectorAll("[data-history]").forEach((b) => b.onclick = () => {
    if (active()) return toast(t("请先停止当前任务", "Stop the active session first"));
    run = structuredClone(records.find((r) => r.id === b.dataset.history));
    page = "monitor";
    viewingRecord = true;
    selected.clear();
    scope = search = "";
    filter = "all";
    render();
  });
  document.querySelectorAll("[data-helper-history]").forEach((b) => b.onclick = async () => {
    if (active()) return;
    await pollHelper(false, b.dataset.helperHistory);
    page = "monitor";
    viewingRecord = run?.state !== "running";
    selected.clear();
    scope = search = "";
    filter = "all";
    render();
  });
  if ($("import")) $("import").onclick = () => {
    if (active()) return toast(t("请先停止当前任务再导入快照", "Stop the active session before importing a snapshot"));
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".json";
    input.onchange = async () => {
      try {
        const f = input.files[0];
        if (f.size > 8e6) throw Error(t("文件上限为 8 MB","Maximum file size is 8 MB"));
        const d = JSON.parse(await f.text());
        if (d.schema === "network-dashboard/v1" && d.system && d.clash) {
          resetWorkspace();
          snapshot = d;
          config = d.clash;
          connections = d.connections || [];
          proxies = Object.fromEntries((d.groups || []).map((g) => [g.name, { all: [], now: g.selected }]));
          page = "topology";
          error = t("导入快照 · 非实时数据", "Imported snapshot · not live");
          render();
          return;
        }
        if (!d.id || !Number.isFinite(d.started) || !Array.isArray(d.rows) || d.rows.length > 500 || !d.options) throw Error(t("不支持的观察记录格式","Unsupported observation format"));
        for (const r of d.rows) if (typeof r.name !== "string" || !Array.isArray(r.samples) || r.samples.length > 1e5) throw Error(t("节点记录无效","Invalid node records"));
        d.state = "interrupted";
        d.executor = "import";
        await save(d);
        records = await history();
        render();
      } catch (err) {
        toast(err.message);
      }
    };
    input.click();
  };
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden && run?.executor === "browser" && run.state === "running") pause();
});
window.addEventListener("pagehide", () => {
  if (run?.executor === "browser" && active()) {
    run.state = "interrupted";
    run.finished = Date.now();
    persist(true);
  }
});
setInterval(async () => {
  const current = run;
  if (viewingRecord || !conn || conn.kind !== "direct" || current?.state !== "running" || document.hidden) return;
  try {
    const [p, c] = await Promise.all([api("/proxies"), api("/configs")]);
    if (run === current && fingerprint(p.proxies, c) !== current.fingerprint) {
      error = t("控制器配置已变化，请重新开始观察。", "Controller configuration changed. Start a new observation.");
      await stop("interrupted");
    }
  } catch {
    if (run === current) {
      error = t("无法校验控制器环境，任务已中断。", "Controller environment could not be verified. Session interrupted.");
      await stop("interrupted");
    }
  }
}, 1e4);
setInterval(async () => {
  if (document.hidden) return;
  if (active() && $("taskTiming")) $("taskTiming").textContent = taskTiming();
  if (viewingRecord || conn?.kind !== "helper" || busy || helperPolling) return;
  if (run?.executor === "helper" && run.state === "running") {
    try {
      helperPolling = true;
      if (await pollHelper(run.quick,undefined,true)) updateResults();
    } catch (err) {
      pollError = err.message;
      updateResults();
    } finally { helperPolling = false; }
  }
}, 1000);
async function readHistory() {
  try {
    records = await history();
    for (const r of records) if (r.executor === "browser" && ["running", "paused"].includes(r.state)) {
      r.state = "interrupted";
      await save(r);
    }
  } catch {
    error = t("浏览器存储不可用，结果仅保留在本页。", "Browser storage unavailable; results remain in this page only.");
  }
  historyLoaded = true;
}
let historyLoaded = false;
async function init() {
  if (new URLSearchParams(location.search).get("demo") === "1") {
    enterDemo();
    return;
  }
  await readHistory();
  try {
    conn = JSON.parse(sessionStorage.getItem("net-connection") || "null");
    const h = new URLSearchParams(location.hash.slice(1));
    if (h.get("token") && location.hostname === "127.0.0.1") {
      conn = { kind: "helper", url: location.origin, secret: h.get("token") };
      sessionStorage.setItem("net-connection", JSON.stringify(conn));
      window.history.replaceState(null, "", location.pathname);
    }
  } catch {
  }
  render();
  if (conn) await refresh();
}
init();
