"use strict";
// philonitor timeline GUI. All untrusted strings (process names, args,
// filenames, raw JSON) are inserted with textContent / createElement, never
// innerHTML, so crafted telemetry cannot run script in the analyst's browser.

const $ = (id) => document.getElementById(id);
let timer = null, selected = null, view = "timeline";

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function cell(text, cls) { return el("td", cls, text); }

function fmtTime(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return iso;
  const p = (n, w = 2) => String(n).padStart(w, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ` +
    `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}
function fmtKB(kb) {
  if (kb >= 1024 * 1024) return (kb / 1024 / 1024).toFixed(1) + "G";
  if (kb >= 1024) return (kb / 1024).toFixed(1) + "M";
  return kb + "K";
}

// --------------------------------------------------------- tab switching
function setView(v) {
  view = v;
  for (const t of document.querySelectorAll(".tab")) t.classList.toggle("active", t.dataset.view === v);
  for (const s of document.querySelectorAll(".view")) s.classList.toggle("hidden", s.id !== "view-" + v);
  refresh();
}
function refresh() {
  if (view === "timeline") loadTimeline();
  else if (view === "processes") loadProcesses();
  else if (view === "connections") loadConnections();
  else if (view === "hosts") loadHosts();
  else if (view === "trends") loadTrends();
  else if (view === "exclusions") loadExclusions();
}

// --------------------------------------------------------------- timeline
function tlQuery() {
  const p = new URLSearchParams();
  const q = $("q").value.trim(); if (q) p.set("q", q);
  const kind = $("kind").value; if (kind) p.set("kind", kind);
  const sev = $("sev").value; if (sev) p.set("min_severity", sev);
  const type = $("type").value.trim(); if (type) p.set("type", type);
  const pid = $("pid").value.trim(); if (pid) p.set("pid", pid);
  p.set("limit", $("limit").value);
  return p.toString();
}
async function loadTimeline() {
  let data;
  try { data = await (await fetch("/api/events?" + tlQuery())).json(); }
  catch { $("meta").textContent = "connection lost — is philonitor running?"; return; }
  const rows = $("rows"); rows.textContent = "";
  $("meta").textContent = `${data.matched} match${data.matched === 1 ? "" : "es"} of ${data.total} in buffer` +
    (data.matched > data.records.length ? ` — showing newest ${data.records.length}` : "");
  if (!data.records.length) {
    const tr = el("tr"), td = el("td", "empty", "no matching records"); td.colSpan = 7; tr.appendChild(td); rows.appendChild(tr);
  }
  for (const r of data.records) {
    const tr = el("tr");
    tr.appendChild(cell(fmtTime(r.time), "nowrap"));
    tr.appendChild(cell(r.kind, "kind-" + r.kind));
    const sevTd = el("td");
    if (r.severity) sevTd.appendChild(el("span", "badge sev-" + r.severity, r.severity));
    if (r.excluded) { sevTd.appendChild(document.createTextNode(" ")); sevTd.appendChild(el("span", "badge excluded", "excl")); }
    tr.appendChild(sevTd);
    tr.appendChild(cell(r.type || ""));
    tr.appendChild(cell(r.pid ? String(r.pid) : "", "nowrap"));
    tr.appendChild(cell(r.comm || ""));
    tr.appendChild(cell(r.summary || "", "summary"));
    if (r.excluded) tr.classList.add("excluded-row");
    tr.addEventListener("click", () => selectRecord(r, tr));
    if (selected === r.seq) tr.classList.add("sel");
    rows.appendChild(tr);
  }
  loadStats();
}
function selectRecord(r, tr) {
  selected = r.seq;
  for (const e of $("rows").querySelectorAll("tr.sel")) e.classList.remove("sel");
  if (tr) tr.classList.add("sel");
  const detail = $("detail"), body = $("detailBody");
  detail.classList.remove("hidden"); body.textContent = "";
  body.appendChild(el("h3", null, `${r.kind} · ${r.type || ""}`));
  const kv = el("div", "kv");
  const add = (k, v) => { if (v === undefined || v === null || v === "") return;
    kv.appendChild(el("div", "k", k)); kv.appendChild(el("div", "v", String(v))); };
  add("seq", r.seq); add("time", fmtTime(r.time)); add("severity", r.severity);
  if (r.excluded) add("excluded", "yes — " + (r.raw && r.raw.excluded_by ? r.raw.excluded_by : "operator exclusion"));
  add("pid", r.pid); add("ppid", r.ppid); add("uid", r.uid); add("comm", r.comm);
  body.appendChild(kv);
  body.appendChild(el("div", null, r.summary || ""));
  if (r.mitre && r.mitre.length) {
    const m = el("div", "mitre"); m.appendChild(el("span", "k", "MITRE: "));
    for (const t of r.mitre) {
      if (!/^T\d{4}(\.\d{3})?$/.test(t)) { m.appendChild(el("span", null, t + " ")); continue; }
      const a = el("a", null, t); a.href = "https://attack.mitre.org/techniques/" + t.replace(".", "/");
      a.target = "_blank"; a.rel = "noreferrer noopener"; m.appendChild(a);
    }
    body.appendChild(m);
  }
  let raw = r.raw;
  if (typeof raw === "string") { try { raw = JSON.parse(raw); } catch { raw = null; } }
  if (raw && Array.isArray(raw.ancestry_info) && raw.ancestry_info.length) {
    renderAncestry(body, raw.ancestry_info);
  }
  const pre = el("pre", "raw");
  try { pre.textContent = JSON.stringify(raw !== null ? raw : r.raw, null, 2); }
  catch { pre.textContent = typeof r.raw === "string" ? r.raw : JSON.stringify(r.raw, null, 2); }
  body.appendChild(el("div", "k", "raw")); body.appendChild(pre);
}

// renderAncestry shows the alerting process with its command line, then the
// full parent chain masked behind an expandable disclosure.
function renderAncestry(body, anc) {
  body.appendChild(el("div", "k", "process ancestry"));
  const subj = anc[0];
  const sdiv = el("div", "anc-subject");
  sdiv.appendChild(el("span", "anc-proc", procLabel(subj)));
  sdiv.appendChild(el("span", "anc-cmd", subj.cmdline || subj.exe || (subj.comm ? "[" + subj.comm + "]" : "")));
  if (subj.exe) sdiv.title = subj.exe;
  body.appendChild(sdiv);

  const parents = anc.slice(1);
  if (!parents.length) return;
  const noun = parents.length === 1 ? "parent process" : "parent processes";
  const btn = el("button", "disclose", "\u25B6 show " + parents.length + " " + noun);
  const wrap = el("div", "anc-parents hidden");
  const tbl = el("table", "ancestry");
  const head = el("tr");
  for (const h of ["pid", "ppid", "uid", "process", "command line"]) head.appendChild(el("th", null, h));
  tbl.appendChild(head);
  for (const p of parents) {
    const tr = el("tr");
    tr.appendChild(cell(String(p.pid), "nowrap"));
    tr.appendChild(cell(p.ppid ? String(p.ppid) : "", "nowrap"));
    tr.appendChild(cell(p.uid === undefined ? "" : String(p.uid), "nowrap"));
    const name = cell(p.comm || "", "nowrap");
    if (p.exe) name.title = p.exe;
    tr.appendChild(name);
    tr.appendChild(cell(p.cmdline || p.exe || (p.comm ? "[" + p.comm + "]" : ""), "summary"));
    tbl.appendChild(tr);
  }
  wrap.appendChild(tbl);
  btn.addEventListener("click", () => {
    const hidden = wrap.classList.toggle("hidden");
    btn.textContent = (hidden ? "\u25B6 show " : "\u25BC hide ") + parents.length + " " + noun;
  });
  body.appendChild(btn);
  body.appendChild(wrap);
}
function procLabel(p) {
  return (p.comm || "?") + " (" + p.pid + ")";
}

async function loadStats() {
  let s; try { s = await (await fetch("/api/stats")).json(); } catch { return; }
  const box = $("stats"); box.textContent = "";
  const chip = (label, val) => { const c = el("span", "chip");
    c.appendChild(document.createTextNode(label + " ")); c.appendChild(el("b", null, String(val))); box.appendChild(c); };
  chip("records", `${s.total}/${s.capacity}`);
  const k = s.kinds || {};
  if (k.alert) chip("alerts", k.alert);
  if (k.event) chip("events", k.event);
  if (k.response) chip("responses", k.response);
  for (const sev of ["critical", "high", "medium", "low", "info"])
    if (s.severities && s.severities[sev]) chip(sev, s.severities[sev]);
}

// -------------------------------------------------------------- processes
let procData = [];
async function loadProcesses() {
  let d;
  try { d = await (await fetch("/api/processes")).json(); }
  catch { $("pmeta").textContent = "connection lost"; return; }
  procData = d.processes || [];
  renderProcesses();
}
function renderProcesses() {
  const tb = $("prows"); tb.textContent = "";
  const q = $("pq").value.trim().toLowerCase();
  const onlyAlerts = $("palerts").checked;
  const sort = $("psort").value;
  const want = (p) => (!onlyAlerts || p.alerts > 0) &&
    (!q || String(p.pid).includes(q) || (p.comm || "").toLowerCase().includes(q) ||
      (p.cmdline || "").toLowerCase().includes(q) || (p.user || "").toLowerCase().includes(q));

  let shown = 0;
  if (sort === "tree" && !q && !onlyAlerts) {
    shown = renderTree();
  } else {
    let list = procData.filter(want);
    const cmp = {
      cpu: (a, b) => b.cpu_sec - a.cpu_sec,
      rss: (a, b) => b.rss_kb - a.rss_kb,
      pid: (a, b) => a.pid - b.pid,
      alerts: (a, b) => (b.alerts || 0) - (a.alerts || 0) || b.cpu_sec - a.cpu_sec,
    }[sort] || ((a, b) => a.pid - b.pid);
    list.sort(cmp);
    for (const p of list) { tb.appendChild(procRow(p, 0)); shown++; }
  }
  $("pmeta").textContent = `${shown} process${shown === 1 ? "" : "es"} of ${procData.length}`;
}
function renderTree() {
  const tb = $("prows");
  const byId = new Map(procData.map((p) => [p.pid, p]));
  const kids = new Map();
  const roots = [];
  for (const p of procData) {
    if (p.ppid && byId.has(p.ppid) && p.ppid !== p.pid) {
      if (!kids.has(p.ppid)) kids.set(p.ppid, []);
      kids.get(p.ppid).push(p);
    } else roots.push(p);
  }
  roots.sort((a, b) => a.pid - b.pid);
  let shown = 0;
  const walk = (p, depth) => {
    tb.appendChild(procRow(p, depth));
    shown++;
    const cs = (kids.get(p.pid) || []).sort((a, b) => a.pid - b.pid);
    for (const c of cs) walk(c, depth + 1);
  };
  for (const r of roots) walk(r, 0);
  return shown;
}
function procRow(p, depth) {
  const tr = el("tr");
  if (p.alerts > 0) tr.classList.add("has-alert");
  tr.appendChild(cell(String(p.pid), "nowrap"));
  tr.appendChild(cell(String(p.ppid), "nowrap"));
  tr.appendChild(cell(p.user || String(p.uid)));
  tr.appendChild(cell(p.state, "state-" + p.state));
  tr.appendChild(cell(String(p.threads), "nowrap"));
  tr.appendChild(cell(fmtKB(p.rss_kb), "nowrap"));
  tr.appendChild(cell((p.cpu_sec || 0).toFixed(1), "nowrap"));
  const al = el("td", "nowrap");
  if (p.alerts > 0) al.appendChild(el("span", "badge sev-high", String(p.alerts)));
  tr.appendChild(al);
  const cmd = el("td", "summary");
  if (depth > 0) cmd.appendChild(el("span", "tree-indent", "  ".repeat(depth) + "└ "));
  cmd.appendChild(document.createTextNode(p.cmdline || "[" + p.comm + "]"));
  tr.appendChild(cmd);
  return tr;
}

// ------------------------------------------------------------ connections
let connData = [];
async function loadConnections() {
  let d;
  try { d = await (await fetch("/api/connections")).json(); }
  catch { $("cmeta").textContent = "connection lost"; return; }
  connData = d.connections || [];
  renderConnections();
}
function renderConnections() {
  const tb = $("crows"); tb.textContent = "";
  const q = $("cq").value.trim().toLowerCase();
  const proto = $("cproto").value;
  const state = $("cstate").value;
  const listen = $("clisten").checked;
  let shown = 0;
  const list = connData.filter((c) =>
    (!proto || c.proto.startsWith(proto)) &&
    (!state || c.state === state) &&
    (!listen || c.state === "LISTEN") &&
    (!q || (c.local || "").toLowerCase().includes(q) || (c.remote || "").toLowerCase().includes(q) ||
      (c.comm || "").toLowerCase().includes(q) || String(c.pid).includes(q) || (c.user || "").toLowerCase().includes(q)));
  list.sort((a, b) => a.proto.localeCompare(b.proto) || (a.local || "").localeCompare(b.local || ""));
  for (const c of list) {
    const tr = el("tr");
    if (c.state === "LISTEN") tr.classList.add("listen-row");
    tr.appendChild(cell(c.proto, "nowrap"));
    const st = el("td");
    if (c.state) st.appendChild(el("span", "badge st-" + c.state, c.state));
    tr.appendChild(st);
    tr.appendChild(cell(c.local, "nowrap"));
    tr.appendChild(cell(c.remote, "nowrap"));
    tr.appendChild(cell(c.pid ? String(c.pid) : "", "nowrap"));
    tr.appendChild(cell(c.comm || ""));
    tr.appendChild(cell(c.user || (c.uid >= 0 ? String(c.uid) : "")));
    tr.appendChild(cell(c.peer_pid ? `${c.peer_comm || "?"} (${c.peer_pid})` : "", "peer"));
    tb.appendChild(tr);
    shown++;
  }
  $("cmeta").textContent = `${shown} connection${shown === 1 ? "" : "s"} of ${connData.length}`;
}

// -------------------------------------------------------------- hosts
let hostData = [];
async function loadHosts() {
  let d;
  try { d = await (await fetch("/api/hosts")).json(); }
  catch { $("hmeta").textContent = "connection lost"; return; }
  hostData = d.hosts || [];
  renderHosts();
}
function renderHosts() {
  const tb = $("hrows"); tb.textContent = "";
  const q = $("hq").value.trim().toLowerCase();
  const foreign = $("hforeign").checked;
  const sort = $("hsort").value;
  const want = (h) => (!foreign || h.foreign) &&
    (!q || (h.ip || "").includes(q) || (h.ports || []).join(",").includes(q) ||
      (h.protos || []).join(",").includes(q) ||
      (h.procs || []).some((p) => String(p.pid).includes(q) || (p.comm || "").toLowerCase().includes(q)));
  const list = hostData.filter(want);
  const cmp = {
    count: (a, b) => b.count - a.count,
    ip: (a, b) => (a.ip || "").localeCompare(b.ip || ""),
    last: (a, b) => new Date(b.last) - new Date(a.last),
  }[sort] || ((a, b) => new Date(b.last) - new Date(a.last));
  list.sort(cmp);
  for (const h of list) {
    const tr = el("tr");
    if (h.foreign) tr.classList.add("foreign-row");
    tr.appendChild(cell(h.ip, "nowrap"));
    const sc = el("td");
    sc.appendChild(el("span", "badge " + (h.foreign ? "scope-foreign" : "scope-local"), h.foreign ? "foreign" : "private"));
    tr.appendChild(sc);
    tr.appendChild(cell(String(h.count), "nowrap"));
    tr.appendChild(cell((h.ports || []).join(", "), "summary"));
    tr.appendChild(cell((h.protos || []).join(","), "nowrap"));
    tr.appendChild(cell((h.procs || []).map((p) => `${p.comm || "?"}(${p.pid})`).join(", "), "summary"));
    tr.appendChild(cell(fmtTime(h.first), "nowrap"));
    tr.appendChild(cell(fmtTime(h.last), "nowrap"));
    tb.appendChild(tr);
  }
  const nf = hostData.filter((h) => h.foreign).length;
  $("hmeta").textContent = `${list.length} of ${hostData.length} host${hostData.length === 1 ? "" : "s"} (${nf} foreign)`;
}

// -------------------------------------------------------------- trends
const SVGNS = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs) {
  const e = document.createElementNS(SVGNS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  return e;
}
// lineChart draws one filled line per field over the bucket array. Data is
// numeric only, built via the SVG DOM API — never innerHTML.
function lineChart(host, buckets, fields) {
  host.textContent = "";
  const W = host.clientWidth || 600, H = 170, padL = 34, padB = 18, padT = 8, padR = 8;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", height: H });
  const n = buckets.length;
  let max = 1;
  for (const b of buckets) for (const f of fields) max = Math.max(max, b[f.key] || 0);
  const x = (i) => padL + (W - padL - padR) * (n <= 1 ? 0 : i / (n - 1));
  const y = (v) => H - padB - (H - padB - padT) * (v / max);
  // axes
  svg.appendChild(svgEl("line", { x1: padL, y1: H - padB, x2: W - padR, y2: H - padB, class: "axis" }));
  svg.appendChild(svgEl("line", { x1: padL, y1: padT, x2: padL, y2: H - padB, class: "axis" }));
  const ylab = svgEl("text", { x: padL - 4, y: padT + 8, class: "axlabel", "text-anchor": "end" });
  ylab.textContent = String(max); svg.appendChild(ylab);
  for (const f of fields) {
    let d = "";
    buckets.forEach((b, i) => { d += (i ? "L" : "M") + x(i).toFixed(1) + " " + y(b[f.key] || 0).toFixed(1) + " "; });
    const area = `M${x(0).toFixed(1)} ${(H - padB).toFixed(1)} ` + d.replace(/^M/, "L") +
      `L${x(n - 1).toFixed(1)} ${(H - padB).toFixed(1)} Z`;
    svg.appendChild(svgEl("path", { d: area, fill: f.color, "fill-opacity": "0.12", stroke: "none" }));
    svg.appendChild(svgEl("path", { d, fill: "none", stroke: f.color, "stroke-width": "1.6" }));
  }
  host.appendChild(svg);
}
function legend(host, fields) {
  host.textContent = "";
  for (const f of fields) {
    const s = el("span", "leg");
    const dot = el("span", "dot"); dot.style.background = f.color; s.appendChild(dot);
    s.appendChild(document.createTextNode(f.label));
    host.appendChild(s);
  }
}
function barChart(host, items) {
  host.textContent = "";
  if (!items.length) { host.appendChild(el("p", "muted", "no data")); return; }
  const max = Math.max(1, ...items.map((i) => i.value));
  for (const it of items) {
    const row = el("div", "bar-row");
    row.appendChild(el("span", "bar-label", it.label));
    const track = el("div", "bar-track");
    const fill = el("div", "bar-fill"); fill.style.width = (100 * it.value / max).toFixed(1) + "%";
    track.appendChild(fill); row.appendChild(track);
    row.appendChild(el("span", "bar-val", String(it.value)));
    host.appendChild(row);
  }
}
async function loadTrends() {
  const win = $("twindow").value;
  let s, h;
  try {
    s = await (await fetch("/api/series?window=" + win + "&buckets=60")).json();
    h = await (await fetch("/api/hosts")).json();
  } catch { $("tmeta").textContent = "connection lost"; return; }
  const b = s.buckets || [];
  const activity = [
    { key: "event", color: "#6fcf97", label: "events" },
    { key: "alert", color: "#ff9f43", label: "alerts" },
    { key: "response", color: "#c678dd", label: "responses" },
  ];
  const rate = [
    { key: "exec", color: "#4aa3ff", label: "process (exec)" },
    { key: "net", color: "#ffd24a", label: "network (connects)" },
  ];
  lineChart($("chartActivity"), b, activity); legend($("legActivity"), activity);
  lineChart($("chartRate"), b, rate); legend($("legRate"), rate);
  const hosts = (h.hosts || []).slice().sort((a, c) => c.count - a.count).slice(0, 12)
    .map((x) => ({ label: x.ip, value: x.count }));
  barChart($("chartHosts"), hosts);
  const secs = Math.round(s.bucket_sec || 0);
  $("tmeta").textContent = b.length ? `${b.length} buckets × ${secs}s — ${new Date(s.start).toLocaleTimeString()}–${new Date(s.end).toLocaleTimeString()}` : "no data yet";
}

// -------------------------------------------------------------- exclusions
const splitList = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);
const splitNums = (s) => splitList(s).map(Number).filter((n) => Number.isFinite(n) && n >= 0);

// post sends a mutating request with the custom header the server requires
// (defeats cross-site writes). Returns [ok, message].
async function post(url, body) {
  try {
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Philonitor": "1" },
      body: JSON.stringify(body),
    });
    const txt = (await r.text()).trim();
    return [r.ok, r.ok ? "" : (txt || ("HTTP " + r.status))];
  } catch (e) { return [false, "connection lost"]; }
}

function xMsg(text, ok) {
  const m = $("xMsg"); m.textContent = text; m.className = "excl-msg" + (ok ? " ok" : text ? " err" : "");
}

async function loadExclusions() {
  let d;
  try { d = await (await fetch("/api/exclusions")).json(); }
  catch { $("xCount").textContent = "(unavailable)"; return; }
  const list = d.exclusions || [];
  $("xCount").textContent = list.length ? "(" + list.length + ")" : "(none)";
  const tb = $("xrows"); tb.textContent = "";
  list.forEach((e, i) => {
    const tr = el("tr");
    tr.appendChild(cell(e.id || "—"));
    tr.appendChild(cell((e.rules || []).join(", ")));
    tr.appendChild(cell((e.comm || []).join(", ")));
    tr.appendChild(cell((e.exe || []).join(", ")));
    tr.appendChild(cell((e.cmdline || []).join(", ")));
    tr.appendChild(cell((e.pid || []).join(", "), "nowrap"));
    tr.appendChild(cell((e.uid || []).join(", "), "nowrap"));
    tr.appendChild(cell(e.reason || "", "summary"));
    const td = el("td", "nowrap");
    const rm = el("button", "mini", "remove");
    rm.addEventListener("click", async () => {
      rm.disabled = true;
      const [ok, msg] = await post("/api/exclusions/delete", e.id ? { id: e.id } : { index: i });
      if (ok) { loadExclusions(); } else { xMsg(msg, false); rm.disabled = false; }
    });
    td.appendChild(rm);
    tr.appendChild(td);
    tb.appendChild(tr);
  });
  loadSuggestions();
}

function readExclForm() {
  return {
    id: $("xId").value.trim(),
    reason: $("xReason").value.trim(),
    rules: splitList($("xRules").value),
    comm: splitList($("xComm").value),
    exe: splitList($("xExe").value),
    cmdline: splitList($("xCmd").value),
    pid: splitNums($("xPid").value),
    uid: splitNums($("xUid").value),
  };
}
function clearExclForm() {
  for (const id of ["xId", "xReason", "xRules", "xComm", "xExe", "xCmd", "xPid", "xUid"]) $(id).value = "";
}

async function loadSuggestions() {
  const min = parseInt($("sMin").value, 10) || 10;
  let d;
  try { d = await (await fetch("/api/suggestions?min=" + min)).json(); }
  catch { return; }
  const list = d.suggestions || [];
  $("sCount").textContent = list.length ? "(" + list.length + ")" : "(none)";
  const box = $("suggestions"); box.textContent = "";
  if (!list.length) { box.appendChild(el("p", "muted", "No recurring benign alerts to suggest.")); return; }
  for (const c of list) {
    const card = el("div", "sugg");
    card.appendChild(el("div", "sugg-rule", c.rule));
    card.appendChild(el("div", "sugg-prog", c.exe || ("comm:" + (c.comm || "?"))));
    card.appendChild(el("div", "sugg-count", c.count + " alerts"));
    const add = el("button", "mini", "exclude");
    add.addEventListener("click", async () => {
      add.disabled = true;
      const body = { reason: "suggested from " + c.count + " alerts", rules: [c.rule] };
      if (c.exe) body.exe = [c.exe]; else if (c.comm) body.comm = [c.comm];
      const [ok, msg] = await post("/api/exclusions", body);
      if (ok) { xMsg("added exclusion for " + c.rule, true); loadExclusions(); }
      else { xMsg(msg, false); add.disabled = false; }
    });
    card.appendChild(add);
    box.appendChild(card);
  }
  loadBundles();
}

async function loadBundles() {
  const min = parseInt($("bMin").value, 10) || 3;
  let d;
  try { d = await (await fetch("/api/exclusions/bundles?min=" + min)).json(); }
  catch { return; }
  const list = d.bundles || [];
  $("bCount").textContent = list.length ? "(" + list.length + ")" : "(none)";
  const box = $("bundles"); box.textContent = "";
  if (!list.length) { box.appendChild(el("p", "muted", "No path exclusions to consolidate.")); return; }
  for (const b of list) {
    const card = el("div", "sugg");
    card.appendChild(el("div", "sugg-prog", b.pattern));
    if (b.rules && b.rules.length) card.appendChild(el("div", "sugg-rule", b.rules.join(", ")));
    const n = el("div", "sugg-count", "replaces " + b.count);
    n.title = (b.members || []).join("\n");
    card.appendChild(n);
    const apply = el("button", "mini", "bundle");
    apply.addEventListener("click", async () => {
      apply.disabled = true;
      const [ok, msg] = await post("/api/exclusions/bundle", { prefix: b.prefix });
      if (ok) { xMsg("consolidated " + b.count + " exclusions into " + b.pattern, true); loadExclusions(); }
      else { xMsg(msg, false); apply.disabled = false; }
    });
    card.appendChild(apply);
    box.appendChild(card);
  }
}

// --------------------------------------------------------------- plumbing
function setLive() {
  if (timer) { clearInterval(timer); timer = null; }
  if ($("live").checked) timer = setInterval(refresh, parseInt($("interval").value, 10));
}
let debounce;
const soon = (fn) => { clearTimeout(debounce); debounce = setTimeout(fn, 200); };

for (const t of document.querySelectorAll(".tab")) t.addEventListener("click", () => setView(t.dataset.view));
$("refresh").addEventListener("click", refresh);
$("live").addEventListener("change", setLive);
$("interval").addEventListener("change", setLive);

// timeline controls
for (const id of ["q", "type", "pid"]) $(id).addEventListener("input", () => soon(loadTimeline));
for (const id of ["kind", "sev", "limit"]) $(id).addEventListener("change", loadTimeline);
$("clear").addEventListener("click", () => {
  for (const id of ["q", "type", "pid"]) $(id).value = "";
  $("kind").value = ""; $("sev").value = ""; $("limit").value = "200"; loadTimeline();
});
$("closeDetail").addEventListener("click", () => { $("detail").classList.add("hidden"); selected = null;
  for (const e of $("rows").querySelectorAll("tr.sel")) e.classList.remove("sel"); });

// process controls (filter client-side, no refetch needed)
$("pq").addEventListener("input", () => soon(renderProcesses));
for (const id of ["psort", "palerts"]) $(id).addEventListener("change", renderProcesses);

// connection controls (filter client-side)
$("cq").addEventListener("input", () => soon(renderConnections));
for (const id of ["cproto", "cstate", "clisten"]) $(id).addEventListener("change", renderConnections);

// host controls (filter client-side)
$("hq").addEventListener("input", () => soon(renderHosts));
for (const id of ["hforeign", "hsort"]) $(id).addEventListener("change", renderHosts);

// trends control
$("twindow").addEventListener("change", loadTrends);

// exclusion controls
$("exclForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const e = readExclForm();
  if (!e.rules.length && !e.comm.length && !e.exe.length && !e.cmdline.length && !e.pid.length && !e.uid.length) {
    xMsg("set at least one matcher (rule, comm, exe, cmdline, pid or uid)", false); return;
  }
  $("xAdd").disabled = true;
  const [ok, msg] = await post("/api/exclusions", e);
  $("xAdd").disabled = false;
  if (ok) { xMsg("exclusion added", true); clearExclForm(); loadExclusions(); }
  else xMsg(msg, false);
});
$("sMin").addEventListener("change", loadSuggestions);
$("bMin").addEventListener("change", loadBundles);

refresh();
