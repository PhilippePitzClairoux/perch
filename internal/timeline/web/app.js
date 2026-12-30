"use strict";
// perch timeline GUI. All untrusted strings (process names, args,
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
function containerLabel(c) { return c.name || (c.runtime + (c.id ? " " + c.id.slice(0, 12) : "")); }
// containerBadge renders a compact marker for a command that ran in a container.
// deletedBadge marks what runs from, or is about, a file that is not on disk any
// more. With filter, a click shows only such records.
function deletedBadge(filter) {
  const b = el("span", "badge deleted" + (filter ? " clickable" : ""), "deleted");
  b.title = "the file was not on disk any more" + (filter ? "; click to show only such records" : "");
  if (filter) b.addEventListener("click", (ev) => { ev.stopPropagation(); addFilter({ field: "deleted", value: "true" }); });
  return b;
}
function containerBadge(c) {
  const b = el("span", "badge container", "⬢ " + containerLabel(c));
  b.title = "ran inside a container — runtime " + c.runtime + (c.image ? "\nimage " + c.image : "") +
    (c.id ? "\nid " + c.id : "") + (c.verified ? "" : (c.owner ? `\nset up by user ${c.owner} without root, who could have made up its name and image` : "\nnot set up by root, so an ordinary user could have faked it")) + (c.supervisor ? "\nvia " + c.supervisor : "");
  return b;
}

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

// --------------------------------------------------------------- sign-in
// The token lives in sessionStorage, which (unlike a cookie) is private to
// this origin including its port, and is gone when the tab closes.
let loginDone = null; // promise while the sign-in form is up

// api is fetch with the session attached. If the server wants a sign-in, it
// shows the form and repeats the request afterwards.
// checkPage reloads the page if perch was updated since it was opened. Without
// that, an open tab would go on with the old page, even through a new sign-in.
const pageVersion = new URL(document.currentScript.src).searchParams.get("v");
function checkPage(r) {
  const now = r.headers.get("X-Perch-Page");
  if (!now || !pageVersion || now === pageVersion || sessionStorage.getItem("perch-page") === now) return;
  sessionStorage.setItem("perch-page", now); // once is enough: never loop
  location.reload();
}

async function api(url, opts = {}) {
  for (;;) {
    const token = sessionStorage.getItem("perch-session") || "";
    const r = await fetch(url, { ...opts, headers: { ...opts.headers, "X-Perch-Session": token } });
    checkPage(r);
    if (r.status !== 401) return r;
    // Another request may have signed in while this one was under way.
    if (token === (sessionStorage.getItem("perch-session") || "")) await signIn();
  }
}
function signIn() {
  if (!loginDone) {
    sessionStorage.removeItem("perch-session"); sessionStorage.removeItem("perch-user");
    document.body.classList.add("locked");
    document.title = "perch (signed out)";
    $("login").classList.remove("hidden");
    $("loginUser").focus();
    loginDone = new Promise((resolve) => { $("login").finish = resolve; });
  }
  return loginDone;
}
function showAccount() {
  const user = sessionStorage.getItem("perch-user");
  $("account").classList.toggle("hidden", !user);
  $("accountName").textContent = user || "";
}
$("loginForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const btn = $("loginBtn"), msg = $("loginMsg");
  btn.disabled = true; msg.textContent = "";
  try {
    const r = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Perch": "1" },
      body: JSON.stringify({ username: $("loginUser").value.trim(), password: $("loginPass").value }),
    });
    if (r.ok) {
      const d = await r.json();
      sessionStorage.setItem("perch-session", d.token);
      sessionStorage.setItem("perch-user", d.user);
      document.body.classList.remove("locked");
      $("login").classList.add("hidden");
      showAccount();
      const done = $("login").finish; loginDone = null; done(); loadAttention();
    } else msg.textContent = (await r.text()).trim();
  } catch { msg.textContent = "connection lost — is perch running?"; }
  $("loginPass").value = ""; btn.disabled = false;
  if (loginDone) $("loginPass").focus();
});
$("logout").addEventListener("click", async () => {
  try { await fetch("/api/logout", { method: "POST", headers: { "X-Perch": "1", "X-Perch-Session": sessionStorage.getItem("perch-session") || "" } }); }
  catch { /* the server is gone, and the session with it */ }
  sessionStorage.clear(); location.reload();
});
showAccount();

// --------------------------------------------------------------- sorting
// Clicking the header of a table sorts it. A column is described by
// {key, desc}: key gives the value of a row, or is the name of the column for
// the server if that sorts; desc makes the first click put the largest first.
const up = (key) => ({ key }), down = (key) => ({ key, desc: true });
const when = (iso) => Date.parse(iso || "");
const sorts = {}; // by table: {cols, def, by: {i, desc} or null, ths}
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const blank = (v) => v === undefined || v === null || v === "" || Number.isNaN(v);

// sortable lets the headers of a table sort it. def is the order it has
// without that, as [column, desc], if that is the order of a column.
function sortable(id, cols, redraw, def, table = $(id)) {
  const s = sorts[id] = { cols, def: def ? { i: def[0], desc: !!def[1] } : null, ths: [...table.querySelectorAll("th")] };
  s.by = s.def;
  s.ths.forEach((th, i) => {
    if (!cols[i]) return;
    th.classList.add("sortable"); th.tabIndex = 0;
    th.title = "sort by " + th.textContent;
    const click = () => {
      const first = !!cols[i].desc;
      if (!s.by || s.by.i !== i) s.by = { i, desc: first };
      else if (s.by.desc !== first && !s.def) s.by = null; // as it was
      else s.by = { i, desc: !s.by.desc };
      showSort(s); redraw();
    };
    th.addEventListener("click", click);
    th.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); click(); } });
  });
  showSort(s);
}
function showSort(s) {
  s.ths.forEach((th, i) => {
    if (s.by && s.by.i === i) th.setAttribute("aria-sort", s.by.desc ? "descending" : "ascending");
    else th.removeAttribute("aria-sort");
  });
}
function resetSort(id) { sorts[id].by = sorts[id].def; showSort(sorts[id]); }
// sorted returns the rows in the order chosen for a table. Rows without a
// value go last, and equal ones keep their order.
function sorted(id, rows) {
  const { by, cols } = sorts[id];
  if (!by) return rows;
  const sign = by.desc ? -1 : 1, key = cols[by.i].key;
  return rows.map((r) => [key(r), r]).sort(([a], [b]) => {
    if (blank(a) || blank(b)) return blank(a) - blank(b);
    return sign * (typeof a === "number" && typeof b === "number" ? a - b : collator.compare(String(a), String(b)));
  }).map((x) => x[1]);
}
// addSort adds the order of a table that the server sorts to a query.
function addSort(id, p) {
  const { by, cols } = sorts[id];
  if (!by) return;
  p.set("sort", cols[by.i].key); p.set("order", by.desc ? "desc" : "asc");
}
const byTime = (id) => { const { by, def } = sorts[id]; return by.i === def.i && by.desc === def.desc; };

// ------------------------------------------------------- finding in the timeline
// find marks a part of the page as showing values that can be looked for in the
// Timeline with a right click. values is a list of [kind, value], or a function
// that returns one.
function find(node, values) {
  node.found = values; node.classList.add("find");
  return node;
}
const findCell = (text, cls, ...values) => { const c = cell(text, cls); return values.some(([, v]) => !blank(v) && v !== 0) ? find(c, values) : c; };
const findKinds = { // what to call it, and the field of the Timeline; "" searches everywhere
  pid: ["PID", "pid"], comm: ["program", "comm"], container: ["container", "container"], rule: ["alerts of rule", "type"],
  type: ["events of type", "type"], severity: ["severity", "severity"], kind: ["kind", "kind"],
  path: ["path", ""], address: ["address", ""], name: ["name", ""], text: ["text", ""],
};
const short = (s) => (s.length > 60 ? s.slice(0, 60) + "…" : s);
function foundIn(node) {
  const vs = typeof node.found === "function" ? node.found() : node.found || [];
  return vs.filter(([, v]) => !blank(v) && v !== 0);
}
// ipOf takes the address out of address:port.
const ipOf = (s) => { const a = (s || "").replace(/:[^:]*$/, "").replace(/^\[|\]$/g, ""); return a === "0.0.0.0" || a === "::" ? "" : a; };
// pathOf is the program at the start of a command line, if its path is given.
const pathOf = (s) => (/^\/\S+/.exec(s || "") || [""])[0];

// goTimeline opens the Timeline with only these filters.
function goTimeline(...filters) {
  if (view !== "timeline") $("device").value = "";
  resetTimeline();
  for (const f of filters) addFilter(f, true);
  $("closeDetail").click();
  setView("timeline");
}
function resetTimeline() {
  tlFilters = []; showFilters(); showQueryError(null); closeSuggestions();
  for (const id of ["q", "kind", "sev", "container"]) $(id).value = "";
  $("deep").checked = false;
  resetSort("tbl");
}

document.addEventListener("contextmenu", (ev) => {
  if (ev.shiftKey || !ev.target.closest) return; // the menu of the browser
  const row = ev.target.closest("tr"), items = [], seen = new Set();
  const add = (node, clicked) => {
    for (const [kind, value, label] of foundIn(node)) {
      const [what, field] = findKinds[kind], key = kind + " " + value;
      if (seen.has(key) || items.length >= 14) continue;
      seen.add(key);
      const text = short(String(label || value)), f = { field, value, label };
      if (view === "timeline") {
        items.push({ label: `Filter for ${what} ${text}`, fn: () => addFilter(f) });
        if (clicked) items.push({ label: `Filter out ${what} ${text}`, fn: () => addFilter({ ...f, not: true }) }, { label: `Only ${what} ${text}`, fn: () => goTimeline(f) });
      } else items.push({ label: `Timeline: ${what} ${text}`, fn: () => goTimeline(f) });
    }
  };
  if (ev.target.closest("input, textarea, select, a")) return;
  const sel = String(window.getSelection()).trim();
  if (sel.length > 1 && sel.length < 300 && !sel.includes("\n") && window.getSelection().containsNode(ev.target, true)) {
    add({ found: [["text", sel]] }, true);
    items.push({ label: "Copy the selection", fn: () => copyText(sel) });
  }
  let first = "";
  for (let n = ev.target; n && n !== row && n !== document.body; n = n.parentElement) {
    if (!n.found) continue;
    const main = !first;
    if (main) first = (foundIn(n)[0] || [])[1] || "";
    add(n, main && foundIn(n).length === 1);
  }
  if (first) items.push({ label: "Copy " + short(String(first)), fn: () => copyText(String(first)) });
  if (row) {
    const before = items.length;
    if (row.menu) items.push(...row.menu());
    for (const n of row.querySelectorAll(".find")) add(n);
    if (before && items.length > before) items[before].line = true;
  }
  if (!items.length) return;
  ev.preventDefault();
  if (row && row.pick) row.pick();
  showCtxMenu(ev.clientX, ev.clientY, items);
});

// --------------------------------------------------------- tab switching
// The address names the page, so that reloading, bookmarks and the back button
// work. quiet leaves the address alone.
const pages = [...document.querySelectorAll("#nav [data-view]")], menus = [...document.querySelectorAll("#nav .menu")];
const pageOfAddress = () => { const v = location.hash.slice(1); return pages.some((t) => t.dataset.view === v) ? v : "timeline"; };
function setView(v, quiet) {
  if (!quiet && v !== view) history.pushState(null, "", "#" + v);
  view = v;
  for (const t of pages) {
    t.classList.toggle("active", t.dataset.view === v);
    if (t.dataset.view === v) t.setAttribute("aria-current", "page"); else t.removeAttribute("aria-current");
  }
  for (const m of menus) {
    const title = m.firstElementChild, page = m.querySelector(".active[data-view]");
    title.classList.toggle("active", !!page);
    title.replaceChildren(title.dataset.name ||= title.textContent);
    if (page) title.appendChild(el("span", "current", " · " + page.textContent));
  }
  showAttention();
  for (const s of document.querySelectorAll(".view")) s.classList.toggle("hidden", s.id !== "view-" + v);
  return refresh();
}
// --- menus: open under the mouse, or pinned open by a click or the keyboard
function pinMenu(m) {
  for (const x of menus) {
    x.classList.toggle("open", x === m);
    x.firstElementChild.setAttribute("aria-expanded", String(x === m));
  }
}
for (const m of menus) {
  const title = m.firstElementChild, items = [...m.querySelectorAll("[data-view]")];
  title.addEventListener("click", () => {
    const close = m.classList.contains("open");
    m.classList.toggle("picked", close);
    pinMenu(close ? null : m);
  });
  m.addEventListener("pointerenter", (e) => {
    if (e.pointerType !== "mouse") return; // a finger only clicks
    if (!m.classList.contains("open")) pinMenu(null);
    m.classList.add("over");
  });
  m.addEventListener("pointerleave", () => m.classList.remove("over", "picked"));
  m.addEventListener("focusout", (e) => { if (e.relatedTarget && !m.contains(e.relatedTarget)) pinMenu(null); });
  m.addEventListener("keydown", (e) => {
    const at = items.indexOf(document.activeElement);
    if (e.key === "Escape") { title.focus(); pinMenu(null); m.classList.add("picked"); return; }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault(); m.classList.remove("picked"); pinMenu(m);
    items[(at + (e.key === "ArrowDown" ? 1 : at < 0 ? 0 : -1) + items.length) % items.length].focus();
  });
}
for (const t of pages) {
  t.addEventListener("click", () => {
    const m = t.closest(".menu");
    if (m) { m.classList.add("picked"); m.firstElementChild.focus(); } // or it would stay open under the mouse
    pinMenu(null);
    setView(t.dataset.view);
  });
}
document.addEventListener("click", (e) => { if (!e.target.closest("#nav .menu")) pinMenu(null); });
window.addEventListener("popstate", () => setView(pageOfAddress(), true));

// --- marks on the pages with a problem. Opening a page settles its mark until
// there is more of the problem, unless it is one to deal with (keep).
let attention = {}; // by page: {count, text, keep}
const countText = (n) => (n > 999 ? "999+" : String(n));
// mark shows on a tab how much there is to look at, 0 for nothing.
function mark(tab, n, title) {
  tab.classList.toggle("attention", n > 0);
  if (n > 0) tab.dataset.count = countText(n); else delete tab.dataset.count;
  tab.title = title;
}
function showAttention() {
  let seen = {};
  try { seen = JSON.parse(localStorage.getItem("perch-seen")) || {}; } catch { /* as if nothing was */ }
  const before = JSON.stringify(seen), fresh = {};
  let total = 0;
  for (const t of pages) {
    const v = t.dataset.view, a = attention[v];
    if (!a) continue;
    // Nobody has seen a page that is open in a browser tab in the background.
    if (v === view && !document.hidden || a.count < seen[v]) seen[v] = a.count;
    fresh[v] = Math.max(0, a.count - (a.keep ? 0 : seen[v] || 0));
    total += fresh[v];
    mark(t, fresh[v], fresh[v] ? a.text : "");
  }
  for (const m of menus) {
    const marked = [...m.querySelectorAll("[data-view].attention")];
    mark(m.firstElementChild, marked.reduce((n, t) => n + fresh[t.dataset.view], 0), marked.map((t) => t.title).join("\n"));
  }
  document.title = (total ? `(${countText(total)}) ` : "") + "perch"; // the name of the browser tab
  if (JSON.stringify(seen) !== before) try { localStorage.setItem("perch-seen", JSON.stringify(seen)); } catch { /* it will be marked again */ }
}
async function loadAttention() {
  if (loginDone) return;
  // Not through api: this must neither ask to sign in nor keep the session alive.
  const headers = { "X-Perch-Background": "1", "X-Perch-Session": sessionStorage.getItem("perch-session") || "" };
  try { const r = await fetch("/api/attention", { headers }); if (r.ok) { attention = await r.json(); showAttention(); } else if (r.status === 401) document.title = "perch (signed out)"; } catch { /* next time */ }
}
// Also in the background, where the browser tab tells about it.
setInterval(loadAttention, 15000);
document.addEventListener("visibilitychange", () => { if (!document.hidden) loadAttention(); });

// liveRefresh keeps slow views, such as a search through millions of events,
// from loading all the time: it waits ten times as long as the last one took.
let liveBusy = false, liveNext = 0, liveView = "";
async function liveRefresh() {
  if (liveBusy || liveView === view && performance.now() < liveNext) return;
  liveBusy = true; liveView = view;
  const began = performance.now();
  try { await refresh(); }
  finally { liveBusy = false; liveNext = performance.now() + 10 * (performance.now() - began); }
}
function refresh() {
  if (view === "timeline") return loadTimeline();
  else if (view === "processes") return loadProcesses();
  else if (view === "connections") return loadConnections();
  else if (view === "hosts") return loadHosts();
  else if (view === "incidents") return loadIncidents();
  else if (view === "apps") return loadApps();
  else if (view === "dns") return loadDNS();
  else if (view === "trends") return loadTrends();
  else if (view === "deps") return loadDeps();
  else if (view === "browser") return loadBrowser();
  else if (view === "signatures") return loadSignatures();
  else if (view === "exclusions") return loadExclusions();
  else if (view === "perf") return loadPerf();
  else if (view === "devices") return loadDevices();
  else if (view === "settings") return loadSettings();
}

// --------------------------------------------------------------- timeline
// --- filters, shown as pills below the search box
let tlFilters = []; // {field, value, label, not, off, query}; query is one written by hand
const quoted = (v) => '"' + String(v).replace(/[\\"]/g, "\\$&") + '"';
const filterQuery = (f) => (f.not ? "not " : "") + (f.query ? "(" + f.query + ")" : (f.field ? f.field + ": " : "") + quoted(f.value));
const sameFilter = (a, b) => (a.query || "") === (b.query || "") && a.field === b.field && String(a.value) === String(b.value);

// addFilter adds a filter to those of the Timeline. The opposite one is replaced.
function addFilter(f, quiet) {
  tlFilters = tlFilters.filter((x) => !sameFilter(x, f)).concat({ ...f });
  showFilters();
  if (!quiet) loadTimeline();
}
function showFilters() {
  const box = $("pills"); box.textContent = "";
  box.classList.toggle("hidden", !tlFilters.length);
  const changed = () => { showFilters(); loadTimeline(); };
  for (const f of tlFilters) {
    const pill = el("span", "pill" + (f.not ? " not" : "") + (f.off ? " off" : ""));
    const text = f.query || (f.field ? f.field + ": " : "") + short(String(f.label || f.value));
    const name = el("button", "pill-text"); name.type = "button";
    if (f.not) name.appendChild(el("b", null, "NOT "));
    name.appendChild(document.createTextNode(text));
    name.title = filterQuery(f) + (f.off ? "\nturned off" : "") + "\nclick to change";
    name.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const at = pill.getBoundingClientRect();
      showCtxMenu(at.left, at.bottom + 4, [
        { label: f.not ? "Include these" : "Leave these out", fn: () => { f.not = !f.not; changed(); } },
        { label: f.off ? "Turn on" : "Turn off", fn: () => { f.off = !f.off; changed(); } },
        { label: "Edit in the search box", fn: () => {
          tlFilters = tlFilters.filter((x) => x !== f);
          const q = $("q"), had = q.value.trim();
          q.value = (had ? (/\bor\b/i.test(had) ? "(" + had + ")" : had) + " and " : "") + filterQuery(f);
          changed(); q.focus();
        } },
        { label: "Remove", fn: () => { tlFilters = tlFilters.filter((x) => x !== f); changed(); } },
      ]);
    });
    const x = el("button", "pill-x", "×"); x.type = "button";
    x.title = "remove this filter"; x.setAttribute("aria-label", "remove the filter " + text);
    x.addEventListener("click", () => { tlFilters = tlFilters.filter((y) => y !== f); changed(); });
    pill.appendChild(name); pill.appendChild(x); box.appendChild(pill);
  }
  if (tlFilters.length > 1) {
    const all = el("button", "pill-all", "Remove all"); all.type = "button";
    all.addEventListener("click", () => { tlFilters = []; changed(); });
    box.appendChild(all);
  }
}

// filterButtons returns the buttons + and − for a value of a field.
function filterButtons(f) {
  const box = el("span", "fbtns");
  for (const [sign, not, title] of [["+", false, "show only records with "], ["−", true, "leave out records with "]]) {
    const b = el("button", null, sign); b.type = "button";
    b.title = title + (f.field ? f.field + ": " : "") + short(String(f.label || f.value)); b.setAttribute("aria-label", b.title);
    b.addEventListener("click", (ev) => { ev.stopPropagation(); addFilter({ ...f, not }); });
    box.appendChild(b);
  }
  return box;
}
// The table has only one pair, in the cell under the mouse.
let hoverCell = null, hoverBtns = null;
function hoverFilter(td) {
  if (td === hoverCell) return;
  if (hoverBtns) hoverBtns.remove();
  hoverCell = td; hoverBtns = null;
  if (!td || !td.filter) return;
  hoverBtns = filterButtons(td.filter); td.appendChild(hoverBtns);
}
const withFilter = (td, field, value, label) => { if (!blank(value) && value !== 0) td.filter = { field, value, label }; return td; };

// --- the search box
let kqlFields = null; // [{name, kind, about}]
async function loadFields() {
  if (!kqlFields) try { const r = await api("/api/fields"); if (r.ok) kqlFields = (await r.json()).fields; } catch { /* next time */ }
  return kqlFields || [];
}
function showQueryError(e) {
  const box = $("kqlError"); box.textContent = "";
  box.classList.toggle("hidden", !e);
  $("q").toggleAttribute("aria-invalid", !!e && e.in === "kql");
  if (!e) return;
  const chars = [...e.text], pos = e.query_error.pos;
  box.appendChild(el("span", null, (e.in === "filter" ? "Filter " + e.text + ": " : "") + e.query_error.error + "."));
  if (e.in === "kql" && pos < chars.length) {
    const at = el("code"); at.appendChild(document.createTextNode((pos > 30 ? "…" : "") + chars.slice(Math.max(0, pos - 30), pos).join("")));
    at.appendChild(el("mark", null, chars.slice(pos, pos + 30).join(""))); box.appendChild(at);
  }
}

let sugItems = [], sugAt = -1, sugSeq = 0;
function closeSuggestions() {
  sugSeq++; sugItems = []; sugAt = -1;
  $("kqlList").classList.add("hidden"); $("q").setAttribute("aria-expanded", "false"); $("q").removeAttribute("aria-activedescendant");
}
// suggest offers names of fields, or values after a field, for what is before
// the cursor.
async function suggest() {
  const seq = ++sugSeq, q = $("q"), before = q.value.slice(0, q.selectionStart);
  if ((before.replace(/\\./g, "").match(/"/g) || []).length % 2 && !/:\s*"[^"]*$/.test(before)) return closeSuggestions(); // in quotes
  const fields = await loadFields();
  let items = [];
  const v = /([\w.@]+)\s*(:|[<>]=?)\s*(?:\([^()]*?(?:\bor\s+|\band\s+|\bnot\s+)?)?("?)([^\s()":]*)$/i.exec(before);
  const field = v && fields.find((f) => f.name === v[1].toLowerCase());
  if (field) {
    const typed = v[4], from = before.length - typed.length - v[3].length;
    let d = {};
    try { const r = await api("/api/values?field=" + encodeURIComponent(field.name) + "&start=" + encodeURIComponent(typed)); if (r.ok) d = await r.json(); } catch { /* no suggestions */ }
    items = (d.values || []).filter((x) => x.toLowerCase().startsWith(typed.toLowerCase()) && x !== typed)
      .map((x) => ({ text: x, from, insert: (/^[\w./@+-]+$/.test(x) && !/^(and|or|not)$/i.test(x) ? x : quoted(x)) + " " }));
  } else {
    const typed = /(?:^|[\s(])([\w.@]*)$/.exec(before);
    if (typed && (typed[1] || !before.trim() || /(\(|\band|\bor|\bnot)\s*$/i.test(before))) {
      const w = typed[1].toLowerCase(), common = ["comm", "pid", "type", "severity", "path", "dst", "query", "cmdline", "time", "container"];
      const found = w ? fields.filter((f) => f.name.includes(w)) : common.map((n) => fields.find((f) => f.name === n)).filter(Boolean);
      const rank = (f) => (f.name === w ? 0 : f.name.startsWith(w) ? 1 : 2) * 2 + (f.about ? 0 : 1);
      if (w) found.sort((a, b) => rank(a) - rank(b) || a.name.length - b.name.length || a.name.localeCompare(b.name));
      items = found.slice(0, 10).map((f) => ({ text: f.name, about: f.about || f.kind, from: before.length - w.length, insert: f.name + ": ", more: true }));
    }
  }
  if (seq !== sugSeq || document.activeElement !== q) return;
  if (!items.length) return closeSuggestions();
  sugItems = items; sugAt = -1;
  const box = $("kqlList"); box.textContent = "";
  items.forEach((it, i) => {
    const d = el("div", "kql-item"); d.id = "kql" + i; d.setAttribute("role", "option");
    d.appendChild(el("b", null, it.text)); if (it.about) d.appendChild(el("span", "muted", it.about));
    d.addEventListener("mousedown", (ev) => { ev.preventDefault(); takeSuggestion(i); });
    box.appendChild(d);
  });
  box.classList.remove("hidden"); q.setAttribute("aria-expanded", "true"); q.removeAttribute("aria-activedescendant");
}
function moveSuggestion(by) {
  const box = $("kqlList"), n = sugItems.length;
  sugAt = sugAt < 0 && by < 0 ? n - 1 : (sugAt + by + n) % n;
  [...box.children].forEach((d, i) => { d.classList.toggle("on", i === sugAt); d.setAttribute("aria-selected", String(i === sugAt)); });
  box.children[sugAt].scrollIntoView({ block: "nearest" });
  $("q").setAttribute("aria-activedescendant", "kql" + sugAt);
}
function takeSuggestion(i) {
  const it = sugItems[i], q = $("q"), end = q.selectionStart;
  let rest = q.value.slice(end);
  if (it.insert.endsWith(" ")) rest = rest.replace(/^"?\s+/, "");
  q.value = q.value.slice(0, it.from) + it.insert + rest;
  q.setSelectionRange(it.from + it.insert.length, it.from + it.insert.length);
  closeSuggestions();
  if (it.more) suggest(); else loadTimeline();
}

function tlQuery() {
  const p = new URLSearchParams();
  const q = $("q").value.trim(); if (q) p.set("kql", q);
  for (const f of tlFilters) if (!f.off) p.append("filter", filterQuery(f));
  const kind = $("kind").value; if (kind) p.set("kind", kind);
  const sev = $("sev").value; if (sev) p.set("min_severity", sev);
  const ct = $("container").value; if (ct) p.set("container", ct);
  const device = $("device").value; if (device) p.set("device", device);
  if ($("deep").checked) p.set("deep", "1");
  if ($("hideExcl").checked) p.set("excluded", "0");
  p.set("limit", $("limit").value);
  addSort("tbl", p);
  return p.toString();
}
let tlSeq = 0; // the latest search; answers to older ones are dropped
async function loadTimeline(whileTyping) {
  const seq = ++tlSeq;
  let data, bad;
  try { const r = await api("/api/events?" + tlQuery()); bad = r.status === 400; data = await r.json(); }
  catch { if (seq === tlSeq) $("meta").textContent = "connection lost — is perch running?"; return; }
  if (seq !== tlSeq) return;
  // Half a query is no mistake while it is being typed.
  if (bad && whileTyping === true && data.in === "kql" && data.query_error.pos >= [...data.text].length) { showQueryError(null); return; }
  showQueryError(bad ? data : null);
  if (bad) return; // keep showing what the last good query found
  hoverFilter(null);
  data.records = data.records || []; // null when nothing matches
  const rows = $("rows"); rows.textContent = "";
  $("meta").textContent = `${data.matched.toLocaleString()}${data.more ? "+" : ""} match${data.matched === 1 ? "" : "es"} of ${data.total.toLocaleString()} records` +
    (data.matched > data.records.length ? ` — showing ${byTime("tbl") ? "newest" : "the first"} ${data.records.length}` : "") +
    ($("deep").checked && !byTime("tbl") ? " · archives are only searched newest first" : "") +
    ($("hideExcl").checked ? " · excluded alerts hidden" : "");
  if (!data.records.length) {
    const tr = el("tr"), td = el("td", "empty", "no matching records" + ($("hideExcl").checked ? " — untick “hide excluded” to look among the excluded ones too" : "")); td.colSpan = 7; tr.appendChild(td); rows.appendChild(tr);
  }
  for (const r of data.records) {
    const tr = el("tr");
    const timeTd = cell("", "nowrap");
    const here = !$("device").value; // exclusions are those of this device
    if (r.kind === "alert" && here) {
      const box = tr.pickBox = el("input", "pick"); box.type = "checkbox"; tr.seq = r.seq;
      box.title = "select this alert to make one exclusion for several; Shift selects all in between";
      box.setAttribute("aria-label", "select this alert");
      box.addEventListener("click", (ev) => { ev.stopPropagation(); pickAlert(r, box.checked, ev.shiftKey); });
      timeTd.appendChild(box);
    }
    timeTd.appendChild(document.createTextNode(fmtTime(r.time)));
    tr.appendChild(timeTd);
    tr.appendChild(withFilter(cell(r.kind, "kind-" + r.kind), "kind", r.kind));
    const sevTd = withFilter(el("td"), "severity", r.severity);
    if (r.severity) find(sevTd, [["severity", r.severity]]);
    if (r.severity) sevTd.appendChild(el("span", "badge sev-" + r.severity, r.severity));
    if (r.excluded) { sevTd.appendChild(document.createTextNode(" ")); sevTd.appendChild(el("span", "badge excluded", "excl")); }
    tr.appendChild(sevTd);
    const type = cell(r.kind === "alert" ? detType(r) : r.type || "");
    if (r.kind === "alert") type.title = ruleName(r) + "\n" + r.type;
    const named = r.kind === "alert" && opaqueRule(r.type) ? detType(r) : undefined;
    tr.appendChild(withFilter(find(type, [[r.kind === "alert" ? "rule" : "type", r.type, named]]), "type", r.type, named));
    tr.appendChild(withFilter(findCell(r.pid ? String(r.pid) : "", "nowrap", ["pid", r.pid]), "pid", r.pid));
    tr.appendChild(withFilter(findCell(r.comm || "", "", ["comm", r.comm]), "comm", r.comm));
    if (r.deleted) tr.lastChild.append(" ", deletedBadge(true));
    const sumTd = find(el("td", "summary"), () => recordValues(r));
    if (r.device) sumTd.append(el("span", "badge", deviceName(r.device)), " ");
    if (r.container) { sumTd.appendChild(containerBadge(r.container)); sumTd.appendChild(document.createTextNode(" ")); }
    sumTd.appendChild(document.createTextNode(r.summary || ""));
    tr.appendChild(sumTd);
    if (r.excluded) tr.classList.add("excluded-row");
    tr.addEventListener("click", (ev) => { if ((ev.ctrlKey || ev.metaKey) && tr.pickBox) pickAlert(r, !picked.has(r.seq)); else selectRecord(r, tr); });
    tr.pick = () => selectRecord(r, tr);
    if (r.kind === "alert" && here) tr.menu = () => [{ label: "Add exclusion…", fn: () => prefillExclusionFromRecord(r) },
      ...((r.type || "").startsWith("MEMORY_MATCH") ? [{ label: "Do not scan the memory of this program…", fn: () => prefillExclusionFromRecord(r, true) }] : []),
      ...(picked.size > 1 ? [{ label: `Add one exclusion for all ${picked.size} selected…`, fn: () => prefillFromPicked() }] : [])];
    else if (causeOf(r) && here) tr.menu = () => [{ label: "Add exclusion for the alerts behind this…", fn: () => prefillFromCause(r) }];
    if (selected === r.seq) tr.classList.add("sel");
    rows.appendChild(tr);
  }
  shownAlerts = data.records.filter((r) => r.kind === "alert" && !r.device);
  showPicked();
  loadStats();
}
// --- picking several alerts for one exclusion. They stay picked while the
// search changes, so that they can come from different ones.
const picked = new Map(); // by seq
let shownAlerts = [], lastPick = null;
function pickAlert(r, on, range) {
  const at = shownAlerts.findIndex((x) => x.seq === r.seq), from = range ? shownAlerts.findIndex((x) => x.seq === lastPick) : -1;
  const list = from >= 0 && at >= 0 ? shownAlerts.slice(Math.min(from, at), Math.max(from, at) + 1) : [r];
  for (const x of list) if (on) picked.set(x.seq, x); else picked.delete(x.seq);
  lastPick = r.seq;
  showPicked();
}
function showPicked() {
  for (const tr of $("rows").children) {
    if (!tr.pickBox) continue;
    tr.pickBox.checked = picked.has(tr.seq); tr.classList.toggle("picked-row", tr.pickBox.checked);
  }
  const bar = $("picked"), n = picked.size;
  bar.textContent = ""; bar.classList.toggle("hidden", !n);
  if (!n) return;
  const button = (text, fn) => { const b = el("button", null, text); b.type = "button"; b.addEventListener("click", fn); bar.appendChild(b); };
  const elsewhere = [...picked.keys()].filter((s) => !shownAlerts.some((r) => r.seq === s)).length;
  bar.appendChild(el("span", null, n + (n === 1 ? " alert" : " alerts") + " selected" + (elsewhere ? ` (${elsewhere} not in the list below)` : "")));
  button(n === 1 ? "Add exclusion…" : `Add one exclusion for all ${n}…`, () => prefillFromPicked());
  if (shownAlerts.some((r) => !picked.has(r.seq))) button(`Select all ${shownAlerts.length} shown`, () => { for (const r of shownAlerts) picked.set(r.seq, r); showPicked(); });
  button("Clear selection", () => { picked.clear(); showPicked(); });
}
// containerValue is the value of the container filter, and what to call it.
const containerValue = (c) => ["container", c && (c.id || c.name), c && containerLabel(c)];
// recordValues lists what a record is about, for the right click.
function recordValues(r) {
  const raw = parsedRaw(r) || {}, c = r.container;
  return [["path", raw.path], ["path", raw.path2], ["path", raw.exe], ["path", raw.filename], ["name", raw.query], ["address", raw.dst],
    containerValue(c), ["pid", r.ppid]];
}
// ruleInfo returns the name and description of a rule, null if unavailable.
const ruleInfos = new Map();
function ruleInfo(id, mitre) {
  if (!ruleInfos.has(id)) {
    const p = api("/api/rule?id=" + encodeURIComponent(id) + "&mitre=" + encodeURIComponent((mitre || []).join(","))).then((r) => (r.ok ? r.json() : null)).catch(() => null);
    ruleInfos.set(id, p);
    p.then((i) => { if (!i) ruleInfos.delete(id); }); // try again next time
  }
  return ruleInfos.get(id);
}

// Sigma rules are identified by a UUID, which tells nobody anything.
const opaqueRule = (id) => /^SIGMA-/.test(id || "");

// codeName turns a rule's human title into the same SCREAMING_SNAKE style the
// native detections use, so a Sigma rule reads as TRACING_SUBSYSTEM_TAMPER in
// the type column rather than SIGMA-<uuid>.
function codeName(s) {
  const c = (s || "").normalize("NFKD").replace(/[^A-Za-z0-9]+/g, "_").replace(/^_+|_+$/g, "").toUpperCase();
  return c || (s || "");
}

// ruleName is the name to show for the rule of an alert.
function ruleName(r) {
  const rule = (parsedRaw(r) || {}).rule;
  return (rule && rule.name) || r.type || "";
}

// detType is the unified detection name shown for an alert's rule: native
// rules already carry a code-name ID; a Sigma rule gets one derived from its
// title so every detection reads the same way. The real id (r.type) is still
// what filtering and lookups use.
function detType(r) {
  return opaqueRule(r.type) ? codeName(ruleName(r)) : (r.type || "");
}

// nameRules writes rule IDs into node, with names in place of opaque ones.
function nameRules(node, ids) {
  node.textContent = ids.join(", ");
  if (!ids.some(opaqueRule)) return;
  node.title = ids.join("\n");
  Promise.all(ids.map((id) => (opaqueRule(id) && !/[*?]/.test(id) ? ruleInfo(id) : null))).then((infos) => {
    node.textContent = ids.map((id, i) => (infos[i] && infos[i].name) || id).join(", ");
  });
}

// Explanations of what is not an alert, by type, or by type and operation.
const eventTexts = {
  exec: "A program was started.",
  exit: "A process ended. An exit code other than 0 usually means that something went wrong; a signal means that it was stopped or crashed.",
  fork: "A process made a copy of itself. This is how every new process begins, usually just before another program is started.",
  syscall: "A program asked the kernel for something that perch watches because attacks often need it. Most of these calls are harmless.",
  "net connect": "A program opened a connection to another address.",
  "net accept": "A program accepted a connection from another address.",
  "net listen": "A program started to wait for incoming connections on a port.",
  "net udp_send": "A program sent data to another address without a connection (UDP), as DNS lookups do. Repeats within a few seconds are not listed.",
  dns: "A program looked up a name in DNS, the directory that translates names like example.com to addresses. Every connection to a name starts with this. The same lookup is listed only once a minute.",
  "file": "A program accessed a file or folder that perch watches because it is sensitive, for example because it holds passwords or starts programs.",
  "security process_access": "A program got full access to the memory of another process, as debuggers do.",
  "security device_open": "A program opened a disk or the physical memory directly, past the permissions of the files on it.",
  "security raw_socket": "A program opened a raw network socket, with which it can read traffic or build its own packets.",
  "security socket_access": "A program connected to the service that controls containers, such as Docker.",
  "security userns_create": "A process created a user namespace, a separate environment in which it has all the rights of root.",
  enforce: "perch blocked this action. It did not take place.",
};
function describeEvent(r) {
  const raw = parsedRaw(r) || {};
  if (r.kind === "preview") return "perch did nothing here. This is what it would have done if the action were turned on under Settings, Active response. If it would have been wrong, make an exclusion from the alerts behind it before you turn it on.";
  if (r.type === "spare") return "An alert would have called for a response, but perch left this alone on purpose. The text below says why.";
  if (r.kind === "response") return "perch acted, for example by stopping a program or moving a file to quarantine, as set up under active response. If the action failed, the text below says so.";
  const text = eventTexts[r.type + " " + (raw.op || raw.dir)] || eventTexts[r.type];
  return text && r.type !== "enforce" ? text + " It is recorded for reference and is not an alert by itself." : text;
}

function renderMitre(box, techniques) {
  box.textContent = "";
  if (techniques.length) box.appendChild(el("span", "k", "MITRE: "));
  for (const { id, name } of techniques) {
    const text = id + (name ? " " + name : "");
    if (!/^T\d{4}(\.\d{3})?$/.test(id)) { box.appendChild(el("span", null, text + " ")); continue; }
    const a = el("a", null, text); a.href = "https://attack.mitre.org/techniques/" + id.replace(".", "/");
    a.target = "_blank"; a.rel = "noreferrer noopener"; box.appendChild(a);
  }
}

function selectRecord(r, tr) {
  selected = r.seq;
  for (const e of $("rows").querySelectorAll("tr.sel")) e.classList.remove("sel");
  if (tr) tr.classList.add("sel");
  const detail = $("detail"), body = $("detailBody");
  detail.classList.remove("hidden"); body.textContent = "";
  body.appendChild(el("h3", null, r.kind === "alert" ? ruleName(r) : `${r.kind} · ${r.type || ""}`));
  if (r.kind === "alert") {
    const about = el("div", "about");
    body.appendChild(about);
    ruleInfo(r.type, r.mitre).then((i) => {
      if (!i) { about.appendChild(el("p", null, "The description could not be loaded.")); return; }
      about.appendChild(el("p", null, i.description));
      if (i.why) about.appendChild(el("p", null, i.why));
      if (i.harmless) about.appendChild(el("p", null, "Known harmless causes: " + i.harmless.join("; ")));
      renderInvestigation(about, r, i.investigate || []);
    });
  } else {
    const text = describeEvent(r);
    if (text) { const about = el("div", "about"); about.appendChild(el("p", null, text)); body.appendChild(about); }
  }
  const copyBtn = el("button", "mini", "Copy JSON");
  copyBtn.title = "copy this record's JSON to the clipboard";
  copyBtn.addEventListener("click", () => copyRecordJSON(r, copyBtn));
  body.appendChild(copyBtn);
  if (r.device) {
    // Exclusions are made on the device itself.
  } else if (r.kind === "alert") {
    const ex = el("button", "mini", "Add exclusion…");
    ex.title = "open the Exclusions tab with an add form prefilled from this alert";
    ex.addEventListener("click", () => prefillExclusionFromRecord(r));
    body.appendChild(ex);
  } else if (causeOf(r)) {
    const ex = el("button", "mini", "Add exclusion for the alerts behind this…");
    ex.title = "open the Exclusions tab with an add form filled in from the alerts that led to this";
    ex.addEventListener("click", () => prefillFromCause(r));
    body.appendChild(ex);
  }
  const kv = el("div", "kv");
  const add = (k, v, kind) => { if (v === undefined || v === null || v === "") return;
    kv.appendChild(el("div", "k", k)); const d = el("div", "v", String(v)); kv.appendChild(kind ? find(d, [[kind, v]]) : d);
    if (kind) d.appendChild(filterButtons({ field: findKinds[kind][1], value: v })); };
  if (r.kind === "alert") {
    const nm = detType(r), label = opaqueRule(r.type) ? nm : undefined;
    kv.appendChild(el("div", "k", "rule"));
    const d = el("div", "v", nm); d.title = r.type;
    kv.appendChild(find(d, [["rule", r.type, label]]));
    d.appendChild(filterButtons({ field: "type", value: r.type, label }));
  }
  if (r.device) add("device", deviceName(r.device));
  add("seq", r.seq); add("time", fmtTime(r.time)); add("severity", r.severity, "severity");
  if (r.excluded) add("excluded", "yes — " + (r.raw && r.raw.excluded_by ? r.raw.excluded_by : "operator exclusion"));
  if (r.deleted) {
    add("deleted", "yes: the program, or the file this is about, was not on disk any more");
    kv.lastChild.appendChild(filterButtons({ field: "deleted", value: "true" }));
  }
  add("pid", r.pid, "pid"); add("ppid", r.ppid, "pid"); add("uid", r.uid); add("comm", r.comm, "comm");
  if (r.container) {
    add("container", containerLabel(r.container));
    find(kv.lastChild, [containerValue(r.container)]);
    add("image", r.container.image);
    add("container id", r.container.id, "container");
    kv.lastChild.querySelector(".fbtns").replaceWith(filterButtons({ field: "container", value: r.container.id, label: containerLabel(r.container) }));
    add("runtime", r.container.runtime + (r.container.verified ? "" : r.container.owner ? ` (rootless, of user ${r.container.owner})` : " (not set up by root)"));
    add("container via", r.container.supervisor);
  }
  const call = r.kind === "alert" && (parsedRaw(r) || {}).syscall;
  if (call) {
    add("syscall", call.name + " (nr " + call.nr + ")");
    add("arguments", (call.args || []).map((a) => a.name + " = " + a.value).join("\n"));
    add("return", call.ret === undefined ? call.status : call.ret + " — " + call.status);
  }
  body.appendChild(kv);
  body.appendChild(find(el("div", null, r.summary || ""), () => recordValues(r)));
  const mitre = el("div", "mitre");
  renderMitre(mitre, (r.mitre || []).map((id) => ({ id })));
  body.appendChild(mitre);
  // The rule may have been corrected since the alert was stored.
  if (r.kind === "alert") ruleInfo(r.type, r.mitre).then((i) => { if (i && i.techniques) renderMitre(mitre, i.techniques); });
  let raw = r.raw;
  if (typeof raw === "string") { try { raw = JSON.parse(raw); } catch { raw = null; } }
  if (raw && Array.isArray(raw.ancestry_info) && raw.ancestry_info.length) {
    renderAncestry(body, raw.ancestry_info);
  }
  renderFields(body, r);
  const pre = el("pre", "raw hidden");
  try { pre.textContent = JSON.stringify(raw !== null ? raw : r.raw, null, 2); }
  catch { pre.textContent = typeof r.raw === "string" ? r.raw : JSON.stringify(r.raw, null, 2); }
  const rawBtn = el("button", "disclose", "\u25B6 Show raw");
  rawBtn.addEventListener("click", () => {
    const hidden = pre.classList.toggle("hidden");
    rawBtn.textContent = (hidden ? "\u25B6 Show raw" : "\u25BC Hide raw");
  });
  body.appendChild(rawBtn);
  body.appendChild(pre);
}

// --- how to investigate an alert
// alertValues are the values of an alert for the steps.
function alertValues(r) {
  const raw = parsedRaw(r) || {}, ev = raw.event || {}, d = raw.details || {};
  return { pid: r.pid, ppid: r.ppid, uid: r.uid, comm: r.comm, exe: raw.exe, path: ev.path || d.path || ev.object || ev.filename || raw.exe,
    dst: ev.dst, dst_port: ev.dst_port, query: ev.query || d.domain };
}
// shellWord quotes a value for a shell. It comes from whatever caused the alert,
// so it must not become a command of its own when it is pasted.
function shellWord(v) {
  const s = String(v);
  if (/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/.test(s)) return null;
  if (/^[\w./:@%+=,][\w./:@%+=,-]*$/.test(s)) return s;
  return "'" + s.replace(/'/g, "'\\''") + "'";
}
// fillStep puts values into a command or search. ok is false if one is missing.
function fillStep(text, values, quote) {
  let ok = true;
  const out = text.replace(/\{([a-z_]+)\}/g, (all, k) => {
    if (k === "uid" ? blank(values[k]) : !values[k]) { ok = false; return k.toUpperCase(); }
    const q = quote(values[k]);
    if (q === null) { ok = false; return k.toUpperCase(); }
    return q;
  });
  return { text: out, ok };
}
const around = (r, minutes) => {
  const t = Date.parse(r.time), at = (m) => quoted(new Date(t + m * 60000).toISOString());
  return `time >= ${at(-minutes)} and time <= ${at(minutes)}`;
};
// searchButton runs a search but leaves the alert open beside it.
function searchButton(label, query) {
  const b = el("button", "step-search", label); b.type = "button";
  b.title = "search the Timeline for\n" + query;
  b.addEventListener("click", () => { resetTimeline(); addFilter({ query }); });
  return b;
}
let stepsOpen = false; // once opened, it stays so for the next alerts
function renderInvestigation(box, r, steps) {
  const v = alertValues(r), list = el("ol", "steps"), btn = el("button", "disclose"), body = el("div");
  const searches = [], add = (label, q) => searches.push(searchButton(label, q));
  const type = "type: " + quoted(r.type), day = around(r, 1440);
  add("everything around this time", around(r, 2));
  add("other alerts around this time", "kind: alert and " + around(r, 30));
  if (v.pid) add("what the process did and started", `(pid: ${v.pid} or ppid: ${v.pid}) and ${day}`);
  if (v.ppid > 1) add("what its parent did and started", `(pid: ${v.ppid} or ppid: ${v.ppid}) and ${day}`);
  if (v.comm) {
    add("this alert for the same program", `${type} and comm: ${quoted(v.comm)}`);
    add("this alert for other programs", `${type} and not comm: ${quoted(v.comm)}`);
  }
  const file = ((parsedRaw(r) || {}).event || {}).path;
  if (file) {
    add("who else used the file", `path: ${quoted(file)} or path2: ${quoted(file)}`);
    add("changes to the file", `(path: ${quoted(file)} or path2: ${quoted(file)}) and (modify: true or summary: "mode=write")`);
  }
  if (v.dst) {
    add("who else contacted the address", `dst: ${quoted(v.dst)}`);
    add("which name led to the address", `type: dns and answers.data: ${quoted(v.dst)}`);
  }
  if (v.query) add("who else looked up the name", `query: ${quoted(v.query)}`);
  if (r.container && r.container.id) add("what else happened in the container", `container: ${quoted(r.container.id)} and ${day}`);
  const first = el("li", null, "Get an overview. A click searches the Timeline and leaves this alert open: ");
  searches.forEach((b) => { first.appendChild(b); first.appendChild(document.createTextNode(" ")); });
  list.appendChild(first);
  for (const s of steps) {
    const li = el("li");
    s.split("`").forEach((part, i) => {
      if (i % 2 === 0) { li.appendChild(document.createTextNode(part)); return; }
      const search = part.startsWith("search ") ? part.slice(7) : "";
      if (search) {
        const f = fillStep(search, v, quoted);
        // Numbers of processes and what a user did are only of interest near the alert.
        const near = /\btime\b/.test(search) ? "" : /\{p?pid\}/.test(search) ? day : /\{uid\}/.test(search) ? around(r, 60) : "";
        li.appendChild(f.ok && !/\b[A-Z]{4,}\b(?!_)/.test(search.replace(/CONSOLE_\*/, "")) ? searchButton(f.text, near ? `(${f.text}) and ${near}` : f.text) : el("code", null, f.text));
        return;
      }
      const c = el("code", "step-cmd", fillStep(part, v, shellWord).text);
      li.appendChild(c);
      if (/\s/.test(part)) {
        const copy = el("button", "step-copy", "Copy"); copy.type = "button"; copy.title = "copy this command";
        copy.addEventListener("click", () => copyText(c.textContent, () => { copy.textContent = "Copied ✓"; setTimeout(() => { copy.textContent = "Copy"; }, 1200); }));
        li.appendChild(copy);
      }
    });
    list.appendChild(li);
  }
  body.appendChild(list);
  body.appendChild(el("p", "muted", "Words in capitals, like NAME or FILE, are for you to fill in. Read a command before you run it."));
  const show = () => { body.classList.toggle("hidden", !stepsOpen); btn.textContent = (stepsOpen ? "▼" : "▶") + " How to investigate"; };
  btn.addEventListener("click", () => { stepsOpen = !stepsOpen; show(); });
  show(); box.appendChild(btn); box.appendChild(body);
}

// renderFields lists all that was recorded, under the names by which the search
// knows it.
let fieldsOpen = false; // likewise
async function renderFields(body, r) {
  const box = el("div"); body.appendChild(box);
  const known = new Map((await loadFields()).map((f) => [f.name, f])), rows = [], seen = new Set();
  const add = (name, v) => {
    if (blank(v) || rows.length >= 300) return;
    if (Array.isArray(v)) { v.forEach((x) => add(name, x)); return; }
    if (typeof v === "object") { for (const k of Object.keys(v)) add((name === "strings" ? name : (name ? name + "." : "") + k).replace(/^event\.(?=.)/, ""), v[k]); return; }
    if (name === "time" || seen.has(name + "\0" + v)) return;
    seen.add(name + "\0" + v); rows.push([name, v]);
  };
  add("", { kind: r.kind, type: r.type, severity: r.severity, ...parsedRaw(r) });
  const btn = el("button", "disclose"), tbl = el("div", "kv fields");
  for (const [name, v] of rows) {
    const f = known.get(name) || (/^details\.[\w.]+$/.test(name) ? {} : null);
    const k = el("div", "k", name); if (f && f.about) k.title = f.about;
    const d = el("div", "v", String(v));
    if (f && String(v).length < 2000) d.appendChild(filterButtons({ field: name, value: v }));
    tbl.appendChild(k); tbl.appendChild(d);
  }
  const show = () => { tbl.classList.toggle("hidden", !fieldsOpen); btn.textContent = (fieldsOpen ? "▼ Hide" : "▶ Show") + " all " + rows.length + " fields"; };
  btn.addEventListener("click", () => { fieldsOpen = !fieldsOpen; show(); });
  show(); box.appendChild(btn); box.appendChild(tbl);
}

// renderAncestry shows the alerting process with its command line, then the
// full parent chain, collapsed until its button is clicked.
function renderAncestry(body, anc) {
  body.appendChild(el("div", "k", "process ancestry"));
  const subj = anc[0];
  const sdiv = el("div", "anc-subject");
  find(sdiv, [["pid", subj.pid], ["comm", subj.comm], ["path", subj.exe]]);
  sdiv.appendChild(el("span", "anc-proc", procLabel(subj)));
  sdiv.appendChild(el("span", "anc-cmd", subj.cmdline || subj.exe || (subj.comm ? "[" + subj.comm + "]" : "")));
  if (subj.deleted) sdiv.append(" ", deletedBadge());
  if (subj.exe) sdiv.title = subj.exe;
  body.appendChild(sdiv);

  const parents = anc.slice(1);
  if (!parents.length) return;
  const noun = parents.length === 1 ? "parent process" : "parent processes";
  const btn = el("button", "disclose", "\u25B6 Show " + parents.length + " " + noun);
  const wrap = el("div", "anc-parents hidden");
  const tbl = el("table", "ancestry");
  const head = el("tr"), thead = el("thead"), rows = el("tbody");
  for (const h of ["pid", "ppid", "uid", "process", "command line"]) head.appendChild(el("th", null, h));
  thead.appendChild(head); tbl.appendChild(thead); tbl.appendChild(rows);
  const command = (p) => p.cmdline || p.exe || (p.comm ? "[" + p.comm + "]" : "");
  const draw = () => {
    rows.textContent = "";
    for (const p of sorted("ancestry", parents)) {
      const tr = el("tr");
      tr.appendChild(findCell(String(p.pid), "nowrap", ["pid", p.pid]));
      tr.appendChild(findCell(p.ppid ? String(p.ppid) : "", "nowrap", ["pid", p.ppid]));
      tr.appendChild(cell(p.uid === undefined ? "" : String(p.uid), "nowrap"));
      const name = findCell(p.comm || "", "nowrap", ["comm", p.comm]);
      if (p.exe) name.title = p.exe;
      if (p.deleted) name.append(" ", deletedBadge());
      tr.appendChild(name);
      tr.appendChild(findCell(command(p), "summary", ["path", p.exe]));
      rows.appendChild(tr);
    }
  };
  sortable("ancestry", [up((p) => p.pid), up((p) => p.ppid), up((p) => p.uid), up((p) => p.comm), up(command)], draw, null, tbl);
  draw();
  wrap.appendChild(tbl);
  btn.addEventListener("click", () => {
    const hidden = wrap.classList.toggle("hidden");
    btn.textContent = (hidden ? "\u25B6 Show " : "\u25BC Hide ") + parents.length + " " + noun;
  });
  body.appendChild(btn);
  body.appendChild(wrap);
}
function procLabel(p) {
  return (p.comm || "?") + " (" + p.pid + ")";
}

// --- right-click context menu + "create exclusion from alert" -------------
let ctxMenuEl = null;
function hideCtxMenu() { if (ctxMenuEl) { ctxMenuEl.remove(); ctxMenuEl = null; } }
function showCtxMenu(x, y, items) {
  hideCtxMenu();
  const m = el("div", "ctxmenu");
  for (const it of items) {
    const b = el("div", "ctxitem" + (it.line ? " ctxline" : ""), it.label);
    b.addEventListener("click", () => { hideCtxMenu(); it.fn(); });
    m.appendChild(b);
  }
  document.body.appendChild(m);
  // Keep the menu on-screen.
  const w = m.offsetWidth, h = m.offsetHeight;
  m.style.left = Math.min(x, window.innerWidth - w - 4) + "px";
  m.style.top = Math.min(y, window.innerHeight - h - 4) + "px";
  ctxMenuEl = m;
}
window.addEventListener("click", hideCtxMenu);
window.addEventListener("scroll", hideCtxMenu, true);
window.addEventListener("keydown", (e) => { if (e.key === "Escape") hideCtxMenu(); });

// copyRecordJSON copies a record's full payload (its raw alert/event JSON if
// present, else the record itself) to the clipboard, pretty-printed.
function copyRecordJSON(r, btn) {
  const payload = parsedRaw(r) || r;
  const text = JSON.stringify(payload, null, 2);
  copyText(text, () => { const o = btn.textContent; btn.textContent = "Copied ✓"; setTimeout(() => { btn.textContent = o; }, 1200); });
}
function copyText(text, done = () => {}) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, () => fallbackCopy(text, done));
  } else {
    fallbackCopy(text, done);
  }
}
function fallbackCopy(text, done) {
  const ta = document.createElement("textarea");
  ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta); ta.select();
  try { document.execCommand("copy"); done(); } catch { /* ignore */ }
  ta.remove();
}

// parsedRaw returns a record's raw payload as an object (it is stored as a
// JSON string on disk, already-parsed in the live feed).
function parsedRaw(r) {
  let raw = r.raw;
  if (typeof raw === "string") { try { raw = JSON.parse(raw); } catch { raw = null; } }
  return raw && typeof raw === "object" ? raw : null;
}

// offerParent offers the path and name of a process as values for the parent
// field, and returns the better one.
function parentValues(p) {
  const base = p && p.exe ? p.exe.split("/").pop() : "";
  // The path of a shell or an interpreter says little; the kernel names such a
  // process after its script.
  const script = p && p.comm && base && !base.startsWith(p.comm) && /^((ba|da|z|k|mk|a|fi)?sh|busybox|python|perl|ruby|node|php|lua)[\d.]*$/.test(base);
  return p ? [...new Set([script ? p.comm : "", p.exe, base || p.comm].filter(Boolean))] : [];
}
function offerParent(p) {
  const values = parentValues(p);
  $("xParentList").replaceChildren(...values.map((v) => { const o = el("option"); o.value = v; return o; }));
  $("xParent").placeholder = values.length ? "any; here: " + values[0] : "make, /opt/ci/*";
  return values[0] || "";
}

// offerContainer offers the image, name and ID of a container as values for the
// container field, and returns the best one. The image comes first, because the
// others end with the container. One that a user set up without root needs the
// user in front: only that user could have made the rest up.
const usable = (ct) => !!ct && (ct.verified || ct.owner > 0);
function containerValues(ct) {
  const values = [];
  if (usable(ct)) {
    const user = ct.verified ? "" : `user=${ct.owner}:`;
    const add = (value, what) => { if (value && !values.some((v) => v[0] === user + value)) values.push([user + value, what]); };
    const repo = (ct.image || "").replace(/@.*$/, "").replace(/:[^:/]*$/, "");
    add(ct.image, "image");
    if (repo !== "sha256") add(repo, "image, any tag");
    add(ct.name, "this container, by name");
    add((ct.id || "").slice(0, ct.id && ct.id.length === 64 ? 12 : undefined), "only this container, by ID");
  }
  return values;
}
function offerContainer(ct) {
  const values = containerValues(ct);
  $("xContainerList").replaceChildren(...values.map(([v, what]) => { const o = el("option", null, what); o.value = v; return o; }));
  return values.length ? values[0][0] : "";
}
// imageLater finds the image of a container that was not known yet at the time
// of an alert, from what was recorded since.
async function imageLater(ct) {
  try {
    const d = await (await api("/api/events?limit=50&container=" + encodeURIComponent(ct.id))).json();
    return ((d.records || []).map((x) => x.container).find((c) => usable(c) && c.id === ct.id && c.image)) || null;
  } catch { return null; }
}

// prefillExclusionFromRecord switches to the Exclusions tab and fills the add
// form from an alert: the rule id, the process identity (comm / exe /
// cmdline / uid), the process that started it and the image of its container.
// The ephemeral pid is left blank because a durable exclusion
// should not pin to one process instance; the user can add it if they want a
// one-off. Matchers AND together, so the user is told to trim what is too narrow.
// Of a match of a signature, it takes the signature and the program instead. With
// memory, the exclusion is for the memory scan of the program.
function prefillExclusionFromRecord(r, memory) {
  const raw = parsedRaw(r);
  const rule = (raw && raw.rule && raw.rule.id) || r.type || "";
  const comm = (raw && raw.comm) || r.comm || "";
  const exe = (raw && raw.exe) || "";
  const cmdline = (raw && raw.cmdline) || "";
  const uid = raw && raw.uid !== undefined ? raw.uid : (r.uid !== undefined ? r.uid : "");

  setView("exclusions");
  clearExclForm();
  const sig = signatureOf(rule, raw);
  if (sig || memory) {
    setExclType(memory ? "memory" : "signature");
    $("xSigs").value = memory ? "" : sig;
    $("xExe").value = exe;
    $("xComm").value = exe ? "" : comm;
    $("xContainer").value = offerContainer(r.container);
    $("xReason").value = "from alert: " + rule;
    $("exclForm").scrollIntoView({ block: "start" });
    $(memory ? "xExe" : "xSigs").focus();
    if (r.container && !usable(r.container)) xMsg("This alert is from a container that root did not set up, and anyone could imitate one, so an exclusion by container or exe path does not match it.", false);
    else if (memory) xMsg("perch will no longer scan the memory of this program — review, then Add", true);
    else xMsg("filled in the signature and the program — empty the exe path to silence the signature everywhere, then Add", true);
    return;
  }
  $("xRules").value = rule;
  $("xComm").value = comm;
  $("xExe").value = exe;
  $("xCmd").value = cmdline;
  $("xUid").value = uid === "" ? "" : String(uid);
  $("xParent").value = offerParent(parentOf(r, raw));
  const ct = r.container;
  const guess = offerContainer(ct);
  $("xContainer").value = guess;
  $("xReason").value = "from alert: " + (rule || r.summary || "") + (usable(ct) && ct.image ? " in " + ct.image : "");
  $("exclForm").scrollIntoView({ block: "start" });
  $("xRules").focus();
  const unusable = () => xMsg("This alert is from a container that root did not set up (" + ct.runtime + "), and anyone could imitate one. Exclusions by container never match it, and those with an exe path or a parent path cover only the host. Clear both paths and rely on the other fields.", false);
  const tell = (c) => (c && !usable(c) ? unusable() : xMsg("prefilled an exclusion from the alert — review/trim the matchers (they AND together), then Add. Empty the parent field if it does not matter what started the program." +
    (!$("xContainer").value ? "" : c.image ? " It covers only containers of this image; click the container field for other choices." : " The image of the container is not known, so it covers only this one container.") +
    (c && !c.verified ? ` User ${c.owner} runs this container without root and could give any container that image, so use this only if you trust that user.` : ""), true));
  tell(ct);
  if (ct && ct.id && !ct.image) {
    imageLater(ct).then((c) => {
      if (!c || $("xContainer").value !== guess || $("xRules").value !== rule) return; // changed by hand since
      $("xContainer").value = offerContainer(c);
      tell(c);
      if (!ct.image) $("xReason").value = $("xReason").value.replace(/( in \S+)?$/, () => " in " + c.image);
    });
  }
}

const parentOf = (r, raw) => { const anc = (raw && raw.ancestry_info) || []; return anc.length > 1 && anc[0].pid === r.pid ? anc[1] : null; };

// prefillFromPicked fills the form with one exclusion for all picked alerts:
// their rules, and what they have in common. The server works it out.
async function prefillFromPicked(list = [...picked.values()]) {
  if (list.length === 1) return prefillExclusionFromRecord(list[0]);
  setView("exclusions");
  clearExclForm(); setExclEditMode(null);
  xMsg("comparing the " + list.length + " alerts…", true);
  const run = commonRun = {};
  const images = new Map(); // of containers whose image was not known yet
  for (const r of list) if (r.container && r.container.id && !r.container.image) images.set(r.container.id, r.container);
  await Promise.all([...images].map(async ([id, ct]) => images.set(id, await imageLater(ct) || ct)));
  const alerts = new Map(); // many differ in nothing that matters here
  for (const r of list) {
    const raw = parsedRaw(r) || {}, p = parentOf(r, raw), ct = r.container ? images.get(r.container.id) || r.container : null;
    const a = { rule: (raw.rule && raw.rule.id) || r.type || "", comm: raw.comm || r.comm || "", exe: raw.exe || "", cmdline: raw.cmdline || "",
      uid: raw.uid ?? r.uid ?? 0, parent_comm: (p && p.comm) || "", parent_exe: (p && p.exe) || "", parents: parentValues(p),
      container: ct && { runtime: ct.runtime, id: ct.id, name: ct.name, image: ct.image, verified: ct.verified, owner: ct.owner },
      containers: containerValues(ct).map((v) => v[0]) };
    alerts.set(JSON.stringify(a), a);
  }
  let d;
  try {
    const r = await api("/api/exclusions/common", { method: "POST", headers: { "Content-Type": "application/json", "X-Perch": "1" }, body: JSON.stringify({ alerts: [...alerts.values()] }) });
    if (!r.ok) throw new Error((await r.text()).trim());
    d = await r.json();
  } catch (e) { if (run === commonRun) xMsg("the alerts could not be compared: " + e.message, false); return; }
  if (run !== commonRun || editIndex !== null || $("xRules").value) return; // the form is in use for something else by now
  for (const [id, k] of [["xRules", "rules"], ["xComm", "comm"], ["xExe", "exe"], ["xCmd", "cmdline"], ["xUid", "uid"], ["xParent", "parent"], ["xContainer", "container"]])
    $(id).value = (d[k] || []).join(", ");
  const names = [...new Set(list.map(detType))];
  $("xReason").value = `from ${list.length} alerts: ` + names.slice(0, 3).join(" ") + (names.length > 3 ? ` and ${names.length - 3} more` : "");
  $("exclForm").scrollIntoView({ block: "start" });
  $("xReason").focus();
  const labels = { comm: "comm", exe: "exe path", cmdline: "cmdline", uid: "UID", parent: "parent process", container: "container" };
  const vague = !["comm", "exe", "cmdline"].some((k) => (d[k] || []).length);
  xMsg(`filled in one exclusion for ${list.length} alerts, with ` + (names.length === 1 ? "their rule" : `their ${names.length} rules`) + " and what they have in common." +
    (d.differ && d.differ.length ? " Left open because the alerts differ: " + d.differ.map((k) => labels[k]).join(", ") + "." : "") +
    (names.length > 1 ? " It covers every listed rule for everything that fits the other fields." : "") +
    (vague ? " Careful: it says nothing about the program, so it may hide alerts about others. Consider making separate exclusions." : "") +
    (d.missed ? " Careful: some of the selected alerts would still not be covered." : "") +
    ((d.container || []).some((v) => v.startsWith("user=")) ? " A user runs these containers without root and could give any container such an image, so use this only if you trust that user." : "") +
    " Review it, then Add.", !vague && !d.missed);
}
let commonRun = null; // the latest comparison

// causeOf tells which alerts led to a response of perch, or would have.
const causeOf = (r) => (r.kind === "preview" || r.kind === "response") && (parsedRaw(r) || {}).because || null;
// prefillFromCause fills the form with one exclusion for these alerts. Without
// them, the process is not judged malicious the next time.
async function prefillFromCause(r) {
  const c = causeOf(r), list = [];
  setView("exclusions");
  clearExclForm(); setExclEditMode(null);
  xMsg("looking up the alerts…", true);
  const run = commonRun = {};
  try {
    for (const pid of c.pids || [c.pid]) {
      const q = new URLSearchParams({ kind: "alert", pid, since: c.since, until: r.time, excluded: "0", limit: "1000" });
      const a = await api("/api/events?" + q);
      if (!a.ok) throw new Error((await a.text()).trim());
      list.push(...(await a.json()).records.filter((x) => c.rules.includes(x.type)));
    }
  } catch (e) { if (run === commonRun) xMsg("the alerts could not be looked up: " + e.message, false); return; }
  if (run !== commonRun || editIndex !== null || $("xRules").value) return;
  if (!list.length) return xMsg("The alerts that led to this are not on the timeline any more, or are excluded already.", false);
  return prefillFromPicked(list);
}

async function loadStats() {
  let s; try { s = await (await api("/api/stats?device=" + encodeURIComponent($("device").value))).json(); } catch { return; }
  const box = $("stats"); box.textContent = "";
  // onClick, when given, makes the chip a one-click filter pivot.
  const chip = (label, val, onClick) => {
    const c = el("span", "chip");
    c.appendChild(document.createTextNode(label + " ")); c.appendChild(el("b", null, String(val)));
    if (onClick) { c.classList.add("clickable"); c.title = "filter by " + label; c.addEventListener("click", onClick); }
    box.appendChild(c);
  };
  const setFilter = (id, val) => { $(id).value = val; loadTimeline(); };
  chip("records", s.total.toLocaleString() + (s.capacity ? " of max " + s.capacity.toLocaleString() : ""));
  $("deepLabel").classList.toggle("hidden", !s.archives && !$("deep").checked);
  const k = s.kinds || {};
  if (k.alert) chip("alerts", k.alert, () => setFilter("kind", "alert"));
  if (k.event) chip("events", k.event, () => setFilter("kind", "event"));
  if (k.response) chip("responses", k.response, () => setFilter("kind", "response"));
  if (k.preview) chip("would have acted", k.preview, () => setFilter("kind", "preview"));
  for (const sev of ["critical", "high", "medium", "low", "info"])
    if (s.severities && s.severities[sev]) chip(sev, s.severities[sev], () => setFilter("sev", sev));
  listContainers(s.containers || []);
}

// listContainers offers the containers seen lately in the filter, keeping the
// chosen one even when it is no longer among them.
function listContainers(list) {
  const sel = $("container"), group = $("containerList"), chosen = sel.selectedOptions[0];
  if (document.activeElement === sel) return; // do not change it while open
  const opts = list.map((c) => {
    const o = el("option", null, containerLabel(c) + (c.image ? " (" + c.image + ")" : ""));
    o.value = c.id;
    return o;
  });
  if (chosen && chosen.parentNode === group && !list.some((c) => c.id === chosen.value)) opts.push(chosen);
  const value = sel.value;
  group.replaceChildren(...opts);
  sel.value = value;
}

// -------------------------------------------------------------- processes
let procData = [];
async function loadProcesses() {
  let d;
  try { d = await (await api("/api/processes")).json(); }
  catch { $("pmeta").textContent = "connection lost"; return; }
  procData = d.processes || [];
  renderProcesses();
}
function renderProcesses() {
  const tb = $("prows"); tb.textContent = "";
  const q = $("pq").value.trim().toLowerCase();
  const onlyAlerts = $("palerts").checked;
  const want = (p) => (!onlyAlerts || p.alerts > 0) &&
    (!q || String(p.pid).includes(q) || (p.comm || "").toLowerCase().includes(q) ||
      (p.cmdline || "").toLowerCase().includes(q) || (p.user || "").toLowerCase().includes(q));

  let shown = 0;
  $("ptree").classList.toggle("hidden", !sorts.ptbl.by);
  if (!sorts.ptbl.by && !q && !onlyAlerts) {
    shown = renderTree();
  } else {
    const list = sorted("ptbl", procData.filter(want).sort((a, b) => a.pid - b.pid));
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
  tr.appendChild(findCell(String(p.pid), "nowrap", ["pid", p.pid]));
  tr.appendChild(findCell(String(p.ppid), "nowrap", ["pid", p.ppid]));
  tr.appendChild(cell(p.user || String(p.uid)));
  tr.appendChild(cell(p.state, "state-" + p.state));
  tr.appendChild(cell(String(p.threads), "nowrap"));
  tr.appendChild(cell(fmtKB(p.rss_kb), "nowrap"));
  tr.appendChild(cell((p.cpu_sec || 0).toFixed(1), "nowrap"));
  const al = el("td", "nowrap");
  if (p.alerts > 0) al.appendChild(el("span", "badge sev-high", String(p.alerts)));
  tr.appendChild(al);
  const cmd = find(el("td", "summary"), [["comm", p.comm], ["path", pathOf(p.cmdline)]]);
  if (depth > 0) cmd.appendChild(el("span", "tree-indent", "  ".repeat(depth) + "└ "));
  cmd.appendChild(document.createTextNode(p.cmdline || "[" + p.comm + "]"));
  tr.appendChild(cmd);
  return tr;
}

// ------------------------------------------------------------ connections
let connData = [];
async function loadConnections() {
  let d;
  try { d = await (await api("/api/connections")).json(); }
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
  for (const c of sorted("ctbl", list)) {
    const tr = el("tr");
    if (c.state === "LISTEN") tr.classList.add("listen-row");
    tr.appendChild(cell(c.proto, "nowrap"));
    const st = el("td");
    if (c.state) st.appendChild(el("span", "badge st-" + c.state, c.state));
    tr.appendChild(st);
    tr.appendChild(findCell(c.local, "nowrap", ["address", ipOf(c.local)]));
    tr.appendChild(findCell(c.remote, "nowrap", ["address", ipOf(c.remote)]));
    tr.appendChild(findCell(c.pid ? String(c.pid) : "", "nowrap", ["pid", c.pid]));
    tr.appendChild(findCell(c.comm || "", "", ["comm", c.comm]));
    tr.appendChild(cell(c.user || (c.uid >= 0 ? String(c.uid) : "")));
    tr.appendChild(findCell(c.peer_pid ? `${c.peer_comm || "?"} (${c.peer_pid})` : "", "peer", ["pid", c.peer_pid], ["comm", c.peer_comm]));
    tb.appendChild(tr);
    shown++;
  }
  $("cmeta").textContent = `${shown} connection${shown === 1 ? "" : "s"} of ${connData.length}`;
}

// -------------------------------------------------------------- hosts
let hostData = [];
async function loadHosts() {
  let d;
  try { d = await (await api("/api/hosts")).json(); }
  catch { $("hmeta").textContent = "connection lost"; return; }
  hostData = d.hosts || [];
  renderHosts();
}
function renderHosts() {
  const tb = $("hrows"); tb.textContent = "";
  const q = $("hq").value.trim().toLowerCase();
  const foreign = $("hforeign").checked;
  const want = (h) => (!foreign || h.foreign) &&
    (!q || (h.ip || "").includes(q) || (h.hostname || "").toLowerCase().includes(q) ||
      (h.ports || []).join(",").includes(q) ||
      (h.protos || []).join(",").includes(q) ||
      (h.procs || []).some((p) => String(p.pid).includes(q) || (p.comm || "").toLowerCase().includes(q)));
  const list = sorted("htbl", hostData.filter(want).sort((a, b) => when(b.last) - when(a.last)));
  for (const h of list) {
    const tr = el("tr");
    if (h.foreign) tr.classList.add("foreign-row");
    const hc = find(el("td", "nowrap"), [["address", h.ip], ["name", h.hostname]]);
    if (h.hostname) {
      hc.appendChild(el("div", "host-name", h.hostname));
      hc.appendChild(el("div", "host-ip", h.ip));
    } else {
      hc.textContent = h.ip;
    }
    tr.appendChild(hc);
    const sc = el("td");
    sc.appendChild(el("span", "badge " + (h.foreign ? "scope-foreign" : "scope-local"), h.foreign ? "foreign" : "private"));
    tr.appendChild(sc);
    tr.appendChild(cell(String(h.count), "nowrap"));
    tr.appendChild(cell((h.ports || []).join(", "), "summary"));
    tr.appendChild(cell((h.protos || []).join(","), "nowrap"));
    const procs = el("td", "summary");
    (h.procs || []).forEach((p, i) => {
      if (i) procs.appendChild(document.createTextNode(", "));
      procs.appendChild(find(el("span", null, `${p.comm || "?"}(${p.pid})`), [["pid", p.pid], ["comm", p.comm]]));
    });
    tr.appendChild(procs);
    tr.appendChild(cell(fmtTime(h.first), "nowrap"));
    tr.appendChild(cell(fmtTime(h.last), "nowrap"));
    tb.appendChild(tr);
  }
  const nf = hostData.filter((h) => h.foreign).length;
  $("hmeta").textContent = `${list.length} of ${hostData.length} host${hostData.length === 1 ? "" : "s"} (${nf} foreign)`;
}

// ----------------------------------------------------------- incidents
let incidentData = [];
const openIncidents = new Set(); // those whose signals are shown
async function loadIncidents() {
  try {
    const r = await api("/api/incidents");
    if (!r.ok) throw new Error();
    const d = await r.json();
    incidentData = [...(d.incidents || []), ...(d.others || [])].sort((a, b) => (a.status !== "open") - (b.status !== "open") || (a.last < b.last ? 1 : -1));
  } catch { $("imeta").textContent = "connection lost"; return; }
  renderIncidents();
}
async function setIncident(i, status) {
  const [ok, msg] = await post("/api/incidents", { id: i.id, status });
  if (ok) { await loadIncidents(); loadAttention(); } else $("imeta").textContent = msg;
}
function incidentCard(i) {
  const card = el("div", "app"), head = el("div", "app-row");
  head.appendChild(el("span", "badge sev-" + i.severity, i.severity));
  head.appendChild(el("span", "app-name", `#${i.id} ${i.title}`));
  if (i.status !== "open") head.appendChild(el("span", "badge", i.status));
  if (i.device) head.appendChild(el("span", "badge", i.device));
  if (i.container) head.appendChild(containerBadge(i.container));
  card.appendChild(head);
  const n = (i.signals || []).length;
  card.appendChild(el("div", "muted", `${fmtTime(i.first)} – ${fmtTime(i.last)} · ${n} signal${n === 1 ? "" : "s"}, ${i.alerts} alert${i.alerts === 1 ? "" : "s"}`));
  if ((i.chain || []).length) card.appendChild(el("div", null, "programs: " + i.chain.join(" › ")));
  const kinds = new Map();
  for (const s of i.signals || []) kinds.set(s.kind, (kinds.get(s.kind) || 0) + 1);
  const k = el("div", "app-row");
  k.appendChild(el("span", "muted", "about:"));
  for (const [name, c] of kinds) k.appendChild(el("span", "badge", c > 1 ? `${name} ×${c}` : name));
  card.appendChild(k);
  if ((i.tactics || []).length) {
    const t = el("div", "app-row");
    t.appendChild(el("span", "muted", "ATT&CK:"));
    for (const x of i.tactics) t.appendChild(el("span", "badge", x.replace(/-/g, " ")));
    card.appendChild(t);
  }
  const more = el("details"), table = el("table", "signals"), body = el("tbody");
  const key = (i.device || "") + "#" + i.id;
  more.open = openIncidents.has(key);
  more.addEventListener("toggle", () => { if (more.open) openIncidents.add(key); else openIncidents.delete(key); });
  more.appendChild(el("summary", null, "signals"));
  for (const s of i.signals || []) {
    const tr = el("tr", s.excluded ? "excluded-signal" : null);
    tr.appendChild(cell(fmtTime(s.first), "nowrap"));
    const sev = el("td"); sev.appendChild(el("span", "badge sev-" + s.severity, s.severity)); tr.appendChild(sev);
    tr.appendChild(cell(s.kind, "nowrap muted"));
    const what = el("td");
    if (s.why) what.title = "belongs to the incident: " + s.why;
    what.appendChild(find(el("div", null, s.name), [["rule", s.rule], ["pid", s.pid], ["comm", s.comm]]));
    what.appendChild(el("div", "muted", s.message + (s.count > 1 ? ` (${s.count} times)` : "") + (s.excluded ? " (excluded)" : "")));
    if (s.why && s.why !== "same chain of programs") what.appendChild(el("div", "muted", "↳ " + s.why));
    tr.appendChild(what);
    const go = el("td", "nowrap");
    if (!i.device) go.appendChild(appButton("Show on timeline", "show these alerts on the timeline", () =>
      goTimeline({ field: "type", value: s.rule }, ...(s.pid ? [{ field: "pid", value: s.pid }] : []))));
    tr.insertBefore(go, what);
    body.appendChild(tr);
  }
  table.appendChild(body); more.appendChild(table); card.appendChild(more);
  const foot = el("div", "app-row");
  if (i.device) foot.appendChild(el("span", "muted", `close it on ${i.device}`));
  else if (i.status === "open") foot.append(
    appButton("Mark as resolved", "you dealt with it; what happens from now on is another incident", () => setIncident(i, "resolved")),
    appButton("Mark as false alarm", "it was harmless; what happens from now on is another incident", () => setIncident(i, "false alarm")));
  else foot.appendChild(appButton("Reopen", "it is not dealt with yet", () => setIncident(i, "open")));
  card.appendChild(foot);
  return card;
}
function renderIncidents() {
  const q = $("iq").value.trim().toLowerCase(), closed = $("iclosed").checked;
  const want = incidentData.filter((i) => (closed || i.status === "open") && (!q || JSON.stringify(i).toLowerCase().includes(q)));
  const list = $("ilist"); list.textContent = "";
  for (const i of want.slice(0, 200)) list.appendChild(incidentCard(i));
  const open = incidentData.filter((i) => i.status === "open").length;
  $("imeta").textContent = incidentData.length ? `${want.length} shown · ${open} open, ${incidentData.length - open} closed` + (want.length > 200 ? " · only the first 200 are listed" : "") : "No incidents so far.";
}
$("iq").addEventListener("input", renderIncidents);
$("iclosed").addEventListener("change", renderIncidents);

// ------------------------------------------------------------- devices
let deviceData = { role: "", devices: [] };
const deviceName = (id) => (deviceData.devices.find((d) => d.id === id) || { name: id }).name;
async function fetchDevices() {
  const r = await api("/api/devices");
  if (!r.ok) throw new Error();
  deviceData = await r.json();
  // Only the main device has the records of others.
  const sel = $("device"), main = deviceData.role === "main";
  sel.classList.toggle("hidden", !main);
  if (document.activeElement === sel) return;
  const value = main ? sel.value : "";
  $("deviceList").replaceChildren(...deviceData.devices.map((d) => { const o = el("option", null, d.name); o.value = d.id; return o; }));
  sel.value = value;
  if (sel.selectedIndex < 0) sel.value = "";
}
async function loadDevices() {
  try { await fetchDevices(); } catch { $("vmeta").textContent = "connection lost"; return; }
  const d = deviceData, list = $("vlist"); list.textContent = "";
  $("vmeta").textContent = d.role === "main" ? `${d.name} is the main device, ${d.devices.length - 1} other${d.devices.length === 2 ? "" : "s"}` :
    d.role === "member" ? `${d.name} is a member of a network` : "This device is in no network.";
  if (d.problem) list.appendChild(el("div", "app-question", d.problem));
  for (const x of d.devices) {
    const card = el("div", "app"), head = el("div", "app-row");
    head.append(el("span", "app-name", x.name), el("span", "badge " + (x.online ? "app-ok" : "app-off"), x.online ? "online" : "not heard of"));
    if (x.main) head.appendChild(el("span", "badge", "main device"));
    if (x.self) head.appendChild(el("span", "badge", "this device"));
    card.appendChild(head);
    card.appendChild(el("div", "muted", ["last heard of " + (x.last ? fmtTime(x.last) : "never"), "joined " + fmtTime(x.joined), x.address, x.kernel, x.version && "perch " + x.version, "ID " + x.id].filter(Boolean).join(" · ")));
    if (x.skew) card.appendChild(el("div", null, `Its clock is ${Math.abs(x.skew)} seconds ${x.skew > 0 ? "ahead" : "behind"}, so its times are off.`));
    if (d.role === "main") {
      if (!x.self) card.appendChild(el("div", null, `${x.incidents} open incident${x.incidents === 1 ? "" : "s"}`));
      const foot = el("div", "app-row");
      foot.appendChild(appButton("Show on timeline", "its alerts and responses", () => { goTimeline(); $("device").value = x.id; loadTimeline(); }));
      card.appendChild(foot);
    }
    list.appendChild(card);
  }
  const help = { "": ["On the main device, preferably one that is always on:", "sudo perch network create", "sudo perch network invite", "Then run the command that this prints on the other device."],
    main: ["To add a device, run this here, then what it prints on the other device:", "sudo perch network invite"], member: [] }[d.role];
  if (help.length) {
    const card = el("div", "app");
    for (const line of help) card.appendChild(el(line.startsWith("sudo") ? "code" : "div", null, line));
    list.appendChild(card);
  }
}

// -------------------------------------------------------- applications
let appData = null; // {enabled, apps}
async function loadApps() {
  // A folder that is being typed must not be lost to a refresh.
  if (document.activeElement && document.activeElement.classList.contains("app-folder")) return;
  try {
    const r = await api("/api/apps");
    if (!r.ok) throw new Error();
    appData = await r.json();
  } catch { $("ameta").textContent = "connection lost"; return; }
  renderApps();
}
async function answerApp(app, what, value) {
  const [ok, msg] = await post("/api/apps", { key: app.key, what, value });
  if (document.activeElement) document.activeElement.blur();
  if (ok) { await loadApps(); loadAttention(); } else $("ameta").textContent = msg;
}
function appButton(label, title, act) {
  const b = el("button", "mini", label);
  b.type = "button"; b.title = title;
  b.addEventListener("click", act);
  return b;
}
function appQuestion(app, q) {
  const box = el("div", "app-question");
  box.appendChild(el("div", null, q.text));
  const row = el("div", "app-row");
  (q.options || []).forEach((o, i) => {
    const b = appButton(o.label, i ? "" : "the best guess", () => answerApp(app, o.what, o.value));
    if (!i && q.options.length > 1) b.classList.add("best");
    row.appendChild(b);
  });
  if (q.folder) {
    const form = el("form", "app-row"), input = el("input", "app-folder");
    input.type = "text"; input.placeholder = "/another/folder"; input.setAttribute("aria-label", "folder of " + app.name);
    const go = el("button", "mini", "Watch");
    form.append(input, go);
    form.addEventListener("submit", (e) => { e.preventDefault(); if (input.value.trim()) answerApp(app, "watch", input.value.trim()); });
    row.appendChild(form);
  }
  box.appendChild(row);
  return box;
}
const APP_REACH = { network: "other computers", container: "container network", computer: "this computer", file: "socket file" };
function socketName(s) {
  if (s.proto === "unix") return s.path;
  const at = s.address ? (s.address.includes(":") ? `[${s.address}]` : s.address) + ":" : "";
  return `${s.proto} ${at}${s.port}` + (s.publishes ? ` → ${s.publishes} in the container` : "");
}
function appCard(app) {
  const card = el("div", "app"), head = el("div", "app-row");
  head.appendChild(el("span", "app-name", app.name));
  const status = { "watched": "ok", "partly watched": "part", "not watched": "off" }[app.status];
  head.appendChild(el("span", "badge" + (status ? " app-" + status : ""), app.status === "no need" ? "nothing to watch" : app.status));
  if ((app.review || []).length) head.appendChild(el("span", "badge app-part", "to review"));
  if (!(app.pids || []).length) head.appendChild(el("span", "badge", "not listening now"));
  card.appendChild(head);
  const where = app.container ? "container " + app.container : app.unit || app.program;
  const line = el("div", "muted", where + (app.first ? " · first seen " + fmtTime(app.first) : ""));
  line.title = app.command;
  card.appendChild(line);
  for (const [reach, text] of Object.entries(APP_REACH)) {
    const names = [...new Set((app.sockets || []).filter((s) => s.reach === reach).map(socketName))];
    if (!names.length) continue;
    const row = el("div", "app-row");
    row.appendChild(el("span", "badge" + (reach === "network" ? " app-part" : ""), text));
    row.appendChild(el("span", null, names.slice(0, 12).join(", ") + (names.length > 12 ? ` and ${names.length - 12} more` : ""))).title = names.join("\n");
    card.appendChild(row);
  }
  for (const q of app.review || []) card.appendChild(appQuestion(app, q));
  if (app.kind !== "service") for (const f of app.folders || []) {
    const row = el("div", "app-row");
    row.appendChild(el("code", f.watch ? null : "muted", f.path));
    row.appendChild(el("span", "muted", (f.watch ? "watched" : "not watched") + " · from " + f.source + (f.note ? " · " + f.note : "")));
    if (f.watch) row.appendChild(appButton("Stop watching", "do not scan what is written there", () => answerApp(app, "unwatch", f.path)));
    else if (!/^holds more/.test(f.note || "")) row.appendChild(appButton("Watch", "scan what is written there", () => answerApp(app, "watch", f.path)));
    card.appendChild(row);
  }
  const foot = el("div", "app-row");
  if (app.kind === "service") foot.appendChild(appButton("Mark as web application", "watch its folders", () => answerApp(app, "kind", "web")));
  else if (app.decided) foot.appendChild(appButton("Mark as other service", "stop watching its folders", () => answerApp(app, "kind", "service")));
  foot.appendChild(appButton("Reset answers", "go back to what perch finds by itself", () => answerApp(app, "forget", "")));
  card.appendChild(foot);
  return card;
}
function renderApps() {
  if (!appData) return;
  const list = $("alist"); list.textContent = "";
  if (!appData.enabled) { $("ameta").textContent = "Applications are not looked for. Turn on “applications” in the Settings tab."; return; }
  const q = $("aq").value.trim().toLowerCase(), review = $("areview").checked, reach = $("areach").value;
  // Nearly every desktop program has a socket file, so those are only shown on request.
  const quiet = (a) => !reach && !q && !review && a.reach === "file" && !(a.review || []).length;
  const want = appData.apps.filter((a) => (!review || (a.review || []).length) && (!reach || a.reach === reach) && !quiet(a) &&
    (!q || [a.name, a.unit, a.container, a.program, ...(a.sockets || []).map(socketName), ...(a.folders || []).map((f) => f.path)].some((v) => String(v || "").toLowerCase().includes(q))));
  for (const a of want) list.appendChild(appCard(a));
  const n = appData.apps.filter((a) => (a.review || []).length).length, hidden = appData.apps.filter(quiet).length;
  $("ameta").textContent = `${want.length} of ${appData.apps.length} applications, ${n} to review` + (hidden ? `, ${hidden} with only socket files hidden` : "");
}
for (const [id, ev] of [["aq", "input"], ["areview", "change"], ["areach", "change"]]) $(id).addEventListener(ev, renderApps);

// -------------------------------------------------------------- trends
const SVGNS = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs) {
  const e = document.createElementNS(SVGNS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  return e;
}
// lineChart draws one filled line per field over the bucket array. Data is
// numeric only, built via the SVG DOM API — never innerHTML. A null leaves a gap.
// Optional: fmt formats the largest value, time is the key of the time of a
// bucket (else they are evenly spaced), and min is the least height of the scale.
function lineChart(host, buckets, fields, { fmt = String, time, min = 1 } = {}) {
  host.textContent = "";
  const W = host.clientWidth || 600, H = 170, padL = time ? 56 : 34, padB = 18, padT = 8, padR = 8;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", height: H });
  const n = buckets.length;
  let max = min;
  for (const b of buckets) for (const f of fields) max = Math.max(max, b[f.key] || 0);
  const at = (i) => (time ? (buckets[i][time] - buckets[0][time]) / (buckets[n - 1][time] - buckets[0][time]) : i / (n - 1));
  const x = (i) => padL + (W - padL - padR) * (n <= 1 ? 0 : at(i));
  const y = (v) => H - padB - (H - padB - padT) * (v / max);
  // axes
  svg.appendChild(svgEl("line", { x1: padL, y1: H - padB, x2: W - padR, y2: H - padB, class: "axis" }));
  svg.appendChild(svgEl("line", { x1: padL, y1: padT, x2: padL, y2: H - padB, class: "axis" }));
  const ylab = svgEl("text", { x: padL - 4, y: padT + 8, class: "axlabel", "text-anchor": "end" });
  ylab.textContent = fmt(max); svg.appendChild(ylab);
  if (time && n > 1) {
    for (const [i, anchor] of [[0, "start"], [n - 1, "end"]]) {
      const t = svgEl("text", { x: x(i), y: H - 5, class: "axlabel", "text-anchor": anchor });
      t.textContent = new Date(buckets[i][time]).toLocaleTimeString(); svg.appendChild(t);
    }
  }
  for (const f of fields) {
    let d = "", area = "", from = -1; // from is where the current stretch without a gap began
    const floor = (H - padB).toFixed(1);
    buckets.forEach((b, i) => {
      if (b[f.key] === null) { from = -1; return; }
      const p = x(i).toFixed(1) + " " + y(b[f.key] || 0).toFixed(1) + " ";
      d += (from < 0 ? "M" : "L") + p;
      area += (from < 0 ? `M${x(i).toFixed(1)} ${floor} ` : "") + "L" + p;
      if (from < 0) from = i;
      if (i === n - 1 || buckets[i + 1][f.key] === null) area += `L${x(i).toFixed(1)} ${floor} Z `;
    });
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
    const lbl = el("span", "bar-label", it.label);
    if (it.title) lbl.title = it.title;
    row.appendChild(lbl);
    const track = el("div", "bar-track");
    const fill = el("div", "bar-fill"); fill.style.width = (100 * it.value / max).toFixed(1) + "%";
    if (it.color) fill.style.background = it.color;
    track.appendChild(fill); row.appendChild(track);
    row.appendChild(el("span", "bar-val", String(it.value)));
    host.appendChild(row);
  }
}
async function loadTrends() {
  const win = $("twindow").value;
  let s, h;
  try {
    s = await (await api("/api/series?window=" + win + "&buckets=60")).json();
    h = await (await api("/api/hosts")).json();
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
    .map((x) => ({ label: x.hostname || x.ip, title: x.hostname ? x.hostname + " (" + x.ip + ")" : x.ip, value: x.count }));
  barChart($("chartHosts"), hosts);
  const secs = Math.round(s.bucket_sec || 0);
  $("tmeta").textContent = b.length ? `${b.length} buckets × ${secs}s — ${new Date(s.start).toLocaleTimeString()}–${new Date(s.end).toLocaleTimeString()}` : "no data yet";

  // Vulnerability severity distribution (independent of the time window).
  let v;
  try { v = await (await api("/api/vulns")).json(); } catch { v = null; }
  const sevColor = { critical: "#ff5c6c", high: "#ff9f43", medium: "#ffd24a", low: "#4aa3ff", none: "#5a6b7a", unknown: "#8b98a9" };
  const vbars = v && v.summary ? SEV_ORDER.filter((k) => v.summary[k])
    .map((k) => ({ label: k, value: v.summary[k], color: sevColor[k] })) : [];
  barChart($("chartVulns"), vbars);
  if (!v || !v.available) $("vulnMeta").textContent = v ? (v.err || "scanning unavailable") : "no data";
  else $("vulnMeta").textContent = `${v.targets || 0} targets scanned${v.scanned_at ? " · " + new Date(v.scanned_at).toLocaleString() : ""}`;

  await renderVulnTrend(s, sevColor);
  renderSqlCharts(win, sevColor);
}

// renderVulnTrend plots the recorded vulnerability totals (by severity) across
// the selected window as a step function: each scan sets the level that holds
// until the next scan, so the line reflects the known count at every point in
// the window — including a baseline carried in from the last scan before it.
async function renderVulnTrend(s, sevColor) {
  let vh;
  try { vh = await (await api("/api/vulns/history")).json(); } catch { vh = null; }
  const pts = (vh && vh.points ? vh.points : [])
    .map((p) => ({ t: new Date(p.at).getTime(), sum: p.summary || {} }))
    .sort((a, b) => a.t - b.t);
  const fields = ["critical", "high", "medium", "low"].map((k) => ({ key: k, color: sevColor[k], label: k }));
  const start = s.start, end = s.end, N = 60;
  const buckets = [];
  let pi = 0, cur = null;
  for (let i = 0; i < N; i++) {
    const t = start + (end - start) * (N <= 1 ? 0 : i / (N - 1));
    while (pi < pts.length && pts[pi].t <= t) { cur = pts[pi].sum; pi++; }
    const b = {};
    for (const f of fields) b[f.key] = cur ? (cur[f.key] || 0) : 0;
    buckets.push(b);
  }
  lineChart($("chartVulnTrend"), buckets, fields);
  legend($("legVulnTrend"), fields);
  const inWin = pts.filter((p) => p.t >= start && p.t <= end).length;
  $("vulnTrendMeta").textContent = pts.length
    ? `${inWin} scan${inWin === 1 ? "" : "s"} in window · ${pts.length} recorded`
    : "no scans recorded yet";
}

// winNanos converts a window label (15m/1h/6h/24h) to a unix-nanosecond cutoff.
function winNanos(win) {
  const secs = { "15m": 900, "1h": 3600, "6h": 21600, "24h": 86400 }[win] || 3600;
  return (Date.now() - secs * 1000) * 1e6;
}
async function sqlRows(sql, max) {
  try {
    const r = await api("/api/query", {
      method: "POST", headers: { "Content-Type": "application/json", "X-Perch": "1" },
      body: JSON.stringify({ sql, max: max || 1000 }),
    });
    return await r.json();
  } catch { return { error: "connection lost" }; }
}
function rowsToBars(res, colorFn) {
  if (!res || res.error || !res.rows) return [];
  return res.rows.map((r) => ({
    label: r[0] == null ? "∅" : String(r[0]),
    value: Number(r[1]) || 0,
    color: colorFn ? colorFn(r[0] == null ? "" : String(r[0])) : undefined,
  }));
}
// renderSqlCharts draws the SQL-powered Trends bars (dogfooding /api/query).
async function renderSqlCharts(win, sevColor) {
  const since = winNanos(win);
  const sc = (s) => sevColor[s] || sevColor.unknown;
  const jobs = [
    ["chartAlertSev", `SELECT severity, count(*) c FROM events WHERE kind='alert' AND ts>=${since} GROUP BY severity ORDER BY c DESC`, sc],
    ["chartAlertRules", `SELECT type, count(*) c FROM events WHERE kind='alert' AND ts>=${since} GROUP BY type ORDER BY c DESC LIMIT 10`, null],
    ["chartComms", `SELECT comm, count(*) c FROM events WHERE comm<>'' AND ts>=${since} GROUP BY comm ORDER BY c DESC LIMIT 10`, null],
    ["chartUids", `SELECT uid, count(*) c FROM events WHERE ts>=${since} GROUP BY uid ORDER BY c DESC LIMIT 10`, null],
    ["chartVulnPkgs", `SELECT pkg, count(*) c FROM vulns GROUP BY pkg ORDER BY c DESC LIMIT 10`, null],
    ["chartPkgMgr", `SELECT manager, count(*) c FROM packages GROUP BY manager ORDER BY c DESC`, null],
  ];
  for (const [id, sql, colorFn] of jobs) {
    const res = await sqlRows(sql, 100);
    barChart($(id), rowsToBars(res, colorFn));
  }
}

// --------------------------------------------------------- performance
let perfData = null, perfTimer = null;
const pct = (v) => (v === null || v === undefined ? "–" : (v >= 10 ? v.toFixed(0) : v >= 0.1 || v === 0 ? v.toFixed(1) : v >= 0.001 ? v.toFixed(3) : "<0.001") + "%");
const perSec = (v) => (v === null || v === undefined ? "–" : v >= 10 || v === 0 ? Math.round(v).toLocaleString() : v.toFixed(1));
const fmtNS = (v) => (v === null || v === undefined ? "–" : v >= 1e6 ? (v / 1e6).toFixed(1) + " ms" : v >= 1000 ? (v / 1000).toFixed(1) + " µs" : Math.round(v) + " ns");
const fmtBytes = (n) => (n >= 1 << 30 ? (n / (1 << 30)).toFixed(1) + " GB" : n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + " MB" : n >= 1024 ? (n / 1024).toFixed(0) + " KB" : (n || 0) + " B");
function fmtSpan(s) {
  const d = Math.floor(s / 86400), h = Math.floor(s / 3600) % 24, m = Math.floor(s / 60) % 60;
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : m ? `${m}m ${Math.floor(s % 60)}s` : Math.floor(s) + "s";
}
// loadPerf shows what perch costs. It repeats while the tab is open, with or
// without "live": the kernel only times the programs while someone looks.
// byItself says that nobody asked, so that it does not keep the session alive.
async function loadPerf(byItself) {
  clearTimeout(perfTimer);
  let again = 5000;
  try {
    const r = await api("/api/perf", byItself === true ? { headers: { "X-Perch-Background": "1" } } : {});
    if (!r.ok) { $("perfmeta").textContent = (await r.text()).trim(); return; }
    perfData = await r.json();
    if (perfData.bpf.cpu === null && !perfData.bpf.error) again = 1500; // the first rates are on their way
    renderPerf();
  } catch { $("perfmeta").textContent = "connection lost"; }
  clearTimeout(perfTimer);
  perfTimer = setTimeout(perfAgain, again);
}
function perfAgain() { if (view === "perf" && !document.hidden && !loginDone) loadPerf(true); }
document.addEventListener("visibilitychange", perfAgain);

function renderPerf() {
  const d = perfData, p = d.process, b = d.bpf;
  $("perfmeta").textContent = `perch has been running for ${fmtSpan(d.uptime)} · ${d.cores} cores · updates every 5s while this tab is open`;
  const cards = $("perfcards"); cards.textContent = "";
  const card = (name, value, lines, bad) => {
    const c = el("div", "perf-card" + (bad ? " bad" : ""));
    c.appendChild(el("div", "muted", name)); c.appendChild(el("div", "perf-value", value));
    for (const l of lines) if (l) c.appendChild(el("div", "muted", l));
    cards.appendChild(c);
  };
  const waiting = (what, u) => u && `${what}: ${u.used.toLocaleString()} of ${u.size.toLocaleString()}`;
  card("CPU, perch", pct(p.cpu), [`${pct(p.cpu / d.cores)} of the machine`, `${fmtSpan(p.cpu_sec)} of CPU time in total`]);
  card("CPU, eBPF programs", b.cpu === null ? (b.error ? "unknown" : "measuring…") : pct(b.cpu),
    [b.cpu !== null && `${pct(b.cpu / d.cores)} of the machine`, b.runs !== null && `${perSec(b.runs)} runs per second`]);
  card("Memory", fmtBytes(p.rss), [`${pct(100 * p.rss / d.memory)} of ${fmtBytes(d.memory)}`, "peak " + fmtBytes(p.peak_rss), p.swap > 0 && fmtBytes(p.swap) + " in swap"]);
  card("Memory, eBPF", b.programs && b.programs.length ? fmtBytes(b.memory) : "measuring…", ["in the kernel, not part of the process"]);
  card("Events", perSec(p.events) + "/s", [d.events.toLocaleString() + " since the start", waiting("waiting", d.queue),
    d.ring && `ring buffer ${pct(100 * d.ring.used / d.ring.size)} full`]);
  card("Lost events", d.drops.toLocaleString(), [d.drops ? "the ring buffer was full: perch did not see these" : "the ring buffer has never been full"], d.drops > 0);
  if (d.scans) card("File scans", d.scans.used.toLocaleString() + " waiting", [`room for ${d.scans.size.toLocaleString()}`, `${d.scans_dropped.toLocaleString()} skipped because it was full`], d.scans_dropped > 0);
  card("Database", fmtBytes(d.db.active_bytes), [d.db.records.toLocaleString() + " records", d.db.sealed_bytes > 0 && fmtBytes(d.db.sealed_bytes) + " of archives",
    `${fmtBytes(p.written)} written to disk since the start`]);
  card("Process", `${p.threads} threads`, [`${p.goroutines.toLocaleString()} goroutines`, `${p.files.toLocaleString()} open files`, `${p.gc.toLocaleString()} garbage collections`]);

  const h = d.history, draw = (id, fields, opt) => { lineChart($("chart" + id), h, fields, { time: "t", ...opt }); legend($("leg" + id), fields); };
  draw("PerfCPU", [{ key: "cpu", color: "#4aa3ff", label: "perch" }, { key: "bpf", color: "#ff9f43", label: "eBPF programs (only while this tab is open)" }], { fmt: pct });
  draw("PerfMem", [{ key: "rss", color: "#c678dd", label: "resident" }, { key: "heap", color: "#6fcf97", label: "of which Go heap" }], { fmt: fmtBytes });
  draw("PerfEvents", [{ key: "events", color: "#6fcf97", label: "handled" }], { fmt: perSec });

  $("perferr").textContent = b.error || ""; $("perferr").classList.toggle("hidden", !b.error);
  $("perfprogmeta").textContent = b.programs && b.programs.length ? `(${b.programs.length} loaded; they run inside the kernel, in every process that triggers them)` : "";
  renderPerfTables();
}
function renderPerfTables() {
  const b = (perfData || {}).bpf || {}, progs = $("perfprogrows"), maps = $("perfmaprows");
  progs.textContent = ""; maps.textContent = "";
  for (const g of sorted("perfprogtbl", b.programs || [])) {
    const tr = el("tr");
    tr.title = "program id " + g.id;
    for (const v of [g.name, g.attach || "", g.type || "", pct(g.cpu), perSec(g.runs), fmtNS(g.avg_ns), g.missed.toLocaleString(), fmtBytes(g.memory)]) tr.appendChild(cell(v));
    if (g.gone) tr.firstChild.className = "perf-problem";
    progs.appendChild(tr);
  }
  for (const m of sorted("perfmaptbl", b.maps || [])) {
    const tr = el("tr");
    tr.title = m.count > 1 ? m.count + " maps, one for each program" : "map id " + m.id;
    for (const v of [m.name + (m.count > 1 ? " ×" + m.count : ""), m.type, m.max_entries.toLocaleString(), fmtBytes(m.memory)]) tr.appendChild(cell(v));
    maps.appendChild(tr);
  }
}

// ----------------------------------------------------------- dependencies
let depsData = { packages: [], images: [], sources: [] };
let vulnData = null;          // full VulnReport from /api/vulns
const SEV_ORDER = ["critical", "high", "medium", "low", "none", "unknown"];
function sevClass(sev) { return "sev-" + (SEV_ORDER.includes(sev) ? sev : "unknown"); }
// imageRefJS mirrors deps.imageRef: the ref trivy scans and keys findings by.
function imageRefJS(im) {
  if (im.repository && im.repository !== "<none>") {
    if (im.tag && im.tag !== "<none>") return im.repository + ":" + im.tag;
    return im.repository;
  }
  return im.digest || im.id || "";
}
function fmtSize(n) {
  if (!n || n <= 0) return "-";
  const u = ["B", "K", "M", "G", "T"];
  let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i === 0 ? v : v.toFixed(1)) + u[i];
}
async function loadDeps() {
  $("dmeta").textContent = "scanning…";
  let d;
  try { d = await (await api("/api/deps")).json(); }
  catch { $("dmeta").textContent = "connection lost"; return; }
  depsData = { packages: d.packages || [], images: d.images || [], sources: d.sources || [] };
  // Source summary chips.
  const box = $("dsources"); box.textContent = "";
  for (const s of depsData.sources) {
    const chip = el("span", "chip" + (s.err ? " chip-err" : ""));
    chip.textContent = `${s.name}: ${s.count}`;
    chip.title = s.err ? (s.kind + " — error: " + s.err) : (s.kind + " — ok");
    box.appendChild(chip);
  }
  const when = d.collected ? new Date(d.collected).toLocaleTimeString() : "";
  $("dmeta").textContent = `${depsData.packages.length} packages, ${depsData.images.length} images${when ? " · inventoried " + when : ""}`;
  try { vulnData = await (await api("/api/vulns")).json(); }
  catch { vulnData = null; }
  renderVulnBar();
  renderDeps();
}

// renderVulnBar draws the severity summary + scan status banner on the deps tab.
function renderVulnBar() {
  const bar = $("dvulnbar"); bar.textContent = "";
  if (!vulnData) return;
  const sum = vulnData.summary || {};
  if (!vulnData.available) {
    const chip = el("span", "chip chip-err",
      vulnData.err || "vulnerability scanning unavailable (enable -vuln-scan; sync the OSV index with 'perch vulndb sync')");
    bar.appendChild(chip);
    return;
  }
  let total = 0;
  for (const s of SEV_ORDER) {
    const n = sum[s] || 0; total += n;
    if (!n) continue;
    const chip = el("span", "chip clickable vuln-chip " + sevClass(s));
    chip.textContent = `${s}: ${n}`;
    chip.title = "filter findings to " + s;
    chip.addEventListener("click", () => { $("dkind").value = "vulns"; $("dq").value = s; renderDeps(); });
    bar.appendChild(chip);
  }
  const clean = el("span", "chip", total ? `${total} findings` : "no known vulnerabilities");
  bar.appendChild(clean);
  const when = vulnData.scanned_at ? new Date(vulnData.scanned_at).toLocaleString() : "never";
  const meta = el("span", "chip", "scanned: " + when);
  if (vulnData.version) meta.title = vulnData.version;
  bar.appendChild(meta);
  if (vulnData.err) bar.appendChild(el("span", "chip chip-err", vulnData.err));
}

// vulnIndex builds per-target {count, worst, bySeverity} and the flat finding list.
function worstSev(summary) {
  for (const s of SEV_ORDER) if ((summary || {})[s]) return s;
  return null;
}
function vulnIndex() {
  const byTarget = {}; const all = []; const byPkg = {}; let hostScanned = false;
  if (vulnData && vulnData.targets) {
    for (const t of vulnData.targets) {
      const vulns = t.vulns || [];
      byTarget[t.target] = { summary: t.summary || {}, count: vulns.length, worst: worstSev(t.summary), vulns };
      for (const v of vulns) all.push(v);
      if (t.kind === "host") {
        hostScanned = true;
        // Index host-package findings by package name so a system-package row
        // can show and open exactly what affects it.
        for (const v of vulns) {
          const k = (v.pkg || "").toLowerCase();
          if (!k) continue;
          (byPkg[k] = byPkg[k] || []).push(v);
        }
      }
    }
  }
  return { byTarget, all, byPkg, hostScanned };
}

// openVulnDetail shows every CVE affecting one dependency: what, how bad, the
// installed vs fixed version, the advisory title and a link to it ("why").
function openVulnDetail(title, vulns) {
  const body = $("vulnModalBody"); body.textContent = "";
  $("vulnModalTitle").textContent = title;
  const sorted = (vulns || []).slice().sort((a, b) =>
    (SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity)) || (a.id || "").localeCompare(b.id || ""));
  if (!sorted.length) { body.appendChild(el("p", "muted", "No known vulnerabilities.")); }
  for (const v of sorted) {
    const card = el("div", "vuln-card");
    const head = el("div", "vuln-card-head");
    head.appendChild(el("span", "badge " + sevClass(v.severity), v.severity || "unknown"));
    if (v.url) {
      const a = el("a", "vuln-id", v.id || "-");
      a.href = v.url; a.target = "_blank"; a.rel = "noreferrer noopener";
      head.appendChild(a);
    } else { head.appendChild(el("span", "vuln-id", v.id || "-")); }
    card.appendChild(head);
    if (v.title) card.appendChild(el("div", "vuln-title", v.title));
    const fix = el("div", "vuln-fix");
    fix.appendChild(el("span", "muted", "installed "));
    fix.appendChild(el("span", null, v.installed || "?"));
    fix.appendChild(el("span", "muted", v.fixed ? " · fixed in " : " · no fixed version"));
    if (v.fixed) fix.appendChild(el("span", "vuln-fixed", v.fixed));
    card.appendChild(fix);
    body.appendChild(card);
  }
  $("vulnModal").classList.remove("hidden");
}
function closeVulnDetail() { $("vulnModal").classList.add("hidden"); }
let depsVulns = null; // what is known to be vulnerable, for sorting
function renderDeps() {
  const q = $("dq").value.trim().toLowerCase();
  const kind = $("dkind").value;
  const showPkg = kind === "all" || kind === "packages";
  const showImg = kind === "all" || kind === "images";
  const showVuln = kind === "all" || kind === "vulns";
  $("dpkgwrap").classList.toggle("hidden", !showPkg);
  $("dimgwrap").classList.toggle("hidden", !showImg);
  $("dvulnwrap").classList.toggle("hidden", !showVuln);
  const vi = depsVulns = vulnIndex();

  const pkgs = depsData.packages.filter((p) => !q ||
    (p.name || "").toLowerCase().includes(q) || (p.version || "").toLowerCase().includes(q) ||
    (p.manager || "").includes(q) || (p.arch || "").toLowerCase().includes(q));
  const ptb = $("dpkgrows"); ptb.textContent = "";
  for (const p of sorted("dpkgtbl", pkgs)) {
    const tr = el("tr");
    tr.appendChild(cell(p.manager, "nowrap"));
    tr.appendChild(cell(p.name));
    tr.appendChild(cell(p.version || "-", "nowrap"));
    tr.appendChild(cell(p.arch || "-", "nowrap"));
    // Vulnerability badge for this system package (host scan).
    const vtd = el("td", "nowrap");
    const pv = vi.byPkg[(p.name || "").toLowerCase()];
    if (pv && pv.length) {
      const summary = {}; for (const v of pv) summary[v.severity] = (summary[v.severity] || 0) + 1;
      const b = el("span", "badge clickable " + sevClass(worstSev(summary) || "unknown"), String(pv.length));
      b.title = "click to see what is vulnerable and why";
      tr.classList.add("clickable");
      tr.addEventListener("click", () => openVulnDetail(`${p.name} ${p.version || ""}`.trim(), pv));
      vtd.appendChild(b);
    } else {
      vtd.appendChild(el("span", "muted", vi.hostScanned ? "clean" : "-"));
    }
    tr.appendChild(vtd);
    ptb.appendChild(tr);
  }
  $("dpkgCount").textContent = `(${pkgs.length})`;

  const imgs = depsData.images.filter((im) => !q ||
    (im.repository || "").toLowerCase().includes(q) || (im.tag || "").toLowerCase().includes(q) ||
    (im.runtime || "").includes(q) || (im.namespace || "").toLowerCase().includes(q) ||
    (im.id || "").includes(q) || (im.digest || "").toLowerCase().includes(q));
  const itb = $("dimgrows"); itb.textContent = "";
  for (const im of sorted("dimgtbl", imgs)) {
    const tr = el("tr");
    tr.appendChild(cell(im.runtime + (im.namespace ? " · " + im.namespace : ""), "nowrap"));
    tr.appendChild(findCell(im.repository || "<none>", "", ["container", im.repository]));
    tr.appendChild(cell(im.tag || "-", "nowrap"));
    const idc = cell(im.id || "-", "nowrap"); if (im.digest) idc.title = im.digest;
    tr.appendChild(idc);
    tr.appendChild(cell(fmtSize(im.size), "nowrap"));
    tr.appendChild(cell(im.containers ? String(im.containers) : "-", "nowrap"));
    // Vulnerability badge for this image, if a scan covered it.
    const vtd = el("td", "nowrap");
    const ref = imageRefJS(im);
    const info = vi.byTarget[ref];
    if (info && info.count > 0) {
      const b = el("span", "badge clickable " + sevClass(info.worst || "unknown"), String(info.count));
      b.title = "click to see what is vulnerable and why";
      tr.classList.add("clickable");
      tr.addEventListener("click", () => openVulnDetail(ref, info.vulns));
      vtd.appendChild(b);
    } else if (info) {
      vtd.appendChild(el("span", "muted", "clean"));
    } else {
      vtd.appendChild(el("span", "muted", "-"));
    }
    tr.appendChild(vtd);
    itb.appendChild(tr);
  }
  $("dimgCount").textContent = `(${imgs.length})`;

  // Findings table.
  const findings = vi.all.filter((v) => !q ||
    (v.id || "").toLowerCase().includes(q) || (v.pkg || "").toLowerCase().includes(q) ||
    (v.severity || "").includes(q) || (v.target || "").toLowerCase().includes(q));
  findings.sort((a, b) => (SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity)) ||
    (a.target || "").localeCompare(b.target || "") || (a.pkg || "").localeCompare(b.pkg || ""));
  const vtb = $("dvulnrows"); vtb.textContent = "";
  for (const v of sorted("dvulntbl", findings)) {
    const tr = el("tr");
    const sc = el("td", "nowrap"); sc.appendChild(el("span", "badge " + sevClass(v.severity), v.severity)); tr.appendChild(sc);
    if (v.url) {
      const idc = el("td", "nowrap"); const a = el("a", null, v.id || "-");
      a.href = v.url; a.target = "_blank"; a.rel = "noreferrer noopener"; idc.appendChild(a); tr.appendChild(idc);
    } else { tr.appendChild(cell(v.id || "-", "nowrap")); }
    const tc = cell(v.target || "-", "nowrap"); if (v.title) tc.title = v.title; tr.appendChild(tc);
    tr.appendChild(cell(v.pkg || "-"));
    tr.appendChild(cell(v.installed || "-", "nowrap"));
    tr.appendChild(cell(v.fixed || "-", "nowrap"));
    vtb.appendChild(tr);
  }
  $("dvulnCount").textContent = `(${findings.length})`;
}

// --------------------------------------------------------------------- dns
const DNS_PAGE = 200;
let dnsOffset = 0, dnsSeq = 0;
const dnsFailures = { NXDOMAIN: "no such name", NOANSWER: "no reply", SERVFAIL: "server failed", REFUSED: "refused", FAILED: "failed" };
async function loadDNS() {
  const seq = ++dnsSeq, names = $("nview").value === "names";
  const p = new URLSearchParams({ view: names ? "names" : "", result: $("nresult").value, q: $("nq").value.trim(), pid: $("npid").value.trim() });
  if ($("nrelayed").checked) p.set("relayed", "1");
  if ($("ndeep").checked && !names) p.set("deep", "1");
  p.set("limit", DNS_PAGE); p.set("offset", dnsOffset);
  addSort(names ? "nnametbl" : "ntbl", p);
  let d;
  try {
    const r = await api("/api/dns?" + p);
    if (!r.ok) throw new Error();
    d = await r.json();
  } catch { if (seq === dnsSeq) $("nmeta").textContent = "the lookups could not be loaded"; return; }
  if (seq !== dnsSeq) return;
  $("nlookwrap").classList.toggle("hidden", names);
  $("nnamewrap").classList.toggle("hidden", !names);
  $("ndeepLabel").classList.toggle("hidden", names || $("deepLabel").classList.contains("hidden"));
  const off = d.enabled ? "" : " · recording is off (setting \"dns\")";
  const empty = (tb, cols) => { const tr = el("tr"), td = el("td", "empty", "no matching lookups"); td.colSpan = cols; tr.appendChild(td); tb.appendChild(tr); };
  if (names) {
    const tb = $("nnames"); tb.textContent = "";
    for (const n of d.names) {
      const tr = el("tr", "clickable");
      tr.title = "show the lookups of this name";
      tr.appendChild(findCell(n.name, "dnsname", ["name", n.name]));
      tr.appendChild(cell(n.lookups.toLocaleString(), "nowrap"));
      tr.appendChild(cell(n.failed ? n.failed.toLocaleString() : "-", "nowrap"));
      tr.appendChild(find(cell(n.programs.join(", "), "summary"), n.programs.map((x) => ["comm", x.slice(0, 15)])));
      tr.appendChild(cell(fmtTime(n.first), "nowrap"));
      tr.appendChild(cell(fmtTime(n.last), "nowrap"));
      tr.addEventListener("click", () => { $("nq").value = n.name; $("nview").value = "lookups"; dnsFirstPage(); });
      tb.appendChild(tr);
    }
    if (!d.names.length) empty(tb, 6);
    $("nmeta").textContent = `${d.more ? "the first " : ""}${d.names.length.toLocaleString()} name${d.names.length === 1 ? "" : "s"}` + off;
    $("npager").classList.add("hidden");
    return;
  }
  const recs = d.records || [], tb = $("nrows"); tb.textContent = "";
  for (const r of recs) {
    const e = parsedRaw(r) || {}, tr = el("tr");
    tr.appendChild(cell(fmtTime(r.time), "nowrap"));
    const who = find(el("td"), [["comm", r.comm], containerValue(r.container)]);
    who.appendChild(document.createTextNode(e.program || r.comm || "?"));
    if (r.container) { who.appendChild(document.createTextNode(" ")); who.appendChild(containerBadge(r.container)); }
    if (e.asked_by) {
      const [, comm, pid] = /^(.*)\((\d+)\)$/.exec(e.asked_by) || [];
      who.appendChild(find(el("div", "muted", "for " + e.asked_by), [["pid", pid], ["comm", comm]]));
    }
    tr.appendChild(who);
    tr.appendChild(findCell(String(r.pid), "nowrap", ["pid", r.pid]));
    tr.appendChild(cell(e.record_type || "", "nowrap"));
    const name = findCell(e.query || "", "dnsname", ["name", e.query]);
    if (e.repeats) name.appendChild(el("span", "muted", ` ×${e.repeats + 1}`));
    tr.appendChild(name);
    const answers = e.answers || [];
    const ans = cell(answers.length ? answers.map((a) => a.data).join(", ") : e.status === "NOERROR" ? "no such record" : dnsFailures[e.status] || e.status || "", "summary" + (answers.length ? "" : " muted"));
    ans.title = [e.status].concat(answers.map((a) => `${a.type} ${a.data}` + (a.ttl ? ` (valid for ${a.ttl} s)` : ""))).join("\n");
    find(ans, answers.map((a) => [a.type === "A" || a.type === "AAAA" ? "address" : "name", a.data]));
    tr.appendChild(ans);
    const srv = findCell(e.server || "system", "nowrap", ["address", e.server]);
    srv.title = e.server ? "asked over " + (e.protocol || "").toUpperCase() : "The program asked the C library, which got the answer from a service of this system or from /etc/hosts, not with a DNS message of its own.";
    tr.appendChild(srv);
    tr.appendChild(cell(e.duration_ms ? (e.duration_ms < 10 ? e.duration_ms.toFixed(1) : Math.round(e.duration_ms)) + " ms" : "-", "nowrap"));
    tb.appendChild(tr);
  }
  if (!recs.length) empty(tb, 8);
  const live = $("ndeep").checked && !byTime("ntbl") ? " · archives are only searched newest first" : "";
  $("nmeta").textContent = `${d.matched.toLocaleString()}${d.more ? "+" : ""} lookup${d.matched === 1 ? "" : "s"}` + live + off;
  $("npager").classList.toggle("hidden", !dnsOffset && d.matched <= DNS_PAGE);
  $("npageinfo").textContent = recs.length ? `${dnsOffset + 1}–${dnsOffset + recs.length}` : "nothing more";
  $("nprev").disabled = !dnsOffset;
  $("nnext").disabled = dnsOffset + recs.length >= d.matched && !d.more || !recs.length;
}
function dnsFirstPage() { dnsOffset = 0; loadDNS(); }

// ---------------------------------------------------------------- browsing
let browserData = { visits: [], domains: [], sources: [], enabled: true };

async function loadBrowser() {
  $("bmeta").textContent = "reading…";
  let d;
  try { d = await (await api("/api/browser")).json(); }
  catch { $("bmeta").textContent = "connection lost"; return; }
  browserData = {
    visits: d.visits || [], domains: d.domains || [], sources: d.sources || [],
    enabled: d.enabled !== false,
  };
  const box = $("bsources"); box.textContent = "";
  if (!browserData.enabled) {
    $("bmeta").textContent = d.note || "browser URL tracking is disabled (run with -browser)";
    $("burlrows").textContent = ""; $("bdomrows").textContent = "";
    $("burlCount").textContent = ""; $("bdomCount").textContent = "";
    return;
  }
  // Populate the user/browser filter dropdowns from the data (once per load).
  fillFilter("buser", browserData.sources.map((s) => s.user));
  fillFilter("bbrowser", browserData.sources.map((s) => s.browser));
  for (const s of browserData.sources) {
    const chip = el("span", "chip" + (s.available ? "" : " chip-err"));
    const who = [s.browser, s.user, s.profile].filter(Boolean).join(" · ");
    chip.textContent = `${who}: ${s.count}`;
    chip.title = s.available ? s.path : (s.path + " — error: " + s.err);
    box.appendChild(chip);
  }
  const when = d.collected ? new Date(d.collected).toLocaleTimeString() : "";
  $("bmeta").textContent = `${browserData.visits.length} URLs across ${browserData.sources.length} ` +
    `source(s)${d.truncated ? " (capped)" : ""}${when ? " · read " + when : ""}`;
  browserPage = 0;
  renderBrowser();
}

// fillFilter adds any new option values to a <select>, keeping its selection.
function fillFilter(id, values) {
  const sel = $(id);
  const have = new Set(Array.from(sel.options).map((o) => o.value));
  for (const v of Array.from(new Set(values)).filter(Boolean).sort()) {
    if (!have.has(v)) { const o = el("option", null, v); o.value = v; sel.appendChild(o); }
  }
}

let browserPage = 0; // current page index for whichever Browsing view is shown

function renderBrowser() {
  if (!browserData.enabled) { $("bpager").classList.add("hidden"); return; }
  const q = $("bq").value.trim().toLowerCase();
  const kind = $("bkind").value;
  const user = $("buser").value, browserName = $("bbrowser").value;
  const showUrls = kind === "urls";
  $("burlwrap").classList.toggle("hidden", !showUrls);
  $("bdomwrap").classList.toggle("hidden", showUrls);

  const match = (v) => (!user || v.user === user) && (!browserName || v.browser === browserName) &&
    (!q || (v.url || "").toLowerCase().includes(q) || (v.title || "").toLowerCase().includes(q) ||
      (v.host || "").toLowerCase().includes(q) || (v.browser || "").toLowerCase().includes(q) ||
      (v.user || "").toLowerCase().includes(q));

  // Build the full filtered list for the active view, then show one page of it.
  const rows = showUrls
    ? sorted("burltbl", browserData.visits.filter(match))
    : sorted("bdomtbl", aggregateDomains(browserData.visits.filter(match)).filter((d) => !q || d.host.toLowerCase().includes(q)));
  const { pageRows, start } = paginateBrowser(rows.length, rows);

  if (showUrls) {
    const tb = $("burlrows"); tb.textContent = "";
    for (const v of pageRows) {
      const tr = el("tr");
      tr.appendChild(cell(v.last_visit ? fmtTime(v.last_visit) : "-", "nowrap"));
      tr.appendChild(cell(v.visit_count ? String(v.visit_count) : "-", "nowrap"));
      tr.appendChild(cell(v.browser || "-", "nowrap"));
      tr.appendChild(cell(v.user || "-", "nowrap"));
      tr.appendChild(cell(v.title || "-"));
      // The URL is untrusted: render as a link via textContent + href, opened
      // with noreferrer/noopener so the page cannot touch this console.
      const utd = find(el("td"), [["name", v.host]]);
      const a = el("a", "urlcell", v.url);
      a.href = v.url; a.target = "_blank"; a.rel = "noreferrer noopener nofollow";
      a.title = v.url;
      utd.appendChild(a);
      tr.appendChild(utd);
      tb.appendChild(tr);
    }
    $("burlCount").textContent = `(${rows.length})`;
  } else {
    const tb = $("bdomrows"); tb.textContent = "";
    for (const d of pageRows) {
      const tr = el("tr");
      tr.appendChild(cell(String(d.visits), "nowrap"));
      tr.appendChild(cell(String(d.urls), "nowrap"));
      tr.appendChild(cell(d.last_visit ? fmtTime(d.last_visit) : "-", "nowrap"));
      tr.appendChild(findCell(d.host, "", ["name", d.host === "(none)" ? "" : d.host]));
      tb.appendChild(tr);
    }
    $("bdomCount").textContent = `(${rows.length})`;
  }
  renderBrowserPager(rows.length, start, start + pageRows.length);
}

// paginateBrowser clamps browserPage to the data and returns the visible slice.
function paginateBrowser(total, rows) {
  const size = parseInt($("bpagesize").value, 10) || 0; // 0 = all
  const pages = size > 0 ? Math.max(1, Math.ceil(total / size)) : 1;
  if (browserPage >= pages) browserPage = pages - 1;
  if (browserPage < 0) browserPage = 0;
  const start = size > 0 ? browserPage * size : 0;
  const end = size > 0 ? Math.min(total, start + size) : total;
  return { pageRows: rows.slice(start, end), start };
}

// renderBrowserPager updates the page controls for the range [start, end) of
// `total` filtered rows.
function renderBrowserPager(total, start, end) {
  const pager = $("bpager");
  const size = parseInt($("bpagesize").value, 10) || 0;
  const pages = size > 0 ? Math.max(1, Math.ceil(total / size)) : 1;
  // Hide the pager when a single page holds everything.
  pager.classList.toggle("hidden", total === 0 || (size === 0) || pages <= 1);
  $("bpageinfo").textContent = total === 0
    ? "no rows"
    : `${start + 1}–${end} of ${total} · page ${browserPage + 1}/${pages}`;
  const atFirst = browserPage <= 0, atLast = browserPage >= pages - 1;
  $("bfirst").disabled = atFirst; $("bprev").disabled = atFirst;
  $("bnext").disabled = atLast; $("blast").disabled = atLast;
}

// browserPageTo moves to page n (clamped on next render) and re-renders.
function browserPageTo(n) { browserPage = n; renderBrowser(); }

// aggregateDomains mirrors browser.ByDomain for the client-side filtered view.
function aggregateDomains(visits) {
  const m = new Map();
  for (const v of visits) {
    const h = v.host || "(none)";
    let d = m.get(h);
    if (!d) { d = { host: h, urls: 0, visits: 0, last_visit: null }; m.set(h, d); }
    d.urls++;
    d.visits += v.visit_count > 0 ? v.visit_count : 1;
    if (!d.last_visit || (v.last_visit && v.last_visit > d.last_visit)) d.last_visit = v.last_visit;
  }
  return Array.from(m.values()).sort((a, b) => b.visits - a.visits || a.host.localeCompare(b.host));
}

// -------------------------------------------------------------- exclusions
const splitList = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);
const splitNums = (s) => splitList(s).map(Number).filter((n) => Number.isFinite(n) && n >= 0);

// post sends a mutating request with the custom header the server requires
// (defeats cross-site writes). Returns [ok, message].
async function post(url, body) {
  try {
    const r = await api(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Perch": "1" },
      body: JSON.stringify(body),
    });
    const txt = (await r.text()).trim();
    return [r.ok, r.ok ? "" : (txt || ("HTTP " + r.status))];
  } catch (e) { return [false, "connection lost"]; }
}

function xMsg(text, ok) {
  const m = $("xMsg"); m.textContent = text; m.className = "excl-msg" + (ok ? " ok" : text ? " err" : "");
}

// What the types of exclusions do, and which fields they do not have.
const exclTypes = {
  "": { name: "alerts", without: "xSigs", hint: "Silences alerts that fit all fields you set." },
  signature: { name: "signature", without: "xRules", hint: "Silences matches of these YARA rules or ClamAV signatures, in files and in memory. Name a program as well to silence them only there." },
  memory: { name: "memory", without: "xSigs xRules", hint: "perch does not look into the memory of these programs at all. Files are still scanned. Prefer the exe path: any program can choose its comm." },
};
function setExclType(type) {
  const t = exclTypes[type] || exclTypes[""];
  $("xType").value = type || "";
  $("xTypeHint").textContent = t.hint;
  for (const id of ["xSigs", "xRules"]) $(id).parentElement.classList.toggle("hidden", t.without.split(" ").includes(id));
}

// signatureOf returns the YARA rule or ClamAV signature an alert is about.
function signatureOf(rule, raw) {
  const [id, ...name] = rule.split(":");
  if (id === "YARA_MATCH" || id === "MEMORY_MATCH") return name.join(":");
  return id === "CLAMAV_SIGNATURE_MATCH" && raw && raw.details && raw.details.signature || "";
}

let exclList = [];
const noStars = (vs) => (vs || []).filter((v) => !/[*?[]/.test(v));
async function loadExclusions() {
  let d;
  try { d = await (await api("/api/exclusions")).json(); }
  catch { $("xCount").textContent = "(unavailable)"; return; }
  exclList = d.exclusions || [];
  renderExclusions();
  loadSuggestions();
}
function renderExclusions() {
  const list = exclList;
  $("xCount").textContent = list.length ? "(" + list.length + ")" : "(none)";
  const tb = $("xrows"); tb.textContent = "";
  for (const [e, i] of sorted("xtbl", list.map((e, i) => [e, i]))) { // i is the position on the server
    const tr = el("tr", "excl-row");
    tr.title = "click to edit this exclusion";
    tr.appendChild(cell(e.id || "—"));
    tr.appendChild(cell((exclTypes[e.type || ""] || { name: e.type }).name, "nowrap"));
    const rules = el("td");
    if (e.type === "signature") rules.textContent = (e.signatures || []).join(", ");
    else {
      nameRules(rules, e.rules || []);
      find(rules, noStars(e.rules).map((v) => ["rule", v]));
    }
    tr.appendChild(rules);
    tr.appendChild(find(cell((e.comm || []).join(", ")), (e.comm || []).map((v) => ["comm", v])));
    tr.appendChild(find(cell((e.exe || []).join(", ")), noStars(e.exe).map((v) => ["path", v])));
    tr.appendChild(cell((e.cmdline || []).join(", ")));
    tr.appendChild(cell((e.uid || []).join(", "), "nowrap"));
    tr.appendChild(cell((e.parent || []).join(", ")));
    tr.appendChild(find(cell((e.container || []).join(", ")), noStars(e.container).map((v) => ["container", v])));
    tr.appendChild(cell(e.reason || "", "summary"));
    tr.addEventListener("click", () => editExclusion(e, i));
    const td = el("td", "nowrap");
    const rm = el("button", "mini", "Remove");
    rm.addEventListener("click", (ev) => {
      ev.stopPropagation();
      rm.disabled = true;
      removeExclusion(e, i, () => { rm.disabled = false; });
    });
    td.appendChild(rm);
    tr.appendChild(td);
    tb.appendChild(tr);
  }
}

// removeExclusion deletes one exclusion (by id, else list position). On success
// it closes the edit form if it held this one and refreshes the list; onFail
// re-enables the caller's button. The caller should confirm first.
async function removeExclusion(e, i, onFail) {
  const [ok, msg] = await post("/api/exclusions/delete", e.id ? { id: e.id } : { index: i });
  if (ok) { if (editIndex === i) clearExclForm(); loadExclusions(); xMsg("exclusion removed", true); }
  else { xMsg(msg, false); if (onFail) onFail(); }
}

function readExclForm() {
  const type = $("xType").value, list = (id) => (exclTypes[type].without.split(" ").includes(id) ? [] : splitList($(id).value));
  return {
    type,
    id: $("xId").value.trim(),
    reason: $("xReason").value.trim(),
    signatures: list("xSigs"),
    rules: list("xRules"),
    comm: splitList($("xComm").value),
    exe: splitList($("xExe").value),
    cmdline: splitList($("xCmd").value),
    uid: splitNums($("xUid").value),
    parent: splitList($("xParent").value),
    container: splitList($("xContainer").value),
  };
}

// editIndex is the list position of the exclusion being edited, or null when
// the form is adding a new one. It drives the form title and submit button and
// is sent as replace_index so the server updates in place.
let editIndex = null;
// editExcl is the exclusion object being edited (for the in-form Remove button).
let editExcl = null;
// formSuggestion is the suggestion the form was filled from, or null. Adding
// the exclusion settles it, even if it was changed in the form.
let formSuggestion = null;
function sameSuggestion(a, b) {
  return !!a && !!b && ["rule", "exe", "comm", "container", "parent"].every((k) => String(a[k] || "") === String(b[k] || ""));
}
function setFormSuggestion(c) {
  formSuggestion = c;
  $("xCancel").classList.toggle("hidden", !c && editIndex === null);
  if (c) $("xFormTitle").textContent = "Add an exclusion from a suggestion";
  for (const card of document.querySelectorAll("#suggestions .sugg"))
    card.classList.toggle("sel", sameSuggestion(card.suggestion, c));
}
// fillFromSuggestion loads a suggestion into the form for review. Nothing is
// saved, and the suggestion stays listed, until the form is submitted.
function fillFromSuggestion(c) {
  clearExclForm();
  $("xReason").value = "suggested from " + c.count + " alerts";
  $("xRules").value = c.rule;
  $("xExe").value = c.exe || "";
  $("xComm").value = c.exe ? "" : (c.comm || "");
  $("xContainer").value = c.container || "";
  $("xParent").value = (c.parent || []).join(", ");
  setFormSuggestion(c);
  $("exclForm").scrollIntoView({ block: "start" });
  $("xReason").focus();
  xMsg("filled in from the suggestion — change what you like, then Add, or Cancel to leave it", true);
}
function setExclEditMode(i) {
  editIndex = (i === null || i === undefined) ? null : i;
  const editing = editIndex !== null;
  $("xAdd").textContent = editing ? "Update exclusion" : "Add exclusion";
  $("xFormTitle").textContent = editing ? "Edit exclusion #" + editIndex : "Add an exclusion";
  $("xRemove").classList.toggle("hidden", !editing); // remove only makes sense for an existing one
  $("xRemove").disabled = false;
  if (!editing) editExcl = null;
  setFormSuggestion(null);
}
function clearExclForm() {
  setExclType("");
  for (const id of ["xId", "xReason", "xSigs", "xRules", "xComm", "xExe", "xCmd", "xUid", "xParent", "xContainer"]) $(id).value = "";
  offerContainer(null);
  offerParent(null);
  setExclEditMode(null);
}

// editExclusion loads an existing exclusion into the form for in-place update.
function editExclusion(e, i) {
  setView("exclusions");
  editExcl = e;
  $("xId").value = e.id || "";
  $("xReason").value = e.reason || "";
  setExclType(e.type);
  $("xSigs").value = (e.signatures || []).join(", ");
  $("xRules").value = (e.rules || []).join(", ");
  $("xComm").value = (e.comm || []).join(", ");
  $("xExe").value = (e.exe || []).join(", ");
  $("xCmd").value = (e.cmdline || []).join(", ");
  $("xUid").value = (e.uid || []).join(", ");
  $("xParent").value = (e.parent || []).join(", ");
  offerContainer(null);
  offerParent(null);
  $("xContainer").value = (e.container || []).join(", ");
  setExclEditMode(i);
  $("exclForm").scrollIntoView({ block: "start" });
  $("xReason").focus();
  xMsg("editing exclusion #" + i + " — change fields and Update, or Cancel", true);
}

async function loadSuggestions() {
  const min = parseInt($("sMin").value, 10) || 10;
  let d;
  try { d = await (await api("/api/suggestions?min=" + min)).json(); }
  catch { return; }
  const list = d.suggestions || [];
  const cleared = d.cleared || 0;
  $("sCount").textContent = list.length ? "(" + list.length + ")" : "(none)";

  // Header actions: dismiss all currently listed, and restore those dismissed before.
  const act = $("sActions"); act.textContent = "";
  if (list.length) {
    const clearAll = el("button", "mini ghost", "Dismiss all");
    clearAll.title = "dismiss every suggestion below so it stops appearing";
    clearAll.addEventListener("click", async () => {
      if (!confirm("Dismiss all " + list.length + " suggestion(s)? They stop appearing until you restore them.")) return;
      clearAll.disabled = true;
      const [ok, msg] = await post("/api/suggestions/dismiss", { all: true });
      if (ok) { xMsg("dismissed " + list.length + " suggestion(s)", true); loadSuggestions(); }
      else { xMsg(msg, false); clearAll.disabled = false; }
    });
    act.appendChild(clearAll);
  }
  if (cleared > 0) {
    const reset = el("button", "mini ghost", "Restore dismissed (" + cleared + ")");
    reset.title = "forget which suggestions were dismissed, so they can be suggested again";
    reset.addEventListener("click", async () => {
      reset.disabled = true;
      const [ok, msg] = await post("/api/suggestions/dismiss", { reset: true });
      if (ok) { xMsg("restored " + cleared + " dismissed suggestion(s)", true); loadSuggestions(); }
      else { xMsg(msg, false); reset.disabled = false; }
    });
    act.appendChild(reset);
  }

  const box = $("suggestions"); box.textContent = "";
  if (!list.length) { box.appendChild(el("p", "muted", "No recurring benign alerts to suggest.")); return; }
  for (const c of list) {
    const card = el("div", "sugg pick");
    card.suggestion = c;
    card.classList.toggle("sel", sameSuggestion(c, formSuggestion));
    card.tabIndex = 0;
    card.title = "click to fill in the form with this suggestion";
    card.addEventListener("click", () => fillFromSuggestion(c));
    card.addEventListener("keydown", (ev) => { if (ev.key === "Enter" && ev.target === card) { ev.preventDefault(); fillFromSuggestion(c); } });
    const rule = el("div", "sugg-rule");
    nameRules(rule, [c.rule]);
    card.appendChild(rule);
    const prog = el("div", "sugg-prog", (c.exe || ("comm:" + (c.comm || "?"))) + (c.container ? " in " + c.container : ""));
    if (c.members && c.members.length) prog.title = c.members.join("\n");
    card.appendChild(prog);
    const parents = c.parent || [];
    if (parents.length) prog.appendChild(el("div", "muted", "started by " + parents.join(" or ")));
    else if (c.parents) prog.appendChild(el("div", "muted", "started by any process (" + c.parents + " seen)"));
    let count = c.count + " alerts";
    if (c.members && c.members.length) count += " · " + c.members.length + " paths";
    if (c.other) count += " · " + c.other + " more from other parents stay";
    card.appendChild(el("div", "sugg-count", count));
    const add = el("button", "mini", "Add exclusion");
    add.title = "add this exclusion as suggested";
    add.addEventListener("click", async () => {
      add.disabled = true;
      const body = { reason: "suggested from " + c.count + " alerts", rules: [c.rule] };
      if (c.exe) body.exe = [c.exe]; else if (c.comm) body.comm = [c.comm];
      if (c.container) body.container = [c.container];
      if (parents.length) body.parent = parents;
      const [ok, msg] = await post("/api/exclusions", body);
      if (ok) { xMsg("added exclusion for " + c.rule, true); if (sameSuggestion(c, formSuggestion)) clearExclForm(); loadExclusions(); }
      else { xMsg(msg, false); add.disabled = false; }
    });
    const clr = el("button", "mini ghost", "Dismiss");
    clr.title = "dismiss this suggestion so it stops appearing";
    clr.addEventListener("click", async () => {
      clr.disabled = true;
      const body = { rule: c.rule };
      if (c.exe) body.exe = c.exe; else if (c.comm) body.comm = c.comm;
      if (c.container) body.container = c.container;
      if (parents.length) body.parent = parents;
      const [ok, msg] = await post("/api/suggestions/dismiss", body);
      if (ok) { xMsg("dismissed suggestion for " + c.rule, true); if (sameSuggestion(c, formSuggestion)) clearExclForm(); loadSuggestions(); }
      else { xMsg(msg, false); clr.disabled = false; }
    });
    const btns = el("div", "sugg-btns");
    btns.addEventListener("click", (ev) => ev.stopPropagation());
    btns.appendChild(add);
    btns.appendChild(clr);
    card.appendChild(btns);
    box.appendChild(card);
  }
  loadBundles();
}

async function loadBundles() {
  const min = parseInt($("bMin").value, 10) || 3;
  let d;
  try { d = await (await api("/api/exclusions/bundles?min=" + min)).json(); }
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
    const apply = el("button", "mini", "Consolidate");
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

// ------------------------------------------------------------- signatures
const SIG_STATES = { active: "active", warning: "warning", inactive: "inactive", off: "off" };
const SIG_MAX_ROWS = 500;
let sigData = null;
const sigOpen = new Set(); // expanded rules, kept across live refreshes

async function loadSignatures() {
  try {
    const r = await api("/api/signatures");
    if (!r.ok) throw new Error(r.status);
    sigData = await r.json();
  } catch { $("gmeta").textContent = "connection lost — is perch running?"; return; }
  renderSigCards();
  renderSignatures();
}

function sigEngineName(key) {
  const e = (sigData.engines || []).find((x) => x.key === key);
  return e ? e.name : key;
}

function renderSigCards() {
  const box = $("gcards"); box.textContent = "";
  if (!sigData.engines) { box.appendChild(el("div", "empty", "signature status is not available")); return; }
  for (const e of sigData.engines) {
    const state = SIG_STATES[e.state] || "off";
    const card = el("div", "sig-card sig-" + state);
    const head = el("button", "sig-head");
    head.appendChild(el("span", "sig-name", e.name));
    head.appendChild(el("span", "sig-state", state));
    head.title = "show only " + e.name;
    head.addEventListener("click", () => { $("gengine").value = e.key; $("gshow").value = "rules"; renderSignatures(); });
    card.appendChild(head);
    if (e.state !== "off") {
      card.appendChild(el("div", "sig-count", e.loaded.toLocaleString() + (e.key === "clamav" ? " signatures" : " rules") + " loaded"));
    } else if (!(e.notes || []).length) {
      card.appendChild(el("div", "sig-count muted", "not configured"));
    }
    const link = (n, text, show, cls) => {
      if (!n) return;
      const b = el("button", "disclose" + (cls || ""), `${n.toLocaleString()} ${text}`);
      b.addEventListener("click", () => { $("gengine").value = e.key; $("gshow").value = show; renderSignatures(); });
      card.appendChild(b);
    };
    link(e.failed, "could not be loaded", "failed", " sig-problem");
    link(e.by_design, "skipped by design", "design");
    for (const p of e.problems || []) card.appendChild(el("div", "sig-problem", p));
    for (const c of e.changes || []) card.appendChild(el("div", "sig-path", `${c.kind}: ${c.path}`));
    for (const n of e.notes || []) card.appendChild(el("div", "muted", n));
    if (e.paths && e.paths.length) card.appendChild(el("div", "sig-path muted", e.paths.join(", ")));
    if (e.loaded_at) card.appendChild(el("div", "muted", "loaded " + fmtTime(e.loaded_at)));
    box.appendChild(card);
  }
}

function sigHits(id) {
  return (sigData.hits && sigData.hits.rules && sigData.hits.rules[id]) || { alerts: 0, excluded: 0 };
}

function renderSignatures() {
  if (!sigData) return;
  const engine = $("gengine").value, q = $("gq").value.trim().toLowerCase();
  const clam = engine === "clamav", show = $("gshow").value;
  $("gclam").classList.toggle("hidden", !clam);
  $("gruletbl").classList.toggle("hidden", clam || show !== "rules");
  $("gskiptbl").classList.toggle("hidden", clam || show === "rules");
  $("gshow").disabled = clam;
  if (clam) { renderSigClam(q); return; }
  const hit = (...fields) => !q || fields.flat().some((f) => f && f.toLowerCase().includes(q));
  if (show === "rules") {
    renderSigRules(sigData.rules.filter((r) => (!engine || r.engine === engine) &&
      hit(r.id, r.name, r.source, r.severity, r.mitre || [], r.tags || [])));
  } else {
    renderSigSkips(sigData.skipped.filter((s) => (!engine || s.engine === engine) &&
      Boolean(s.by_design) === (show === "design") && hit(s.title, s.source, s.reason)));
  }
}

function sigEmpty(tbody, span, text) {
  const tr = el("tr"), td = el("td", "empty", text); td.colSpan = span;
  tr.appendChild(td); tbody.appendChild(tr);
}

// sigScope says what the hit counts cover, so 0 is not read as "never".
function sigScope() {
  if (sigData.hits_error) return "hit counts are unavailable (see the log)";
  const h = sigData.hits || {};
  return "hits are alerts in the " + (h.database ? "live timeline database" : "in-memory timeline") +
    (h.since ? " since " + fmtTime(h.since) : "") + (h.database ? ", without archives" : "");
}
function sigShown(n, noun) {
  return `${n.toLocaleString()} ${noun}${n === 1 ? "" : "s"}` + (n > SIG_MAX_ROWS ? ` — showing the first ${SIG_MAX_ROWS}` : "");
}

function renderSigRules(list) {
  list = sorted("gruletbl", list.sort((a, b) => a.name.localeCompare(b.name)));
  $("gmeta").textContent = sigShown(list.length, "loaded rule") + " · " + sigScope();
  const tb = $("grulerows"); tb.textContent = "";
  if (!list.length) sigEmpty(tb, 7, "no matching rules");
  for (const r of list.slice(0, SIG_MAX_ROWS)) {
    const key = r.engine + "|" + r.id + "|" + r.source, h = sigHits(r.id);
    const tr = el("tr");
    if (r.muted) tr.classList.add("excluded-row");
    tr.appendChild(cell(sigEngineName(r.engine), "nowrap"));
    const s = el("td"); s.appendChild(el("span", "badge " + sevClass(r.severity), r.severity)); tr.appendChild(s);
    const name = cell(r.name, "summary");
    if (r.muted) { name.appendChild(document.createTextNode(" ")); name.appendChild(el("span", "badge excluded", "no alerts")); }
    if (r.partial) { name.appendChild(document.createTextNode(" ")); name.appendChild(el("span", "badge excluded", "partial")); }
    tr.appendChild(find(name, [["rule", r.id]]));
    tr.appendChild(cell((r.mitre || []).join(" ")));
    tr.appendChild(cell(r.source, "summary"));
    const hits = el("td", "nowrap");
    if (sigData.hits_error) hits.textContent = "—";
    else if (h.alerts || h.excluded) {
      const b = el("button", "mini sig-hits", h.alerts.toLocaleString() + (h.excluded ? ` + ${h.excluded.toLocaleString()} excluded` : ""));
      b.title = "show these alerts on the Timeline";
      b.addEventListener("click", (ev) => { ev.stopPropagation(); showRuleAlerts(r.id); });
      hits.appendChild(b);
    } else hits.textContent = "0";
    tr.appendChild(hits);
    tr.appendChild(cell(h.last ? fmtTime(h.last) : "", "nowrap"));
    const detail = sigDetail(r);
    detail.classList.toggle("hidden", !sigOpen.has(key));
    tr.addEventListener("click", () => {
      if (sigOpen.has(key)) sigOpen.delete(key); else sigOpen.add(key);
      detail.classList.toggle("hidden", !sigOpen.has(key));
    });
    tb.appendChild(tr); tb.appendChild(detail);
  }
}

function sigDetail(r) {
  const tr = el("tr", "sig-detail"), td = el("td"); td.colSpan = 7;
  const kv = el("div", "kv");
  const add = (k, v) => { if (!v || !v.length) return;
    kv.appendChild(el("div", "k", k)); kv.appendChild(el("div", "v", Array.isArray(v) ? v.join(", ") : v)); };
  add("no alerts", r.muted);
  add("partial", r.partial);
  add("id", r.id);
  add("description", r.description);
  add("harmless causes", r.harmless);
  add("techniques", r.mitre);
  add("tags", r.tags);
  add("syscalls", r.syscalls);
  add("paths", r.paths);
  add("source", r.source);
  td.appendChild(kv); tr.appendChild(td);
  return tr;
}

function renderSigSkips(list) {
  $("gmeta").textContent = sigShown(list.length, "skipped item");
  const tb = $("gskiprows"); tb.textContent = "";
  list = sorted("gskiptbl", list);
  if (!list.length) sigEmpty(tb, 4, "nothing here");
  for (const s of list.slice(0, SIG_MAX_ROWS)) {
    const tr = el("tr");
    tr.appendChild(cell(sigEngineName(s.engine), "nowrap"));
    tr.appendChild(cell(s.title || "", "summary"));
    tr.appendChild(cell(s.source, "summary"));
    tr.appendChild(cell(s.reason, "summary"));
    tb.appendChild(tr);
  }
}

function renderSigClam(q) {
  const e = (sigData.engines || []).find((x) => x.key === "clamav") || {};
  $("gmeta").textContent = sigScope();
  const dbs = $("gdbrows"); dbs.textContent = "";
  if (!(e.databases || []).length) sigEmpty(dbs, 5, "no ClamAV databases loaded");
  for (const d of sorted("gdbtbl", e.databases || [])) {
    const tr = el("tr");
    tr.appendChild(cell(d.path, "summary"));
    tr.appendChild(cell(d.version ? String(d.version) : ""));
    const built = cell(d.built ? fmtTime(d.built) : "", "nowrap");
    if (d.stale) { built.appendChild(document.createTextNode(" ")); built.appendChild(el("span", "badge sev-medium", "stale")); }
    tr.appendChild(built);
    tr.appendChild(cell(d.usable.toLocaleString() + (d.declared ? " of " + d.declared.toLocaleString() : "")));
    tr.appendChild(cell(d.stats.allow.toLocaleString()));
    dbs.appendChild(tr);
  }
  const hits = $("ghitrows"); hits.textContent = "";
  const list = (sigData.clam_hits || []).filter((h) => !q || (h.signature + " " + h.path).toLowerCase().includes(q));
  if (!list.length) sigEmpty(hits, 3, sigData.hits_error ? "hits are unavailable" : "no matching hits");
  for (const h of sorted("ghittbl", list)) {
    const tr = el("tr"); if (h.excluded) tr.classList.add("excluded-row");
    tr.appendChild(cell(fmtTime(h.time), "nowrap"));
    const sig = cell(h.signature, "summary");
    if (h.excluded) { sig.appendChild(document.createTextNode(" ")); sig.appendChild(el("span", "badge excluded", "excl")); }
    tr.appendChild(sig);
    tr.appendChild(findCell(h.path, "summary", ["path", h.path]));
    tr.title = "show ClamAV alerts on the Timeline";
    tr.addEventListener("click", () => showRuleAlerts("CLAMAV_SIGNATURE_MATCH"));
    hits.appendChild(tr);
  }
}

// showRuleAlerts opens the Timeline filtered to one rule's alerts.
function showRuleAlerts(id) {
  const rule = ((sigData || {}).rules || []).find((r) => r.id === id);
  goTimeline({ field: "type", value: id, label: opaqueRule(id) && rule ? codeName(rule.name) : undefined });
}

// --------------------------------------------------------------- plumbing
function setLive() {
  if (timer) { clearInterval(timer); timer = null; }
  if ($("live").checked) timer = setInterval(() => { if (!loginDone) liveRefresh(); }, parseInt($("interval").value, 10));
}
let debounce;
const soon = (fn) => { clearTimeout(debounce); debounce = setTimeout(fn, 200); };

$("refresh").addEventListener("click", refresh);
$("live").addEventListener("change", setLive);
$("interval").addEventListener("change", setLive);

// what each table can be sorted by, column by column
const sevRank = (s) => { const i = ["critical", "high", "medium", "low", "info", "none", "unknown"].indexOf(s); return i < 0 ? NaN : -i; };
const joined = (k) => (r) => (r[k] || []).join(", ");
sortable("tbl", [down("time"), up("kind"), down("severity"), up("type"), up("pid"), up("comm"), up("summary")], loadTimeline, [0, true]);
sortable("ptbl", [up((p) => p.pid), up((p) => p.ppid), up((p) => p.user || p.uid), up((p) => p.state), down((p) => p.threads), down((p) => p.rss_kb),
  down((p) => p.cpu_sec), down((p) => p.alerts || 0), up((p) => p.cmdline || p.comm)], renderProcesses);
sortable("ctbl", [up((c) => c.proto), up((c) => c.state), up((c) => c.local), up((c) => c.remote), up((c) => c.pid || NaN), up((c) => c.comm),
  up((c) => c.user), up((c) => c.peer_comm)], renderConnections, [0, false]);
sortable("htbl", [up((h) => h.hostname || h.ip), up((h) => (h.foreign ? "foreign" : "private")), down((h) => h.count), up((h) => (h.ports || [])[0]),
  up(joined("protos")), down((h) => (h.procs || []).length), down((h) => when(h.first)), down((h) => when(h.last))], renderHosts, [7, true]);
sortable("ntbl", [down("time"), up("program"), up("pid"), up("type"), up("name"), up("answer"), up("server"), down("took")], () => dnsFirstPage(), [0, true]);
sortable("nnametbl", [up("name"), down("lookups"), down("failed"), up("programs"), down("first"), down("last")], () => dnsFirstPage(), [5, true]);
const pkgVulns = (p) => (depsVulns.byPkg[(p.name || "").toLowerCase()] || []).length;
sortable("dpkgtbl", [up((p) => p.manager), up((p) => p.name), up((p) => p.version), up((p) => p.arch), down(pkgVulns)], renderDeps);
sortable("dimgtbl", [up((i) => i.runtime), up((i) => i.repository), up((i) => i.tag), up((i) => i.id), down((i) => i.size), down((i) => i.containers || 0),
  down((i) => (depsVulns.byTarget[imageRefJS(i)] || {}).count || 0)], renderDeps);
sortable("dvulntbl", [down((v) => sevRank(v.severity)), up((v) => v.id), up((v) => v.target), up((v) => v.pkg), up((v) => v.installed), up((v) => v.fixed)], renderDeps, [0, true]);
sortable("burltbl", [down((v) => when(v.last_visit)), down((v) => v.visit_count), up((v) => v.browser), up((v) => v.user), up((v) => v.title), up((v) => v.url)],
  () => renderBrowserFirstPage(), [0, true]);
sortable("bdomtbl", [down((d) => d.visits), down((d) => d.urls), down((d) => when(d.last_visit)), up((d) => d.host)], () => renderBrowserFirstPage(), [0, true]);
sortable("gruletbl", [up((r) => sigEngineName(r.engine)), down((r) => sevRank(r.severity)), up((r) => r.name), up(joined("mitre")), up((r) => r.source),
  down((r) => { const h = sigHits(r.id); return h.alerts + h.excluded; }), down((r) => when(sigHits(r.id).last))], renderSignatures, [2, false]);
sortable("perfprogtbl", [up((g) => g.name), up((g) => g.attach), up((g) => g.type), down((g) => g.cpu), down((g) => g.runs), down((g) => g.avg_ns),
  down((g) => g.missed), down((g) => g.memory)], renderPerfTables, [3, true]);
sortable("perfmaptbl", [up((m) => m.name), up((m) => m.type), down((m) => m.max_entries), down((m) => m.memory)], renderPerfTables, [3, true]);
sortable("gskiptbl", [up((s) => sigEngineName(s.engine)), up((s) => s.title), up((s) => s.source), up((s) => s.reason)], renderSignatures);
sortable("gdbtbl", [up((d) => d.path), down((d) => d.version), down((d) => when(d.built)), down((d) => d.usable), down((d) => d.stats.allow)], renderSignatures);
sortable("ghittbl", [down((h) => when(h.time)), up((h) => h.signature), up((h) => h.path)], renderSignatures, [0, true]);
const ofExcl = (k) => up(([e]) => [].concat(e[k] ?? []).join(", "));
sortable("xtbl", ["id", "type", "rules", "comm", "exe", "cmdline", "uid", "parent", "container", "reason"].map((k) => (k === "rules" ? up(([e]) => [].concat(e.signatures ?? [], e.rules ?? []).join(", ")) : ofExcl(k))), renderExclusions);

// timeline controls
let typing;
const searchNow = () => { clearTimeout(typing); closeSuggestions(); loadTimeline(); };
$("q").addEventListener("input", () => {
  suggest();
  clearTimeout(typing); typing = setTimeout(() => loadTimeline(true), 600);
});
// Clicking puts the cursor somewhere only after the focus.
$("q").addEventListener("focus", () => setTimeout(suggest));
$("q").addEventListener("click", suggest);
$("q").addEventListener("blur", closeSuggestions);
$("q").addEventListener("keydown", (e) => {
  if (sugItems.length && (e.key === "ArrowDown" || e.key === "ArrowUp")) { e.preventDefault(); moveSuggestion(e.key === "ArrowDown" ? 1 : -1); }
  else if (e.key === "Enter") { e.preventDefault(); if (sugAt >= 0) takeSuggestion(sugAt); else searchNow(); }
  else if (e.key === "Tab" && !e.shiftKey && sugItems.length && $("q").value.trim()) { e.preventDefault(); takeSuggestion(Math.max(0, sugAt)); }
  else if (e.key === "Escape") closeSuggestions();
});
$("kqlHelpBtn").addEventListener("click", () => {
  $("kqlHelpBtn").setAttribute("aria-expanded", String(!$("kqlHelp").classList.toggle("hidden")));
});
$("rows").addEventListener("mouseover", (e) => hoverFilter(e.target.closest("td")));
$("rows").addEventListener("mouseleave", () => hoverFilter(null));
for (const id of ["kind", "sev", "container", "device", "limit"]) $(id).addEventListener("change", loadTimeline);
$("hideExcl").addEventListener("change", loadTimeline);
$("deep").addEventListener("change", loadTimeline);
$("clear").addEventListener("click", () => {
  resetTimeline(); $("device").value = ""; $("hideExcl").checked = false; $("limit").value = "200"; loadTimeline();
});
// Export the current (filtered) view. The server streams a file download.
async function exportView(format) {
  const p = new URLSearchParams(tlQuery());
  p.delete("limit"); // let the server cap the export instead of the view limit
  if (format) p.set("format", format);
  // Fetched rather than navigated to, since a plain link cannot carry the session.
  let r; try { r = await api("/api/export?" + p.toString()); } catch { return; }
  if (!r.ok) { $("meta").textContent = "export failed"; return; }
  const a = el("a"); a.href = URL.createObjectURL(await r.blob());
  a.download = "perch-timeline." + (format === "ndjson" ? "ndjson" : "csv");
  a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
$("exportCsv").addEventListener("click", () => exportView("csv"));
$("exportNdjson").addEventListener("click", () => exportView("ndjson"));
$("closeDetail").addEventListener("click", () => { $("detail").classList.add("hidden"); selected = null;
  for (const e of $("rows").querySelectorAll("tr.sel")) e.classList.remove("sel"); });

// process controls (filter client-side, no refetch needed)
$("pq").addEventListener("input", () => soon(renderProcesses));
$("palerts").addEventListener("change", renderProcesses);
$("ptree").addEventListener("click", () => { resetSort("ptbl"); renderProcesses(); });

// connection controls (filter client-side)
$("cq").addEventListener("input", () => soon(renderConnections));
for (const id of ["cproto", "cstate", "clisten"]) $(id).addEventListener("change", renderConnections);

// host controls (filter client-side)
$("hq").addEventListener("input", () => soon(renderHosts));
$("hforeign").addEventListener("change", renderHosts);

// signature controls (filter client-side)
$("gq").addEventListener("input", () => soon(renderSignatures));
for (const id of ["gengine", "gshow"]) $(id).addEventListener("change", renderSignatures);

// trends control
$("twindow").addEventListener("change", loadTrends);

// dependencies controls (filter client-side)
$("dq").addEventListener("input", () => soon(renderDeps));
$("dkind").addEventListener("change", renderDeps);
$("drefresh").addEventListener("click", loadDeps);
// Vulnerability drill-down modal: close on ×, backdrop click, or Escape.
$("vulnModalClose").addEventListener("click", closeVulnDetail);
$("vulnModal").addEventListener("click", (e) => { if (e.target === $("vulnModal")) closeVulnDetail(); });
window.addEventListener("keydown", (e) => { if (e.key === "Escape") closeVulnDetail(); });

for (const id of ["nq", "npid"]) $(id).addEventListener("input", () => soon(dnsFirstPage));
for (const id of ["nview", "nresult", "nrelayed", "ndeep"]) $(id).addEventListener("change", dnsFirstPage);
$("nprev").addEventListener("click", () => { dnsOffset = Math.max(0, dnsOffset - DNS_PAGE); loadDNS(); });
$("nnext").addEventListener("click", () => { dnsOffset += DNS_PAGE; loadDNS(); });

// Changing a filter or the page size returns to the first page.
const renderBrowserFirstPage = () => { browserPage = 0; renderBrowser(); };
$("bq").addEventListener("input", () => soon(renderBrowserFirstPage));
$("bkind").addEventListener("change", renderBrowserFirstPage);
$("buser").addEventListener("change", renderBrowserFirstPage);
$("bbrowser").addEventListener("change", renderBrowserFirstPage);
$("bpagesize").addEventListener("change", renderBrowserFirstPage);
$("bfirst").addEventListener("click", () => browserPageTo(0));
$("bprev").addEventListener("click", () => browserPageTo(browserPage - 1));
$("bnext").addEventListener("click", () => browserPageTo(browserPage + 1));
$("blast").addEventListener("click", () => browserPageTo(Infinity)); // clamped on render
$("brefresh").addEventListener("click", async () => {
  const btn = $("brefresh"), orig = btn.textContent;
  btn.disabled = true; btn.textContent = "Reading…";
  await post("/api/browser", {});   // force a fresh read, then reload the view
  await loadBrowser();
  btn.disabled = false; btn.textContent = orig;
});
$("dvulnscan").addEventListener("click", async () => {
  const btn = $("dvulnscan"), orig = btn.textContent;
  btn.disabled = true; btn.textContent = "Scanning…";
  const [ok, msg] = await post("/api/vulns", {});
  if (!ok) {
    btn.disabled = false; btn.textContent = orig;
    $("dmeta").textContent = "scan request failed: " + msg;
    return;
  }
  // The scan runs in the background; poll until scanned_at advances.
  const before = vulnData && vulnData.scanned_at ? vulnData.scanned_at : "";
  let tries = 0;
  const poll = setInterval(async () => {
    tries++;
    let v; try { v = await (await api("/api/vulns")).json(); } catch { v = null; }
    if ((v && v.scanned_at && v.scanned_at !== before) || tries > 150) {
      clearInterval(poll);
      btn.disabled = false; btn.textContent = orig;
      loadDeps();
    }
  }, 2000);
});

// exclusion controls
$("xType").addEventListener("change", () => setExclType($("xType").value));
setExclType("");
$("exclForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const e = readExclForm();
  if (e.type === "signature" && !e.signatures.length) { xMsg("name at least one signature", false); return; }
  if (e.type !== "signature" && !e.rules.length && !e.comm.length && !e.exe.length && !e.cmdline.length && !e.uid.length && !e.parent.length && !e.container.length) {
    xMsg("set at least one matcher (" + (e.type ? "" : "rule, ") + "comm, exe, cmdline, uid, parent or container)", false); return;
  }
  const updating = editIndex !== null;
  if (updating) e.replace_index = editIndex;
  if (formSuggestion) {
    const { rule, exe, comm, container, parent } = formSuggestion;
    e.suggestions = [{ rule, exe, comm, container, parent }];
  }
  $("xAdd").disabled = true;
  const [ok, msg] = await post("/api/exclusions", e);
  $("xAdd").disabled = false;
  if (ok) { xMsg(updating ? "exclusion updated" : "exclusion added", true); if (!updating) picked.clear(); clearExclForm(); loadExclusions(); }
  else xMsg(msg, false);
});
$("xCancel").addEventListener("click", () => { clearExclForm(); xMsg("", true); });
$("xRemove").addEventListener("click", async () => {
  if (editIndex === null) return;
  const e = editExcl || {};
  if (!confirm("Remove this exclusion? Alerts it was silencing will show again.")) return;
  $("xRemove").disabled = true;
  await removeExclusion(e, editIndex, () => { $("xRemove").disabled = false; });
});
// --------------------------------------------------------------- settings
let setData = null;
const setEdits = new Map(); // name -> new value, null = back to default

async function loadSettings() {
  // Never redraw under someone who is typing.
  if (setEdits.size || (setData && $("setGroups").contains(document.activeElement))) return;
  try {
    const r = await api("/api/settings");
    if (!r.ok) throw new Error(await r.text());
    setData = await r.json();
  } catch (e) { setMsg("could not load the settings: " + e.message, false); return; }
  renderSettings();
}
function setMsg(text, ok) { const m = $("setMsg"); m.textContent = text; m.className = "excl-msg" + (ok ? " ok" : text ? " err" : ""); }

function renderSettings() {
  const s = setData.settings, q = $("setQ").value.trim().toLowerCase(), only = $("setChanged").checked;
  $("setInfo").textContent = !s.path ? "perch was started without a configuration file, so settings can only be changed on the command line."
    : !setData.writable ? "Saved in " + s.path + ". Sign-in is off (gui-auth), so settings are read-only here."
    : "Saved in " + s.path + ". Changes apply when perch restarts.";
  const notice = $("setNotice");
  notice.textContent = s.error ? "The configuration file has a problem, fix it by hand: " + s.error
    : s.rejected ? "perch could not start with the last changes and went back to the previous settings. Reason: " + s.rejected + " (your version was kept in " + s.path + ".rejected)" : "";
  notice.classList.toggle("hidden", !notice.textContent);
  const box = $("setGroups"); box.textContent = "";
  for (const g of s.groups) {
    const rows = g.settings.filter((x) => (!q || (x.name + " " + x.help + " " + g.title).toLowerCase().includes(q)) &&
      (!only || x.in_file || x.fixed || setEdits.has(x.name)));
    if (!rows.length) continue;
    box.appendChild(el("h3", "excl-h", g.title));
    const panel = el("div", "set-group");
    for (const x of rows) panel.appendChild(settingRow(x));
    box.appendChild(panel);
  }
  if (!box.childNodes.length) box.appendChild(el("p", "muted", "No matching settings."));
  settingButtons();
}

function settingRow(x) {
  const row = el("div", "set-row");
  const locked = x.fixed || !setData.writable || !setData.settings.path || !!setData.settings.error;
  const text = el("div", "set-text");
  const label = el("label", "set-name", x.name); label.htmlFor = "set-" + x.name;
  const tags = el("span", "set-tags");
  text.append(label, tags, el("div", "set-help", x.help.replace(/ \(comma[- ]separated\)|^comma separated /g, "")));
  const field = el("div", "set-field");
  const initial = () => {
    const v = setEdits.get(x.name);
    return v === undefined ? x.value : v === null ? x.default : v;
  };
  const items = (v) => v.split(",").map((i) => i.trim()).filter(Boolean);
  let input, read, write;
  if (x.kind === "bool") {
    input = el("input"); input.type = "checkbox";
    read = () => String(input.checked); write = (v) => { input.checked = v === "true"; };
  } else if (x.kind === "list" && x.choices) {
    input = el("div", "set-checks"); input.setAttribute("role", "group"); input.setAttribute("aria-label", x.name);
    const boxes = x.choices.map((c) => {
      const l = el("label", "chk"), b = el("input"); b.type = "checkbox"; b.value = c;
      l.append(b, document.createTextNode(" " + c)); input.appendChild(l); return b;
    });
    read = () => boxes.filter((b) => b.checked).map((b) => b.value).join(",");
    write = (v) => { const on = items(v); for (const b of boxes) b.checked = on.includes(b.value); };
  } else if (x.kind === "list") {
    input = el("textarea"); input.placeholder = "one per line"; input.spellcheck = false;
    read = () => items(input.value.replace(/\n/g, ",")).join(",");
    write = (v) => { const l = items(v); input.value = l.join("\n"); input.rows = Math.max(1, Math.min(8, l.length)); };
  } else if (x.choices) {
    input = el("select");
    for (const c of x.choices) { const o = el("option", null, c); o.value = c; input.appendChild(o); }
    read = () => input.value; write = (v) => { input.value = v.toLowerCase(); };
  } else {
    input = el("input"); input.type = x.kind === "number" ? "number" : "text"; input.spellcheck = false;
    if (x.kind === "number") input.step = "any";
    input.placeholder = x.default || "not set";
    read = () => input.value.trim(); write = (v) => { input.value = v; };
  }
  input.id = "set-" + x.name;
  write(initial());
  for (const c of input.matches("div") ? input.querySelectorAll("input") : [input]) c.disabled = locked;
  const reset = el("button", "mini", "Reset");
  reset.title = "use the default: " + (x.default || "not set");
  const mark = () => {
    tags.textContent = "";
    const e = setEdits.get(x.name), edited = setEdits.has(x.name);
    if (edited) tags.appendChild(el("span", "badge sev-medium", "unsaved"));
    else if (x.pending) tags.appendChild(el("span", "badge sev-low", "after restart"));
    if (x.fixed) tags.appendChild(el("span", "badge", "set on the command line"));
    row.classList.toggle("edited", edited);
    reset.classList.toggle("hidden", locked || e === null || (!x.in_file && !edited));
  };
  input.addEventListener(input.matches("select,div") || x.kind === "bool" ? "change" : "input", () => {
    const v = read();
    if (v === x.value) setEdits.delete(x.name);
    else setEdits.set(x.name, v === "" && x.kind !== "list" && x.default !== "" && x.name !== "timeline-addr" && x.name !== "control" ? null : v);
    mark(); settingButtons(); setMsg("", true);
  });
  reset.addEventListener("click", () => {
    if (x.in_file) setEdits.set(x.name, null); else setEdits.delete(x.name);
    write(x.default); mark(); settingButtons();
  });
  mark();
  field.append(input, reset);
  if (x.not_found) field.appendChild(el("div", "set-missing", "not found, skipped: " + x.not_found.join(", ")));
  row.append(text, field);
  return row;
}

function settingButtons() {
  const n = setEdits.size;
  $("setSave").classList.toggle("hidden", !n);
  $("setSave").textContent = "Save " + n + (n === 1 ? " change" : " changes");
  $("setDiscard").classList.toggle("hidden", !n);
  $("setRestart").classList.toggle("hidden", !!n || !setData.writable || !setData.settings.pending);
}

const CONSOLE_SETTINGS = ["gui", "gui-auth", "gui-user", "gui-name", "gui-tls", "gui-trust", "timeline-addr"];
$("setSave").addEventListener("click", async () => {
  const touched = CONSOLE_SETTINGS.filter((n) => setEdits.has(n));
  if (touched.length && !confirm("You are changing how this console is reached (" + touched.join(", ") +
    "). After a restart you may no longer be able to open it here. Save anyway?")) return;
  $("setSave").disabled = true;
  const [ok, msg] = await post("/api/settings", { set: Object.fromEntries(setEdits) });
  $("setSave").disabled = false;
  if (!ok) { setMsg(msg, false); return; }
  setEdits.clear(); document.activeElement.blur();
  await loadSettings();
  setMsg(setData.settings.pending ? "saved — restart perch to apply" : "saved", true);
});
$("setDiscard").addEventListener("click", () => { setEdits.clear(); setMsg("", true); renderSettings(); });
$("setQ").addEventListener("input", () => { if (setData) renderSettings(); });
$("setChanged").addEventListener("change", () => { if (setData) renderSettings(); });
$("setRestart").addEventListener("click", async () => {
  if (!confirm("Restart perch now? Monitoring pauses for a few seconds and you will need to sign in again.")) return;
  $("setRestart").disabled = true;
  const [ok, msg] = await post("/api/restart", {});
  if (!ok) { setMsg(msg, false); $("setRestart").disabled = false; return; }
  setMsg("restarting…", true);
  // The new process does not know this session: a 401 means it is up.
  const headers = { "X-Perch-Session": sessionStorage.getItem("perch-session") || "" };
  for (let i = 0; i < 120; i++) {
    await new Promise((r) => setTimeout(r, 1000));
    let r; try { r = await fetch("/api/settings", { headers }); } catch { continue; }
    if (r.status !== 401 && !(r.ok && (await r.json()).started !== setData.started)) continue;
    setMsg("", true); $("setRestart").disabled = false;
    await loadSettings();
    if (!setData.settings.rejected) setMsg("perch restarted", true);
    return;
  }
  setMsg("perch has not come back at this address; check its log", false); $("setRestart").disabled = false;
});

$("sMin").addEventListener("change", loadSuggestions);
$("bMin").addEventListener("change", loadBundles);

// --------------------------------------------------------------- remembering
// The filters, the order of the tables and live refresh are kept in this
// browser for the next visit. Only what differs from the default is stored.
const PREFS = "perch-prefs";
const prefFields = [...document.querySelectorAll(".filters input[id], .filters select[id], #live, #interval, #sMin, #bMin, #bpagesize, #setChanged")];
const isCheck = (e) => e.type === "checkbox";
const prefDefault = (e) => (isCheck(e) ? e.defaultChecked : e.options ? ([...e.options].find((o) => o.defaultSelected) || e.options[0]).value : e.defaultValue);
const madeOptions = { container: "containerList", device: "deviceList", buser: "buser", bbrowser: "bbrowser" }; // choices that are only known once data arrives
function readPrefs() {
  const p = {};
  for (const e of prefFields) {
    const v = isCheck(e) ? e.checked : e.value;
    if (v !== prefDefault(e)) p[e.id] = v;
  }
  const chosen = $("container").selectedOptions[0];
  if (p.container && chosen) p.containerLabel = chosen.textContent;
  if (tlFilters.length) p.filters = tlFilters;
  for (const d of document.querySelectorAll("details.fold")) if (!d.open) p["closed " + d.id] = true;
  for (const [id, { by, def, ths }] of Object.entries(sorts))
    if (by && !(def && by.i === def.i && by.desc === def.desc)) p["sort " + id] = [ths[by.i].textContent, by.desc];
  return p;
}
function storedPrefs() {
  try { const p = JSON.parse(localStorage.getItem(PREFS)); return p && typeof p === "object" ? p : {}; } catch { return {}; }
}
let lastPrefs = {};
// savePrefs stores only what changed here, so that two tabs do not undo each
// other's choices.
function savePrefs() {
  const now = JSON.parse(JSON.stringify(readPrefs())), all = storedPrefs();
  let changed = false;
  for (const k of new Set([...Object.keys(now), ...Object.keys(lastPrefs)])) {
    if (JSON.stringify(now[k]) === JSON.stringify(lastPrefs[k])) continue;
    changed = true;
    if (k in now) all[k] = now[k]; else delete all[k];
  }
  lastPrefs = now;
  if (changed) try { localStorage.setItem(PREFS, JSON.stringify(all)); } catch { /* it lasts until the page closes */ }
}
function restorePrefs() {
  const p = storedPrefs();
  for (const e of prefFields) {
    const v = p[e.id];
    if (isCheck(e)) { e.checked = typeof v === "boolean" ? v : prefDefault(e); continue; }
    e.value = prefDefault(e);
    if (typeof v !== "string") continue;
    if (e.options && ![...e.options].some((o) => o.value === v)) {
      if (!madeOptions[e.id]) continue; // a choice that no longer exists
      const o = el("option", null, e.id === "container" ? String(p.containerLabel || v) : v); o.value = v;
      $(madeOptions[e.id]).appendChild(o);
    }
    e.value = v;
  }
  if (Array.isArray(p.filters)) tlFilters = p.filters.filter((f) => f && (f.query || !blank(f.value)));
  showFilters();
  for (const d of document.querySelectorAll("details.fold")) d.open = p["closed " + d.id] !== true;
  for (const [id, s] of Object.entries(sorts)) {
    const [name, desc] = Array.isArray(p["sort " + id]) ? p["sort " + id] : [];
    const i = s.ths.findIndex((th) => th.textContent === name);
    if (i >= 0 && s.cols[i]) { s.by = { i, desc: !!desc }; showSort(s); }
  }
  setLive();
  lastPrefs = JSON.parse(JSON.stringify(readPrefs()));
}
restorePrefs();
// Everything that changes them starts with one of these; look once it is done.
for (const ev of ["input", "change", "click", "keydown", "mousedown"]) window.addEventListener(ev, () => setTimeout(savePrefs), true);
window.addEventListener("pagehide", savePrefs);

// The names of the devices first, since the Timeline shows them.
fetchDevices().catch(() => {}).then(() => setView(pageOfAddress(), true)).then(loadAttention);
setInterval(() => { if (!document.hidden && !loginDone) fetchDevices().catch(() => {}); }, 60000);
