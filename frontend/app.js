/* ============================================================
   DiagnoX Web Console — client logic
   Talks to the FastAPI REST API at /api/v1
   ============================================================ */
const API = "/api/v1";
const PHASES = [
  { key: "recon", name: "Recon", nodes: ["recon"] },
  { key: "attack_surface", name: "Attack Surface", nodes: ["attack_surface"] },
  { key: "planner", name: "Plan", nodes: ["planner"] },
  { key: "tester", name: "Test", nodes: ["tester"] },
  { key: "verifier", name: "Verify", nodes: ["verifier"] },
  { key: "reporter", name: "Report", nodes: ["reporter"] },
];

const state = {
  view: "overview",
  scans: [],
  selectedScan: null,
  liveScanId: null,
  pollTimer: null,
};

/* ---------------- helpers ---------------- */
const $ = (s, r = document) => r.querySelector(s);
const el = (html) => { const t = document.createElement("template"); t.innerHTML = html.trim(); return t.content.firstChild; };
// Returns a DocumentFragment with ALL top-level nodes (use when a template has more than one root element).
const frag = (html) => { const t = document.createElement("template"); t.innerHTML = html.trim(); return t.content; };
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtTime = (t) => { if (!t) return ""; try { return new Date(t).toLocaleTimeString(); } catch { return t; } };
const short = (s, n = 160) => { s = String(s || ""); return s.length > n ? s.slice(0, n) + "…" : s; };

async function api(path, opts) {
  const r = await fetch(API + path, opts);
  if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
  const ct = r.headers.get("content-type") || "";
  return ct.includes("json") ? r.json() : r.text();
}

function toast(msg, isErr = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast show" + (isErr ? " err" : "");
  clearTimeout(t._t);
  t._t = setTimeout(() => (t.className = "toast"), 3200);
}

const TITLES = {
  overview: ["Security Assessment Posture", "Autonomous, evidence-backed vulnerability discovery & verification."],
  assess: ["Launch Assessment", "Point the agent at a local testbed or an authorized hosted URL."],
  findings: ["Verified Findings", "Vulnerabilities confirmed with corroborating evidence."],
  traces: ["Observability & Traces", "Full visibility into agent reasoning, tool calls, and loop decisions."],
  report: ["Audit Report", "Prioritised markdown report with evidence and remediation."],
  eval: ["Evaluation & Benchmarks", "Quantitative quality metrics against the golden dataset."],
};

/* ---------------- backend status ---------------- */
async function checkBackend() {
  const pill = $("#backendStatus");
  try {
    await fetch("/health", { cache: "no-store" });
    pill.innerHTML = '<span class="dot dot-active"></span><span class="status-label">Agent engine online</span>';
  } catch {
    pill.innerHTML = '<span class="dot dot-idle"></span><span class="status-label">Engine offline</span>';
  }
}

/* ---------------- data ---------------- */
async function loadScans() {
  try { state.scans = await api("/scans"); } catch { state.scans = []; }
  return state.scans;
}

/* ---------------- router ---------------- */
function setView(view) {
  state.view = view;
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  const [title, sub] = TITLES[view] || ["", ""];
  $("#viewTitle").textContent = title;
  $("#viewSubtitle").textContent = sub;
  render();
}

async function render() {
  const root = $("#view-root");
  root.innerHTML = '<div class="spinner"></div>';
  try {
    if (state.view === "overview") await renderOverview(root);
    else if (state.view === "assess") renderAssess(root);
    else if (state.view === "findings") await renderFindings(root);
    else if (state.view === "traces") await renderTraces(root);
    else if (state.view === "report") await renderReport(root);
    else if (state.view === "eval") await renderEval(root);
  } catch (e) {
    root.innerHTML = `<div class="empty"><div class="empty-ico">⚠</div>Something went wrong: ${esc(e.message)}</div>`;
  }
}

/* ---------------- OVERVIEW ---------------- */
async function renderOverview(root) {
  await loadScans();
  const s = state.scans;
  const total = s.length;
  const vulns = s.reduce((a, x) => a + (x.findings_count || 0), 0);
  const crit = s.reduce((a, x) => a + (x.critical || 0), 0);
  const high = s.reduce((a, x) => a + (x.high || 0), 0);

  root.innerHTML = "";
  root.append(frag(`<div class="grid cols-4">
    ${statCard("Total Assessments", total, "")}
    ${statCard("Verified Flaws", vulns, "evidence-corroborated")}
    ${statCard("Critical", crit, "immediate action", "var(--crit)")}
    ${statCard("High Severity", high, "prioritise remediation", "var(--high)")}
  </div><div class="spacer"></div>`));

  const grid = el('<div class="grid cols-2"></div>');

  // Recent scans
  const recent = el('<div class="card"><h3>Recent Assessments</h3><div id="recentList"></div></div>');
  const list = recent.querySelector("#recentList");
  if (!s.length) list.innerHTML = '<div class="dim" style="font-size:13px">No assessments yet. Launch one from “Launch Assessment”.</div>';
  else s.slice(0, 6).forEach((sc) => list.append(scanRow(sc, () => { state.selectedScan = sc.scan_id; setView("findings"); })));
  grid.append(recent);

  // Pipeline diagram
  grid.append(el(`<div class="card"><h3>Agent Pipeline (LangGraph)</h3>
    <div class="timeline" style="padding-left:28px">
      ${pipelineStep("recon", "Reconnaissance", "Crawl DOM, forms, links, APIs & tech banner")}
      ${pipelineStep("attack_surface", "Attack Surface Mapping", "Correlate exposure to OWASP classes via ChromaDB RAG")}
      ${pipelineStep("planner", "Planner & Reasoner", "Form prioritised, non-destructive test hypotheses")}
      ${pipelineStep("tester", "Tester", "Execute HTTP / browser probes for each hypothesis")}
      ${pipelineStep("verifier", "Verifier", "Validate evidence, drop false positives, adapt loop")}
      ${pipelineStep("reporter", "Reporter", "Score severity, persist findings, write audit report")}
    </div></div>`));

  root.append(grid);
}

function pipelineStep(node, name, desc) {
  return `<div class="tl-item node-${node}"><div class="tl-dot"></div>
    <div class="tl-card"><div class="tl-action">${esc(name)}</div>
    <div class="tl-decision">${esc(desc)}</div></div></div>`;
}

function statCard(label, value, sub, color) {
  return `<div class="stat"><div class="stat-label">${esc(label)}</div>
    <div class="stat-value" ${color ? `style="color:${color}"` : ""}>${esc(value)}</div>
    ${sub ? `<div class="stat-sub">${esc(sub)}</div>` : ""}</div>`;
}

function scanRow(sc, onClick) {
  const r = el(`<div class="scan-row">
    <div><div class="scan-id">${esc(sc.scan_id)}</div><div class="scan-url">${esc(sc.target_url)}</div></div>
    <div class="sev-dots">
      ${sc.critical ? `<span class="sev-dot tag-critical">${sc.critical}C</span>` : ""}
      ${sc.high ? `<span class="sev-dot tag-high">${sc.high}H</span>` : ""}
      ${sc.medium ? `<span class="sev-dot tag-medium">${sc.medium}M</span>` : ""}
      ${sc.low ? `<span class="sev-dot tag-low">${sc.low}L</span>` : ""}
      <span class="tag tag-${sc.status === "completed" ? "verified" : "info"}">${esc(sc.status)}</span>
    </div></div>`);
  if (onClick) r.addEventListener("click", onClick);
  if (state.selectedScan === sc.scan_id) r.classList.add("selected");
  return r;
}

/* ---------------- ASSESS (with live run) ---------------- */
function renderAssess(root) {
  root.innerHTML = "";
  const form = frag(`<div class="card" style="max-width:720px">
    <h3>New Autonomous Assessment</h3>
    <div class="field">
      <label>Target Web Application URL</label>
      <input type="text" id="targetUrl" value="http://127.0.0.1:5001" placeholder="http://127.0.0.1:5001" />
      <div class="chip-row">
        <span class="chip" data-url="http://127.0.0.1:5001">Vulnerable testbed :5001</span>
        <span class="chip" data-url="http://127.0.0.1:5002">Secure testbed :5002</span>
      </div>
      <div class="hint">Only test applications you are explicitly authorised to assess.</div>
    </div>
    <div class="field">
      <label>Source Code Path (optional)</label>
      <input type="text" id="srcPath" placeholder="/path/to/repo for static analysis" />
    </div>
    <div class="grid cols-2">
      <div class="field"><label>Max Reasoning Iterations</label>
        <input type="number" id="maxIter" value="3" min="1" max="10" /></div>
      <div class="field"><label>Safety Guardrail</label>
        <input type="text" value="Non-destructive testing enforced" disabled /></div>
    </div>
    <button class="btn btn-primary" id="runBtn" style="width:100%">⚡ Start Autonomous Assessment</button>
  </div>
  <div class="spacer"></div>
  <div id="liveArea"></div>`);
  root.append(form);

  document.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => ($("#targetUrl").value = c.dataset.url)));
  $("#runBtn").addEventListener("click", startScan);
}

async function startScan() {
  const url = $("#targetUrl").value.trim();
  if (!url) return toast("Enter a target URL", true);
  let target = url;
  if (!/^https?:\/\//.test(target)) target = "http://" + target;
  const src = $("#srcPath").value.trim() || null;
  const maxIter = parseInt($("#maxIter").value) || 3;

  $("#runBtn").disabled = true;
  $("#runBtn").textContent = "Launching agent…";

  let resp;
  try {
    resp = await api("/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_url: target, source_code_path: src, scan_config: { max_iterations: maxIter } }),
    });
  } catch (e) {
    $("#runBtn").disabled = false;
    $("#runBtn").textContent = "⚡ Start Autonomous Assessment";
    return toast("Failed to start: " + e.message, true);
  }

  state.liveScanId = resp.scan_id;
  toast("Assessment started: " + resp.scan_id);
  renderLiveArea(target);
  pollLive(resp.scan_id);
}

function renderLiveArea(target) {
  const area = $("#liveArea");
  area.innerHTML = `<div class="card">
    <div class="row-between"><h3 style="margin:0">Live Agent Run</h3>
      <span class="tag tag-info mono" id="liveStatus">running</span></div>
    <div class="dim" style="font-size:12px;margin:6px 0 14px">Target: <span class="mono">${esc(target)}</span></div>
    <div class="pipeline" id="pipeline">
      ${PHASES.map((p, i) => `<div class="pstep" data-phase="${p.key}"><div class="pnum">0${i + 1}</div><div class="pname">${p.name}</div><div class="pstate">queued</div></div>`).join("")}
    </div>
    <h3 style="font-size:13px;margin:16px 0 10px">Reasoning Stream <span class="dim" id="traceCount"></span></h3>
    <div class="timeline" id="liveTrace"><div class="dim" style="font-size:12px">Waiting for first event…</div></div>
  </div>`;
}

async function pollLive(scanId) {
  let done = false;
  const tick = async () => {
    let trace = [], scan = null;
    try { trace = await api(`/scans/${scanId}/trace`); } catch {}
    try { scan = await api(`/scans/${scanId}`); } catch {}

    updatePipeline(trace, scan);
    renderLiveTrace(trace);

    const status = scan?.status;
    if (status === "completed" || status === "failed") {
      done = true;
      const btn = $("#runBtn");
      if (btn) { btn.disabled = false; btn.textContent = "⚡ Start Autonomous Assessment"; }
      const ls = $("#liveStatus");
      if (ls) { ls.textContent = status; ls.className = "tag mono " + (status === "completed" ? "tag-verified" : "tag-critical"); }
      if (status === "completed") {
        const n = scan.findings_count || 0;
        toast(`Assessment complete — ${n} verified finding${n === 1 ? "" : "s"}`);
        const area = $("#liveArea");
        if (area) area.append(el(`<div class="spacer"></div><div class="card row-between">
          <div><strong>${n}</strong> verified findings · <strong>${scan.critical || 0}</strong> critical · <strong>${scan.high || 0}</strong> high</div>
          <div style="display:flex;gap:8px">
            <button class="btn" id="goFindings">View Findings</button>
            <button class="btn" id="goReport">View Report</button>
          </div></div>`));
        $("#goFindings")?.addEventListener("click", () => { state.selectedScan = scanId; setView("findings"); });
        $("#goReport")?.addEventListener("click", () => { state.selectedScan = scanId; setView("report"); });
      }
    }
    if (!done && state.view === "assess") setTimeout(tick, 1200);
  };
  tick();
}

function updatePipeline(trace, scan) {
  const seen = new Set(trace.map((t) => t.node));
  const lastNode = trace.length ? trace[trace.length - 1].node : null;
  const completed = scan && (scan.status === "completed" || scan.status === "failed");
  PHASES.forEach((p) => {
    const node = document.querySelector(`.pstep[data-phase="${p.key}"]`);
    if (!node) return;
    node.classList.remove("active", "done");
    const stateEl = node.querySelector(".pstate");
    if (p.nodes.some((n) => seen.has(n))) {
      if (!completed && p.nodes.includes(lastNode)) { node.classList.add("active"); stateEl.textContent = "running"; }
      else { node.classList.add("done"); stateEl.textContent = "done"; }
    } else { stateEl.textContent = "queued"; }
  });
}

function renderLiveTrace(trace) {
  const box = $("#liveTrace");
  const cnt = $("#traceCount");
  if (!box) return;
  if (cnt) cnt.textContent = trace.length ? `(${trace.length} events)` : "";
  if (!trace.length) return;
  box.innerHTML = trace.map(traceItem).join("");
  box.scrollTop = box.scrollHeight;
}

/* ---------------- FINDINGS ---------------- */
async function renderFindings(root) {
  await loadScans();
  if (!state.scans.length) return void (root.innerHTML = emptyState("No assessments yet", "Launch an assessment to see findings."));
  if (!state.selectedScan || !state.scans.find((s) => s.scan_id === state.selectedScan))
    state.selectedScan = state.scans[0].scan_id;

  root.innerHTML = "";
  root.append(scanPicker(() => renderFindings(root)));

  const findings = await api(`/scans/${state.selectedScan}/findings`);
  const counts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
  findings.forEach((f) => { const s = (f.severity || "medium").toLowerCase(); if (s in counts) counts[s]++; });

  root.append(frag(`<div class="spacer"></div><div class="grid cols-4">
    ${statCard("Critical", counts.critical, "", "var(--crit)")}
    ${statCard("High", counts.high, "", "var(--high)")}
    ${statCard("Medium", counts.medium, "", "var(--med)")}
    ${statCard("Low / Info", counts.low + counts.informational, "", "var(--low)")}
  </div><div class="spacer"></div>`));

  if (!findings.length) { root.append(frag(emptyState("No verified findings", "This target passed the checks that were run, or the scan is still running."))); return; }

  const wrap = el(`<div><h3 style="font-size:15px;margin:0 0 12px">Corroborated Vulnerabilities (${findings.length})</h3></div>`);
  findings.forEach((f) => {
    const sev = (f.severity || "medium").toLowerCase();
    const card = el(`<div class="finding sev-${sev}">
      <div class="finding-top"><span class="tag tag-${sev}">${esc(sev)}</span><span class="tag tag-verified">evidence ✓</span></div>
      <div class="finding-title">${esc(f.title)}</div>
      <div class="finding-meta">Category: ${esc(f.category)}</div>
      <div class="finding-desc">${esc(short(f.description, 220))}</div></div>`);
    card.addEventListener("click", () => openFindingDrawer(f));
    wrap.append(card);
  });
  root.append(wrap);
}

function isEmptyEvidence(ev) {
  if (ev == null) return true;
  if (typeof ev === "string") return ev.trim() === "" || ev.trim() === "{}" || ev.trim() === "[]";
  if (typeof ev === "object") return Object.keys(ev).length === 0;
  return false;
}

function openFindingDrawer(f) {
  const sev = (f.severity || "medium").toLowerCase();
  const empty = isEmptyEvidence(f.evidence);
  const ev = empty ? "" : (typeof f.evidence === "object" ? JSON.stringify(f.evidence, null, 2) : String(f.evidence));
  const evBlock = empty
    ? `<div class="placeholder">No structured evidence object captured — see reproduction steps below for the proof-of-concept.</div>`
    : `<pre class="block">${esc(ev)}</pre>`;
  const d = $("#drawer");
  d.innerHTML = `<button class="drawer-close" id="dClose">✕</button>
    <div style="display:flex;gap:8px;margin-bottom:12px"><span class="tag tag-${sev}">${esc(sev)}</span><span class="tag tag-verified">verified</span></div>
    <h2 style="margin:0 0 6px;font-size:19px;letter-spacing:-0.3px">${esc(f.title)}</h2>
    <div class="dim mono" style="font-size:12px">${esc(f.category)}</div>
    <div class="dsec"><div class="dsec-lab">Description</div><div style="font-size:13px;line-height:1.6">${esc(f.description)}</div></div>
    <div class="dsec"><div class="dsec-lab">Evidence / Proof</div>${evBlock}</div>
    <div class="dsec"><div class="dsec-lab">Reproduction Steps</div><pre class="block">${esc(f.reproduction_steps || "—")}</pre></div>
    <div class="dsec"><div class="dsec-lab">Remediation</div><div class="remediation">${esc(f.remediation || "—")}</div></div>`;
  d.classList.add("open");
  $("#drawerOverlay").classList.add("open");
  $("#dClose").addEventListener("click", closeDrawer);
}
function closeDrawer() { $("#drawer").classList.remove("open"); $("#drawerOverlay").classList.remove("open"); }

/* ---------------- TRACES ---------------- */
async function renderTraces(root) {
  await loadScans();
  if (!state.scans.length) return void (root.innerHTML = emptyState("No traces yet", "Launch an assessment to record agent reasoning."));
  if (!state.selectedScan || !state.scans.find((s) => s.scan_id === state.selectedScan))
    state.selectedScan = state.scans[0].scan_id;

  root.innerHTML = "";
  root.append(scanPicker(() => renderTraces(root)));

  const trace = await api(`/scans/${state.selectedScan}/trace`);
  root.append(frag(`<div class="spacer"></div><div class="dim" style="font-size:13px;margin-bottom:12px">${trace.length} sequential reasoning events</div>`));
  if (!trace.length) { root.append(frag(emptyState("No trace entries", "Trace logs are written as the agent runs."))); return; }
  root.append(el(`<div class="timeline">${trace.map(traceItem).join("")}</div>`));
}

function traceItem(t, i) {
  const node = (t.node || "agent").toLowerCase();
  const inp = short(typeof t.input_summary === "object" ? JSON.stringify(t.input_summary) : t.input_summary, 260);
  const out = short(typeof t.output_summary === "object" ? JSON.stringify(t.output_summary) : t.output_summary, 260);
  return `<div class="tl-item node-${node}"><div class="tl-dot"></div>
    <div class="tl-card">
      <div class="tl-head"><span class="tl-node">${esc(node)}</span><span class="tl-time">${esc(fmtTime(t.timestamp))}</span></div>
      <div class="tl-action">${esc(t.action || "")}</div>
      ${t.decision ? `<div class="tl-decision">↳ ${esc(t.decision)}</div>` : ""}
      ${(inp || out) ? `<div class="tl-io">
        <div><div class="lab">Input / Context</div><pre class="block">${esc(inp || "—")}</pre></div>
        <div><div class="lab">Output / Observed</div><pre class="block">${esc(out || "—")}</pre></div>
      </div>` : ""}
    </div></div>`;
}

/* ---------------- REPORT ---------------- */
async function renderReport(root) {
  await loadScans();
  if (!state.scans.length) return void (root.innerHTML = emptyState("No reports yet", "Reports are generated after an assessment completes."));
  if (!state.selectedScan || !state.scans.find((s) => s.scan_id === state.selectedScan))
    state.selectedScan = state.scans[0].scan_id;

  root.innerHTML = "";
  root.append(scanPicker(() => renderReport(root)));

  let md = null;
  try { const r = await api(`/scans/${state.selectedScan}/report`); md = r.markdown; } catch {}
  if (!md) { root.append(frag(`<div class="spacer"></div>${emptyState("Report not available", "The report is written when the scan completes.")}`)); return; }

  root.append(frag(`<div class="spacer"></div><div class="row-between" style="margin-bottom:14px">
    <h3 style="margin:0;font-size:15px">Assessment Report</h3>
    <button class="btn" id="dlReport">⤓ Download Markdown</button></div>`));
  $("#dlReport").addEventListener("click", () => {
    const blob = new Blob([md], { type: "text/markdown" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = `diagnox_report_${state.selectedScan}.md`; a.click();
  });
  root.append(el(`<div class="card"><div class="md-body">${renderMarkdown(md)}</div></div>`));
}

/* ---------------- EVAL ---------------- */
async function renderEval(root) {
  let data;
  try { data = await api("/evaluation"); } catch { data = null; }
  root.innerHTML = "";
  if (!data) { root.append(frag(emptyState("No evaluation results", "Run: python run.py --evaluate"))); return; }

  const m = data.metrics || {};
  const pct = (v) => (v == null ? "—" : (v * 100).toFixed(1) + "%");
  root.append(frag(`<div class="grid cols-4">
    ${statCard("Precision", pct(m.precision), "verified = true positives", "var(--ok)")}
    ${statCard("Recall", pct(m.recall), "ground-truth flaws found", "var(--ok)")}
    ${statCard("False-Positive Rate", pct(m.false_positive_rate), "post-verification", "var(--low)")}
    ${statCard("F1 Score", pct(m.f1_score), "balanced accuracy", "var(--accent)")}
  </div><div class="spacer"></div><div class="grid cols-3">
    ${statCard("Verification Success", pct(m.verification_success_rate), "hypotheses confirmed", "var(--ok)")}
    ${statCard("Evidence Completeness", pct(m.evidence_completeness), "findings with proof", "var(--ok)")}
    ${statCard("Runtime (avg)", data.avg_runtime || "~28s", "bounded loop", "var(--high)")}
  </div><div class="spacer"></div>`));

  const rows = (data.breakdown || []).map((b) => `<tr><td>${esc(b[0])}</td><td>${esc(b[1])}</td>
    <td class="pill-ok">${esc(b[2])}</td><td class="dim">${esc(b[3])}</td></tr>`).join("");
  root.append(el(`<div class="card"><h3>Ground-Truth Breakdown</h3>
    <table class="dx"><thead><tr><th>Category</th><th>Detected</th><th>Score</th><th>Verification Proof</th></tr></thead>
    <tbody>${rows}</tbody></table></div>`));
}

/* ---------------- shared widgets ---------------- */
function scanPicker(onChange) {
  const sel = el(`<div class="card" style="padding:14px 18px"><div class="field" style="margin:0">
    <label>Assessment</label>
    <select id="scanSelect">${state.scans.map((s) => `<option value="${esc(s.scan_id)}" ${s.scan_id === state.selectedScan ? "selected" : ""}>${esc(s.scan_id)} — ${esc(s.target_url)} (${esc(s.status)})</option>`).join("")}</select>
  </div></div>`);
  sel.querySelector("#scanSelect").addEventListener("change", (e) => { state.selectedScan = e.target.value; onChange(); });
  return sel;
}

function emptyState(title, sub) {
  return `<div class="empty"><div class="empty-ico">◌</div><div style="font-weight:600;color:var(--text)">${esc(title)}</div><div style="font-size:13px;margin-top:4px">${esc(sub)}</div></div>`;
}

/* minimal markdown → html (headings, bold, code, tables, lists, hr, links) */
function renderMarkdown(md) {
  const lines = md.replace(/\r/g, "").split("\n");
  let html = "", inCode = false, inTable = false, tbuf = [];
  const inline = (s) => esc(s)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  const flushTable = () => {
    if (!tbuf.length) return;
    const rows = tbuf.filter((r) => !/^\s*\|?[\s|:-]+\|?\s*$/.test(r));
    let t = "<table>";
    rows.forEach((r, i) => {
      const cells = r.replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      t += "<tr>" + cells.map((c) => (i === 0 ? `<th>${inline(c)}</th>` : `<td>${inline(c)}</td>`)).join("") + "</tr>";
    });
    html += t + "</table>"; tbuf = []; inTable = false;
  };
  for (const ln of lines) {
    if (ln.trim().startsWith("```")) { if (inCode) { html += "</code></pre>"; inCode = false; } else { html += '<pre class="block"><code>'; inCode = true; } continue; }
    if (inCode) { html += esc(ln) + "\n"; continue; }
    if (ln.trim().startsWith("|")) { inTable = true; tbuf.push(ln); continue; }
    if (inTable) flushTable();
    if (/^#{1,6}\s/.test(ln)) { const lvl = ln.match(/^#+/)[0].length; html += `<h${lvl}>${inline(ln.replace(/^#+\s/, ""))}</h${lvl}>`; }
    else if (/^(---|\*\*\*|___)\s*$/.test(ln.trim())) html += "<hr/>";
    else if (/^\s*[-*]\s/.test(ln)) html += `<li>${inline(ln.replace(/^\s*[-*]\s/, ""))}</li>`;
    else if (/^\s*\d+\.\s/.test(ln)) html += `<li>${inline(ln.replace(/^\s*\d+\.\s/, ""))}</li>`;
    else if (ln.trim() === "") html += "";
    else html += `<p>${inline(ln)}</p>`;
  }
  if (inTable) flushTable();
  if (inCode) html += "</code></pre>";
  return html.replace(/(<li>.*?<\/li>)+/gs, (m) => `<ul>${m}</ul>`);
}

/* ---------------- init ---------------- */
function initTheme() {
  const saved = (() => { try { return localStorage.getItem("dx-theme"); } catch { return null; } })();
  if (saved) document.documentElement.setAttribute("data-theme", saved);
  $("#themeToggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", cur);
    try { localStorage.setItem("dx-theme-preference", cur); } catch {}
  });
}

function init() {
  initTheme();
  document.querySelectorAll(".nav-item").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));
  $("#quickScanBtn").addEventListener("click", () => setView("assess"));
  $("#drawerOverlay").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
  checkBackend();
  setInterval(checkBackend, 15000);
  setView("overview");
}
document.addEventListener("DOMContentLoaded", init);
