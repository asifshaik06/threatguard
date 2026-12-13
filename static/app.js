const $=i=>document.getElementById(i);
const esc=s=>String(s==null?"":s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const IC={
  overview:'<path d="M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z"/>',
  alerts:'<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/>',
  findings:'<path d="M12 3l9 16H3z"/><path d="M12 10v4M12 17h.01"/>',
  incidents:'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><circle cx="12" cy="11" r="1"/><line x1="12" y1="7" x2="12" y2="9"/>',
  graph:'<circle cx="6" cy="6" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="12" cy="18" r="3"/><line x1="8.5" y1="7.5" x2="10.5" y2="15.5"/><line x1="15.5" y1="7.5" x2="13.5" y2="15.5"/><line x1="9" y1="6" x2="15" y2="6"/>',
  lab:'<path d="M10 2v7.31L4.14 19.3A2 2 0 0 0 6 22h12a2 2 0 0 0 1.86-2.7L14 9.31V2"/><path d="M8.5 2h7M7 16h10"/>',
  remediation:'<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>',
  inventory:'<rect x="3" y="4" width="18" height="6" rx="1"/><rect x="3" y="14" width="18" height="6" rx="1"/>',
  threats:'<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  events:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  audit:'<path d="M5 6h14M5 12h14M5 18h9"/>',
  architecture:'<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
  demo:'<rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/><polygon points="10 8 16 10 10 12 10 8" fill="currentColor"/>',
  portfolio:'<rect x="2" y="7" width="20" height="14" rx="2" ry="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/>'
};
const NAV_GROUPS=[
  {label:"Operations",items:["overview","alerts","findings"]},
  {label:"Threat Intelligence",items:["incidents","graph","threats"]},
  {label:"Response & Simulation",items:["lab","remediation"]},
  {label:"Governance & Posture",items:["inventory","events","audit"]}
];
const PAGES=[
  ["overview","Overview"],
  ["alerts","Alerts"],
  ["findings","Findings"],
  ["incidents","Incidents"],
  ["graph","IAM Attack Graph"],
  ["lab","Simulation Lab"],
  ["remediation","Remediation"],
  ["inventory","Inventory and posture"],
  ["threats","Detection and XAI"],
  ["events","Event viewer"],
  ["audit","Audit and evaluation"]
];
const TITLES={
  overview:"Overview",
  alerts:"Alerts",
  findings:"Findings",
  incidents:"Incidents",
  graph:"IAM Attack Graph",
  lab:"Simulation Lab",
  remediation:"Remediation",
  inventory:"Inventory and posture",
  threats:"Detection and XAI",
  events:"Event viewer",
  audit:"Audit and evaluation",
  cost:"Cost Intelligence & Optimization",
  architecture:"Architecture & Viva",
  demo:"Guided Demo",
  portfolio:"Project Portfolio & Technical Showcase"
};
// Friendly display names for the ML detectors evaluated in scripts/train_eval.py.
const NAMES = {
  or_ensemble: "OR Ensemble (IF+Z)",
  zscore: "Z-score",
  isolation_forest: "Isolation Forest",
  lof: "LocalOutlierFactor",
  ocsvm: "OneClassSVM"
};
const MET = [
  ["precision", "Precision"],
  ["recall", "Recall"],
  ["f1", "F1"],
  ["pr_auc", "PR-AUC"]
];
const COL = ["var(--c1)", "var(--c2)", "var(--c3)", "var(--c4)"];

// Central frontend application state populated via Flask REST API polling.
let S = {
  resources: [],
  findings: [],
  events: [],
  audit: [],
  evidence: {},
  score: 100,
  mode: "",
  account: "",
  region: "",
  polls: 0,
  latency: 0,
  checked: "",
  video: ""
};
let ML = { results: {}, card: {}, multi: "", top: [] };
let AU = { rows: [], chain_ok: true, count: 0 };
let DS = [];
let RU = [];
let GRAPH = { nodes: [], links: [], categories: [] };
let ATTACK_PATHS = {};
let BLAST_REPORT = null;
let SEL_PRINCIPAL = "user/intern-dev";
let PREV = {};
let SEEN = new Set();
let FSEEN = new Set();
let SIG = "";
let BOOT = false;

// Hash-based client-side router: resolves #page hashes against the Views map.
const route = () => {
  const r = (location.hash || "#overview").slice(1);
  return V[r] ? r : "overview";
};
const evk = e => e.t + e.name + e.user;

// Shared JSON GET helper used by static loaders and background polling.
async function get(p) {
  try {
    return await (await fetch(p)).json();
  } catch (e) {
    return null;
  }
}
window.get = get;

// Non-blocking toast notification helper displayed at the bottom-right corner.
function showToast(msg, type = "info", duration = 4000) {
  const c = $("cg-toast");
  if (!c) return;
  const t = document.createElement("div");
  t.className = "cg-toast " + (type || "info");
  t.innerHTML = `<span>${esc(msg)}</span>`;
  c.appendChild(t);
  setTimeout(() => {
    t.style.opacity = "0";
    t.style.transform = "translateY(10px)";
    t.style.transition = "opacity 0.2s, transform 0.2s";
    setTimeout(() => t.remove(), 250);
  }, duration);
}
window.showToast = showToast;

// Custom modal lifecycle helpers (replaces native blocking browser popups).
function closeModal() {
  const m = $("cg-modal");
  if (m) m.style.display = "none";
}
window.closeModal = closeModal;

function promptModal({ title, label, defaultValue = "", placeholder = "", confirmText = "Submit", onConfirm }) {
  const m = $("cg-modal");
  if (!m) return;
  $("cg-modal-title").textContent = title || "Prompt";
  $("cg-modal-body").innerHTML = `
    ${label ? `<label for="cg-modal-inp" style="display:block;margin-bottom:8px;font-weight:500;color:var(--tx);font-size:13px;">${esc(label)}</label>` : ""}
    <input type="text" id="cg-modal-inp" class="inp" style="width:100%;box-sizing:border-box;height:34px;padding:0 10px;background:var(--sf2);color:var(--tx);border:1px solid var(--ln);border-radius:6px;font:inherit;" value="${esc(defaultValue)}" placeholder="${esc(placeholder)}" />
    <div id="cg-modal-err" style="display:none;color:var(--bad);font-size:12px;margin-top:8px;font-weight:500;"></div>
  `;
  $("cg-modal-footer").innerHTML = `
    <button class="btn" id="cg-modal-cancel">Cancel</button>
    <button class="btn primary" id="cg-modal-confirm">${esc(confirmText)}</button>
  `;
  m.style.display = "flex";
  const inp = $("cg-modal-inp");
  const err = $("cg-modal-err");
  if (inp) {
    inp.focus();
    inp.select();
  }

  const handleConfirm = () => {
    const val = inp ? inp.value.trim() : "";
    if (!val) {
      if (err) {
        err.textContent = "Incident title is required. Please provide a descriptive title.";
        err.style.display = "block";
      }
      if (inp) {
        inp.style.borderColor = "var(--bad)";
        inp.focus();
      }
      return;
    }
    closeModal();
    if (onConfirm) onConfirm(val);
  };

  $("cg-modal-confirm").onclick = handleConfirm;
  $("cg-modal-cancel").onclick = closeModal;
  $("cg-modal-x").onclick = closeModal;
  if (inp) {
    inp.oninput = () => {
      if (err) err.style.display = "none";
      inp.style.borderColor = "var(--ln)";
    };
    inp.onkeydown = (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        handleConfirm();
      }
      if (e.key === "Escape") {
        e.preventDefault();
        closeModal();
      }
    };
  }
}
window.promptModal = promptModal;

function confirmModal({ title, message, confirmText = "Confirm", cancelText = "Cancel", danger = false, onConfirm }) {
  const m = $("cg-modal");
  if (!m) return;
  $("cg-modal-title").textContent = title || "Confirm Action";
  $("cg-modal-body").innerHTML = `<p style="margin:0;color:var(--tx);">${esc(message)}</p>`;
  $("cg-modal-footer").innerHTML = `
    <button class="btn" id="cg-modal-cancel">${esc(cancelText)}</button>
    <button class="btn ${danger ? "danger" : "primary"}" id="cg-modal-confirm">${esc(confirmText)}</button>
  `;
  m.style.display = "flex";
  $("cg-modal-confirm").focus();
  $("cg-modal-confirm").onclick = () => {
    closeModal();
    if (onConfirm) onConfirm();
  };
  $("cg-modal-cancel").onclick = closeModal;
  $("cg-modal-x").onclick = closeModal;
}
window.confirmModal = confirmModal;

function alertModal({ title, message, type = "info" }) {
  const m = $("cg-modal");
  if (!m) return;
  $("cg-modal-title").textContent = title || "Notification";
  $("cg-modal-body").innerHTML = `<p style="margin:0;color:var(--tx);">${esc(message)}</p>`;
  $("cg-modal-footer").innerHTML = `<button class="btn primary" id="cg-modal-confirm">OK</button>`;
  m.style.display = "flex";
  $("cg-modal-confirm").focus();
  $("cg-modal-confirm").onclick = closeModal;
  $("cg-modal-x").onclick = closeModal;
}
window.alertModal = alertModal;

// Execute a state-modifying POST request through authFetch (attaches CSRF headers
// and prompts operator authentication if session is in read-only demo mode), then re-poll.
async function act(p) {
  const r = await (window.authFetch
    ? window.authFetch(p, { method: "POST" })
    : fetch(p, { method: "POST", credentials: "include" }));
  if (!r.ok && r.status !== 401) {
    const j = await r.json().catch(() => ({}));
    showToast(j.error || "Action failed", "bad");
  }
  SIG = "";
  await poll();
}

// Poll Flask /api/state every 1.5s and only re-render DOM when core state changes.
async function poll() {
  const s = await get("/api/state");
  if (!s) return;
  S = s;
  if (!BOOT) {
    BOOT = true;
    S.events.forEach(e => SEEN.add(evk(e)));
    S.findings.forEach(f => FSEEN.add(f.id + f.status));
  }
  head();
  const g = JSON.stringify([s.findings, s.resources, s.events, s.score, s.evidence]);
  if (g !== SIG) {
    SIG = g;
    render();
  }
}

// Load infrequently changing reference endpoints (ML benchmarks, datasets, rules, IAM graph).
async function loadStatic() {
  ML = (await get("/api/ml")) || ML;
  DS = (await get("/api/datasets")) || [];
  RU = (await get("/api/rules")) || [];
  await loadGraph();
  render();
}

// Refresh tamper-evident SQLite audit log entries filtered by the global search query.
async function loadAudit() {
  AU = (await get("/api/audit?q=" + encodeURIComponent(Views.q()))) || AU;
  if (route() == "audit") render();
}

// Fetch IAM capability graph topology and privilege escalation paths from NetworkX backend.
async function loadGraph(hl) {
  const url = "/api/graph" + (hl ? "?highlight=" + encodeURIComponent(hl) : "");
  const g = await get(url);
  if (g) window.GRAPH = GRAPH = g;
  const p = await get("/api/graph/all-paths");
  if (p) window.ATTACK_PATHS = ATTACK_PATHS = p.escalations || {};
  if (!BLAST_REPORT) await investigateBlast(SEL_PRINCIPAL);
  if (route() == "graph") render();
}
window.loadGraph = loadGraph;

// Request blast-radius reachability analysis for a specific AWS IAM principal.
async function investigateBlast(targetId) {
  SEL_PRINCIPAL = targetId;
  window.SEL_PRINCIPAL = targetId;
  const r = await get("/api/graph/blast-radius/" + encodeURIComponent(targetId));
  if (r) window.BLAST_REPORT = BLAST_REPORT = r;
  if (route() == "graph") render();
}
window.investigateBlast = investigateBlast;

// Reusable inline badge and empty-state markup builders.
const tg = (t, c) => `<span class="tg ${c || ""}">${esc(t)}</span>`;
const none = m => `<div class="empty">${m}</div>`;

// Synchronize header mode indicator, AWS simulator banner, and verification timestamp.
function head() {
  const l = S.mode == "Live AWS";
  $("mode").textContent = l ? "LIVE AWS" : "SIMULATOR";
  $("mode").className = "tg " + (l ? "ok" : "in");
  $("modebar").className = "mb " + (l ? "live" : "sim");
  $("modebar").textContent = l
    ? "AWS live mode. Connected to a real account. Attack simulation is disabled."
    : "Simulation mode. Resources and events come from a local AWS emulator, not a real account.";
  $("ver").textContent = "Verified " + S.checked;
}

// Render circular SVG posture score gauge used in summary panels.
function ring(v) {
  const d = 2 * Math.PI * 26;
  const c = v >= 80 ? "var(--ok)" : v >= 50 ? "var(--wr)" : "var(--bad)";
  return `<svg width="64" height="64" viewBox="0 0 64 64" role="img" aria-label="Posture score ${v}"><circle cx="32" cy="32" r="26" fill="none" stroke="var(--sf2)" stroke-width="7"/><circle class="rc" data-to="${v}" data-d="${d}" cx="32" cy="32" r="26" fill="none" stroke="${c}" stroke-width="7" stroke-linecap="round" stroke-dasharray="${d * v / 100} ${d}" transform="rotate(-90 32 32)"/></svg>`;
}

// Render Tree-Path XAI feature attribution bars inside finding cards.
function bars(f) {
  return f.explain.length > 1
    ? f.explain.map((e, i) => `<div class="br"><span>${esc(e[0])}</span><b>${Math.round(e[1] * 100)}%</b></div><div class="bt"><i class="gx" style="width:${e[1] * 100}%;--i:${i}"></i></div>`).join("")
    : `<p class="mu">Rule trace: ${esc(f.ref)} was violated. The raw API response is on the Inventory page.</p>`;
}

// Render human-in-the-loop remediation lifecycle progress indicator.
function stepper(f) {
  const s = f.status;
  return `<div class="st">${["Detected", "Approval", "Remediated", "Verified"].map((x, i) => `<span class="s ${s == "fixed" ? "d" : i == 0 ? "d" : i == 1 ? (s == "rejected" ? "x" : "a") : ""}">${x}</span>`).join("")}</div>`;
}

// Build an interactive finding card with optional approval/rollback buttons.
function fcard(f, acts) {
  const lab = {
    pending: ["Awaiting approval", "wr"],
    fixed: ["Fixed and verified", "ok"],
    rejected: ["Rejected", "gr"]
  }[f.status] || [f.status, "gr"];
  const a = !acts
    ? ""
    : f.status == "pending"
      ? `<div class="ac"><button class="btn primary" data-p="/api/decide/${f.id}/ok">Approve fix</button><button class="btn danger" data-p="/api/decide/${f.id}/no">Reject</button></div>`
      : f.status == "fixed"
        ? `<div class="ac"><button class="btn" data-p="/api/rollback/${f.id}">Roll back this fix</button></div>`
        : "";
  return `<article class="panel fc${FSEEN.has(f.id + f.status) ? "" : " enter"}"><div class="ph"><span class="pt">${esc(f.title)}</span><span>${tg(f.sev, "bad")}${tg(lab[0], lab[1])}</span></div><div class="pb">${stepper(f)}<div class="cols2"><div><div class="lb">What happened</div><p>${esc(f.what)}</p><div class="lb">Why it matters</div><p>${esc(f.why)}</p><div class="lb">Proposed fix</div><p>${esc(f.fixtxt)}</p></div><div><div class="lb">How the system knew</div>${bars(f)}${f.before !== undefined ? `<div class="lb">State before the fix</div><pre>${esc(f.before === null ? "none configured" : JSON.stringify(f.before))}</pre>` : ""}</div></div>${f.status == "fixed" ? `<p class="mu" style="margin-top:12px">Verified by checking the cloud again: ${f.verified ? "the problem is gone." : "a problem remains."}</p>` : ""}${a}</div></article>`;
}

// Parse docs/multi_seed_results.md table text into numeric [mean, std] intervals.
function seeds() {
  const o = {};
  (ML.multi || "").split("\n").forEach(l => {
    const c = l.split("|").map(x => x.trim());
    if (c.length >= 7 && Object.values(NAMES).includes(c[1])) {
      o[c[1]] = c.slice(2, 7).map(x => {
        const m = x.match(/([\d.]+)\s*\+\/-\s*([\d.]+)/);
        return m ? [+m[1], +m[2]] : null;
      });
    }
  });
  return o;
}

// Render custom SVG horizontal mean +/- std range plot across 20 random seeds.
function cSeeds() {
  const o = seeds();
  const ks = Object.values(NAMES).filter(n => o[n] && o[n][2]);
  if (!ks.length) return none("Run scripts\\multi_seed.py to generate this chart.");
  const W = 620, L = 150, R = 24, rh = 46, H = ks.length * rh + 40;
  const x = v => L + v * (W - L - R);
  let s = "";
  for (let t = 0; t <= 5; t++) {
    const X = x(t / 5);
    s += `<line class="gl" x1="${X}" x2="${X}" y1="6" y2="${H - 26}"/><text class="ax" x="${X}" y="${H - 8}" text-anchor="middle">${(t / 5).toFixed(1)}</text>`;
  }
  ks.forEach((n, i) => {
    const [m, sd] = o[n][2];
    const y = 24 + i * rh;
    s += `<text class="ax" x="${L - 12}" y="${y + 4}" text-anchor="end">${n}</text><line class="draw" pathLength="1" style="--i:${i}" x1="${x(Math.max(0, m - sd))}" x2="${x(Math.min(1, m + sd))}" y1="${y}" y2="${y}" stroke="var(--c1)" stroke-width="2.5" stroke-linecap="round"/><circle class="pop" style="--i:${i}" cx="${x(m)}" cy="${y}" r="6" fill="var(--c1)"><title>${n}: F1 ${m} +/- ${sd}</title></circle>`;
  });
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="F1 mean and standard deviation across seeds">${s}</svg>`;
}

// Render detector benchmark comparison table populated from docs/ml_results.json.
function evalTable() {
  const r = ML.results;
  const ks = Object.keys(NAMES).filter(k => r[k]);
  if (!ks.length) return none("No results yet.");
  return `<div class="wrap"><table class="tbl"><tr><th>Detector</th><th>Controlled F1 (synthetic)</th><th>False alarms per hour</th><th>Real attack windows flagged</th><th>flaws.cloud alert rate</th></tr>${ks.map((k, i) => {
    const c = r[k].controlled;
    const nr = r[k].new_real_recall || {};
    const t = Object.values(nr).reduce((a, v) => a + v.windows, 0);
    const h = Math.round(Object.values(nr).reduce((a, v) => a + v.windows * v.recall, 0));
    const o = r[k].old_real_unlabelled;
    return `<tr><td>${NAMES[k]}</td><td style="min-width:140px">${c.f1}<div class="bt"><i class="gx" style="width:${c.f1 * 100}%;--i:${i}"></i></div></td><td>${c.false_alarms_per_hour}</td><td>${h} of ${t}</td><td>${o ? (o.alert_rate * 100).toFixed(1) + "%" : "n/a"}</td></tr>`;
  }).join("")}</table></div>`;
}

// Route-to-view dispatch map linking URL hashes (#overview, #graph, etc.) to Views builders.
const V = {
  overview() { return Views.overview(); },
  alerts() { return Views.alerts(); },
  findings() { return Views.findings(); },
  incidents() { return Views.incidents(); },
  events() { return Views.events(); },
  graph() { return Views.graph(); },
  lab() { return Views.lab(); },
  remediation() { return Views.remediation(); },
  response() { return Views.remediation(); },
  architecture() { return Views.architecture(); },
  demo() { return Views.demo(); },
  portfolio() { return Views.portfolio(); },
  inventory() {
    const ev = esc(JSON.stringify(S.evidence, null, 2)).replace(/&quot;([^&]*?)&quot;:/g, '<span class="k">&quot;$1&quot;:</span>');
    return `<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px;border-bottom:1px solid var(--ln);padding-bottom:10px;flex-wrap:wrap">
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <a class="btn sm primary" href="#inventory">Posture &amp; Resources</a>
        <a class="btn sm" href="#cost" data-cost-tab="overview">Cost Intelligence</a>
        <a class="btn sm" href="#cost" data-cost-tab="reports">Optimization Reports</a>
      </div>
      <span class="mu" style="font-size:12px">Governance, Posture &amp; Cloud FinOps</span>
    </div>
    <section class="panel"><div class="ph"><span class="pt">Resources</span></div><div class="wrap"><table class="tbl"><tr><th>Resource</th><th>Description</th><th>State</th><th>Simulated attack</th></tr>${S.resources.map(r => `<tr><td>${esc(r.name)}</td><td class="mu">${esc(r.desc)}</td><td>${tg(r.ok ? r.good : r.badtxt, r.ok ? "ok" : "bad")}</td><td class="mu">${esc(r.attack)}</td></tr>`).join("")}</table></div></section>
    <section class="panel mt"><div class="ph"><span class="pt">Security rules</span></div><div class="wrap"><table class="tbl"><tr><th>Resource</th><th>Rule</th><th>Reference</th><th>Severity</th><th>Status</th></tr>${RU.map(u => { const ok = (S.resources.find(r => r.id == u.id) || { ok: u.ok }).ok; return `<tr><td>${esc(u.name)}</td><td>${esc(u.title)}</td><td class="mu">${esc(u.ref)}</td><td>${esc(u.sev)}</td><td>${tg(ok ? "Pass" : "Fail", ok ? "ok" : "bad")}</td></tr>`; }).join("")}</table></div></section>
    <section class="panel mt"><div class="ph"><span class="pt">Raw API responses</span><span class="mu">${S.mode == "Live AWS" ? "Live AWS" : "Local AWS emulator"}</span></div><div class="pb"><pre>${ev}</pre></div></section>`;
  },
  cost() { return Views.cost(); },
  threats() {
    const c = ML.card || {};
    const th = c.thresholds || {};
    const eth = c.ensemble_thresholds || {};
    const activeMode = c.detector_mode || "ensemble";
    return `<div class="cols2"><section class="panel"><div class="ph"><span class="pt">Controlled benchmark</span><span class="mu">synthetic data</span></div><div class="pb">${Views.slot("detectors", 240)}</div></section><section class="panel"><div class="ph"><span class="pt">F1 across random seeds</span><span class="mu">mean and standard deviation</span></div><div class="pb">${cSeeds()}</div></section></div>
    <section class="panel mt"><div class="ph"><span class="pt">Calibration on real logs</span><span class="mu">flaws.cloud, unlabelled</span></div><div class="pb">${Views.slot("calib", 200)}<p class="mu" style="margin-top:8px">Calibration percentiles target a ~1% alert rate on generated synthetic normal behaviour. The higher alert rate on unlabelled flaws.cloud logs (where ground-truth attack vs. benign labels are unavailable) shows the synthetic baseline does not transfer directly to arbitrary real AWS accounts.</p></div></section>
    <h2 class="sec">Alerts and explanations</h2>${S.findings.length ? S.findings.map(f => fcard(f, false)).join("") : '<div class="panel">' + none("No alerts yet. Simulate an attack on the Overview page.") + "</div>"}
    <div class="cols2 mt"><section class="panel"><div class="ph"><span class="pt">Model card</span><span class="mu">${esc(c.model_artifact || "baseline_v2.joblib")}</span></div><div class="pb">${c.features ? `<p><span class="mu">Active Detector Mode</span> <b>${esc(activeMode)}</b> <span class="mu">(OR Ensemble: Isolation Forest OR Z-score; configurable via DETECTOR_MODE)</span></p><p><span class="mu">Window</span> ${esc(c.window)} per identity (<code>error_ratio</code> gated at &ge;5 calls)</p><p><span class="mu">Ensemble rule</span> ${esc(c.ensemble_threshold_rule || "99.5th percentile per detector on synthetic validation benign windows (normalized threshold 1.0)")}</p>${Object.keys(eth).length ? `<div class="lb">OR Ensemble Thresholds (p99.5 validation)</div><p>Isolation Forest <span class="mono">${eth.isolation_forest}</span> &middot; Z-score <span class="mono">${eth.zscore}</span> &middot; Combined OR <span class="mono">1.0</span></p>` : ""}<div class="lb">Single-Detector Thresholds (p99 validation)</div>${Object.keys(th).map(k => `<p>${esc(NAMES[k] || k)} <span class="mu">${th[k]}</span></p>`).join("")}<div class="lb">Known Limitations &amp; Design Rationale</div><p class="mu" style="font-size:11.5px;line-height:1.5"><b>Why OR Ensemble instead of Isolation Forest alone:</b> Controlled synthetic benchmarks showed that standalone Isolation Forest underperforms the Z-score baseline on hard synthetic attacks (mixed business hours, previously seen IPs, slow-and-low bursts), while Z-score triggered well on call-rate/novelty outliers and IF captured multivariate tree splits. Combining both at p99.5 yields strong sensitivity with unified XAI (Tree-Path where IF fires, standardized log1p Z-score where Z fires). Single-window ML still misses full-mimicry attacks blended into an identity's baseline traffic; deterministic CIS rules and IAM capability graph analysis cover that gap.</p><div class="lb">Features (${c.features.length})</div>${c.features.map(x => `<span class="chip">${esc(x)}</span>`).join("")}` : none("Run scripts\\train_eval.py to create the model card.")}</div></section>
    <section class="panel"><div class="ph"><span class="pt">Review list</span><span class="mu">flaws.cloud, top windows (unlabelled)</span></div>${ML.top && ML.top.length ? `<div class="wrap"><table class="tbl"><tr><th>Identity</th><th>Window</th><th>Calls</th><th>Errors</th></tr>${ML.top.map(t => `<tr><td class="mono">${esc(String(t.principal).split("/").pop())}</td><td class="mono">${esc(String(t.win).slice(0, 16))}</td><td>${esc(t.call_count)}</td><td>${esc(t.error_ratio)}</td></tr>`).join("")}</table></div>` : none("Run train_eval.py with the flaws.cloud logs.")}</section></div>`;
  },
  xai() { return V.threats(); },
  response() {
    return `<p class="note">Nothing is fixed without approval. Approvals are tied to the exact resource version, and every fix can be rolled back.</p>${S.findings.length ? S.findings.map(f => fcard(f, true)).join("") : '<div class="panel">' + none("Nothing to review yet.") + "</div>"}`;
  },
  audit() { return Views.audit(); }
};

// Post-render hook: animates KPI counters, posture rings, marks seen items, and binds charts/events.
function post() {
  document.querySelectorAll("[data-count]").forEach(el => {
    const to = +el.dataset.count;
    const k = el.dataset.k;
    const dec = +(el.dataset.dec || 0);
    const suf = el.dataset.suf || "";
    const from = PREV[k] == null ? 0 : PREV[k];
    PREV[k] = to;
    if (from === to) return;
    const t0 = performance.now();
    (function f(t) {
      const p = Math.min(1, (t - t0) / 700);
      const e = 1 - Math.pow(1 - p, 3);
      el.textContent = (from + (to - from) * e).toFixed(dec) + suf;
      if (p < 1) requestAnimationFrame(f);
    })(t0);
  });
  document.querySelectorAll(".rc").forEach(c => {
    const to = +c.dataset.to;
    const d = +c.dataset.d;
    const from = PREV.ring == null ? 0 : PREV.ring;
    PREV.ring = to;
    c.style.strokeDasharray = `${d * from / 100} ${d}`;
    requestAnimationFrame(() => requestAnimationFrame(() => {
      c.style.strokeDasharray = `${d * to / 100} ${d}`;
    }));
  });
  S.events.forEach(e => SEEN.add(evk(e)));
  S.findings.forEach(f => FSEEN.add(f.id + f.status));
  Views.bind();
}

// Render the sidebar navigation and the active route view into #app.
function render(anim) {
  const r = route();
  const a = $("app");
  $("nav").innerHTML = NAV_GROUPS.map(g => `<div class="nav-group"><div class="nav-group-title">${g.label}</div>${g.items.map(k => {
    const p = PAGES.find(x => x[0] === k);
    if (!p) return "";
    return `<a class="nv nv-${p[0]}${p[0] == r ? " on" : ""}" data-page="${p[0]}" href="#${p[0]}" title="${p[1]}"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${IC[p[0]]}</svg><span class="nv-label">${p[1]}</span></a>`;
  }).join("")}</div>`).join("");
  $("title").textContent = TITLES[r] || (PAGES.find(p => p[0] == r) || [r, r])[1];
  a.innerHTML = V[r]();
  if (anim) {
    a.classList.remove("anim");
    void a.offsetWidth;
    a.classList.add("anim");
    clearTimeout(window._t);
    window._t = setTimeout(() => a.classList.remove("anim"), 1600);
  }
  post();
}
function setTheme(t){
  document.documentElement.dataset.theme=t;
  try{localStorage.cgTheme=t}catch(e){}
  const isLight=t==="light";
  const logoImg=$("logo-img");
  if(logoImg) logoImg.src=isLight?"/static/img/threatguard-emblem.png":"/static/img/threatguard-emblem-dark.png";
  const icon=$("theme-icon");
  const label=$("theme-label");
  if(label) label.textContent=isLight?"Dark mode":"Light mode";
  if(icon){
    if(isLight){
      icon.innerHTML='<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>';
    } else {
      icon.innerHTML='<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
    }
  }
}
const sideToggle=$("side-toggle");
if(sideToggle){
  sideToggle.onclick=()=>{
    const isCol=document.body.classList.toggle("collapsed-sidebar");
    try{localStorage.cgSideCollapsed=isCol?"1":"0"}catch(e){}
    const titleText = isCol ? "Expand sidebar" : "Collapse sidebar";
    sideToggle.title = titleText;
    sideToggle.setAttribute("aria-label", titleText);
    setTimeout(()=>{if(window.CG&&window.ctx)window.CG.update(window.ctx())},220);
  };
  try{
    if(localStorage.cgSideCollapsed==="1"){
      document.body.classList.add("collapsed-sidebar");
      sideToggle.title="Expand sidebar";
      sideToggle.setAttribute("aria-label", "Expand sidebar");
    }
  }catch(e){}
}
// Global handler for declarative remediation / simulation action buttons ([data-p]).
document.addEventListener("click", e => {
  const b = e.target.closest("[data-p]");
  if (b) {
    b.disabled = true;
    act(b.dataset.p);
  }
});

// Theme toggle button and hash-router navigation listener.
$("theme").onclick = () => setTheme(document.documentElement.dataset.theme == "light" ? "dark" : "light");
window.addEventListener("hashchange", () => {
  render(true);
  window.scrollTo(0, 0);
  if (route() == "audit") loadAudit();
});

// Restore saved color theme (or system preference) on initial load.
let T0 = "dark";
try {
  T0 = localStorage.cgTheme || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
} catch (e) {}
setTheme(T0);

const btnLoginModal = $("btn-login-modal");
if (btnLoginModal) btnLoginModal.onclick = () => window.openOperatorLoginModal && window.openOperatorLoginModal();
const btnLogout = $("btn-logout");
if (btnLogout) btnLogout.onclick = () => window.submitOperatorLogout && window.submitOperatorLogout();
const btnLoginSubmit = $("cg-login-submit");
if (btnLoginSubmit) btnLoginSubmit.onclick = () => window.submitOperatorLogin && window.submitOperatorLogin();
const btnLoginCancel = $("cg-login-cancel");
if (btnLoginCancel) btnLoginCancel.onclick = () => window.closeOperatorLoginModal && window.closeOperatorLoginModal();
const btnLoginX = $("cg-login-modal-x");
if (btnLoginX) btnLoginX.onclick = () => window.closeOperatorLoginModal && window.closeOperatorLoginModal();
const loginModalBackdrop = $("cg-login-modal");
if (loginModalBackdrop) {
  loginModalBackdrop.onclick = e => {
    if (e.target === loginModalBackdrop) window.closeOperatorLoginModal && window.closeOperatorLoginModal();
  };
  loginModalBackdrop.addEventListener("keydown", (e) => {
    if (e.key === "Tab") {
      const focusables = loginModalBackdrop.querySelectorAll('button:not([disabled]), input:not([disabled])');
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  });
}
const opInp = $("op-key-input");
if (opInp) {
  opInp.oninput = () => {
    opInp.style.borderColor = "var(--ln)";
    const err = $("op-login-err");
    if (err) { err.textContent = ""; err.style.display = "none"; }
  };
  opInp.onkeydown = (e) => {
    if (e.key === "Enter") { e.preventDefault(); window.submitOperatorLogin && window.submitOperatorLogin(); }
    if (e.key === "Escape") { e.preventDefault(); window.closeOperatorLoginModal && window.closeOperatorLoginModal(); }
  };
}
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    const lm = $("cg-login-modal");
    if (lm && lm.style.display !== "none") {
      window.closeOperatorLoginModal && window.closeOperatorLoginModal();
    }
  }
});
if (window.checkAuthSession) window.checkAuthSession();
setInterval(() => { if (window.checkAuthSession) window.checkAuthSession(); }, 30000);

// Initial SPA render, immediate state/static/audit fetch, and background polling timers.
render(true);
poll().then(() => render(true));
loadStatic();
loadAudit();
setInterval(poll, 1500);
setInterval(() => {
  if (route() == "audit") loadAudit();
}, 4000);

document.addEventListener("click", (e) => {
  const costLink = e.target.closest("[data-cost-tab]");
  if (costLink) {
    window.COST_TAB = costLink.getAttribute("data-cost-tab");
  }
  const zoomBtn = e.target.closest("#btn-reset-anomaly-zoom");
  if (zoomBtn && window.resetAnomalyZoom) {
    window.resetAnomalyZoom();
  }
});
