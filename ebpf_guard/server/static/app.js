const state = {
  status: null,
  alerts: [],
  events: [],
  incidents: [],
  policy: null,
  selectedAlertId: null,
  streamPaused: false,
  activeTab: "overview",
};

const $ = (id) => document.getElementById(id);

function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function toast(msg, kind = "info") {
  const box = $("toast-container");
  // El mismo aviso repetido suma en el que ya esta en pantalla.
  const same = [...box.children].find((x) => x.dataset.msg === msg);
  const times = same ? Number(same.dataset.times) + 1 : 1;
  if (same) same.remove();
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = times > 1 ? `${msg} (x${times})` : msg;
  el.dataset.msg = msg;
  el.dataset.times = times;
  box.appendChild(el);
  // Una rafaga de alertas no debe tapar la consola: solo se ven los ultimos avisos.
  while (box.children.length > 4) box.firstElementChild.remove();
  setTimeout(() => el.remove(), 3800);
}

const session = { token: sessionStorage.getItem("eg_token") || "", user: null };

function authHeaders() {
  return session.token ? { Authorization: `Bearer ${session.token}` } : {};
}

function showLogin(msg = "") {
  $("login-overlay").classList.remove("hidden");
  const err = $("login-error");
  err.textContent = msg;
  err.classList.toggle("hidden", !msg);
  $("login-token").focus();
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    ...opts,
    headers: { "Content-Type": "application/json", ...authHeaders(), ...(opts.headers || {}) },
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) {
    session.token = "";
    sessionStorage.removeItem("eg_token");
    showLogin("Sesion no valida o expirada");
  }
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

async function downloadFile(href, filename) {
  const res = await fetch(href, { headers: authHeaders() });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    toast(data.error || `HTTP ${res.status}`, "critical");
    return;
  }
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function downloadExport(format) {
  return downloadFile(`/api/export?format=${encodeURIComponent(format)}`, `ebpf-guard-alerts.${format}`);
}

function sevBadge(sev) {
  const s = (sev || "medium").toLowerCase();
  return `<span class="sev-badge sev-${esc(s)}">${esc(s)}</span>`;
}

function scopeBadge(item) {
  if (!item.container) return `<span class="tag">host</span>`;
  const rt = item.container_runtime || "container";
  const id = item.container_id ? `:${item.container_id}` : "";
  const k8s = item.k8s_pod ? ` (${item.k8s_namespace}/${item.k8s_pod})` : "";
  return `<span class="tag tag-ok">${esc(rt + id + k8s)}</span>`;
}

function shortTime(ts) {
  if (!ts) return "";
  const idx = ts.indexOf("T");
  return idx >= 0 ? ts.slice(idx + 1, idx + 9) : ts;
}

/* --- Navigation --- */
function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tab);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tab}`);
  });
  if (tab === "topology") loadTopologyAndIncidents();
  if (tab === "rules") loadPolicyAndBaselines();
  if (tab === "intel") loadMitreFimIntel();
  if (tab === "system") {
    loadDoctor();
    loadAudit();
  }
  if (tab === "lab") loadScenarios();
}

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});
document.querySelectorAll("[data-goto]").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.goto));
});

/* --- Status & Overview --- */
function renderStatus(st) {
  state.status = st;
  const stats = st.stats || {};
  $("kpi-events").textContent = stats.total_events ?? 0;
  $("kpi-alerts").textContent = stats.total_alerts ?? 0;
  $("kpi-open").textContent = stats.open_alerts ?? 0;
  $("kpi-incidents").textContent = stats.incidents_count ?? 0;
  $("kpi-contained").textContent = stats.contained_count ?? 0;
  $("nav-open-alerts").textContent = stats.open_alerts ?? 0;
  $("nav-open-incidents").textContent = stats.open_incidents ?? 0;
  $("kpi-baselines-sub").textContent = `${stats.baselines_count ?? 0} perfiles baseline`;

  const sensors = Object.entries(stats.by_sensor || {})
    .map(([k, v]) => `${k}: ${v}`)
    .join(" | ");
  $("kpi-sensors-sub").textContent = sensors || "sin eventos aun";

  $("sidebar-backend-info").textContent = `Sensor: ${st.backend} | Modo: ${st.mode}`;
  if (["auto", "ebpf", "procmon", "simulator"].includes(st.backend)) {
    $("ctrl-backend").value = st.backend;
  }
  $("ctrl-mode").value = st.mode || "observe";
  $("ctrl-include-host").checked = !!st.include_host;
  $("ctrl-any-shell").checked = !!st.any_shell;
  $("ctrl-autocontain").checked = !!st.auto_contain_critical;

  const warn = $("backend-warning");
  if (st.backend_error) {
    warn.textContent = st.backend_error;
    warn.classList.remove("hidden");
  } else {
    warn.classList.add("hidden");
  }

  const autoBtn = $("btn-toggle-autosim");
  if (autoBtn) {
    autoBtn.textContent = st.simulator_auto ? "Detener Simulador Continuo" : "Activar Simulador Continuo";
  }

  const fimBtn = $("btn-fim-toggle");
  if (fimBtn) {
    fimBtn.textContent = st.fim_running ? "Detener FIM" : "Activar FIM";
  }

  renderCharts(stats);
}

function renderCharts(stats) {
  const tl = stats.timeline || [];
  const maxTl = Math.max(1, ...tl.map((x) => x.count));
  $("chart-timeline").innerHTML = tl.length
    ? tl
        .map(
          (x) => `<div class="t-bar-wrap" title="${esc(x.bucket)}: ${x.count} alertas">
            <div class="t-bar" style="height:${Math.max(8, Math.round((x.count / maxTl) * 115))}px"></div>
            <div class="t-label">${esc(x.bucket.slice(11))}</div>
          </div>`
        )
        .join("")
    : `<div class="empty-state" style="width:100%">Sin alertas en el timeline</div>`;

  const bySev = stats.by_severity || {};
  $("chart-severity").innerHTML = ["critical", "high", "medium", "low"]
    .map(
      (s) => `<div class="sev-pill-stat">
        ${sevBadge(s)}
        <strong>${bySev[s] || 0}</strong>
      </div>`
    )
    .join("");

  const rules = stats.by_rule || [];
  const maxR = Math.max(1, ...rules.map((r) => r.count));
  $("chart-rules").innerHTML = rules
    .map(
      (r) => `<div class="rule-bar-row">
        <span class="mono">${esc(r.rule)}</span>
        <div class="rule-bar-track"><div class="rule-bar-fill" style="width:${Math.round((r.count / maxR) * 100)}%"></div></div>
        <span class="mono">${r.count}</span>
      </div>`
    )
    .join("");
}

/* --- Topology & Correlated Incidents --- */
async function loadTopologyAndIncidents() {
  try {
    const [topo, incRes] = await Promise.all([api("/api/topology"), api("/api/incidents")]);
    state.incidents = incRes.items || [];
    renderTopology(topo);
    renderIncidents();
  } catch (err) {
    toast(err.message, "critical");
  }
}

function renderTopology(topo) {
  const svg = $("topology-svg");
  const nodes = topo.nodes || [];
  const edges = topo.edges || [];
  const sum = topo.summary || {};
  $("topology-summary").textContent =
    `${sum.scopes || 0} ámbitos | ${sum.processes || 0} procesos | ${sum.network_endpoints || 0} destinos red | ${sum.files || 0} archivos | ${sum.threat_edges || 0} rutas de amenaza`;

  if (!nodes.length) {
    svg.innerHTML = `<text x="560" y="200" text-anchor="middle" fill="#8b9bb4" font-size="14">Sin nodos aún. Lanza una demo de ataque o activa ProcMon.</text>`;
    return;
  }

  const layers = { scope: [], process: [], endpoint: [] };
  nodes.forEach((n) => {
    if (n.kind === "scope") layers.scope.push(n);
    else if (n.kind === "process") layers.process.push(n);
    else layers.endpoint.push(n);
  });

  const pos = {};
  const placeColumn = (arr, x) => {
    const step = 380 / Math.max(1, arr.length + 1);
    arr.forEach((n, idx) => {
      pos[n.id] = { x, y: Math.round(step * (idx + 1)) + 15 };
    });
  };
  placeColumn(layers.scope, 140);
  placeColumn(layers.process, 540);
  placeColumn(layers.endpoint, 930);

  const sevColor = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#38bdf8", none: "#233049" };
  const kindFill = { scope: "#0f2942", process: "#131c2e", network: "#2a1728", file: "#1a2820" };

  const edgeSvg = edges
    .map((e) => {
      const a = pos[e.source];
      const b = pos[e.target];
      if (!a || !b) return "";
      const stroke = e.threat ? "#ef4444" : "#334155";
      const dash = e.threat ? "stroke-dasharray='6 4'" : "";
      return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${stroke}" stroke-width="${e.threat ? 2.4 : 1.2}" ${dash} opacity="0.85" />`;
    })
    .join("");

  const nodeSvg = nodes
    .map((n) => {
      const p = pos[n.id];
      const border = sevColor[n.severity] || "#38bdf8";
      const fill = kindFill[n.kind] || "#131c2e";
      const label = n.label.length > 26 ? `${n.label.slice(0, 24)}..` : n.label;
      return `<g class="topo-node" data-nid="${esc(n.id)}">
        <rect x="${p.x - 95}" y="${p.y - 16}" width="190" height="32" rx="8" fill="${fill}" stroke="${border}" stroke-width="${n.alerts > 0 ? 2.2 : 1.2}"></rect>
        <text x="${p.x}" y="${p.y + 4}" text-anchor="middle">${esc(label)}${n.alerts > 0 ? ` [${n.alerts}]` : ""}</text>
      </g>`;
    })
    .join("");

  svg.innerHTML = edgeSvg + nodeSvg;

  svg.querySelectorAll(".topo-node").forEach((g) => {
    g.addEventListener("click", () => {
      const n = nodes.find((x) => x.id === g.dataset.nid);
      if (!n) return;
      const bar = $("topology-selected-bar");
      bar.classList.remove("hidden");
      bar.innerHTML = `
        <div class="mono"><strong>${esc(n.kind.toUpperCase())}:</strong> ${esc(n.label)} | alertas=${esc(n.alerts)} | sev=${esc(n.severity)}</div>
        <div class="action-bar">
          ${n.alert_id ? `<button class="btn btn-sm btn-accent" id="topo-inspect-btn">Inspeccionar Alerta</button>` : ""}
          ${n.alert_id ? `<button class="btn btn-sm btn-danger" id="topo-kill-btn">Kill Proceso</button>` : ""}
        </div>
      `;
      if (n.alert_id) {
        $("topo-inspect-btn").addEventListener("click", () => {
          state.selectedAlertId = n.alert_id;
          switchTab("alerts");
          renderAlerts();
          renderInspector();
        });
        $("topo-kill-btn").addEventListener("click", async () => {
          const updated = await api(`/api/alerts/${encodeURIComponent(n.alert_id)}/action`, {
            method: "POST",
            body: JSON.stringify({ action: "kill" }),
          });
          upsertAlertLocal(updated);
          toast(`Kill -> ${updated.action}`, "ok");
          loadTopologyAndIncidents();
        });
      }
    });
  });
}

function renderIncidents() {
  const box = $("incidents-list");
  if (!state.incidents.length) {
    box.innerHTML = `<div class="empty-state">Sin cadenas multi-etapa correlacionadas aún. Ejecuta "Lanzar Demo Ataque".</div>`;
    return;
  }
  box.innerHTML = state.incidents
    .map(
      (inc) => `<div class="incident-card ${inc.severity === "critical" ? "critical" : ""}">
        <div class="card-header">
          <div>
            ${sevBadge(inc.severity)}
            <span class="tag mono">Score ${esc(inc.score)}/100</span>
            <span class="tag">${esc(inc.alert_count)} alertas</span>
            <span class="tag">${esc(inc.status)}</span>
          </div>
          <div style="display:flex;gap:8px;align-items:center">
            <a class="btn btn-sm" href="/api/incidents/${encodeURIComponent(inc.incident_id)}/report" target="_blank">Descargar Reporte .md</a>
            ${inc.status !== "resolved" ? `<button class="btn btn-ok btn-sm" data-inc-resolve="${esc(inc.incident_id)}">Resolver</button>` : ""}
          </div>
        </div>
        <strong>${esc(inc.title)}</strong>
        <div class="mono muted">Etapas: ${(inc.stages || []).map((s) => esc(s)).join(" -> ")}</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap">${(inc.mitre || []).map((m) => `<span class="tag">${esc(m)}</span>`).join("")}</div>
      </div>`
    )
    .join("");

  box.querySelectorAll("[data-inc-resolve]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api(`/api/incidents/${encodeURIComponent(btn.dataset.incResolve)}/status`, {
        method: "POST",
        body: JSON.stringify({ status: "resolved" }),
      });
      toast("Incidente resuelto", "ok");
      loadTopologyAndIncidents();
    });
  });
}

/* --- Alerts & Forensic Inspector --- */
const targetOf = (a) => (a.dst_host ? `${a.dst_host} (${a.exec})` : a.exec);
const countBadge = (a) => (a.count > 1 ? ` <span class="count-badge" title="Desde ${esc(a.first_seen || "")}">${esc(a.count)} veces</span>` : "");

function explainBox(a) {
  const x = a.explain;
  if (!x) return "";
  const repeated = a.count > 1 ? ` Ocurrió <strong>${esc(a.count)} veces</strong> desde ${esc((a.first_seen || "").replace("T", " "))}.` : "";
  return `<div class="explain-box explain-${esc(a.severity)}">
      <div class="explain-level">${esc(x.level)}</div>
      <div><strong>Qué pasó:</strong> ${esc(x.what)}${repeated}</div>
      <div><strong>Por qué importa:</strong> ${esc(x.why)}</div>
      <div><strong>Qué hacer:</strong> ${esc(x.todo)}</div>
      <div class="muted">${esc(x.done)}</div>
    </div>`;
}

const NORMAL_OPTIONS = {
  "exact|24": "Solo este caso, durante 24 horas",
  "exact|0": "Solo este caso, para siempre",
  "program|0": "Este programa, en este tipo de aviso",
  "always|0": "Este programa, en casi todos los avisos",
};

async function markNormal(alertId, option) {
  const [scope, hours] = option.split("|");
  const res = await api(`/api/alerts/${encodeURIComponent(alertId)}/allowlist`, {
    method: "POST",
    body: JSON.stringify({ scope, hours: Number(hours) }),
  });
  toast(res.similar > 1 ? `Anotado como normal (${res.similar} avisos)` : "Anotado como normal", "ok");
  await refreshAlerts();
  loadReadiness();
}

/* --- Asistente para activar el bloqueo --- */
async function loadReadiness() {
  const box = $("readiness-box");
  let r;
  try {
    r = await api("/api/readiness");
  } catch (err) {
    $("readiness-card").classList.add("hidden");
    return;
  }
  $("readiness-card").classList.remove("hidden");
  const where = r.enforce_scope === "all" ? "en todo el equipo" : "dentro de los contenedores (en tu equipo solo avisa, salvo excepciones)";
  if (r.mode === "enforce") {
    box.innerHTML = `<p><strong>El bloqueo está activado</strong> ${where}.</p>
      <button class="btn btn-sm" id="ready-dryrun">Volver al simulacro</button>`;
  } else if (r.mode !== "dryrun") {
    box.innerHTML = `<p>Ahora mismo ebpf-guard solo avisa. Antes de bloquear, haz un simulacro de unos días: no cierra nada y anota lo que habría cerrado.</p>
      <button class="btn btn-accent btn-sm" id="ready-dryrun">Empezar simulacro</button>`;
  } else {
    const short = r.days < r.min_days;
    box.innerHTML = `
      <p>Llevas <strong>${esc(r.days)}</strong> de ${esc(r.min_days)} días de simulacro.
      ${r.pending.length ? `Habría actuado sobre esto. <strong>¿Lo reconoces?</strong>` : `No queda nada por revisar.`}</p>
      ${r.pending
        .map(
          (p) => `<div class="rule-item ready-item">
            <div><strong>${esc(p.explain.what)}</strong>${countBadge(p)}
              <div class="muted mono">${esc(p.parent || "-")} -> ${esc(targetOf(p))}</div>
              <div class="muted">${esc(p.explain.done)}</div></div>
            <div class="ready-actions">
              <button class="btn btn-ok btn-sm" data-ready-ok="${esc(p.alert_id)}">Es mío, no lo cierres</button>
              <button class="btn btn-danger btn-sm" data-ready-no="${esc(p.alert_id)}">No es mío, ciérralo si vuelve</button>
            </div></div>`
        )
        .join("")}
      ${!r.pending.length && short ? `<label class="ready-short"><input type="checkbox" id="ready-short" /> Entiendo que han pasado pocos días y puede cerrar algo mío</label>` : ""}
      <button class="btn btn-accent btn-sm" id="ready-activate" ${r.pending.length || short ? "disabled" : ""}>Activar el bloqueo ${where.startsWith("en todo") ? "en todo el equipo" : "en contenedores"}</button>`;
  }
  const on = (id, event, fn) => {
    const el = box.querySelector(`#${id}`);
    if (el) el.addEventListener(event, () => Promise.resolve(fn(el)).catch((err) => toast(err.message, "critical")));
  };
  on("ready-dryrun", "click", async () => {
    renderStatus((await api("/api/settings", { method: "PATCH", body: JSON.stringify({ mode: "dryrun" }) })).status);
    loadReadiness();
  });
  on("ready-short", "change", (el) => {
    box.querySelector("#ready-activate").disabled = !el.checked;
  });
  on("ready-activate", "click", async () => {
    const accept = box.querySelector("#ready-short");
    await api("/api/enforce/activate", { method: "POST", body: JSON.stringify({ accept_short: !!(accept && accept.checked) }) });
    toast("Bloqueo activado", "ok");
    renderStatus(await api("/api/status"));
    loadReadiness();
  });
  box.querySelectorAll("[data-ready-ok]").forEach((b) =>
    b.addEventListener("click", () => markNormal(b.dataset.readyOk, "exact|0").catch((err) => toast(err.message, "critical")))
  );
  box.querySelectorAll("[data-ready-no]").forEach((b) =>
    b.addEventListener("click", async () => {
      try {
        await api(`/api/alerts/${encodeURIComponent(b.dataset.readyNo)}/status`, {
          method: "POST",
          body: JSON.stringify({ status: "acknowledged", similar: true }),
        });
        await refreshAlerts();
        loadReadiness();
      } catch (err) {
        toast(err.message, "critical");
      }
    })
  );
}

function renderAlerts() {
  const recentBody = $("overview-recent-body");
  recentBody.innerHTML = state.alerts.slice(0, 7)
    .map(
      (a) => `<tr data-alert-id="${esc(a.alert_id)}">
        <td class="mono">${esc(shortTime(a.ts))}</td>
        <td>${sevBadge(a.severity)}</td>
        <td class="mono">${esc(a.rule)}</td>
        <td class="mono">${esc(a.parent || "-")} -> ${esc(targetOf(a))}${countBadge(a)}</td>
        <td>${scopeBadge(a)}</td>
        <td><span class="tag">${esc(a.action)}</span></td>
        <td><button class="btn btn-sm">Inspeccionar</button></td>
      </tr>`
    )
    .join("") || `<tr><td colspan="7" class="empty-state">Sin alertas registradas. Usa "Lanzar Demo Ataque".</td></tr>`;

  const tbody = $("alerts-table-body");
  tbody.innerHTML = state.alerts
    .map(
      (a) => `<tr data-alert-id="${esc(a.alert_id)}" class="${a.alert_id === state.selectedAlertId ? "selected" : ""}">
        <td class="mono">${esc(shortTime(a.ts))}</td>
        <td>${sevBadge(a.severity)}</td>
        <td class="mono">${esc(a.rule)}</td>
        <td class="mono">${esc(a.parent || "-")} -> ${esc(targetOf(a))}${countBadge(a)}</td>
        <td>${scopeBadge(a)}</td>
        <td><span class="tag">${esc(a.action)}</span></td>
        <td><span class="tag">${esc(a.status)}</span></td>
      </tr>`
    )
    .join("") || `<tr><td colspan="7" class="empty-state">Sin alertas con los filtros actuales.</td></tr>`;

  document.querySelectorAll("tr[data-alert-id]").forEach((tr) => {
    tr.addEventListener("click", () => {
      state.selectedAlertId = tr.dataset.alertId;
      if (state.activeTab !== "alerts") switchTab("alerts");
      renderAlerts();
      renderInspector();
    });
  });

  if (state.selectedAlertId) {
    renderInspector();
  }
}

function renderInspector() {
  const box = $("alert-inspector");
  const a = state.alerts.find((x) => x.alert_id === state.selectedAlertId);
  if (!a) {
    box.innerHTML = `<div class="empty-state">Selecciona una alerta para inspeccionarla.</div>`;
    return;
  }

  const ancestry = (a.ancestry || [])
    .map((n) => `<span class="ancestry-node">${esc(n.comm)}(${esc(n.pid)})</span>`)
    .join(`<span class="ancestry-arrow">-&gt;</span>`);

  const mitre = (a.mitre || []).map((m) => `<span class="tag">${esc(m)}</span>`).join(" ");
  const triage = a.triage;
  const forensics = a.forensics;

  box.innerHTML = `
    <div class="card-header">
      <div>
        ${sevBadge(a.severity)}
        <span class="tag mono">Score ${esc(a.score)}/100</span>
        ${a.simulated ? `<span class="tag">SIMULADO</span>` : ""}
      </div>
      <span class="mono muted">#${esc(a.alert_id)}</span>
    </div>
    <h3 style="margin:0">${esc(a.title || a.rule)}</h3>
    ${explainBox(a)}
    <div class="normal-row">
      <select id="normal-option" aria-label="Qué ignorar">
        ${Object.entries(NORMAL_OPTIONS).map(([v, t]) => `<option value="${v}">${t}</option>`).join("")}
      </select>
      <button class="btn btn-ok btn-sm" id="btn-allowlist-alert">Esto es normal</button>
    </div>
    <p class="muted" style="margin:0">${esc(a.description || "")}</p>
    <div style="display:flex;gap:6px;flex-wrap:wrap">${mitre} ${scopeBadge(a)}</div>

    <div class="ancestry-chain">${ancestry || `<span class="mono">${esc(a.parent)} -> ${esc(a.exec)}</span>`}</div>

    <div class="mono" style="font-size:12px;line-height:1.6">
      <div><strong>Ejecutable / Objetivo:</strong> ${esc(a.exec)}</div>
      ${a.args ? `<div><strong>Args:</strong> ${esc(a.args)}</div>` : ""}
      ${a.dst_ip ? `<div><strong>Destino TCP:</strong> ${esc(a.dst_ip)}:${esc(a.dst_port)}${a.dst_host ? ` | <strong>Nombre:</strong> ${esc((a.dst_hosts || [a.dst_host]).join(", "))}` : ""}</div>` : ""}
      <div><strong>PID / PPID / UID:</strong> ${esc(a.pid)} / ${esc(a.ppid)} / ${esc(a.uid)}</div>
      <div><strong>Acción:</strong> ${esc(a.action)} | <strong>Estado:</strong> ${esc(a.status)}</div>
    </div>

    <div class="forensics-box">
      <div class="card-header">
        <strong>Evidencia Forense (/proc)</strong>
        <button class="btn btn-sm" id="btn-capture-forensics">Capturar Ahora</button>
      </div>
      ${
        forensics
          ? `<div class="mono" style="font-size:11.5px;line-height:1.5">
               <div><strong>Capturado:</strong> ${esc(forensics.captured_at)} | <strong>Vivo:</strong> ${forensics.process_alive ? "sí" : "no"}</div>
               ${forensics.exe_sha256 ? `<div><strong>SHA-256:</strong> ${esc(forensics.exe_sha256.slice(0, 32))}...</div>` : ""}
               ${forensics.cwd ? `<div><strong>CWD:</strong> ${esc(forensics.cwd)}</div>` : ""}
               ${(forensics.env_keys || []).length ? `<div><strong>Env keys:</strong> ${esc(forensics.env_keys.slice(0, 8).join(", "))}</div>` : ""}
               ${forensics.note ? `<div class="muted">${esc(forensics.note)}</div>` : ""}
             </div>`
          : `<div class="muted">Sin captura forense adjunta. Pulsa "Capturar Ahora".</div>`
      }
    </div>

    <div class="triage-box">
      <div class="card-header">
        <strong>Triaje SOC / IA</strong>
        <button class="btn btn-sm" id="btn-retriage">Re-analizar</button>
      </div>
      ${
        triage
          ? `<div><span class="tag">${esc(triage.provider || "ia")}</span> ${sevBadge(triage.severity || a.severity)}</div>
             <div>${esc(triage.explanation || triage.error || "")}</div>
             <div class="muted"><strong>Recomendación:</strong> ${esc(triage.recommendation || "")}</div>`
          : `<div class="muted">Analizando alerta en cola...</div>`
      }
    </div>

    <div class="action-bar">
      <button class="btn btn-danger btn-sm" data-act="kill">Kill (SIGKILL)</button>
      <button class="btn btn-danger btn-sm" data-act="kill_tree">Kill Árbol</button>
      <button class="btn btn-warn btn-sm" data-act="pause">Pausar (SIGSTOP)</button>
      <button class="btn btn-sm" data-act="resume">Reanudar</button>
      <button class="btn btn-warn btn-sm" data-act="isolate">Aislar red</button>
      <button class="btn btn-sm" data-act="unisolate">Quitar aislamiento</button>
      <button class="btn btn-sm" id="btn-resolve-alert">Resolver</button>
    </div>
  `;

  box.querySelectorAll("[data-act]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const updated = await api(`/api/alerts/${encodeURIComponent(a.alert_id)}/action`, {
          method: "POST",
          body: JSON.stringify({ action: btn.dataset.act }),
        });
        upsertAlertLocal(updated);
        toast(`Acción ${btn.dataset.act} -> ${updated.action}`, "ok");
      } catch (err) {
        toast(err.message, "critical");
      }
    });
  });

  $("btn-capture-forensics").addEventListener("click", async () => {
    const updated = await api(`/api/alerts/${encodeURIComponent(a.alert_id)}/forensics`, { method: "POST", body: "{}" });
    upsertAlertLocal(updated);
    toast("Evidencia forense capturada", "ok");
  });

  $("btn-allowlist-alert").addEventListener("click", async () => {
    try {
      await markNormal(a.alert_id, $("normal-option").value);
    } catch (err) {
      toast(err.message, "critical");
    }
  });

  $("btn-resolve-alert").addEventListener("click", async () => {
    const updated = await api(`/api/alerts/${encodeURIComponent(a.alert_id)}/status`, {
      method: "POST",
      body: JSON.stringify({ status: "resolved" }),
    });
    upsertAlertLocal(updated);
    toast("Alerta marcada como resuelta", "ok");
  });

  $("btn-retriage").addEventListener("click", async () => {
    const updated = await api(`/api/alerts/${encodeURIComponent(a.alert_id)}/triage`, { method: "POST", body: "{}" });
    upsertAlertLocal(updated);
    toast("Triaje actualizado", "ok");
  });
}

const groupKey = (a) =>
  [a.rule, a.parent, a.comm, a.exec, a.container_id, a.action, a.status, !!a.simulated, a.agent, a.tenant].join("\u0001");

function upsertAlertLocal(alert) {
  // Las respuestas de una accion no traen explicacion ni recuento: se conservan los que ya habia.
  const old = state.alerts.find((x) => x.alert_id === alert.alert_id);
  if (old) alert = { explain: old.explain, count: old.count, first_seen: old.first_seen, ...alert };
  else if ($("flt-alert-group").checked) {
    const same = state.alerts.findIndex((x) => groupKey(x) === groupKey(alert));
    if (same >= 0) {
      const g = state.alerts[same];
      state.alerts.splice(same, 1);
      alert = { ...alert, count: (g.count || 1) + 1, first_seen: g.first_seen || g.ts };
      if (state.selectedAlertId === g.alert_id) state.selectedAlertId = alert.alert_id;
    }
  }
  const idx = state.alerts.findIndex((x) => x.alert_id === alert.alert_id);
  if (idx >= 0) state.alerts[idx] = alert;
  else state.alerts.unshift(alert);
  if (state.alerts.length > 250) state.alerts.length = 250;
  renderAlerts();
}

/* --- Events --- */
function renderEvents() {
  const tbody = $("events-table-body");
  tbody.innerHTML = state.events
    .map(
      (e) => `<tr>
        <td class="mono">${esc(shortTime(e.ts))}</td>
        <td><span class="tag">${esc(e.source)}</span></td>
        <td><span class="tag">${esc(e.sensor)}</span></td>
        <td class="mono">${esc(e.pid)} / ${esc(e.ppid)}</td>
        <td class="mono">${esc(e.pcomm || "-")} -> ${esc(e.comm)}</td>
        <td class="mono">${esc(e.args || e.fname)}</td>
        <td>${scopeBadge(e)}</td>
      </tr>`
    )
    .join("") || `<tr><td colspan="7" class="empty-state">Sin eventos capturados aún.</td></tr>`;
}

/* --- Rules, Builder & Baseline --- */
async function loadPolicyAndBaselines() {
  try {
    const [polRes, baseRes] = await Promise.all([api("/api/policy"), api("/api/baselines")]);
    state.policy = polRes.policy;
    $("policy-yaml-editor").value = polRes.yaml;
    renderRules(polRes.policy);
    renderAllowlist(polRes.policy.allowlist || []);
    renderBaselines(baseRes.items || []);
    syncIntegrationForm(polRes.policy.settings || {});
  } catch (err) {
    toast(err.message, "critical");
  }
}

function renderRules(policy) {
  const box = $("rules-list");
  box.innerHTML = (policy.rules || [])
    .map(
      (r) => `<div class="rule-item">
        <div class="rule-item-top">
          <div>
            <strong>${esc(r.title || r.id)}</strong> ${r.custom ? `<span class="tag tag-ok">Custom</span>` : ""}
            <div class="mono muted">${esc(r.id)} (${esc(r.sensor)})</div>
          </div>
          <div style="display:flex;gap:6px;align-items:center">
            ${r.custom ? `<button class="btn btn-danger btn-sm" data-rule-del="${esc(r.id)}">Borrar</button>` : ""}
            <label class="toggle-pill">
              <input type="checkbox" data-rule-toggle="${esc(r.id)}" ${r.enabled ? "checked" : ""} />
              <span>${r.enabled ? "Activa" : "Inactiva"}</span>
            </label>
          </div>
        </div>
        <div class="muted">${esc(r.description || "")}</div>
        <div class="rule-item-controls">
          ${sevBadge(r.severity)}
          <span class="tag mono">Score ${esc(r.score)}</span>
          ${(r.mitre || []).map((m) => `<span class="tag">${esc(m)}</span>`).join("")}
          <select data-rule-action="${esc(r.id)}">
            ${["observe", "pause", "kill", "kill_tree", "isolate"]
              .map((act) => `<option value="${act}" ${r.action === act ? "selected" : ""}>Acción: ${act}</option>`)
              .join("")}
          </select>
        </div>
      </div>`
    )
    .join("");

  box.querySelectorAll("[data-rule-toggle]").forEach((cb) => {
    cb.addEventListener("change", async () => {
      await api(`/api/rules/${encodeURIComponent(cb.dataset.ruleToggle)}`, {
        method: "POST",
        body: JSON.stringify({ enabled: cb.checked }),
      });
      toast("Regla actualizada", "ok");
      loadPolicyAndBaselines();
    });
  });

  box.querySelectorAll("[data-rule-action]").forEach((sel) => {
    sel.addEventListener("change", async () => {
      await api(`/api/rules/${encodeURIComponent(sel.dataset.ruleAction)}`, {
        method: "POST",
        body: JSON.stringify({ action: sel.value }),
      });
      toast("Acción de regla actualizada", "ok");
    });
  });

  box.querySelectorAll("[data-rule-del]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api(`/api/rules/${encodeURIComponent(btn.dataset.ruleDel)}`, { method: "DELETE" });
      toast("Regla personalizada eliminada", "ok");
      loadPolicyAndBaselines();
    });
  });
}

function renderAllowlist(items) {
  const box = $("allowlist-box");
  if (!items.length) {
    box.innerHTML = `<div class="empty-state">No hay excepciones en allowlist.</div>`;
    return;
  }
  box.innerHTML = items
    .map(
      (x) => `<div class="rule-item" style="margin-bottom:8px">
        <div class="rule-item-top">
          <div class="mono"><strong>${esc(x.rule)}</strong> | parent=${esc(x.parent || "*")} | exec=${esc(x.exec || "*")}${x.program ? ` | programa=${esc(x.program)}` : ""}</div>
          <button class="btn btn-danger btn-sm" data-del-allow="${esc(x.id)}">Eliminar</button>
        </div>
        <div class="muted">${esc(x.note || "")} (${esc(x.created_at || "")})${x.expires_at ? ` | caduca ${esc(x.expires_at.replace("T", " "))}` : ""}</div>
      </div>`
    )
    .join("");
  box.querySelectorAll("[data-del-allow]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api(`/api/allowlist/${encodeURIComponent(btn.dataset.delAllow)}`, { method: "DELETE" });
      toast("Excepción eliminada", "ok");
      loadPolicyAndBaselines();
    });
  });
}

function renderBaselines(items) {
  const tbody = $("baselines-table-body");
  tbody.innerHTML = items
    .map(
      (b) => `<tr>
        <td class="mono">${esc(b.scope_key)}</td>
        <td class="mono">${esc(b.sample_count)}</td>
        <td class="mono">${esc((b.executables || []).join(", "))}</td>
        <td class="mono">${esc((b.outbound || []).join(", "))}</td>
        <td class="mono">${esc((b.paths || []).join(", "))}</td>
      </tr>`
    )
    .join("") || `<tr><td colspan="5" class="empty-state">Sin perfiles aún. Usa modo Aprendizaje o la Demo Guiada del Laboratorio.</td></tr>`;
}

/* --- MITRE, FIM & Threat Intel --- */
async function loadMitreFimIntel() {
  try {
    const [mitre, fim, intel] = await Promise.all([api("/api/mitre"), api("/api/fim"), api("/api/intel")]);
    renderMitre(mitre.tactics || []);
    renderFim(fim);
    renderIntel(intel);
  } catch (err) {
    toast(err.message, "critical");
  }
}

function renderMitre(tactics) {
  $("mitre-matrix").innerHTML = tactics
    .map(
      (t) => `<div class="mitre-col">
        <h4>${esc(t.tactic)}</h4>
        ${(t.techniques || [])
          .map(
            (tech) => `<div class="mitre-tech ${tech.hits > 0 ? "hit" : tech.covered ? "covered" : ""}">
              <div style="display:flex;justify-content:space-between">
                <strong class="mono">${esc(tech.id)}</strong>
                <span class="mono">${tech.hits > 0 ? `${tech.hits} hits` : tech.covered ? "cubierta" : "-"}</span>
              </div>
              <div class="muted">${esc(tech.name)}</div>
            </div>`
          )
          .join("")}
      </div>`
    )
    .join("");
}

function renderFim(fim) {
  $("fim-status-line").textContent = `Estado FIM: ${fim.running ? "ACTIVO" : "Detenido"} | Rutas vigiladas: ${(fim.watched_paths || []).join(", ")}`;
  $("btn-fim-toggle").textContent = fim.running ? "Detener FIM" : "Activar FIM";
  const files = Object.entries(fim.baselined_files || {});
  $("fim-table-body").innerHTML = files.length
    ? files
        .map(
          ([path, meta]) => `<tr>
            <td class="mono">${esc(path)}</td>
            <td class="mono">${esc(meta.sha256)}...</td>
            <td class="mono">${esc(meta.mode)}</td>
            <td class="mono">${esc(meta.size)} B</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="4" class="empty-state">Activa FIM o pulsa "Probar Tampering (Lab)" para generar baseline SHA-256.</td></tr>`;
}

function renderIntel(intel) {
  const pats = intel.default_patterns || [];
  const customIps = (intel.config && intel.config.bad_ips) || [];
  const ipsHtml = [
    ...Object.entries(intel.default_ips || {}).map(([ip, note]) => ({ ip, note })),
    ...customIps.map((x) => (typeof x === "string" ? { ip: x, note: "IOC" } : x)),
  ]
    .map((x) => `<span class="tag sev-critical">${esc(x.ip)} (${esc(x.note || "IOC")})</span>`)
    .join(" ");

  $("intel-patterns-box").innerHTML = `
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px">${ipsHtml}</div>
    ${pats
      .map(
        (p) => `<div class="rule-item">
          <div class="rule-item-top">
            <strong class="mono">${esc(p.id)}</strong>
            ${sevBadge(p.severity)}
          </div>
          <div class="muted">${esc(p.reason)}</div>
        </div>`
      )
      .join("")}
  `;
}

/* --- Lab / Scenarios --- */
async function loadScenarios() {
  const data = await api("/api/scenarios");
  const grid = $("scenarios-grid");
  grid.innerHTML = (data.items || [])
    .map(
      (s) => `<div class="scenario-card">
        <div>
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
            ${sevBadge(s.severity)}
            <span class="tag mono">${esc(s.steps_count)} pasos</span>
          </div>
          <h4>${esc(s.name)}</h4>
          <p>${esc(s.description)}</p>
        </div>
        <button class="btn btn-accent btn-sm" data-run-scenario="${esc(s.id)}">Ejecutar Escenario</button>
      </div>`
    )
    .join("");

  grid.querySelectorAll("[data-run-scenario]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await api("/api/simulate", {
          method: "POST",
          body: JSON.stringify({ scenario: btn.dataset.runScenario }),
        });
        toast(`Escenario '${res.scenario}' ejecutado (${res.events_emitted} eventos)`, "ok");
        refreshAll();
      } catch (err) {
        toast(err.message, "critical");
      }
    });
  });
}

/* --- Doctor & Integrations --- */
async function loadDoctor() {
  const doc = await api("/api/doctor");
  $("doctor-grid").innerHTML = (doc.checks || [])
    .map(
      (c) => `<div class="doc-item ${c.ok ? "ok" : "warn"}">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
          <strong>${esc(c.label)}</strong>
          <span class="tag ${c.ok ? "tag-ok" : ""}">${c.ok ? "OK" : "LIMITADO"}</span>
        </div>
        <div class="mono muted">${esc(c.detail)}</div>
      </div>`
    )
    .join("");
  $("doctor-tips").innerHTML = (doc.remediations || []).map((t) => `<div>• ${esc(t)}</div>`).join("");
}

function syncIntegrationForm(settings) {
  const ai = settings.ai || {};
  const wh = settings.webhooks || {};
  $("cfg-ai-provider").value = ai.provider || "auto";
  $("cfg-ai-model").value = ai.model || "";
  $("cfg-ai-endpoint").value = ai.endpoint || "";
  $("cfg-wh-enabled").checked = !!wh.enabled;
  $("cfg-wh-minsev").value = wh.min_severity || "high";
  $("cfg-wh-slack").value = wh.slack_url || "";
  $("cfg-wh-discord").value = wh.discord_url || "";
  $("cfg-wh-siem").value = wh.siem_url || "";
}

async function loadAudit() {
  const res = await api("/api/audit?limit=80");
  $("audit-table-body").innerHTML = (res.items || [])
    .map(
      (r) => `<tr>
        <td class="mono">${esc(shortTime(r.ts))}</td>
        <td><span class="tag">${esc(r.actor)}</span></td>
        <td class="mono">${esc(r.action)}</td>
        <td class="mono">${esc(r.target)}</td>
        <td class="mono muted">${esc(r.detail)}</td>
      </tr>`
    )
    .join("") || `<tr><td colspan="5" class="empty-state">Sin acciones auditadas aún.</td></tr>`;
}

/* --- Data Fetch + SSE --- */
async function refreshAlerts() {
  const qs = new URLSearchParams({
    limit: "150",
    severity: $("flt-alert-severity").value,
    status: $("flt-alert-status").value,
    search: $("flt-alert-search").value,
  });
  const res = await api(`${$("flt-alert-group").checked ? "/api/alert-groups" : "/api/alerts"}?${qs}`);
  state.alerts = res.items || [];
  renderAlerts();
}

async function refreshEvents() {
  const qs = new URLSearchParams({
    limit: "120",
    sensor: $("flt-ev-sensor").value,
    container_only: $("flt-ev-container").checked ? "1" : "0",
    search: $("flt-ev-search").value,
  });
  const res = await api(`/api/events?${qs}`);
  state.events = res.items || [];
  renderEvents();
}

/* --- Agentes IA: guardrails y boton de panico --- */
async function loadAiAgents() {
  const box = $("ai-agents-body");
  if (!box) return;
  try {
    const res = await api("/api/ai-agents");
    const items = res.items || [];
    box.innerHTML =
      items
        .map(
          (a) => `<tr>
            <td class="mono"><strong>${esc(a.id)}</strong>${a.paused ? ' <span class="sev-badge sev-high">PAUSADO</span>' : ""}</td>
            <td>${esc(a.trust_level || "-")}</td>
            <td>${a.learning_mode ? "Aprendizaje (solo observa)" : `Limites activos (accion: ${esc(a.action)})`}</td>
            <td class="mono">${esc(a.samples)}</td>
            <td>
              <button class="btn btn-sm" data-ai-action="pause" data-ai-id="${esc(a.id)}">Pausar</button>
              <button class="btn btn-sm" data-ai-action="isolate" data-ai-id="${esc(a.id)}">Aislar</button>
              <button class="btn btn-sm" data-ai-action="resume" data-ai-id="${esc(a.id)}">Reanudar</button>
            </td>
          </tr>`
        )
        .join("") ||
      `<tr><td colspan="5" class="empty-state">Sin agentes declarados. Anade una seccion <span class="mono">agents:</span> en policy.yaml.</td></tr>`;
    box.querySelectorAll("[data-ai-action]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const res = await api(`/api/ai-agents/${encodeURIComponent(btn.dataset.aiId)}/${btn.dataset.aiAction}`, {
            method: "POST",
            body: "{}",
          });
          toast(`Agente ${btn.dataset.aiId}: ${btn.dataset.aiAction} (${(res.pids || []).length} proceso(s))`, "ok");
          loadAiAgents();
        } catch (err) {
          toast(err.message, "critical");
        }
      });
    });
  } catch (err) {
    box.innerHTML = `<tr><td colspan="5" class="empty-state">No se pudo cargar la lista de agentes.</td></tr>`;
  }
}

async function refreshAll() {
  try {
    const [st, pol] = await Promise.all([api("/api/status"), api("/api/policy")]);
    renderStatus(st);
    syncIntegrationForm(pol.policy.settings || {});
    await Promise.all([refreshAlerts(), refreshEvents(), loadAiAgents(), loadReadiness()]);
    if (state.activeTab === "topology") loadTopologyAndIncidents();
    if (state.activeTab === "intel") loadMitreFimIntel();
  } catch (err) {
    toast(err.message, "critical");
  }
}

async function connectSSE() {
  // EventSource no permite cabeceras: pedimos un ticket de un solo uso (30 s) en vez de poner el token en la URL.
  let streamUrl = "/api/stream";
  if (session.user && session.user.auth_enabled) {
    try {
      const { ticket } = await api("/api/stream-ticket", { method: "POST", body: "{}" });
      streamUrl = `/api/stream?ticket=${encodeURIComponent(ticket)}`;
    } catch (err) {
      setTimeout(connectSSE, 4000);
      return;
    }
  }
  const es = new EventSource(streamUrl);
  es.onopen = () => {
    $("sse-indicator").classList.add("connected");
    $("sse-label").textContent = "Stream en vivo activo";
  };
  es.onerror = () => {
    // El ticket ya se consumio: cerramos y abrimos un stream nuevo con otro ticket.
    es.close();
    $("sse-indicator").classList.remove("connected");
    $("sse-label").textContent = "Reconectando stream...";
    setTimeout(connectSSE, 3000);
  };
  es.addEventListener("status", (e) => renderStatus(JSON.parse(e.data)));
  es.addEventListener("event", (e) => {
    if (state.streamPaused) return;
    const ev = JSON.parse(e.data);
    state.events.unshift(ev);
    if (state.events.length > 150) state.events.length = 150;
    if (state.activeTab === "telemetry") renderEvents();
  });
  es.addEventListener("alert", (e) => {
    const a = JSON.parse(e.data);
    upsertAlertLocal(a);
    api("/api/status").then(renderStatus).catch(() => {});
    if (a.severity === "critical" || a.severity === "high") {
      toast(a.explain ? a.explain.what : `Alerta: ${a.rule}`, "critical");
    }
  });
  es.addEventListener("alert_updated", (e) => {
    upsertAlertLocal(JSON.parse(e.data));
    api("/api/status").then(renderStatus).catch(() => {});
  });
  es.addEventListener("incident", (e) => {
    const inc = JSON.parse(e.data);
    toast(`Nuevo Incidente Correlacionado: ${inc.title}`, "critical");
    if (state.activeTab === "topology") loadTopologyAndIncidents();
  });
  es.addEventListener("incident_updated", () => {
    if (state.activeTab === "topology") loadTopologyAndIncidents();
  });
  es.addEventListener("triage", (e) => {
    const payload = JSON.parse(e.data);
    if (payload.alert) upsertAlertLocal(payload.alert);
  });
  es.addEventListener("policy_updated", () => {
    if (state.activeTab === "rules") loadPolicyAndBaselines();
  });
}

/* --- Control Bindings --- */
$("ctrl-backend").addEventListener("change", async (e) => {
  try {
    const st = await api("/api/backend", { method: "POST", body: JSON.stringify({ mode: e.target.value }) });
    renderStatus(st);
    toast(`Sensor cambiado a '${st.backend}'`, "ok");
  } catch (err) {
    toast(err.message, "critical");
  }
});

$("ctrl-mode").addEventListener("change", async (e) => {
  const mode = e.target.value;
  if (mode === "enforce") {
    // Bloquear puede cerrar programas legitimos: se activa desde el asistente, despues de revisar.
    e.target.value = state.status.mode || "observe";
    switchTab("overview");
    await loadReadiness();
    $("readiness-card").scrollIntoView({ behavior: "smooth" });
    toast("Actívalo desde el Asistente de bloqueo", "info");
    return;
  }
  const res = await api("/api/settings", { method: "PATCH", body: JSON.stringify({ mode }) });
  renderStatus(res.status);
  toast(`Modo cambiado a ${mode}`, "ok");
  loadReadiness();
});

$("ctrl-include-host").addEventListener("change", async (e) => {
  const res = await api("/api/settings", { method: "PATCH", body: JSON.stringify({ include_host: e.target.checked }) });
  renderStatus(res.status);
});

$("ctrl-any-shell").addEventListener("change", async (e) => {
  const res = await api("/api/settings", { method: "PATCH", body: JSON.stringify({ any_shell: e.target.checked }) });
  renderStatus(res.status);
});

$("ctrl-autocontain").addEventListener("change", async (e) => {
  const res = await api("/api/settings", {
    method: "PATCH",
    body: JSON.stringify({ playbooks: { auto_contain_critical: e.target.checked } }),
  });
  renderStatus(res.status);
  toast(e.target.checked ? "SOAR Auto-Contener activado" : "SOAR Auto-Contener desactivado", "ok");
});

$("btn-quick-demo").addEventListener("click", async () => {
  await api("/api/simulate", { method: "POST", body: JSON.stringify({ scenario: "full_killchain" }) });
  toast("Cadena APT simulada y correlacionada", "ok");
  refreshAll();
});

$("btn-refresh-topology").addEventListener("click", loadTopologyAndIncidents);
$("btn-refresh-mitre").addEventListener("click", loadMitreFimIntel);

$("custom-rule-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const match = {};
    if ($("rb-container-only").checked) match.container_only = true;
    if ($("rb-parent").value.trim()) match.parent_in = $("rb-parent").value.split(",").map((s) => s.trim()).filter(Boolean);
    if ($("rb-exec-regex").value.trim()) match.exec_regex = $("rb-exec-regex").value.trim();
    if ($("rb-args-regex").value.trim()) match.args_regex = $("rb-args-regex").value.trim();
    if ($("rb-ports").value.trim()) match.dst_port_in = $("rb-ports").value.split(",").map((s) => parseInt(s.trim(), 10)).filter(Boolean);

    await api("/api/rules", {
      method: "POST",
      body: JSON.stringify({
        id: $("rb-id").value.trim(),
        title: $("rb-title").value.trim(),
        sensor: $("rb-sensor").value,
        severity: $("rb-severity").value,
        action: $("rb-action").value,
        mitre: $("rb-mitre").value.trim(),
        match,
      }),
    });
    e.target.reset();
    toast("Regla personalizada creada", "ok");
    loadPolicyAndBaselines();
  } catch (err) {
    toast(err.message, "critical");
  }
});

$("btn-fim-toggle").addEventListener("click", async () => {
  const running = !(state.status && state.status.fim_running);
  const fim = await api("/api/fim/toggle", { method: "POST", body: JSON.stringify({ running }) });
  renderFim(fim);
  toast(running ? "Monitor FIM SHA-256 iniciado" : "Monitor FIM detenido", "ok");
});

$("btn-fim-scan").addEventListener("click", async () => {
  const res = await api("/api/fim/scan", { method: "POST", body: "{}" });
  renderFim(res.status);
  toast(`Escaneo FIM completado (${res.changes} cambios)`, "ok");
});

async function triggerFimDemo() {
  const res = await api("/api/fim/demo", { method: "POST", body: "{}" });
  toast(`Demo FIM ejecutada (${res.events_emitted} cambio SHA-256 detectado)`, "ok");
  refreshAll();
}

$("btn-fim-demo").addEventListener("click", triggerFimDemo);
$("btn-lab-fim-demo").addEventListener("click", triggerFimDemo);

$("intel-ip-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/intel/ip", {
    method: "POST",
    body: JSON.stringify({ ip: $("intel-ip-input").value.trim(), note: $("intel-ip-note").value.trim() }),
  });
  e.target.reset();
  toast("IP agregada al feed Threat Intel", "ok");
  loadMitreFimIntel();
});

$("btn-guided-baseline").addEventListener("click", async () => {
  await api("/api/simulate", { method: "POST", body: JSON.stringify({ scenario: "baseline_normal", learn_baseline: true }) });
  await api("/api/simulate", { method: "POST", body: JSON.stringify({ scenario: "baseline_drift_attack" }) });
  toast("Baseline entrenado (6 eventos) + anomalía nmap detectada", "ok");
  refreshAll();
});

$("btn-toggle-autosim").addEventListener("click", async () => {
  const running = !(state.status && state.status.simulator_auto);
  const st = await api("/api/simulator/toggle", { method: "POST", body: JSON.stringify({ running }) });
  renderStatus(st);
  toast(running ? "Simulador continuo activado" : "Simulador continuo detenido", "ok");
});

$("btn-save-yaml").addEventListener("click", async () => {
  try {
    await api("/api/policy", { method: "PUT", body: JSON.stringify({ yaml: $("policy-yaml-editor").value }) });
    toast("Política YAML validada y aplicada", "ok");
    loadPolicyAndBaselines();
  } catch (err) {
    toast(err.message, "critical");
  }
});

$("btn-reset-baselines").addEventListener("click", async () => {
  await api("/api/baselines", { method: "DELETE" });
  toast("Perfiles baseline reiniciados", "ok");
  loadPolicyAndBaselines();
});

$("btn-refresh-doctor").addEventListener("click", loadDoctor);
$("btn-refresh-audit").addEventListener("click", loadAudit);

$("btn-test-webhook").addEventListener("click", async () => {
  const res = await api("/api/webhooks/test", { method: "POST", body: "{}" });
  const msg = Object.entries(res.results || {}).map(([k, v]) => `${k}: ${v}`).join(" | ") || "Sin URLs configuradas";
  toast(`Webhook test -> ${msg}`, "ok");
});

$("integrations-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/settings", {
    method: "PATCH",
    body: JSON.stringify({
      ai: {
        provider: $("cfg-ai-provider").value,
        model: $("cfg-ai-model").value.trim(),
        endpoint: $("cfg-ai-endpoint").value.trim(),
      },
      webhooks: {
        enabled: $("cfg-wh-enabled").checked,
        min_severity: $("cfg-wh-minsev").value,
        slack_url: $("cfg-wh-slack").value.trim(),
        discord_url: $("cfg-wh-discord").value.trim(),
        siem_url: $("cfg-wh-siem").value.trim(),
      },
    }),
  });
  toast("Integraciones guardadas", "ok");
});

$("btn-pause-stream").addEventListener("click", () => {
  state.streamPaused = !state.streamPaused;
  $("btn-pause-stream").textContent = state.streamPaused ? "Reanudar Stream" : "Pausar Stream";
});

["flt-alert-search", "flt-alert-severity", "flt-alert-status", "flt-alert-group"].forEach((id) => {
  $(id).addEventListener("input", refreshAlerts);
  $(id).addEventListener("change", refreshAlerts);
});
["flt-ev-search", "flt-ev-sensor", "flt-ev-container"].forEach((id) => {
  $(id).addEventListener("input", refreshEvents);
  $(id).addEventListener("change", refreshEvents);
});

function renderUser() {
  const u = session.user;
  const show = !!(u && u.auth_enabled);
  $("user-chip").textContent = show ? `${u.name} · ${u.role}` : "";
  $("user-chip").classList.toggle("hidden", !show);
  $("btn-logout").classList.toggle("hidden", !show);
}

async function startApp() {
  try {
    session.user = await api("/api/me");
  } catch (err) {
    return; // 401: api() ya mostro el login; se reintenta tras iniciar sesion
  }
  $("login-overlay").classList.add("hidden");
  renderUser();
  refreshAll();
  connectSSE();
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const token = $("login-token").value.trim();
  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showLogin(data.error || "Token invalido");
      return;
    }
    session.token = token;
    sessionStorage.setItem("eg_token", token);
    $("login-token").value = "";
    startApp();
  } catch (err) {
    showLogin("No se pudo conectar con el servidor");
  }
});

$("btn-logout").addEventListener("click", () => {
  session.token = "";
  sessionStorage.removeItem("eg_token");
  location.reload();
});

document.querySelectorAll("[data-export]").forEach((b) =>
  b.addEventListener("click", () => downloadExport(b.dataset.export))
);
document.querySelectorAll("[data-download]").forEach((b) =>
  b.addEventListener("click", () => downloadFile(b.dataset.download, b.dataset.filename))
);

startApp();
