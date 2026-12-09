/* ==========================================================================
   CanaryShield EDR · Dashboard SOC
   JavaScript Vanilla: polling con fetch cada 800 ms, sin librerías externas.
   ========================================================================== */
(() => {
  "use strict";

  const POLL_MS = parseInt(document.body.dataset.pollMs, 10) || 800;
  const THRESHOLD = parseFloat(document.body.dataset.threshold) || 7.5;
  const WARNING = 6.5;
  const MAX_CONSOLE_LINES = 600;

  const $ = (id) => document.getElementById(id);

  const els = {
    statusBadge: $("statusBadge"),
    statusText: $("statusText"),
    workspacePath: $("workspacePath"),
    kpiCanaries: $("kpiCanaries"),
    kpiCanaryValue: $("kpiCanaryValue"),
    kpiCanaryFoot: $("kpiCanaryFoot"),
    kpiEntropy: $("kpiEntropy"),
    kpiEntropyValue: $("kpiEntropyValue"),
    kpiEntropyMeter: $("kpiEntropyMeter"),
    kpiFiles: $("kpiFiles"),
    kpiProtected: $("kpiProtected"),
    kpiCompromised: $("kpiCompromised"),
    kpiFilesFoot: $("kpiFilesFoot"),
    kpiThreats: $("kpiThreats"),
    kpiThreatsValue: $("kpiThreatsValue"),
    kpiThreatsFoot: $("kpiThreatsFoot"),
    incidentBanner: $("incidentBanner"),
    incidentTitle: $("incidentTitle"),
    incidentDetail: $("incidentDetail"),
    incidentMs: $("incidentMs"),
    tableBody: $("fileTableBody"),
    console: $("console"),
    autoScroll: $("autoScroll"),
    btnAttack: $("btnAttack"),
    btnRestore: $("btnRestore"),
    btnReset: $("btnReset"),
    btnClearConsole: $("btnClearConsole"),
    feedback: $("actionFeedback"),
    engWatchdog: $("engWatchdog"),
    engPid: $("engPid"),
    engSim: $("engSim"),
    engLock: $("engLock"),
    engBest: $("engBest"),
    engSync: $("engSync"),
  };

  let lastEventId = 0;
  let polling = false;
  let busyAction = false;
  let connectionLost = false;
  const previousStatus = new Map();   // nombre de archivo -> estado anterior

  // ------------------------------------------------------------ utilidades
  const escapeHtml = (value) =>
    String(value ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    })[c]);

  const formatBytes = (bytes) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  };

  const entropyClass = (value) => (value > THRESHOLD ? "high" : value >= WARNING ? "medium" : "low");

  const timeOf = (iso) => {
    if (!iso) return "--:--:--.---";
    const t = iso.split("T")[1] || iso;
    return t.length > 12 ? t.slice(0, 12) : t;
  };

  async function getJSON(url, options = {}) {
    const response = await fetch(url, { cache: "no-store", ...options });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(data.message || `HTTP ${response.status}`);
      error.data = data;
      throw error;
    }
    return data;
  }

  // --------------------------------------------------------------- estado
  function renderStatus(status) {
    const k = status.kpis;

    // Cabecera
    const badge = els.statusBadge;
    badge.classList.remove("status-active", "status-threat", "status-alert");
    document.body.classList.toggle("threat-mode", status.state !== "PROTECCION_ACTIVA");
    if (status.state === "AMENAZA_NEUTRALIZADA") {
      badge.classList.add("status-threat");
      els.statusText.textContent = "AMENAZA NEUTRALIZADA";
    } else if (status.state === "ALERTA_CRITICA") {
      badge.classList.add("status-alert");
      els.statusText.textContent = "ALERTA CRÍTICA";
    } else {
      badge.classList.add("status-active");
      els.statusText.textContent = status.monitoring ? "PROTECCIÓN ACTIVA" : "MONITOR DETENIDO";
    }
    els.workspacePath.textContent = `\u200E${status.workspace}\u200E`;  // LRM: evita que "/" salte de lado en RTL
    els.workspacePath.title = status.workspace;

    // KPI 1: canarios
    const canariesOk = k.canaries_intact === k.canaries_total && k.canaries_total > 0;
    els.kpiCanaryValue.textContent = `${k.canaries_intact}/${k.canaries_total}`;
    els.kpiCanaryFoot.textContent = canariesOk ? "Honeypots intactos y vigilados" : "¡Honeypot comprometido!";
    els.kpiCanaries.classList.toggle("danger", !canariesOk);

    // KPI 2: entropía promedio
    const avg = Number(k.avg_entropy || 0);
    els.kpiEntropyValue.textContent = avg.toFixed(2);
    const cls = entropyClass(avg);
    els.kpiEntropyMeter.style.width = `${Math.min(100, (avg / 8) * 100)}%`;
    els.kpiEntropyMeter.style.background =
      cls === "high" ? "var(--red)" : cls === "medium" ? "var(--yellow)" : "var(--neon)";
    els.kpiEntropy.classList.toggle("danger", cls === "high");
    els.kpiEntropy.classList.toggle("warn", cls === "medium");

    // KPI 3: protegidos vs comprometidos
    els.kpiProtected.textContent = k.documents_protected;
    els.kpiCompromised.textContent = k.compromised;
    els.kpiFilesFoot.textContent =
      `${k.documents_protected} de ${k.documents_total} documentos íntegros · ${k.compromised} dañados`;
    els.kpiFiles.classList.toggle("danger", k.compromised > 0);

    // KPI 4: amenazas bloqueadas
    els.kpiThreatsValue.textContent = k.threats_blocked;
    els.kpiThreatsFoot.textContent = `Procesos neutralizados · ${k.threats_session} en esta sesión · ${k.incidents_total} incidentes`;
    els.kpiThreats.classList.toggle("danger", status.state === "AMENAZA_NEUTRALIZADA");

    // Banner del último incidente
    const inc = status.last_incident;
    if (inc && status.state !== "PROTECCION_ACTIVA") {
      els.incidentBanner.classList.remove("hidden");
      els.incidentBanner.classList.toggle("alert-only", !inc.pid);
      if (inc.pid) {
        els.incidentTitle.textContent = `AMENAZA NEUTRALIZADA · ${inc.rule}`;
        els.incidentDetail.textContent =
          `PID ${inc.pid} (${inc.process}) terminado · archivo disparador: ${inc.file} · ${inc.executable || ""}`;
      } else {
        els.incidentTitle.textContent = `ALERTA CRÍTICA · ${inc.rule}`;
        els.incidentDetail.textContent =
          `Archivo: ${inc.file} · no se identificó un proceso responsable activo`;
      }
      els.incidentMs.textContent = inc.reaction_ms != null ? Number(inc.reaction_ms).toFixed(1) : "–";
    } else {
      els.incidentBanner.classList.add("hidden");
    }

    // Motor
    setEngine(els.engWatchdog, status.monitoring ? "ACTIVO" : "DETENIDO", status.monitoring ? "on" : "off");
    setEngine(els.engPid, `${status.edr_pid} (protegido)`, "");
    setEngine(els.engSim, status.simulator_running ? "EN EJECUCIÓN" : "inactivo",
      status.simulator_running ? "off" : "");
    setEngine(els.engLock, status.lockdown ? "ACTIVADO" : "desactivado", status.lockdown ? "warn" : "");
    setEngine(els.engBest, k.best_reaction_ms != null ? `${Number(k.best_reaction_ms).toFixed(1)} ms` : "–", "");
    setEngine(els.engSync, timeOf(status.server_time), "");

    els.btnAttack.disabled = busyAction || status.lockdown || status.simulator_running;
    els.btnAttack.title = status.lockdown
      ? "Restaure desde la Shadow Vault antes de lanzar otro ataque"
      : "";

    renderTable(status.files);
  }

  function setEngine(el, text, cls) {
    el.textContent = text;
    el.className = cls || "";
  }

  function renderTable(files) {
    if (!files.length) {
      els.tableBody.innerHTML = '<tr><td colspan="5" class="empty">workspace_demo/ está vacío</td></tr>';
      return;
    }
    const rows = files.map((f) => {
      const ecls = entropyClass(f.entropy);
      const width = Math.min(100, (f.entropy / 8) * 100).toFixed(1);
      const isCanary = f.type === "CANARIO";
      const bad = f.status === "Cifrado" || f.status === "Modificado";
      const changed = previousStatus.has(f.name) && previousStatus.get(f.name) !== f.status && bad;
      const stateCls = { "Íntegro": "state-ok", "Cifrado": "state-enc", "Modificado": "state-mod" }[f.status] || "state-unk";
      const original = f.original_entropy != null ? ` · original ${Number(f.original_entropy).toFixed(2)}` : "";
      return `
        <tr class="${isCanary ? "row-canary" : ""} ${bad ? "row-bad" : ""} ${changed ? "flash" : ""}">
          <td>
            <span class="fname">${escapeHtml(f.name)}${f.readonly ? '<span class="lock" title="Bloqueo preventivo: solo lectura">🔒</span>' : ""}</span>
            <span class="fsize">${formatBytes(f.size)}</span>
          </td>
          <td><span class="badge ${isCanary ? "badge-canary" : "badge-doc"}">${isCanary ? "CANARIO" : "DOCUMENTO"}</span></td>
          <td><span class="hash" title="${escapeHtml(f.sha256)}">${escapeHtml(f.sha256.slice(0, 12))}…</span></td>
          <td>
            <div class="entropy-cell" title="${f.entropy.toFixed(4)} bits/byte${original}">
              <div class="entropy-bar"><div class="entropy-fill ${ecls}" style="width:${width}%"></div></div>
              <span class="entropy-val ${ecls}">${f.entropy.toFixed(2)}</span>
            </div>
          </td>
          <td><span class="state ${stateCls}">${escapeHtml(f.status)}</span></td>
        </tr>`;
    });
    els.tableBody.innerHTML = rows.join("");
    previousStatus.clear();
    files.forEach((f) => previousStatus.set(f.name, f.status));
  }

  // -------------------------------------------------------------- consola
  function appendEvents(events) {
    if (!events.length) return;
    const fragment = document.createDocumentFragment();
    for (const ev of events) {
      lastEventId = Math.max(lastEventId, ev.id);
      const line = document.createElement("div");
      line.className = `log-line log-${ev.level}${ev.category === "CONTENCIÓN" ? " log-contain" : ""}`;
      let html =
        `<span class="log-ts">[${escapeHtml(timeOf(ev.ts))}]</span> ` +
        `<span class="log-lvl">[${escapeHtml(ev.level)}]</span> ` +
        `<span class="log-cat">${escapeHtml(ev.category)}</span> › ${escapeHtml(ev.message)}`;
      const d = ev.details;
      if (d && typeof d === "object") {
        const parts = [];
        if (d.ruta) parts.push(`ruta=${d.ruta}`);
        if (d.entropia != null) parts.push(`H=${Number(d.entropia).toFixed(3)}`);
        if (d.sha256) parts.push(`sha256=${String(d.sha256).slice(0, 16)}…`);
        if (d.cmdline) parts.push(`cmd=${d.cmdline}`);
        if (d.motivo) parts.push(`motivo=${d.motivo}`);
        if (parts.length) html += `<div class="log-detail">↳ ${escapeHtml(parts.join("  "))}</div>`;
      }
      line.innerHTML = html;
      fragment.appendChild(line);
    }
    const cursor = els.console.querySelector(".console-cursor");
    if (cursor) cursor.remove();
    els.console.appendChild(fragment);
    const tail = document.createElement("div");
    tail.className = "console-cursor";
    els.console.appendChild(tail);

    while (els.console.children.length > MAX_CONSOLE_LINES) {
      els.console.removeChild(els.console.firstChild);
    }
    if (els.autoScroll.checked) els.console.scrollTop = els.console.scrollHeight;
  }

  function localConsole(level, message) {
    appendEvents([{
      id: lastEventId, ts: new Date().toISOString().replace("Z", ""), level,
      category: "DASHBOARD", message,
    }]);
  }

  // -------------------------------------------------------------- polling
  async function poll() {
    if (polling) return;          // evita solapar peticiones
    polling = true;
    try {
      const [status, events] = await Promise.all([
        getJSON("/api/status"),
        getJSON(`/api/events?after=${lastEventId}`),
      ]);
      if (connectionLost) {
        connectionLost = false;
        localConsole("SUCCESS", "Conexión con el servidor EDR restablecida");
      }
      renderStatus(status);
      appendEvents(events.events || []);
    } catch (err) {
      if (!connectionLost) {
        connectionLost = true;
        localConsole("WARNING", `Sin conexión con el servidor EDR (${err.message}). Reintentando…`);
        els.statusBadge.className = "status-badge status-alert";
        els.statusText.textContent = "SIN CONEXIÓN";
      }
    } finally {
      polling = false;
    }
  }

  // ------------------------------------------------------------- acciones
  async function runAction(button, url, confirmText) {
    if (busyAction) return;
    if (confirmText && !window.confirm(confirmText)) return;
    busyAction = true;
    button.classList.add("busy");
    [els.btnAttack, els.btnRestore, els.btnReset].forEach((b) => { b.disabled = true; });
    els.feedback.className = "action-feedback";
    els.feedback.textContent = "Procesando…";
    try {
      const data = await getJSON(url, { method: "POST", headers: { "Content-Type": "application/json" } });
      els.feedback.className = `action-feedback ${data.ok === false ? "err" : "ok"}`;
      els.feedback.textContent = data.message || "Operación completada";
    } catch (err) {
      els.feedback.className = "action-feedback err";
      els.feedback.textContent = err.message;
    } finally {
      busyAction = false;
      button.classList.remove("busy");
      els.btnRestore.disabled = false;
      els.btnReset.disabled = false;
      poll();
    }
  }

  els.btnAttack.addEventListener("click", () =>
    runAction(els.btnAttack, "/api/simulate",
      "Se lanzará el simulador educativo de ransomware.\n\n" +
      "Cifrará con Fernet SOLO los archivos de workspace_demo/ (entorno de prueba).\n¿Continuar?"));
  els.btnRestore.addEventListener("click", () => runAction(els.btnRestore, "/api/restore"));
  els.btnReset.addEventListener("click", () =>
    runAction(els.btnReset, "/api/reset", "¿Regenerar por completo workspace_demo/ y la Shadow Vault?"));
  els.btnClearConsole.addEventListener("click", () => { els.console.innerHTML = ""; });

  // --------------------------------------------------------------- inicio
  poll();
  setInterval(poll, POLL_MS);
})();
