"use strict";
(() => {
  const { api, el, clear, fmtTime, statusPill, emptyRow, toast, confirmAction, showDetail, refreshTopbar } = SNG;
  const $ = id => document.getElementById(id);
  let oldest = null;

  async function loadAudit(append) {
    const params = new URLSearchParams({ limit: "50" });
    if ($("a-cat").value) params.set("category", $("a-cat").value);
    if (append && oldest) params.set("before", oldest);
    const rows = append ? $("audit-rows") : clear($("audit-rows"));
    const items = await api("GET", `/api/audit?${params}`);
    if (!items.length && !append) rows.append(emptyRow(7, "No audit entries", ""));
    for (const a of items) {
      const btn = a.details ? el("button", { class: "small ghost", type: "button", text: "Details" }) : "";
      if (btn) btn.addEventListener("click", () => {
        let pretty = a.details;
        try { pretty = JSON.stringify(JSON.parse(a.details), null, 2); } catch (_) { /* keep raw */ }
        showDetail(`${a.action}`, el("pre", { text: pretty }));
      });
      rows.append(el("tr", {}, [el("td", { text: fmtTime(a.created_at, true) }), el("td", { text: a.actor }),
        el("td", { text: a.category }), el("td", { text: a.action }), el("td", { class: "mono small", text: a.target || "—" }),
        el("td", { class: "mono small", text: a.client_ip || "—" }), el("td", {}, btn)]));
    }
    if (items.length) oldest = items[items.length - 1].id;
    $("more").disabled = items.length < 50;
  }

  async function loadSettings() {
    const s = await api("GET", "/api/settings");
    const f = $("settings").elements;
    f.poll_interval_seconds.value = s.poll_interval_seconds;
    f.alert_cooldown_seconds.value = s.alert_cooldown_seconds;
    f.traffic_retention_hours.value = s.traffic_retention_hours;
    const det = $("s-detect");
    det.value = s.detection_mode || "fixed_threshold";
    det.onchange = async () => {
      const mode = det.value;
      if (mode === "adaptive_baseline" && !await confirmAction("Use adaptive detection?",
        "Effective thresholds may drop to as low as 50% of each policy threshold for sources whose traffic is far above their learned baseline. Policy thresholds remain the upper limit.",
        "Use adaptive")) { det.value = s.detection_mode || "fixed_threshold"; return; }
      try {
        await api("PUT", "/api/settings", { detection_mode: mode, confirm: true });
        toast(`Detection method: ${mode.replace("_", " ")}`, "success"); await loadSettings(); loadAudit(false);
      } catch (e) { toast(e.message, "error"); det.value = s.detection_mode || "fixed_threshold"; }
    };
    clear($("safe-state")).append(statusPill(s.safe_mode ? "Safe mode ON" : "Automated enforcement ON", s.safe_mode ? "warning" : "info"));
    const btn = $("safe-toggle");
    btn.textContent = s.safe_mode ? "Enable automated enforcement…" : "Turn safe mode on";
    btn.className = s.safe_mode ? "danger" : "primary";
    btn.onclick = async () => {
      const turningOff = s.safe_mode;
      if (turningOff && !await confirmAction("Enable automated enforcement?",
        "SENTRY-NG will install OpenFlow block and rate-limit rules automatically when enabled policies are violated. Protected addresses are never restricted.",
        "Enable enforcement")) return;
      try {
        await api("PUT", "/api/settings", { safe_mode: !s.safe_mode, confirm: true });
        toast(turningOff ? "Automated enforcement enabled" : "Safe mode on", "success");
        await loadSettings(); await refreshTopbar(); loadAudit(false);
      } catch (e) { toast(e.message, "error"); }
    };
  }

  $("settings").addEventListener("submit", async ev => {
    ev.preventDefault();
    const f = ev.target.elements;
    try {
      await api("PUT", "/api/settings", { poll_interval_seconds: Number(f.poll_interval_seconds.value),
        alert_cooldown_seconds: Number(f.alert_cooldown_seconds.value), traffic_retention_hours: Number(f.traffic_retention_hours.value) });
      toast("Settings saved", "success"); loadAudit(false);
    } catch (e) { toast(e.message, "error"); }
  });
  $("a-cat").addEventListener("change", () => { oldest = null; loadAudit(false); });
  $("more").addEventListener("click", () => loadAudit(true));
  loadSettings().then(() => loadAudit(false)).catch(e => toast(e.message, "error"));
})();
