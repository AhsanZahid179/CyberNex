"use strict";
(() => {
  const { api, el, clear, humanize, statusPill, emptyRow, toast, confirmAction, showDetail, refreshTopbar } = SNG;
  const $ = id => document.getElementById(id);
  let oldest = null;
  const when = iso => new Date(iso).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const words = s => { const t = humanize(s); return t.charAt(0).toUpperCase() + t.slice(1); };

  async function loadAudit(append) {
    const params = new URLSearchParams({ limit: "50" });
    if ($("a-cat").value) params.set("category", $("a-cat").value);
    if (append && oldest) params.set("before", oldest);
    const rows = append ? $("audit-rows") : clear($("audit-rows"));
    const items = await api("GET", `/api/audit?${params}`);
    if (!items.length && !append) rows.append(emptyRow(6, "No audit entries", ""));
    for (const a of items) {
      const btn = a.details ? el("button", { class: "small ghost", type: "button", text: "Details" }) : "";
      if (btn) btn.addEventListener("click", () => {
        let pretty = a.details;
        try { pretty = JSON.stringify(JSON.parse(a.details), null, 2); } catch (_) { /* keep raw */ }
        showDetail(words(a.action), el("pre", { text: pretty }));
      });
      rows.append(el("tr", {}, [el("td", { class: "nowrap", text: when(a.created_at) }), el("td", { text: a.actor }),
        el("td", { text: a.category }), el("td", { text: words(a.action) }), el("td", { class: "small", text: a.target || "—" }),
        el("td", {}, btn)]));
    }
    if (items.length) oldest = items[items.length - 1].id;
    $("more").disabled = items.length < 50;
  }

  async function loadSettings() {
    const s = await api("GET", "/api/settings");
    const det = $("s-detect");
    det.value = s.detection_mode || "fixed_threshold";
    det.onchange = async () => {
      const mode = det.value;
      if (mode === "adaptive_baseline" && !await confirmAction("Use adaptive detection?",
        "A machine whose traffic jumps far above its own normal rate can be caught at as little as half the policy limit.",
        "Use adaptive")) { det.value = s.detection_mode || "fixed_threshold"; return; }
      try {
        await api("PUT", "/api/settings", { detection_mode: mode, confirm: true });
        toast(`Detection method: ${mode === "adaptive_baseline" ? "adaptive" : "fixed limit"}`, "success"); await loadSettings(); loadAudit(false);
      } catch (e) { toast(e.message, "error"); det.value = s.detection_mode || "fixed_threshold"; }
    };
    const hold = $("s-hold");
    hold.value = String(s.hold_blocks === true);
    hold.onchange = async () => {
      try {
        await api("PUT", "/api/settings", { hold_blocks: hold.value === "true" });
        toast(hold.value === "true" ? "Blocks last until you unblock the device" : "Blocks last as long as the policy says", "success");
        await loadSettings(); loadAudit(false);
      } catch (e) { toast(e.message, "error"); hold.value = String(s.hold_blocks === true); }
    };
    clear($("safe-state")).append(statusPill(s.safe_mode ? "Protection off" : "Protection on", s.safe_mode ? "warning" : "good"));
    const btn = $("safe-toggle");
    btn.textContent = s.safe_mode ? "Turn protection on…" : "Turn protection off";
    btn.className = s.safe_mode ? "primary" : "";
    btn.onclick = async () => {
      const turningOff = s.safe_mode;
      if (turningOff && !await confirmAction("Turn protection on?",
        "CYBERNEX will block attackers automatically on the switches. The web server and the admin workstation are never blocked.",
        "Turn on")) return;
      try {
        await api("PUT", "/api/settings", { safe_mode: !s.safe_mode, confirm: true });
        toast(turningOff ? "Protection is on" : "Protection is off", "success");
        await loadSettings(); await refreshTopbar(); loadAudit(false);
      } catch (e) { toast(e.message, "error"); }
    };
  }

  $("a-cat").addEventListener("change", () => { oldest = null; loadAudit(false); });
  $("more").addEventListener("click", () => loadAudit(true));
  loadSettings().then(() => loadAudit(false)).catch(e => toast(e.message, "error"));
})();
