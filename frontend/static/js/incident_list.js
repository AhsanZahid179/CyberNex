"use strict";
(() => {
  const { api, el, clear, fmtTime, levelPill, statusPill, emptyRow, toast } = SNG;
  const form = document.getElementById("filters");
  const STATUS_CLS = { open: "warning", mitigated: "info", suppressed: "warning", recovered: "good", closed: "" };

  async function load() {
    const params = new URLSearchParams();
    for (const name of ["q", "level", "status"]) {
      const v = form.elements[name].value.trim();
      if (v) params.set(name, v);
    }
    const rows = clear(document.getElementById("incident-rows"));
    const items = await api("GET", `/api/incidents?${params}`);
    if (!items.length) {
      rows.append(emptyRow(9, "No incidents match", params.toString() ? "Try clearing the filters." : "No security incidents have been recorded yet."));
      return;
    }
    for (const i of items) {
      const tr = el("tr", { class: "clickable", tabindex: 0 }, [
        el("td", { class: "num", text: i.id }), el("td", { text: fmtTime(i.opened_at, true) }),
        el("td", { class: "mono", text: i.source_ip }), el("td", { class: "mono", text: i.destination_ip || "—" }),
        el("td", {}, levelPill(i.threat_level)), el("td", { class: "small", text: i.explanation }),
        el("td", { text: i.decision + (i.guard ? ` (${i.guard.replace(/_/g, " ")})` : "") }),
        el("td", {}, statusPill(i.status, STATUS_CLS[i.status])), el("td", { class: "small", text: i.recovery_result || "—" }),
      ]);
      const openIt = () => window.SNGIncident.open(i.id);
      tr.addEventListener("click", openIt);
      tr.addEventListener("keydown", e => { if (e.key === "Enter") openIt(); });
      rows.append(tr);
    }
  }
  form.addEventListener("submit", e => { e.preventDefault(); load().catch(err => toast(err.message, "error")); });
  load().catch(err => toast(err.message, "error"));
})();
