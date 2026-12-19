"use strict";
(() => {
  const { api, el, clear, fmtTime, levelPill, statusPill, emptyRow, toast } = SNG;
  const form = document.getElementById("filters");
  const STATUS_CLS = { open: "warning", mitigated: "info", suppressed: "warning", recovered: "good", closed: "" };

  const FILTER = { active: ["active", "1"], critical: ["level", "critical"] };
  let shown = null;
  if (FILTER[new URLSearchParams(location.search).get("show")]) form.elements.show.value = new URLSearchParams(location.search).get("show");

  async function load() {
    const params = new URLSearchParams(), q = form.elements.q.value.trim(), filter = FILTER[form.elements.show.value];
    if (q) params.set("q", q);
    if (filter) params.set(...filter);
    const items = await api("GET", `/api/incidents?${params}`);
    const key = params + JSON.stringify(items);
    if (key === shown) return;  // keep the row you are on when nothing changed
    shown = key;
    const rows = clear(document.getElementById("incident-rows"));
    if (!items.length) {
      rows.append(filter && filter[0] === "active" && !q ? emptyRow(7, "Nothing is happening right now", "Attacks in progress appear here.")
        : emptyRow(7, "No incidents match", params.toString() ? "Try another search or filter." : "No security incidents have been recorded yet."));
      return;
    }
    for (const i of items) {
      const tr = el("tr", { class: "clickable", tabindex: 0 }, [
        el("td", { class: "num", text: i.id }), el("td", { class: "nowrap", text: fmtTime(i.opened_at, true) }),
        el("td", { class: "mono", text: i.source_ip }),
        el("td", {}, levelPill(i.threat_level)), el("td", {}, el("div", { class: "clamp", text: i.explanation })),
        el("td", { text: i.decision + (i.guard ? ` (${i.guard.replace(/_/g, " ")})` : "") }),
        el("td", {}, statusPill(i.status, STATUS_CLS[i.status])),
      ]);
      const openIt = () => window.SNGIncident.open(i.id);
      tr.addEventListener("click", openIt);
      tr.addEventListener("keydown", e => { if (e.key === "Enter") openIt(); });
      rows.append(tr);
    }
  }
  const now = () => load().catch(err => toast(err.message, "error"));
  form.addEventListener("submit", e => { e.preventDefault(); now(); });
  form.elements.show.addEventListener("change", now);
  form.elements.q.addEventListener("input", now);
  SNG.poll(load, 3000);
})();
