"use strict";
(() => {
  const { api, el, clear, fmtTime, fmtNum, levelPill, statusPill, emptyRow } = SNG;
  const STATE = { open: ["Monitoring", "warning"], mitigated: ["Restricted", "info"], suppressed: ["Not enforced", "warning"] };

  async function load() {
    const rows = clear(document.getElementById("threat-rows"));
    const items = await api("GET", "/api/incidents?active=1&limit=200");
    document.getElementById("threat-updated").textContent = `Updated ${fmtTime(new Date().toISOString())}`;
    if (!items.length) {
      rows.append(emptyRow(9, "No suspicious sources", "The detection engine has no open warning or critical assessments."));
      return;
    }
    for (const i of items) {
      const [label, cls] = STATE[i.status] || [i.status, ""];
      const btn = el("button", { class: "small", type: "button", text: "Inspect" });
      btn.addEventListener("click", () => window.SNGIncident.open(i.id));
      rows.append(el("tr", {}, [
        el("td", { class: "mono", text: i.source_ip }), el("td", {}, levelPill(i.threat_level)),
        el("td", { class: "num", text: fmtNum(i.observed_value) }), el("td", { class: "num", text: fmtNum(i.threshold) }),
        el("td", { text: i.metric.replace(/_/g, " ") }), el("td", { text: i.detection_method.replace(/_/g, " ") }),
        el("td", { text: i.policy_id ? `#${i.policy_id}` : "—" }), el("td", {}, statusPill(label, cls)), el("td", {}, btn),
      ]));
    }
  }
  SNG.poll(load, 3000);
})();
