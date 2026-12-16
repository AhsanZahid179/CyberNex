"use strict";
/* Shared incident detail view (used by the threat monitor and incident pages). */
window.SNGIncident = (() => {
  const { api, el, fmtTime, fmtNum, levelPill, kv, showDetail, toast } = SNG;

  async function open(id) {
    try {
      const i = await api("GET", `/api/incidents/${id}`);
      const body = el("div", {}, [
        el("p", { text: i.explanation }),
        kv([
          ["Threat level", levelPill(i.threat_level)],
          ["Source", i.source_ip], ["Destination", i.destination_ip || "—"],
          ["Detected", fmtTime(i.opened_at, true)], ["Closed", fmtTime(i.closed_at, true)],
          ["Detection method", i.detection_method], ["Metric", i.metric],
          ["Observed rate", fmtNum(i.observed_value, 2)], ["Configured threshold", fmtNum(i.threshold, 2)],
          ["Sustained", `${i.sustained_seconds ?? 0}s`],
          ["Policy", i.policy ? `#${i.policy.id} ${i.policy.name}${i.policy.deleted ? " (deleted)" : ""}` : "—"],
          ["Decision", i.decision + (i.guard ? ` (guard: ${i.guard})` : "")],
          ["Status", i.status], ["Recovery", i.recovery_result || "—"],
        ]),
        el("h3", { text: "Enforcement" }),
        i.mitigations.length
          ? el("ul", { class: "list-plain" }, i.mitigations.map(m => el("li", { class: "small",
              text: `#${m.id} ${m.kind} on ${m.switch || "?"} — ${m.status}; installed ${fmtTime(m.installed_at, true)}; ` +
                    `released ${fmtTime(m.released_at, true)}${m.release_reason ? ` (${m.release_reason})` : ""}` +
                    `${m.rules.length ? `; rules: ${m.rules.map(r => `cookie 0x${r.cookie} prio ${r.priority} ${r.status}`).join(", ")}` : ""}` })))
          : el("p", { class: "muted small", text: "No enforcement action was taken for this incident." }),
      ]);
      showDetail(`Incident #${i.id}`, body);
    } catch (e) { toast(e.message, "error"); }
  }
  return { open };
})();
