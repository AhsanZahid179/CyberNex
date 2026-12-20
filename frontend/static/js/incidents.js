"use strict";
/* Shared incident detail view (used by the Incidents page).
 * The "decision trail" is built only from fields stored with the incident and its mitigations. */
window.SNGIncident = (() => {
  const { api, el, fmtTime, fmtNum, levelPill, statusPill, kv, showDetail, toast, humanize } = SNG;

  const RESULT = { open: ["Being checked", "warning"], mitigated: ["Restricted now", "critical"], suppressed: ["Alert only", "warning"], recovered: ["Recovered", "good"], closed: ["Ended by itself", ""] };

  function trail(i) {
    const steps = [];
    const group = i.detection_method === "group_total", server = /^(http|failed)/.test(i.metric);
    const unit = i.metric.endsWith("bits_per_second") ? "bit/s" : i.metric.startsWith("http") ? "req/s" : i.metric.startsWith("failed") ? "failed logins/s" : "pkt/s";
    const label = { packets_per_second: "packet rate", bits_per_second: "bit rate",
                    http_requests_per_second: "HTTP request rate", failed_logins_per_second: "failed login rate" }[i.metric] || humanize(i.metric);
    steps.push([`Measured ${label} `, el("strong", { text: `${fmtNum(i.observed_value, 1)} ${unit}` }),
      ` from `, el("span", { class: "mono", text: i.source_ip }),
      server ? " (reported by the lab web server)." : " (OpenFlow flow counters on its ingress switch)."]);
    steps.push([group ? "Other machines did the same. Compared with the share each one may send in a group, " : "Compared with the policy threshold ", el("strong", { text: `${fmtNum(i.threshold, 1)} ${unit}` }),
      i.threat_level === "critical"
        ? ` and found above it for ${fmtNum(i.sustained_seconds ?? 0, 1)} s ${i.detection_method === "repeated_bursts" ? "in total, in repeated bursts" : "without a gap"} → `
        : ` → above the warning level but not sustained long enough for CRITICAL → `,
      levelPill(i.threat_level), "."]);
    const d = i.decision;
    const guard = i.guard ? ` Guard: ${humanize(i.guard)}.` : "";
    const decisionText = {
      enforce: "Decision: do what the policy says, on the switch.",
      alert: "Decision: alert only (no enforcement for this level or response).",
      record: "Decision: record only (monitor-only policy).",
      none: "Decision: no action needed.",
      duplicate: "Decision: source already restricted — no second rule.",
      suppressed: "Decision: enforcement wanted but suppressed by a safety guard.",
      failed: "Decision: enforce, but the switch did not confirm the rule.",
    }[d] || `Decision: ${humanize(d)}.`;
    steps.push([el("strong", { text: decisionText }), guard]);
    for (const m of i.mitigations) {
      const verified = m.rules.length && m.rules.every(r => r.verified_at);
      const what = m.kind === "rate_limit" ? `Rate limit ${m.rate_limit_kbps} kbps` : "Drop rule";
      const parts = [];
      if (m.installed_at) parts.push(`installed at ${fmtTime(m.installed_at)}${verified ? ", verified by flow-table read-back" : ""}`);
      if (m.status === "failed") parts.push(`not confirmed by the switch${m.error ? `: ${m.error}` : ""}`);
      if (m.released_at && m.status !== "failed") parts.push(`removed at ${fmtTime(m.released_at)} (${humanize(m.release_reason)})`);
      if (m.status === "installed") parts.push("still active");
      steps.push([`${what} on `, el("strong", { text: m.switch || "?" }), ` (${m.origin}) — ${parts.join("; ")}.`]);
    }
    if (i.recovery_result) {
      const r = String(i.recovery_result);
      steps.push(["Outcome: ", el("strong", { text: r }), i.closed_at ? ` Closed at ${fmtTime(i.closed_at)}.` : r.endsWith(".") ? "" : "."]);
    }
    return el("ol", { class: "steps" }, steps.map(s => el("li", {}, s)));
  }

  async function open(id) {
    try {
      const i = await api("GET", `/api/incidents/${id}`);
      const body = el("div", {}, [
        el("div", { class: "actions" }, [levelPill(i.threat_level), statusPill(...(RESULT[i.status] || [humanize(i.status), ""])),
          el("span", { class: "muted small", text: fmtTime(i.opened_at, true) })]),
        el("p", { text: i.explanation }),
        el("h3", { text: "Decision trail" }),
        trail(i),
        el("hr"),
        kv([
          ["Source", el("span", { class: "mono", text: i.source_ip })], ["Destination", i.destination_ip || "—"],
          ["Detection method", { adaptive_baseline: "Adaptive", group_total: "Several machines together", repeated_bursts: "Repeated bursts" }[i.detection_method] || "Fixed limit"],
          ["Policy", i.policy ? `#${i.policy.id} ${i.policy.name}${i.policy.deleted ? " (deleted)" : ""}` : "—"],
          ["Detected", fmtTime(i.opened_at, true)], ["Closed", fmtTime(i.closed_at, true)],
        ]),
        i.mitigations.some(m => m.rules.length) ? el("p", { class: "muted small", text: "OpenFlow rules: " +
          i.mitigations.flatMap(m => m.rules.map(r => `cookie 0x${r.cookie} prio ${r.priority} (${r.status})`)).join(", ") }) : "",
      ]);
      showDetail(`Incident #${i.id}`, body);
    } catch (e) { toast(e.message, "error"); }
  }
  return { open, RESULT };
})();
