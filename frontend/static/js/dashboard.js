"use strict";
document.body.dataset.ownTopbar = "1";

(() => {
  const { api, el, clear, fmtTime, fmtNum, levelPill, statusPill, refreshTopbar } = SNG;
  const $ = id => document.getElementById(id);
  const setText = (id, v, na) => { const n = $(id); n.textContent = v; n.classList.toggle("na", !!na); };

  function renderOverview(o) {
    const live = o.controller.connected;
    $("ctrl-notice").classList.toggle("hidden", live);
    setText("k-status", live ? "Operational" : "No controller", !live);
    $("k-status-sub").textContent = o.safe_mode ? "safe mode: enforcement off" : "automated enforcement on";
    setText("k-switches", o.switches ?? "n/a", o.switches === null);
    setText("k-hosts", o.hosts ?? "n/a", o.hosts === null);
    setText("k-policies", o.active_policies);
    setText("k-incidents", o.incidents_24h);
    $("k-open").textContent = `${o.open_incidents} open`;
    setText("k-blocked", o.blocked_sources + o.rate_limited_sources);
    $("k-blocked-sub").textContent = `${o.blocked_sources} blocked · ${o.rate_limited_sources} rate-limited`;
    setText("k-warn", o.threat_distribution.warning);
    setText("k-crit", o.threat_distribution.critical);

    const events = clear($("events"));
    if (!o.recent_events.length) {
      events.append(el("li", { class: "empty" }, [el("strong", { text: "No security events recorded" }),
        "Events appear here when the detection engine raises a warning or critical assessment."]));
    }
    for (const e of o.recent_events) {
      events.append(el("li", {}, [
        el("span", { class: "time", text: fmtTime(e.opened_at) }),
        el("div", {}, [levelPill(e.threat_level), " ", el("span", { class: "mono", text: e.source_ip }),
          el("div", { class: "muted small", text: e.explanation })]),
      ]));
    }

    const health = clear($("health"));
    health.append(
      el("li", {}, [statusPill(live ? "Controller reachable" : "Controller unreachable", live ? "good" : "critical"),
        live ? "" : el("span", { class: "muted small", text: ` ${o.controller.error || ""}` })]),
      el("li", {}, statusPill(o.safe_mode ? "Safe mode ON: detection only" : "Automated enforcement enabled",
        o.safe_mode ? "warning" : "info")),
      el("li", { class: "muted small", text: `Updated ${fmtTime(o.generated_at)}` }),
    );
  }

  function pick(series, key) {
    return (series.find(s => s.key === key) || { points: [] }).points;
  }

  async function load() {
    const [o, traffic] = await Promise.all([api("GET", "/api/overview"), api("GET", "/api/traffic?minutes=10&bucket=5")]);
    await refreshTopbar(o);
    renderOverview(o);
    SNGChart.line($("chart-switch"), {
      points: pick(traffic.series, "switch_measured:packets_per_second"), unit: "pkt/s", color: "#338ced",
      label: "Switch-measured packets per second", source: "OpenFlow flow counters",
      emptyText: "Packet rates are computed from OpenFlow flow-counter differences once the controller is polling switches.",
    });
    SNGChart.line($("chart-http"), {
      points: pick(traffic.series, "server_reported:http_requests_per_second"), unit: "req/s", color: "#00a888",
      label: "Server-reported HTTP requests per second", source: "lab web server",
      emptyText: "HTTP request rates are reported by the lab web server once the virtual network is running.",
    });
  }

  SNG.poll(load, 5000);
})();
