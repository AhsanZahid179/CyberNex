"use strict";
document.body.dataset.ownTopbar = "1";

(() => {
  const { api, el, clear, fmtTime, fmtNum, levelPill, statusPill, refreshTopbar, ago, humanize } = SNG;
  const $ = id => document.getElementById(id);
  const setText = (id, v, na) => { const n = $(id); n.textContent = v; n.classList.toggle("na", !!na); };

  function posture(o) {
    const live = o.controller.connected, engine = o.engine && o.engine.running;
    const crit = o.recent_events.some(e => e.status !== "closed" && e.status !== "recovered" && e.threat_level === "critical");
    const restricted = o.blocked_sources + o.rate_limited_sources;
    let state, title, text;
    if (!live || !engine) {
      state = "critical";
      title = !live ? "Controller offline: network is not protected" : "Security engine stopped: no detection";
      text = !live ? (o.controller.error || "The SDN controller is not reachable on the local interface.")
                   : (o.engine.reason || "No engine heartbeat.");
    } else if (o.open_incidents > 0 || crit) {
      state = "warning";
      title = `${o.open_incidents} active threat${o.open_incidents === 1 ? "" : "s"} under assessment`;
      text = o.safe_mode ? "Safe mode is on: threats are detected and recorded but not enforced."
        : restricted ? `${restricted} source${restricted === 1 ? " is" : "s are"} restricted on the switches.`
        : "The engine is gathering evidence before deciding.";
    } else {
      state = "good";
      title = "Network protected · no active threats";
      text = o.safe_mode ? "Monitoring in safe mode (detect only). Enable auto-enforcement in Audit & Settings."
                         : "All switches report to the controller and automated enforcement is on.";
    }
    $("posture").className = `posture state-${state}`;
    $("posture-title").textContent = title;
    $("posture-text").textContent = text;
    $("pf-open").textContent = o.open_incidents;
    $("pf-restricted").textContent = restricted;
    $("pf-cycle").textContent = engine ? fmtNum(o.engine.cycle, 0) : "—";
  }

  function renderOverview(o) {
    const live = o.controller.connected;
    $("ctrl-notice").classList.toggle("hidden", live);
    posture(o);
    setText("k-switches", o.switches ?? "n/a", o.switches === null);
    setText("k-hosts", o.hosts ?? "n/a", o.hosts === null);
    setText("k-policies", o.active_policies);
    setText("k-incidents", o.incidents_24h);
    $("k-open").textContent = `${o.open_incidents} open now`;
    setText("k-blocked", o.blocked_sources + o.rate_limited_sources);
    $("k-blocked-sub").textContent = `${o.blocked_sources} blocked · ${o.rate_limited_sources} rate-limited`;

    const w = o.threat_distribution.warning, c = o.threat_distribution.critical, max = Math.max(w, c, 1);
    $("k-warn").textContent = w; $("k-crit").textContent = c;
    $("b-warn").style.width = `${(w / max) * 100}%`;
    $("b-crit").style.width = `${(c / max) * 100}%`;

    const events = clear($("events"));
    if (!o.recent_events.length) {
      events.append(el("li", { class: "empty" }, [el("strong", { text: "No security events recorded" }),
        "Events appear here when the detection engine raises a warning or critical assessment."]));
    }
    for (const e of o.recent_events) {
      events.append(el("li", { class: `lv-${e.threat_level}` }, [
        el("span", { class: "time", text: fmtTime(e.opened_at), title: new Date(e.opened_at).toLocaleString() }),
        el("span", { class: "rail" }),
        el("div", {}, [
          el("div", { class: "ev-head" }, [levelPill(e.threat_level), el("span", { class: "mono", text: e.source_ip }),
            el("span", { class: "tag", text: humanize(e.status) })]),
          el("div", { class: "ev-text", text: e.explanation })]),
      ]));
    }

    const mit = clear($("active-mit"));
    if (!o.active_mitigations.length) {
      mit.append(el("li", { class: "muted small" }, "No source is restricted right now."));
    }
    for (const m of o.active_mitigations) {
      const left = m.expires_at ? Math.max(0, Math.round((new Date(m.expires_at) - Date.now()) / 1000)) : null;
      mit.append(el("li", {}, [
        statusPill(m.kind === "rate_limit" ? "RATE-LIMIT" : "BLOCK", m.kind === "rate_limit" ? "warning" : "critical"),
        el("div", { class: "h-name" }, [el("span", { class: "mono", text: m.source_ip }),
          el("small", { text: `${m.switch || "?"} · ${m.origin}${m.rate_limit_kbps ? ` · ${m.rate_limit_kbps} kbps` : ""}` })]),
        el("span", { class: "muted small", text: left === null ? "" : `${left}s left` }),
      ]));
    }

    const e = o.engine || {};
    const health = clear($("health"));
    const row = (ok, name, detail, label) => el("li", {}, [
      el("div", { class: "h-name" }, [name, el("small", { text: detail })]),
      statusPill(label || (ok ? "OK" : "DOWN"), ok ? "good" : "critical")]);
    health.append(
      row(live, "SDN controller", live ? `${o.switches} switch(es), ${o.hosts} host(s) learned` : (o.controller.error || "not reachable")),
      row(!!e.running, "Security engine", e.running ? `heartbeat ${fmtNum(e.heartbeat_age_seconds, 1)}s ago · cycle ${e.cycle}` : (e.reason || "not running")),
      row(!!e.stats_fresh, "Switch statistics", e.stats_fresh ? "flow counters fresh (< 5 s)" : "stale or unavailable", e.stats_fresh ? "FRESH" : "STALE"),
      row(!!e.server_metrics, "Web server metrics", e.server_metrics ? "request counters readable" : "lab web server not reporting", e.server_metrics ? "OK" : "N/A"),
      el("li", {}, [el("div", { class: "h-name" }, ["Enforcement mode", el("small", { text: o.safe_mode ? "detections are recorded, never enforced" : "CRITICAL detections are enforced automatically" })]),
        statusPill(o.safe_mode ? "SAFE MODE" : "AUTO", o.safe_mode ? "warning" : "info")]),
    );
    $("updated").textContent = `updated ${ago(o.generated_at)}`;
  }

  function seriesFor(traffic, source, metric) {
    const total = traffic.series.find(s => s.measurement_source === source && s.metric === metric && s.src_ip === null);
    if (!total) return [];
    const times = total.points.map(p => p.t);
    const out = [{ name: "all sources", points: total.points }];
    for (const s of traffic.series.filter(x => x.measurement_source === source && x.metric === metric && x.src_ip)) {
      const m = new Map(s.points.map(p => [p.t, p.v]));
      out.push({ name: s.host_id ? `${s.host_id} (${s.src_ip})` : s.src_ip, points: times.map(t => ({ t, v: m.get(t) || 0 })) });
    }
    return out;
  }

  async function load() {
    const [o, traffic] = await Promise.all([api("GET", "/api/overview"), api("GET", "/api/traffic?minutes=10&bucket=5&by=source&top=4")]);
    await refreshTopbar(o);
    renderOverview(o);
    const sw = seriesFor(traffic, "switch_measured", "packets_per_second");
    const latest = sw.length ? sw[0].points[sw[0].points.length - 1] : null;
    // Only call it "current" when the controller is up and the engine reports fresh switch stats.
    const fresh = latest && o.controller.connected && o.engine && o.engine.running && o.engine.stats_fresh
      && (Date.now() / 1000 - latest.t) < 20;
    setText("k-pps", fresh ? fmtNum(latest.v, 0) : "n/a", !fresh);
    SNGChart.line($("chart-switch"), {
      series: sw, unit: "pkt/s", label: "Switch-measured packets per second", source: "OpenFlow flow counters, 5 s average",
      emptyText: "Packet rates are computed from OpenFlow flow-counter differences once the controller and engine are running.",
    });
    SNGChart.line($("chart-http"), {
      series: seriesFor(traffic, "server_reported", "http_requests_per_second"), unit: "req/s",
      label: "Server-reported HTTP requests per second", source: "lab web server, 5 s average",
      emptyText: "HTTP request rates are reported by the lab web server once the virtual network is running.",
    });
  }

  SNG.poll(load, 5000);
})();
