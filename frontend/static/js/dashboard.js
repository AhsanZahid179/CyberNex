"use strict";
document.body.dataset.ownTopbar = "1";

(() => {
  const { api, el, clear, fmtTime, fmtNum, levelPill, statusPill, refreshTopbar, ago, humanize, kv, showDetail } = SNG;
  const $ = id => document.getElementById(id);
  const setText = (id, v, na) => { const n = $(id); n.textContent = v; n.classList.toggle("na", !!na); };
  const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

  const UNITS = { packets_per_second: "pkt/s", bits_per_second: "bit/s", http_requests_per_second: "req/s" };
  const fmtRate = (v, metric) => metric === "bits_per_second"
    ? `${fmtNum(v / 1e6, 2)} Mbit/s` : `${fmtNum(v, 0)} ${UNITS[metric] || ""}`.trim();
  const who = x => x.source_host ? `${x.source_host}` : x.source_ip;

  /* ------------------------------------------------------------------ status banner */
  function posture(o) {
    const live = o.controller.connected, engine = o.engine && o.engine.running;
    const restricted = o.blocked_sources + o.rate_limited_sources;
    const action = $("posture-action");
    let state, title, text, act = null;
    if (!live || !engine) {
      state = "critical";
      title = !live ? "Controller offline: the network is not protected" : "Security engine stopped: nothing is being detected";
      text = !live ? (o.controller.error || "The SDN controller is not reachable on the local interface.")
                   : (o.engine.reason || "No engine heartbeat.") + " Start it with: sudo bash scripts/sentry.sh start";
    } else if (!o.active_policies) {
      state = "warning";
      title = "No active policy: traffic is measured but not checked";
      text = "Add an intent on Intents & Policies so the engine knows what to protect.";
      act = ["Add a policy", "/policies"];
    } else if (o.open_incidents > 0) {
      state = "warning";
      title = `${plural(o.open_incidents, "active threat")} under assessment`;
      text = o.safe_mode ? "Safe mode is on: threats are detected and recorded but not blocked."
        : restricted ? `${plural(restricted, "source")} restricted on the switches.`
        : "The engine is gathering evidence before deciding.";
    } else {
      state = "good";
      title = "Network protected · no active threats";
      text = o.safe_mode ? "Safe mode is on: attacks will be detected and alerted, but not blocked."
                         : "All switches report to the controller and automatic enforcement is on.";
      if (o.safe_mode) act = ["Turn on enforcement", "/audit"];
    }
    $("posture").className = `posture state-${state}`;
    $("posture-title").textContent = title;
    $("posture-text").textContent = text;
    action.classList.toggle("hidden", !act);
    if (act) { action.textContent = act[0]; action.href = act[1]; }
  }

  /* ------------------------------------------------------------------ indicators */
  function stats(o) {
    const live = o.controller.connected;
    setText("k-network", live ? `${o.switches} · ${o.hosts}` : "n/a", !live);
    $("k-network-sub").textContent = live ? "switches · hosts" : "controller offline";
    setText("k-policies", o.active_policies);
    $("k-policies-sub").textContent = o.active_policies ? (o.safe_mode ? "alert only" : "enforcing") : "add one";
    setText("k-incidents", o.incidents_24h);
    $("k-incidents-sub").textContent = `${o.threat_distribution.critical} critical · ${o.open_incidents} open`;
    setText("k-blocked", o.blocked_sources + o.rate_limited_sources);
    $("k-blocked-sub").textContent = `${o.blocked_sources} blocked · ${o.rate_limited_sources} limited`;
  }

  /* ------------------------------------------------------------------ health + restrictions */
  function health(o) {
    const live = o.controller.connected, e = o.engine || {};
    const row = (state, name, detail) => el("li", { class: `ck ${state}` }, [
      el("span", { class: "ck-dot", "aria-hidden": "true" }),
      el("span", { class: "ck-name", text: name }),
      el("span", { class: "ck-detail", text: detail })]);
    clear($("health")).append(
      row(live ? "good" : "bad", "SDN controller", live ? `${o.switches} switches connected` : "offline"),
      row(e.running ? "good" : "bad", "Security engine", e.running ? `cycle ${fmtNum(e.cycle, 0)}` : (e.reason || "stopped")),
      row(e.stats_fresh ? "good" : "bad", "Switch statistics", e.stats_fresh ? "fresh" : "stale"),
      row(e.server_metrics ? "good" : "warn", "Web server metrics", e.server_metrics ? "reporting" : "not reporting"),
      row(e.detection_mode === "adaptive_baseline" ? "info" : "good", "Detection",
        e.detection_mode === "adaptive_baseline" ? "adaptive baseline" : "fixed threshold"),
      row(o.safe_mode ? "warn" : "good", "Enforcement", o.safe_mode ? "safe mode (alert only)" : "automatic"),
    );
    $("updated").textContent = `updated ${ago(o.generated_at)}`;

    const mit = clear($("active-mit"));
    if (!o.active_mitigations.length) {
      mit.append(el("li", { class: "quiet" }, [el("span", { class: "quiet-icon", "aria-hidden": "true", text: "✓" }),
        "No source is restricted right now."]));
    }
    for (const m of o.active_mitigations) {
      const left = m.expires_at ? Math.max(0, Math.round((new Date(m.expires_at) - Date.now()) / 1000)) : null;
      const share = left !== null && m.duration_seconds ? Math.min(1, left / m.duration_seconds) : 1;
      const bar = el("div", { class: "bar thin" }, el("span"));
      bar.firstChild.style.width = `${share * 100}%`;
      mit.append(el("li", {}, [
        el("div", { class: "r-top" }, [
          statusPill(m.kind === "rate_limit" ? "Rate-limited" : "Blocked", m.kind === "rate_limit" ? "warning" : "critical"),
          el("span", { class: "r-who" }, [el("strong", { text: who(m) }), el("span", { class: "mono muted", text: ` ${m.source_ip}` })]),
          el("span", { class: "r-left", text: left === null ? "manual" : `${left}s` })]),
        bar,
        el("div", { class: "r-sub", text: `${m.switch || "?"} · ${m.origin}${m.rate_limit_kbps ? ` · ${m.rate_limit_kbps} kbps` : ""}` })]));
    }
  }

  /* ------------------------------------------------------------------ events */
  function outcome(e) {
    if (e.decision === "failed") return statusPill("Enforcement failed", "critical");
    if (e.status === "mitigated") return statusPill("Restricted", "info");
    if (e.status === "recovered") return statusPill("Recovered", "good");
    if (e.decision === "suppressed") return statusPill(e.guard === "safe_mode" ? "Alert only · safe mode" : `Alert only · ${humanize(e.guard)}`, "warning");
    if (e.status === "open") return statusPill("Under assessment", "");
    return statusPill(humanize(e.status) || "—", "");
  }

  function summary(e) {
    const what = e.observed_value !== null && e.threshold !== null
      ? `${fmtRate(e.observed_value, e.metric)} against a ${fmtRate(e.threshold, e.metric)} limit` : humanize(e.metric);
    return e.detection_method === "adaptive_baseline" ? `${what} (adaptive baseline)` : what;
  }

  function openEvent(e) {
    const body = el("div", {}, [
      kv([["Source", `${who(e)} (${e.source_ip})`], ["Level", levelPill(e.threat_level)],
        ["Opened", fmtTime(e.opened_at, true)], ["Closed", e.closed_at ? fmtTime(e.closed_at, true) : "still open"],
        ["Measured", summary(e)], ["Outcome", outcome(e)]]),
      el("h3", { class: "detail-h", text: "Explanation" }),
      el("p", { class: "detail-p", text: e.explanation || "—" })]);
    if (e.recovery_result) body.append(el("h3", { class: "detail-h", text: "Recovery" }), el("p", { class: "detail-p", text: e.recovery_result }));
    body.append(el("p", {}, el("a", { href: "/incidents", text: "Open the Incidents page for the full decision trail →" })));
    showDetail(`Incident #${e.id}`, body);
  }

  function events(o) {
    const rows = clear($("events"));
    if (!o.recent_events.length) {
      rows.append(SNG.emptyRow(5, "No security events yet", "Events appear here when traffic crosses a policy's warning or critical level."));
      return;
    }
    for (const e of o.recent_events.slice(0, 6)) {
      const tr = el("tr", { class: "clickable", tabindex: "0", title: "Show details" }, [
        el("td", { class: "nowrap muted", text: fmtTime(e.opened_at) }),
        el("td", {}, levelPill(e.threat_level)),
        el("td", { class: "nowrap" }, [el("strong", { text: who(e) }), el("div", { class: "mono muted tiny", text: e.source_ip })]),
        el("td", { class: "ev-what", text: summary(e) }),
        el("td", {}, outcome(e))]);
      tr.addEventListener("click", () => openEvent(e));
      tr.addEventListener("keydown", ev => { if (ev.key === "Enter") openEvent(e); });
      rows.append(tr);
    }
  }

  /* ------------------------------------------------------------------ traffic chart */
  let view = "switch";
  const CAPTIONS = {
    switch: ["Network traffic by source", "Packets per second per source, measured from OpenFlow flow counters on the switches (last 10 minutes)."],
    http: ["HTTP requests at the web server", "Requests per second per client, reported by the lab web server (last 10 minutes)."],
  };
  for (const b of document.querySelectorAll(".seg [data-view]")) {
    b.addEventListener("click", () => {
      view = b.dataset.view;
      for (const x of document.querySelectorAll(".seg [data-view]")) {
        x.classList.toggle("on", x === b); x.setAttribute("aria-selected", x === b ? "true" : "false");
      }
      $("chart-switch").classList.toggle("hidden", view !== "switch");
      $("chart-http").classList.toggle("hidden", view !== "http");
      $("chart-title").textContent = CAPTIONS[view][0];
      $("chart-caption").textContent = CAPTIONS[view][1];
    });
  }

  function seriesFor(traffic, source, metric) {
    const total = traffic.series.find(s => s.measurement_source === source && s.metric === metric && s.src_ip === null);
    if (!total) return [];
    const times = total.points.map(p => p.t);
    const out = [{ name: "all sources", points: total.points }];
    for (const s of traffic.series.filter(x => x.measurement_source === source && x.metric === metric && x.src_ip)) {
      const m = new Map(s.points.map(p => [p.t, p.v]));
      out.push({ name: s.host_id || s.src_ip, points: times.map(t => ({ t, v: m.get(t) || 0 })) });
    }
    return out;
  }

  async function load() {
    const [o, traffic] = await Promise.all([api("GET", "/api/overview"), api("GET", "/api/traffic?minutes=10&bucket=5&by=source&top=4")]);
    await refreshTopbar(o);
    $("ctrl-notice").classList.toggle("hidden", o.controller.connected);
    posture(o); stats(o); health(o); events(o);

    const sw = seriesFor(traffic, "switch_measured", "packets_per_second");
    const latest = sw.length ? sw[0].points[sw[0].points.length - 1] : null;
    // Only call it "now" when the controller is up and the engine reports fresh switch stats.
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
