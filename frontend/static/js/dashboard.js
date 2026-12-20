/* Overview page: protection status, key numbers, traffic and recent attacks. */
"use strict";
(() => {
  const { api, el, clear, fmtTime, fmtNum, levelPill, statusPill, humanize, kv, showDetail } = SNG;
  const $ = id => document.getElementById(id);
  const setText = (id, v, na) => { const n = $(id); n.textContent = v; n.classList.toggle("na", !!na); };
  const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

  const UNITS = { packets_per_second: "pkt/s", bits_per_second: "bit/s", http_requests_per_second: "req/s", failed_logins_per_second: "failed logins/s" };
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
      text = "Start everything with: sudo bash scripts/sentry.sh start. Policies and past incidents are still shown below.";
    } else if (!o.active_policies) {
      state = "warning";
      title = "No active policy: traffic is measured but not checked";
      text = "Add an intent on Intents & Policies so the engine knows what to protect.";
      act = ["Add a policy", "/policies"];
    } else if (o.open_incidents > 0 || restricted) {
      state = "warning";
      title = restricted ? `${plural(restricted, "host")} blocked` : `${plural(o.open_incidents, "possible attack")} being checked`;
      text = restricted ? "The attack was stopped at the switch. Unblock the host when you are ready."
        : o.safe_mode ? "Protection is off: attacks are detected and recorded but not blocked."
        : "Waiting to see whether it is a short burst or a real attack.";
      if (restricted) act = [restricted > 1 ? "See the blocks" : "See the block", "#", () => showBlocks(o.active_mitigations)];
    } else {
      state = o.safe_mode ? "warning" : "good";
      title = o.safe_mode ? "No threats · protection is off" : "Network protected · no threats";
      text = o.safe_mode ? "Attacks will be detected and shown, but not blocked."
                         : "All switches are connected and attackers are blocked automatically.";
      if (o.safe_mode) act = ["Turn protection on", "/policies"];
    }
    $("posture").className = `posture state-${state}`;
    $("posture-title").textContent = title;
    $("posture-text").textContent = text;
    action.classList.toggle("hidden", !act);
    if (act) {
      action.textContent = act[0];
      action.href = act[1];
      action.onclick = act[2] ? ev => { ev.preventDefault(); act[2](); } : null;
    }
  }

  /* Details of every blocked device, in a window on this page. */
  async function showBlocks(list) {
    try {
      const devices = await Promise.all(list.map(m => api("GET", `/api/devices/${m.source_ip}`)));
      const done = async () => { document.getElementById("detail-dialog").close(); await load(); };
      showDetail(list.length > 1 ? "Blocked devices" : "Blocked device",
        el("div", { class: "dev-list" }, devices.map(d => SNG.deviceView(d, { onChange: done }))));
    } catch (e) { SNG.toast(e.message, "error"); }
  }

  /* ------------------------------------------------------------------ indicators */
  function stats(o) {
    setText("k-policies", o.active_policies);
    $("k-policies-sub").textContent = o.active_policies ? (o.safe_mode ? "alert only (protection off)" : "blocking automatically") : "none yet";
    setText("k-incidents", o.incidents_24h);
    $("k-incidents-sub").textContent = o.open_incidents ? `${o.open_incidents} still open` : "last 24 hours";
    setText("k-blocked", o.blocked_sources + o.rate_limited_sources);
    $("k-blocked-sub").textContent = o.rate_limited_sources ? `${o.rate_limited_sources} rate-limited` : "hosts";
  }

  /* ------------------------------------------------------------------ health + restrictions */
  function health(o) {
    const live = o.controller.connected, e = o.engine || {};
    const MARK = { good: "✓", bad: "✕", warn: "!", info: "i" };
    const row = (state, name, detail) => el("li", { class: `ck ${state}` }, [
      el("span", { class: "ck-dot", "aria-hidden": "true", text: MARK[state] }),
      el("span", { class: "ck-name", text: name }),
      el("span", { class: "ck-detail", text: detail })]);
    const measuring = e.running && e.stats_fresh;
    clear($("health")).append(
      row(live ? "good" : "bad", "Network controller", live ? `Connected · ${o.switches} switches, ${o.hosts} hosts` : "Offline: not protecting the network"),
      row(measuring ? "good" : "bad", "Traffic monitoring",
        measuring ? "Running · measured every second" : (e.running ? "No fresh data from the switches" : (e.reason || "Engine stopped"))),
      row(e.detection_mode === "adaptive_baseline" ? "info" : "good", "Detection",
        e.detection_mode === "adaptive_baseline" ? "Adaptive (learns normal traffic)" : "Fixed limits from your policies"),
      row(o.safe_mode ? "warn" : "good", "Automatic blocking", o.safe_mode ? "Off: alerts only" : "On"),
    );

    const mit = clear($("active-mit"));
    if (!o.active_mitigations.length) {
      mit.append(el("li", { class: "quiet" }, [el("span", { class: "quiet-icon", "aria-hidden": "true", text: "✓" }),
        "No host is blocked right now."]));
    }
    for (const m of o.active_mitigations) {
      const left = m.expires_at ? Math.max(0, Math.round((new Date(m.expires_at) - Date.now()) / 1000)) : null;
      const share = left !== null && m.duration_seconds ? Math.min(1, left / m.duration_seconds) : 1;
      const bar = el("div", { class: "bar thin" }, el("span"));
      bar.firstChild.style.width = `${share * 100}%`;
      mit.append(el("li", {}, [
        el("div", { class: "r-top" }, [
          statusPill(m.kind === "rate_limit" ? "Slowed" : "Blocked", m.kind === "rate_limit" ? "warning" : "critical"),
          el("button", { class: "link-btn r-who", type: "button", title: "Show details", text: who(m), onclick: () => showBlocks([m]) }),
          el("span", { class: "r-left", text: left === null ? "until unblocked" : `${left}s left` })]),
        left === null ? "" : bar,
        el("div", { class: "r-sub", text: `${m.source_ip} · switch ${m.switch || "?"} · ${m.origin}${m.rate_limit_kbps ? ` · ${m.rate_limit_kbps} kbps` : ""}` })]));
    }
  }

  /* ------------------------------------------------------------------ events */
  function outcome(e) {
    if (e.decision === "failed") return statusPill("Enforcement failed", "critical");
    if (e.status === "mitigated") return statusPill("Restricted", "info");
    if (e.status === "recovered") return statusPill("Recovered", "good");
    if (e.decision === "suppressed") return statusPill(e.guard === "safe_mode" ? "Alert only · protection off" : `Alert only · ${humanize(e.guard)}`, "warning");
    if (e.status === "open") return statusPill("Under assessment", "");
    return statusPill(humanize(e.status) || "—", "");
  }

  function summary(e) {
    const what = e.observed_value !== null && e.threshold !== null
      ? `${fmtRate(e.observed_value, e.metric)} against a ${fmtRate(e.threshold, e.metric)} limit` : humanize(e.metric);
    if (e.detection_method === "group_total") return `${what} (with other machines)`;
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
        el("td", { class: "nowrap" }, [el("strong", { text: who(e) }), el("span", { class: "mono muted tiny", text: `  ${e.source_ip}` })]),
        el("td", { class: "ev-what", text: summary(e) }),
        el("td", {}, levelPill(e.threat_level)),
        el("td", {}, outcome(e))]);
      tr.addEventListener("click", () => openEvent(e));
      tr.addEventListener("keydown", ev => { if (ev.key === "Enter") openEvent(e); });
      rows.append(tr);
    }
  }

  /* ------------------------------------------------------------------ traffic chart */
  let view = "switch";
  const CAPTIONS = {
    switch: ["Network traffic", "Packets per second sent by each host, measured on the switches · last 10 minutes"],
    http: ["Web requests (HTTP)", "Requests per second each client makes to the web server · last 10 minutes"],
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
    posture(o); stats(o); health(o); events(o);

    const sw = seriesFor(traffic, "switch_measured", "packets_per_second");
    const latest = sw.length ? sw[0].points[sw[0].points.length - 1] : null;
    // Only call it "now" when the controller is up and the engine reports fresh switch stats.
    const fresh = latest && o.controller.connected && o.engine && o.engine.running && o.engine.stats_fresh
      && (Date.now() / 1000 - latest.t) < 20;
    setText("k-pps", fresh ? fmtNum(latest.v, 0) : "n/a", !fresh);
    SNGChart.line($("chart-switch"), { height: 320,
      series: sw, unit: "pkt/s", label: "Switch-measured packets per second", source: "OpenFlow flow counters, 5 s average",
      emptyText: "Packet rates are computed from OpenFlow flow-counter differences once the controller and engine are running.",
    });
    SNGChart.line($("chart-http"), { height: 320,
      series: seriesFor(traffic, "server_reported", "http_requests_per_second"), unit: "req/s",
      label: "Server-reported HTTP requests per second", source: "lab web server, 5 s average",
      emptyText: "HTTP request rates are reported by the lab web server once the virtual network is running.",
    });
  }

  SNG.poll(load, 5000);
})();
