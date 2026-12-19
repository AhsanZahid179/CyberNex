/* Live Demo page: one attack on the Rydex website, from first request to recovery.
 * Every number comes from /api/demo and /api/traffic. The moving dots show which paths carry
 * traffic right now; they illustrate the state and are not individual packets. */
"use strict";
(() => {
  const { api, el, clear, fmtNum, toast, confirmAction, kv } = SNG;
  const $ = id => document.getElementById(id);
  const NS = "http://www.w3.org/2000/svg";
  let state = null;
  let acting = false;

  const last = () => state && state.runs.length ? state.runs[state.runs.length - 1] : null;
  const running = r => !!r && (r.status === "running" || r.status === "preparing");
  const attacking = r => !!r && r.status === "running" && state.now >= r.attack_at;
  const restricted = r => !!r && !!r.blocked_at && !r.released_at;
  const ms = v => v === null || v === undefined ? "—" : `${fmtNum(v, v < 10 ? 1 : 0)} ms`;
  const secs = v => `${v.toFixed(1)} s`;
  const clock = t => SNG.fmtTime(new Date(t * 1000).toISOString());

  async function act(fn) {
    if (acting) return;
    acting = true;
    try { const s = await fn(); if (s && s.runs) state = s; } catch (e) { toast(e.message, "error"); }
    acting = false;
    await refresh();
  }

  /* ---------- controls ---------- */
  async function setProtection(on) {
    if (on && !await confirmAction("Turn protection on?", "SENTRY-NG will block attackers automatically on the switches.", "Turn on")) return null;
    await api("PUT", "/api/settings", { safe_mode: !on, confirm: true });
    SNG.refreshTopbar();
    return null;
  }
  async function startSneaky() {
    if (state.detection_mode !== "adaptive_baseline") {
      if (!await confirmAction("Turn on adaptive detection?", "The sneaky attack stays below the fixed limit. Adaptive detection first learns what is normal for each machine, then spots the change.", "Turn on and start")) return null;
      await api("PUT", "/api/settings", { detection_mode: "adaptive_baseline", confirm: true });
    }
    return api("POST", "/api/demo/start", { scenario: "sneaky" });
  }
  const createPolicy = () => api("POST", "/api/policies", {
    name: "Rydex website protection", target: "web_server", metric: "http_requests_per_second", threshold: 50,
    duration_seconds: 3, response: "temporary_block", block_duration_seconds: 30, enabled: true,
  }).then(() => toast("Website policy created", "success"));

  $("btn-flood").onclick = () => act(() => api("POST", "/api/demo/start", { scenario: "flood" }));
  $("btn-sneaky").onclick = () => act(startSneaky);
  $("btn-stop").onclick = () => act(() => api("POST", "/api/demo/stop", {}));
  $("btn-visitors").onclick = () => act(() => api("POST", "/api/demo/visitors", { on: !state.visitors_on }));
  $("btn-fixed").onclick = () => act(async () => { await api("PUT", "/api/settings", { detection_mode: "fixed_threshold" }); });
  $("opt-hold").onchange = ev => act(async () => { await api("PUT", "/api/settings", { hold_blocks: ev.target.checked }); });
  $("btn-print").onclick = () => window.print();
  $("btn-full").onclick = async () => {
    try { await (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen()); }
    catch (_) { toast("Press F11 for full screen", ""); }
  };
  document.addEventListener("fullscreenchange", () => {
    document.body.classList.toggle("present", !!document.fullscreenElement);
    $("btn-full").textContent = document.fullscreenElement ? "Exit full screen" : "Full screen";
  });
  $("prot-on").onclick = () => act(() => setProtection(true));
  $("prot-off").onclick = () => act(() => setProtection(false));

  function drawControls() {
    const r = last(), ready = state.lab && state.controller && state.engine && !!state.policy;
    const can = ready && !running(r) && !state.busy;
    $("btn-flood").disabled = !can;
    $("btn-sneaky").disabled = !can;
    $("btn-stop").disabled = !running(r);
    $("btn-visitors").disabled = !state.lab;
    $("btn-visitors").textContent = state.visitors_on ? "Stop visitors" : "Start visitors";
    for (const [id, on] of [["prot-on", state.protection], ["prot-off", !state.protection]]) {
      $(id).className = on ? "on" : "";
      $(id).setAttribute("aria-pressed", String(on));
      $(id).disabled = running(r);
    }
    const p = state.policy;
    $("demo-hint").textContent = !running(r) && state.busy ? state.busy
      : p ? `Policy: more than ${fmtNum(p.limit)} requests/s for ${p.seconds} s → ${p.response === "temporary_block" ? (state.hold_blocks ? "block until you unblock it" : `block for ${p.block_seconds} s`) : SNG.humanize(p.response)}.` : "";

    const adaptive = state.detection_mode === "adaptive_baseline";
    if (adaptive && p && !(state.busy && !running(r))) $("demo-hint").textContent += ` Adaptive detection is on, so the limit can drop to ${fmtNum(p.limit / 2)}.`;
    $("btn-fixed").classList.toggle("hidden", !adaptive || running(r));
    $("opt-hold").checked = state.hold_blocks;
    $("opt-hold").disabled = running(r);
    const box = clear($("demo-setup"));
    let msg = null, button = null;
    if (!state.lab) msg = state.lab_error;
    else if (!state.controller) msg = "The SDN controller is offline, so nothing can be blocked. Restart SENTRY-NG.";
    else if (!state.engine) msg = "The security engine is not running, so nothing will be detected. Restart SENTRY-NG.";
    else if (!state.policy) {
      msg = "No policy protects the website yet.";
      button = el("button", { class: "primary small", type: "button", text: "Create it: 50 requests/s, block 30 s", onclick: () => act(createPolicy) });
    }
    box.classList.toggle("hidden", !msg);
    if (msg) box.append(el("strong", { text: msg }), button || "");
  }

  /* ---------- attack → recovery tracker ---------- */
  function steps(r) {
    const name = `${r ? r.source_host : "The attacker"}`;
    if (!r) return [
      ["Attack", "A lab machine floods Rydex with fake requests."], ["Detected", "The request rate goes over the limit."],
      ["Decided", "The policy says what to do."], ["Blocked", "The switch drops the attacker's traffic."],
      ["Recovered", "The block is lifted when it ends."]].map(([t, d]) => ({ t, d, cls: "" }));
    const since = t => t && r.attack_at ? `+${secs(Math.max(0, t - r.attack_at))}` : "";
    const over = !!r.ended_at, off = !r.protection && !r.blocked_at;
    const out = [];
    const started = r.started_at && state.now >= r.attack_at;
    out.push({ t: "Attack", at: started ? clock(r.attack_at) : "", cls: started ? "bad" : "now",
      d: !r.started_at ? "Measuring normal visits first…"
        : !started ? `${name} is behaving normally while its usual rate is learned.`
          : `${name} (${r.source_ip}) sends fake requests${r.peak_rps ? `, up to ${fmtNum(r.peak_rps, 0)} per second` : ""}.` });
    out.push({ t: "Detected", at: since(r.detected_at), cls: r.detected_at ? "warn" : over ? "miss" : started ? "now" : "",
      d: r.detected_at ? `${fmtNum(r.observed, 0)} requests/s measured; the limit is ${fmtNum(r.limit, 0)}.`
        : over ? "The limit was not crossed." : "Counting requests from every machine." });
    out.push({ t: "Decided", at: since(r.decided_at), cls: r.decided_at ? "warn" : r.detected_at && off ? "miss" : r.detected_at && !over ? "now" : "",
      d: r.decided_at ? `Over the limit long enough: ${r.kind === "rate_limit" ? "slow down" : "block"} ${name}.`
        : off && r.detected_at ? "Protection is off: alert only." : "Checking it is sustained, not a short spike." });
    out.push({ t: "Blocked", at: since(r.blocked_at), cls: r.blocked_at ? "good" : off && r.detected_at ? "miss" : r.decided_at ? "now" : "",
      d: r.blocked_at ? `Rule confirmed on switch ${r.switch}${r.held ? "" : ` for ${r.block_seconds} s`}. ${fmtNum(r.requests_failed, 0)} requests failed.`
        : off ? "Nothing was blocked. Every fake request gets through." : "Installing a rule on the attacker's switch." });
    const left = restricted(r) && !r.held ? Math.max(0, Math.ceil(r.blocked_at + r.block_seconds - state.now)) : null;
    out.push({ t: "Recovered", at: r.blocked_at ? since(r.closed_at) : "", cls: r.closed_at && r.blocked_at ? "good" : r.closed_at && over ? "miss" : r.blocked_at ? "now" : "",
      d: r.closed_at ? (r.blocked_at ? "Block lifted, traffic is normal, incident closed." : "The attack ended by itself.")
        : restricted(r) && r.held ? "Stays blocked until you unblock it."
        : left !== null ? `Block lifts in ${left} s.` : r.released_at ? "Block lifted. Checking traffic stays normal." : "Normal access returns after the block." });
    return out;
  }
  function drawTrack() {
    const box = clear($("track"));
    const mark = { bad: "!", warn: "✓", good: "✓", miss: "–" };
    steps(last()).forEach((s, i) => box.append(el("li", { class: s.cls }, [
      el("span", { class: "track-dot", text: mark[s.cls] || String(i + 1) }),
      el("div", { class: "track-title" }, [s.t, el("span", { class: "track-at", text: s.at || "" })]),
      el("p", { text: s.d })])));
  }

  /* ---------- live map ---------- */
  const P = { tester: [120, 80], client_2: [120, 290], s1: [315, 185], s2: [515, 185], server: [700, 80], client_3: [585, 320], client_4: [725, 320] };
  const s = (tag, attrs, text) => {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const map = {};
  function buildMap() {
    const svg = s("svg", { viewBox: "20 10 780 350", role: "img", "aria-label": "Attacker and visitors reaching the Rydex website through switches s1 and s2" });
    for (const [a, b] of [["tester", "s1"], ["client_2", "s1"], ["s1", "s2"], ["s2", "server"], ["client_3", "s2"], ["client_4", "s2"]]) {
      const line = s("line", { x1: P[a][0], y1: P[a][1], x2: P[b][0], y2: P[b][1], class: "dm-link" });
      svg.append(line);
      if (a === "tester") map.attackLink = line;
    }
    map.dots = s("g", {});
    svg.append(map.dots);
    const box = (key, w, title, sub, cls) => {
      const g = s("g", { class: `dm-node ${cls}`, transform: `translate(${P[key][0] - w / 2},${P[key][1] - 27})` });
      const subNode = s("text", { x: w / 2, y: 41, class: "dm-sub" }, sub);
      g.append(s("rect", { width: w, height: 54, rx: 12 }), s("text", { x: w / 2, y: 23, class: "dm-title" }, title), subNode);
      svg.append(g);
      return { g, sub: subNode };
    };
    map.tester = box("tester", 160, "Attacker", "tester · 10.0.0.66", "");
    box("client_2", 160, "Visitor", "client_2", "ok");
    box("s1", 100, "Switch s1", "OpenFlow", "sw");
    box("s2", 100, "Switch s2", "OpenFlow", "sw");
    map.server = box("server", 170, "Rydex website", "10.0.0.10", "ok");
    box("client_3", 120, "Visitor", "client_3", "ok");
    box("client_4", 120, "Visitor", "client_4", "ok");
    map.stop = s("g", { class: "dm-stop", transform: "translate(242,146)" });
    map.stop.append(s("circle", { r: 15 }), s("path", { d: "M-6 -6L6 6M6 -6L-6 6" }));
    map.label = s("text", { x: 130, y: 38, class: "dm-label" }, "");
    svg.append(map.stop, map.label);
    clear($("demo-map")).append(svg);
  }
  function drawMap() {
    const r = last(), cut = restricted(r), hot = attacking(r);
    map.tester.g.setAttribute("class", `dm-node ${cut ? "blocked" : hot ? "bad" : ""}`);
    map.attackLink.setAttribute("class", `dm-link ${cut || hot ? "bad" : ""}`);
    map.stop.setAttribute("class", `dm-stop ${cut ? "" : "hidden"}`);
    map.label.textContent = cut ? `${r.kind === "rate_limit" ? "SLOWED" : "BLOCKED"} AT SWITCH ${r.switch.toUpperCase()}` : hot ? "ATTACKING" : "";
    map.server.g.setAttribute("class", `dm-node ${hot && !cut ? "warn" : "ok"}`);
    map.server.sub.textContent = hot && !cut ? "under attack" : "10.0.0.10";
  }
  const ROUTES = [
    { kind: "good", path: ["client_2", "s1", "s2", "server"], every: 900, on: () => state.visitors_on },
    { kind: "good", path: ["client_3", "s2", "server"], every: 1100, on: () => state.visitors_on },
    { kind: "good", path: ["client_4", "s2", "server"], every: 1300, on: () => state.visitors_on },
    { kind: "bad", path: ["tester", "s1", "s2", "server"], every: 70, on: () => attacking(last()) && !restricted(last()) },
    { kind: "bad", path: ["tester", "stop"], every: 160, on: () => attacking(last()) && restricted(last()) },
  ];
  P.stop = [242, 146];
  let dots = [];
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function animate(now) {
    if (state && !calm) {
      for (const route of ROUTES) {
        if (route.on() && now - (route.lastAt || 0) > route.every) {
          route.lastAt = now;
          const node = s("circle", { r: route.kind === "bad" ? 4 : 5, class: `dm-dot ${route.kind}`, cx: -20, cy: -20 });
          map.dots.append(node);
          dots.push({ node, pts: route.path.map(k => P[k]), born: now });
        }
      }
      dots = dots.filter(d => {
        let dist = (now - d.born) * 0.32;
        for (let i = 1; i < d.pts.length; i++) {
          const [x0, y0] = d.pts[i - 1], [x1, y1] = d.pts[i], len = Math.hypot(x1 - x0, y1 - y0);
          if (dist < len) {
            d.node.setAttribute("cx", x0 + (x1 - x0) * dist / len);
            d.node.setAttribute("cy", y0 + (y1 - y0) * dist / len);
            return true;
          }
          dist -= len;
        }
        d.node.remove();
        return false;
      });
    }
    requestAnimationFrame(animate);
  }

  /* ---------- website and visitor speed ---------- */
  let sitePort = null;
  function drawSite() {
    if (state.site_port !== sitePort) {
      sitePort = state.site_port;
      const box = clear($("site-frame")), link = $("site-link");
      link.classList.toggle("hidden", !sitePort);
      if (sitePort) {
        const url = `http://${location.hostname}:${sitePort}/`;
        link.href = url;
        box.append(el("iframe", { src: url, title: "Rydex website, served through the protected network", sandbox: "allow-scripts", tabindex: "-1" }));
      } else box.append(el("div", { class: "empty" }, [el("strong", { text: "Website preview" }), "Available when the lab is running."]));
    }
    const recent = state.visitor_points.filter(p => p.t > state.now - 4);
    const good = recent.filter(p => p.ms !== null), failed = recent.some(p => p.failed);
    const v = good.length ? good[good.length - 1].ms : null;
    const [text, cls] = !state.visitors_on ? ["No visitors", ""] : v === null ? (recent.length ? ["Not loading", "critical"] : ["Measuring", ""])
      : failed || v > 400 ? ["Very slow", "critical"] : v > 100 ? ["Slow", "warning"] : ["Fast", "good"];
    $("visit-ms").textContent = state.visitors_on ? ms(v) : "—";
    $("visit-ms").className = `visit-ms ${cls}`;
    const pill = $("visit-pill");
    pill.className = `pill ${cls}`;
    pill.lastElementChild.textContent = text;
  }

  /* ---------- charts, report, comparison ---------- */
  function drawCharts(traffic) {
    const series = traffic.series.filter(x => x.metric === "http_requests_per_second" && x.src_ip)
      
      .map(x => ({ name: x.host_id || x.src_ip, points: x.points, color: { "10.0.0.66": 6, "10.0.0.2": 0, "10.0.0.3": 1, "10.0.0.4": 3 }[x.src_ip] }));
    SNGChart.line($("chart-rps"), { series, unit: "requests/s", label: "Requests per second by machine", source: "counted by the web server", legend: true,
      threshold: state.policy ? state.policy.limit : null, emptyTitle: "No requests yet", emptyText: "Start visitors or an attack." });
    SNGChart.line($("chart-ms"), { series: [{ name: "page load time", points: state.visitor_points.filter(p => p.ms !== null).map(p => ({ t: p.t, v: p.ms })) }],
      unit: "ms", label: "Page load time", source: "measured by client_2", emptyTitle: "No visits yet", emptyText: "Start visitors or an attack." });
  }
  function drawReport() {
    const box = clear($("report")), r = last();
    $("report-link").classList.toggle("hidden", !(r && r.incident_id));
    $("btn-print").classList.toggle("hidden", !(r && r.ended_at));
    if (!r || !r.started_at) {
      box.append(el("div", { class: "empty" }, [el("strong", { text: "No attack yet" }), "The report fills in as the attack happens."]));
      return;
    }
    const delta = t => t ? `${clock(t)} (${secs(Math.max(0, t - r.attack_at))} after the attack began)` : "—";
    const verdict = r.blocked_at ? ["good", `Attack stopped in ${secs(r.blocked_at - r.attack_at)}`]
      : r.ended_at ? ["critical", r.detected_at ? "Detected but not stopped: protection was off" : "Attack ended without an alert"]
        : ["warning", "Attack in progress"];
    if (r.ended_at && !r.blocked_at && r.protection && r.detected_at) verdict[1] = "Detected, but the attack ended before a block";
    box.append(el("div", { class: `notice ${verdict[0]} verdict` }, el("strong", { text: verdict[1] })), kv([
      ["Attacker", `${r.source_host} · ${r.source_ip}`],
      ["Peak rate", r.peak_rps ? `${fmtNum(r.peak_rps, 0)} requests/s${r.limit ? ` (limit ${fmtNum(r.limit, 0)})` : ""}` : "—"],
      ["Pages hit", r.pages.length ? r.pages.map(p => `${p.path} ×${p.hits.toLocaleString()}`).join(", ") : "—"],
      ["Reached the website", `${r.requests_reached.toLocaleString()} requests`],
      ["Failed for the attacker", `${r.requests_failed.toLocaleString()} requests`],
      ["Detected", delta(r.detected_at)],
      ["Blocked", r.blocked_at ? `${delta(r.blocked_at)}, on switch ${r.switch}` : "Not blocked"],
      ["Access restored", r.released_at ? clock(r.released_at) : restricted(r) ? "Still blocked" : "—"],
      ["OpenFlow rule", r.rule ? el("span", { class: "mono", text: `cookie 0x${r.rule.cookie} · priority ${r.rule.priority}` }) : "—"],
    ]));
    if (r.explanation) box.append(el("details", {}, [el("summary", { text: "Engine's own explanation" }), el("p", { class: "muted small", text: r.explanation })]));
  }
  let reportKey = "";
  function drawCompare() {
    const done = state.runs.filter(r => r.ended_at && r.scenario === "flood" && r.status === "finished");
    const pick = f => done.filter(f).pop();
    const off = pick(r => !r.blocked_at && !r.protection), on = pick(r => !!r.blocked_at);
    const box = clear($("compare"));
    if (!off && !on) {
      box.append(el("div", { class: "empty" }, [el("strong", { text: "Run the same attack twice" }), "Once with protection off, once with it on."]));
      return;
    }
    const row = (name, f) => el("tr", {}, [el("td", { text: name }), el("td", { class: "num", text: off ? f(off) : "not run yet" }), el("td", { class: "num", text: on ? f(on) : "not run yet" })]);
    box.append(el("div", { class: "table-wrap" }, el("table", { class: "compare" }, [
      el("thead", {}, el("tr", {}, [el("th", { text: "Same attack" }), el("th", { class: "num", text: "Protection off" }), el("th", { class: "num", text: "Protection on" })])),
      el("tbody", {}, [
        row("Website under attack for", r => r.exposed_seconds === null ? "—" : secs(r.exposed_seconds)),
        row("Fake requests that got through", r => r.requests_reached.toLocaleString()),
        row("Page load before the attack", r => ms(r.visit_ms_before)),
        row("Page load while attacked", r => ms(r.visit_ms_attack)),
        row("Page load once blocked", r => r.blocked_at ? ms(r.visit_ms_after) : "never blocked"),
      ])])), el("p", { class: "muted small", text: "Latest complete run of each, measured by client_2, which shares the attacker's link." }));
  }

  /* ---------- the device behind the attack ---------- */
  let access = null;  // result of the last access check, and the block state it was made in
  let testing = false, pressing = false;
  // the card is redrawn every second: never swap a button out between press and release
  $("device").addEventListener("pointerdown", () => { pressing = true; });
  for (const ev of ["pointerup", "pointercancel"]) window.addEventListener(ev, () => setTimeout(() => { pressing = false; }, 50));
  async function drawDevice(r) {
    const box = $("device"), show = !!r && !!r.detected_at;
    box.classList.toggle("hidden", !show);
    if (!show) { clear(box); access = null; return; }
    const d = await api("GET", `/api/devices/${r.source_ip}`);
    if (pressing) return;
    if (access && access.block !== (d.block ? d.block.id : 0)) access = null;
    const check = el("button", { type: "button", class: "small", id: "btn-probe", disabled: testing, text: testing ? "Testing…" : "Test its access", onclick: async ev => {
      testing = true; access = null; ev.target.disabled = true; ev.target.textContent = "Testing…";
      try { access = { ...await api("POST", "/api/demo/probe", {}), block: d.block ? d.block.id : 0 }; } catch (e) { toast(e.message, "error"); }
      testing = false;
      drawDevice(r);
    } });
    const focused = box.contains(document.activeElement) ? document.activeElement.id : "";
    clear(box).append(SNG.deviceView(d, { onChange: refresh, extra: [check,
      access ? SNG.statusPill(access.reached ? `Can open Rydex (${ms(access.ms)})` : "Cannot open Rydex", access.reached ? "warning" : "good") : ""] }));
    if (focused && $(focused)) $(focused).focus({ preventScroll: true });
  }

  async function refresh() {
    const [st, traffic] = await Promise.all([api("GET", "/api/demo"), api("GET", "/api/traffic?minutes=2&bucket=1&by=source")]);
    state = st;
    drawControls(); drawTrack(); drawMap(); drawSite(); drawCharts(traffic);
    await drawDevice(last());
    const key = JSON.stringify(state.runs.map(({ points, ...r }) => r));  // keep an opened explanation open
    if (key !== reportKey || !reportKey) { reportKey = key; drawReport(); drawCompare(); }
  }
  buildMap();
  requestAnimationFrame(animate);
  SNG.poll(refresh, 1000);
})();
