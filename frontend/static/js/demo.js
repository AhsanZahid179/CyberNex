/* Live Demo page: one attack on the Rydex website, from first request to recovery.
 * Every number comes from /api/demo and /api/traffic. The moving dots show which paths carry
 * traffic; they illustrate the state and are not individual packets.
 *
 * Detection and blocking take about three seconds, too quick to follow. Playback shows the same
 * recorded events more slowly: the whole scene is drawn as it was at one moment (`view.now`),
 * and the times printed next to each step are always the measured ones. */
"use strict";
(() => {
  const { api, el, clear, fmtNum, toast, confirmAction, kv } = SNG;
  const $ = id => document.getElementById(id);
  const NS = "http://www.w3.org/2000/svg";
  const DWELL = 4;  // seconds each step stays on screen in slow playback
  let state = null, receivedAt = 0, traffic = null, acting = false;

  const last = () => state && state.runs.length ? state.runs[state.runs.length - 1] : null;
  const running = r => !!r && (r.status === "running" || r.status === "preparing");
  const restricted = r => !!r && !!r.blocked_at && !r.released_at;
  const ms = v => v === null || v === undefined ? "—" : `${fmtNum(v, v < 10 ? 1 : 0)} ms`;
  const group = r => (r.sources || []).length > 1;
  const who = r => group(r) ? `${r.sources.length} machines` : r.source_host;
  const is = r => group(r) ? "are" : "is";
  const secs = v => `${v.toFixed(1)} s`;
  const clock = t => SNG.fmtTime(new Date(t * 1000).toISOString());
  const liveNow = () => state.now === null ? 0 : state.now + (performance.now() - receivedAt) / 1000;

  function accept(s) { state = s; receivedAt = performance.now(); }
  async function act(fn) {
    if (acting) return;
    acting = true;
    try { const s = await fn(); if (s && s.runs) accept(s); } catch (e) { toast(e.message, "error"); }
    acting = false;
    await refresh();
  }

  /* ---------- playback ---------- */
  const STEPS = ["attack_at", "detected_at", "decided_at", "blocked_at", "recovered_at"];
  let play = null, seenRun = null;
  /* A finished attack leaves the screen after a while, so the page is ready for the next one. A machine
   * that is still blocked stays on screen. The report and the comparison keep the last results. */
  const CLEAR_AFTER = 30;  // seconds
  let busyAt = -1e9;  // last moment something about the run was still being shown or tested
  function expired(r) {
    if (play || testing || running(r) || !r.ended_at || (r.sources || []).some(x => x.mitigation_id && !x.released_at)) {
      busyAt = performance.now();
      return false;
    }
    return liveNow() - Math.max(r.ended_at, r.released_at || 0) > CLEAR_AFTER && performance.now() - busyAt > CLEAR_AFTER * 1000;
  }

  function events(r) {
    const out = [];
    for (const k of STEPS) { if (!r[k] || r[k] > liveNow()) break; out.push(r[k]); }
    return out;
  }
  function startPlay(r) {
    play = { id: r.id, stage: 0, since: performance.now(), tick: performance.now(), now: r.attack_at };
  }
  function advance() {
    const r = last();
    if (!r) { play = null; return; }
    if (seenRun !== r.id && r.started_at && liveNow() >= r.attack_at) {
      seenRun = r.id;
      if (running(r)) startPlay(r);
    }
    if (!play) return;
    if (play.id !== r.id) { play = null; return; }
    const t = performance.now(), held = (t - play.since) / 1000, dt = (t - play.tick) / 1000;
    const ev = events(r), next = ev[play.stage + 1];
    play.tick = t;
    if (next === undefined) {  // nothing more has happened yet
      if (held >= DWELL && (play.stage === STEPS.length - 1 || r.ended_at)) { play = null; return; }
      play.now = Math.min(liveNow(), held < DWELL ? play.now + dt * 0.25 : liveNow());
    } else if (held >= DWELL) {
      Object.assign(play, { stage: play.stage + 1, since: t, now: Math.max(play.now, next) });
    } else {
      play.now = Math.max(play.now, ev[play.stage] + Math.min(held / DWELL, 0.95) * (next - ev[play.stage]));
    }
  }
  /* The run as it looked at the moment being shown. */
  function viewed() {
    const r = last();
    if (r && expired(r)) return { r: null, now: liveNow() };
    if (!r || !play) return { r, now: state ? liveNow() : 0 };
    const v = { ...r }, now = play.now;
    STEPS.forEach((k, i) => { if (i > play.stage) v[k] = null; });
    for (const k of ["released_at", "closed_at", "ended_at"]) if (v[k] > now || play.stage < 3 && k !== "ended_at") v[k] = null;
    if (!v.ended_at) v.status = "running";
    v.requests_failed = r.points.filter(p => p.t <= now).reduce((n, p) => n + p.failed, 0);
    return { r: v, now };
  }
  const attacking = v => !!v.r && v.r.status === "running" && v.now >= v.r.attack_at;

  /* ---------- controls ---------- */
  async function setProtection(on) {
    if (on && !await confirmAction("Turn protection on?", "CYBERNEX will block attackers automatically on the switches.", "Turn on")) return;
    await api("PUT", "/api/settings", { safe_mode: !on, confirm: true });
    SNG.refreshTopbar();
  }
  const createPolicy = () => api("POST", "/api/policies", {
    name: "Rydex website protection", target: "web_server", metric: "http_requests_per_second", threshold: 50,
    duration_seconds: 3, response: "temporary_block", block_duration_seconds: 30, enabled: true,
  }).then(() => toast("Website policy created", "success"));

  const ATTACKS = ["flood", "group"].map(scenario => [$(`btn-${scenario}`), scenario]);
  for (const [button, scenario] of ATTACKS) button.onclick = () => act(() => api("POST", "/api/demo/start", { scenario }));
  $("btn-stop").onclick = () => act(() => api("POST", "/api/demo/stop", {}));
  $("prot-on").onclick = () => act(() => setProtection(true));
  $("prot-off").onclick = () => act(() => setProtection(false));
  if ($("btn-full")) {
    $("btn-full").onclick = async () => {
      try { await (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen()); }
      catch (_) { toast("Press F11 for full screen", ""); }
    };
    document.addEventListener("fullscreenchange", () => {
      $("btn-full").lastElementChild.textContent = document.fullscreenElement ? "Exit full screen" : "Enter full screen";
    });
  }

  function drawControls() {
    const r = last(), ready = state.lab && state.controller && state.engine && !!state.policy;
    const can = ready && !running(r) && !state.busy, adaptive = state.detection_mode === "adaptive_baseline";
    for (const [button] of ATTACKS) {
      button.disabled = !can;
      button.classList.toggle("hidden", running(r));
    }
    $("btn-stop").classList.toggle("hidden", !running(r));
    for (const [id, on] of [["prot-on", state.protection], ["prot-off", !state.protection]]) {
      $(id).className = on ? "on" : "";
      $(id).setAttribute("aria-pressed", String(on));
      $(id).disabled = running(r);
    }
    const p = state.policy;
    $("demo-hint").textContent = !running(r) && state.busy ? state.busy
      : p ? `Limit: ${fmtNum(p.limit)} requests/s for ${p.seconds} s${adaptive ? `, or as low as ${fmtNum(p.limit / 2)} (adaptive)` : ""}. ${p.response !== "temporary_block" ? "" : state.hold_blocks ? "A block lasts until you unblock it." : `A block lasts ${p.block_seconds} s.`}` : "";
    const box = clear($("demo-setup"));
    let msg = null, button = null;
    if (!state.lab) msg = state.lab_error;
    else if (!state.controller) msg = "The SDN controller is offline, so nothing can be blocked. Restart CYBERNEX.";
    else if (!state.engine) msg = "The security engine is not running, so nothing will be detected. Restart CYBERNEX.";
    else if (!state.policy) {
      msg = "No policy protects the website yet.";
      button = el("button", { class: "primary small", type: "button", text: "Create it: 50 requests/s", onclick: () => act(createPolicy) });
    }
    box.classList.toggle("hidden", !msg);
    if (msg) box.append(el("strong", { text: msg }), button || "");
  }

  /* ---------- headline and the five steps ---------- */
  const SLOW_MS = 100;
  /* What the visitor measured in the last seconds: {ms, slow}. */
  function pageNow(v) {
    const recent = (play && v.r ? v.r.visits : state.visitor_points).filter(p => p.t > v.now - 4 && p.t <= v.now + 0.5);
    const good = recent.filter(p => p.ms !== null), t = good.length ? good[good.length - 1].ms : null;
    return { ms: t, seen: recent.length > 0, failed: recent.some(p => p.failed), slow: recent.length > 0 && (t === null || t > SLOW_MS || recent.some(p => p.failed)) };
  }
  function headline(v) {
    const { r, now } = v, page = pageNow(v);
    const slowText = page.ms === null ? "Rydex is not loading right now" : `Rydex is loading slowly right now (${ms(page.ms)})`;
    if (!state.lab) return ["The lab is not running", ""];
    if (!r) return ["Ready. Start an attack to see the defence work.", ""];
    const name = who(r), it = is(r);
    if (!r.started_at) return ["Measuring normal visits before the attack", ""];
    if (now < r.attack_at) return [`${name} ${it} behaving normally, for now`, ""];
    if (r.released_at) return page.slow ? [`${name} ${it} unblocked. ${slowText}`, "warn"] : [`${name} ${it} unblocked and Rydex is working normally`, "good"];
    if (r.recovered_at) return page.slow ? [`Attack stopped in ${secs(r.blocked_at - r.attack_at)}. ${slowText}`, "warn"] : [`Attack stopped in ${secs(r.blocked_at - r.attack_at)}. Rydex is back to normal.`, "good"];
    if (r.blocked_at) return [`${name} ${it} ${r.kind === "rate_limit" ? "slowed down" : "blocked"} ${group(r) ? "at their own switches" : `at switch ${r.switch}`}`, "good"];
    if (r.decided_at) return [`Decision: ${r.kind === "rate_limit" ? "slow down" : "block"} ${name}`, "warn"];
    if (r.ended_at) return r.protection ? ["The attack ended before a block was needed", ""]
      : [`Not stopped: ${fmtNum(r.requests_reached, 0)} fake requests got through`, "bad"];
    if (r.detected_at) return r.protection ? ["Attack detected. Making sure it is not a short burst.", "warn"] : ["Attack detected, but protection is off", "bad"];
    return ["Rydex is under attack", "bad"];
  }
  function steps({ r, now }) {
    if (!r) return [
      ["Attack", "A lab machine floods Rydex with fake requests."], ["Detected", "The request rate goes over the limit."],
      ["Decided", "The policy says what to do."], ["Blocked", "The switch drops the attacker's traffic."],
      ["Recovered", "Rydex loads normally again."]].map(([t, d]) => ({ t, d, cls: "" }));
    const name = who(r), since = t => t && r.attack_at ? `+${secs(Math.max(0, t - r.attack_at))}` : "";
    const over = !!r.ended_at, off = !r.protection && !r.blocked_at, started = !!r.started_at && now >= r.attack_at;
    const out = [];
    out.push({ t: "Attack", at: started ? clock(r.attack_at) : "", cls: started ? "bad" : "now",
      d: !r.started_at ? "Measuring normal visits first…" : !started ? `Learning ${name}'s usual rate.`
        : `${name} ${group(r) ? "send" : "sends"} fake requests${r.peak_rps ? `, up to ${fmtNum(r.peak_rps, 0)} per second` : ""}.` });
    out.push({ t: "Detected", at: since(r.detected_at), cls: r.detected_at ? "warn" : over ? "miss" : started ? "now" : "",
      d: r.detected_at ? (r.method === "group_total" ? "Each machine is under the limit, but together they are over it."
        : `${fmtNum(r.observed, 0)} requests/s measured. The limit is ${fmtNum(r.limit, 0)}.`)
        : over ? "The limit was not crossed." : "Counting requests from every machine." });
    out.push({ t: "Decided", at: since(r.decided_at), cls: r.decided_at ? "warn" : r.detected_at && (off || over) ? "miss" : r.detected_at ? "now" : "",
      d: r.decided_at ? `Over the limit in every check, one per second: ${r.kind === "rate_limit" ? "slow down" : "block"} ${name}.`
        : off && r.detected_at ? "Protection is off: alert only." : "Is it sustained, or just a short burst?" });
    out.push({ t: "Blocked", at: since(r.blocked_at), cls: r.blocked_at ? "good" : r.detected_at && (off || over) ? "miss" : r.decided_at ? "now" : "",
      d: r.blocked_at ? `${group(r) ? "Every machine has a rule on its own switch." : `Rule confirmed on switch ${r.switch}.`}`
        : off ? "Nothing blocks the attacker." : "A rule goes on the attacker's own switch." });
    out.push({ t: "Recovered", at: since(r.recovered_at), cls: r.recovered_at ? "good" : over && !r.blocked_at ? "miss" : r.blocked_at ? "now" : "",
      d: r.recovered_at ? (r.recovered_ms === null ? "Traffic is normal and the incident is closed." : `Rydex loads in ${ms(r.recovered_ms)} again.`)
        : over && !r.blocked_at ? "The attack ended by itself." : r.blocked_at ? "Checking that Rydex loads normally." : "Rydex loads normally again." });
    return out;
  }
  let trackKey = "";
  function drawStory(v) {
    const [text, cls] = headline(v), list = steps(v), key = JSON.stringify([text, cls, list]);
    if (key !== trackKey) {
      trackKey = key;
      if ($("headline").textContent !== text) $("headline").textContent = text;
      $("headline").className = cls;
      const mark = { bad: "!", warn: "✓", good: "✓", miss: "–" }, box = $("track");
      const fresh = list.map((s, i) => el("li", { class: s.cls, "aria-current": s.cls === "now" ? "step" : null }, [
        el("span", { class: "track-dot", text: mark[s.cls] || String(i + 1) }),
        el("div", { class: "track-title" }, [s.t, el("span", { class: "track-at", text: s.at || "" })]),
        el("p", { text: s.d })]));
      // replace only what changed, so the highlight plays once per step
      fresh.forEach((li, i) => { if (!box.children[i]) box.append(li); else if (!box.children[i].isEqualNode(li)) box.children[i].replaceWith(li); });
    }
    $("pace-note").textContent = play ? "Slow motion. The times shown are the real ones." : "";
  }

  /* ---------- live map ---------- */
  const P = { tester: [120, 80], client_2: [120, 290], s1: [315, 185], s2: [515, 185], server: [700, 80], client_3: [585, 320], client_4: [725, 320], stop: [242, 146] };
  const s = (tag, attrs, text) => {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const map = {};
  function buildMap() {
    const svg = s("svg", { viewBox: "20 14 780 348", role: "img", "aria-label": "Attacker and visitors reaching the Rydex website through switches s1 and s2" });
    for (const [a, b] of [["tester", "s1"], ["client_2", "s1"], ["s1", "s2"], ["s2", "server"], ["client_3", "s2"], ["client_4", "s2"]]) {
      const line = s("line", { x1: P[a][0], y1: P[a][1], x2: P[b][0], y2: P[b][1], class: "dm-link" });
      svg.append(line);
      if (a === "tester") map.attackLink = line;
      if (a === "client_3" || a === "client_4") map[`${a}_link`] = line;
    }
    map.dots = s("g", {});
    svg.append(map.dots);
    const box = (key, w, title, sub, cls) => {
      const g = s("g", { class: `dm-node ${cls}`, transform: `translate(${P[key][0] - w / 2},${P[key][1] - 27})` });
      const subNode = s("text", { x: w / 2, y: 41, class: "dm-sub" }, sub);
      g.append(s("rect", { width: w, height: 54, rx: 10 }), s("text", { x: w / 2, y: 23, class: "dm-title" }, title), subNode);
      svg.append(g);
      return { g, sub: subNode, title: g.children[1] };
    };
    map.tester = box("tester", 160, "Attacker", "tester · 10.0.0.66", "");
    box("client_2", 160, "Visitor", "client_2", "ok");
    box("s1", 100, "Switch s1", "OpenFlow", "sw");
    box("s2", 100, "Switch s2", "OpenFlow", "sw");
    map.server = box("server", 170, "Rydex website", "10.0.0.10", "ok");
    map.client_3 = box("client_3", 120, "Visitor", "client_3", "ok");
    map.client_4 = box("client_4", 120, "Visitor", "client_4", "ok");
    map.stop = s("g", { class: "dm-stop", transform: `translate(${P.stop})` });
    map.stop.append(s("circle", { r: 15 }), s("path", { d: "M-6 -6L6 6M6 -6L-6 6" }));
    map.label = s("text", { x: 40, y: 40, class: "dm-label" }, "");
    svg.append(map.stop, map.label);
    clear($("demo-map")).append(svg);
  }
  const look = (node, cls) => { if (node.getAttribute("class") !== cls) node.setAttribute("class", cls); };
  function drawMap(v) {
    const r = v.r, cut = restricted(r), hot = attacking(v);
    look(map.tester.g, `dm-node ${cut ? "blocked" : hot ? "bad" : ""}`);
    look(map.attackLink, `dm-link ${cut || hot ? "bad" : ""}`);
    look(map.stop, `dm-stop ${cut ? "" : "hidden"}`);
    map.label.textContent = cut ? `${r.kind === "rate_limit" ? "Slowed" : "Blocked"} at ${group(r) ? "their own switches" : `switch ${r.switch}`}` : hot ? "Attacking" : "";
    for (const h of ["client_3", "client_4"]) {
      const mine = helper(h) && (cut || hot);
      look(map[h].g, `dm-node ${mine ? cut ? "blocked" : "bad" : "ok"}`);
      look(map[`${h}_link`], `dm-link ${mine ? "bad" : ""}`);
      map[h].title.textContent = mine ? "Attacker" : "Visitor";
    }
    look(map.server.g, `dm-node ${hot && !cut ? "warn" : "ok"}`);
    map.server.sub.textContent = hot && !cut ? "under attack" : "10.0.0.10";
  }
  let view = { r: null, now: 0 };
  const helper = h => !!view.r && group(view.r) && view.r.sources.some(x => x.host === h);
  const visiting = h => state.visitors_on && !(helper(h) && (attacking(view) || restricted(view.r)));
  const ROUTES = [
    { kind: "good", path: ["client_2", "s1", "s2", "server"], every: 900, on: () => state.visitors_on },
    { kind: "good", path: ["client_3", "s2", "server"], every: 1100, on: () => visiting("client_3") },
    { kind: "good", path: ["client_4", "s2", "server"], every: 1300, on: () => visiting("client_4") },
    { kind: "bad", path: ["tester", "s1", "s2", "server"], every: 70, on: () => attacking(view) && !restricted(view.r) },
    { kind: "bad", path: ["client_3", "s2", "server"], every: 160, on: () => helper("client_3") && attacking(view) && !restricted(view.r) },
    { kind: "bad", path: ["client_4", "s2", "server"], every: 160, on: () => helper("client_4") && attacking(view) && !restricted(view.r) },
    { kind: "bad", path: ["tester", "stop"], every: 160, on: () => attacking(view) && restricted(view.r) },
  ];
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

  /* ---------- website preview and the two live numbers ---------- */
  let sitePort = null;
  function drawSite() {
    if (state.site_port === sitePort) return;
    sitePort = state.site_port;
    const box = clear($("site-frame")), link = $("site-link");
    link.classList.toggle("hidden", !sitePort);
    if (sitePort) {
      const url = `http://${location.hostname}:${sitePort}/`;
      link.href = url;
      box.append(el("iframe", { src: url, title: "Rydex website, served through the protected network", sandbox: "allow-scripts", tabindex: "-1" }));
    } else box.append(el("div", { class: "empty" }, [el("strong", { text: "Website preview" }), "Available when the lab is running."]));
  }
  function drawMeters(v) {
    const { ms: t, seen, failed } = pageNow(v);
    const [note, cls] = !state.visitors_on && !play ? ["no visitors", ""] : t === null ? (seen ? ["not loading", "critical"] : ["measuring", ""])
      : failed || t > 400 ? ["very slow", "critical"] : t > SLOW_MS ? ["slow", "warning"] : ["fast", "good"];
    $("visit-ms").textContent = ms(t);
    $("visit-ms").className = `meter ${cls}`;
    $("visit-note").textContent = note;
    const hits = attacking(v) ? v.r.points.filter(p => p.t > v.now - 2.5 && p.t <= v.now + 0.5 && p.t > v.r.attack_at).pop() : null;
    const n = hits ? hits.ok : 0;
    $("fake-rps").textContent = v.r ? fmtNum(n, 0) : "—";
    $("fake-rps").className = `meter ${n > 0 ? "critical" : v.r && v.r.blocked_at ? "good" : ""}`;
  }

  /* ---------- tabs ---------- */
  const TABS = ["device", "charts", "report", "compare"];
  function openTab(name, focus) {
    for (const t of TABS) {
      const on = t === name;
      $(`tab-${t}`).setAttribute("aria-selected", String(on));
      $(`tab-${t}`).tabIndex = on ? 0 : -1;
      $(`panel-${t}`).classList.toggle("off", !on);
    }
    if (focus) $(`tab-${name}`).focus();
    if (name === "charts") drawCharts(view);
  }
  TABS.forEach((t, i) => {
    $(`tab-${t}`).onclick = () => openTab(t);
    $(`tab-${t}`).onkeydown = ev => {
      const move = { ArrowRight: 1, ArrowLeft: -1 }[ev.key];
      if (move) openTab(TABS[(i + move + TABS.length) % TABS.length], true);
    };
  });

  /* ---------- charts, report, comparison ---------- */
  function drawCharts(v) {
    if (!traffic || $("panel-charts").classList.contains("off")) return;
    const cut = points => play && v.r.attack_at > liveNow() - 100 ? points.filter(p => p.t <= v.now) : points;
    const COLOR = { "10.0.0.66": 6, "10.0.0.2": 0, "10.0.0.3": 1, "10.0.0.4": 3 };
    const series = traffic.series.filter(x => x.metric === "http_requests_per_second" && x.src_ip)
      .map(x => ({ name: x.host_id || x.src_ip, points: cut(x.points), color: COLOR[x.src_ip] }));
    SNGChart.line($("chart-rps"), { series, unit: "requests/s", label: "Requests per second by machine", source: "counted by the web server", legend: true,
      threshold: state.policy ? state.policy.limit : null, emptyTitle: "No requests yet", emptyText: "Start an attack." });
    SNGChart.line($("chart-ms"), { series: [{ name: "page load time", points: cut(state.visitor_points).filter(p => p.ms !== null).map(p => ({ t: p.t, v: p.ms })) }],
      unit: "ms", label: "Page load time", source: "measured by client_2", emptyTitle: "No visits yet", emptyText: "Start an attack." });
  }
  function drawReport(r) {
    const box = clear($("report"));
    if (!r || !r.started_at) {
      box.append(el("div", { class: "empty" }, [el("strong", { text: "No attack yet" }), "The report fills in as the attack happens."]));
      return;
    }
    const delta = t => t ? `${clock(t)} (${secs(Math.max(0, t - r.attack_at))} after the attack began)` : "—";
    const verdict = r.blocked_at ? ["good", `Attack stopped in ${secs(r.blocked_at - r.attack_at)}`]
      : !r.ended_at ? ["warning", "Attack in progress"]
        : !r.detected_at ? ["warning", "Attack ended without an alert"]
          : r.protection ? ["warning", "Detected, but the attack ended before a block"] : ["critical", "Detected but not stopped: protection was off"];
    box.append(el("div", { class: `notice ${verdict[0]} verdict` }, el("strong", { text: verdict[1] })), el("div", { class: "grid two" }, [
      kv([
        [group(r) ? "Attackers" : "Attacker", r.sources.map(x => `${x.host} · ${x.ip}`).join(", ")],
        ["Peak rate", r.peak_rps ? `${fmtNum(r.peak_rps, 0)} requests/s${group(r) ? " in total" : r.limit ? ` (limit ${fmtNum(r.limit, 0)})` : ""}` : "—"],
        ["Reached the website", `${r.requests_reached.toLocaleString()} requests`],
        ["Failed for the attacker", `${r.requests_failed.toLocaleString()} requests${r.ended_at ? "" : " so far"}`],
        ["Pages hit", r.pages.length ? r.pages.map(p => `${p.path} ×${p.hits.toLocaleString()}`).join(", ") : "—"],
      ]), kv([
        ["Detected", delta(r.detected_at)],
        ["Blocked", r.blocked_at ? `${delta(r.blocked_at)}${group(r) ? ", each on its own switch" : `, on switch ${r.switch}`}` : "Not blocked"],
        ["Website recovered", delta(r.recovered_at)],
        [group(r) ? "Devices unblocked" : "Device unblocked", r.released_at ? clock(r.released_at) : restricted(r) ? "Still blocked" : "—"],
        ["OpenFlow rule", r.rule ? el("span", { class: "mono", text: `cookie 0x${r.rule.cookie} · priority ${r.rule.priority}` }) : "—"],
      ])]));
    if (r.explanation) box.append(el("details", {}, [el("summary", { text: "Engine's own explanation" }), el("p", { class: "muted small", text: r.explanation })]));
    if (r.incident_id) box.append(el("p", {}, el("a", { class: "small", href: "/incidents", text: `Incident #${r.incident_id} in the log` })));
  }
  let reportKey = "";
  function drawCompare() {
    const done = state.runs.filter(r => r.ended_at && r.scenario === "flood" && r.status === "finished" && !(play && play.id === r.id));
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
  let device = null, access = null, testing = false, pressedAt = -1e9, deviceKey = "";
  // these cards are redrawn as numbers change: never swap a button out between press and release
  for (const id of ["device", "culprit"]) $(id).addEventListener("pointerdown", () => { pressedAt = performance.now(); });
  for (const ev of ["pointerup", "pointercancel"]) window.addEventListener(ev, () => setTimeout(() => { pressedAt = -1e9; }, 50));
  async function unblockAll(r) {
    const held = r.sources.filter(x => x.mitigation_id && !x.released_at);
    if (!await confirmAction(`Unblock ${held.length} machines?`, `${held.map(x => x.host).join(", ")} will be able to use the network again.`, "Unblock all")) return;
    for (const x of held) {
      try { await api("POST", `/api/mitigations/${x.mitigation_id}/release`, { confirm: true }); } catch (e) { toast(`${x.host}: ${e.message}`, "error"); }
    }
    await refresh();
  }
  /* Blocks that the card beside the map does not show, for example after a restart of the lab. */
  let blockedKey = "";
  function drawBlocked() {
    const r = last(), covered = r && (play || restricted(r)) ? r.sources.map(x => x.mitigation_id) : [];
    const list = state.blocks.filter(b => !covered.includes(b.id)), key = JSON.stringify(list), box = $("blocked-now");
    if (key === blockedKey) return;
    blockedKey = key;
    clear(box).classList.toggle("hidden", !list.length);
    if (list.length) box.append(el("strong", { text: "Blocked now" }), ...list.map(b => el("div", {}, [
      `${b.host} · ${b.ip}${b.kind === "rate_limit" ? " (slowed down)" : ""}`,
      el("button", { type: "button", class: "small", text: "Unblock", onclick: () => SNG.unblockDevice({ name: b.host, ip: b.ip, block: b }, refresh) })])));
  }
  const blockId = () => device && device.block ? device.block.id : 0;
  async function testAccess() {
    if (testing) return;
    const block = blockId();
    testing = true; access = null; pressedAt = -1e9;
    drawDevice(view);
    try { access = { ...await api("POST", "/api/demo/probe", {}), block }; } catch (e) { access = { error: e.message, block }; }
    testing = false;
    drawDevice(view);
  }
  function accessNote() {
    if (!testing && !access) return null;
    const [cls, title, text] = testing ? ["", `${device.name} is trying to open Rydex…`, "This takes up to 3 seconds."]
      : access.error ? ["warning", "The test could not run", access.error]
        : access.reached ? ["good", "Access works", `${device.name} opened Rydex in ${ms(access.ms)}.`]
          : access.block ? ["critical", "Access refused", `The block works. ${device.name} asked for Rydex and the switch dropped the request.`]
            : ["warning", "No answer", `${device.name} is not blocked, but Rydex did not answer within 3 seconds.`];
    return el("div", { class: `notice access ${cls}` }, [el("strong", { text: title }), el("span", { text })]);
  }
  function drawDevice(v) {
    if (performance.now() - pressedAt < 1500) return;
    const known = !!v.r && !!v.r.detected_at && !!device, many = known && group(v.r), blocked = known && restricted(v.r) && (many || !!device.block);
    const freed = known && !!v.r.released_at && !device.block;
    if (access && access.block !== blockId()) access = null;
    const key = JSON.stringify([known, blocked, freed, many && v.r.sources, device, access, testing, !!play]);
    if (key === deviceKey) return;
    deviceKey = key;
    const focused = document.activeElement ? document.activeElement.id : "";
    const strip = clear($("culprit")), box = clear($("device"));
    strip.className = `card culprit ${blocked ? "" : freed ? "freed" : "hidden"}`;
    if (!known) {
      box.append(el("div", { class: "empty" }, [el("strong", { text: "No attacker identified yet" }), "Details of the device appear here once an attack is detected."]));
      return;
    }
    // before the block is shown on the timeline, the device is not shown as blocked either
    const shown = play && !blocked ? { ...device, block: null } : device;
    const check = id => el("button", { type: "button", id, disabled: testing, text: testing ? "Testing…" : "Test its access", onclick: testAccess });
    box.append(SNG.deviceView(shown, { onChange: refresh, extra: [check("btn-probe")], note: accessNote() }));
    if (blocked || freed) {
      const n = blocked && device.block && !many ? device.block.dropped_packets : null;
      strip.append(el("div", { class: "culprit-who" }, [el("strong", { text: many ? `${v.r.sources.length} machines` : device.name }),
        el("span", { class: "mono", text: many ? v.r.sources.map(x => x.host).join(", ") : `${device.ip} · ${device.switch}${device.port ? ` port ${device.port}` : ""}` }),
        el("span", { text: freed ? "Unblocked" : n === null || n === undefined ? "Blocked" : `Blocked · ${n.toLocaleString()} packets dropped` })]),
        el("div", { class: "culprit-do" }, [check("btn-probe-now"),
          blocked ? el("button", { type: "button", class: "primary", id: "btn-unblock-now", text: many ? "Unblock all" : "Unblock", onclick: () => many ? unblockAll(v.r) : SNG.unblockDevice(device, refresh) }) : null]),
        accessNote() || "");
    }
    if (focused && $(focused) && document.activeElement !== $(focused)) $(focused).focus({ preventScroll: true });
  }

  /* ---------- drawing ---------- */
  function draw() {
    if (!state) return;
    advance();
    view = viewed();
    drawStory(view); drawMap(view); drawMeters(view); drawDevice(view);
    const key = JSON.stringify([play ? play.stage : -1, state.runs.map(({ points, visits, ...r }) => r)]);  // keep an opened explanation open
    if (key !== reportKey) { reportKey = key; drawReport(view.r || last()); drawCompare(); }
  }
  let visitorsAsked = false;
  async function refresh() {
    const [st, tr] = await Promise.all([api("GET", "/api/demo"), api("GET", "/api/traffic?minutes=2&bucket=1&by=source")]);
    accept(st); traffic = tr;
    if (st.lab && !st.visitors_on && !visitorsAsked) {  // ordinary visitors are always browsing during the demo
      visitorsAsked = true;
      api("POST", "/api/demo/visitors", { on: true }).catch(e => toast(e.message, "error"));
    }
    const r = last();
    if (r && r.detected_at) device = await api("GET", `/api/devices/${r.source_ip}`);
    drawControls(); drawSite(); draw(); drawBlocked(); drawCharts(view);
  }
  buildMap();
  requestAnimationFrame(animate);
  SNG.poll(refresh, 1000);
  setInterval(draw, 200);
})();
