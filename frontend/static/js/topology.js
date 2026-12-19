"use strict";
(() => {
  const { api, el, clear, statusPill } = SNG;
  const $ = id => document.getElementById(id);
  const NS = "http://www.w3.org/2000/svg";
  const s = (tag, attrs, text) => {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text !== undefined) n.textContent = text;
    return n;
  };

  function liveSets(live) {
    const dpids = new Set(), ips = new Set(), macs = new Set();
    if (live) {
      for (const sw of live.switches || []) if (sw.connected !== false) dpids.add(Number(sw.dpid));
      for (const h of live.hosts || []) { if (h.ip) ips.add(h.ip); if (h.mac) macs.add(String(h.mac).toLowerCase()); }
    }
    return { dpids, ips, macs };
  }

  function node(svg, x, y, w, title, sub, cls, badge) {
    const g = s("g", { transform: `translate(${x - w / 2},${y - 24})` });
    g.append(s("rect", { width: w, height: 48, rx: 10, class: `node-box ${cls}` }),
      s("text", { x: w / 2, y: 20, "text-anchor": "middle", class: "node-title" }, title),
      s("text", { x: w / 2, y: 37, "text-anchor": "middle", class: "node-sub" }, sub));
    if (badge) g.append(s("text", { x: w / 2, y: 62, "text-anchor": "middle", class: "node-badge" }, badge));
    svg.append(g);
    return g;
  }

  function draw(cfg, live, connected, restricted) {
    const seen = liveSets(live);
    const W = 980, H = 410;
    const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Lab network topology" });
    const ctrl = { x: W / 2, y: 50 };
    // Hosts are spread evenly across the width, grouped by switch; each switch sits above
    // the centre of its own hosts, so boxes never overlap whatever the host count.
    const ordered = [];
    for (const sw of cfg.switches) for (const h of cfg.hosts) if (h.switch === sw.name) ordered.push(h);
    const step = W / Math.max(ordered.length, 1);
    const hostPos = ordered.map((h, i) => [h, (i + 0.5) * step, 360]);
    const swPos = {};
    cfg.switches.forEach((sw, i) => {
      const xs = hostPos.filter(([h]) => h.switch === sw.name).map(([, x]) => x);
      swPos[sw.name] = { x: xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : W * (i + 1) / (cfg.switches.length + 1), y: 200 };
    });

    for (const sw of cfg.switches) {
      const up = seen.dpids.has(sw.dpid);
      svg.append(s("line", { x1: ctrl.x, y1: ctrl.y, x2: swPos[sw.name].x, y2: swPos[sw.name].y, class: `link ctrl ${up ? "" : "down"}` }));
    }
    for (const l of cfg.links) svg.append(s("line", { x1: swPos[l.a].x, y1: swPos[l.a].y, x2: swPos[l.b].x, y2: swPos[l.b].y, class: "link" }));
    for (const [h, x, y] of hostPos) svg.append(s("line", { x1: swPos[h.switch].x, y1: swPos[h.switch].y, x2: x, y2: y, class: "link" }));

    node(svg, ctrl.x, ctrl.y, 180, "SDN controller", connected ? "OS-Ken · OpenFlow 1.3" : "not connected",
      `controller ${connected ? "" : "down"}`);
    for (const sw of cfg.switches) {
      const up = seen.dpids.has(sw.dpid);
      node(svg, swPos[sw.name].x, swPos[sw.name].y, 156, `${sw.name} · Open vSwitch`, `dpid ${sw.dpid} · ${up ? "up" : "unknown"}`, `switch ${up ? "" : "down"}`);
    }
    for (const [h, x, y] of hostPos) {
      const up = seen.ips.has(h.ip) || seen.macs.has(h.mac);
      const r = restricted.get(h.ip);
      const role = r ? "restricted" : h.role === "tester" ? "tester" : h.protected ? "protected" : "";
      const g = node(svg, x, y, 140, `${h.mn_name} · ${h.host_id}`, h.ip, `${role} ${up ? "" : "down"}`,
        r ? (r.kind === "rate_limit" ? `RATE-LIMITED ${r.rate_limit_kbps} kbps` : "BLOCKED") : "");
      g.classList.add("clickable");
      g.addEventListener("click", () => SNG.showDevice(h.ip));
    }
    clear($("topo-svg")).append(svg);
    return seen;
  }

  async function load() {
    const [t, mit] = await Promise.all([api("GET", "/api/topology"), api("GET", "/api/mitigations")]);
    const restricted = new Map(mit.active.filter(m => m.status === "installed").map(m => [m.source_ip, m]));
    const connected = t.controller.connected;
    $("topo-source").textContent = connected
      ? "Layout: configured lab topology. Switch, host and restriction status: live from the SDN controller and the database."
      : `Layout: configured lab topology (network/network_config.py). Live status unavailable: ${t.controller.error || "controller not connected"}.`;
    const seen = draw(t.configured, t.live, connected, restricted);

    const sw = clear($("sw-rows"));
    for (const x of t.configured.switches) {
      const up = seen.dpids.has(x.dpid);
      sw.append(el("tr", {}, [el("td", { text: x.name }), el("td", { class: "mono", text: x.dpid }),
        el("td", {}, statusPill(connected ? (up ? "Connected" : "Not connected") : "Unknown", up ? "good" : connected ? "critical" : ""))]));
    }
    const hr = clear($("host-rows"));
    for (const h of t.configured.hosts) {
      const up = seen.ips.has(h.ip) || seen.macs.has(h.mac);
      const r = restricted.get(h.ip);
      hr.append(el("tr", { class: "clickable", tabindex: "0", title: "Device details", onclick: () => SNG.showDevice(h.ip), onkeydown: ev => { if (ev.key === "Enter") SNG.showDevice(h.ip); } }, [el("td", {}, [el("span", { class: "mono", text: h.mn_name }), ` ${h.host_id}`]),
        el("td", { class: "mono", text: h.ip }), el("td", { text: h.switch }),
        el("td", { text: h.role + (h.protected ? " · protected" : "") }),
        el("td", {}, r ? statusPill(r.kind === "rate_limit" ? "Rate-limited" : "Blocked", r.kind === "rate_limit" ? "warning" : "critical")
          : statusPill(connected ? (up ? "Seen" : "Not seen") : "Unknown", up ? "good" : ""))]));
    }
  }
  SNG.poll(load, 2000);
})();
