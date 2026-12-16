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

  function node(svg, x, y, w, title, sub, cls) {
    const g = s("g", { transform: `translate(${x - w / 2},${y - 22})` });
    g.append(s("rect", { width: w, height: 44, rx: 8, class: `node-box ${cls}` }),
      s("text", { x: w / 2, y: 18, "text-anchor": "middle", class: "node-title" }, title),
      s("text", { x: w / 2, y: 34, "text-anchor": "middle", class: "node-sub" }, sub));
    svg.append(g);
  }

  function draw(cfg, live, connected) {
    const seen = liveSets(live);
    const W = 960, H = 440;
    const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Lab network topology" });
    const ctrl = { x: W / 2, y: 50 };
    // Hosts are spread evenly across the width, grouped by switch; each switch sits above
    // the centre of its own hosts, so boxes never overlap whatever the host count.
    const ordered = [];
    for (const sw of cfg.switches) for (const h of cfg.hosts) if (h.switch === sw.name) ordered.push(h);
    const step = W / Math.max(ordered.length, 1);
    const hostPos = ordered.map((h, i) => [h, (i + 0.5) * step, 350]);
    const swPos = {};
    cfg.switches.forEach((sw, i) => {
      const xs = hostPos.filter(([h]) => h.switch === sw.name).map(([, x]) => x);
      swPos[sw.name] = { x: xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : W * (i + 1) / (cfg.switches.length + 1), y: 190 };
    });

    for (const sw of cfg.switches) svg.append(s("line", { x1: ctrl.x, y1: ctrl.y, x2: swPos[sw.name].x, y2: swPos[sw.name].y, class: "link ctrl" }));
    for (const l of cfg.links) svg.append(s("line", { x1: swPos[l.a].x, y1: swPos[l.a].y, x2: swPos[l.b].x, y2: swPos[l.b].y, class: "link" }));
    for (const [h, x, y] of hostPos) svg.append(s("line", { x1: swPos[h.switch].x, y1: swPos[h.switch].y, x2: x, y2: y, class: "link" }));

    node(svg, ctrl.x, ctrl.y, 170, "SDN controller", connected ? "OS-Ken · connected" : "not connected",
      `controller ${connected ? "" : "down"}`);
    for (const sw of cfg.switches) {
      const up = seen.dpids.has(sw.dpid);
      node(svg, swPos[sw.name].x, swPos[sw.name].y, 150, sw.name, `dpid ${sw.dpid} · ${up ? "up" : "unknown"}`, `switch ${up ? "" : "down"}`);
    }
    for (const [h, x, y] of hostPos) {
      const up = seen.ips.has(h.ip) || seen.macs.has(h.mac);
      const role = h.role === "tester" ? "tester" : h.protected ? "protected" : "";
      node(svg, x, y, 136, `${h.mn_name} · ${h.host_id}`, h.ip, `${role} ${up ? "" : "down"}`);
    }
    clear($("topo-svg")).append(svg);
    return seen;
  }

  async function load() {
    const t = await api("GET", "/api/topology");
    const connected = t.controller.connected;
    $("topo-source").textContent = connected
      ? "Layout: configured lab topology. Status: live from the SDN controller."
      : `Layout: configured lab topology (network/network_config.py). Live status unavailable: ${t.controller.error || "controller not connected"}.`;
    const seen = draw(t.configured, t.live, connected);

    const sw = clear($("sw-rows"));
    for (const x of t.configured.switches) {
      const up = seen.dpids.has(x.dpid);
      sw.append(el("tr", {}, [el("td", { text: x.name }), el("td", { class: "mono", text: x.dpid }),
        el("td", {}, statusPill(connected ? (up ? "Connected" : "Not connected") : "Unknown", up ? "good" : connected ? "critical" : ""))]));
    }
    const hr = clear($("host-rows"));
    for (const h of t.configured.hosts) {
      const up = seen.ips.has(h.ip) || seen.macs.has(h.mac);
      hr.append(el("tr", {}, [el("td", {}, [el("span", { class: "mono", text: h.mn_name }), ` ${h.host_id}`]),
        el("td", { class: "mono", text: h.ip }), el("td", { text: h.switch }),
        el("td", { text: h.role + (h.protected ? " · protected" : "") }),
        el("td", {}, statusPill(connected ? (up ? "Seen" : "Not seen") : "Unknown", up ? "good" : ""))]));
    }
  }
  SNG.poll(load, 5000);
})();
