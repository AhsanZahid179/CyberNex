/* Minimal SVG line chart for SENTRY-NG (no third-party code; CSP-friendly).
 * One y-axis per chart, thin 2px line, recessive grid, crosshair + tooltip on hover,
 * and a table view so values are never available only as colour/position.
 * Usage: SNGChart.line(container, { points:[{t:epochSeconds, v:number}], color, unit, label, emptyText })
 */
"use strict";

const SNGChart = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const svgEl = (tag, attrs) => {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    return n;
  };

  function niceMax(v) {
    if (v <= 0) return 1;
    const exp = Math.pow(10, Math.floor(Math.log10(v)));
    for (const m of [1, 2, 2.5, 5, 10]) if (m * exp >= v) return m * exp;
    return 10 * exp;
  }

  function line(container, opts) {
    const { el, clear, fmtNum } = SNG;
    clear(container);
    container.classList.add("chart");
    const points = (opts.points || []).filter(p => Number.isFinite(p.v));
    if (points.length === 0) {
      container.append(el("div", { class: "empty" }, [el("strong", { text: opts.emptyTitle || "No measurements yet" }),
        opts.emptyText || ""]));
      return;
    }

    const W = 640, H = 220, M = { l: 48, r: 12, t: 10, b: 24 };
    const iw = W - M.l - M.r, ih = H - M.t - M.b;
    const t0 = points[0].t, t1 = Math.max(points[points.length - 1].t, t0 + 1);
    const yMax = niceMax(Math.max(...points.map(p => p.v)));
    const x = t => M.l + (t - t0) / (t1 - t0) * iw;
    const y = v => M.t + ih - (v / yMax) * ih;

    const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img",
      "aria-label": `${opts.label || "Chart"}: ${points.length} points, latest ${fmtNum(points[points.length - 1].v)} ${opts.unit || ""}` });

    for (let i = 0; i <= 4; i++) {
      const v = yMax * i / 4, yy = y(v);
      svg.append(svgEl("line", { x1: M.l, x2: W - M.r, y1: yy, y2: yy, class: i === 0 ? "axis-line" : "grid-line" }));
      const tx = svgEl("text", { x: M.l - 6, y: yy + 4, "text-anchor": "end", class: "tick" });
      tx.textContent = fmtNum(v);
      svg.append(tx);
    }
    for (const t of [t0, (t0 + t1) / 2, t1]) {
      const tx = svgEl("text", { x: x(t), y: H - 6, "text-anchor": t === t0 ? "start" : t === t1 ? "end" : "middle", class: "tick" });
      tx.textContent = new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
      svg.append(tx);
    }

    const d = points.map((p, i) => `${i ? "L" : "M"}${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`).join("");
    svg.append(svgEl("path", { d, class: "series-line", stroke: opts.color || "#338ced" }));

    const cross = svgEl("line", { y1: M.t, y2: M.t + ih, class: "crosshair", visibility: "hidden" });
    const dot = svgEl("circle", { r: 4.5, class: "hover-dot", fill: opts.color || "#338ced", visibility: "hidden" });
    const hit = svgEl("rect", { x: M.l, y: M.t, width: iw, height: ih, fill: "transparent" });
    svg.append(cross, dot, hit);

    const tip = el("div", { class: "chart-tooltip hidden" });
    hit.addEventListener("mousemove", ev => {
      const box = svg.getBoundingClientRect();
      const tx = t0 + ((ev.clientX - box.left) / box.width * W - M.l) / iw * (t1 - t0);
      let best = points[0];
      for (const p of points) if (Math.abs(p.t - tx) < Math.abs(best.t - tx)) best = p;
      const px = x(best.t), py = y(best.v);
      cross.setAttribute("x1", px); cross.setAttribute("x2", px); cross.setAttribute("visibility", "visible");
      dot.setAttribute("cx", px); dot.setAttribute("cy", py); dot.setAttribute("visibility", "visible");
      clear(tip).append(el("div", { class: "muted", text: new Date(best.t * 1000).toLocaleTimeString() }),
        el("div", {}, [el("span", { class: "v", text: fmtNum(best.v, 2) }), ` ${opts.unit || ""}`]));
      tip.classList.remove("hidden");
      const left = px / W * box.width, top = py / H * box.height;
      tip.style.left = Math.min(left + 12, box.width - tip.offsetWidth - 4) + "px";
      tip.style.top = Math.max(top - 44, 0) + "px";
    });
    hit.addEventListener("mouseleave", () => {
      cross.setAttribute("visibility", "hidden"); dot.setAttribute("visibility", "hidden"); tip.classList.add("hidden");
    });

    const table = el("div", { class: "table-wrap hidden" }, el("table", {}, [
      el("thead", {}, el("tr", {}, [el("th", { text: "Time" }), el("th", { class: "num", text: opts.unit || "Value" })])),
      el("tbody", {}, points.slice(-60).reverse().map(p => el("tr", {}, [
        el("td", { text: new Date(p.t * 1000).toLocaleTimeString() }), el("td", { class: "num", text: fmtNum(p.v, 2) })]))),
    ]));
    const toggle = el("button", { class: "link-btn", type: "button", text: "Show table" });
    toggle.addEventListener("click", () => {
      const showing = table.classList.toggle("hidden");
      toggle.textContent = showing ? "Show table" : "Hide table";
    });
    const latest = points[points.length - 1];
    container.append(svg, tip, el("div", { class: "chart-meta" }, [
      el("span", { text: `Latest ${fmtNum(latest.v, 2)} ${opts.unit || ""} · ${opts.source || ""}` }), toggle]), table);
  }

  return { line };
})();
