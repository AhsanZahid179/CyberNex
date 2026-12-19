/* Minimal SVG line chart for SENTRY-NG (no third-party code; CSP-friendly).
 * One y-axis per chart, 2px lines with a soft area under the first series, recessive grid,
 * optional dashed threshold, crosshair + tooltip on hover, and a table view so values are
 * never available only as colour/position.
 *
 * SNGChart.line(container, {
 *   series: [{ name, points:[{t:epochSeconds, v:number}] }, ...]   // or legacy: points
 *   unit, label, source, emptyText, threshold: number|null, legend: bool })
 * Series colours come from CSS classes c0..c5 (see sentry.css), never inline styles.
 */
"use strict";

const SNGChart = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const COLORS = ["#2563eb", "#0d9488", "#d97706", "#7c3aed", "#db2777", "#65a30d", "#dc2626"];  // match .c0-.c6
  let gradientSeq = 0;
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
  const clock = t => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

  function line(container, opts) {
    const { el, clear, fmtNum } = SNG;
    const oldTable = container.querySelector(".chart-table");
    const scrollTop = oldTable ? oldTable.scrollTop : 0;
    clear(container);
    container.classList.add("chart");
    const series = (opts.series || [{ name: opts.label || "value", points: opts.points || [] }])
      .map((s, i) => ({ ...s, idx: i, points: (s.points || []).filter(p => Number.isFinite(p.v)) }))
      .filter(s => s.points.length);
    // a series may ask for a fixed colour (6 = attacker red); otherwise colours follow the order
    const hue = i => Number.isInteger(series[i].color) ? series[i].color : i % 6;
    if (!series.length) {
      container.append(el("div", { class: "empty" }, [el("strong", { text: opts.emptyTitle || "No measurements yet" }),
        opts.emptyText || ""]));
      return;
    }

    const all = series.flatMap(s => s.points);
    // drawn at its real size, so labels are never stretched
    const W = Math.max(320, container.clientWidth || 680), H = opts.height || 260, M = { l: 50, r: 14, t: 12, b: 26 };
    const iw = W - M.l - M.r, ih = H - M.t - M.b;
    const t0 = Math.min(...all.map(p => p.t)), t1 = Math.max(Math.max(...all.map(p => p.t)), t0 + 1);
    const peak = Math.max(...all.map(p => p.v), Number.isFinite(opts.threshold) ? opts.threshold * 1.1 : 0);
    const yMax = niceMax(peak);
    const x = t => M.l + (t - t0) / (t1 - t0) * iw;
    const y = v => M.t + ih - (v / yMax) * ih;
    const latestTotal = series[0].points[series[0].points.length - 1];

    const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img",
      "aria-label": `${opts.label || "Chart"}: ${series.length} series, latest ${fmtNum(latestTotal.v)} ${opts.unit || ""}` });

    const gid = `sng-grad-${++gradientSeq}`;
    const grad = svgEl("linearGradient", { id: gid, x1: 0, x2: 0, y1: 0, y2: 1 });
    grad.append(svgEl("stop", { offset: "0%", "stop-color": COLORS[hue(0)], "stop-opacity": "0.16" }),
      svgEl("stop", { offset: "100%", "stop-color": COLORS[hue(0)], "stop-opacity": "0" }));
    const defs = svgEl("defs");
    defs.append(grad);
    svg.append(defs);

    for (let i = 0; i <= 4; i++) {
      const v = yMax * i / 4, yy = y(v);
      svg.append(svgEl("line", { x1: M.l, x2: W - M.r, y1: yy, y2: yy, class: i === 0 ? "axis-line" : "grid-line" }));
      const tx = svgEl("text", { x: M.l - 8, y: yy + 4, "text-anchor": "end", class: "tick" });
      tx.textContent = fmtNum(v);
      svg.append(tx);
    }
    for (const t of [t0, (t0 + t1) / 2, t1]) {
      const tx = svgEl("text", { x: x(t), y: H - 6, "text-anchor": t === t0 ? "start" : t === t1 ? "end" : "middle", class: "tick" });
      tx.textContent = clock(t);
      svg.append(tx);
    }

    if (Number.isFinite(opts.threshold) && opts.threshold > 0) {
      const ty = y(opts.threshold);
      svg.append(svgEl("line", { x1: M.l, x2: W - M.r, y1: ty, y2: ty, class: "threshold-line" }));
      const lbl = svgEl("text", { x: W - M.r - 4, y: ty - 5, "text-anchor": "end", class: "threshold-label" });
      lbl.textContent = `limit ${fmtNum(opts.threshold)}`;
      svg.append(lbl);
    }

    series.forEach((s, i) => {
      const pts = s.points;
      const d = pts.map((p, j) => `${j ? "L" : "M"}${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`).join("");
      if (i === 0 && pts.length > 1) {
        const area = `${d}L${x(pts[pts.length - 1].t).toFixed(1)},${y(0)}L${x(pts[0].t).toFixed(1)},${y(0)}Z`;
        svg.append(svgEl("path", { d: area, class: "series-area", fill: `url(#${gid})` }));
      }
      svg.append(svgEl("path", { d, class: "series-line", stroke: COLORS[hue(i)] }));
      if (pts.length === 1) svg.append(svgEl("circle", { cx: x(pts[0].t), cy: y(pts[0].v), r: 3, fill: COLORS[hue(i)] }));
    });

    const cross = svgEl("line", { y1: M.t, y2: M.t + ih, class: "crosshair", visibility: "hidden" });
    const dots = series.map((s, i) => svgEl("circle", { r: 4.5, class: "hover-dot", fill: COLORS[hue(i)], visibility: "hidden" }));
    const hit = svgEl("rect", { x: M.l, y: M.t, width: iw, height: ih, fill: "transparent" });
    svg.append(cross, ...dots, hit);

    const tip = el("div", { class: "chart-tooltip hidden" });
    const nearest = (pts, t) => pts.reduce((b, p) => Math.abs(p.t - t) < Math.abs(b.t - t) ? p : b, pts[0]);
    hit.addEventListener("mousemove", ev => {
      const box = svg.getBoundingClientRect();
      const tx = t0 + ((ev.clientX - box.left) / box.width * W - M.l) / iw * (t1 - t0);
      const anchor = nearest(series[0].points, tx);
      const px = x(anchor.t);
      cross.setAttribute("x1", px); cross.setAttribute("x2", px); cross.setAttribute("visibility", "visible");
      const rows = [];
      series.forEach((s, i) => {
        const p = nearest(s.points, anchor.t);
        const ok = Math.abs(p.t - anchor.t) < 1e-6;
        dots[i].setAttribute("visibility", ok ? "visible" : "hidden");
        if (ok) { dots[i].setAttribute("cx", px); dots[i].setAttribute("cy", y(p.v)); }
        rows.push(el("div", { class: `row c${hue(i)}` }, [el("span", { class: "sw" }),
          series.length > 1 ? `${s.name}: ` : "", el("span", { class: "v", text: ok ? fmtNum(p.v, 2) : "0" }), ` ${opts.unit || ""}`]));
      });
      clear(tip).append(el("div", { class: "muted", text: new Date(anchor.t * 1000).toLocaleTimeString() }), ...rows);
      tip.classList.remove("hidden");
      const left = px / W * box.width, top = y(anchor.v) / H * box.height;
      tip.style.left = Math.max(0, Math.min(left + 14, box.width - tip.offsetWidth - 4)) + "px";
      tip.style.top = Math.max(top - 20 - 16 * series.length, 0) + "px";
    });
    hit.addEventListener("mouseleave", () => {
      cross.setAttribute("visibility", "hidden"); dots.forEach(d => d.setAttribute("visibility", "hidden")); tip.classList.add("hidden");
    });

    if (opts.legend !== false && series.length > 1) {
      container.append(el("div", { class: "chart-legend" }, series.map((s, i) =>
        el("span", { class: `c${hue(i)}` }, [el("i"), s.name]))));
    }

    const head = [el("th", { text: "Time" }), ...series.map(s => el("th", { class: "num", text: series.length > 1 ? s.name : (opts.unit || "Value") }))];
    const times = [...new Set(all.map(p => p.t))].sort((a, b) => b - a).slice(0, 60);
    const maps = series.map(s => new Map(s.points.map(p => [p.t, p.v])));
    // The chart is redrawn on every refresh: remember on the container whether the reader
    // opened the table, so a refresh never closes it.
    const open = container.dataset.tableOpen === "1";
    const table = el("div", { class: `table-wrap chart-table${open ? "" : " hidden"}` }, el("table", {}, [
      el("thead", {}, el("tr", {}, head)),
      el("tbody", {}, times.map(t => el("tr", {}, [el("td", { text: new Date(t * 1000).toLocaleTimeString() }),
        ...maps.map(m => el("td", { class: "num", text: m.has(t) ? fmtNum(m.get(t), 2) : "0" }))]))),
    ]));
    const toggle = el("button", { class: "link-btn", type: "button", text: open ? "Hide table" : "Show table",
      "aria-expanded": open ? "true" : "false" });
    toggle.addEventListener("click", () => {
      const hidden = table.classList.toggle("hidden");
      container.dataset.tableOpen = hidden ? "0" : "1";
      toggle.textContent = hidden ? "Show table" : "Hide table";
      toggle.setAttribute("aria-expanded", hidden ? "false" : "true");
    });
    container.append(svg, tip, el("div", { class: "chart-meta" }, [
      el("span", { text: `Latest ${fmtNum(latestTotal.v, 2)} ${opts.unit || ""} · peak ${fmtNum(Math.max(...series[0].points.map(p => p.v)), 2)} · ${opts.source || ""}` }),
      toggle]), table);
    if (open) table.scrollTop = scrollTop;
  }

  return { line, COLORS };
})();
