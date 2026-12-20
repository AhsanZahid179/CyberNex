/* Analytics page: real block times and the recorded experiment results. */
"use strict";
(() => {
  const { api, el, clear, fmtNum, emptyRow, toast } = SNG;
  const $ = id => document.getElementById(id);
  const stat = (id, s, unit, none) => {
    const v = $(id);
    v.textContent = s.n ? `${fmtNum(s.mean, 2)} ${unit}` : "No data";
    v.classList.toggle("na", !s.n);
    $(`${id}-sub`).textContent = s.n ? `average of ${s.n} · ${fmtNum(s.min, 1)} to ${fmtNum(s.max, 1)} s` : none;
  };
  const LABELS = {
    A0_no_attack: "No attack",
    A_flood_no_enforcement: "Heavy attack, no protection",
    B_fixed_flood: "Heavy attack, fixed limit",
    B_fixed_subthreshold: "Quiet attack, fixed limit",
    B_adaptive_subthreshold: "Quiet attack, adaptive",
  };
  const runTotal = scen => Object.values(scen).reduce((n, x) => n + x.runs, 0);
  const ms = d => (!d || d.mean === null || d.mean === undefined) ? "—" : `${fmtNum(d.mean, 2)} ± ${fmtNum(d.sd, 2)}`;
  const kbps = d => (!d || d.mean === null || d.mean === undefined) ? "—"
    : `${Math.round(d.mean).toLocaleString()} ± ${Math.round(d.sd).toLocaleString()}`;
  const num = v => (v === null || v === undefined) ? "—" : fmtNum(v, 2);
  const td = (text, cls) => el("td", { class: cls, text });
  const COLS = ["run_id", "scenario", "run", "started_at", "detector", "enforcement", "attack_offered_pps", "bottleneck_mbps",
    "detected", "detection_s", "detection_method", "mitigation_s", "recovery_s", "legit_http_success_pct", "legit_http_mean_ms",
    "legit_http_p95_ms", "legit_ping_loss_pct", "legit_ping_rtt_ms", "server_rx_kbps", "false_positive_incidents",
    "false_positive_mitigations", "false_negative"];

  function csv(runs) {
    const cell = v => {
      const s = v === null || v === undefined ? "" : String(v);
      // quote everything; neutralise spreadsheet formula prefixes
      return `"${(/^[=+\-@]/.test(s) && Number.isNaN(Number(s)) ? "'" + s : s).replace(/"/g, '""')}"`;
    };
    return [COLS.join(","), ...runs.map(r => COLS.map(c => cell(r[c])).join(","))].join("\r\n") + "\r\n";
  }

  /* The three answers people ask for, straight from the recorded summary. */
  function findings(scen) {
    const box = clear($("findings"));
    const card = (title, key) => {
      const x = scen[key];
      if (!x) return;
      const t = x.mitigation_s && x.mitigation_s.mean;
      box.append(el("div", { class: "card finding" }, [el("h3", { text: title }), el("div", { class: "big", text: `${x.detected} of ${x.runs} caught` }),
        el("p", { text: t ? `Blocked after ${t.toFixed(1)} s on average` : "The traffic stays below the limit" })]));
    };
    card("Heavy attack", "B_fixed_flood");
    card("Quiet attack, fixed limit", "B_fixed_subthreshold");
    card("Quiet attack, adaptive detection", "B_adaptive_subthreshold");
    box.classList.toggle("hidden", !box.children.length);
  }
  function versus(scen) {
    const off = scen.A_flood_no_enforcement, on = scen.B_fixed_flood, box = clear($("versus"));
    if (!off || !on) { box.append(el("div", { class: "empty" }, [el("strong", { text: "No test runs yet" }), "Run: sudo python3 experiments/runner.py --runs 5"])); return; }
    const pair = (title, key, unit, scale) => {
      const vals = [off, on].map(x => x[key].mean / scale), max = Math.max(...vals);
      box.append(el("div", { class: "versus" }, [el("h3", { text: title }), ...["No protection", "Protected"].map((name, i) => {
        const bar = el("span", { class: "vs-bar" });
        bar.style.width = `calc((100% - 110px) * ${(vals[i] / max).toFixed(4)})`;  // room for the value beside the longest bar
        const text = `${fmtNum(vals[i], vals[i] < 20 ? 1 : 0)} ${unit}`;
        return el("div", { class: `vs-row ${i ? "" : "off"}`, title: `${name}: ${text}` }, [el("span", { class: "vs-name", text: name }), el("div", { class: "vs-track" }, [bar, el("span", { class: "vs-val", text })])]);
      })]));
    };
    pair("Traffic hitting the web server", "server_rx_kbps", "Mbit/s", 1000);
    pair("Delay for a visitor (ping)", "legit_ping_rtt_ms", "ms", 1);
  }

  async function load() {
    const a = await api("GET", "/api/analytics");
    $("an-note").textContent = a.notes;
    const o = a.mitigation_outcomes || {}, active = o.installed || 0;
    const METHODS = { fixed_threshold: "Fixed limit", adaptive_baseline: "Adaptive limit", group_total: "Several machines together", repeated_bursts: "Repeated bursts", failed_logins: "Failed logins" };
    const methods = a.mitigation_latency_by_method || {}, lat = clear($("latency-rows"));
    for (const [key, name] of Object.entries(METHODS)) {
      const m = methods[key];
      if (!m && key === "failed_logins") continue;  // only with a policy for it
      lat.append(el("tr", {}, [td(name), td(String(m ? m.n : 0), "num"), ...(m ? [m.mean, m.min, m.max] : [null, null, null]).map(x => td(x === null ? "—" : `${fmtNum(x, 1)} s`, "num"))]));
    }
    stat("a-res", a.restriction_duration_seconds, "s", active ? "counted when a block ends" : "nothing blocked yet");
    $("a-out-sub").textContent = active ? `all time · ${active} active now` : "all time";
    $("a-out").textContent = `${(o.installed || 0) + (o.released || 0)} / ${o.failed || 0}`;

    const sum = clear($("sum-rows"));
    const scen = (a.experiment_summary && a.experiment_summary.scenarios) || {};
    findings(scen);
    versus(scen);
    if (!Object.keys(scen).length) {
      sum.append(emptyRow(11, "No experiment summary", "Run: sudo python3 experiments/runner.py --runs 5"));
    } else {
      const g = a.experiment_summary;
      $("exp-gen").textContent = `${runTotal(scen)} recorded runs · ${g.bottleneck_mbps} Mbit/s link · ${SNG.ago(g.generated_at)}`;
      // API JSON has sorted keys; show scenarios in experiment order
      const order = Object.keys(LABELS).filter(k => k in scen).concat(Object.keys(scen).filter(k => !(k in LABELS)));
      for (const name of order) {
        const s = scen[name];
        sum.append(el("tr", {}, [td(LABELS[name] || name, "nowrap"), td(String(s.runs), "num"), td(String(s.detected), "num"),
          td(String(s.false_negatives), "num"), td(String(s.false_positive_mitigations), "num"),
          td(ms(s.detection_s), "num"), td(ms(s.mitigation_s), "num"), td(ms(s.recovery_s), "num"),
          td(ms(s.legit_http_p95_ms), "num"), td(ms(s.legit_ping_rtt_ms), "num"), td(kbps(s.server_rx_kbps), "num")]));
      }
    }

    const rows = clear($("exp-rows"));
    const runs = a.experiments || [];
    if (!runs.length) {
      rows.append(emptyRow(9, "No experiment runs recorded", "Runs are recorded by experiments/runner.py."));
    }
    for (const r of runs.slice().reverse()) {
      rows.append(el("tr", {}, [td(String(r.run)), td(LABELS[r.scenario] || r.scenario, "nowrap"),
        td(r.detector === "adaptive_baseline" ? "adaptive" : r.detector === "fixed_threshold" ? "fixed" : r.detector),
        td(num(r.detection_s), "num"), td(num(r.mitigation_s), "num"), td(num(r.recovery_s), "num"),
        td(r.legit_http_success_pct === null ? "—" : `${num(r.legit_http_success_pct)}%`, "num"),
        td(num(r.legit_http_p95_ms), "num"),
        td(r.legit_ping_loss_pct === null ? "—" : `${num(r.legit_ping_loss_pct)}%`, "num")]));
    }
    const btn = $("export");
    btn.disabled = !runs.length;
    btn.onclick = () => {
      const url = URL.createObjectURL(new Blob([csv(runs)], { type: "text/csv" }));
      const link = el("a", { href: url, download: "sentry-ng-experiments.csv" });
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    };
  }
  load().catch(e => toast(e.message, "error"));
})();
