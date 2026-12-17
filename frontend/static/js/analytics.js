"use strict";
(() => {
  const { api, el, clear, fmtNum, emptyRow, toast } = SNG;
  const $ = id => document.getElementById(id);
  const stat = (id, s, unit) => {
    const v = $(id);
    v.textContent = s.n ? `${fmtNum(s.mean, 2)} ${unit}` : "No data";
    v.classList.toggle("na", !s.n);
    $(`${id}-sub`).textContent = s.n ? `n=${s.n} · sd ${fmtNum(s.stdev, 2)} · min ${fmtNum(s.min, 2)} · max ${fmtNum(s.max, 2)}` : "needs completed mitigations";
  };
  const LABELS = {
    A0_no_attack: "A0 · no attack (baseline)",
    A_flood_no_enforcement: "A · flood, no enforcement",
    B_fixed_flood: "B · flood, fixed threshold",
    B_fixed_subthreshold: "B · sub-threshold flood, fixed",
    B_adaptive_subthreshold: "B · sub-threshold flood, adaptive",
  };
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

  async function load() {
    const a = await api("GET", "/api/analytics");
    $("an-note").textContent = a.notes;
    stat("a-mit", a.mitigation_latency_seconds, "s");
    stat("a-res", a.restriction_duration_seconds, "s");
    const o = a.mitigation_outcomes || {};
    $("a-out").textContent = `${(o.installed || 0) + (o.released || 0)} / ${o.failed || 0}`;

    const sum = clear($("sum-rows"));
    const scen = (a.experiment_summary && a.experiment_summary.scenarios) || {};
    if (!Object.keys(scen).length) {
      sum.append(emptyRow(11, "No experiment summary", "Run: sudo python3 experiments/runner.py --runs 5"));
    } else {
      const g = a.experiment_summary;
      $("exp-gen").textContent = `generated ${SNG.ago ? SNG.ago(g.generated_at) : g.generated_at} · trunk ${g.bottleneck_mbps} Mbit/s`;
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
