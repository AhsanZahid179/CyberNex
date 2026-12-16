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

  async function load() {
    const a = await api("GET", "/api/analytics");
    $("an-note").textContent = a.notes;
    stat("a-mit", a.mitigation_latency_seconds, "s");
    stat("a-res", a.restriction_duration_seconds, "s");
    const o = a.mitigation_outcomes || {};
    $("a-out").textContent = `${(o.installed || 0) + (o.released || 0)} / ${o.failed || 0}`;
    const rows = clear($("exp-rows"));
    if (!a.experiments.length) {
      rows.append(emptyRow(8, "No experiment runs recorded", "Runs are recorded by the experiment runner (testing/performance_test.py) in Phase 8."));
    }
    $("export").disabled = !a.experiments.length;
  }
  load().catch(e => toast(e.message, "error"));
})();
