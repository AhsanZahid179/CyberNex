"use strict";
(() => {
  const { api, el, clear, fmtTime, statusPill, emptyRow, toast, confirmAction } = SNG;
  const $ = id => document.getElementById(id);

  function remaining(iso) {
    if (!iso) return "no expiry";
    const s = Math.round((new Date(iso) - Date.now()) / 1000);
    return s > 0 ? `${fmtTime(iso)} (${s}s left)` : `${fmtTime(iso)} (due)`;
  }

  async function load() {
    const data = await api("GET", "/api/mitigations");
    const active = clear($("active-rows"));
    if (!data.active.length) active.append(emptyRow(8, "No active restrictions", "Sources restricted automatically or manually appear here."));
    for (const m of data.active) {
      const release = el("button", { class: "small danger", type: "button", text: "Release…" });
      release.addEventListener("click", async () => {
        if (!await confirmAction("Release restriction?", `Remove the ${m.kind.replace("_", " ")} rule for ${m.source_ip} on ${m.switch}. Traffic from this source will be forwarded again.`, "Release")) return;
        try { await api("POST", `/api/mitigations/${m.id}/release`, { confirm: true }); toast("Released", "success"); load(); }
        catch (e) { toast(e.message, "error"); }
      });
      const verified = m.rules.length && m.rules.every(r => r.verified_at);
      active.append(el("tr", {}, [
        el("td", { class: "mono", text: m.source_ip }), el("td", { text: m.kind.replace("_", " ") + (m.rate_limit_kbps ? ` (${m.rate_limit_kbps} kbps)` : "") }),
        el("td", { text: m.switch || "—" }), el("td", { text: m.origin }), el("td", { text: fmtTime(m.installed_at) }),
        el("td", { text: remaining(m.expires_at) }),
        el("td", {}, statusPill(m.status === "installed" ? (verified ? "Verified on switch" : "Installed, unverified") : m.status,
          m.status === "installed" ? (verified ? "good" : "warning") : "")),
        el("td", {}, release),
      ]));
    }
    const recent = clear($("recent-rows"));
    if (!data.recent.length) recent.append(emptyRow(5, "Nothing yet", ""));
    for (const m of data.recent) {
      recent.append(el("tr", {}, [el("td", { class: "mono", text: m.source_ip }), el("td", { text: m.kind.replace("_", " ") }),
        el("td", {}, statusPill(m.status, m.status === "failed" ? "critical" : "")), el("td", { text: fmtTime(m.released_at, true) }),
        el("td", { class: "small", text: m.release_reason || m.error || "—" })]));
    }
  }

  $("emergency").addEventListener("submit", async ev => {
    ev.preventDefault();
    const f = ev.target.elements;
    const body = { source_ip: f.source_ip.value.trim(), kind: f.kind.value, duration_seconds: Number(f.duration_seconds.value), confirm: true };
    if (!/^10\.0\.0\.\d{1,3}$/.test(body.source_ip)) { toast("Enter a lab address in 10.0.0.0/24", "error"); return; }
    if (!await confirmAction("Restrict source?", `Install a ${body.kind.replace("_", " ")} rule for ${body.source_ip} for ${body.duration_seconds}s.`, "Restrict")) return;
    try { await api("POST", "/api/mitigations", body); toast("Restriction requested", "success"); load(); }
    catch (e) { toast(e.message, "error"); }
  });

  SNG.poll(load, 3000);
})();
