"use strict";
(() => {
  const { api, el, clear, fmtTime, statusPill, emptyRow, toast, confirmAction, humanize } = SNG;
  const $ = id => document.getElementById(id);
  const KIND = { temporary_block: "Block", rate_limit: "Rate limit" };

  const WHY = { manual_release: "Unblocked by you", expired: "Time was up", switch_hard_timeout: "Time was up", switch_deleted: "Switch restarted", missing_on_switch: "Rule left the switch" };

  function ttl(m) {
    if (!m.expires_at) return el("strong", { text: m.status === "installed" ? "Until you unblock it" : "—" });
    const total = m.duration_seconds || 1;
    const left = Math.max(0, Math.round((new Date(m.expires_at) - Date.now()) / 1000));
    const bar = el("div", { class: "bar" }, el("span"));
    bar.firstChild.style.width = `${Math.min(100, (left / total) * 100)}%`;
    return el("div", { class: "ttl" }, [bar, el("small", { text: left ? `${left}s of ${total}s` : "expiring…" })]);
  }

  async function load() {
    const data = await api("GET", "/api/mitigations");
    $("mit-ctrl-notice").classList.toggle("hidden", data.controller_connected);
    const active = clear($("active-rows"));
    if (!data.active.length) active.append(emptyRow(8, "Nothing is blocked", "Devices blocked automatically or by you appear here."));
    for (const m of data.active) {
      const release = el("button", { class: "small danger", type: "button", text: "Unblock…" });
      release.addEventListener("click", async () => {
        if (!await confirmAction("Unblock this device?", `Remove the ${KIND[m.kind].toLowerCase()} rule for ${m.source_ip} on ${m.switch}. Traffic from this source will be forwarded again.`, "Unblock")) return;
        release.disabled = true;
        try { await api("POST", `/api/mitigations/${m.id}/release`, { confirm: true }); toast(`Released ${m.source_ip}`, "success"); }
        catch (e) { toast(e.message, "error"); }
        load();
      });
      const verified = m.rules.length && m.rules.every(r => r.verified_at);
      active.append(el("tr", {}, [
        el("td", {}, el("button", { class: "link-btn", type: "button", title: "Device details", text: `${m.source_host || "device"} · ${m.source_ip}`, onclick: () => SNG.showDevice(m.source_ip) })),
        el("td", {}, statusPill(KIND[m.kind] + (m.rate_limit_kbps ? ` · ${m.rate_limit_kbps} kbps` : ""), m.kind === "rate_limit" ? "warning" : "critical")),
        el("td", { text: m.switch || "—" }), el("td", {}, el("span", { class: "tag", text: m.origin })),
        el("td", { text: fmtTime(m.installed_at) }), el("td", {}, ttl(m)),
        el("td", {}, statusPill(m.status === "installed" ? (verified ? "Confirmed" : "Not confirmed") : humanize(m.status),
          m.status === "installed" ? (verified ? "good" : "warning") : "")),
        el("td", {}, m.status === "installed" ? release : ""),
      ]));
    }
    const recent = clear($("recent-rows"));
    if (!data.recent.length) recent.append(emptyRow(4, "Nothing yet", "Blocks that have ended are listed here."));
    for (const m of data.recent) {
      recent.append(el("tr", {}, [el("td", { class: "nowrap" }, [el("strong", { text: m.source_host || "device" }), " ", el("span", { class: "mono muted", text: m.source_ip })]), el("td", { text: KIND[m.kind] || m.kind }),
        el("td", { text: fmtTime(m.released_at || m.requested_at, true) }),
        el("td", { class: "small" }, m.status === "failed" ? statusPill(`Failed: ${m.error || "unknown"}`, "critical") : WHY[m.release_reason] || humanize(m.release_reason) || "—")]));
    }
  }

  async function loadHosts() {
    const meta = await api("GET", "/api/policies/meta");
    const sel = clear($("e-ip"));
    sel.append(el("option", { value: "", text: "Choose a lab host…" }));
    for (const h of meta.targets) {
      const prot = h.protected;
      sel.append(el("option", { value: h.ip, disabled: prot, text: `${h.host_id} · ${h.ip}${prot ? " (protected)" : ""}` }));
    }
  }

  $("e-kind").addEventListener("change", ev => $("kbps-field").classList.toggle("hidden", ev.target.value !== "rate_limit"));

  const hold = $("emergency").elements.until_released;
  const syncHold = () => {
    const limit = $("e-kind").value === "rate_limit";  // only a block can be kept without an end time
    hold.disabled = limit;
    $("e-dur").disabled = hold.checked && !limit;
  };
  hold.addEventListener("change", syncHold);
  $("e-kind").addEventListener("change", syncHold);

  $("emergency").addEventListener("submit", async ev => {
    ev.preventDefault();
    const f = ev.target.elements;
    const body = { source_ip: f.source_ip.value, kind: f.kind.value, duration_seconds: Number(f.duration_seconds.value), confirm: true };
    const keep = body.kind === "temporary_block" && f.until_released.checked;
    if (keep) { delete body.duration_seconds; body.until_released = true; }
    if (body.kind === "rate_limit") body.rate_limit_kbps = Number(f.rate_limit_kbps.value);
    if (!body.source_ip) { toast("Choose a lab host", "error"); return; }
    if (!keep && !(body.duration_seconds >= 10 && body.duration_seconds <= 3600)) { toast("Duration must be 10–3600 seconds", "error"); return; }
    const what = body.kind === "rate_limit" ? `rate limit to ${body.rate_limit_kbps} kbps` : "block";
    if (!await confirmAction("Block or slow down this device?", `Install a ${what} rule for ${body.source_ip} on its ingress switch ${keep ? "until you unblock it" : `for ${body.duration_seconds} s`}.`, "Yes, do it")) return;
    try { const m = await api("POST", "/api/mitigations", body); toast(`${KIND[m.kind]} installed on ${m.switch} and verified`, "success"); }
    catch (e) { toast(e.message, "error"); }
    load();
  });

  loadHosts().catch(e => toast(e.message, "error"));
  SNG.poll(load, 3000);
})();
