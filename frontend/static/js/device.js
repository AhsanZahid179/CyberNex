/* Device details, shared by Live Demo, Topology, Overview and Mitigation.
 *   SNG.deviceView(data, {onChange, extra})  -> node
 *   SNG.showDevice(ip)                       -> opens the details dialog
 */
"use strict";
(() => {
  const { api, el, kv, fmtNum, statusPill, confirmAction, toast } = SNG;
  const when = t => t ? SNG.fmtTime(new Date(t * 1000).toISOString(), true) : "—";
  const count = v => v === null || v === undefined ? "—" : v.toLocaleString();
  const size = b => b === null || b === undefined ? "—" : b >= 1e6 ? `${fmtNum(b / 1e6, 1)} MB` : `${fmtNum(b / 1e3, 1)} kB`;

  async function unblock(d, done) {
    if (!await confirmAction(`Unblock ${d.name}?`, `${d.ip} will be able to use the network again. If it attacks again, it will be blocked again.`, "Unblock")) return;
    try { await api("POST", `/api/mitigations/${d.block.id}/release`, { confirm: true }); toast(`${d.name} is unblocked`, "success"); }
    catch (e) { toast(e.message, "error"); }
    if (done) await done();
  }

  SNG.deviceView = (d, opts = {}) => {
    const b = d.block, blocked = !!b && b.kind === "temporary_block";
    const state = !b ? statusPill("Not blocked", "") : blocked ? statusPill(b.until ? "Blocked for now" : "Blocked until you unblock it", "critical")
      : statusPill("Slowed down", "warning");
    const box = (title, ...kids) => el("div", {}, [el("h3", { text: title }), ...kids]);
    return el("div", { class: `dev ${b ? "blocked" : ""}` }, [
      el("div", { class: "dev-head" }, [el("h2", { text: `Device: ${d.name}` }), state,
        el("div", { class: "actions" }, [...(opts.extra || []),
          b ? el("button", { type: "button", class: "primary", id: "btn-unblock", text: "Unblock device", onclick: () => unblock(d, opts.onChange) }) : ""])]),
      el("div", { class: "dev-grid" }, [
        box("Identity and location", kv([["IP address", el("span", { class: "mono", text: d.ip })], ["MAC address", el("span", { class: "mono", text: d.mac })],
          ["Connected to", `Switch ${d.switch}${d.port ? `, port ${d.port}` : ""}`], ["Role", d.role + (d.protected ? " (protected)" : "")],
          ["Software", d.web.user_agent || "—"], ["Last web request", when(d.web.last)]])),
        box("Activity", kv([["Web requests", count(d.web.requests)], ["Downloaded", size(d.web.bytes)],
          ["Pages", d.web.pages.length ? d.web.pages.map(p => `${p.path} ×${p.hits.toLocaleString()}`).join(", ") : "—"],
          ["Sent in total", d.sent_packets === null || d.sent_packets === undefined ? "—" : `${count(d.sent_packets)} packets, ${size(d.sent_bytes)}`],
          ["History", `${count(d.incident_count)} incident${d.incident_count === 1 ? "" : "s"}, ${count(d.block_count)} block${d.block_count === 1 ? "" : "s"}`]])),
        blocked ? box("Dropped at the switch", el("div", { class: "dev-drop", text: b.dropped_packets === null || b.dropped_packets === undefined ? "—" : `${count(b.dropped_packets)} packets` }),
          el("p", { class: "muted small", text: `Blocked since ${when(b.since)}${b.until ? `, until ${when(b.until)}` : ""}. Rule 0x${b.cookie}.` })) : null,
        d.signs.length ? box("Why it was flagged", el("ul", { class: "dev-signs" }, d.signs.map(text => el("li", { text })))) : null,
      ])]);
  };

  SNG.showDevice = async ip => {
    try {
      const d = await api("GET", `/api/devices/${encodeURIComponent(ip)}`);
      const close = () => document.getElementById("detail-dialog").close();
      SNG.showDetail("Device details", SNG.deviceView(d, { onChange: async () => close() }));
    } catch (e) { toast(e.message, "error"); }
  };
})();
