/* Intents & Policies page: turn a sentence into a policy, list the policies, change the two settings. */
"use strict";
(() => {
  const { api, el, clear, fmtTime, fmtNum, statusPill, emptyRow, toast, confirmAction, showDetail } = SNG;
  const $ = id => document.getElementById(id);
  const form = $("builder");
  let meta = null, editingId = null, lastIntent = null, hold = false;

  const METRIC_NAME = { http_requests_per_second: "web requests per second", packets_per_second: "packets per second", bits_per_second: "bits per second", failed_logins_per_second: "failed logins per second" };
  const RESPONSE_LABEL = { monitor_only: "Monitor only", warning: "Warn", rate_limit: "Rate-limit", temporary_block: "Temporary block" };

  function describe(p) {
    return `more than ${fmtNum(p.threshold)} ${METRIC_NAME[p.metric] || p.metric} for ${p.duration_seconds} s`;
  }
  function responseText(p) {
    if (hold && p.response === "temporary_block") return "Block until you unblock it";
    let t = RESPONSE_LABEL[p.response] || p.response;
    if (p.response === "rate_limit") t += ` to ${p.rate_limit_kbps} kbps`;
    if (p.block_duration_seconds) t += ` · ${p.block_duration_seconds} s`;
    return t;
  }

  function showErrors(errors) {
    form.querySelectorAll(".field-error").forEach(n => { n.textContent = ""; });
    for (const e of errors || []) {
      const slot = form.querySelector(`.field-error[data-for="${CSS.escape(e.field)}"]`) || form.querySelector('.field-error[data-for="policy"]');
      slot.textContent = slot.textContent ? `${slot.textContent} ${e.message}` : `${e.field === "policy" ? "" : e.field + ": "}${e.message}`;
    }
  }

  function readForm() {
    const num = name => { const v = form.elements[name].value.trim(); return v === "" ? null : Number(v); };
    const response = form.elements.response.value;
    const enforcing = response === "rate_limit" || response === "temporary_block";
    return {
      name: form.elements.name.value.trim(),
      target: form.elements.target.value,
      metric: form.elements.metric.value,
      threshold: num("threshold"),
      duration_seconds: num("duration_seconds"),
      response,
      block_duration_seconds: enforcing ? num("block_duration_seconds") : null,
      rate_limit_kbps: response === "rate_limit" ? num("rate_limit_kbps") : null,
      warning_ratio: num("warning_ratio"),
      enabled: form.elements.enabled.checked,
    };
  }

  function fillForm(p, id) {
    editingId = id ?? null;
    form.elements.name.value = p.name || "";
    form.elements.target.value = p.target || "";
    form.elements.metric.value = p.metric || "";
    form.elements.threshold.value = p.threshold ?? "";
    form.elements.duration_seconds.value = p.duration_seconds ?? 5;
    form.elements.response.value = p.response || "temporary_block";
    form.elements.block_duration_seconds.value = p.block_duration_seconds ?? 60;
    form.elements.rate_limit_kbps.value = p.rate_limit_kbps ?? "";
    form.elements.warning_ratio.value = p.warning_ratio ?? 0.8;
    form.elements.enabled.checked = p.enabled !== false;
    $("builder-title").textContent = editingId ? `Edit policy #${editingId}` : "Build a policy by hand";
    $("builder-submit").textContent = editingId ? "Save changes" : "Create policy";
    syncResponseFields();
    showErrors([]);
  }

  function syncResponseFields() {
    const r = form.elements.response.value;
    form.elements.block_duration_seconds.disabled = !(r === "rate_limit" || r === "temporary_block");
    form.elements.rate_limit_kbps.disabled = r !== "rate_limit";
  }

  async function loadMeta() {
    meta = await api("GET", "/api/policies/meta");
    const opts = (sel, items) => { clear(sel); for (const [v, t] of items) sel.append(el("option", { value: v, text: t })); };
    opts(form.elements.target, meta.targets.map(t => [t.host_id, `${t.host_id} (${t.ip}, ${t.role})`]));
    const METRIC_LABEL = { http_requests_per_second: "HTTP requests/s", packets_per_second: "Packets/s", bits_per_second: "Bits/s", failed_logins_per_second: "Failed logins/s" };
    opts(form.elements.metric, meta.metrics.map(m => [m.value, `${METRIC_LABEL[m.value] || m.value} (${m.source === "server_reported" ? "server" : "switch"})`]));
    opts(form.elements.response, meta.responses.map(r => [r, RESPONSE_LABEL[r] || r]));
    fillForm({ target: "web_server", metric: "http_requests_per_second", response: "temporary_block" });
  }

  async function loadPolicies() {
    const rows = clear($("policy-rows"));
    const [policies, settings] = await Promise.all([api("GET", "/api/policies"), api("GET", "/api/settings")]);
    hold = settings.hold_blocks === true;
    $("s-hold").value = String(hold);
    $("s-detect").value = settings.detection_mode || "fixed_threshold";
    if (!policies.length) {
      rows.append(emptyRow(8, "No policies yet", "Create one from an intent or with the builder. Detection only runs for enabled policies."));
      return;
    }
    for (const p of policies) {
      const toggle = el("button", { class: "small", type: "button", text: p.enabled ? "Disable" : "Enable" });
      toggle.addEventListener("click", async () => {
        try { await api("POST", `/api/policies/${p.id}/enabled`, { enabled: !p.enabled }); loadPolicies(); }
        catch (e) { toast(e.message, "error"); }
      });
      const edit = el("button", { class: "small", type: "button", text: "Edit" });
      edit.addEventListener("click", () => { fillForm(p, p.id); $("builder-box").open = true; form.scrollIntoView({ behavior: "smooth" }); });
      const hist = el("button", { class: "small ghost", type: "button", text: "History" });
      hist.addEventListener("click", () => showHistory(p));
      const del = el("button", { class: "small danger", type: "button", text: "Delete" });
      del.addEventListener("click", async () => {
        const ok = await confirmAction("Delete policy?", `“${p.name}” will be disabled and archived. Its history and any incidents that reference it are kept.`, "Delete");
        if (!ok) return;
        try { await api("DELETE", `/api/policies/${p.id}`, { confirm: true }); toast("Policy deleted", "success"); loadPolicies(); }
        catch (e) { toast(e.message, "error"); }
      });
      rows.append(el("tr", {}, [
        el("td", {}, [el("strong", { text: p.name }), p.intent_text ? el("div", { class: "muted small", text: `“${p.intent_text}”` }) : ""]),
        el("td", { class: "mono", text: p.target }),
        el("td", { text: describe(p) }),
        el("td", {}, [responseText(p), hold && p.response === "temporary_block"
          ? el("div", { class: "muted small", text: `The policy's ${p.block_duration_seconds} s is not used. Change this under Settings.` }) : ""]),
        el("td", {}, statusPill(p.enabled ? "Enabled" : "Disabled", p.enabled ? "good" : "")),
        el("td", { class: "muted", text: p.origin }),
        el("td", { class: "num", text: p.version }),
        el("td", {}, el("div", { class: "actions" }, [toggle, edit, hist, del])),
      ]));
    }
  }

  async function showHistory(p) {
    const history = await api("GET", `/api/policies/${p.id}/history`);
    const body = el("div", { class: "table-wrap" }, el("table", {}, [
      el("thead", {}, el("tr", {}, [el("th", { text: "Ver." }), el("th", { text: "Change" }), el("th", { text: "When" })])),
      el("tbody", {}, history.map(h => el("tr", {}, [el("td", { text: h.version }), el("td", { text: h.change_type }),
        el("td", { text: fmtTime(h.changed_at, true) })]))),
    ]));
    showDetail(`History: ${p.name}`, body);
  }

  form.elements.response.addEventListener("change", syncResponseFields);
  $("builder-reset").addEventListener("click", () => fillForm({ target: "web_server", metric: "http_requests_per_second", response: "temporary_block" }));

  form.addEventListener("submit", async ev => {
    ev.preventDefault();
    const body = readForm();
    try {
      if (editingId) await api("PUT", `/api/policies/${editingId}`, body);
      else await api("POST", "/api/policies", body);
      toast(editingId ? "Policy updated" : "Policy created", "success");
      fillForm({ target: "web_server", metric: "http_requests_per_second", response: "temporary_block" });
      loadPolicies();
    } catch (e) {
      showErrors(e.data && e.data.errors);
      if (!(e.data && e.data.errors)) toast(e.message, "error");
    }
  });

  $("intent-preview").addEventListener("click", async () => {
    const text = $("intent-text").value;
    const res = await api("POST", "/api/intent/preview", { text }).catch(e => e.data || { ok: false, errors: [{ message: e.message }] });
    lastIntent = { text, result: res };
    $("intent-result").classList.remove("hidden");
    const errs = clear($("intent-errors"));
    for (const e of res.errors || []) errs.append(el("div", { class: "notice critical small", text: e.message }));
    const dl = clear($("intent-candidate"));
    const c = res.candidate;
    if (c) for (const [k, v] of [["Protect", c.target], ["When", describe(c)], ["Then", responseText(c)], ["Name", c.name]]) dl.append(el("dt", { text: k }), el("dd", { text: v }));
    const as = clear($("intent-assumptions"));
    for (const a of res.assumptions || []) as.append(el("li", { text: `Assumption: ${a}` }));
    $("intent-save").disabled = !res.ok;
    $("intent-edit").disabled = !res.candidate;
  });

  $("intent-save").addEventListener("click", async () => {
    if (!lastIntent || !lastIntent.result.ok) return;
    try {
      await api("POST", "/api/policies", Object.assign({}, lastIntent.result.candidate, { intent_text: lastIntent.text }));
      toast("Policy created from intent", "success");
      $("intent-result").classList.add("hidden");
      $("intent-text").value = "";
      loadPolicies();
    } catch (e) { toast(e.message, "error"); }
  });

  $("intent-edit").addEventListener("click", () => {
    if (!lastIntent || !lastIntent.result.candidate) return;
    fillForm(lastIntent.result.candidate);
    $("builder-box").open = true;
    form.scrollIntoView({ behavior: "smooth" });
  });

  /* ---------- settings ---------- */
  async function save(change, message) {
    try { await api("PUT", "/api/settings", change); toast(message, "success"); } catch (e) { toast(e.message, "error"); }
    await loadPolicies();  // also shows the saved settings again
  }
  $("s-detect").addEventListener("change", async () => {
    const adaptive = $("s-detect").value === "adaptive_baseline";
    if (adaptive && !await confirmAction("Use adaptive detection?",
      "A machine whose traffic jumps far above its own normal rate can be caught at as little as half the policy limit.",
      "Use adaptive")) { $("s-detect").value = "fixed_threshold"; return; }
    await save({ detection_mode: $("s-detect").value, confirm: true }, `Detection method: ${adaptive ? "adaptive" : "fixed limit"}`);
  });
  $("s-hold").addEventListener("change", () => save({ hold_blocks: $("s-hold").value === "true" },
    $("s-hold").value === "true" ? "Blocks last until you unblock the device" : "Blocks last as long as the policy says"));

  loadMeta().then(loadPolicies).catch(e => toast(e.message, "error"));
})();
