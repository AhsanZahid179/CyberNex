/* SENTRY-NG shared browser helpers.
 * Security: all dynamic text is inserted with textContent (never innerHTML), and every
 * state-changing request carries the CSRF token from the page's meta tag. */
"use strict";

const SNG = (() => {
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";

  /* Inactivity sign-out. The server ends a session after `idle` seconds without user activity;
   * background refreshes do not count. Real input (mouse, keys, scroll, touch) is reported to
   * the server with the next request through the X-SNG-Activity header. */
  const idle = Number(document.querySelector('meta[name="session-idle-seconds"]')?.content || 0);
  let lastInput = Date.now();
  let inputPending = false;
  let signingOut = false;
  const noteInput = () => { lastInput = Date.now(); inputPending = true; };
  for (const ev of ["pointerdown", "keydown", "wheel", "touchstart", "mousemove", "scroll"]) {
    window.addEventListener(ev, noteInput, { passive: true, capture: true });
  }

  function goToLogin() {
    if (signingOut) return;
    signingOut = true;
    window.location.href = "/login";
  }

  /* Without this, a page whose server stopped keeps showing its last numbers as if they were live. */
  let lostTimer = null;
  function connection(ok) {
    if (ok) {
      clearTimeout(lostTimer); lostTimer = null;
      document.getElementById("offline")?.remove();
    } else if (!lostTimer) {
      lostTimer = setTimeout(() => document.body.append(el("div", { id: "offline", class: "notice critical offline", role: "alert" },
        el("strong", { text: "Connection lost. The numbers on this page are old. Is SENTRY-NG running?" }))), 1500);
    }
  }

  async function api(method, url, body) {
    const opts = { method, headers: { Accept: "application/json" }, credentials: "same-origin" };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    if (method !== "GET") opts.headers["X-CSRFToken"] = csrf;
    if (inputPending) { opts.headers["X-SNG-Activity"] = "1"; inputPending = false; }
    let resp;
    try { resp = await fetch(url, opts); } catch (e) { connection(false); throw new Error("SENTRY-NG is not answering"); }
    connection(true);
    if (resp.status === 401) { goToLogin(); throw new Error("signed out"); }
    let data = null;
    try { data = await resp.json(); } catch (_) { data = null; }
    if (!resp.ok) {
      const err = new Error((data && (data.error || (data.errors && data.errors.map(e => e.message).join("; ")))) || `HTTP ${resp.status}`);
      err.status = resp.status; err.data = data;
      throw err;
    }
    return data;
  }

  /* el("div", {class: "x", onclick: fn}, ["text", childNode]) */
  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else node.setAttribute(k, v === true ? "" : String(v));
    }
    for (const c of [].concat(children ?? [])) {
      if (c === null || c === undefined || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

  function fmtTime(iso, withDate) {
    if (!iso) return "—";
    const d = new Date(iso);
    return withDate ? d.toLocaleString() : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function fmtNum(v, digits) {
    if (v === null || v === undefined || Number.isNaN(v)) return "—";
    const abs = Math.abs(v);
    if (abs >= 1e9) return (v / 1e9).toFixed(1) + "G";
    if (abs >= 1e6) return (v / 1e6).toFixed(1) + "M";
    if (abs >= 1e4) return (v / 1e3).toFixed(1) + "k";
    return Number(v).toLocaleString(undefined, { maximumFractionDigits: digits ?? 1 });
  }

  const LEVEL = { normal: "good", warning: "warning", critical: "critical" };
  function levelPill(level) {
    const cls = LEVEL[level] || "";
    return el("span", { class: `pill ${cls}` }, [el("span", { class: "dot" }), (level || "unknown").toUpperCase()]);
  }
  function statusPill(text, cls) {
    return el("span", { class: `pill ${cls || ""}` }, [el("span", { class: "dot" }), text]);
  }

  function emptyRow(colspan, title, detail) {
    return el("tr", {}, el("td", { colspan, class: "empty" }, [el("strong", { text: title }), detail || ""]));
  }

  function toast(message, kind) {
    const stack = document.getElementById("toasts");
    if (!stack) return;
    const t = el("div", { class: `toast ${kind || ""}`, role: "status", text: message });
    stack.append(t);
    setTimeout(() => t.remove(), 5000);
  }

  function confirmAction(title, body, okLabel) {
    const dlg = document.getElementById("confirm-dialog");
    document.getElementById("confirm-title").textContent = title;
    document.getElementById("confirm-body").textContent = body;
    const ok = document.getElementById("confirm-ok");
    ok.textContent = okLabel || "Confirm";
    return new Promise(resolve => {
      const done = (v) => { dlg.close(); ok.onclick = null; cancel.onclick = null; resolve(v); };
      const cancel = document.getElementById("confirm-cancel");
      ok.onclick = () => done(true);
      cancel.onclick = () => done(false);
      dlg.oncancel = () => resolve(false);
      dlg.showModal();
    });
  }

  function showDetail(title, contentNode) {
    const dlg = document.getElementById("detail-dialog");
    document.getElementById("detail-title").textContent = title;
    clear(document.getElementById("detail-body")).append(contentNode);
    document.getElementById("detail-close").onclick = () => dlg.close();
    dlg.showModal();
  }

  function kv(pairs) {
    const dl = el("dl", { class: "kv" });
    for (const [k, v] of pairs) dl.append(el("dt", { text: k }), el("dd", {}, v instanceof Node ? v : String(v ?? "—")));
    return dl;
  }

  /* Poll a loader; pause while the tab is hidden. */
  function poll(fn, ms) {
    let timer = null, busy = false;
    const tick = async () => {
      timer = null; busy = true;
      try { await fn(); } catch (e) { if (e.message !== "signed out") console.warn(e); }
      busy = false;
      if (!document.hidden) timer = setTimeout(tick, ms);
    };
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) { clearTimeout(timer); timer = null; }
      else if (!timer && !busy) tick();
    });
    tick();
  }

  /* Topbar status: controller + safe mode, from the real overview endpoint. */
  function setPill(id, text, cls) {
    const p = document.getElementById(id);
    if (!p) return;
    p.className = `pill ${cls}`;
    p.lastElementChild.textContent = text;
  }
  function setDot(id, cls, title) {
    const d = document.getElementById(id);
    if (d) { d.className = `sys-dot ${cls}`; d.title = title; }
  }
  async function refreshTopbar(overview) {
    const o = overview || await api("GET", "/api/overview");
    const c = o.controller.connected, e = o.engine && o.engine.running;
    setPill("ctrl-pill", c ? "Controller online" : "Controller offline", c ? "good" : "critical");
    setPill("engine-pill", e ? "Engine running" : "Engine stopped", e ? "good" : "critical");
    setPill("safe-pill", o.safe_mode ? "Protection off" : "Protection on", o.safe_mode ? "warning" : "good");
    setDot("side-ctrl", c ? "good" : "critical", c ? "connected" : (o.controller.error || "not connected"));
    setDot("side-engine", e ? "good" : "critical", e ? `cycle ${o.engine.cycle}` : (o.engine && o.engine.reason) || "not running");
    return o;
  }

  /* Small helpers shared by page scripts */
  function ago(iso) {
    if (!iso) return "—";
    const s = Math.round((Date.now() - new Date(iso)) / 1000);
    if (s < 5) return "just now";
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  }
  function humanize(s) { return String(s || "").replace(/_/g, " "); }

  /* Shows a "Still there?" bar for the last 60 s before the idle sign-out; when the time is up,
   * asks the server, which ends the session and sends the browser to the sign-in page. */
  function watchIdle() {
    const bar = document.getElementById("idle-warning");
    if (!idle || !bar) return;
    const text = document.getElementById("idle-text");
    const warnAt = Math.max(idle - 60, idle * 0.75);
    document.getElementById("idle-stay").addEventListener("click", () => {
      noteInput();
      api("GET", "/api/session").catch(() => {});
      bar.classList.add("hidden");
    });
    setInterval(() => {
      const quiet = (Date.now() - lastInput) / 1000;
      if (quiet >= idle + 2) {
        api("GET", "/api/session").catch(() => {});  // the server answers 401 and we go to sign-in
      } else if (quiet >= warnAt) {
        text.textContent = `You will be signed out in ${Math.max(0, Math.ceil(idle - quiet))} s because of inactivity.`;
        bar.classList.remove("hidden");
      } else {
        bar.classList.add("hidden");
      }
    }, 1000);
  }

  return { api, el, clear, fmtTime, fmtNum, levelPill, statusPill, emptyRow, toast, confirmAction,
           showDetail, kv, poll, refreshTopbar, ago, humanize, watchIdle };
})();

document.addEventListener("DOMContentLoaded", () => {
  if (!document.body.dataset.ownTopbar && document.getElementById("ctrl-pill")) {
    SNG.poll(() => SNG.refreshTopbar(), 10000);
  }
  SNG.watchIdle();
});
