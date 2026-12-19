/* Sign-in page: show the password, warn about Caps Lock, and show that the click was received. */
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const pass = $("password"), show = $("show-password"), go = $("login-go");
  const reveal = on => { pass.type = on ? "text" : "password"; show.textContent = on ? "Hide" : "Show"; show.setAttribute("aria-pressed", String(on)); };
  show.classList.remove("hidden");
  show.onclick = () => { reveal(pass.type === "password"); pass.focus(); };
  for (const ev of ["keydown", "keyup"]) pass.addEventListener(ev, e => {
    if (e.getModifierState) $("caps").classList.toggle("hidden", !e.getModifierState("CapsLock"));
  });
  $("login-form").addEventListener("submit", () => { reveal(false); go.disabled = true; go.textContent = "Signing in…"; });
  // coming back with the browser's Back button must not leave the button switched off
  window.addEventListener("pageshow", () => { go.disabled = false; go.textContent = "Sign in"; });
})();
