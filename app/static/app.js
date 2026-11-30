// Progressive enhancements. No inline JS (CSP: script-src 'self').
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-autosubmit]").forEach((el) =>
    el.addEventListener("change", () => el.form && el.form.submit()));
  document.querySelectorAll("form[data-confirm]").forEach((f) =>
    f.addEventListener("submit", (e) => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));
  document.querySelectorAll("[data-toggle]").forEach((b) =>
    b.addEventListener("click", () => {
      const t = document.getElementById(b.dataset.toggle);
      if (t) t.classList.toggle("hidden");
    }));
  document.querySelectorAll("tr[data-href]").forEach((tr) =>
    tr.addEventListener("click", (e) => {
      if (e.target.closest("a,button,input,select,label,form")) return;
      window.location = tr.dataset.href;
    }));
  document.querySelectorAll("[data-back]").forEach((b) => b.addEventListener("click", () => history.back()));
  const quick = document.querySelector(".quick input");
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && quick && !e.target.closest("input,textarea,select")) { e.preventDefault(); quick.focus(); }
  });

  // Data Quality: show what changed since the previous check (per browser)
  const q = document.getElementById("qdelta");
  if (q) {
    const KEY = "assetTracker.qualityCounts";
    const now = {};
    for (const [k, v] of Object.entries(q.dataset)) if (k !== "checked") now[k] = parseInt(v, 10) || 0;
    let prev = null;
    try { prev = JSON.parse(localStorage.getItem(KEY) || "null"); } catch (e) { prev = null; }
    if (prev && prev.counts) {
      const changes = [];
      document.querySelectorAll(".delta[data-key]").forEach((s) => {
        const k = s.dataset.key;
        if (!(k in prev.counts)) return;
        const d = now[k] - prev.counts[k];
        if (d !== 0) {
          s.textContent = (d > 0 ? "+" : "−") + Math.abs(d);
          s.className = "delta " + (d > 0 ? "up" : "down");
          const chip = s.closest("[data-name]");
          if (chip) changes.push(`${chip.dataset.name} ${d > 0 ? "+" : "−"}${Math.abs(d)}`);
        }
      });
      if (changes.length) {
        q.textContent = `Changes since your last check (${prev.checked}): ${changes.join(", ")}.`;
        q.classList.add(now.total > prev.counts.total ? "warn" : "ok");
      } else {
        q.textContent = `No changes since your last check (${prev.checked}).`;
      }
      q.classList.remove("hidden");
    }
    try { localStorage.setItem(KEY, JSON.stringify({ counts: now, checked: q.dataset.checked })); } catch (e) {}
  }
});
