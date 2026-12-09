// Progressive enhancements. No inline JS (CSP: script-src 'self').
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-autosubmit]").forEach((el) =>
    el.addEventListener("change", () => el.form && el.form.submit()));
  document.querySelectorAll("form[data-confirm]").forEach((f) =>
    f.addEventListener("submit", (e) => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));
  document.querySelectorAll("[data-toggle]").forEach((b) =>
    b.addEventListener("click", () => {
      const t = document.getElementById(b.dataset.toggle);
      if (!t) return;
      t.classList.toggle("hidden");
      const input = t.querySelector("input[type=url], input:not([type=hidden])");
      if (input && !t.classList.contains("hidden")) input.focus();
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

  // Deep link to a stock row (e.g. from the dashboard "+ Add link"): highlight it and open its link form
  if (location.hash && location.hash.startsWith("#item-")) {
    const row = document.getElementById(location.hash.slice(1));
    if (row) {
      row.classList.add("target");
      const lf = row.querySelector(".linkform.hidden");
      if (lf && !row.querySelector(".buylink")) { lf.classList.remove("hidden"); const i = lf.querySelector("input[type=url]"); if (i) i.focus(); }
    }
  }

  // Import / Export: date range quick presets
  const rf = document.querySelector(".rangeform");
  if (rf) {
    const fmt = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
    const from = rf.querySelector("input[name=from]"), to = rf.querySelector("input[name=to]");
    rf.querySelectorAll("[data-range]").forEach((b) => b.addEventListener("click", () => {
      const now = new Date(); let s, e = now;
      const r = b.dataset.range;
      if (r === "month") s = new Date(now.getFullYear(), now.getMonth(), 1);
      else if (r === "lastmonth") { s = new Date(now.getFullYear(), now.getMonth() - 1, 1); e = new Date(now.getFullYear(), now.getMonth(), 0); }
      else if (r === "year") s = new Date(now.getFullYear(), 0, 1);
      else { s = new Date(now); s.setDate(s.getDate() - parseInt(r, 10)); }
      from.value = fmt(s); to.value = fmt(e); rf.submit();
    }));
    rf.addEventListener("submit", (e) => {
      if (from.value && to.value && from.value > to.value) { e.preventDefault(); alert("The From date is after the To date."); }
    });
  }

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
