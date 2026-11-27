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
});
