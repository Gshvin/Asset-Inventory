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

  // ---------------------------------------------------------------- Stock: drag items between sections
  const table = document.querySelector("table.stock[data-dnd]");
  if (table) {
    const csrf = table.dataset.csrf;
    const status = document.getElementById("dndstatus");
    let dragRow = null;

    const say = (msg, kind) => {
      if (!status) return;
      status.textContent = msg;
      status.className = "flash " + (kind || "ok");
      clearTimeout(say.t);
      say.t = setTimeout(() => status.classList.add("hidden"), 5000);
    };

    const refreshSection = (tb) => {
      const rows = tb.querySelectorAll("tr.itemrow");
      let units = 0;
      rows.forEach((r) => { units += parseInt(r.dataset.qty || "0", 10); });
      const c = tb.querySelector("[data-count]");
      if (c) c.textContent = `${rows.length} item${rows.length === 1 ? "" : "s"} · ${units} on hand`;
      const empty = tb.querySelector("tr.emptyrow");
      if (empty) empty.classList.toggle("hidden", rows.length > 0);
      // the section can be deleted without moving anything once it's empty
      const sel = tb.querySelector(".secdel select[name=move_to]");
      if (sel) sel.required = rows.length > 0;
      // update the header chip for this group
      const chip = document.querySelector(`[data-total-group="${CSS.escape(tb.dataset.group)}"] b`);
      if (chip) chip.textContent = units;
    };

    // only start a drag from the handle
    table.addEventListener("pointerdown", (e) => {
      const h = e.target.closest(".handle");
      if (h) h.closest("tr.itemrow").draggable = true;
    });
    table.addEventListener("dragstart", (e) => {
      const row = e.target.closest && e.target.closest("tr.itemrow");
      if (!row || !row.draggable) { e.preventDefault(); return; }
      dragRow = row;
      row.classList.add("dragging");
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", row.dataset.id);
      table.classList.add("dragmode");
    });
    table.addEventListener("dragend", () => {
      if (dragRow) { dragRow.classList.remove("dragging"); dragRow.draggable = false; }
      dragRow = null;
      table.classList.remove("dragmode");
      table.querySelectorAll(".dropover").forEach((t) => t.classList.remove("dropover"));
    });
    table.querySelectorAll("tbody.stocksection").forEach((tb) => {
      tb.addEventListener("dragover", (e) => {
        if (!dragRow) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = "move";
        table.querySelectorAll(".dropover").forEach((t) => t !== tb && t.classList.remove("dropover"));
        tb.classList.add("dropover");
      });
      tb.addEventListener("dragleave", (e) => {
        if (!tb.contains(e.relatedTarget)) tb.classList.remove("dropover");
      });
      tb.addEventListener("drop", async (e) => {
        e.preventDefault();
        tb.classList.remove("dropover");
        const row = dragRow;
        if (!row) return;
        const from = row.closest("tbody.stocksection");
        if (from === tb) return;
        const editRow = document.querySelector(`tr[data-edit-for="${row.dataset.id}"]`);
        // optimistic move
        const anchor = tb.querySelector("tr.emptyrow");
        tb.insertBefore(row, anchor);
        if (editRow) tb.insertBefore(editRow, anchor);
        refreshSection(from); refreshSection(tb);
        row.classList.add("moved");
        try {
          const body = new URLSearchParams({ csrf, group: tb.dataset.group });
          const r = await fetch(`/stock/${row.dataset.id}/move`, {
            method: "POST", body, credentials: "same-origin",
            headers: { "Accept": "application/json" },
          });
          const data = await r.json().catch(() => ({}));
          if (!r.ok) throw new Error(data.error || `Move failed (${r.status})`);
          if (editRow) { const sel = editRow.querySelector("select[name=item_group]"); if (sel) sel.value = data.to; }
          say(data.message || `Moved to ${data.to}.`, "ok");
        } catch (err) {
          // put it back
          const back = from.querySelector("tr.emptyrow");
          from.insertBefore(row, back);
          if (editRow) from.insertBefore(editRow, back);
          refreshSection(from); refreshSection(tb);
          say(err.message || "Move failed. Reload the page and try again.", "error");
        } finally {
          setTimeout(() => row.classList.remove("moved"), 1500);
        }
      });
    });
  }

  // Stock: warn when a Recount is applied to an item that's marked Ordered (a recount never clears it)
  document.querySelectorAll("form.adjust[data-ordered]").forEach((f) => {
    const sel = f.querySelector("select[name=mode]");
    const hint = f.querySelector(".recountwarn");
    if (!sel) return;
    const sync = () => { if (hint) hint.classList.toggle("hidden", sel.value !== "set"); };
    sel.addEventListener("change", sync);
    sync();
    f.addEventListener("submit", (e) => {
      if (sel.value === "set" && !confirm(`${f.dataset.device} is marked Ordered (${f.dataset.ordered}).\n\n` +
          "A recount does NOT clear the Ordered mark. If the order has arrived, use \"+ Receive\" instead.\n\nApply the recount anyway?")) {
        e.preventDefault();
      }
    });
  });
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


