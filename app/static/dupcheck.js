// Add workstation: live duplicate check on Hostname / Tag Number, plus the "Replaces hostname" helper.
// Loaded only on the Add workstation form for editors and admins. No inline JS (CSP: script-src 'self').
document.addEventListener("DOMContentLoaded", () => {
  const form = document.querySelector("form[data-dupcheck]");
  if (!form) return;
  const url = form.dataset.dupcheck;
  const host = form.querySelector("input[name=hostname]");
  const tag = form.querySelector("input[name=tag_number]");
  const rep = form.querySelector("input[name=replaces_hostname]");
  const box = document.getElementById("dupcheck");
  const note = document.getElementById("replacesnote");
  const confirmWrap = document.getElementById("confirmreplace");
  const confirmBox = confirmWrap ? confirmWrap.querySelector("input[type=checkbox]") : null;
  const confirmHost = document.getElementById("confirmhost");
  if (!host || !tag || !rep || !box) return;

  const normHost = (v) => (v || "").replace(/\s+/g, "").toUpperCase();
  const normTag = (v) => (v || "").trim();  // exact: leading zeros matter
  const el = (name, cls, text) => {
    const e = document.createElement(name);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  };

  let auto = null;        // value this script put in Replaces hostname (null = the user owns the field)
  let dismissed = null;   // suggestion the user cleared with "Not a replacement" (for this hostname)
  let seq = 0, timer = null, lastKey = null, lastData = null;

  // ---------------------------------------------------------------- Replaces hostname + confirmation tick
  function syncConfirm() {
    if (!confirmWrap || !confirmBox) return;
    const v = normHost(rep.value);
    if (confirmHost && confirmHost.textContent !== v) confirmBox.checked = false;  // new target → re-confirm
    if (confirmHost) confirmHost.textContent = v;
    confirmWrap.classList.toggle("hidden", !v);
    confirmBox.required = !!v;
    if (!v) confirmBox.checked = false;
  }
  function setReplaces(value, byScript) {
    rep.value = value;
    auto = byScript ? value : null;
    syncConfirm();
  }
  function renderNote(d) {
    if (!note) return;
    note.textContent = "";
    note.className = "replacesnote";
    const v = normHost(rep.value);
    if (!v || !d || d.replaces !== v || d.replaces_active == null) return;
    if (d.replaces_active === 0) {
      note.textContent = `No active workstation is named ${v}, so nothing will be retired.`;
      note.classList.add("warn");
    } else {
      note.textContent = `Saving will retire ${d.replaces_active} active record${d.replaces_active === 1 ? "" : "s"} named ${v}.`;
      note.classList.add("info");
    }
  }

  // ---------------------------------------------------------------- results panel
  function matchLabel(m) {
    if (m.match === "both") return "Same hostname and tag";
    if (m.match === "hostname") return "Same hostname";
    return "Duplicated tag";
  }
  function renderMatches(d) {
    box.replaceChildren();
    const ms = (d && d.matches) || [];
    if (!ms.length) { box.classList.add("hidden"); return; }
    box.classList.remove("hidden");
    const active = ms.filter((m) => m.status === "Active");
    box.classList.toggle("onlyretired", active.length === 0);

    box.appendChild(el("div", "duptitle", active.length
      ? `⚠ Duplicate found — ${active.length} active record${active.length === 1 ? "" : "s"} already use${active.length === 1 ? "s" : ""} this ${d.hostname && d.tag ? "hostname or tag" : (d.hostname ? "hostname" : "tag")}`
      : "ℹ Matches found on retired records only"));

    const list = el("ul", "duplist");
    ms.forEach((m) => {
      const li = el("li", m.status === "Active" ? "dupitem" : "dupitem retired");
      const a = el("a", "mono", m.hostname || "(no hostname)");
      a.href = m.url; a.target = "_blank"; a.rel = "noopener";
      a.title = "Open this record in a new tab (your form stays as it is)";
      li.appendChild(a);
      li.appendChild(document.createTextNode(` · tag ${m.tag_number || "—"} `));
      li.appendChild(el("span", "badge " + (m.match === "tag" ? "high" : "medium"), matchLabel(m)));
      li.appendChild(el("span", "badge " + (m.status === "Active" ? "ok" : "muted"),
        m.status === "Active" ? "Active" : `Retired${m.retired_date ? " " + m.retired_date : ""}`));
      const meta = [m.owner, m.department, m.location].filter(Boolean).join(" · ");
      if (meta) li.appendChild(el("div", "small muted", meta));
      if (m.status !== "Active") {
        li.appendChild(el("div", "small muted", "Already retired — it has already been replaced, so it isn't used as a replacement."));
      } else if (m.match === "tag" && m.hostname) {
        const row = el("div", "dupactions");
        row.appendChild(el("span", "small duptag",
          `Duplicated tag: tag ${m.tag_number} is already assigned to ${m.hostname}. A new PC normally has its own tag — check the tag you entered.`));
        const b = el("button", "btn small ghost", "Use as replacement");
        b.type = "button";
        b.title = `Put ${m.hostname} in Replaces hostname`;
        b.addEventListener("click", () => {
          setReplaces(m.hostname, false);
          if (confirmBox) confirmBox.focus();
          schedule(0);
        });
        row.appendChild(b);
        li.appendChild(row);
      }
      list.appendChild(li);
    });
    box.appendChild(list);

    const same = active.find((m) => m.match === "both");
    if (same) {
      box.appendChild(el("p", "small dupwarn",
        `${same.hostname} with tag ${same.tag_number} is already recorded as active. If you're editing that PC, open its record instead of adding a new one.`));
    }
    if (d.suggest_replaces && normHost(rep.value) === d.suggest_replaces) {
      const p = el("p", "small dupnote",
        `Duplicate found. If you're replacing this workstation, Replaces hostname has been filled in with ${d.suggest_replaces}. ` +
        "Tick the confirmation box before saving, or choose “Not a replacement”.");
      const clear = el("button", "link small", "Not a replacement");
      clear.type = "button";
      clear.addEventListener("click", () => {
        dismissed = d.suggest_replaces + "|" + d.hostname;
        setReplaces("", false);
        renderNote(null);
        renderMatches(lastData);
      });
      p.appendChild(document.createTextNode(" "));
      p.appendChild(clear);
      box.appendChild(p);
    }
  }

  function apply(d) {
    lastData = d;
    const cur = normHost(rep.value);
    const sug = d.suggest_replaces;
    const isDismissed = sug && dismissed === sug + "|" + d.hostname;
    // Drop a stale prefill, but only one this script made (never the user's own entry).
    if (auto && cur === auto && sug !== auto) setReplaces("", false);
    // Prefill from an ACTIVE hostname match (retired records are never used).
    if (sug && !isDismissed && (!normHost(rep.value) || normHost(rep.value) === auto)) setReplaces(sug, true);
    renderMatches(d);
    renderNote(d);
    // Replaces value changed → refresh the "will retire N" note.
    if (normHost(rep.value) !== d.replaces) schedule(0);
  }

  // ---------------------------------------------------------------- fetch (debounced, newest response wins)
  async function run() {
    const h = normHost(host.value), t = normTag(tag.value), r = normHost(rep.value);
    const key = `${h}|${t}|${r}`;
    if (key === lastKey) return;
    lastKey = key;
    const my = ++seq;
    if (!h && !t && !r) { apply({ hostname: "", tag: "", matches: [], suggest_replaces: null, replaces: "", replaces_active: null }); return; }
    try {
      const res = await fetch(`${url}?${new URLSearchParams({ hostname: h, tag: t, replaces: r })}`,
        { credentials: "same-origin", headers: { "Accept": "application/json" } });
      const d = await res.json().catch(() => ({}));
      if (my !== seq) return;
      if (!res.ok) throw new Error(d.error || `HTTP ${res.status}`);
      apply(d);
    } catch (err) {
      if (my !== seq) return;
      lastKey = null;
      box.replaceChildren(el("div", "small muted",
        `Couldn't check for duplicates (${err.message}). You can still save; the Data Quality page will catch duplicates.`));
      box.classList.remove("hidden");
    }
  }
  function schedule(ms = 350) {
    clearTimeout(timer);
    timer = setTimeout(run, ms);
  }

  host.addEventListener("input", () => { dismissed = null; schedule(); });
  tag.addEventListener("input", () => schedule());
  rep.addEventListener("input", () => {
    if (normHost(rep.value) !== auto) auto = null;  // the user edited it: never auto-clear their value
    syncConfirm();
    schedule();
  });
  syncConfirm();
  if (host.value || tag.value || rep.value) schedule(0);
});

