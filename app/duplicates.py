"""Live duplicate detection for the Add workstation form.

Matching rules (agreed with Infrastructure Services):
  * Hostname: spaces removed, case-insensitive (same normalisation the form uses when saving).
  * Tag: exact text after trimming the ends. Leading zeros matter: "001234" is NOT "1234".
  * Retired records are returned (marked Retired) but are never suggested as the record being
    replaced, because they have already been replaced.
"""

FIELDS = ("id", "hostname", "tag_number", "status", "owner", "department", "location",
          "created_date", "retired_date")


def norm_host(value) -> str:
    return "".join(str(value or "").split()).upper()


def norm_tag(value) -> str:
    return str(value or "").strip()


def check(conn, hostname="", tag="", replaces="") -> dict:
    """Find existing records with the same hostname and/or tag.

    Returns {hostname, tag, matches[], suggest_replaces, replaces, replaces_active}.
    matches: active records first, newest first; each has match = "hostname" | "tag" | "both" and a url.
    suggest_replaces: hostname of the newest ACTIVE hostname match (prefilled into Replaces hostname).
    replaces_active: how many active records the Replaces hostname value would retire (None if blank).
    """
    h, t, r = norm_host(hostname), norm_tag(tag), norm_host(replaces)
    matches = []
    if h or t:
        rows = conn.execute(
            f"SELECT {', '.join(FIELDS)} FROM workstations "
            "WHERE (?<>'' AND upper(replace(hostname,' ',''))=?) OR (?<>'' AND trim(tag_number)=?) "
            "ORDER BY status='Active' DESC, created_date DESC, id DESC",
            (h, h, t, t)).fetchall()
        for row in rows:
            m = {k: row[k] for k in FIELDS}
            host_hit = bool(h) and norm_host(row["hostname"]) == h
            tag_hit = bool(t) and norm_tag(row["tag_number"]) == t
            m["match"] = "both" if host_hit and tag_hit else ("hostname" if host_hit else "tag")
            m["url"] = f"/workstations/{row['id']}"
            matches.append(m)
    suggest = next((m["hostname"] for m in matches
                    if m["status"] == "Active" and m["match"] in ("hostname", "both")), None)
    replaces_active = None
    if r:
        replaces_active = conn.execute(
            "SELECT COUNT(*) FROM workstations WHERE status='Active' AND hostname=?", (r,)).fetchone()[0]
    return {"hostname": h, "tag": t, "matches": matches, "suggest_replaces": suggest,
            "replaces": r, "replaces_active": replaces_active}

