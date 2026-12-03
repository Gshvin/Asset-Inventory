"""Data-quality checks for the active workstation list (recomputed from the database on every page load).

Automatic checks find problems in the data. Manual flags add issues too: when someone flags a
workstation, they pick a category (any automatic check type, or one of the manual-only categories
below) and the record is listed under that category on the Data Quality page.
"""
import re
from collections import defaultdict

from . import tickets

HOST_RE = re.compile(r"^GSH\d{9}$")
STILL_WIN10_RE = re.compile(r"still\s+(on\s+)?win(dows)?\s*10", re.I)
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

# Order matters: new entries go at the END so the Data Quality change counters stay aligned.
CHECKS = {
    "Duplicate hostname": ("high", "Same hostname on more than one active record — usually a replaced PC whose old row was never retired."),
    "Duplicate tag number": ("high", "Same asset tag on more than one active record."),
    "Missing hostname": ("high", "Record has no hostname."),
    "Missing tag number": ("medium", "Record has no asset tag."),
    "Missing location": ("medium", "Record has no location."),
    "Still on Windows 10": ("medium", "Notes say the device is still on Windows 10."),
    "Non-standard hostname": ("low", "Hostname does not match GSH + 9 digits."),
    "Missing owner": ("low", "Owner (name or username) is blank."),
    "Missing created date": ("low", "Created Date is blank."),
    "Modified before created": ("low", "Last Modified Date is earlier than Created Date."),
    "Ticket number not numeric": ("low", "Ticket Number is neither a ticket number nor a ticket link."),
    "Missing department": ("medium", "Record has no department."),
    "Missing ownership": ("medium", "Ownership (Individual/Shared) is blank."),
    # Manual-only categories (only ever come from a flag)
    "Needs physical verification": ("medium", "Flagged: someone needs to physically confirm the device, location or tag."),
    "Wrong owner or location": ("medium", "Flagged: the owner or location on file is known to be wrong."),
    "Hardware issue": ("medium", "Flagged: known hardware problem on this device."),
    "Pending disposal": ("low", "Flagged: device is waiting to be retired or disposed."),
    "Loaner / temporary": ("low", "Flagged: temporary or loaner assignment."),
    "Other": ("low", "Flagged for another reason (see the flag reason)."),
}
MANUAL_ONLY = {"Needs physical verification", "Wrong owner or location", "Hardware issue",
               "Pending disposal", "Loaner / temporary", "Other"}
AUTO_CHECKS = [k for k in CHECKS if k not in MANUAL_ONLY]


def _issue(kind, r, detail=""):
    return {"kind": kind, "severity": CHECKS[kind][0], "id": r["id"], "hostname": r["hostname"],
            "tag_number": r["tag_number"], "department": r["department"], "detail": detail, "manual": False}


def find_issues(rows, flags=None):
    """Return (issues, duplicate_groups). `flags` = {ws_id: flag} adds manually flagged issues."""
    issues = []
    by_host, by_tag = defaultdict(list), defaultdict(list)
    for r in rows:
        h, t = r["hostname"], r["tag_number"]
        if not h:
            issues.append(_issue("Missing hostname", r))
        else:
            by_host[h.upper()].append(r)
            if not HOST_RE.match(h):
                issues.append(_issue("Non-standard hostname", r, h))
        if not t:
            issues.append(_issue("Missing tag number", r))
        else:
            by_tag[t].append(r)
        if not r["location"]:
            issues.append(_issue("Missing location", r))
        if not r["department"]:
            issues.append(_issue("Missing department", r))
        if not r["ownership"]:
            issues.append(_issue("Missing ownership", r))
        if not r["owner"]:
            issues.append(_issue("Missing owner", r))
        if not r["created_date"]:
            issues.append(_issue("Missing created date", r))
        elif r["modified_date"] and r["modified_date"] < r["created_date"]:
            issues.append(_issue("Modified before created", r, f"{r['created_date']} → {r['modified_date']}"))
        if not tickets.valid(r["ticket_number"]):
            issues.append(_issue("Ticket number not numeric", r, r["ticket_number"]))
        if r["notes"] and STILL_WIN10_RE.search(r["notes"]):
            issues.append(_issue("Still on Windows 10", r, r["notes"]))
    dup_groups = []
    for h, group in by_host.items():
        if len(group) > 1:
            group = sorted(group, key=lambda g: (g["created_date"] or "", g["id"]))
            dup_groups.append({"hostname": h, "records": group})
            for g in group:
                others = ", ".join(f"tag {o['tag_number'] or '—'} ({o['created_date'] or 'no date'})"
                                   for o in group if o["id"] != g["id"])
                issues.append(_issue("Duplicate hostname", g, f"Also: {others}"))
    for t, group in by_tag.items():
        if len(group) > 1:
            for g in group:
                others = ", ".join(o["hostname"] or "—" for o in group if o["id"] != g["id"])
                issues.append(_issue("Duplicate tag number", g, f"Also on: {others}"))

    # Manual flags: list the record under the flag's category unless an automatic check already does
    if flags:
        auto = {(i["id"], i["kind"]) for i in issues}
        has_auto = {i["id"] for i in issues}
        for r in rows:
            f = flags.get(r["id"])
            if not f:
                continue
            cat = f.get("category") if f.get("category") in CHECKS else None
            if cat is None and r["id"] in has_auto:
                continue  # older flag with no category on a record that already has issues
            cat = cat or "Other"
            if (r["id"], cat) in auto:
                continue
            i = _issue(cat, r, f.get("reason") or "")
            i["manual"] = True
            issues.append(i)

    for i in issues:
        i["flag"] = (flags or {}).get(i["id"])
    issues.sort(key=lambda i: (SEVERITY_ORDER[i["severity"]], i["kind"], i["hostname"] or ""))
    dup_groups.sort(key=lambda d: d["hostname"])
    return issues, dup_groups


def issue_map(issues):
    m = defaultdict(list)
    for i in issues:
        m[i["id"]].append(i)
    return m
