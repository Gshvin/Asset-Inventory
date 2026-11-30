"""Data-quality checks for the active workstation list (recomputed from the database on every page load)."""
import re
from collections import defaultdict

from . import tickets

HOST_RE = re.compile(r"^GSH\d{9}$")
STILL_WIN10_RE = re.compile(r"still\s+(on\s+)?win(dows)?\s*10", re.I)
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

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
    # added later — kept at the end so the Data Quality change counters stay aligned
    "Missing department": ("medium", "Record has no department."),
    "Missing ownership": ("medium", "Ownership (Individual/Shared) is blank."),
}


def _issue(kind, r, detail=""):
    return {"kind": kind, "severity": CHECKS[kind][0], "id": r["id"], "hostname": r["hostname"],
            "tag_number": r["tag_number"], "department": r["department"], "detail": detail}


def find_issues(rows):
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
    issues.sort(key=lambda i: (SEVERITY_ORDER[i["severity"]], i["kind"], i["hostname"] or ""))
    dup_groups.sort(key=lambda d: d["hostname"])
    return issues, dup_groups


def issue_map(issues):
    m = defaultdict(list)
    for i in issues:
        m[i["id"]].append(i)
    return m
