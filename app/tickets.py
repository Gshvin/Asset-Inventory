"""Ticket number helpers: a ticket can be stored as a link (https://...) or a plain number.

Plain numbers are turned into links when TICKET_URL_TEMPLATE is set, e.g.
  TICKET_URL_TEMPLATE=https://gshvin.samanage.com/incidents/{ticket}
Only http/https links are ever rendered as clickable.
"""
import os
import re

from markupsafe import Markup, escape

TEMPLATE = os.environ.get("TICKET_URL_TEMPLATE", "").strip()
_NUM_IN_URL = re.compile(r"/(\d{3,})(?:[-/?#.]|$)")


def is_url(v) -> bool:
    return isinstance(v, str) and v.strip().lower().startswith(("http://", "https://"))


def url(v):
    if not v:
        return None
    v = str(v).strip()
    if is_url(v):
        return v
    if TEMPLATE and v.isdigit():
        return TEMPLATE.replace("{ticket}", v)
    return None


def label(v):
    if not v:
        return ""
    v = str(v).strip()
    if is_url(v):
        nums = _NUM_IN_URL.findall(v)
        return f"#{nums[-1]}" if nums else "Open ticket"
    return v


def html(v):
    """Jinja filter: clickable ticket link (opens in a new tab) or plain text."""
    if not v:
        return ""
    u = url(v)
    if not u:
        return escape(str(v))
    return Markup('<a class="ticket" href="{}" target="_blank" rel="noopener noreferrer" title="{}">{} ↗</a>').format(
        u, u, label(v))


def valid(v) -> bool:
    """A ticket value is valid if it's a number or an http(s) link."""
    if not v:
        return True
    v = str(v).strip()
    return v.isdigit() or v.upper() == "N/A" or is_url(v)
