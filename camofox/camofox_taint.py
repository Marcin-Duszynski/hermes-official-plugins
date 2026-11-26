"""Credential-tainted Camofox tabs.

A tab is tainted once browser_vault wrote a secret into it (an atomic ``vault-login`` or a secret
evaluate), and stays tainted until the tab is closed: navigating inside it does not clear it, because a
single-page app can keep the password in memory after the submit. On a tainted tab the tools refuse
page scripts (``browser_console``), screenshots (``browser_vision``) and ``browser_get_images``, and
snapshots mask every form-control value.

Keyed by (Camofox URL, userId, tabId): a tab id is only unique per server, and a managed identity's
tabs outlive the Hermes session that opened them (soft cleanup keeps them, a later session adopts
them), so the taint is cleared only when the tab itself goes away: the session is deleted on the server,
or the server says the tab is gone. A server that implements ``docs/vault-login-endpoint.md`` also
reports ``vaultTainted`` in ``GET /tabs``; an adopted tab carrying it is tainted here too.
"""

from __future__ import annotations

import re
import threading
from typing import Any

from . import camofox_client as client

_tainted: set[tuple[str, str, str]] = set()
_lock = threading.Lock()

TAINTED_ERROR = ("This tab is credential-tainted: browser_vault filled a saved login here, so page scripts, "
                 "screenshots, vision and image extraction stay refused on it until the tab is closed. Use "
                 "browser_snapshot, which masks form values, or open the next page in a fresh task.")


def _key(session: dict[str, Any], tab_id: Any = None) -> tuple[str, str, str]:
    return client.get_camofox_url(), str(session.get("user_id") or ""), str(tab_id or session.get("tab_id") or "")


def mark(session: dict[str, Any]) -> None:
    """Taint the session's current tab (before anything secret is sent to it)."""
    if session.get("tab_id"):
        with _lock:
            _tainted.add(_key(session))


def is_tainted(session: dict[str, Any]) -> bool:
    with _lock:
        return bool(session.get("tab_id")) and _key(session) in _tainted


def forget_tab(session: dict[str, Any], tab_id: Any) -> None:
    """The server says this tab is gone."""
    with _lock:
        _tainted.discard(_key(session, tab_id))


def forget_user(user_id: str) -> None:
    """Every tab of ``user_id`` on the current server is gone (its session was deleted)."""
    url = client.get_camofox_url()
    with _lock:
        for key in [k for k in _tainted if k[0] == url and k[1] == user_id]:
            _tainted.discard(key)


def adopt_server_taint(session: dict[str, Any], tabs: list[dict[str, Any]]) -> None:
    """Taint every listed tab the server itself reports as ``vaultTainted``."""
    with _lock:
        for tab in tabs:
            if isinstance(tab, dict) and tab.get("vaultTainted") is True and tab.get("tabId"):
                _tainted.add(_key(session, tab["tabId"]))


# Accessibility-snapshot lines of form controls that print a value: ``- textbox "Password": hunter2``.
_VALUE_LINE = re.compile(r'^(\s*-\s*(?:textbox|searchbox|combobox|spinbutton)\b[^:\n]*?(?:"[^"\n]*")?[^:\n]*):\s*\S.*$',
                         re.MULTILINE)


def mask_form_values(snapshot: str) -> str:
    """Replace every form control's printed value with ``«masked»`` (a tainted tab's snapshot)."""
    return _VALUE_LINE.sub(lambda m: f"{m.group(1)}: «masked»", snapshot)


def _reset_for_tests() -> None:
    with _lock:
        _tainted.clear()
