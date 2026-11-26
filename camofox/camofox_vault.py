"""``browser_vault`` on Camofox pages: a :class:`agent.browser_page_backend.BrowserPageBackend`.

Camofox has no CDP endpoint, so the vault cannot reach its tab through the supervisor it uses for
``browser_exec``. Core asks this backend instead, for the task whose tab ``browser_navigate`` opened.
Scripts travel as a JSON body over the Camofox REST API into Playwright's ``page.evaluate``, never
argv. A secret-bearing script (the password fill) is sent only to a loopback or HTTPS Camofox, with
redirects refused; core wraps it so page errors stay in-page and replaces any failure text.

Atomic fill (``docs/vault-login-endpoint.md``): when the server advertises ``vault-login`` in
``/health``, the backend answers ``FillMode.ATOMIC`` and the vault's values go to
``POST /tabs/:id/vault-login`` (fill, verify and submit in one server-side step) instead of travelling
inside a script. ``browser.camofox.strict_vault: true`` makes that the only way: without the capability
the backend answers ``FillMode.REFUSED``, and a secret-bearing ``evaluate`` is refused outright. Every
secret write taints the tab first (``camofox_taint``).

Only registered on a core that has the seam (``ctx.register_browser_page_backend``).
"""

from __future__ import annotations

from typing import Any, Optional
from urllib.parse import urlsplit

import requests

from . import camofox_client as client
from . import camofox_policy as policy
from . import camofox_taint as taint

_LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
NO_PROXIES = {"http": "", "https": "", "all": ""}


def _tracked_session(task_id: Optional[str]) -> Optional[dict[str, Any]]:
    """The task's session if a browser tool already made one; never creates one (no tab side effects)."""
    with client._sessions_lock:
        return client._sessions.get(client._session_key(task_id))


def secret_transport_ok(url: str) -> bool:
    """A credential may go to this Camofox URL: HTTPS, or plain HTTP on loopback only; no userinfo.
    ``browser.camofox.allow_insecure_transport: true`` admits plain HTTP to any host."""
    parts = urlsplit(url)
    if parts.username or parts.password or parts.query or parts.fragment:
        return False
    allow_insecure = client.get_camofox_config().get("allow_insecure_transport") is True
    return parts.scheme == "https" or (parts.scheme == "http" and (parts.hostname in _LOOPBACK_HOSTS or allow_insecure))


VAULT_LOGIN_CAPABILITY = "vault-login"
# The server runs the vault's control inspection itself (no page script): needed on a credential-tainted
# tab, which refuses /evaluate, for a retry or an enter_code after the first fill.
VAULT_INSPECT_CAPABILITY = "vault-inspect"
# The contract's fixed error codes; anything else the server says is reported as "failed".
_SERVER_CODES = frozenset({"tab_not_found", "origin_mismatch", "busy", "field_not_found", "value_rejected",
                           "bad_request", "credential_tainted"})


def strict_vault() -> bool:
    """``browser.camofox.strict_vault``: secrets only through the server's atomic ``vault-login``."""
    return policy._truthy(client.get_camofox_config().get("strict_vault"))


def _server_code(resp: Optional[requests.Response]) -> str:
    try:
        code = resp.json().get("error") if resp is not None else None
    except (ValueError, AttributeError):
        code = None
    return code if code in _SERVER_CODES else "failed"


def make_page_backend():
    from agent.browser_page_backend import AtomicFillResult, BrowserPageBackend, FillMode

    class CamofoxPageBackend(BrowserPageBackend):
        name = "camofox"
        display_name = "Camofox"

        def has_page(self, task_id: str) -> bool:
            session = _tracked_session(task_id)
            return bool(client.get_camofox_url() and session and session.get("tab_id"))

        def page_url(self, task_id: str) -> Optional[str]:
            """The tab's URL from ``GET /tabs`` (the browser's own record; no page script)."""
            session = _tracked_session(task_id)
            if not session or not session.get("tab_id"):
                return None
            tabs = client.get("/tabs", params=client.user_params(session), timeout=10).get("tabs", [])
            for tab in tabs if isinstance(tabs, list) else []:
                if isinstance(tab, dict) and tab.get("tabId") == session["tab_id"]:
                    url = tab.get("url")
                    return url if isinstance(url, str) and url else None
            return None

        def inspect_controls(self, task_id: str, nonce: str) -> Optional[list]:
            if VAULT_INSPECT_CAPABILITY not in client.server_capabilities():
                return None
            session = _tracked_session(task_id)
            if not session or not session.get("tab_id"):
                raise RuntimeError(client.NO_SESSION_ERROR)
            resp = client.post(client.tab_path(session, "vault-inspect"), {"userId": session["user_id"], "nonce": nonce})
            controls = resp.get("controls") if isinstance(resp, dict) else None
            if not isinstance(resp, dict) or resp.get("ok") is not True or not isinstance(controls, list):
                raise RuntimeError("vault-inspect failed")
            return controls

        def fill_mode(self, task_id: str) -> FillMode:
            if VAULT_LOGIN_CAPABILITY in client.server_capabilities():
                return FillMode.ATOMIC
            return FillMode.REFUSED if strict_vault() else FillMode.EVALUATE

        def evaluate(self, task_id: str, expression: str, *, secret: bool) -> Any:
            session = _tracked_session(task_id)
            if not session or not session.get("tab_id"):
                raise RuntimeError(client.NO_SESSION_ERROR)
            if secret and strict_vault():
                raise RuntimeError("strict vault mode: secrets go only through the atomic vault-login endpoint")
            if secret and not secret_transport_ok(client.get_camofox_url()):
                raise RuntimeError("vault fills need CAMOFOX_URL on loopback or HTTPS")
            if secret:
                taint.mark(session)  # before the secret leaves: a failed write may still have landed
            # Empty-string proxies per scheme AND for "all": requests drops None-valued keys after it
            # merged the environment, so ALL_PROXY would still carry the fill script past the
            # loopback/HTTPS check above; "" survives the merge and means "no proxy".
            resp = client.request("post", client.tab_path(session, "evaluate"), allow_redirects=False,
                                  proxies=NO_PROXIES,
                                  json={"expression": expression, "userId": session["user_id"]}).json()
            if not isinstance(resp, dict) or "result" not in resp or resp.get("error"):
                raise RuntimeError(str(resp.get("error") if isinstance(resp, dict) else "") or "evaluate failed")
            return resp["result"]

        def atomic_fill(self, task_id: str, *, origin: str, fields: list, submit: bool) -> AtomicFillResult:
            session = _tracked_session(task_id)
            if not session or not session.get("tab_id"):
                return AtomicFillResult(ok=False, error="tab_not_found")
            if not secret_transport_ok(client.get_camofox_url()):
                return AtomicFillResult(ok=False, error="insecure_transport")
            taint.mark(session)
            body = {"userId": session["user_id"], "origin": origin, "submit": bool(submit),
                    "fields": [{"selector": f.selector, "value": f.value, "role": f.role} for f in fields]}
            try:
                # Same transport rules as a secret evaluate: no redirect, no environment proxy.
                resp = client.request("post", client.tab_path(session, "vault-login"), allow_redirects=False,
                                      proxies=NO_PROXIES, json=body)
            except requests.HTTPError as exc:
                status = exc.response.status_code if exc.response is not None else 0
                if status in (404, 405, 501) and _server_code(exc.response) != "tab_not_found":
                    client.server_capabilities(refresh=True)  # advertised, but the route is not there
                    return AtomicFillResult(ok=False, error="unsupported")
                return AtomicFillResult(ok=False, error=_server_code(exc.response))
            except requests.RequestException:
                return AtomicFillResult(ok=False, error="unreachable")
            if resp.status_code != 200:  # a 3xx: redirects are never followed with a credential
                return AtomicFillResult(ok=False, error="redirected")
            try:
                data = resp.json()
            except ValueError:
                data = None
            if not isinstance(data, dict) or data.get("ok") is not True:
                return AtomicFillResult(ok=False, error=_server_code(resp))
            url = data.get("url")
            return AtomicFillResult(ok=True, url=url if isinstance(url, str) else "")

    return CamofoxPageBackend()
