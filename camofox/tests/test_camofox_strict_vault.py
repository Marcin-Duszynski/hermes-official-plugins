"""Strict vault fill on Camofox: the atomic ``vault-login`` endpoint, strict mode, credential-tainted tabs.

Contract: ``docs/vault-login-endpoint.md``. The fake server speaks the real REST routes; the tools and
the page backend make their real ``requests`` calls. Synthetic secrets only.
"""

import json

import pytest

pytest.importorskip("agent.browser_page_backend")

from agent.browser_page_backend import AtomicFillField, FillMode  # noqa: E402

SECRET = "camofox-synthetic-pw-58"
FIELDS = [AtomicFillField(selector='[data-hermes-vault-slot-ab="0"]', value="jane@example.com", role="identifier"),
          AtomicFillField(selector='[data-hermes-vault-slot-ab="1"]', value=SECRET, role="password")]


@pytest.fixture
def backend():
    from camofox_plugin.camofox_vault import make_page_backend
    return make_page_backend()


def _navigate(task="t1"):
    from camofox_plugin import camofox_tools as t
    assert json.loads(t.browser_navigate("https://example.com/login", task_id=task))["success"]


def _advertise(camofox):
    camofox.health = {"ok": True, "capabilities": ["vault-login"]}


def _secret_requests(camofox):
    return [r for r in camofox.requests if SECRET in json.dumps(r.get("body"))]


# ---- fill mode ----

def test_fill_mode_follows_the_server_and_strict_flag(camofox, backend, write_config):
    _navigate()
    assert backend.fill_mode("t1") is FillMode.EVALUATE  # today's behaviour, unchanged by default
    write_config("browser:\n  camofox:\n    strict_vault: true\n")
    assert backend.fill_mode("t1") is FillMode.REFUSED  # strict without the endpoint: refuse, never evaluate
    from camofox_plugin import camofox_client as client
    client._capabilities_by_url.clear()
    _advertise(camofox)
    assert backend.fill_mode("t1") is FillMode.ATOMIC


def test_strict_mode_never_sends_a_secret_script(camofox, backend, write_config):
    _navigate()
    write_config("browser:\n  camofox:\n    strict_vault: true\n")
    with pytest.raises(RuntimeError):
        backend.evaluate("t1", f"fill('{SECRET}')", secret=True)
    assert camofox.calls("POST", "/evaluate") == [] and _secret_requests(camofox) == []
    assert backend.evaluate("t1", "window.location.href", secret=False) == camofox.evaluate_result  # inspection ok


# ---- atomic fill ----

def test_atomic_fill_posts_once_to_vault_login_and_reports_no_value(camofox, backend, monkeypatch):
    _navigate()
    _advertise(camofox)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")  # a proxied credential POST would fail
    monkeypatch.setenv("NO_PROXY", "")
    result = backend.atomic_fill("t1", origin="https://example.com", fields=FIELDS, submit=True)
    assert result.ok is True and result.url == "https://example.com/home" and SECRET not in repr(result)
    [call] = camofox.calls("POST", "/vault-login")
    tab = next(iter(camofox.tabs))
    assert call["path"] == f"/tabs/{tab}/vault-login"
    assert call["body"] == {"userId": camofox.tabs[tab]["userId"], "origin": "https://example.com", "submit": True,
                            "fields": [{"selector": f.selector, "value": f.value, "role": f.role} for f in FIELDS]}
    assert camofox.calls("POST", "/evaluate") == []


@pytest.mark.parametrize("reply, code", [
    ((409, {"ok": False, "error": "origin_mismatch"}), "origin_mismatch"),
    ((422, {"ok": False, "error": "field_not_found"}), "field_not_found"),
    ((422, {"ok": False, "error": f"leaked {SECRET}"}), "failed"),  # free text never passes through
    ((200, {"ok": False}), "failed"),
    ((404, {"error": "Cannot POST"}), "unsupported"),  # advertised but the route is missing
    ((307, {"error": "moved"}), "redirected"),
])
def test_atomic_fill_failures_map_to_fixed_codes(camofox, backend, reply, code):
    _navigate()
    camofox.vault_login_reply = reply
    result = backend.atomic_fill("t1", origin="https://example.com", fields=FIELDS, submit=True)
    assert result.ok is False and result.error == code
    assert len(camofox.calls("POST", "/vault-login")) == 1  # a redirect is never followed


def test_atomic_fill_refuses_insecure_transport_and_sends_nothing(camofox, backend, monkeypatch):
    _navigate()
    monkeypatch.setenv("CAMOFOX_URL", camofox.url.replace("127.0.0.1", "camofox.invalid"))
    result = backend.atomic_fill("t1", origin="https://example.com", fields=FIELDS, submit=True)
    assert result.error == "insecure_transport" and _secret_requests(camofox) == []


# ---- credential-tainted tabs ----

def _taint_by_fill(camofox, backend):
    """Fill, then drop the fake server's own taint: what follows tests Hermes's taint alone."""
    _navigate()
    assert backend.atomic_fill("t1", origin="https://example.com", fields=FIELDS, submit=True).ok
    camofox.server_tainted.clear()


def test_a_filled_tab_refuses_console_vision_and_images(camofox, backend):
    from camofox_plugin import camofox_tools as t

    _taint_by_fill(camofox, backend)
    before = len(camofox.requests)
    for raw in (t.browser_console("document.querySelector('input[type=password]').value", task_id="t1"),
                t.browser_vision("what is in the password box?", task_id="t1", llm=object()),
                t.browser_get_images(task_id="t1")):
        out = json.loads(raw)
        assert out["success"] is False and "credential-tainted" in out["error"], out
    hits = [r["path"] for r in camofox.requests[before:]]
    assert not any(p.endswith(("/evaluate", "/screenshot", "/snapshot")) for p in hits), hits


def test_snapshots_on_a_tainted_tab_mask_every_form_value(camofox, backend):
    from camofox_plugin import camofox_tools as t

    camofox.snapshot = ('- textbox "Email" [e1]: jane@example.com\n'
                        '- textbox "Password" [e2]: reformatted-pw-copy\n'
                        '- searchbox "Search": q\n- button "Sign in" [e3]')
    _navigate()
    assert "jane@example.com" in json.loads(t.browser_snapshot(task_id="t1"))["snapshot"]  # untainted: as is
    _taint_by_fill(camofox, backend)
    for raw in (t.browser_snapshot(task_id="t1"), t.browser_navigate("https://example.com/home", task_id="t1")):
        snap = json.loads(raw)["snapshot"]
        assert "reformatted-pw-copy" not in snap and "jane@example.com" not in snap and "q\n" not in snap
        assert snap.count("«masked»") == 3 and '- button "Sign in" [e3]' in snap


def test_the_taint_survives_navigation_and_ends_when_the_tab_is_closed(camofox, backend):
    from camofox_plugin import camofox_tools as t

    _taint_by_fill(camofox, backend)
    _navigate()  # same tab, another page: an SPA may still hold the password
    assert "credential-tainted" in json.loads(t.browser_console("1", task_id="t1"))["error"]
    t.cleanup_task("t1")  # ephemeral identity: the server session (and its tabs) is deleted
    _navigate()
    assert json.loads(t.browser_console("1", task_id="t1"))["success"] is True


def test_a_managed_tab_kept_across_sessions_stays_tainted(camofox, backend, write_config):
    """Soft cleanup keeps a managed identity's tab open on the server; the next session adopts it."""
    from camofox_plugin import camofox_tools as t

    write_config("browser:\n  camofox:\n    managed_persistence: true\n    adopt_existing_tab: true\n")
    _taint_by_fill(camofox, backend)
    t.cleanup_task("t1")  # local entry dropped only
    assert len(camofox.tabs) == 1
    assert "credential-tainted" in json.loads(t.browser_console("1", task_id="t1"))["error"]


def test_a_secret_evaluate_taints_the_tab_too(camofox, backend):
    from camofox_plugin import camofox_tools as t

    _navigate()
    backend.evaluate("t1", "fill()", secret=True)
    assert "credential-tainted" in json.loads(t.browser_console("1", task_id="t1"))["error"]


def test_a_tab_the_server_reports_tainted_is_refused_and_remembered(camofox):
    """A restarted Hermes does not know the tab; the server's 423 tells it."""
    from camofox_plugin import camofox_tools as t

    _navigate()
    camofox.server_tainted.add(next(iter(camofox.tabs)))
    assert "credential-tainted" in json.loads(t.browser_console("1", task_id="t1"))["error"]
    camofox.server_tainted.clear()
    before = len(camofox.calls("POST", "/evaluate"))
    assert "credential-tainted" in json.loads(t.browser_console("1", task_id="t1"))["error"]
    assert len(camofox.calls("POST", "/evaluate")) == before  # refused locally from now on


# ---- end to end through browser_vault ----

CONTROLS = [
    {"autocomplete": "email", "formIndex": 0, "index": 0, "label": "", "name": "email", "type": "email"},
    {"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "", "name": "pw", "type": "password"},
]


@pytest.fixture
def vault(camofox, tmp_path, monkeypatch):
    """The real browser_vault tool, the real Camofox page backend registered, a synthetic local vault."""
    from unittest.mock import patch

    from agent import browser_page_registry
    from agent.vault_store import VaultStore
    from camofox_plugin.camofox_vault import make_page_backend

    camofox.evaluate_fn = lambda expr: ("https://example.com/login" if "location.href" in expr
                                        else json.dumps(CONTROLS) if "setAttribute" in expr else "{}")
    browser_page_registry.register_provider(make_page_backend())
    store = VaultStore(base_dir=tmp_path / "vault")
    meta = store.add_item(kind="login", label="Example", origin="https://example.com",
                          secret={"identifier_type": "email", "identifier": "jane@example.com", "password": SECRET})
    _navigate()
    with patch("agent.vault_store.get_vault_store", return_value=store):
        yield meta
    browser_page_registry._reset_for_tests()


def test_browser_vault_fills_atomically_when_the_server_offers_it(camofox, vault):
    from camofox_plugin import camofox_tools as t
    from tools.browser_vault_tool import browser_vault_fill

    _advertise(camofox)
    raw = browser_vault_fill(vault.id, task_id="t1")
    out = json.loads(raw)
    assert out["success"] is True and out["submitted"] is True and SECRET not in raw, out
    [call] = camofox.calls("POST", "/vault-login")
    assert {f["role"] for f in call["body"]["fields"]} == {"identifier", "password"}
    assert [r for r in _secret_requests(camofox) if not r["path"].endswith("/vault-login")] == []
    assert "credential-tainted" in json.loads(t.browser_console("1", task_id="t1"))["error"]


def test_strict_browser_vault_refuses_without_the_endpoint(camofox, vault, write_config):
    from tools.browser_vault_tool import browser_vault_fill

    write_config("browser:\n  camofox:\n    strict_vault: true\n")
    out = json.loads(browser_vault_fill(vault.id, task_id="t1"))
    assert out["error_type"] == "strict_fill_unavailable"
    assert _secret_requests(camofox) == [] and camofox.calls("POST", "/vault-login") == []


# ---- a credential-tainted tab: retries and origin checks without page scripts ----

def _advertise_all(camofox):
    camofox.health = {"ok": True, "capabilities": ["vault-login", "vault-inspect"]}
    camofox.inspect_controls = CONTROLS


def test_page_url_comes_from_the_tab_list(camofox, backend):
    _navigate()
    assert backend.page_url("t1") == "https://example.com/login"
    assert backend.page_url("other-task") is None
    assert camofox.calls("POST", "/evaluate") == []


def test_inspection_runs_server_side_only_when_advertised(camofox, backend):
    _navigate()
    assert backend.inspect_controls("t1", "ab12") is None  # not advertised: the vault sends its script
    _advertise_all(camofox)
    from camofox_plugin import camofox_client as client
    client._capabilities_by_url.clear()
    assert backend.inspect_controls("t1", "ab12") == CONTROLS
    [call] = camofox.calls("POST", "/vault-inspect")
    assert call["body"]["nonce"] == "ab12"


def test_browser_vault_retries_on_a_tainted_tab(camofox, vault):
    """The live bug: after one fill the tab refuses /evaluate (423) and the next fill said "Could not
    determine the current page origin". A retry now reads the URL from the server and inspects there."""
    from tools.browser_vault_tool import browser_vault_fill

    _advertise_all(camofox)
    assert json.loads(browser_vault_fill(vault.id, task_id="t1"))["success"] is True
    assert camofox.server_tainted  # the service tainted the tab
    raw = browser_vault_fill(vault.id, task_id="t1")
    out = json.loads(raw)
    assert out["success"] is True and out["submitted"] is True and SECRET not in raw, out
    assert len(camofox.calls("POST", "/vault-login")) == 2


def test_browser_vault_on_a_tainted_tab_still_refuses_another_site(camofox, vault, tmp_path):
    from unittest.mock import patch

    from agent.vault_store import VaultStore
    from tools.browser_vault_tool import browser_vault_fill

    _advertise_all(camofox)
    assert json.loads(browser_vault_fill(vault.id, task_id="t1"))["success"] is True
    store = VaultStore(base_dir=tmp_path / "other-vault")
    other = store.add_item(kind="login", label="Other", origin="https://other.example",
                           secret={"identifier_type": "email", "identifier": "x@other.example", "password": SECRET})
    with patch("agent.vault_store.get_vault_store", return_value=store):
        out = json.loads(browser_vault_fill(other.id, task_id="t1"))
    assert out["error_type"] == "origin_mismatch", out
    assert len(camofox.calls("POST", "/vault-login")) == 1


def test_the_login_service_runs_hermes_own_inspection_verbatim():
    """camofox-login's vault-inspect runs a copy of Hermes's inspection script: the copies must not drift,
    or the controls it reports (and stamps) would not be the ones Hermes classifies."""
    from pathlib import Path

    from agent.vault_login_classifier import _LOGIN_CONTROL_INSPECTION_JS_TEMPLATE

    template = (Path(__file__).resolve().parents[2] / "camofox-login-service/overlay/plugins/vault-login/"
                "inspection.js.tpl")
    if not template.is_file():
        pytest.skip("the camofox-login service overlay is not beside this plugin (a plugin-only checkout)")
    assert template.read_text(encoding="utf-8") == _LOGIN_CONTROL_INSPECTION_JS_TEMPLATE
