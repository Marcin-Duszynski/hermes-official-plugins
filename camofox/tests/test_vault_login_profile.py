"""docs/vault-login-profile.yaml, loaded as a real profile config: the agent gets the Camofox browser
basics and browser_vault, nothing else, and the page tools it must not have are refused by name."""

import json
import shutil
from pathlib import Path

import pytest

pytest.importorskip("tools.disabled_tools_policy")

import camofox_plugin  # noqa: E402

PROFILE = Path(__file__).resolve().parents[1] / "docs" / "vault-login-profile.yaml"
ALLOWED = {"browser_navigate", "browser_snapshot", "browser_click", "browser_type", "browser_scroll",
           "browser_back", "browser_press", "browser_vault"}


class _Ctx:
    """Registers into the real core registries, as the plugin loader would."""

    def __init__(self):
        self.names = []

    def register_tool(self, name, toolset, schema, handler, check_fn=None, emoji="", **_):
        from tools.registry import registry
        registry.register(name=name, toolset=toolset, schema=schema, handler=handler, check_fn=check_fn, emoji=emoji)
        self.names.append(name)

    def register_browser_page_backend(self, backend):
        from agent import browser_page_registry
        browser_page_registry.register_provider(backend)

    def register_hook(self, *a, **k):
        pass

    def register_auxiliary_task(self, *a, **k):
        pass

    def register_cli_command(self, *a, **k):
        pass

    llm = None


@pytest.fixture
def vault_login_profile(_isolated_home, camofox):
    import hermes_cli.config as hc
    from agent import browser_page_registry
    from tools.registry import registry

    shutil.copy(PROFILE, _isolated_home / "config.yaml")
    hc._LOAD_CONFIG_CACHE.clear()
    ctx = _Ctx()
    camofox_plugin.register(ctx)
    yield hc.load_config()
    for name in ctx.names:
        registry.deregister(name)
    browser_page_registry._reset_for_tests()
    hc._LOAD_CONFIG_CACHE.clear()


def test_every_name_in_the_profile_is_a_real_toolset(vault_login_profile):
    from toolsets import validate_toolset
    assert all(validate_toolset(name) for name in vault_login_profile["agent"]["disabled_toolsets"])
    assert vault_login_profile["browser"]["camofox"]["strict_vault"] is True
    assert vault_login_profile["plugins"]["enabled"] == ["camofox"]


def test_the_env_example_points_at_the_login_service():
    """The camofox-login service (deploy/camofox-login) listens on 127.0.0.1:9390 only."""
    env = dict(line.split("=", 1) for line in (PROFILE.parent / "vault-login-profile.env.example").read_text()
               .splitlines() if line and not line.startswith("#"))
    assert env["CAMOFOX_URL"] == "http://127.0.0.1:9390"
    assert "access-key" in env["CAMOFOX_API_KEY"]  # a placeholder naming the key file, never a key


def test_the_profile_offers_only_the_browser_basics_and_the_vault(vault_login_profile):
    import model_tools
    from hermes_cli.tools_config import _get_platform_tools

    enabled = sorted(_get_platform_tools(vault_login_profile, "cli"))
    defs = model_tools.get_tool_definitions(enabled_toolsets=enabled,
                                            disabled_toolsets=vault_login_profile["agent"]["disabled_toolsets"],
                                            quiet_mode=True, skip_tool_search_assembly=True)
    assert {d["function"]["name"] for d in defs} == ALLOWED


@pytest.mark.parametrize("name", ["browser_console", "browser_vision", "browser_get_images", "browser_exec"])
def test_the_page_reading_tools_are_refused_even_by_name(vault_login_profile, name):
    import model_tools
    out = model_tools.handle_function_call(name, {"expression": "1", "question": "x", "code": "1"}, task_id="t1")
    assert "agent.disabled_tools" in json.loads(out)["error"]


def test_the_left_core_conversion_leaves_the_profile_alone(_isolated_home):
    """Copied over a profile's config.yaml, the example must not look pre-split: the one-time "Camofox
    left core" conversion turns core's `browser` toolset off in such a home, which takes browser_vault
    with it (found running the profile end to end). The schema stamp marks the file post-split."""
    from hermes_cli import left_core_migration as lcm

    camofox_row = next(f for f in lcm.LEFT_CORE if f.plugin == "camofox")
    text = PROFILE.read_text()
    (_isolated_home / "config.yaml").write_text(text)
    assert lcm._predates_split(_isolated_home, camofox_row) is False
    (_isolated_home / "config.yaml").write_text(text.replace("_config_version: 54\n", ""))
    assert lcm._predates_split(_isolated_home, camofox_row) is True  # what the stamp prevents
