"""Fixes found by reading the rc.57 logs: a module that did not load, a contract warning on every module at every scan
start, an undeclared event, and a failing SQL probe logged 190 times per scan."""
import textwrap



def test_api_key_instructions_accepts_the_list_modules_write():
    from spiderfoot.plugins import module_contract as mc
    cls = next(v for k, v in vars(mc).items() if isinstance(v, type) and "apiKeyInstructions" in getattr(v, "model_fields", {}))
    assert cls(apiKeyInstructions=["Visit a site", "Copy the key"]).apiKeyInstructions == ["Visit a site", "Copy the key"]
    assert cls(apiKeyInstructions="one string").apiKeyInstructions == "one string"
    assert cls().apiKeyInstructions is None


def test_registry_loads_a_dataclass_module_with_future_annotations(tmp_path):
    from spiderfoot.plugins.module_registry import ModuleRegistry
    src = textwrap.dedent('''
        from __future__ import annotations
        from dataclasses import dataclass
        from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin

        @dataclass
        class Thing:
            name: str
            n: int = 0

        class sfp__dc_probe(SpiderFootAsyncPlugin):
            """probe"""
            meta = {"name": "probe", "summary": "probe", "flags": [], "useCases": [], "categories": ["Content Analysis"]}
            opts = {}
            optdescs = {}
            def watchedEvents(self): return ["ROOT"]
            def producedEvents(self): return []
    ''')
    f = tmp_path / "sfp__dc_probe.py"
    f.write_text(src)
    desc, cls = ModuleRegistry._introspect(str(f))
    assert cls is not None and cls.__name__ == "sfp__dc_probe"
    import sys
    assert "sfp__dc_probe" not in sys.modules      # not left behind


def test_internetdb_declares_the_ip_address_event_it_emits():
    from modules.sfp_internetdb import sfp_internetdb
    assert "IP_ADDRESS" in sfp_internetdb().producedEvents()
