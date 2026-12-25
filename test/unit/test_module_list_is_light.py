"""Every API worker loads all modules to list them. Large libraries that only a scan uses must not come along."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CODE = """
import sys
from spiderfoot.helpers import SpiderFootHelpers
modules = SpiderFootHelpers.loadModulesAsDict("modules", ["sfp_template.py"])
assert {"sfp_phone", "sfp_telegram"} <= set(modules)
print("LOADED", *(m for m in ("telethon", "phonenumbers.geodata", "phonenumbers.carrierdata") if m in sys.modules))
"""


def test_listing_the_modules_loads_no_large_library():
    run = subprocess.run([sys.executable, "-c", CODE], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr[-2000:]
    assert run.stdout.strip().splitlines()[-1] == "LOADED"
