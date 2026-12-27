"""Load the plugins the way 'vol -p plugins' does."""

import sys
from pathlib import Path

import volatility3.plugins

ROOT = Path(__file__).resolve().parent.parent
volatility3.plugins.__path__.insert(0, str(ROOT / "plugins"))
sys.path.insert(0, str(ROOT / "tests"))
