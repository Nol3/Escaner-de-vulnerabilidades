from __future__ import annotations

import sys
from unittest.mock import MagicMock

# WeasyPrint requires native libs (libgobject) unavailable in unit-test environments.
# Mock it before any app module triggers the import chain.
if "weasyprint" not in sys.modules:
    sys.modules["weasyprint"] = MagicMock()
