"""Shared pytest setup: isolate every test session in a temporary data dir."""
from __future__ import annotations

import os
import tempfile

_TMP = tempfile.mkdtemp(prefix="aegis-tests-")
os.environ.setdefault("AEGIS_DATA_DIR", _TMP)
os.environ.setdefault("AEGIS_DB_PATH", os.path.join(_TMP, "aegis.db"))

os.environ["ASSAY_DATA_DIR"] = _TMP
os.environ["ASSAY_DB_PATH"] = os.path.join(_TMP, "aegis.db")
os.environ["ASSAY_API_KEY"] = "test-only-key"
os.environ["ASSAY_ALLOWED_HOSTS"] = "testserver,localhost,127.0.0.1,[::1]"
os.environ["ASSAY_ALLOW_LOCAL"] = "1"
