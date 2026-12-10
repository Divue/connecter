import sys
from pathlib import Path

import pytest

# Ensure project root is on sys.path for imports like `core` and `connectors`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import core.database as core_db  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Use a fresh temporary SQLite database for every test."""
    db_file = tmp_path / "test_calls.db"
    monkeypatch.setattr(core_db, "DB_PATH", db_file)
    core_db.init_db()
    yield db_file
