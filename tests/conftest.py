import pytest


@pytest.fixture(autouse=True)
def _own_key_folder(tmp_path, monkeypatch):
    """Kein Test schreibt in den echten Schlüsselordner oder findet den Schlüssel eines früheren Laufs."""
    monkeypatch.setenv("ANONYMIZER_KEYS_DIR", str(tmp_path / "keys"))
