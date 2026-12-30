"""Einstellungen für Anwendungen, die das Modul einbinden. Alle Angaben erfunden."""
from pathlib import Path

import pytest

from anonymizer_modul import core

NAME = "Quirin Zwetschgenbaum"
KENNWORT = "laenger-als-zwoelf"


def profile(anonymizer):
    return anonymizer.create_profile(NAME, "01.02.2016")


@pytest.mark.parametrize("remove", [False, True])
def test_rejected_working_copy(tmp_path: Path, remove, monkeypatch):
    monkeypatch.setattr(core.DocumentAnonymizer, "remove_rejected", remove)
    path = tmp_path / "kaputt.docx"
    path.write_bytes(b"kein Paket")
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    assert not anonymizer.anonymize_file(str(path), profile(anonymizer))[0]
    assert path.exists() is not remove


def test_folder_goes_to_the_host_clients_dir(tmp_path: Path, monkeypatch):
    pytest.importorskip("cryptography")
    monkeypatch.setenv("ANONYMIZER_KEYS_DIR", str(tmp_path / "keys"))
    monkeypatch.setattr(core.DocumentAnonymizer, "clients_dir", tmp_path / "klienten")
    (tmp_path / "quelle").mkdir()
    (tmp_path / "quelle" / "notiz.txt").write_text(f"Bericht zu {NAME}.", encoding="utf-8")
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    data = profile(anonymizer)
    result = anonymizer.anonymize_folder(str(tmp_path / "quelle"), data, KENNWORT)
    assert not result.errors, result.errors
    assert any((tmp_path / "klienten" / data.client_id).iterdir())


def test_synced_key_is_readable_only_on_request(tmp_path: Path, monkeypatch):
    pytest.importorskip("cryptography")
    data = profile(core.DocumentAnonymizer(require_ner=False))
    core.encrypt_key_file(data, str(tmp_path / "a.schluessel.enc"), KENNWORT)
    synced = tmp_path / "OneDrive" / "a.schluessel.enc"
    synced.parent.mkdir()
    synced.write_bytes((tmp_path / "a.schluessel.enc").read_bytes())
    with pytest.raises(ValueError, match="Nächster Schritt"):
        core.decrypt_key_file(str(synced), KENNWORT)
    monkeypatch.setattr(core, "ALLOW_SYNCED_KEY_READ", True)
    assert core.decrypt_key_file(str(synced), KENNWORT).client_id == data.client_id
    with pytest.raises(ValueError, match="Nächster Schritt"):
        core.encrypt_key_file(data, str(synced), KENNWORT)
    with pytest.raises(ValueError, match="12 Zeichen"):
        core.encrypt_key_file(data, str(tmp_path / "b.schluessel.enc"), "kurz")


def test_working_copy_is_removed_when_the_target_exists(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(core.DocumentAnonymizer, "remove_rejected", True)
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    path = tmp_path / "Mail.msg"
    path.write_bytes(b"erfunden")
    monkeypatch.setattr(anonymizer, "_anonymize_checked", lambda *a, **k: (_ for _ in ()).throw(FileExistsError("Mail.txt")))
    with pytest.raises(FileExistsError):
        anonymizer.anonymize_file(str(path), profile(anonymizer))
    assert not path.exists()
