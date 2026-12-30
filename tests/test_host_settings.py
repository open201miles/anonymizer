"""Einstellungen für Anwendungen, die das Modul einbinden. Alle Angaben erfunden."""
from pathlib import Path

import pytest

from anonymizer_modul import core

NAME = "Quirin Zwetschgenbaum"
KENNWORT = "laenger-als-zwoelf"


def profile(anonymizer):
    return anonymizer.create_profile(NAME, "01.02.2016")


@pytest.mark.parametrize("error", [PermissionError, OSError, KeyboardInterrupt])
def test_the_input_survives_every_failure(tmp_path: Path, monkeypatch, error):
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    path = tmp_path / f"{NAME}.txt"
    path.write_text("Text", encoding="utf-8")

    def fail(*_args, **_kwargs):
        raise error(13, "gesperrt", str(path))

    monkeypatch.setattr(core.shutil, "copyfile", fail)
    if error is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt):
            anonymizer.anonymize_file_with_output(str(path), profile(anonymizer))
    else:
        for run in (lambda: anonymizer.anonymize_file_with_output(str(path), profile(anonymizer))[0],
                    lambda: core.DocumentDeanonymizer().deanonymize_file(str(path), profile(anonymizer))[0]):
            assert not run()
        assert "gelesen oder geschrieben" in anonymizer.rejection_reason
        assert NAME not in anonymizer.rejection_reason and str(tmp_path) not in anonymizer.rejection_reason
    assert path.read_text(encoding="utf-8") == "Text"


def test_a_folder_link_must_not_lead_out_of_the_given_root(tmp_path: Path):
    akte, aussen = tmp_path / "akte", tmp_path / "aussen"
    akte.mkdir()
    aussen.mkdir()
    (aussen / "a.txt").write_text(f"Bericht zu {NAME}.", encoding="utf-8")
    try:
        (akte / "weiter").symlink_to(aussen, target_is_directory=True)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"symlinks unavailable: {error}")
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    data = profile(anonymizer)
    path = str(akte / "weiter" / "a.txt")
    assert not anonymizer.anonymize_file(path, data, root=akte)[0]
    assert "außerhalb" in anonymizer.rejection_reason
    back = core.DocumentDeanonymizer()
    assert not back.deanonymize_file(path, data, root=str(akte))[0] and "außerhalb" in back.rejection_reason
    assert NAME in (aussen / "a.txt").read_text(encoding="utf-8")
    assert anonymizer.anonymize_file(path, data, root=aussen)[0], anonymizer.rejection_reason


def test_folder_goes_to_the_host_clients_dir(tmp_path: Path, monkeypatch):
    pytest.importorskip("cryptography")
    monkeypatch.setenv("ANONYMIZER_KEYS_DIR", str(tmp_path / "keys"))
    monkeypatch.setattr(core.DocumentAnonymizer, "clients_dir", str(tmp_path / "klienten"))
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
