"""Ordnerlauf und Rücktausch: Sperrdateien, gleiche Tarnnamen, kaputte und leere Dateien (erfundene Namen)."""

import base64
import zipfile

import pytest

from anonymizer_modul import core

PASSWORD = "CHANGE-ME-IN-PRODUCTION"


def setup(tmp_path, monkeypatch, files):
    pytest.importorskip("cryptography")
    monkeypatch.setenv("ANONYMIZER_KEYS_DIR", str(tmp_path / "keys"))
    source = tmp_path / "q"
    source.mkdir()
    for name, text in files.items():
        (source / name).write_text(text, encoding="utf-8")
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile("Quirin Zwetschgenbäum", "01.02.2016")
    result = anonymizer.anonymize_folder(str(source), profile, PASSWORD, output_folder=str(tmp_path / "out"))
    return result, profile


def test_two_spellings_are_numbered_and_both_come_back(tmp_path, monkeypatch):
    files = {"Zwetschgenbäum.txt": "eins", "Zwetschgenbaeum.txt": "zwei", "~$Zwetschgenbäum.txt": "Sperre"}
    result, profile = setup(tmp_path, monkeypatch, files)
    assert not result.errors and result.anonymized_files == 2, result.errors
    back = core.DocumentDeanonymizer().deanonymize_folder(
        str(tmp_path / "out"), str(core.get_key_path(profile.client_id)), PASSWORD, str(tmp_path / "zurueck"))
    assert not back.errors, back.errors
    restored = {p.name: p.read_text(encoding="utf-8") for p in (tmp_path / "zurueck").iterdir()}
    assert restored == {"Zwetschgenbäum.txt": "eins", "Zwetschgenbaeum.txt": "zwei"}


def test_a_broken_file_is_named_without_the_entered_name(tmp_path, monkeypatch):
    pytest.importorskip("openpyxl")
    result, _profile = setup(tmp_path, monkeypatch, {"Zwetschgenbäum Liste.xlsx": "kein Paket", "notiz.txt": "Text"})
    assert any("Liste.xlsx" in error for error in result.errors), result.errors
    assert not any("Zwetschgenb" in error for error in result.errors)


def test_a_workbook_with_only_a_picture_is_refused(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    path = tmp_path / "bild.xlsx"
    openpyxl.Workbook().save(path)
    with zipfile.ZipFile(path, "a") as archive:  # ohne Pillow: das Bild direkt ins Paket legen
        archive.writestr("xl/media/image1.png", base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="))
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    assert not anonymizer.anonymize_file(str(path), anonymizer.create_profile("Ida Müller", "01.02.2016"))[0]
    assert anonymizer.rejection_reason == "enthält keinen lesbaren Text"


def test_skipped_files_give_their_own_exit_code(tmp_path, monkeypatch, capsys):
    _result, profile = setup(tmp_path, monkeypatch, {"notiz.txt": "Text"})
    (tmp_path / "out" / "foto.jpg").write_bytes(b"x")
    monkeypatch.setattr("getpass.getpass", lambda *_args: PASSWORD)
    code = core.main(["deanonymize", str(tmp_path / "out"), str(core.get_key_path(profile.client_id)),
                      str(tmp_path / "zurueck")])
    assert code == 3 and "nicht weitergeben" in capsys.readouterr().out
