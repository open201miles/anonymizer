"""Der Ordner-Rücktausch nennt jede Datei, die er nicht übernimmt (erfundene Namen)."""

from pathlib import Path

import pytest

from anonymizer_modul import core

PHRASE = "nur-fuer-den-test-2024"
NAME = "Quirin Zwetschgenbaum"


def test_excel_is_restored_and_every_other_file_is_named(tmp_path: Path):
    openpyxl = pytest.importorskip("openpyxl")
    service = core.DocumentAnonymizer(require_ner=False)
    profile = service.create_profile(NAME, "01.02.2016")
    source = tmp_path / "anonym"
    (source / "unter").mkdir(parents=True)
    book = openpyxl.Workbook()
    book.active["A1"] = f"Bericht zu {NAME}."
    book.save(source / "liste.xlsx")
    assert service.anonymize_file(str(source / "liste.xlsx"), profile)[0]
    (source / "unter" / "foto.png").write_bytes(b"x")
    (source / ".versteckt").write_text("x", encoding="utf-8")
    (source / ".DS_Store").write_bytes(b"x")
    key = tmp_path / "k.schluessel.enc"
    core.encrypt_key_file(profile, str(key), PHRASE)
    target = tmp_path / "zurueck"

    result = core.DocumentDeanonymizer().deanonymize_folder(str(source), str(key), PHRASE, str(target))

    assert openpyxl.load_workbook(target / "liste.xlsx").active["A1"].value == f"Bericht zu {NAME}."
    assert result.skipped_files == 2 and result.anonymized_files == 1
    assert any("unter/foto.png" in error for error in result.errors)
    assert any(".versteckt" in error for error in result.errors)
