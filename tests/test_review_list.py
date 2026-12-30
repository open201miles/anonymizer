"""Stellen zum Nachsehen als Liste (erfundene Namen)."""

from pathlib import Path

import pytest

from anonymizer_modul import core

NAME = "Quirin Zwetschgenbaum"


def anonymizer_and_profile():
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    return anonymizer, anonymizer.create_profile(NAME, "01.02.2016")


def test_short_name_in_the_file_name_is_listed(tmp_path: Path):
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile("Ida Zwetschgenbaum", "01.02.2016")
    path = tmp_path / "Guidaplan.txt"
    path.write_text("Text", encoding="utf-8")
    assert anonymizer.anonymize_file(str(path), profile)[0]
    entry, = anonymizer.review_list
    assert (entry.word, entry.location, entry.context) == ("ida", "Dateiname", "Guidaplan")


def test_entries_name_the_place_and_are_counted(tmp_path: Path):
    docx = pytest.importorskip("docx")
    document = docx.Document()
    document.add_paragraph("Erste Zeile.")
    document.add_paragraph("Der Besuch bei Ottilie  Kranewitter war gut, sagt Ottilie\nKranewitter.")
    path = tmp_path / "bericht.docx"
    document.save(path)
    entry, = core._review_entries(
        [("Ottilie Kranewitter", "Grund", None), ("Ottilie\nKranewitter", "Grund", None)], path, "")
    assert (entry.location, entry.count) == ("Absatz 2", 2)
    assert "Besuch bei Ottilie Kranewitter war gut" in entry.context
    missing, = core._review_entries([("Niemand", "Grund", None)], path, "")
    assert missing.location == "Text der Datei"


def test_sheet_cells_and_external_links_are_listed(tmp_path: Path):
    openpyxl = pytest.importorskip("openpyxl")
    book = openpyxl.Workbook()
    book.active.title = "Liste"
    book.active["B4"] = "Kontakt Kranewitter"
    book.active["A1"] = "Anlage"
    book.active["A1"].hyperlink = "file:///C:/Ablage/Kranewitter%20Notiz.pdf"
    path = tmp_path / "liste.xlsx"
    book.save(path)
    entry, = core._review_entries([("Kranewitter", "Grund", None)], path, "")
    assert entry.location == "Blatt Liste, Zelle B4"

    anonymizer, profile = anonymizer_and_profile()
    assert anonymizer.anonymize_file(str(path), profile)[0], anonymizer.rejection_reason
    link = next(e for e in anonymizer.review_list if e.location == "Externe Verknüpfung")
    assert link.word.endswith("Kranewitter Notiz.pdf")


def test_folder_run_keeps_the_list_out_of_files_and_logs(tmp_path: Path, monkeypatch, caplog):
    pytest.importorskip("cryptography")
    monkeypatch.setenv("ANONYMIZER_KEYS_DIR", str(tmp_path / "keys"))
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile("Ida Zwetschgenbaum", "01.02.2016")
    (tmp_path / "q").mkdir()
    (tmp_path / "q" / "Guidaplan.txt").write_text("Text", encoding="utf-8")
    out = tmp_path / "out"
    result = anonymizer.anonymize_folder(str(tmp_path / "q"), profile, "CHANGE-ME-IN-PRODUCTION",
                                         output_folder=str(out))
    assert not result.errors, result.errors
    assert result.review_list["file-1"][0].word == "ida" and result.review_names["file-1"] == 1
    assert "Guidaplan" not in repr(result) and "Guidaplan" not in caplog.text
    assert "review" not in (out / ".profil.json").read_text(encoding="utf-8")
