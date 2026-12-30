"""Namen ohne Wortgrenze (verklebte Tabellenzellen) und Reste überschneidender Treffer (erfundene Namen)."""

from pathlib import Path

import pytest

from anonymizer_modul import core


def run(tmp_path: Path, text: str, name="Ottilie Kranewitter"):
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile(name, "01.02.2016")
    source = tmp_path / "notiz.txt"
    source.write_text(text, encoding="utf-8")
    success, _count, output = anonymizer.anonymize_file_with_output(str(source), profile)
    assert success, anonymizer.rejection_reason
    return output.read_text(encoding="utf-8"), anonymizer._review_count, profile


@pytest.mark.parametrize("text", [
    "KranewitterMathe 3", "JKranewitter", "aktuellKranewitter", "Kranewitter2024", "OttilieKranewitter",
    "KRANEWITTERBericht",
    "Sommer (KranewitterNoten)",
])
def test_a_delimited_glued_name_is_replaced_and_comes_back_exactly(tmp_path, text):
    out, _review, profile = run(tmp_path, text)
    assert "kranewitter" not in out.lower() and "Ottilie" not in out and out.count(" ") == text.count(" ")
    path = tmp_path / "zurueck.txt"
    path.write_text(out, encoding="utf-8")
    assert core.DocumentDeanonymizer().deanonymize_file(str(path), profile)[0]
    assert path.read_text(encoding="utf-8") == text


@pytest.mark.parametrize("text", [
    "kranEwitterBericht", "=KranewitterNoten!A1", "C:\\Ablage\\KranewitterNoten", "KranewitterNoten.xlsx",
    "wert_KranewitterNoten",
])
def test_what_cannot_be_restored_or_is_code_stays_and_is_listed(tmp_path, text):
    out, review, _profile = run(tmp_path, f"Siehe {text} dort")
    assert out == f"Siehe {text} dort" and review >= 1


@pytest.mark.parametrize("text", ["aktekranewitter liegt vor", "die kranewitterakte"])
def test_an_unsafe_glued_name_is_reported(tmp_path, text):
    out, review, _profile = run(tmp_path, text)
    assert out == text and review >= 1


def test_ordinary_words_stay_and_are_reported(tmp_path):
    out, review, _profile = run(tmp_path, "In den Sommerferien.", "Ida Sommer")
    assert out == "In den Sommerferien." and review == 1


def test_nothing_glued_means_nothing_to_review(tmp_path):
    out, review, _profile = run(tmp_path, "Ottilie Kranewitter war da.")
    assert "Kranewitter" not in out and review == 0


def test_sheet_names_and_formulas_stay_usable(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    book = openpyxl.Workbook()
    book.active.title = "KranewitterNoten"
    book.active["A1"] = "Wert"
    book.create_sheet("Summe")["A1"] = "=KranewitterNoten!A1"
    path = tmp_path / "liste.xlsx"
    book.save(path)
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile("Ottilie Kranewitter", "01.02.2016")
    assert anonymizer.anonymize_file(str(path), profile)[0], anonymizer.rejection_reason
    result = openpyxl.load_workbook(path)
    title = result.sheetnames[0]
    assert "Kranewitter" not in title and " " not in title
    assert result["Summe"]["A1"].value == f"={title}!A1"
    assert core.DocumentDeanonymizer().deanonymize_file(str(path), profile)[0]
    back = openpyxl.load_workbook(path)
    assert back.sheetnames[0] == "KranewitterNoten" and back["Summe"]["A1"].value == "=KranewitterNoten!A1"


def test_a_glued_name_in_narrow_pdf_columns_is_never_silent(tmp_path):
    pypdf = pytest.importorskip("pypdf")
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    writer = pypdf.PdfWriter()
    page = writer.add_blank_page(width=595, height=842)
    font = DictionaryObject({NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
                             NameObject("/BaseFont"): NameObject("/Helvetica")})
    page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): DictionaryObject(
        {NameObject("/F1"): writer._add_object(font)})})
    content = DecodedStreamObject()
    # "Kranewitter" ist in Helvetica 10 pt 50,57 pt breit; die nächste Spalte beginnt 0,8 pt danach
    content.set_data(b"BT /F1 10 Tf 72 770 Td (Kranewitter) Tj ET BT /F1 10 Tf 123.37 770 Td (Mathe) Tj ET")
    page[NameObject("/Contents")] = writer._add_object(content)
    path = tmp_path / "liste.pdf"
    with open(path, "wb") as handle:
        writer.write(handle)
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile("Ottilie Kranewitter", "01.02.2016")
    success, _count, output = anonymizer.anonymize_file_with_output(str(path), profile)
    assert success, anonymizer.rejection_reason
    text = output.read_text(encoding="utf-8")
    assert "Kranewitter" not in text or any("kranewitter" in entry.word.lower() for entry in anonymizer.review_list)


@pytest.mark.parametrize("text", ["AnnaBerger kommt.", "ottilieKranewitter kommt."])
def test_two_glued_parts_do_not_refuse_the_file(tmp_path, text):
    name = "Anna Berger" if "Anna" in text else "Ottilie Kranewitter"
    out, review, _profile = run(tmp_path, text, name)
    first = text.split()[0]
    assert first not in out or review >= 1


def test_listed_entry_names_the_glued_word(tmp_path):
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile("Ottilie Kranewitter", "01.02.2016")
    path = tmp_path / "notiz.txt"
    path.write_text("die kranewitterakte liegt vor", encoding="utf-8")
    assert anonymizer.anonymize_file(str(path), profile)[0]
    entry, = [e for e in anonymizer.review_list if e.reason == core._REVIEW_LEFT]
    assert (entry.word, entry.location) == ("kranewitter", "Zeile 1") and "kranewitterakte" in entry.context


def test_overlaps_are_only_joined_inside_one_segment():
    text = "<li>Frau Ottilie Maria Freitag</li><li>Anna Schule</li>"
    joined = core._joined_overlaps(["Ottilie Maria", "Maria Freitag</li><li>Anna"], text)
    assert "Ottilie Maria Freitag" in joined


def test_a_hit_is_replaced_completely_or_reported(tmp_path, monkeypatch):
    def fake(text, **_kwargs):
        return ["Ottilie Maria Freitag"] if "Freitag" in text else []

    monkeypatch.setattr(core, "detect_person_names_ner", fake)
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile("Ottilie Maria", "01.02.2016")
    source = tmp_path / "notiz.txt"
    source.write_text("Ottilie Maria Freitag kam.", encoding="utf-8")
    success, _count, output = anonymizer.anonymize_file_with_output(str(source), profile)
    assert success
    assert "Freitag" not in output.read_text(encoding="utf-8") or anonymizer._review_count >= 1
