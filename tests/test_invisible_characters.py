"""Unsichtbare Zeichen mitten im Namen und geteilte Feldanweisungen (erfundene Namen)."""
import zipfile

import docx
import openpyxl
import pytest
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

from anonymizer_modul import core

NAME = "Kranewitter"
UNSEEN = ["\u00ad", "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"]


@pytest.fixture(autouse=True)
def no_model(monkeypatch):
    monkeypatch.setattr(core, "SPACY_AVAILABLE", True)
    monkeypatch.setattr(core, "_get_spacy_model", lambda _name: object())
    monkeypatch.setattr(core, "detect_person_names_ner", lambda *_a, **_k: [])


def profile(service):
    return service.create_profile(f"Jan {NAME}", "03.02.2019")


@pytest.mark.parametrize("char", UNSEEN)
@pytest.mark.parametrize("suffix", [".txt", ".docx", ".xlsx"])
def test_name_split_by_an_invisible_character_is_replaced(tmp_path, char, suffix):
    split = f"Kra{char}newitter"
    other = f"Arbeits{char}plan"
    text = f"Die Mutter, Frau {split}, kam. Der {other} steht."
    path = tmp_path / f"a{suffix}"
    if suffix == ".txt":
        path.write_text(text, encoding="utf-8")
    elif suffix == ".docx":
        document = docx.Document()
        document.add_paragraph(text)
        document.save(path)
    else:
        book = openpyxl.Workbook()
        book.active["A1"] = text
        book.save(path)
    service = core.DocumentAnonymizer(require_ner=False)
    case = profile(service)
    ok, _count, output = service.anonymize_file_with_output(str(path), case)
    assert ok, service.rejection_reason
    anonymized = service.extract_text_from_file_strict(str(output))
    assert "newitter" not in anonymized and other in anonymized
    assert core.DocumentDeanonymizer().deanonymize_file(str(output), case)[0]
    restored = service.extract_text_from_file_strict(str(output))
    assert f"Frau {NAME}, kam. Der {other} steht." in restored


def test_split_field_instruction_with_the_name_is_rejected(tmp_path):
    document = docx.Document()
    paragraph = document.add_paragraph("Notiz ")
    for piece in (' HYPERLINK "Kra', 'newitter" '):
        run = OxmlElement("w:r")
        instruction = OxmlElement("w:instrText")
        instruction.set(qn("xml:space"), "preserve")
        instruction.text = piece
        run.append(instruction)
        paragraph._p.append(run)
    path = tmp_path / "feld.docx"
    document.save(path)
    service = core.DocumentAnonymizer(require_ner=False)
    ok, _count, output = service.anonymize_file_with_output(str(path), profile(service))
    if ok:
        with zipfile.ZipFile(output) as archive:
            xml = archive.read("word/document.xml").decode("utf-8")
        assert "newitter" not in xml
    else:
        assert not output


@pytest.mark.parametrize("char", UNSEEN)
@pytest.mark.parametrize("line", ["Kra{c}newitter2023", "Kranewitter{c}2023", "Akte_{c}Kranewitter liegt vor"])
def test_name_at_a_digit_is_found_across_invisible_characters(tmp_path, char, line):
    path = tmp_path / "a.txt"
    path.write_text(line.format(c=char), encoding="utf-8")
    service = core.DocumentAnonymizer(require_ner=False)
    case = profile(service)
    ok, _count, output = service.anonymize_file_with_output(str(path), case)
    assert ok, service.rejection_reason
    assert "newitter" not in output.read_text(encoding="utf-8")
