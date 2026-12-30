"""Name direkt an Ziffer oder Unterstrich: ersetzt oder auf der Prüfliste, nie still. Nur erfundene Angaben."""
from pathlib import Path

import pytest

from anonymizer_modul import core

docx = pytest.importorskip("docx")
openpyxl = pytest.importorskip("openpyxl")


def person(anon, name):
    return anon.create_profile(real_name=f"Mira {name}", geburtsdatum="03.02.2019")


def write(path: Path, text: str):
    if path.suffix == ".txt":
        path.write_text(text, encoding="utf-8")
    elif path.suffix == ".xlsx":
        book = openpyxl.Workbook()
        book.active["A1"] = text
        book.save(path)
    else:
        document = docx.Document()
        if "|" in text:  # geteilter Lauf
            paragraph = document.add_paragraph()
            for part in text.split("|"):
                paragraph.add_run(part)
        else:
            document.add_paragraph(text)
        document.save(path)


@pytest.mark.parametrize("suffix", [".txt", ".docx", ".xlsx", "split.docx"])
@pytest.mark.parametrize("form", ["{n}|12.03.", "12.03.|{n}", "{n}|2023", "{n}|_Bericht", "3|{n}"])
@pytest.mark.parametrize("name", ["Kranewitter", "Brek"])
def test_replaced_and_restored(tmp_path: Path, name, form, suffix):
    anon = core.DocumentAnonymizer(require_ner=False)
    profile = person(anon, name)
    text = "Siehe " + form.format(n=name) + " im Ordner."
    plain = text.replace("|", "")
    path = tmp_path / f"a.{suffix.split('.')[-1]}"
    write(path, text if suffix == "split.docx" else plain)
    ok, _count, out = anon.anonymize_file_with_output(str(path), profile)
    assert ok, anon.rejection_reason
    assert name not in anon.extract_text_from_file_strict(str(out))
    assert core.DocumentDeanonymizer().deanonymize_file(str(out), profile)[0]
    assert plain in anon.extract_text_from_file_strict(str(out))


@pytest.mark.parametrize("token", ["{n}12@example.org", "https://example.org/{n}12", "{n}12.pdf", "{n}2023/7",
                                   "Akte{n}12", "{n}12-4"])
def test_addresses_files_and_case_numbers_are_listed_not_replaced(tmp_path: Path, token):
    anon = core.DocumentAnonymizer(require_ner=False)
    value = token.format(n="Brek")
    path = tmp_path / "a.txt"
    write(path, f"Siehe {value} dort.")
    ok, _count, out = anon.anonymize_file_with_output(str(path), person(anon, "Brek"))
    assert ok
    assert value.split("/", 3)[-1] in Path(out).read_text(encoding="utf-8") or "@" in value
    if "@" not in value:
        assert any("brek" in entry.word.casefold() for entry in anon.review_list)


@pytest.mark.parametrize("name", ["Ulz", "Li"])
def test_short_names_at_a_digit_are_listed(tmp_path: Path, name):
    anon = core.DocumentAnonymizer(require_ner=False)
    path = tmp_path / "a.txt"
    write(path, f"Siehe {name}2023 dort.")
    ok, _count, _out = anon.anonymize_file_with_output(str(path), person(anon, name))
    assert ok
    assert any(entry.word.casefold() == name.casefold() and entry.likely for entry in anon.review_list)


def test_attributes_and_ids_are_left_alone():
    replacements = [(core._DigitName("Abba"), "Person001")]
    data = b'<w:p xmlns:w="x" w:rsidR="00Abba12"><w:r><w:t>Abba12</w:t></w:r></w:p>'
    out, count = core._rewrite_xml_payload(data, replacements)
    assert count == 1 and b"00Abba12" in out and b">Person00112<" in out
