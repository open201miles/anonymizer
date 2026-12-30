"""Namen in Attributen und Bezeichnern von docx/xlsx (erfundene Namen)."""

import zipfile
from pathlib import Path

import pytest

from anonymizer_modul import core

NAME = "Quirin Zwetschgenbaum"


def anonymize(path: Path):
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile(NAME, "01.02.2016")
    assert anonymizer.anonymize_file(str(path), profile)[0], anonymizer.rejection_reason
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name).decode("utf-8") for name in archive.namelist() if name.endswith(".xml")}


def test_docx_attributes_and_bookmark_references(tmp_path: Path):
    docx = pytest.importorskip("docx")
    qn = docx.oxml.ns.qn
    document = docx.Document()
    paragraph = document.add_paragraph("Bericht.")._p

    def add(parent, tag, **attributes):
        element = parent.makeelement(qn(tag), {qn(k.replace("_", ":", 1)): v for k, v in attributes.items()})
        parent.append(element)
        return element

    add(paragraph, "w:bookmarkStart", w_id="1", w_name="Bericht_Zwetschgenbaum")
    add(paragraph, "w:bookmarkEnd", w_id="1")
    link = add(paragraph, "w:hyperlink", w_anchor="Bericht_Zwetschgenbaum", w_tooltip=f"Akte\n{NAME}")
    add(add(link, "w:r"), "w:instrText").text = " REF Bericht_Zwetschgenbaum "
    control = add(add(paragraph, "w:sdt"), "w:sdtPr")
    add(control, "w:alias", w_val=f"Feld {NAME}")
    add(control, "w:tag", w_val="Zwetschgenbaum")
    path = tmp_path / "bericht.docx"
    document.save(path)

    xml = anonymize(path)["word/document.xml"]
    assert "Zwetschgenbaum" not in xml and "Quirin" not in xml
    root = core.ElementTree.fromstring(xml.encode("utf-8"))
    mark = next(e for e in root.iter(qn("w:bookmarkStart"))).get(qn("w:name"))
    link = next(root.iter(qn("w:hyperlink")))
    assert mark.isidentifier() and link.get(qn("w:anchor")) == mark
    assert f"REF {mark} " in next(root.iter(qn("w:instrText"))).text
    assert "\n" in link.get(qn("w:tooltip"))
    docx.Document(str(path))


def test_xlsx_links_sheet_names_and_defined_names(tmp_path: Path):
    openpyxl = pytest.importorskip("openpyxl")
    from openpyxl.workbook.defined_name import DefinedName

    book = openpyxl.Workbook()
    sheet = book.active
    sheet.title = "Zwetschgenbaum"
    sheet["A1"] = "Wert"
    sheet["A1"].hyperlink = "https://example.org"
    sheet["A1"].hyperlink.tooltip = f"Akte {NAME}"
    sheet["A1"].hyperlink.display = NAME
    other = book.create_sheet("Summe")
    other["A1"] = "=Zwetschgenbaum!A1&Zahl_Zwetschgenbaum"
    book.defined_names["Zahl_Zwetschgenbaum"] = DefinedName("Zahl_Zwetschgenbaum", attr_text="Zwetschgenbaum!$A$1")
    path = tmp_path / "liste.xlsx"
    book.save(path)

    parts = anonymize(path)
    assert not any("Zwetschgenbaum" in text or "Quirin" in text for text in parts.values())
    result = openpyxl.load_workbook(path)
    title = result.sheetnames[0]
    defined = next(iter(result.defined_names))
    quoted = core._sheet_reference(title)
    assert result["Summe"]["A1"].value == f"={quoted}!A1&{defined}"
    assert result.defined_names[defined].attr_text == f"{quoted}!$A$1"


def test_a_name_left_in_an_attribute_refuses_the_file(tmp_path: Path, monkeypatch):
    docx = pytest.importorskip("docx")
    document = docx.Document()
    document.add_paragraph("Bericht.")
    path = tmp_path / "bericht.docx"
    document.save(path)
    monkeypatch.setattr(core, "_package_residuals", lambda *_args: True)
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    before = path.read_bytes()
    assert not anonymizer.anonymize_file(str(path), anonymizer.create_profile(NAME, "01.02.2016"))[0]
    assert path.read_bytes() == before


def test_dtd_is_refused_and_split_names_are_joined():
    replacements = [(NAME, "Max Muster")]
    with pytest.raises(ValueError):
        core._rewrite_xml_payload(b'<!DOCTYPE a><a/>', replacements)
    out, count = core._rewrite_xml_payload(b"<a>Quirin Zwetsch<!-- x -->genbaum</a>", replacements)
    assert count == 1 and b"Zwetsch" not in out
    out, count = core._rewrite_xml_payload(b"<a>Quirin <![CDATA[Zwetschgenbaum]]></a>", replacements)
    assert count == 1 and b"Zwetsch" not in out


SHEETS = ["Quirin Zwetschgenbaum", "Akte Zwetschgenbaum", "Zwetschgenbaum, Quirin (2016)",
          "Zwetschgenbaum Quirin Jahre", "Summe"]
LONG = "Bereich_Zwetschgenbaum_" + "x" * 60


def identifiers_of(path):
    openpyxl = pytest.importorskip("openpyxl")
    book = openpyxl.load_workbook(path)
    return (book.sheetnames, {name: book.defined_names[name].attr_text for name in book.defined_names},
            [cell.value for cell in book["Summe"]["A"]])


@pytest.mark.parametrize("resaved", [False, True])
def test_sheet_and_defined_names_come_back_exactly(tmp_path: Path, monkeypatch, resaved):
    openpyxl = pytest.importorskip("openpyxl")
    pytest.importorskip("cryptography")
    from openpyxl.workbook.defined_name import DefinedName

    monkeypatch.setenv("ANONYMIZER_KEYS_DIR", str(tmp_path / "keys"))
    source = tmp_path / "quelle"
    source.mkdir()
    for folder in ("a", "b"):  # zwei Dateien, deren Bezeichner denselben Ersatz bekommen
        (source / folder).mkdir()
        book = openpyxl.Workbook()
        book.active.title = SHEETS[0]
        for title in SHEETS[1:]:
            book.create_sheet(title)
        book["Summe"]["A1"] = "='Quirin Zwetschgenbaum'!A1&'Zwetschgenbaum, Quirin (2016)'!B2"
        book["Summe"]["A2"] = f"={LONG}"
        book["Akte Zwetschgenbaum"]["A1"].font = openpyxl.styles.Font(name="Arial")
        name = LONG if folder == "a" else LONG.replace("Zwetschgenbaum", "Quirin_Zwetschgenbaum")
        book["Summe"]["A2"] = f"={name}"
        book.defined_names[name] = DefinedName(name, attr_text="'Akte Zwetschgenbaum'!$A$1")
        book.save(source / folder / "liste.xlsx")
    before = {folder: identifiers_of(source / folder / "liste.xlsx") for folder in ("a", "b")}

    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile(NAME, "01.02.2016")
    out = tmp_path / "out"
    result = anonymizer.anonymize_folder(str(source), profile, "laenger-als-zwoelf", output_folder=str(out))
    assert not result.errors, result.errors
    for folder in ("a", "b"):
        sheets, defined, cells = identifiers_of(out / folder / "liste.xlsx")
        assert "Zwetschgenbaum" not in str((sheets, defined, cells)) and "Quirin" not in str((sheets, defined, cells))
        assert all(len(title) <= 31 for title in sheets) and len(next(iter(defined))) > 31 and " " in sheets[0]
        if resaved:
            openpyxl.load_workbook(out / folder / "liste.xlsx").save(out / folder / "liste.xlsx")

    back = core.DocumentDeanonymizer().deanonymize_folder(
        str(out), str(core.get_key_path(profile.client_id)), "laenger-als-zwoelf", str(tmp_path / "zurueck"))
    assert not back.errors and not back.unrestored, (back.errors, back.unrestored)
    for folder in ("a", "b"):
        assert identifiers_of(tmp_path / "zurueck" / folder / "liste.xlsx") == before[folder]


def test_bookmarks_keep_forty_characters_and_fonts_their_name(tmp_path: Path):
    docx = pytest.importorskip("docx")
    qn = docx.oxml.ns.qn
    document = docx.Document()
    run = document.add_paragraph("Bericht.").add_run("Text")
    run.font.name = "Roman"
    paragraph = document.paragraphs[0]._p
    mark = "Zwetschgenbaum_Bericht_zum_ersten_Jahr"
    for tag, attributes in (("w:bookmarkStart", {"w:id": "1", "w:name": mark}), ("w:bookmarkEnd", {"w:id": "1"})):
        paragraph.append(paragraph.makeelement(qn(tag), {qn(k): v for k, v in attributes.items()}))
    path = tmp_path / "bericht.docx"
    document.save(path)
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile("Quirin Roman", "01.02.2016")
    profile.mappings["names"]["Zwetschgenbaum"] = "Birkenfeld"
    assert anonymizer.anonymize_file(str(path), profile)[0], anonymizer.rejection_reason
    assert docx.Document(str(path)).paragraphs[0].runs[1].font.name == "Roman"
    changed = [v for _k, v in core._identifiers(path)]
    assert changed == ["Birkenfeld_Bericht_zum_ersten_Jahr"]
    assert core.DocumentDeanonymizer().deanonymize_file(str(path), profile)[0]
    assert [v for _k, v in core._identifiers(path)] == [mark]


def test_a_newer_key_is_refused(tmp_path: Path, monkeypatch):
    pytest.importorskip("cryptography")
    profile = core.DocumentAnonymizer(require_ner=False).create_profile(NAME, "01.02.2016")
    monkeypatch.setattr(core, "_KEY_LAYOUT", 3)
    core.encrypt_key_file(profile, str(tmp_path / "neu.enc"), "laenger-als-zwoelf")
    monkeypatch.undo()
    with pytest.raises(ValueError, match="neueren Fassung"):
        core.decrypt_key_file(str(tmp_path / "neu.enc"), "laenger-als-zwoelf")


def workbook(path: Path, title: str, defined: str):
    openpyxl = pytest.importorskip("openpyxl")
    from openpyxl.workbook.defined_name import DefinedName

    book = openpyxl.Workbook()
    book.active.title = title
    book.create_sheet("Summe")["A1"] = f"='{title}'!A1&{defined}"
    book.defined_names[defined] = DefinedName(defined, attr_text=f"'{title}'!$A$1")
    book.save(path)


@pytest.mark.parametrize("folder", [False, True])
def test_a_renamed_and_resaved_file_comes_back_exactly(tmp_path: Path, monkeypatch, folder):
    openpyxl = pytest.importorskip("openpyxl")
    pytest.importorskip("cryptography")
    monkeypatch.setenv("ANONYMIZER_KEYS_DIR", str(tmp_path / "keys"))
    (tmp_path / "q").mkdir()
    workbook(tmp_path / "q" / "liste.xlsx", "Akte Zwetschgenbaum", "Zahl_Zwetschgenbaum")
    workbook(tmp_path / "q" / "plan.xlsx", "Quirin Zwetschgenbaum", "Plan_Zwetschgenbaum")
    before = identifiers_of(tmp_path / "q" / "liste.xlsx")
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile(NAME, "01.02.2016")
    out, key = tmp_path / "out", tmp_path / "k.enc"
    if folder:
        result = anonymizer.anonymize_folder(str(tmp_path / "q"), profile, "CHANGE-ME-IN-PRODUCTION",
                                             output_folder=str(out))
        assert not result.errors and not profile.key_unsaved, result.errors
        key = core.get_key_path(profile.client_id)
    else:
        out.mkdir()
        (out / "liste.xlsx").write_bytes((tmp_path / "q" / "liste.xlsx").read_bytes())
        assert anonymizer.anonymize_file(str(out / "liste.xlsx"), profile)[0] and profile.key_unsaved
        core.encrypt_key_file(profile, str(key), "CHANGE-ME-IN-PRODUCTION")
        assert not profile.key_unsaved
    renamed = out / "von der KI zurueck.xlsx"
    openpyxl.load_workbook(out / "liste.xlsx").save(renamed)
    (out / "liste.xlsx").unlink()
    back = core.DocumentDeanonymizer()
    if folder:
        result = back.deanonymize_folder(str(out), str(key), "CHANGE-ME-IN-PRODUCTION", str(tmp_path / "zurueck"))
        assert not result.errors and not result.unrestored and result.review_names, (result.errors, result.unrestored)
        restored = tmp_path / "zurueck" / renamed.name
    else:
        assert back.deanonymize_file(str(renamed), core.decrypt_key_file(str(key), "CHANGE-ME-IN-PRODUCTION"))[0]
        assert back.unrestored == 0
        restored = renamed
    assert identifiers_of(restored) == before


@pytest.mark.parametrize("name", ["liste.xlsx", "anders.xlsx"])
def test_a_key_saved_too_early_is_reported(tmp_path: Path, name):
    pytest.importorskip("openpyxl")
    pytest.importorskip("cryptography")
    path = tmp_path / "liste.xlsx"
    workbook(path, "Akte Zwetschgenbaum", "Zahl_Zwetschgenbaum")
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile(NAME, "01.02.2016")
    core.encrypt_key_file(profile, str(tmp_path / "k.enc"), "CHANGE-ME-IN-PRODUCTION")
    assert anonymizer.anonymize_file(str(path), profile)[0]
    path = path.rename(tmp_path / name)
    back = core.DocumentDeanonymizer()
    assert back.deanonymize_file(str(path), core.decrypt_key_file(str(tmp_path / "k.enc"), "CHANGE-ME-IN-PRODUCTION"))[0]
    titles = identifiers_of(path)
    assert back.unrestored >= 1 or titles[0][0] == "Akte Zwetschgenbaum", (back.unrestored, titles)


def test_contradicting_entries_are_reported_not_guessed():
    profile = core.DocumentAnonymizer(require_ner=False).create_profile(NAME, "01.02.2016")
    profile.restore = {"a.xlsx": {"sheets": {"Blatt Neu": "Eins"}}, "b.xlsx": {"sheets": {"Blatt Neu": "Zwei"}}}
    for name in ("a.xlsx", "b.xlsx", "c.xlsx"):  # auch der Dateiname entscheidet nicht
        found, lost = core._restore_entry(profile, name, {("sheets", "Blatt Neu")})
        assert not found and lost == {("sheets", "Blatt Neu")}


SHORTENED = "Zwetschgenbaum Förderziele Verlauf "


@pytest.mark.parametrize("case", ["swapped", "other_gone", "sheet_gone", "two_runs"])
def test_shortened_sheet_names_stay_unambiguous(tmp_path: Path, case):
    openpyxl = pytest.importorskip("openpyxl")
    pytest.importorskip("cryptography")
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile(NAME, "01.02.2016")
    paths = []
    for name, year in (("a.xlsx", "2023"), ("b.xlsx", "2024")):
        book = openpyxl.Workbook()
        book.active.title = SHORTENED[:26] + year
        book.create_sheet("Zwetschgenbaum " + name[0])
        book.save(tmp_path / name)
        ok, _count, out = anonymizer.anonymize_file_with_output(str(tmp_path / name), profile)
        assert ok
        paths.append(out)
        if case == "two_runs":  # der Schlüssel wird dazwischen gespeichert und neu geladen
            core.encrypt_key_file(profile, str(tmp_path / "k.enc"), "CHANGE-ME-IN-PRODUCTION")
            profile = core.decrypt_key_file(str(tmp_path / "k.enc"), "CHANGE-ME-IN-PRODUCTION")
    titles = [openpyxl.load_workbook(p).sheetnames[0] for p in paths]
    assert titles[0] != titles[1], titles
    a, b = paths
    if case == "sheet_gone":
        book = openpyxl.load_workbook(a)
        del book[book.sheetnames[1]]
        book.save(a)
    if case == "swapped":
        a.rename(tmp_path / "x"), b.rename(a), (tmp_path / "x").rename(b)
        expected, path = "2024", a
    else:
        b.unlink()
        a.rename(b)
        expected, path = "2023", b
    back = core.DocumentDeanonymizer()
    assert back.deanonymize_file(str(path), profile)[0]
    assert openpyxl.load_workbook(path).sheetnames[0].endswith(expected)
    assert back.unrestored == (1 if case == "sheet_gone" else 0)


def test_a_shortened_replacement_without_entry_is_reported(tmp_path: Path):
    openpyxl = pytest.importorskip("openpyxl")
    profile = core.DocumentAnonymizer(require_ner=False).create_profile(NAME, "01.02.2016")
    cover = profile.mappings["names"]["Zwetschgenbaum"]
    book = openpyxl.Workbook()
    book.active.title = ("Verlauf und Ziele zu " + " " * 20)[:31 - 5] + cover[:5]
    book.save(tmp_path / "a.xlsx")
    back = core.DocumentDeanonymizer()
    assert back.deanonymize_file(str(tmp_path / "a.xlsx"), profile)[0]
    assert back.unrestored == 1

