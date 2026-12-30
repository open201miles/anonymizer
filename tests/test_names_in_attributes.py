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
    assert result["Summe"]["A1"].value == f"={title}!A1&{defined}"
    assert result.defined_names[defined].attr_text == f"{title}!$A$1"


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
