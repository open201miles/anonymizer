"""Word teilt Wörter beliebig auf Läufe auf; die Rest-Prüfung liest je Absatz. Nur erfundene Angaben."""
import zipfile
from pathlib import Path

import pytest

from anonymizer_modul import core

docx = pytest.importorskip("docx")


def anonymize(path: Path, name: str):
    profile = core.AnonymProfile(client_id="T", tarnname="Tarn Person", fake_geburtsdatum="01.01.2015",
                                 mappings={"names": {name: "Person026"}})
    return core.DocumentAnonymizer(require_ner=False).anonymize_file_with_output(str(path), profile)


@pytest.mark.parametrize("name,start,end", [("Berg", "Berg", "werk"), ("Klein", "Klein", "kind"),
                                            ("Sommer", "Sommer", "ferien"), ("Kranewitter", "Kranewitter", "haus")])
def test_a_compound_split_over_runs_is_accepted(tmp_path: Path, name, start, end):
    doc = docx.Document()
    doc.add_paragraph(f"Frau {name} kam.")
    paragraph = doc.add_paragraph("Das ")  # eigener Absatz: ein Treffer legt sonst alle Läufe zusammen
    paragraph.add_run(start)
    paragraph.add_run(end).bold = True
    doc.save(tmp_path / "a.docx")
    ok, _count, output = anonymize(tmp_path / "a.docx", name)
    assert ok
    text = "|".join(p.text for p in docx.Document(str(output)).paragraphs)
    assert text == f"Frau Person026 kam.|Das {start}{end}"


def package(path: Path, body: str, part: str = "word/document.xml") -> Path:
    namespaces = ('xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
                  'xmlns:v="urn:schemas-microsoft-com:vml"')
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(part, f"<w:document {namespaces}>{body}</w:document>")
    return path


def run(text: str) -> str:
    return f"<w:r><w:t xml:space='preserve'>{text}</w:t></w:r>"


REMAINS = {
    "selbst geteilt": f"<w:p>{run('Krane')}{run('witter')}</w:p>",
    "am Absatzende": f"<w:p>{run('Frau Krane')}{run('witter')}</w:p><w:p>{run('haus')}</w:p>",
    "vor Satzzeichen": f"<w:p>{run('Kranewitter')}{run('.')}</w:p>",
    "Tabulator": f"<w:p>{run('Kranewitter')}<w:r><w:tab/></w:r>{run('haus')}</w:p>",
    "Zeilenumbruch": f"<w:p>{run('Kranewitter')}<w:r><w:br/></w:r>{run('haus')}</w:p>",
    "Seitenumbruch": f"<w:p>{run('Kranewitter')}<w:r><w:br w:type='page'/></w:r>{run('haus')}</w:p>",
    "Trennstrich": f"<w:p>{run('Kranewitter')}<w:r><w:noBreakHyphen/></w:r>{run('Huber')}</w:p>",
    "Fußnotenziffer": f"<w:p>{run('Kranewitter')}<w:r><w:rPr><w:vertAlign w:val='superscript'/></w:rPr>"
                      f"<w:t>2</w:t></w:r></w:p>",
    "gelöscht und geteilt": "<w:p><w:del><w:r><w:delText>Krane</w:delText></w:r>"
                            "<w:r><w:delText>witter</w:delText></w:r></w:del></w:p>",
    "Löschung im Namen": f"<w:p>{run('Krane')}<w:del><w:r><w:delText>r</w:delText></w:r></w:del>{run('witter')}</w:p>",
    "Ziffer dahinter": f"<w:p>{run('Kranewitter')}{run('12.03.')}</w:p>",
    "Jahr dahinter": f"<w:p>{run('Kranewitter')}{run('2023')}</w:p>",
    "Ziffer davor": f"<w:p>{run('3')}{run('Kranewitter')}</w:p>",
    "Datum davor": f"<w:p>{run('12.03.')}{run('Kranewitter')}</w:p>",
    "Unterstrich": f"<w:p>{run('Kranewitter')}{run('_Bericht')}</w:p>",
    "Attribut": f"<w:p><w:r><w:drawing descr='Foto Kranewitter'/></w:r>{run('ohne')}</w:p>",
    "über Link geteilt": f"<w:p><w:hyperlink>{run('Krane')}</w:hyperlink>{run('witter')}</w:p>",
    "Einfügung": f"<w:p><w:ins>{run('Krane')}</w:ins><w:sdt><w:sdtContent>{run('witter')}</w:sdtContent></w:sdt></w:p>",
    "Textfeld": f"<w:p>{run('Haus')}<w:r><w:pict><v:textbox><w:txbxContent><w:p>{run('Krane')}{run('witter')}</w:p>"
                f"</w:txbxContent></v:textbox></w:pict></w:r>{run('haus')}</w:p>",
}
ACCEPTED = {
    "Kompositum": f"<w:p>{run('Kranewitter')}{run('haus')}</w:p>",
    "Rechtschreibmarke": f"<w:p>{run('Kranewitter')}<w:proofErr w:type='spellEnd'/>{run('haus')}</w:p>",
    "Kompositum im Textfeld": f"<w:p>{run('Kranewitter')}<w:r><w:pict><v:textbox><w:txbxContent><w:p>{run('x')}</w:p>"
                              f"</w:txbxContent></v:textbox></w:pict></w:r></w:p>".replace(
                                  run("Kranewitter"), run("Am Ort ")),
}


@pytest.mark.parametrize("part", ["word/document.xml", "word/header1.xml", "word/footer1.xml",
                                  "word/footnotes.xml", "word/endnotes.xml", "word/comments.xml"])
@pytest.mark.parametrize("case", REMAINS)
def test_a_real_remainder_is_still_found(tmp_path: Path, case, part):
    path = package(tmp_path / "a.docx", REMAINS[case], part)
    assert core._package_residuals(path, [("Kranewitter", "Person026")])


@pytest.mark.parametrize("case", ACCEPTED)
def test_a_word_split_over_runs_is_no_remainder(tmp_path: Path, case):
    path = package(tmp_path / "a.docx", ACCEPTED[case])
    assert not core._package_residuals(path, [("Kranewitter", "Person026")])


@pytest.mark.parametrize("hit", ["Kita Entwicklungsbericht\nName", "die\nMutter"])
def test_a_two_line_hit_without_a_name_part_still_gets_a_mapping(hit):
    """Ohne Zuordnung lehnt die Schlusskontrolle die Datei ab."""
    mappings = {}
    core.DocumentAnonymizer(require_ner=False)._add_scanned_mappings(
        mappings, {"ner_person_names": [hit]}, source_text=hit + ": Mira")
    assert hit in mappings["names"]
