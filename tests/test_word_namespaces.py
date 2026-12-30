"""Word öffnet eine docx nur, wenn jedes in mc:Ignorable und xsi:type genannte Präfix deklariert ist.

Die Vorlage stammt aus Word selbst (erfundene Angaben), als Einzelteile abgelegt; python-docx deckt das nicht ab.
"""
import re
import zipfile
from pathlib import Path

import pytest

from anonymizer_modul import core
from anonymizer_modul.family import create_family_profile

WORD_PARTS = Path(__file__).parent / "fixtures" / "word_erfunden"
NAME = "Quirin Zwetschgenbaum"


def parts(path: Path) -> dict:
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def undeclared(path: Path) -> list:
    missing = []
    for name, data in parts(path).items():
        if name.endswith((".xml", ".rels")):
            text = data.decode("utf-8")
            declared = set(re.findall(r"xmlns:([\w.-]+)=", text))
            needed = {p for m in re.findall(r'\w+:Ignorable="([^"]*)"', text) for p in m.split()}
            needed |= set(re.findall(r'xsi:type="([\w]+):', text))
            if needed - declared:
                missing.append((name, sorted(needed - declared)))
    return missing


def test_word_file_keeps_its_namespaces_through_anonymizing_and_back(tmp_path: Path):
    pytest.importorskip("docx")
    path = tmp_path / "bericht.docx"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for part in sorted(WORD_PARTS.rglob("*")):
            if part.is_file():
                archive.write(part, part.relative_to(WORD_PARTS).as_posix())
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = create_family_profile(NAME, "01.02.2016", parent_names=["Ottilie Zwetschgenbaum"])
    before = parts(path)
    assert anonymizer.anonymize_file(str(path), profile)[0]
    after = parts(path)
    assert undeclared(path) == []
    assert not any(b"Zwetschgenbaum" in data or b"quirin" in data.lower() for data in after.values())
    for name in ("word/styles.xml", "word/settings.xml", "word/fontTable.xml", "word/webSettings.xml",
                 "word/theme/theme1.xml", "word/footnotes.xml"):
        assert after[name] == before[name], name

    assert core.DocumentDeanonymizer().deanonymize_file(str(path), profile)[0]
    assert undeclared(path) == []
    assert any(b"Zwetschgenbaum" in data for data in parts(path).values())


REPLACEMENTS = [("Quirin Zwetschgenbaum", "Max Muster")]


def test_part_without_a_hit_stays_byte_identical():
    data = b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<a xmlns:u="urn:u" x="1 &amp; 2"/>'
    assert core._rewrite_xml_payload(data, REPLACEMENTS) == (data, 0)


def test_changed_part_keeps_declarations_cdata_and_special_characters():
    data = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            b'<w:a xmlns:w="urn:w" xmlns:mc="urn:mc" xmlns:v="urn:v" mc:Ignorable="v">'
            b'<!-- Quirin Zwetschgenbaum -->'
            b'<w:p><w:r><w:t>Quirin Zwetsch</w:t></w:r><w:r><w:t>genbaum &lt;x&gt; &amp; y</w:t></w:r></w:p>'
            b'<w:b t="Quirin Zwetschgenbaum &quot;Q&quot;"><![CDATA[Quirin Zwetschgenbaum <&>]]></w:b></w:a>')
    out, count = core._rewrite_xml_payload(data, REPLACEMENTS)
    assert count == 3
    assert b"Zwetsch" not in out and b'xmlns:v="urn:v"' in out and b'standalone="yes"' in out
    assert b"Max Muster &lt;x&gt; &amp; y" in out and b"<![CDATA[Max Muster <&>]]>" in out
    assert b't="Max Muster &quot;Q&quot;"' in out
