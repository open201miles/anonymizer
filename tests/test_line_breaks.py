"""Treffer über Zeilen und Zellen behalten den Aufbau; zusammengeschriebene Namen stehen auf der Liste. Erfunden."""
from pathlib import Path

import pytest
from docx import Document
from openpyxl import Workbook

from anonymizer_modul import core

NAME = "Quirin Zwetschgenbaum"


@pytest.mark.parametrize("hit,text", [
    ("Amara Kiplagat", "Heute:\nAmara\nKiplagat\nging.\n"),
    ("Amara Kiplagat", "Heute:\tAmara\tKiplagat\nging.\n"),
    ("Frau Kochgruppe", "Frau\nKochgruppe\nEnde\n"),
])
def test_a_hit_across_lines_is_split(tmp_path: Path, monkeypatch, hit, text):
    monkeypatch.setattr(core, "detect_person_names_ner", lambda *args, **kwargs: [hit])
    monkeypatch.setattr(core, "_confirmed_names", lambda names, source: names)
    path = tmp_path / "a.txt"
    path.write_text(text, encoding="utf-8")
    tool = core.DocumentAnonymizer(require_ner=False)
    profile = tool.create_profile(NAME, "01.02.2016")
    assert tool.anonymize_file(str(path), profile)[0]
    out = path.read_text(encoding="utf-8")
    assert [(line.count("\t")) for line in out.splitlines()] == [line.count("\t") for line in text.splitlines()]
    assert not any(word in out for word in hit.split() if word != "Frau"), (out, profile.mappings.get("names"))
    assert core.DocumentDeanonymizer().deanonymize_file(str(path), profile)[0]
    assert path.read_text(encoding="utf-8") == text


def test_a_glued_word_is_listed_as_a_whole(tmp_path: Path):
    path = tmp_path / "a.txt"
    path.write_text("Heute kam JanZwetschgenbaum dazu.\n", encoding="utf-8")
    tool = core.DocumentAnonymizer(require_ner=False)
    assert tool.anonymize_file(str(path), tool.create_profile(NAME, "01.02.2016"))[0]
    assert "JanZwetschgenbaum" not in path.read_text(encoding="utf-8")
    assert any(e.word.casefold() == "janzwetschgenbaum" for e in tool.review_list), [e.word for e in tool.review_list]


@pytest.mark.parametrize("hit,listed,replaced", [
    ("Amara von\nder Leyen", "Amara von der Leyen", "Leyen"),
    ("Vural und die\nMutter", "Vural und die Mutter", "Vural"),
    ("Fatima El\nMansouri", "Fatima El Mansouri", "Mansouri"),
])
def test_only_name_parts_of_a_split_hit_are_remembered(tmp_path: Path, monkeypatch, hit, listed, replaced):
    monkeypatch.setattr(core, "detect_person_names_ner", lambda text, *a, **k: [hit] if "Heute" in text else [])
    monkeypatch.setattr(core, "_confirmed_names", lambda names, source: names)
    monkeypatch.setattr(core, "_looks_like_person_name", lambda name: True)
    first = tmp_path / "a.txt"
    first.write_text(f"Heute {hit} dazu.\n", encoding="utf-8")
    tool = core.DocumentAnonymizer(require_ner=False)
    profile = tool.create_profile(NAME, "01.02.2016")
    assert tool.anonymize_file(str(first), profile)[0]
    assert listed in [e.word for e in tool.review_list], [e.word for e in tool.review_list]
    keys = set(profile.mappings["names"])
    assert not keys & {"von", "der", "und", "die", "Mutter", "El"}, keys
    second = tmp_path / "b.txt"
    second.write_text(f"{replaced} und die Mutter von der El kamen.\n", encoding="utf-8")
    assert tool.anonymize_file(str(second), profile)[0]
    out = second.read_text(encoding="utf-8")
    assert replaced not in out and out.endswith("und die Mutter von der El kamen.\n"), out


@pytest.mark.parametrize("suffix", [".docx", ".xlsx"])
@pytest.mark.parametrize("cells,gone,kept", [
    (("Amara", "Kiplagat"), ("Amara", "Kiplagat"), ()),
    (("Kiplagat", "Mutter"), ("Kiplagat",), ("Mutter",)),
])
def test_a_hit_across_table_cells_is_replaced(tmp_path: Path, monkeypatch, suffix, cells, gone, kept):
    hit = "\u241e".join(cells)
    monkeypatch.setattr(core, "_looks_like_person_name", lambda name: True)
    tool = core.DocumentAnonymizer(require_ner=False)
    profile = tool.create_profile(NAME, "01.02.2016")
    tool._add_scanned_mappings(profile.mappings, {"ner_person_names": [hit]}, source_text=hit)
    path = tmp_path / f"a{suffix}"
    if suffix == ".docx":
        document = Document()
        row = document.add_table(rows=1, cols=2).rows[0]
        for cell, value in zip(row.cells, cells):
            cell.text = value
        document.save(path)
    else:
        book = Workbook()
        book.active.append(list(cells))
        book.save(path)
    ok, _count, out = tool.anonymize_file_with_output(str(path), profile)
    assert ok, tool.rejection_reason
    written = tool.extract_text_from_file_strict(str(out))
    assert not any(word in written for word in gone) and all(word in written for word in kept), written


def test_a_name_on_one_line_is_replaced_even_if_it_is_wrapped_elsewhere(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(core, "detect_person_names_ner", lambda *a, **k: ["Amara Li"])
    monkeypatch.setattr(core, "_confirmed_names", lambda names, source: names)
    path = tmp_path / "a.txt"
    path.write_text("Heute Amara Li da.\nUnd Amara\nLi.\n", encoding="utf-8")
    tool = core.DocumentAnonymizer(require_ner=False)
    assert tool.anonymize_file(str(path), tool.create_profile(NAME, "01.02.2016"))[0]
    out = path.read_text(encoding="utf-8")
    assert "Amara" not in out and "Li" not in out, out
