"""Treffer über Zeilen und Zellen behalten den Aufbau; zusammengeschriebene Namen stehen auf der Liste. Erfunden."""
from pathlib import Path

import pytest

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
