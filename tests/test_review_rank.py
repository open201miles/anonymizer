"""Rangfolge der Prüfliste und "ist kein Name". Nur erfundene Angaben."""
from pathlib import Path

import pytest

from anonymizer_modul import core, mark_not_a_name

NAME = "Quirin Zwetschgenbaum"


def review(path: Path, text: str, profile=None):
    path.write_text(text, encoding="utf-8")
    tool = core.DocumentAnonymizer(require_ner=False)
    profile = profile or tool.create_profile(NAME, "01.02.2016")
    assert tool.anonymize_file_with_output(str(path), profile)[0]
    return tool.review_list


@pytest.mark.parametrize("text", ["Frau Zwetschgenbaum Schule kam.", "Quirin Kindergarten kam.",
                                  "Heute Amara Gruppe und andere."])
def test_a_word_next_to_a_name_is_listed_first(tmp_path: Path, monkeypatch, text):
    monkeypatch.setattr(core, "DEUTSCHE_VORNAMEN_W", core.DEUTSCHE_VORNAMEN_W | {"amara"})
    entries = review(tmp_path / "a.txt", text)
    word = text.split(" und")[0].split(" kam")[0].split()[-1]
    assert any(word.casefold() in entry.word.casefold() and entry.likely for entry in entries), entries and [e.word for e in entries]


@pytest.mark.parametrize("word,text,expected", [
    ("Befund", "Der Befund liegt vor.", True),
    ("Logopädie", "Die Logopädie beginnt.", True),
    ("Kranewitter", "Die Kranewitter kam.", False),
    ("Kaplan", "Kaplan kam.", False),
    ("Fischer", "Der Fischer kam.", False),
    ("Schulbericht", "Schulbericht", True),
    ("Logopädischer Bericht", "Logopädischer Bericht", False),
    ("Kranewitter", "Der Kranewitter kam. Kranewitter ging.", False),
    ("Gruppe", "Frau Gruppe kam.", False),
    ("Gruppe", "Ida Gruppe kam.", False),
    ("Stifthaltung", "Die Stifthaltung ist gut.", True),
    ("Die Mutter", "Die Mutter berichtet.", True),
])
def test_only_counter_evidence_moves_to_the_second_stage(word, text, expected):
    assert core._is_probably_a_word(word, text) is expected


def test_not_a_name_for_the_case_and_for_all(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path / "home"))
    tool = core.DocumentAnonymizer(require_ner=False)
    profile = tool.create_profile(NAME, "01.02.2016")
    assert mark_not_a_name(["Zwetschgenbaum", "Frau Schule"], profile) == ["Frau Schule"]
    assert mark_not_a_name(["Frau Schule", "Anna", "Dr. Befund", "Verlauf"]) == ["Verlauf"]
    text = "Heute Zwetschgenbaum Verlauf und Zwetschgenbaum Schule."
    before = [e.word.casefold() for e in review(tmp_path / "a.txt", text, tool.create_profile(NAME, "01.02.2016"))]
    assert "verlauf" not in before and "schule" in before
    assert core.main(["not-a-name", "Schule"]) == 0
    assert "schule" not in [e.word.casefold() for e in review(tmp_path / "b.txt", text)]
    # Mit Anrede oder Vorname davor gilt die Liste für alle nicht
    assert core._has_title_or_first_name("Schule", "Frau Schule kam.")


def test_a_shared_word_never_keeps_a_registered_name(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path / "home"))
    assert mark_not_a_name(["Zwetschgenbaum"]) == ["Zwetschgenbaum"]
    path = tmp_path / "a.txt"
    review(path, "Heute Zwetschgenbaum da.")
    assert "Zwetschgenbaum" not in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("line,word", [
    ("Quittner, Quirin fehlte.", "quittner"),
    ("Heute kam Quittner Quirin.", "quittner"),
    ("Heute kam Quirin-Quittner.", "quittner"),
])
def test_neighbors_count_in_both_directions(line, word):
    assert "mit" not in core._neighbor_words([("Zeile 1", "Mit Quirin.")], {"quirin"})
    found = core._neighbor_words([("Zeile 1", line)], {"quirin"})
    assert word in found, found


@pytest.mark.parametrize("line", ["Quittner\nQuirin", "Quittner\tQuirin", "Quittner. Quirin kam.",
                                  "Quirin, Quittner und andere"])
def test_no_neighbor_across_line_cell_or_punctuation(line):
    assert "quittner" not in core._neighbor_words([("Zeile 1", line)], {"quirin"})


def test_a_common_word_next_to_a_name_stays_in_the_first_stage(tmp_path: Path):
    entries = review(tmp_path / "a.txt", "Heute kam Quirin Schule dazu.")
    assert all(entry.likely for entry in entries if entry.word == "Schule"), [(e.word, e.likely) for e in entries]
