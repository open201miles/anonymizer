"""Rangfolge der Prüfliste und "ist kein Name". Nur erfundene Angaben."""
from concurrent.futures import ThreadPoolExecutor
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
    assert mark_not_a_name(["Zwetschgenbaum", "Frau Schule", "Schule"], profile) == ["Schule"]
    assert profile.not_names == ["Schule"] and not profile.whitelist
    assert mark_not_a_name(["Frau Schule", "Anna", "Dr.Vural", "Zwei Wörter", "A1", "Verlauf"]) == ["Verlauf"]
    text = "Heute Zwetschgenbaum Verlauf und Zwetschgenbaum Schule."
    assert core.main(["not-a-name", "Schule"]) == 0
    listed = {e.word.casefold(): e.likely for e in review(tmp_path / "b.txt", text)}
    assert "schule" in listed  # steht neben einem Namen, bleibt also vorn
    # Anrede davor oder Vorname dahinter schlagen das Gemerkte
    assert core._has_title_or_first_name("Schule", "Frau Schule kam.")
    assert core._has_title_or_first_name("Freitag", "Freitag, Anna")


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


@pytest.mark.skipif(not (core.SPACY_AVAILABLE and core._get_spacy_model("de_core_news_lg")), reason="braucht das Namensmodell")
def test_a_remembered_word_only_sorts(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(core, "detect_person_names_ner", lambda text, *a, **k: ["Sommer", "Stein"])
    monkeypatch.setattr(core, "_confirmed_names", lambda names, source: [])
    tool = core.DocumentAnonymizer(require_ner=False)
    profile = tool.create_profile(NAME, "01.02.2016")
    text = "Im Sommer lag ein Stein dort.\n"
    before = [e.word for e in review(tmp_path / "a.txt", text, profile)]
    assert mark_not_a_name(["Sommer", "Stein"], profile) == ["Sommer", "Stein"]
    after = review(tmp_path / "b.txt", text, profile)
    assert sorted(e.word for e in after) == sorted(before) and not any(e.likely for e in after), after
    monkeypatch.undo()
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path / "home"))
    titled = review(tmp_path / "c.txt", "Frau Sommer lehrt. Unterschrift Stein\n", profile)
    out = (tmp_path / "c.txt").read_text(encoding="utf-8")
    assert "Sommer" not in out, out
    assert "Stein" not in out or any(e.word == "Stein" for e in titled), (out, titled)


@pytest.mark.parametrize("encoding", ["utf-8-sig", "cp1252"])
def test_the_shared_file_may_come_from_a_windows_editor(tmp_path: Path, monkeypatch, encoding):
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path))
    (tmp_path / "anonymizer_whitelist.json").write_bytes('{"words": ["Übung"]}'.encode(encoding))
    assert core._shared_words() == ["Übung"]


def test_a_broken_shared_file_is_explained(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path))
    (tmp_path / "anonymizer_whitelist.json").write_bytes(b"{kaputt")
    assert core.main(["not-a-name", "Verlauf"]) == 1
    assert "nicht lesbar" in capsys.readouterr().err


@pytest.mark.parametrize("word,expected", [("weil die", True), ("Ärztliche Verordnung", True),
                                           ("Oyelaran weil", False), ("Ehrlich", False)])
def test_lowercase_filler_is_never_a_name_by_itself(word, expected):
    assert core._is_probably_a_word(word, word) is expected


def test_a_marked_word_is_still_replaced_after_a_title(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path / "home"))
    profile = core.DocumentAnonymizer(require_ner=False).create_profile(NAME, "01.02.2016")
    assert mark_not_a_name(["Sommer"], profile) == ["Sommer"]
    review(tmp_path / "a.txt", "Herr Sommer kam dazu.\n", profile)
    assert "Sommer" not in (tmp_path / "a.txt").read_text(encoding="utf-8")
    assert not profile.whitelist


@pytest.mark.parametrize("content", [b'{"words": null}', b'{"words": "Zaun"}', b'{"words": [1]}'])
def test_a_wrong_words_entry_is_explained_and_not_overwritten(tmp_path: Path, monkeypatch, capsys, content):
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path))
    words = tmp_path / "anonymizer_whitelist.json"
    words.write_bytes(content)
    assert core.main(["not-a-name", "Verlauf"]) == 1
    assert "nicht lesbar" in capsys.readouterr().err
    assert words.read_bytes() == content and core._shared_words() == []


def test_parallel_runs_keep_every_word(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path))
    words = [f"Wort{letter}" for letter in "abcdefghijklmnopqrst"]
    with ThreadPoolExecutor(len(words)) as pool:
        list(pool.map(lambda word: mark_not_a_name([word]), words))
    assert core._shared_words() == words


def test_a_removed_part_never_joins_its_neighbors(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(core, "detect_person_names_ner", lambda text, *a, **k: ["Von Zwetschgenbaum Kenntnis"])
    monkeypatch.setattr(core, "_confirmed_names", lambda names, source: [])
    listed = [e.word for e in review(tmp_path / "a.txt", "Von Zwetschgenbaum Kenntnis erhalten.\n")]
    assert "Von Kenntnis" not in listed and {"Von", "Kenntnis"} <= set(listed), listed
