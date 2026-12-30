"""Namen ohne Wortgrenze (verklebte Tabellenzellen) und Reste überschneidender Treffer (erfundene Namen)."""

from pathlib import Path

import pytest

from anonymizer_modul import core


def run(tmp_path: Path, text: str, name="Ottilie Kranewitter"):
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile(name, "01.02.2016")
    source = tmp_path / "notiz.txt"
    source.write_text(text, encoding="utf-8")
    success, _count, output = anonymizer.anonymize_file_with_output(str(source), profile)
    assert success, anonymizer.rejection_reason
    return output.read_text(encoding="utf-8"), anonymizer._review_count, profile


@pytest.mark.parametrize("text", [
    "KranewitterMathe 3", "JKranewitter", "aktuellKranewitter", "Kranewitter2024", "KRANEWITTERBericht",
    "OttilieKranewitter",
])
def test_a_delimited_glued_name_is_replaced(tmp_path, text):
    out, _review, _profile = run(tmp_path, text)
    assert "kranewitter" not in out.lower() and "Ottilie" not in out


@pytest.mark.parametrize("text", ["aktekranewitter liegt vor", "die kranewitterakte"])
def test_an_unsafe_glued_name_is_reported(tmp_path, text):
    out, review, _profile = run(tmp_path, text)
    assert out == text and review >= 1


def test_ordinary_words_stay_and_are_reported(tmp_path):
    out, review, _profile = run(tmp_path, "In den Sommerferien.", "Ida Sommer")
    assert out == "In den Sommerferien." and review == 1


def test_nothing_glued_means_nothing_to_review(tmp_path):
    out, review, _profile = run(tmp_path, "Ottilie Kranewitter war da.")
    assert "Kranewitter" not in out and review == 0


def test_the_space_put_back_allows_the_restore(tmp_path):
    _out, _review, profile = run(tmp_path, "KranewitterMathe")
    sorted_replacements = core.DocumentAnonymizer._sorted_replacements(profile)
    out = core._apply_replacements("KranewitterMathe", sorted_replacements)[0]
    assert out.endswith(" Mathe")


def test_overlaps_are_only_joined_inside_one_segment():
    text = "<li>Frau Ottilie Maria Freitag</li><li>Anna Schule</li>"
    joined = core._joined_overlaps(["Ottilie Maria", "Maria Freitag</li><li>Anna"], text)
    assert "Ottilie Maria Freitag" in joined


def test_a_hit_is_replaced_completely_or_reported(tmp_path, monkeypatch):
    def fake(text, **_kwargs):
        return ["Ottilie Maria Freitag"] if "Freitag" in text else []

    monkeypatch.setattr(core, "detect_person_names_ner", fake)
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile("Ottilie Maria", "01.02.2016")
    source = tmp_path / "notiz.txt"
    source.write_text("Ottilie Maria Freitag kam.", encoding="utf-8")
    success, _count, output = anonymizer.anonymize_file_with_output(str(source), profile)
    assert success
    assert "Freitag" not in output.read_text(encoding="utf-8") or anonymizer._review_count >= 1
