"""Reste auf der Prüfliste und das Speichern gemerkter Wörter (erfundene Namen)."""
import os

import pytest

from anonymizer_modul import core


@pytest.mark.parametrize("word,expected", [("Kranewitter und andere", []), ("Kranewitter – Stein", ["Stein"]),
                                           ("Kranewitter und Stein", ["und Stein"]),
                                           ("Kranewitter Die Andere", ["Die Andere"])])
def test_rest_of_a_split_entry(tmp_path, word, expected):
    output = tmp_path / "a.txt"
    output.write_text("Tarn " + word.replace("Kranewitter", "Person") + "\n", encoding="utf-8")
    profile = core.AnonymProfile(client_id="T", tarnname="Tarn Person", fake_geburtsdatum="01.01.2015",
                                 mappings={"names": {"Kranewitter": "Person"}})
    entry = core.ReviewEntry(word, "", "Text", core._REVIEW_DETECTED)
    ranked = core.DocumentAnonymizer(require_ner=False)._ranked([entry], word, output, profile)
    assert [e.word for e in ranked if e.reason == core._REVIEW_DETECTED] == expected


def test_words_file_waits_for_a_reader_and_clears_left_overs(tmp_path, monkeypatch):
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path))
    (tmp_path / ".words-alt.tmp").write_text("x", encoding="utf-8")
    real, busy = os.replace, [1, 1]

    def replace(source, target):
        if busy:
            busy.pop()
            raise PermissionError("wird gelesen")
        real(source, target)

    monkeypatch.setattr(core.os, "replace", replace)
    assert core.mark_not_a_name(["Montag"]) == ["Montag"]
    assert core._shared_words() == ["Montag"]
    assert not list(tmp_path.glob(".words-*.tmp"))
