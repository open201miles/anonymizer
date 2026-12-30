"""Wendungen ohne Namen lernt die Akte nicht; sie stehen auf der Prüfliste. Nur erfundene Angaben."""
from anonymizer_modul import core


def learn(ner=(), table=(), text=""):
    mappings, scanned = {}, {"ner_person_names": list(ner), "table_row_names": list(table)}
    core.DocumentAnonymizer(require_ner=False)._add_scanned_mappings(mappings, scanned, source_text=text)
    return set(mappings.get("names", {})), set(scanned.get("ner_review_only", []))


def test_a_phrase_of_ordinary_words_is_reported_not_learned():
    phrases = ["Kontakt", "Herkunft", "Sohn", "Tante", "Laut Sohn", "Laut Tante"]
    learned, reported = learn(phrases, text=". ".join(phrases) + ".")
    assert not learned and reported == set(phrases)


def test_anything_that_may_be_a_name_is_still_learned():
    names = ["Tante Emma", "Kranewitter", "Laut Kranewitter"]
    assert learn(names, text=". ".join(names) + ".")[0] >= set(names)


def test_a_title_or_a_name_field_outweighs_the_word_list():
    assert "Sohn" in learn(["Sohn"], text="Frau Sohn kam.")[0]
    assert "Sohn" in learn(["Sohn"], text="Sohn, Emma")[0]
    assert "Sohn" in learn(table=["Sohn"], text="Name\tSohn")[0]


def test_a_phrase_that_is_not_learned_does_not_get_the_file_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "SPACY_AVAILABLE", True)
    monkeypatch.setattr(core, "_get_spacy_model", lambda _name: object())
    monkeypatch.setattr(core, "detect_person_names_ner", lambda *_a, **_k: ["die\nMutter"])
    path = tmp_path / "a.txt"
    path.write_text("Das sagte die\nMutter: Frau Kranewitter kam.", encoding="utf-8")
    service = core.DocumentAnonymizer(require_ner=False)
    case = service.create_profile("Jan Kranewitter", "03.02.2019")
    ok, _count, output = service.anonymize_file_with_output(str(path), case)
    assert ok, service.rejection_reason
    anonymized = output.read_text(encoding="utf-8")
    assert "Kranewitter" not in anonymized and "die\nMutter" in anonymized
