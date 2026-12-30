"""Sich überschneidende Treffer werden als ein Bereich ersetzt (erfundene Namen)."""

from pathlib import Path

from anonymizer_modul import core


def test_overlapping_hits_become_one_span():
    text = "Frau Ottilie Maria Freitag kam. Quirin Zwetschgenbaum Walburga Tarnzeller auch."
    names = ["Ottilie Maria", "Maria Freitag", "Quirin Zwetschgenbaum", "Walburga Tarnzeller"]
    assert core._joined_overlaps(names, text) == ["Ottilie Maria Freitag"]
    assert core._joined_overlaps(["Ottilie Maria Freitag", "Maria"], text) == []


def test_no_part_of_an_overlapping_hit_stays(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(core, "detect_person_names_ner",
                        lambda text, **_kwargs: ["Ottilie Maria", "Maria Freitag"] if "Freitag" in text else [])
    service = core.DocumentAnonymizer(require_ner=False)
    profile = service.create_profile("Quirin Zwetschgenbaum", "01.02.2016")
    path = tmp_path / "liste.txt"
    original = "- Ottilie Maria Freitag\n- Quirin Zwetschgenbaum\n"
    path.write_text(original, encoding="utf-8")

    assert service.anonymize_file(str(path), profile)[0]
    out = path.read_text(encoding="utf-8")
    assert not any(word in out for word in ("Ottilie", "Maria", "Freitag")), out
    assert core.DocumentDeanonymizer().deanonymize_file(str(path), profile)[0]
    assert path.read_text(encoding="utf-8") == original


def test_rejected_hit_with_markup_is_still_listed(monkeypatch):
    monkeypatch.setattr(core, "detect_person_names_ner",
                        lambda text, rejected=None, **_kwargs: (rejected.add("Anna Maria Schule</li></ul"), [])[1])
    found = core.DocumentAnonymizer(require_ner=False).scan_text_for_sensitive_data(
        "<ul><li>Anna Maria Schule</li></ul>")
    assert "Anna Maria Schule" in found["ner_review_only"]
