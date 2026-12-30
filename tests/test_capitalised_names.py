"""Nicht eingetragene Namen in Großbuchstaben bleiben nicht still stehen (erfundene Angaben)."""
import pytest

from anonymizer_modul import core


@pytest.mark.parametrize("line", [
    "Anwesend: OTTILIE KRANEWITTER",
    "KRANEWITTER, OTTILIE",
    "OTTILIE KRANEWITTER",
    "Bericht zu OTTILIE KRANEWITTER vom Montag.",
    "Unterschrift: KRANEWITTER",
    "FRAU KRANEWITTER",
])
def test_capitalised_name_is_at_least_suspected(line):
    assert any("KRANEWITTER" in hit for hit in core._capitalised_suspects(line, []))


@pytest.mark.parametrize("line", [
    "ZUSAMMENFASSUNG", "ZIELE", "ICF", "TEILHABE", "MOTORIK", "FÖRDERZIELE UND TEILHABE",
    "BERICHT ÜBER DIE FÖRDERUNG", "Die Ziele sind klar.",
])
def test_heading_without_a_name_is_not_suspected(line):
    assert core._capitalised_suspects(line, []) == []


def test_it_is_listed_and_not_replaced(tmp_path):
    path = tmp_path / "a.txt"
    path.write_text("Anwesend: OTTILIE KRANEWITTER", encoding="utf-8")
    service = core.DocumentAnonymizer(require_ner=False)
    profile = service.create_profile("Quirin Zwetschgenbaum", "01.02.2016")
    ok, _count, output = service.anonymize_file_with_output(str(path), profile)
    assert ok, service.rejection_reason
    assert "KRANEWITTER" in output.read_text(encoding="utf-8")
    assert "OTTILIE KRANEWITTER" in [entry.word for entry in service.review_list]
