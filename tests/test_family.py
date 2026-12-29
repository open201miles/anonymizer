import pytest

from anonymizer_modul import AnonymProfile, DocumentAnonymizer, DocumentDeanonymizer, create_family_profile, core
from anonymizer_modul.core import reverse_mapping


def test_family_is_replaced_and_terms_win(tmp_path):
    profile = create_family_profile(
        "Musterkind, Tilo", "14.05.2017", parent_names=["Berta Beispielmutter"],
        client_address="Erfundenweg 18, 00000 Beispielhausen", additional_terms=["Projekt Kranich"])
    path = tmp_path / "a.txt"
    path.write_text("Tilo Musterkind, 14. Mai 2017, Erfundenweg 18 in Beispielhausen. "
                    "Frau Beispielmutter kommt zum PROJEKT KRANICH.", encoding="utf-8")
    ok, count = DocumentAnonymizer(require_ner=False).anonymize_file(str(path), profile)
    out = path.read_text(encoding="utf-8")
    assert ok and count
    for original in ("Tilo", "Musterkind", "14. Mai 2017", "Erfundenweg", "Beispielhausen", "Beispielmutter", "KRANICH"):
        assert original not in out, original


def test_shared_cover_word_restores_the_longest_name():
    assert reverse_mapping({"De Luca": "Tarn", "Luca": "Tarn"}) == {"Tarn": "De Luca"}


def test_eml_sender_survives_the_round_trip(tmp_path):
    profile = AnonymProfile("K_TEST", "", "", mappings={"names": {"Berta Muster": "[PERSON_001_ANON]"},
                                                        "emails": {"berta@example.org": "x@example.org"}})
    path = tmp_path / "a.eml"
    path.write_text("From: Berta Muster <berta@example.org>\nSubject: Hallo\n\nText\n", encoding="utf-8")
    ok, _ = DocumentAnonymizer(require_ner=False).anonymize_file(str(path), profile)
    assert ok and "Berta" not in path.read_text(encoding="utf-8")
    ok, _ = DocumentDeanonymizer().deanonymize_file(str(path), profile)
    assert ok and "Berta Muster <berta@example.org>" in path.read_text(encoding="utf-8")


@pytest.mark.skipif(not (core.SPACY_AVAILABLE and core._get_spacy_model("de_core_news_lg")),
                    reason="de_core_news_lg required")
def test_scan_reports_only_confirmed_names_by_default():
    found = DocumentAnonymizer().scan_text_for_sensitive_data(
        "Die Mutter hat Schlafstörungen beschrieben. Der Bruder hat ein eigenes Zimmer.")
    assert not found["ner_person_names"]


def test_whitelisted_parent_stays():
    profile = create_family_profile("Tilo Musterkind", parent_names=["Amt Person"], whitelist=["Amt Person"])
    assert "Amt Person" not in profile.mappings["names"]
