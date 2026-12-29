from anonymizer_modul import DocumentAnonymizer, create_family_profile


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
    for original in ("Tilo", "Musterkind", "Mai 2017", "Erfundenweg", "Beispielhausen", "Beispielmutter", "KRANICH"):
        assert original not in out, original


def test_whitelisted_parent_stays():
    profile = create_family_profile("Tilo Musterkind", parent_names=["Amt Person"], whitelist=["Amt Person"])
    assert "Amt Person" not in profile.mappings["names"]
