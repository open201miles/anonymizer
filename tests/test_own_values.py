"""A second scan of pseudonymised output must not report the profile's own replacement values."""

from pathlib import Path

from anonymizer_modul.core import DocumentAnonymizer


def test_scan_skips_own_replacement_values_but_keeps_new_ones(tmp_path: Path):
    service = DocumentAnonymizer(require_ner=False)
    profile = service.create_profile("Quirin Zwetschgenbaum", "04.02.2015")
    source = tmp_path / "bericht.txt"
    source.write_text(
        "Quirin Zwetschgenbaum wohnt in der Haselnussgasse 41, 99998 Nirgendheim.\n"
        "Telefon: 069 90009017\nE-Mail: quirin.zwetschgenbaum@posteingang.example\n",
        encoding="utf-8")
    assert service.anonymize_file(str(source), profile)[0]
    output = source.read_text(encoding="utf-8")

    def findings(text):
        found = service.scan_text_for_sensitive_data(text, own_profile=profile)
        return {key: values for key, values in found.items() if values and key != "ner_review_only"}  # Pruefliste sperrt nicht

    assert findings(output) == {}, output
    fresh = findings(output + "Telefon: 069 90009093\n")
    assert any("90009093" in value for values in fresh.values() for value in values)
