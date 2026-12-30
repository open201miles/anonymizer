"""Eingetragene Namen in Datei-/Ordnernamen und Amtsadressen (erfundene Namen)."""
import pytest

import anonymizer_modul.core as core


@pytest.fixture
def anonymizer():
    return core.DocumentAnonymizer(require_ner=False)


@pytest.fixture
def profile(anonymizer):
    return anonymizer.create_profile("Jürgen Kranewitter", "2015-03-04")


@pytest.mark.parametrize("stem", [
    "Juergen_Kranewitter", "juergen-kranewitter", "Kranewitter-2024", "JürgenKranewitter", "BerichtKranewitter",
    "kranewitter2", "Bericht.KRANEWITTER.final", "kranewitter_juergen", "Kranewitters Akte",
])
def test_a_name_in_the_file_name_never_stays(tmp_path, anonymizer, profile, stem):
    path = tmp_path / f"{stem}.txt"
    path.write_text("Heute war das Kind da.\n", encoding="utf-8")

    success, _count, output = anonymizer.anonymize_file_with_output(str(path), profile)

    assert success
    assert "kranewitter" not in output.name.lower() and "rgen" not in output.name.lower()
    assert list(tmp_path.iterdir()) == [output]


def test_without_a_returned_path_the_file_is_refused(tmp_path, anonymizer, profile):
    path = tmp_path / "juergen_kranewitter.txt"
    path.write_text("Text\n", encoding="utf-8")

    assert anonymizer.anonymize_file(str(path), profile) == (False, 0)
    assert anonymizer.rejection_reason and list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("name", ["Bericht.txt", "Kranewitterhof.txt", "2024-03-04_Protokoll.txt"])
def test_other_file_names_stay(profile, name):
    assert core._replace_names_in_filename(name, profile) == name


def test_an_existing_target_is_never_overwritten(tmp_path, anonymizer, profile):
    path = tmp_path / "kranewitter.txt"
    path.write_text("Text\n", encoding="utf-8")
    other = tmp_path / core._safe_file_name(path.name, profile)
    other.write_text("fremd\n", encoding="utf-8")

    with pytest.raises(FileExistsError):
        anonymizer.anonymize_file_with_output(str(path), profile)

    assert other.read_text(encoding="utf-8") == "fremd\n" and path.exists()


@pytest.mark.parametrize("address, replaced", [
    ("kranewitter@amt.example", True), ("j.kranewitter@jugendamt.example", True),
    ("jkranewitter@firma.example", True), ("juergen@amt.example", True),
    ("info@amt.example", False), ("poststelle@jugendamt.example", False), ("sekretariat@firma.example", False),
])
def test_official_address_with_a_name_is_replaced(tmp_path, anonymizer, profile, address, replaced):
    path = tmp_path / "adresse.txt"
    path.write_text(f"Mail an {address} geschickt.\n", encoding="utf-8")

    success, _count, output = anonymizer.anonymize_file_with_output(str(path), profile)

    assert success
    assert (address not in output.read_text(encoding="utf-8")) is replaced
