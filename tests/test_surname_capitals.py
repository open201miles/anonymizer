"""Nachname der Akte in Großbuchstaben, der auch ein gewöhnliches Wort ist (erfundene Angaben)."""
import pytest

from anonymizer_modul import core
from anonymizer_modul.family import create_family_profile


@pytest.mark.parametrize("surname", ["Koch", "Klein", "Lang", "Berg", "Bauer", "Sommer"])
@pytest.mark.parametrize("form", ["{N}, Ottilie", "Ottilie {N}", "{N} Ottilie", "{N}, O."])
def test_the_clients_surname_in_capitals_is_replaced_and_restored(tmp_path, surname, form):
    line = form.format(N=surname.upper())
    path = tmp_path / "a.txt"
    path.write_text(line, encoding="utf-8")
    service = core.DocumentAnonymizer(require_ner=False)
    profile = service.create_profile(f"Ottilie {surname}", "01.02.2016")
    ok, _count, output = service.anonymize_file_with_output(str(path), profile)
    assert ok, service.rejection_reason
    assert surname.upper() not in output.read_text(encoding="utf-8")
    assert core.DocumentDeanonymizer().deanonymize_file(str(output), profile)[0]
    assert output.read_text(encoding="utf-8") == line


def test_the_family_profile_replaces_it_too(tmp_path):
    path = tmp_path / "a.txt"
    path.write_text("KOCH, Ottilie", encoding="utf-8")
    service = core.DocumentAnonymizer(require_ner=False)
    ok, _count, output = service.anonymize_file_with_output(str(path), create_family_profile("Ottilie Koch"))
    assert ok and "KOCH" not in output.read_text(encoding="utf-8")
