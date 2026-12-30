"""Wortgleicher Nachname einer weiteren Person neben ihrem Vornamen (erfundene Angaben)."""
import re

import pytest

from anonymizer_modul import core


@pytest.fixture(autouse=True)
def fixed_pseudonyms(monkeypatch):
    """Ausgeloste Decknamen machten den Lauf zufällig („Tarnberger“ enthält „Berg“)."""
    names = iter(["Alva Quendel", "Borro Zwirn", "Cilli Dornau"])
    monkeypatch.setattr(core, "_generate_tarnname", lambda *args, **options: next(names))


def run(tmp_path, line, other="Ottilie Koch"):
    path = tmp_path / "a.txt"
    path.write_text(line, encoding="utf-8")
    service = core.DocumentAnonymizer(require_ner=False)
    profile = service.create_profile("Quirin Zwetschgenbaum", "01.02.2016", weitere_namen=[other])
    ok, _count, output = service.anonymize_file_with_output(str(path), profile)
    assert ok, service.rejection_reason
    result = output.read_text(encoding="utf-8")
    assert core.DocumentDeanonymizer().deanonymize_file(str(output), profile)[0]
    assert output.read_text(encoding="utf-8") == line
    return result


@pytest.mark.parametrize("surname", ["Koch", "Klein", "Sommer", "Berg"])
@pytest.mark.parametrize("form", ["{N}, Ottilie", "{N} Ottilie", "Ottilie {N}", "Ottilie, {N}"])
@pytest.mark.parametrize("case", [str, str.upper])
def test_beside_the_first_name_it_is_the_name(tmp_path, surname, form, case):
    result = run(tmp_path, form.format(N=case(surname)), f"Ottilie {surname}")
    # ganze Wörter: ein zufälliges Pseudonym darf den Nachnamen als Teil enthalten („Tarnberger“ bei „Berg“)
    assert not {surname.casefold(), "ottilie"} & set(re.findall(r"\w+", result.casefold())), result


@pytest.mark.parametrize("line", ["DER KOCH", "Der Koch kam.", "Ottilie sprach mit dem Koch.", "Ottilie, koch bitte.",
                                  "KOCH UND KELLNER"])
def test_without_the_first_name_beside_it_the_word_stays(tmp_path, line):
    assert "koch" in run(tmp_path, line).casefold()
