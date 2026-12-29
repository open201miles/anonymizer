"""Von weiteren Personen wird jeder Namensbestandteil erkannt, auch wenn er allein steht."""

from pathlib import Path

import pytest

from anonymizer_modul import core
from anonymizer_modul.family import create_family_profile

PHRASE = "nur-fuer-den-test-2024"


def service():
    return core.DocumentAnonymizer(require_ner=False)


def run(tmp_path: Path, others, text, profile=None):
    profile = profile or service().create_profile("Quirin Zwetschgenbaum", "01.01.2015", weitere_namen=others)
    path = tmp_path / "a.txt"
    path.write_text(text, encoding="utf-8")
    assert service().anonymize_file(str(path), profile)[0]
    return profile, path, path.read_text(encoding="utf-8")


def restore(path: Path, profile):
    assert core.DocumentDeanonymizer().deanonymize_file(str(path), profile)[0]
    return path.read_text(encoding="utf-8")


@pytest.mark.parametrize("others, text, gone", [
    (["Ottilie Kranewitter"], "Ottilie half ihm dabei.", "Ottilie"),
    (["Ottilie Kranewitter"], "Bei Kranewitter klappte es.", "Kranewitter"),
    (["Ottilie Kranewitter"], "Ottilies Heft und Kranewitters Rat.", "Ottilie"),
    (["Kranewitter, Ottilie"], "Ottilie kam.", "Ottilie"),
    (["Anna-Brunhild Kranewitter"], "Brunhild und Anna kamen.", "Brunhild"),
    (["Ottilie von Kranewitter"], "Kranewitter kam von der Pause.", "Kranewitter"),
    (["Frau Ottilie Kranewitter"], "Ottilie kam.", "Ottilie"),
])
def test_each_part_is_replaced_and_restored(tmp_path: Path, others, text, gone):
    profile, path, out = run(tmp_path, others, text)

    assert gone not in out
    assert "von der Pause" in out or "von der Pause" not in text
    assert restore(path, profile) == text


def test_shared_parts_stay_distinct_on_the_way_back(tmp_path: Path):
    text = "Ottilie Kranewitter, Ottilie Moosbrugger und Brunhild Kranewitter. Brunhild half Ottilie."
    profile, path, out = run(tmp_path, ["Ottilie Kranewitter", "Ottilie Moosbrugger", "Brunhild Kranewitter"], text)

    assert not any(word in out for word in ("Ottilie", "Kranewitter", "Moosbrugger", "Brunhild"))
    assert restore(path, profile) == text


def test_word_like_name_is_replaced_only_as_a_name(tmp_path: Path, caplog):
    text = "Frau Sommer kam. Der Sommer war heiß."
    profile, path, out = run(tmp_path, ["Ottilie Sommer"], text)

    assert "Frau Sommer" not in out and "Der Sommer war heiß." in out
    assert "unsichere Namen" in caplog.text
    assert restore(path, profile) == text


def test_word_like_names_survive_the_key_file(tmp_path: Path):
    profile = service().create_profile("Quirin Zwetschgenbaum", "01.01.2015", weitere_namen=["Ottilie Sommer"])
    key = tmp_path / "k.enc"
    core.encrypt_key_file(profile, str(key), PHRASE)

    assert "Sommer" in core.decrypt_key_file(str(key), PHRASE).word_names


def test_family_profile_guards_word_like_parent_names(tmp_path: Path):
    profile = create_family_profile("Quirin Zwetschgenbaum", parent_names=["Ottilie Sommer"])
    _, _, out = run(tmp_path, None, "Ottilie meint: Der Sommer war heiß.", profile)

    assert "Ottilie" not in out and "Der Sommer war heiß." in out


@pytest.mark.parametrize("link", [
    "https://amt.example/OttilieKranewitter",
    "https://amt.example/?n=ottiliekranewitter",
    "https://amt.example/?n=Ottilie%2520Kranewitter",
])
def test_joined_or_doubly_encoded_name_in_a_link_fails_closed(tmp_path: Path, link):
    profile = service().create_profile("Quirin Zwetschgenbaum", "01.01.2015", weitere_namen=["Ottilie Kranewitter"])
    path = tmp_path / "a.md"
    path.write_text(f"[Akte]({link})", encoding="utf-8")

    assert not service().anonymize_file(str(path), profile)[0]
