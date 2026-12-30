"""Verknüpfungen oberhalb des gewählten Pfads sind erlaubt, in der Akte nicht (erfundene Namen)."""

import os
from pathlib import Path

import pytest

from anonymizer_modul import core

NAME = "Quirin Zwetschgenbaum"
KENNWORT = "CHANGE-ME-IN-PRODUCTION"


def link(path: Path, target: Path):
    try:
        os.symlink(target, path, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"symlinks unavailable: {error}")


@pytest.fixture
def linked(tmp_path: Path, monkeypatch):
    """tmp/echt/akte, erreichbar als tmp/oben/akte (wie /var -> /private/var)."""
    monkeypatch.setenv("ANONYMIZER_KEYS_DIR", str(tmp_path / "keys"))
    (tmp_path / "echt" / "akte").mkdir(parents=True)
    link(tmp_path / "oben", tmp_path / "echt")
    return tmp_path


def service():
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    return anonymizer, anonymizer.create_profile(NAME, "01.02.2016")


def test_a_link_above_the_chosen_path_is_resolved(linked: Path):
    anonymizer, profile = service()
    back_again = core.DocumentDeanonymizer()
    (linked / "echt" / "akte" / "a.txt").write_text(f"Bericht zu {NAME}.", encoding="utf-8")
    result = anonymizer.anonymize_folder(str(linked / "oben" / "akte"), profile, KENNWORT, str(linked / "oben" / "aus"))
    assert not result.errors, result.errors
    assert NAME not in (linked / "echt" / "aus" / "a.txt").read_text(encoding="utf-8")
    back = core.DocumentDeanonymizer().deanonymize_folder(
        str(linked / "oben" / "aus"), str(core.get_key_path(profile.client_id)), KENNWORT,
        str(linked / "oben" / "zurueck"))
    assert not back.errors, back.errors
    single = linked / "oben" / "akte" / "a.txt"
    assert anonymizer.anonymize_file(str(single), profile)[0], anonymizer.rejection_reason
    assert back_again.deanonymize_file(str(single), profile)[0], back_again.rejection_reason


def test_a_link_inside_the_file_folder_stays_refused(linked: Path):
    anonymizer, profile = service()
    back_again = core.DocumentDeanonymizer()
    outside = linked / "aussen.txt"
    outside.write_text(f"Bericht zu {NAME}.", encoding="utf-8")
    link(linked / "echt" / "akte" / "a.txt", outside)
    for path in (linked / "oben" / "akte" / "a.txt", linked / "echt" / "akte" / "a.txt"):
        assert not anonymizer.anonymize_file(str(path), profile)[0]
        assert "Verknüpfung" in anonymizer.rejection_reason
        assert not back_again.deanonymize_file(str(path), profile)[0] and back_again.rejection_reason
    result = anonymizer.anonymize_folder(str(linked / "oben" / "akte"), profile, KENNWORT, str(linked / "aus"))
    assert result.errors and not (linked / "aus").exists()
    assert outside.read_text(encoding="utf-8") == f"Bericht zu {NAME}."
    assert not anonymizer.scan_folder_for_sensitive_data(str(linked / "oben" / "akte"))["ner_person_names"]


def test_a_link_cannot_smuggle_a_key_into_a_synced_folder(linked: Path):
    pytest.importorskip("cryptography")
    _anonymizer, profile = service()
    (linked / "OneDrive").mkdir()
    link(linked / "harmlos", linked / "OneDrive")
    with pytest.raises(ValueError, match="synchronisierten"):
        core.encrypt_key_file(profile, str(linked / "harmlos" / "a.schluessel.enc"), KENNWORT)


def test_every_refusal_names_a_reason(tmp_path: Path, monkeypatch):
    anonymizer, profile = service()
    back_again = core.DocumentDeanonymizer()
    monkeypatch.setattr(core.DocumentAnonymizer, "_on_copy", staticmethod(lambda *a, **k: (False, 0, None)))
    path = tmp_path / "a.txt"
    path.write_text("Text", encoding="utf-8")
    assert not anonymizer.anonymize_file(str(path), profile)[0] and anonymizer.rejection_reason
    assert not back_again.deanonymize_file(str(path), profile)[0] and back_again.rejection_reason
