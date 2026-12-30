"""Ordner-Rücktausch gibt die alten Dateinamen Zeichen für Zeichen zurück (erfundene Namen)."""

import re
from pathlib import Path

import pytest

from anonymizer_modul import core

REAL = re.compile("m(?:ü|ue?)ller", re.IGNORECASE)  # "ller" allein steckt auch in Ersatznamen
PASSWORD = "CHANGE-ME-IN-PRODUCTION"
FILES = {"aktemueller.txt", "Herberger.txt", "Sommerferien.txt", "muellerei.txt", "Müller, Ida.txt",
         "Akte Muller/MÜLLER-plan.txt"}


def listing(root: Path):
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and not p.name.startswith(".")}


def run(tmp_path: Path, monkeypatch, files=FILES):
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("ANONYMIZER_KEYS_DIR", str(tmp_path / "keys"))
    source = tmp_path / "akte"
    for name in files:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("Heute war das Kind da.\n", encoding="utf-8")
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile("Ida Müller", "01.02.2016")
    profile.mappings["names"].update({"Herber": "Tarnbaum", "Sommer": "Tarnwiese"})
    out = tmp_path / "anon"
    result = anonymizer.anonymize_folder(str(source), profile, PASSWORD, str(out))
    assert not result.errors, result.errors
    return out, core.get_key_path(profile.client_id)


def restore(tmp_path: Path, out: Path, key: Path):
    back = tmp_path / "zurueck"
    result = core.DocumentDeanonymizer().deanonymize_folder(str(out), str(key), PASSWORD, str(back))
    assert not result.errors, result.errors
    return result, listing(back)


def test_restore_gives_back_exactly_the_old_names(tmp_path, monkeypatch):
    out, key = run(tmp_path, monkeypatch)
    for path in out.rglob("*"):  # die Zuordnung steht nirgends im Klartext
        assert not REAL.search(path.name)
        if path.is_file():
            assert not REAL.search(path.read_text(encoding="utf-8"))
    assert b"aktemueller" not in key.read_bytes() and b"restore" not in key.read_bytes()
    result, names = restore(tmp_path, out, key)
    assert names == FILES and not result.review_names


def test_new_or_renamed_files_are_restored_as_before_and_reported(tmp_path, monkeypatch):
    out, key = run(tmp_path, monkeypatch, {"aktemueller.txt"})
    (out / "neu.txt").write_text("Text", encoding="utf-8")
    result, names = restore(tmp_path, out, key)
    assert names == {"aktemueller.txt", "neu.txt"} and len(result.review_names) == 1


@pytest.mark.parametrize("bad", ["../raus.txt", "/raus.txt", "a/../../raus.txt", "", str(Path.home() / "raus.txt")])
def test_a_stored_path_never_leaves_the_target(tmp_path, monkeypatch, bad):
    out, key = run(tmp_path, monkeypatch, {"notiz.txt"})
    profile = core.decrypt_key_file(str(key), PASSWORD)
    profile.restore = {"notiz.txt": {"path": bad}}
    core.encrypt_key_file(profile, str(key), PASSWORD)
    result, names = restore(tmp_path, out, key)
    assert names == {"notiz.txt"} and result.review_names
    assert not list(tmp_path.rglob("raus.txt"))


def test_old_keys_without_paths_behave_as_before(tmp_path, monkeypatch):
    out, key = run(tmp_path, monkeypatch, {"notiz.txt"})
    profile = core.decrypt_key_file(str(key), PASSWORD)
    profile.restore = {}
    key.unlink()  # ein alter Schlüssel, nicht der neue ohne Zuordnung darüber
    core.encrypt_key_file(profile, str(key), PASSWORD)
    result, names = restore(tmp_path, out, key)
    assert names == {"notiz.txt"} and not result.review_names


def test_a_detected_name_is_only_replaced_as_a_whole_word():
    profile = core.DocumentAnonymizer(require_ner=False).create_profile("Ida Müller", "01.02.2016")
    profile.mappings["names"]["Stein"] = "[PERSON_001_ANON]"
    hits: set = set()
    assert core._replace_names_in_filename("Meilenstein", profile, short_hits=hits) == "Meilenstein" and hits
    assert "Stein" not in core._replace_names_in_filename("Frau Stein", profile)
