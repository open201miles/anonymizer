"""root umlautfest, Schlüsseldatei nicht überschreiben, eigener Ort mit Satzpunkt. Nur erfundene Angaben."""
import unicodedata
from pathlib import Path

import pytest

from anonymizer_modul import core

PASSWORD = "CHANGE-ME-IN-PRODUCTION"


@pytest.mark.parametrize("form", ["NFC", "NFD"])
def test_root_is_compared_as_a_folder(tmp_path: Path, form):
    folder = tmp_path / unicodedata.normalize("NFC", "Ablage-Persönlich")
    folder.mkdir()
    (folder / "a.txt").write_text("x", encoding="utf-8")
    other = tmp_path / unicodedata.normalize(form, "Ablage-Persönlich")
    if not other.exists():
        pytest.skip("Dateisystem unterscheidet NFC und NFD")
    assert not core._outside(folder / "a.txt", other)
    assert core._outside(folder / "a.txt", tmp_path / "woanders")
    assert core._outside(tmp_path / "a.txt", folder)


def test_an_existing_key_is_not_silently_replaced(tmp_path: Path):
    pytest.importorskip("cryptography")
    tool = core.DocumentAnonymizer(require_ner=False)
    first = tool.create_profile("Quirin Zwetschgenbaum", "01.02.2016")
    path = str(tmp_path / "k.enc")
    core.encrypt_key_file(first, path, PASSWORD)
    first.mappings["names"]["Ida Quittenhain"] = "Kunigunde Tarntaler"
    core.encrypt_key_file(first, path, PASSWORD)  # derselbe Fall, gewachsen
    saved = Path(path).read_bytes()
    stranger = tool.create_profile("Ida Quittenhain", "01.02.2016")
    shrunk = core.decrypt_key_file(path, PASSWORD)
    del shrunk.mappings["names"]["Ida Quittenhain"]
    for profile, password in ((stranger, PASSWORD), (shrunk, PASSWORD), (first, "laenger-als-zwoelf")):
        with pytest.raises(FileExistsError):
            core.encrypt_key_file(profile, path, password)
    assert Path(path).read_bytes() == saved


def test_own_city_followed_by_a_full_stop_is_not_a_new_name():
    profile = core.DocumentAnonymizer(require_ner=False).create_profile("Quirin Zwetschgenbaum", "01.02.2016")
    profile.mappings.setdefault("addresses", {})["alt"] = "Tarnpfad 13, 00104 Tarnort D"
    found = core._without_own_values({"ner_person_names": ["Tarnort D.", "Ida Quittenhain."]}, profile)
    assert found["ner_person_names"] == ["Ida Quittenhain."]


def test_a_link_is_never_copied(tmp_path: Path):
    (tmp_path / "fremd.txt").write_text("x", encoding="utf-8")
    try:
        (tmp_path / "a.txt").symlink_to(tmp_path / "fremd.txt")
    except OSError:
        pytest.skip("keine Verknüpfungen möglich")
    with pytest.raises((ValueError, OSError)):
        core._copy_without_following(tmp_path / "a.txt", tmp_path / "kopie.txt")
    assert not (tmp_path / "kopie.txt").exists()
