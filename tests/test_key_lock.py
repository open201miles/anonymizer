"""Zwei Laeufe mit einem Schluessel, Ruecktausch ohne Fehlwarnung. Nur erfundene Angaben."""
import threading
from pathlib import Path

from openpyxl import Workbook

from anonymizer_modul import core

PASSWORD = "CHANGE-ME-IN-PRODUCTION"


def test_two_runs_cannot_both_replace_the_key(tmp_path: Path):
    base = core.DocumentAnonymizer(require_ner=False).create_profile("Quirin Zwetschgenbaum", "01.02.2016")
    path = str(tmp_path / "k.enc")
    core.encrypt_key_file(base, path, PASSWORD)
    for round_ in range(3):
        runs = [core.decrypt_key_file(path, PASSWORD) for _ in range(2)]
        for number, run in enumerate(runs):
            run.mappings["names"][f"Quittner{round_}{number}"] = f"Ersatz{round_}{number}"
        saved, start = [], threading.Barrier(2)

        def save(run):
            start.wait()
            try:
                core.encrypt_key_file(run, path, PASSWORD)
                saved.append(run)
            except FileExistsError:
                pass

        threads = [threading.Thread(target=save, args=(run,)) for run in runs]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len(saved) == 1
        assert core.decrypt_key_file(path, PASSWORD).mappings == saved[0].mappings


def test_the_same_original_under_another_placeholder_is_not_reported():
    profile = core.DocumentAnonymizer(require_ner=False).create_profile("Quirin Zwetschgenbaum", "01.02.2016")
    profile.restore = {"verlauf.xlsx": {"sheets": {"A 1": "Quirin 2023", "A 2": "Quirin 2023"}}}
    found, missing = core._restore_entry(profile, "verlauf.xlsx", {("sheets", "A 2")})
    assert found == {("sheets", "A 2"): "Quirin 2023"} and not missing, missing


def test_an_own_sheet_ending_in_person_is_not_a_placeholder(tmp_path: Path):
    profile = core.DocumentAnonymizer(require_ner=False).create_profile("Quirin Zwetschgenbaum", "01.02.2016")
    own, cut = "Termine und Absprachen je Person", "Termine und Absprachen PERSON_0"
    book = Workbook()
    book.active.title = own[:31]
    book.create_sheet(cut)
    path = tmp_path / "a.xlsx"
    book.save(path)
    left = core._still_replaced(path, profile)
    assert cut in left and own[:31] not in left, left
