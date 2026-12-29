# SPDX-License-Identifier: MIT
"""anonymizer-modul ist MIT und öffentlich: PyMuPDF (AGPL-3.0) kommt weder im Code noch in den Abhängigkeiten vor.

Entscheidung E08 hatte PyMuPDF auf die PDF-Schwärzung begrenzt. Die Schwärzung ist entfallen (sie ließ Namen
im Dokument stehen), damit gilt die Grenze ohne Ausnahme.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE = REPO_ROOT / "anonymizer_modul"
VERBOTEN = {"fitz", "pymupdf"}


def test_paket_hat_dateien():
    assert list(PACKAGE.rglob("*.py")), "Kein Quelltext gefunden -- Testpfad pruefen"


@pytest.mark.parametrize("datei", sorted(PACKAGE.rglob("*.py")), ids=lambda p: p.name)
def test_kein_pymupdf_import(datei: Path):
    namen = []
    for knoten in ast.walk(ast.parse(datei.read_text(encoding="utf-8"))):
        if isinstance(knoten, ast.Import):
            namen += [alias.name for alias in knoten.names]
        elif isinstance(knoten, ast.ImportFrom):
            namen.append(knoten.module or "")
        elif isinstance(knoten, ast.Constant) and isinstance(knoten.value, str):
            namen.append(knoten.value)  # importlib.import_module("fitz")
    getroffen = [n for n in namen if n.split(".")[0].lower() in VERBOTEN]
    assert not getroffen, f"{datei.name} bindet PyMuPDF ein: {getroffen}"


def test_keine_pymupdf_abhaengigkeit():
    quelle = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    try:
        import tomllib
    except ModuleNotFoundError:  # Python < 3.11
        import tomli as tomllib  # type: ignore[no-redef]
    projekt = tomllib.loads(quelle)["project"]
    deps = [*projekt.get("dependencies", [])]
    for extra in projekt.get("optional-dependencies", {}).values():
        deps += extra
    assert not [d for d in deps if re.match(r"(?i)\s*(pymupdf|fitz)\b", d)]
