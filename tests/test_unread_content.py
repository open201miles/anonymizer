"""Nichts Ungelesenes darf als Erfolg durchgehen, und kein unsicherer Name darf still verschwinden."""

import types
import zipfile
from email.message import EmailMessage
from pathlib import Path

import pytest

from anonymizer_modul import core

NAME = "Quirin Zwetschgenbaum"
PHRASE = "nur-fuer-den-test-2024"


def service():
    return core.DocumentAnonymizer(require_ner=False)


def profile():
    return core.AnonymProfile("K_TEST", "Adalwin Tarnau", "01.01.2015",
                              mappings={"names": {NAME: "Adalwin Tarnau", "Zwetschgenbaum": "Tarnau",
                                                  "Jürgen": "Balduin"}})


def mail():
    message = EmailMessage()
    message["From"] = "stelle@amt.example"
    message["Subject"] = "Termin"
    message.set_content("Guten Tag, der Termin steht.\n")
    return message


def with_text_attachment():
    message = mail()
    message.add_attachment(f"Befund zu {NAME}".encode(), maintype="text", subtype="plain", filename="a.txt")
    return message


def with_attached_mail():
    message, inner = mail(), mail()
    inner.replace_header("Subject", NAME)
    message.add_attachment(inner)
    return message


def with_inline_image():
    message = mail()
    message.add_related(b"\x89PNG", maintype="image", subtype="png", cid="<bild>")
    return message


@pytest.mark.parametrize("build", [with_text_attachment, with_attached_mail, with_inline_image])
def test_mail_with_attachment_is_refused_and_nothing_is_published(tmp_path: Path, build):
    source = tmp_path / "in"
    source.mkdir()
    path = source / "post.eml"
    path.write_bytes(build().as_bytes())
    before = path.read_bytes()

    assert service().anonymize_file(str(path), profile()) == (False, 0)
    assert path.read_bytes() == before

    result = service().anonymize_folder(str(source), profile(), PHRASE, str(tmp_path / "out"))
    assert any("Anhang" in error for error in result.errors), result.errors
    assert not (tmp_path / "out").exists()


def test_unread_headers_and_preamble_do_not_survive(tmp_path: Path):
    message = mail()
    message["X-Akte"] = NAME
    message.add_alternative("<p>Guten Tag</p>", subtype="html")
    message.preamble = NAME
    message.epilogue = NAME
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())

    assert service().anonymize_file(str(path), profile())[0]
    assert "Zwetschgenbaum" not in path.read_text(encoding="utf-8")


def test_name_written_as_html_entities_is_not_published(tmp_path: Path):
    message = mail()
    message.add_alternative("<p>Gru&szlig; an J&uuml;rgen</p>", subtype="html")
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())

    assert not service().anonymize_file(str(path), profile())[0]


def _docx(path: Path, extra: str):
    Document = pytest.importorskip("docx").Document
    document = Document()
    document.add_paragraph("Ein Satz.")
    document.save(str(path))
    with zipfile.ZipFile(path, "a") as package:
        package.writestr(extra, f"<html><body>{NAME}</body></html>")


def test_docx_with_an_unread_part_is_refused(tmp_path: Path):
    path = tmp_path / "a.docx"
    _docx(path, "word/afchunk.html")
    anonymizer = core.DocumentAnonymizer(require_ner=False, allow_unverified_media=True)

    assert not anonymizer.anonymize_file(str(path), profile())[0]
    assert "nicht gelesen" in anonymizer.unreadable_reason(path)


def test_docx_thumbnail_is_removed(tmp_path: Path):
    path = tmp_path / "a.docx"
    _docx(path, "docProps/thumbnail.wmf")

    assert service().anonymize_file(str(path), profile())[0]
    with zipfile.ZipFile(path) as package:
        assert not [name for name in package.namelist() if "thumbnail" in name]
        assert b"thumbnail" not in package.read("_rels/.rels")


def test_pdf_with_an_embedded_file_is_refused(tmp_path: Path):
    PdfWriter = pytest.importorskip("pypdf").PdfWriter
    from test_security_boundaries import minimal_pdf

    plain = tmp_path / "plain.pdf"
    minimal_pdf(plain, "Ein Satz.")
    writer = PdfWriter(clone_from=str(plain))
    writer.add_attachment("anlage.txt", NAME.encode())
    path = tmp_path / "a.pdf"
    writer.write(str(path))

    assert not service().anonymize_file(str(path), profile())[0]
    assert "Anhang" in service().unreadable_reason(path)


def test_msg_with_an_attachment_is_refused(tmp_path: Path, monkeypatch):
    message = types.SimpleNamespace(sender="stelle@amt.example", to="", cc="", subject="Termin", date="",
                                    body="Guten Tag", attachments=[types.SimpleNamespace(longFilename="a.pdf")],
                                    close=lambda: None)
    monkeypatch.setattr(core, "MSG_AVAILABLE", True)
    monkeypatch.setattr(core, "extract_msg", types.SimpleNamespace(openMsg=lambda _path: message), raising=False)
    path = tmp_path / "a.msg"
    path.write_bytes(b"msg")

    assert not service().anonymize_file(str(path), profile())[0]
    assert "Anhang" in service().unreadable_reason(path)


@pytest.mark.parametrize("confirm", [True, False])
def test_every_dropped_name_is_listed_for_review(tmp_path: Path, monkeypatch, confirm):
    monkeypatch.setattr(core, "detect_person_names_ner",
                        lambda *args, **kwargs: ["Ottilie Kranewitter", "Brunhild", "Montag"])
    monkeypatch.setattr(core, "_confirmed_names",
                        lambda names, text: [name for name in names if name != "Brunhild"])
    text = "Ottilie Kranewitter und Brunhild kommen am Montag."
    path = tmp_path / "a.txt"
    path.write_text(text, encoding="utf-8")

    for found in (service().scan_text_for_sensitive_data(text, confirm_names=confirm),
                  service().scan_files_for_sensitive_data([path], confirm_names=confirm)):
        reported = set(found["ner_person_names"]) | set(found["ner_review_only"])
        assert {"Ottilie Kranewitter", "Brunhild", "Montag"} <= reported, found
        assert ("Brunhild" in found["ner_review_only"]) is confirm

    profile_from_scan = service().create_profile(NAME, "01.01.2015",
                                                 scanned_data={"ner_review_only": ["Brunhild"]})
    assert "Brunhild" not in profile_from_scan.mappings["names"]
    assert "Brunhild" not in profile_from_scan.identity_terms
