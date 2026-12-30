"""Nichts Ungelesenes darf als Erfolg durchgehen, und kein unsicherer Name darf still verschwinden."""

import types
import zipfile
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path
from types import SimpleNamespace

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


@pytest.mark.parametrize("build", [with_text_attachment, with_attached_mail])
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


@pytest.mark.parametrize("suffix, content", [
    (".eml", '<img alt="J&uuml;rgen" src="x.png"><p>Gruss</p>'),
    (".eml", '<p>Gruss</p><!-- J&#252;rgen -->'),
    (".eml", '<a href="https://amt.example/?n=Quirin%20Zwetschgenbaum">Akte</a>'),
    (".md", "[Akte](https://amt.example/J%C3%BCrgen)"),
])
def test_encoded_name_in_a_reference_fails_closed(tmp_path: Path, suffix, content):
    path = tmp_path / f"post{suffix}"
    if suffix == ".eml":
        message = mail()
        message.add_alternative(content, subtype="html")
        path.write_bytes(message.as_bytes())
    else:
        path.write_text(content, encoding="utf-8")

    assert not service().anonymize_file(str(path), profile())[0]


@pytest.mark.parametrize("suffix", [".docx", ".xlsx"])
def test_encoded_name_in_a_hyperlink_target_fails_closed(tmp_path: Path, suffix):
    path = tmp_path / f"a{suffix}"
    target = "https://amt.example/?n=Quirin%20Zwetschgenbaum"
    if suffix == ".docx":
        document = pytest.importorskip("docx").Document()
        document.add_paragraph("Akte").part.relate_to(target, "http://schemas.example/hyperlink", is_external=True)
        document.save(str(path))
    else:
        workbook = pytest.importorskip("openpyxl").Workbook()
        workbook.active["A1"] = "Akte"
        workbook.active["A1"].hyperlink = target
        workbook.save(str(path))

    assert not service().anonymize_file(str(path), profile())[0]


@pytest.mark.parametrize("suffix", [".eml", ".md", ".xlsx"])
def test_plus_encoded_full_name_in_a_link_fails_closed(tmp_path: Path, suffix):
    """Of further persons only the full name is known, so the surname alone is not replaced."""
    third = core.AnonymProfile("K_TEST", "Adalwin Tarnau", "01.01.2015",
                               mappings={"names": {"Ottilie Kranewitter": "Balduin Tarnheim"}})
    target = "https://amt.example/?n=Ottilie+Kranewitter&tel=1%2B1"
    path = tmp_path / f"a{suffix}"
    if suffix == ".eml":
        message = mail()
        message.add_alternative(f'<a href="{target}">Akte</a>', subtype="html")
        path.write_bytes(message.as_bytes())
    elif suffix == ".md":
        path.write_text(f"[Akte]({target})", encoding="utf-8")
    else:
        workbook = pytest.importorskip("openpyxl").Workbook()
        workbook.active["A1"] = "Akte"
        workbook.active["A1"].hyperlink = target
        workbook.save(str(path))

    assert not service().anonymize_file(str(path), third)[0]


def test_harmless_plus_and_percent_signs_still_pass(tmp_path: Path):
    path = tmp_path / "a.md"
    path.write_text("C++ 1+1, 50% &amp; [Akte](https://amt.example/?q=a+b%20c)", encoding="utf-8")

    assert service().anonymize_file(str(path), profile())[0]


def test_plain_name_in_an_xlsx_hyperlink_is_replaced(tmp_path: Path):
    workbook = pytest.importorskip("openpyxl").Workbook()
    workbook.active["A1"] = "Akte"
    workbook.active["A1"].hyperlink = "https://amt.example/7/Zwetschgenbaum"
    path = tmp_path / "a.xlsx"
    workbook.save(str(path))

    assert service().anonymize_file(str(path), profile())[0]
    with zipfile.ZipFile(path) as package:
        assert not [n for n in package.namelist() if b"Zwetschgenbaum" in package.read(n)]


def test_uncertain_names_are_counted_without_naming_them(tmp_path: Path, monkeypatch, caplog):
    monkeypatch.setattr(core, "detect_person_names_ner", lambda *args, **kwargs: ["Brunhild"])
    monkeypatch.setattr(core, "_confirmed_names", lambda names, text: [])
    monkeypatch.setenv("ANONYMIZER_HOME", str(tmp_path / "home"))
    source = tmp_path / "in"
    source.mkdir()
    (source / "a.txt").write_text("Brunhild kommt.", encoding="utf-8")

    result = service().anonymize_folder(str(source), profile(), PHRASE, str(tmp_path / "out"))

    assert not result.errors
    assert result.review_names == {"file-1": 1}
    assert "1 unsichere" in caplog.text and "Brunhild" not in caplog.text


PICTURE = "logo-zwetschgenbaum.png"


def with_signature_logo(disposition="inline"):
    message = mail()
    message.set_content(f"Guten Tag {NAME}.\n[cid:{PICTURE}@kennung]\n")
    message.add_alternative(f'<p>Guten Tag {NAME}.</p><img alt="{NAME} > Logo" src="cid:{PICTURE}@kennung">'
                            f'<div style="background:url(cid:{PICTURE}@kennung)">Gruss</div>', subtype="html")
    html_part = message.get_payload()[-1]
    html_part.add_related(b"\x89PNG", maintype="image", subtype="png", cid=f"<{PICTURE}@kennung>",
                          filename=PICTURE, disposition=disposition)
    return message


@pytest.mark.parametrize("disposition", ["inline", None])
def test_signature_logo_is_removed_and_reported(tmp_path: Path, disposition, caplog):
    message = with_signature_logo(disposition or "inline")
    if disposition is None:  # nur ueber cid eingebunden
        image = [p for p in message.walk() if p.get_content_maintype() == "image"][0]
        del image["Content-Disposition"]
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())
    worker = service()

    assert worker.unreadable_reason(path) == ""
    assert worker.anonymize_file(str(path), profile())[0]

    written = core._BytesParser(policy=core._email_policy.default).parsebytes(path.read_bytes())
    assert not [p for p in written.walk() if p.get_content_maintype() == "image"]
    text = " ".join(p.get_content() for p in written.walk() if p.get_content_maintype() == "text")
    assert "Adalwin Tarnau" in text and "Gruss" in text
    assert "<img" not in text and "Logo" not in text
    assert "zwetschgenbaum" not in (path.read_text(encoding="utf-8") + text).casefold()
    assert "1 eingebettete" in caplog.text and PICTURE not in caplog.text


def test_removed_images_are_counted_per_file_in_a_folder_run(tmp_path: Path):
    source = tmp_path / "in"
    source.mkdir()
    (source / "post.eml").write_bytes(with_signature_logo().as_bytes())

    result = service().anonymize_folder(str(source), profile(), PHRASE, str(tmp_path / "out"))

    assert result.anonymized_files == 1 and result.removed_images == {"file-1": 1}, result.errors


def test_attached_picture_is_still_refused(tmp_path: Path):
    path = tmp_path / "post.eml"
    path.write_bytes(with_signature_logo("attachment").as_bytes())

    assert "Anhang" in service().unreadable_reason(path)
    assert not service().anonymize_file(str(path), profile())[0]


def test_picture_without_disposition_and_reference_is_refused(tmp_path: Path):
    message = mail()
    message.add_attachment(b"\x89PNG", maintype="image", subtype="png")
    del message.get_payload()[-1]["Content-Disposition"]
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())

    assert not service().anonymize_file(str(path), profile())[0]


def test_message_that_is_only_a_picture_is_refused(tmp_path: Path):
    message = EmailMessage()
    message["From"] = "stelle@amt.example"
    message.set_content(b"\x89PNG", maintype="image", subtype="png", disposition="inline")
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())

    assert not service().anonymize_file(str(path), profile())[0]


BODY = "Das Bildungsamt prüft das Bild.\nBericht.png und Anna.png liegen bei, e wie immer.\n"
HTML = "<p>Das Bildungsamt prüft das Bild.</p>{img}<p>Bericht.png, Anna.png, cid:nur-text und [cid:x] bleiben.</p>\n"


@pytest.mark.parametrize("name", ["Bild", "e", "Bericht.png", "Anna.png"])
def test_removing_a_picture_leaves_every_other_character(tmp_path: Path, name: str):
    message = EmailMessage()
    message["From"] = "stelle@amt.example"
    message.set_content(BODY + f"[image: {name}]\n[cid:{name}@amt]\n")
    message.add_alternative(HTML.format(img=f'<img src="cid:{name}@amt" alt="{name}">'), subtype="html")
    message.get_payload()[1].add_related(b"\x89PNG", maintype="image", subtype="png", cid=f"<{name}@amt>",
                                         filename=name, disposition="inline")
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())

    assert core._strip_inline_images(path) == 1
    plain, markup = _texts(path)
    assert plain == BODY + "\n\n"
    assert markup == HTML.format(img="")


def test_data_pictures_are_removed_and_counted(tmp_path: Path):
    style = "<style>body {{ background-image: {url}; color: red }}</style>"
    text = "<p>Hallo, data:image/png steht hier nur als Text.</p>\n"
    message = EmailMessage()
    message["From"] = "stelle@amt.example"
    message.set_content(
        style.format(url="url('data:image/png;base64,AAAA')")
        + '<img src="data:image/png;base64,BBBB" alt="Logo">'
        + '<div style="background:url(data:image/gif;base64,CCCC)">x</div>'
        + '<table background="data:image/png;base64,DDDD"></table>' + text, subtype="html")
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())

    assert core._strip_inline_images(path) == 4
    (markup,) = _texts(path)
    assert not any(data in markup for data in ("AAAA", "BBBB", "CCCC", "DDDD", "Logo"))
    assert markup == (style.format(url="url()") + '<div style="background:url()">x</div>'
                      + '<table background=""></table>' + text)


def _texts(path: Path) -> list:
    message = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    return [part.get_content() for part in message.walk() if part.get_content_maintype() == "text"]


def test_a_name_candidate_never_crosses_a_tag(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(core, "detect_person_names_ner",
                        lambda text, **kwargs: ["Ottilie Kranewitter", "Text.</p", "span>Termin"])
    monkeypatch.setattr(core, "_confirmed_names", lambda names, text: names)
    message = mail()
    message.add_alternative("<p>Ottilie Kranewitter steht im <span>Text.</p>\n", subtype="html")
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())

    assert service().anonymize_file(str(path), profile())[0]
    markup = _texts(path)[1]
    assert "steht im <span>Text.</p>" in markup and "Kranewitter" not in markup, markup


def test_only_brackets_that_belong_to_a_removed_picture_go(tmp_path: Path):
    keep = "[image: siehe Anlage 3]\n[cid: Aktenzeichen 7]\n"
    message = EmailMessage()
    message["From"] = "stelle@amt.example"
    message.set_content(keep + "[image: logo.png]\n[cid:logo@amt]\n[image: Wappen]\n")
    message.add_alternative('<img src="cid:logo@amt" alt="Wappen">\n', subtype="html")
    message.get_payload()[1].add_related(b"\x89PNG", maintype="image", subtype="png", cid="<logo@amt>",
                                         filename="logo.png", disposition="inline")
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())

    assert core._strip_inline_images(path) == 1
    assert _texts(path)[0] == keep + "\n\n\n"


def test_data_pictures_in_object_and_wrapped_href_are_removed(tmp_path: Path):
    message = EmailMessage()
    message["From"] = "stelle@amt.example"
    message.set_content('<object data="data:image/png;base64,AAAA"></object>'
                        '<a href="\ndata:image/png;base64,BBBB">x</a>\n', subtype="html")
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())

    assert core._strip_inline_images(path) == 2
    (markup,) = _texts(path)
    assert "AAAA" not in markup and "BBBB" not in markup, markup


def test_a_refused_file_has_a_reason_without_the_name(tmp_path: Path):
    profile_ = service().create_profile("Quirin Zwetschgenbaum", "01.01.2015", weitere_namen=["Ida Reich"])
    folder = tmp_path / "in"
    folder.mkdir()
    (folder / "a.txt").write_text("Frau Reich kam. Sie ist reich.\n", encoding="utf-8")
    single = service()

    assert not single.anonymize_file(str(folder / "a.txt"), profile_)[0]
    assert "gewöhnliches Wort" in single.rejection_reason and "reich" not in single.rejection_reason.casefold()

    result = service().anonymize_folder(str(folder), profile_, PHRASE, output_folder=str(tmp_path / "out"))
    assert any("gewöhnliches Wort" in error for error in result.errors), result.errors

def greedy_model(monkeypatch):
    """Namensmodell, das wie das echte ueber Zeilen, Zellen und Spalten hinweg liest."""
    span = re.compile(r"Ottilie Kranewitter(?:\s+(?:Logop\u00e4die|Quirin Moosgruber))?|Ottilie\s+Kranewitter")

    def model(text):
        ents = [SimpleNamespace(label_="PER", text=m.group(0), start_char=m.start(), end_char=m.end())
                for m in span.finditer(text)]
        return SimpleNamespace(ents=ents)

    model.max_length = 10**6
    monkeypatch.setattr(core, "SPACY_AVAILABLE", True)
    monkeypatch.setattr(core, "NER_MODELS", ("fake",))
    monkeypatch.setattr(core, "_get_spacy_model", lambda name: model)
    monkeypatch.setattr(core, "_spacy_model_cache", {})


def one_line_model(monkeypatch, pattern):
    """Namensmodell, das nur trifft, was wirklich so im gelesenen Text steht."""
    span = re.compile(pattern)

    def model(text):
        return SimpleNamespace(ents=[SimpleNamespace(label_="PER", text=m.group(0), start_char=m.start(),
                                                     end_char=m.end()) for m in span.finditer(text)])

    model.max_length = 10**6
    monkeypatch.setattr(core, "SPACY_AVAILABLE", True)
    monkeypatch.setattr(core, "NER_MODELS", ("fake",))
    monkeypatch.setattr(core, "_get_spacy_model", lambda name: model)
    monkeypatch.setattr(core, "_spacy_model_cache", {})


def _mail_with(tmp_path: Path, markup: str):
    """Markup danach und die gelernten Namen; eine zweite Datei der Akte darf das Wort nicht verlieren."""
    message = mail()
    message.add_alternative(markup + "\n", subtype="html")
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())
    anonymizer, person = service(), profile()
    assert anonymizer.anonymize_file(str(path), person)[0]
    second = tmp_path / "zweite.txt"
    second.write_text("Die Logop\u00e4die findet dienstags statt.", encoding="utf-8")
    assert anonymizer.anonymize_file(str(second), person)[0]
    assert second.read_text(encoding="utf-8") == "Die Logop\u00e4die findet dienstags statt."
    return _texts(path)[1], " ".join(person.mappings["names"])


@pytest.mark.parametrize("markup", [
    "<ul><li>{n}</li><li>{w}</li></ul>", "<table><tr><td>{n}</td><td>{w}</td></tr></table>",
    "<p>{n}</p><p>{w}</p>", "<div>{n}</div><div>{w}</div>", "<p>{n}<br>{w}</p>"])
def test_the_word_after_a_name_stays(tmp_path: Path, monkeypatch, markup):
    greedy_model(monkeypatch)
    out, learned = _mail_with(tmp_path, markup.format(n="Ottilie Kranewitter", w="Logop\u00e4die"))
    assert "Kranewitter" not in out and "Logop\u00e4die" in out, out
    assert "Logop" not in learned, learned


def test_a_name_split_by_inline_tags_is_refused_not_leaked(tmp_path: Path, monkeypatch):
    greedy_model(monkeypatch)
    message = mail()
    message.add_alternative("<p><b>Ottilie</b> <i>Kranewitter</i> kam.</p>\n", subtype="html")
    path = tmp_path / "post.eml"
    path.write_bytes(message.as_bytes())
    assert not service().anonymize_file(str(path), profile())[0]


@pytest.mark.parametrize("text", ["Heute war Ottilie\nKranewitter beim Termin.",
                                  "Heute war Ottilie\n   Kranewitter beim Termin.",
                                  "Anwesend: Ottilie\tKranewitter"])
def test_a_wrapped_name_is_found_and_replaced(tmp_path, monkeypatch, text):
    """Das Modell sieht den Namen nur in einer Zeile; im Dokument steht er umbrochen."""
    one_line_model(monkeypatch, r"Ottilie Kranewitter")
    path = tmp_path / "brief.txt"
    path.write_text(text, encoding="utf-8")
    assert service().anonymize_file(str(path), profile())[0]
    out = path.read_text(encoding="utf-8")
    assert "Ottilie" not in out and "Kranewitter" not in out


@pytest.mark.parametrize("guess, text", [
    (r"Ottilie Kranewitter|Kranewitter\s+Logop\u00e4die", "Anwesend: Ottilie Kranewitter\nLogop\u00e4die"),
])
def test_the_flowing_reading_does_not_take_the_next_word(monkeypatch, guess, text):
    one_line_model(monkeypatch, guess)
    found = service().scan_text_for_sensitive_data(text)["ner_person_names"]
    assert "Ottilie Kranewitter" in found and not any("Logop" in name for name in found), found


def test_cells_below_each_other_are_not_a_wrapped_name(monkeypatch):
    one_line_model(monkeypatch, r"Telefon Telefon")
    text = "Telefon\nDauer\nName : Telefon\nTelefon : Dauer"
    found = service().scan_text_for_sensitive_data(text)
    assert not found["ner_person_names"] and not found["ner_review_only"]


@pytest.mark.parametrize("gap", ["</b> <i>", "</td><td>", "\t", "    "])
@pytest.mark.parametrize("guess", [r"Ottilie", r"Ottilie Kranewitter|Ottilie"])
def test_a_surname_split_off_the_first_name_is_listed_for_review(monkeypatch, guess, gap):
    one_line_model(monkeypatch, guess)
    text = f"Ottilie Kranewitter war da. Heute war Ottilie{gap}Kranewitter da."
    found = service().scan_text_for_sensitive_data(text, confirm_names=False)
    assert "Kranewitter" in found["ner_review_only"]


@pytest.mark.parametrize("candidate, learned", [
    ("Ottilie Kranewitter\nLogop\u00e4die", "Ottilie Kranewitter"),
    ("Frau Kranewitter  Ergotherapie", "Frau Kranewitter"),
    ("Ottilie Kranewitter Logop\u00e4die", "Ottilie Kranewitter"),
    ("Kranewitter\nFeinmotorik", "Kranewitter"),
    ("Ottilie Kranewitter\nKiplagat", "Ottilie Kranewitter\nKiplagat"),
    ("Ottilie von\nKranewitter", "Ottilie von\nKranewitter"),
    ("Ottilie Amara  Kranewitter", "Ottilie Amara  Kranewitter"),
    ("Logop\u00e4die", ""),
    # Familiennamen, die zugleich gewoehnliche Woerter sind: zwei Vornamen oder doppeltes Leerzeichen
    ("Ottilie Brunhild Freitag", "Ottilie Brunhild Freitag"),
    ("Frau Anna Maria Gut", "Frau Anna Maria Gut"),
    ("Ottilie  Freitag", "Ottilie  Freitag"),
    ("Ottilie  Ziel", "Ottilie  Ziel"),
])
def test_only_report_words_are_cut_from_a_match(candidate, learned):
    """Ein unbekanntes Wort neben dem Namen bleibt am Treffer: Es koennte selbst ein Name sein."""
    assert core._without_report_words(candidate) == learned


@pytest.mark.parametrize("text, listed", [
    ("Ottilie Kranewitter\nKiplagat", "Kiplagat"),
    ("Ottilie Kranewitter\nFreitag", "Freitag"),
    ("<tr><td>Ottilie Kranewitter</td><td>Amara Kiplagat</td></tr>", "Amara Kiplagat"),
    ("Ottilie Amara\nKranewitter", "Kranewitter"),
])
def test_a_name_left_beside_a_name_is_listed_for_review(monkeypatch, text, listed):
    one_line_model(monkeypatch, r"Ottilie (?:Kranewitter|Amara)")
    assert listed in service().scan_text_for_sensitive_data(text)["ner_review_only"]


@pytest.mark.parametrize("text", [
    "Ottilie Kranewitter\nLogop\u00e4die",
    "Teilnehmer:\nOttilie Kranewitter",
    "Ausgangslage\n\nDas Kind malt gern und baut mit Kl\u00f6tzen.\nElterngespr\u00e4ch",
])
def test_ordinary_surroundings_are_not_listed(monkeypatch, text):
    one_line_model(monkeypatch, r"Ottilie Kranewitter")
    assert not service().scan_text_for_sensitive_data(text)["ner_review_only"]


@pytest.mark.parametrize("surname", ["Schule", "Familie", "Sprache"])
def test_a_common_word_behind_a_first_name_is_still_listed(monkeypatch, surname):
    one_line_model(monkeypatch, r"Amara Kiplagat")
    text = f"Amara Kiplagat\nAnna  {surname}"
    assert surname in service().scan_text_for_sensitive_data(text)["ner_review_only"]


# Bilder in docx/xlsx: geleert statt abgelehnt; Einbettungen bleiben gesperrt, mit Grund.
def _docx_with_logo(tmp_path: Path, extra: str = "") -> Path:
    import io
    import struct
    import zlib

    docx = pytest.importorskip("docx")

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 1, 8, 0, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(b"\0\x10\x20")) + chunk(b"IEND", b""))
    document = docx.Document()
    document.add_paragraph(f"Bericht zu {NAME}.")
    document.add_picture(io.BytesIO(png))
    document.sections[0].header.paragraphs[0].add_run().add_picture(io.BytesIO(png))
    for shape in document.element.body.iter():
        if shape.tag.endswith("}docPr"):
            shape.set("descr", "Logo Praxis Hollerbusch")
            shape.set("title", "Hollerbusch > Kopf")
            for tag in ("a:hlinkClick", "a:hlinkHover"):  # QuickInfo eines Links auf dem Bild
                link = shape.makeelement(docx.oxml.ns.qn(tag), {"tooltip": "Praxis Hollerbusch"})
                shape.append(link)
    path = tmp_path / "bericht.docx"
    document.save(path)
    if extra:
        with zipfile.ZipFile(path, "a") as archive:
            archive.writestr(extra, b"Zwetschgenbaum")
    return path


def _parts(path: Path) -> dict:
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def test_docx_pictures_are_blanked_with_their_descriptions(tmp_path: Path, caplog):
    path = _docx_with_logo(tmp_path)
    logo = [data for name, data in _parts(path).items() if name.startswith("word/media/")]
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile(NAME, "01.02.2016")
    success, _ = anonymizer.anonymize_file(str(path), profile)
    assert success, anonymizer.rejection_reason
    parts = _parts(path)
    assert not any(data in logo for data in parts.values())
    assert not any(b"Zwetschgenbaum" in data or b"Hollerbusch" in data for data in parts.values())
    assert anonymizer._removed_images == 1 and "Bilder wurden entfernt" in caplog.text
    pytest.importorskip("docx").Document(str(path))  # Paket bleibt lesbar

    # Zurücksetzen lässt Bilder stehen
    (tmp_path / "zurueck").mkdir()
    restored = _docx_with_logo(tmp_path / "zurueck")
    assert core.DocumentDeanonymizer().deanonymize_file(str(restored), profile)[0]
    assert any(data in logo for data in _parts(restored).values())


@pytest.mark.parametrize("suffix, blank", [
    ("emf", core._BLANK_EMF), ("wmf", core._BLANK_WMF), ("tif", core._BLANK_TIFF), ("tiff", core._BLANK_TIFF)])
def test_vector_and_tiff_pictures_are_blanked(tmp_path: Path, suffix, blank):
    path = _docx_with_logo(tmp_path)
    parts = _parts(path)
    old = next(name for name in parts if name.startswith("word/media/"))
    new = f"word/media/image7.{suffix}"
    parts[new] = parts.pop(old) + b"Zwetschgenbaum"
    rels = "word/_rels/document.xml.rels"
    parts[rels] = parts[rels].replace(old.removeprefix("word/").encode(), new.removeprefix("word/").encode())
    header = "word/_rels/header1.xml.rels"
    parts[header] = parts[header].replace(old.removeprefix("word/").encode(), new.removeprefix("word/").encode())
    parts["[Content_Types].xml"] = parts["[Content_Types].xml"].replace(
        b"<Default ", f'<Default Extension="{suffix}" ContentType="image/x-{suffix}"/><Default '.encode(), 1)
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in parts.items():
            archive.writestr(name, data)
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile(NAME, "01.02.2016")

    assert anonymizer.anonymize_file(str(path), profile)[0], anonymizer.rejection_reason
    assert _parts(path)[new] == blank


@pytest.mark.parametrize("part, expected", [
    ("word/embeddings/oleObject1.bin", "eingebettete Datei"),
    ("word/media/media1.mp4", "Format"),
    ("word/media/hdphoto1.wdp", "Format"),
])
def test_refused_package_names_its_reason(tmp_path: Path, part, expected):
    path = _docx_with_logo(tmp_path, part)
    before = path.read_bytes()
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile(NAME, "01.02.2016")
    assert not anonymizer.anonymize_file(str(path), profile)[0]
    assert expected in anonymizer.rejection_reason
    assert expected in anonymizer.unreadable_reason(path)
    assert path.read_bytes() == before


@pytest.mark.parametrize("markup", ['<img src="data:image/png;base64,AAAA">', None])
def test_mail_picture_note_for_the_local_path(tmp_path: Path, markup):
    path = tmp_path / "post.eml"
    if markup:
        message = EmailMessage()
        message.set_content(f"<p>Hallo.</p>{markup}", subtype="html")
    else:
        message = with_signature_logo()
    path.write_bytes(message.as_bytes())
    assert core._inline_picture_reason(path) == "eingebettetes Bild"
    plain = EmailMessage()
    plain.set_content("Hallo.")
    path.write_bytes(plain.as_bytes())
    assert core._inline_picture_reason(path) == ""


def test_xlsx_picture_part_does_not_block_and_does_not_survive(tmp_path: Path):
    openpyxl = pytest.importorskip("openpyxl")
    workbook = openpyxl.Workbook()
    workbook.active["A1"] = f"Bericht zu {NAME}."
    path = tmp_path / "liste.xlsx"
    workbook.save(path)
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("xl/media/image1.PNG", b"Zwetschgenbaum-Bild")
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    profile = anonymizer.create_profile(NAME, "01.02.2016")
    assert anonymizer.anonymize_file(str(path), profile)[0], anonymizer.rejection_reason
    assert not any(b"Zwetschgenbaum" in data for data in _parts(path).values())


def test_docx_with_nothing_but_a_picture_is_refused(tmp_path: Path):
    path = _docx_with_logo(tmp_path)
    docx = pytest.importorskip("docx")
    document = docx.Document(str(path))
    document.paragraphs[0].text = ""
    document.save(str(path))
    before = path.read_bytes()
    anonymizer = core.DocumentAnonymizer(require_ner=False)
    assert not anonymizer.anonymize_file(str(path), anonymizer.create_profile(NAME, "01.02.2016"))[0]
    assert "keinen lesbaren Text" in anonymizer.rejection_reason
    assert path.read_bytes() == before
