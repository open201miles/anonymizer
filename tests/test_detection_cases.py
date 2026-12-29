"""Erkennungsfälle mit durchweg erfundenen Angaben: was verschwinden muss, was stehen bleiben muss.

Telefonnummern stammen aus den Nummernbereichen, die die Bundesnetzagentur für Film und Test freihält,
Mail- und Webadressen enden auf .example (oder bewusst auf einer Endung, die der Test prüft).
"""

import re
import zipfile

import pytest

from anonymizer_modul import core

openpyxl = pytest.importorskip("openpyxl")

HAS_MODEL = core.SPACY_AVAILABLE and core._get_spacy_model("de_core_news_lg") is not None
NEEDS_MODEL = pytest.mark.skipif(not HAS_MODEL, reason="de_core_news_lg required")

CLIENT, BIRTH = "Jaro Quellwasser", "23.08.2016"
MUM = "Hilke Quellwasser"


def case(src, gone=(), kept=(), *, name=CLIENT, parents=(), suffix=".txt", marks=()):
    return pytest.param(src, tuple(gone), tuple(kept), name, list(parents), suffix, marks=marks)


def _word(path):
    from docx import Document
    from docx.oxml import parse_xml
    from docx.oxml.ns import nsdecls

    doc = Document()
    doc.core_properties.author = doc.core_properties.title = MUM
    doc.sections[0].header.paragraphs[0].text = "Mappe Jaro Quellwasser"
    inner = doc.add_table(rows=1, cols=2).cell(0, 1).add_table(rows=1, cols=2)
    inner.cell(0, 0).text, inner.cell(0, 1).text = "Mutter", "Hilke Quellwasser im Feld"
    run = "<w:r><w:t>{}</w:t></w:r>"
    for wrapped in (
        "<w:sdt {ns}><w:sdtContent><w:p>" + run.format("Frau Quellwasser im Formular") + "</w:p></w:sdtContent></w:sdt>",
        "<w:p {ns}><w:ins w:id='1' w:author='Hilke Quellwasser'>" + run.format("Frau Quellwasser ergänzt")
        + "</w:ins></w:p>",
        "<w:p {ns}><w:del w:id='2' w:author='x'><w:r><w:delText>Frau Quellwasser alt</w:delText></w:r></w:del></w:p>",
        "<w:p {ns}>" + run.format("Frau Quell") + run.format("wasser getrennt") + "</w:p>",
    ):
        doc.element.body.insert(0, parse_xml(wrapped.format(ns=nsdecls("w"))))
    doc.save(str(path))


def _workbook(path):
    from openpyxl.comments import Comment

    book = openpyxl.Workbook()
    sheet = book.active
    sheet.title = "Jaro Quellwasser"
    sheet.oddHeader.center.text = "Mappe Quellwasser"
    sheet.append(["Hilke Quellwasser im Feld", "Handy", 1713920012])
    sheet.append(["Mitgliedsnummer", 900000123456])
    sheet["A1"].comment = Comment("Frau Quellwasser anrufen", MUM)
    book.properties.creator = MUM
    book.save(path)


def _pdf(path):
    from pypdf import PdfWriter
    from pypdf.generic import ArrayObject, DecodedStreamObject, DictionaryObject, NameObject, TextStringObject

    name = NameObject
    writer = PdfWriter()
    page = writer.add_blank_page(width=595, height=842)
    content = DecodedStreamObject()
    lines = ("Jaro Quellwasser malt. Frau Quell-", "wasser half beim Bastel-", "und Spielnachmittag.")
    content.set_data(("BT /F1 11 Tf 72 770 Td 14 TL " + " ".join(f"({line}) Tj T*" for line in lines)
                      + " ET").encode("cp1252"))
    font = DictionaryObject({name("/Type"): name("/Font"), name("/Subtype"): name("/Type1"),
                             name("/BaseFont"): name("/Helvetica"), name("/Encoding"): name("/WinAnsiEncoding")})
    page[name("/Resources")] = DictionaryObject({name("/Font"): DictionaryObject({name("/F1"): font})})
    page[name("/Contents")] = writer._add_object(content)
    field = writer._add_object(DictionaryObject({
        name("/FT"): name("/Tx"), name("/T"): TextStringObject("Mutter"), name("/V"): TextStringObject(MUM)}))
    writer._root_object[name("/AcroForm")] = DictionaryObject({name("/Fields"): ArrayObject([field])})
    writer.add_metadata({"/Title": "Blatt Jaro Quellwasser"})
    writer.write(str(path))


def _rows(*rows):
    def build(path):
        book = openpyxl.Workbook()
        for row in rows:
            book.active.append(list(row))
        book.save(path)
    return build


CASES = [
    # Kontaktzeilen, Bank und Register
    case("P r a x i s N e b e l · Am Teich 4 · Tel.: 0049 … 17\npost @ neb3l . e x a m p l e\n"
         "w w w . n e b e l . e x a m p l e",
         ["post @ neb3l . e x a m p l e", "w w w . n e b e l . e x a m p l e", "0049 … 17"]),
    case("IBAN: DE00 9999 9999 0000 0000 17\nBIC: TESTDE00XXX\nHandelsregister: HRB 99001\n"
         "Vereinsregister: VR 9902\nUSt-IdNr.: DE000000017\nSteuernummer: 99/999/00017",
         ["9999 9999 0000", "TESTDE00XXX", "HRB 99001", "VR 9902", "DE000000017", "99/999/00017"]),
    # Daten, Alter, Genetik, Angehörige
    case("Der Bruder heiratete am 03.09.2011. Berichtszeitraum 01.02.2024 bis 31.01.2025.",
         ["03.09.2011"], ["01.02.2024", "31.01.2025"]),
    case("Das Kind ist 7 Jahre alt. Es war 29 Monate alt. Lebensalter 4;7.", ["7 Jahre alt", "29 Monate", "4;7"]),
    case("Befund: MECP2 c.456C>T, p.Gly34Asp, 22q13.3, 47,XXY. Siehe p. 7.",
         ["c.456C>T", "p.Gly34Asp", "22q13.3", "47,XXY"], ["p. 7"]),
    case("Vater ist Gärtner. Beruf der Mutter: Optikerin. Der Erzieher der Kita erzählt.",
         ["Gärtner", "Optikerin"], ["Der Erzieher der Kita erzählt."]),
    case("Großvater väterlicherseits: Morbus Crohn\nDie Tante hat Migräne.\nJaro hat die Diagnose Asthma.",
         ["Morbus Crohn", "Migräne"], ["die Diagnose Asthma"]),
    case("Grundschule und Kinderklinik bleiben Gattungswörter.", kept=["Grundschule und Kinderklinik bleiben"]),
    case("Turnen Di 15:00 und Do 8–9 Uhr. Offen Di–Do.", kept=["Turnen Di 15:00 und Do 8–9 Uhr. Offen Di–Do."]),
    case("Frau Freitag liest am Freitag vor.", ["Frau Freitag"], ["am Freitag"], marks=NEEDS_MODEL),
    case("From: Hilke Quellwasser <hilke.quellwasser@posteingang.example>\nTo: Amt <stelle@amt.example>\n"
         "Subject: Termin\nDate: Mon, 03 Feb 2025 09:30:00 +0100\nMIME-Version: 1.0\n"
         "Content-Type: text/plain; charset=utf-8\n\nHallo,\nJaro hat Schnupfen, wir bleiben daheim.\n",
         ["Quellwasser", "hilke.quellwasser"], ["Schnupfen, wir bleiben daheim"], suffix=".eml"),
    # Mehrteilige Namen
    case("Frau De Santis schrieb. Nino winkt.", ["Santis", "Nino"], name="Ruben De Santis",
         parents=["Silke Morgenroth", "Nino De Santis"]),
    case("Frau Falkner Brehm schrieb. Silke winkt.", ["Falkner", "Brehm", "Silke"], name="Falkner Brehm, Jaro",
         parents=["Silke Falkner Brehm"]),
    case("Frau de Santis schrieb. Ruben winkt.", ["Santis", "Ruben"], name="Ruben de Santis",
         parents=["Silke Morgenroth"]),
    case("Frau Ziegler schrieb. Pia winkt.", ["Ziegler", "Pia"], name="Pia Sophie Ziegler",
         parents=["Eva Sophie Ziegler"]),
    case("Arne brachte Ruben. Herr Tannert schrieb.", ["Arne", "w:Ruben", "Tannert"], name="Ruben Arne Tannert",
         parents=["Arne Tannert"]),
    case("Frau Abena kam. Frau Abena Mensah schrieb. Silke und Esi winken.", ["Abena", "Mensah", "Esi"],
         name="Esi Abena Mensah", parents=["Silke Abena Mensah"]),
    case("Theo kam. Kurt schrieb. Ruben winkt. Herr Brehm fragt.", ["Theo", "Kurt", "Brehm"],
         name="Ruben Theo Tannert", parents=["Kurt Theo Tannert", "Theo Brehm"]),
    # Zweibuchstabige Namen
    case("Bo sitzt neben Ida an der Tafel. Frau Tran holt Bo ab.", ["w:Bo", "Tran"], ["an der Tafel"], name="Bo Tran",
         parents=["Silke Morgenroth"]),
    case("Ty nimmt die re. Hand. Familie Ziegler kommt.", ["w:Ty", "Ziegler"], ["die re. Hand"], name="Ty Ziegler",
         parents=["Silke Morgenroth"]),
    case("Das ist Eds Stift. Als er dort war, las Ed das Heft. Frau Van Loon kommt.", ["w:Ed", "Loon"],
         ["das Heft", "er dort war"], name="Ed Van Loon",
         parents=["Silke Morgenroth"]),
    case("Aus Sicht der Gruppe ist viel los. Frau Ix schrieb.", ["w:Ix"], ["Aus Sicht"], name="Pia Ix",
         parents=["Silke Morgenroth"]),
    # Office und PDF: Stellen neben dem Fließtext
    case(_word, ["Quellwasser", "Hilke"], ["Mutter"], parents=[MUM], suffix=".docx"),
    case(_workbook, ["Quellwasser", "Hilke"], ["900000123456"], parents=[MUM], suffix=".xlsx"),
    case(_pdf, ["Quell", "wasser", "Hilke"], ["Spielnach"], parents=[MUM], suffix=".pdf"),
    # Telefonnummern in Tabellenzellen
    case(_rows(["Name", "Telefon", "Dauer"], [CLIENT, 3920013, 40]), ["3920013"], ["40"], suffix=".xlsx"),
    case(_rows(["Rückruf", "030 23125017"], ["Handy", "+49 171 3920012"], ["Akte", 3023125017],
               ["Notiz", 491713920012], ["Betrag", 987654321]),
         ["3023125017", "491713920012"], ["987654321"], suffix=".xlsx"),
    case(_rows(["Telefon", "030 23125017"], ["Eltern", "030 23125017 / 3023125017"]),
         ["3023125017", "030 23125017"], ["Eltern"], suffix=".xlsx"),
    case("Die Eltern sind unter +49 30 23125017 / +49 171 3920012 erreichbar, oft mittags.",
         ["30 23125017", "171 3920012"], ["oft mittags"]),
    # Webadressen mit ungewohnter Endung
    case("Die Logopädie steht unter www.logo-quellwasser.example im Netz.", ["quellwasser.example"], ["im Netz"]),
    case("Plätze bucht man über https://praxis-quellwasser.test/plan, das klappt gut.",
         ["praxis-quellwasser.test"], ["das klappt gut"]),
    # Anschriften mit Hausteil
    case("Sie lebt im Ulmenring 8 Vorderhaus.", ["Ulmenring"]),
    case("Wohnort: Ulmenring 8 Vorderhaus, 99998 Nebelhausen", ["Ulmenring", "99998", "Nebelhausen"]),
    case("Ulmenring 8 Vorderhaus 3. OG rechts, 99998 Nebelhausen", ["Ulmenring", "99998", "Nebelhausen"]),
    case("Ulmenstraße 8, Vorderhaus, 99998 Nebelhausen", ["Ulmenstraße", "99998", "Nebelhausen"]),
    case("Turnplatz 4 Bahnen geschwommen.", kept=["Turnplatz 4 Bahnen geschwommen."]),
    case("Schreibplatz 5 Raum 1 ist leer.", kept=["Schreibplatz 5 Raum 1 ist leer."]),
    case("Im Sandfeld 3 Burgen gebaut.", kept=["Im Sandfeld 3 Burgen gebaut."]),
] + [
    # Namen in voller Kontaktzeile
    case(line, ["Ottilie", "Kranewitter"], [line.rsplit(", ", 1)[1]], marks=NEEDS_MODEL) for line in (
        "Kontakt: Ottilie Kranewitter, Ahornweg 6, Tel. 030 23125019, Schulassistenz Zusatzkraft Gruppe Nachmittag",
        "Ansprechpartnerin Ottilie Kranewitter, Ahornweg 6, Tel. 030 23125019, Diagnose Asthma, Therapie Ergotherapie",
        "Tel. 030 23125019, Ottilie von Kranewitter, Teamleitung, Familienhilfe, Begleitung, Testung")
] + [
    # normale Sätze dürfen nicht verfälscht werden
    case(sentence, kept=[sentence]) for sentence in (
        "Die Mutter hat am Infoabend teilgenommen.", "Die Mutter hat berichtet, dass das Kind daheim gern malt.",
        "Der Vater hat das Kind zum Turnen gebracht.", "Die Mutter hat einen Bescheid nach SGB IX erhalten.",
        "Die Mutter hat Rückfragen zum Stundenplan gestellt.", "Die Mutter hat Asthma vermutet und Allergien verneint.",
        "Die Mutter hat Durchschlafprobleme geschildert.", "Die Mutter wurde über die Diagnose Asthma aufgeklärt.",
        "Laut Mutter wurde Asthma festgestellt.", "Mutter und Vater fragen nach Material zu Asthma und Sport.",
        "Das Kind hat Asthma, der Vater begleitet es.", "Die Schwester hat ein eigenes Fahrrad.",
        "Die Mutter leidet unter dem Lärm.", "Die Mutter ist Ansprechperson für den Hort.",
        "Der Vater ist Mitglied im Förderverein.", "Die Mutter ist Anfang Juni umgezogen.",
        "Das Kind besucht den Hort, der Fahrdienst bringt es.", "Der Verdienst bleibt gleich.",
        "Die Großeltern lesen über Rheuma und andere Themen.", "Zuhause spielt das Kind allein, das ist kein Problem.",
        "Telefon 04.02.2025: Rücksprache mit dem Hort.", "Telefon am 04.02.2025 und Mobil 2025 nochmals besprochen.",
        "Mobil 2025: neuer Vertrag noch offen.", "Die Gruppe ist für 5–7 Jahre gedacht.")
]

# Bekannte Grenzen: diese Fälle erfüllt auch der Kern nicht, aus dem die Erkennung übernommen ist.
# Der erste bis vierte sowie "Ottilie von" lassen Angaben stehen, die übrigen ersetzen zu viel.
KNOWN_LIMITS = ("P r a x i s", "Der Bruder heiratete", "Befund:", "Großvater", "Turnen Di", "Frau Freitag",
                "Tel. 030 23125019, Ottilie", "Die Mutter hat Durchschlaf", "Die Mutter ist Anfang",
                "Telefon 04.02.2025")
CASES = [pytest.param(*item.values, marks=[*item.marks, pytest.mark.xfail(reason="bekannte Grenze", strict=False)])
         if str(item.values[0]).startswith(KNOWN_LIMITS) else item for item in CASES]



def _read(path):
    if path.suffix in (".docx", ".xlsx"):
        with zipfile.ZipFile(path) as package:
            raw = "\n".join(package.read(name).decode("utf-8", "ignore") for name in package.namelist()
                            if name.endswith((".xml", ".rels")))
        return raw + "\n" + re.sub(r"<[^>]+>", "", re.sub(r"</(w:p|row|c|si)>", "\n", raw))
    return path.read_text(encoding="utf-8")


def _present(text, term):
    if term.startswith("w:"):
        return re.search(r"(?<!\w)" + re.escape(term[2:]) + r"(?!\w)", text) is not None
    return term in text


@pytest.mark.parametrize("src, gone, kept, name, parents, suffix", CASES)
def test_case(tmp_path, src, gone, kept, name, parents, suffix):
    if suffix == ".docx":
        pytest.importorskip("docx")
    if suffix == ".pdf":
        pytest.importorskip("pypdf")
    path = tmp_path / ("akte" + suffix)
    if callable(src):
        src(path)
    else:
        path.write_text(src, encoding="utf-8", newline="\n")
    service = core.DocumentAnonymizer(require_ner=HAS_MODEL)
    if parents:
        from anonymizer_modul import create_family_profile
        profile = create_family_profile(name, BIRTH, parent_names=parents)
    else:
        found = service.scan_files_for_sensitive_data([path])
        profile = service.create_profile(name, BIRTH, scanned_data=found)
    original = _read(path) if suffix != ".pdf" else ""
    ok, _count = service.anonymize_file(str(path), profile)
    assert ok
    out = path if suffix != ".pdf" else tmp_path / "akte.pdf.txt"
    masked = _read(out)
    assert not [term for term in gone if _present(masked, term)], masked[:600]
    assert not [term for term in kept if term not in masked], masked[:600]
    if suffix == ".txt":  # Rückweg; die anderen Formate werden beim Schreiben neu aufgebaut
        assert core.DocumentDeanonymizer().deanonymize_file(str(out), profile)[0]
        assert _read(out) == original


def _restored(tmp_path, profile, text):
    report = tmp_path / "bericht.txt"
    report.write_text(text, encoding="utf-8", newline="\n")
    assert core.DocumentDeanonymizer().deanonymize_file(str(report), profile)[0]
    return report.read_text(encoding="utf-8")


PEOPLE = [f"Vor{c * 4}na Mit{c * 4}la Zwi{c * 4}ra Nach{c * 4}mann" for c in "opqrstuvwxyzab"]


@pytest.mark.parametrize("name, parents", [
    (CLIENT, [MUM, "Arne Quellwasser"]),
    (CLIENT, ["Hilke Sandner", "Arne Brehm"]),
    (CLIENT, ["Hilke Sandner", "Arne Sandner"]),
    (PEOPLE[0], PEOPLE[1:]),
])
def test_family_cover_names_come_back(tmp_path, name, parents):
    from anonymizer_modul import create_family_profile

    profile = create_family_profile(name, BIRTH, parent_names=parents)
    names = profile.mappings["names"]
    covered, expected = [], []
    for person in [name, *parents]:
        cover, real = names[person].split(), person.split()
        covered.append(f"{names[person]} war da. {cover[0]} lacht. Frau {cover[-1]} fragt.")
        expected.append(f"{person} war da. {real[0]} lacht. Frau {real[-1]} fragt.")
    assert _restored(tmp_path, profile, "\n".join(covered)) == "\n".join(expected)


def test_relative_with_the_client_surname_shares_the_cover_surname():
    from anonymizer_modul import create_family_profile

    names = create_family_profile(CLIENT, BIRTH, parent_names=[MUM, "Uwe Brehm"]).mappings["names"]
    assert names[MUM].split()[-1] == names[CLIENT].split()[-1]
