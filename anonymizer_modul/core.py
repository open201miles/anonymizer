#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Dokumente pseudonymisieren und zurückübersetzen.

Personenbezogene Angaben werden durch gleichbleibende Tarnwerte ersetzt; die Zuordnung liegt
AES-verschlüsselt in einer lokalen Schlüsseldatei. Formate: .docx, .doc, .txt, .md, .pdf (als Text),
.xlsx, .eml, .msg (nur mit separat installiertem extract-msg).

Abhängigkeiten: siehe pyproject.toml (cryptography, defusedxml; Extras docx, excel, pdf, ner).
"""

import base64
import contextlib
import hashlib
import html
import itertools
import io
import json
import logging
import os
import re
import secrets
import shutil
import stat
import struct
import tempfile
import time
import unicodedata
import sys
import zipfile
if os.name == "nt":
    import msvcrt
else:
    import fcntl
from dataclasses import dataclass, field
from functools import lru_cache, reduce
from operator import xor
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple
from urllib.parse import unquote, unquote_plus

from xml.etree.ElementTree import canonicalize as _canonicalize  # nur Vergleich eigener, schon geprüfter Teile
from xml.parsers.expat import ExpatError
from defusedxml import ElementTree
from defusedxml import minidom

# AES-Verschluesselung
try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    import base64
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

# Word-Dokumente
try:
    from docx import Document
    from docx.opc.oxml import serialize_part_xml
    from docx.oxml import parse_xml
    from docx.oxml.ns import qn as docx_qn
    DOCX_AVAILABLE = True
except ImportError:
    DOCX_AVAILABLE = False

# PDF-Text: pypdf
try:
    from pypdf import PdfReader
    PYPDF_AVAILABLE = True
except ImportError:
    PYPDF_AVAILABLE = False

# Excel-Verarbeitung (openpyxl)
try:
    import openpyxl
    EXCEL_AVAILABLE = True
except ImportError:
    EXCEL_AVAILABLE = False

# E-Mail-Dateien: .eml (RFC 822, reines Stdlib-`email`-Modul, immer verfuegbar)
from email import policy as _email_policy
from email.parser import BytesParser as _BytesParser
from email.headerregistry import Address as _Address
from email.errors import HeaderParseError as _HeaderParseError

# Outlook-.msg (binaeres OLE-Format) -- optionale Abhaengigkeit extract-msg
# (GPLv3, nur lokal als Runtime-Dep genutzt, keine Code-Weitergabe). Ohne die
# Bibliothek wird .msg fail-closed behandelt (s. _anonymize_msg / Task #802):
# Extraktion liefert "" => die Kopie wird aus dem Output-Ordner entfernt,
# statt unanonymisiert liegenzubleiben (gleiche Philosophie wie .doc).
try:
    import extract_msg
    MSG_AVAILABLE = True
except ImportError:
    MSG_AVAILABLE = False

# Personennamen-Erkennung (spaCy NER, DE+EN) -- generische Erkennung von
# Personennamen im Fliesstext, unabhaengig von Schreibweise/Sprache/Herkunft.
# Robuster als Regex-Heuristiken, da PERSON von Fachbegriffen/Orten/Institutionen
# unterschieden wird (im Deutschen wird sonst JEDES Substantiv grossgeschrieben).
#
try:
    import spacy
    SPACY_AVAILABLE = True
except Exception as _spacy_import_error:
    SPACY_AVAILABLE = False
    print(f"[WARN] spaCy nicht verfügbar ({_spacy_import_error}) -- NER-Namenserkennung deaktiviert")


# ═══════════════════════════════════════════════════════════════
# Datenklassen
# ═══════════════════════════════════════════════════════════════

logger = logging.getLogger(__name__)


@dataclass
class AnonymProfile:
    """Anonymisierungsprofil fuer einen Klienten."""
    client_id: str                          # z.B. "K_0042"
    tarnname: str                           # z.B. "Felix Bergmann"
    fake_geburtsdatum: str                  # z.B. "22.07.2016" (gleiches Alter)
    mappings: Dict[str, Dict[str, str]] = field(default_factory=dict)
    # mappings = {
    #   "names": {"Max Mustermann": "Felix Bergmann", "Dr. Meyer": "Dr. Lindner"},
    #   "dates": {"15.03.2016": "22.07.2016"},
    #   "addresses": {"Musterstr. 5": "Waldweg 12"},
    #   "phones": {"030 23125005": "030/23125987"}
    # }
    created: str = ""
    version: int = 1
    # Whitelist fuer Amtspersonen/Sachbearbeiter (Task #801): Namen, die
    # NICHT anonymisiert werden duerfen. Wird im Profil mitgefuehrt, damit
    # die Schluessel-Datei (.schluessel.enc) sie ueber Sitzungen hinweg
    # erhaelt und spaetere Anonymisierungen mit demselben Schluessel
    # konsistent bleiben.
    whitelist: List[str] = field(default_factory=list)
    word_names: List[str] = field(default_factory=list)  # wortgleiche Teilnamen, nur als Name ersetzen
    skipped_officials: int = 0  # von der Titel-Ausnahme uebersprungene Eintraege; nur beim Anlegen gesetzt
    identity_terms: List[str] = field(default_factory=list)
    # Für den Rücktausch, je Datei: neuer relativer Pfad -> {"path": alter Pfad, "sheets"/"ids": {neu: alt}}.
    # "" = nicht eindeutig. Enthält Klarnamen, steht deshalb nur im verschlüsselten Schlüssel.
    restore: Dict[str, dict] = field(default_factory=dict)
    # "Ist kein Name" für diese Akte (mark_not_a_name): sortiert nur die Prüfliste.
    not_names: List[str] = field(default_factory=list)
    # Seit dem letzten Speichern kam durch eine Einzeldatei etwas dazu: Schlüssel neu speichern (encrypt_key_file),
    # sonst ist der Rücktausch unvollständig. Wird nicht mitgespeichert.
    key_unsaved: bool = field(default=False, compare=False)

    def validate_reverse_mapping(self) -> None:
        """Check this snapshot without changing it or exposing its values.

        A successful check covers the mapping entries, not arbitrary surrounding
        text, document coverage or the caller's authority to restore a report.
        """
        error = "invalid reverse mapping"
        if not isinstance(self.mappings, dict):
            raise TypeError(error)
        pairs = set()
        for category in self.mappings.values():
            if not isinstance(category, dict):
                raise TypeError(error)
            for original, alias in category.items():
                if not all(isinstance(v, str) and v.strip() for v in (original, alias)):
                    raise ValueError(error)
                pairs.add((original, alias))

        # Collapse only exact duplicate registrations. Check both directions
        # before any dict inversion or category merge could hide a conflict.
        values = {value for pair in pairs for value in pair}
        if not pairs or len(values) != 2 * len(pairs):
            raise ValueError(error)
        # create_profile also registers the first and last names separately.
        # Only allow overlaps whose whole and component substitutions agree
        # exactly in both directions. The bijection above rules out aliases
        # shared by different originals, even across categories.
        components = {}
        names = self.mappings.get("names", {})
        for original, alias in names.items():
            if re.fullmatch(r"\w+ \w+", original) and re.fullmatch(r"\w+ \w+", alias):
                parts = original.split()
                if [names.get(part) for part in parts] == alias.split():
                    components[original] = parts
                    components[alias] = alias.split()

        for value in values:
            pattern = _mapping_pattern(value)
            if not pattern.fullmatch(value):
                raise ValueError(error)
            if any(
                pattern.search(other) for other in values
                if other != value and value not in components.get(other, ())
            ):
                raise ValueError(error)


def _mapping_pattern(old: str) -> re.Pattern[str]:
    # RFC email domains are case-insensitive and real documents commonly vary
    # the local-part casing as well. Keep name replacement conservative, but
    # make discovered email mappings cover every spelling variant.
    flags = re.IGNORECASE if EMAIL_PATTERN.fullmatch(old) else 0
    return re.compile(r'\b' + re.escape(old) + r'\b', flags)


@dataclass
class ReviewEntry:
    """Eine Stelle, die jemand ansehen muss. Enthält Klarnamen: nie speichern oder protokollieren."""
    word: str = field(repr=False)
    context: str = field(repr=False)  # je etwa 30 Zeichen links und rechts
    location: str  # "Absatz 3", "Seite 2", "Blatt X, Zelle B4", "Dateiname" ...
    reason: str
    count: int = 1
    likely: bool = True  # erste Stufe "wahrscheinlich Name", sonst "vermutlich Wort"


@dataclass
class AnonymResult:
    """Ergebnis einer Anonymisierung."""
    processed_files: int = 0
    anonymized_files: int = 0
    skipped_files: int = 0
    errors: List[str] = field(default_factory=list)
    replacements_total: int = 0
    review_names: Dict[str, int] = field(default_factory=dict)  # je Datei nur die Anzahl unsicherer Namen
    # je Datei die Stellen zum Nachsehen (Klarnamen, deshalb nicht in repr)
    review_list: Dict[str, List[ReviewEntry]] = field(default_factory=dict, repr=False)
    sources: Dict[str, str] = field(default_factory=dict, repr=False)  # "file-N" -> Quellpfad, für die Anzeige
    unrestored: Dict[str, int] = field(default_factory=dict)  # Rücktausch: Blattnamen/Textmarken/Namen nicht gefunden
    removed_images: Dict[str, int] = field(default_factory=dict)  # je Datei: entfernte eingebettete Bilder


@dataclass
class ProgressInfo:
    """Fortschrittsinfo fuer GUI."""
    total_files: int = 0
    processed_files: int = 0
    current_file: str = ""
    status: str = "idle"  # idle, scanning, anonymizing, done, error

    @property
    def percent(self) -> float:
        if self.total_files == 0:
            return 0.0
        return (self.processed_files / self.total_files) * 100.0


# ═══════════════════════════════════════════════════════════════
# Tarnnamen-Generator
# ═══════════════════════════════════════════════════════════════

# Getrennt nach Geschlecht fuer konsistente Pronomen
TARN_VORNAMEN_M = [
    "Adalwin", "Balduin", "Dankwart", "Eginhard", "Friedmund", "Giselher", "Hartwin", "Isfried",
    "Kunibert", "Leberecht", "Notker", "Ortwin", "Radulf", "Siegbert", "Volkwin", "Wunibald"
]

TARN_VORNAMEN_W = [
    "Adelgund", "Balduina", "Dietlind", "Edelgard", "Friedegund", "Hadwig", "Irmtrud", "Kunigunde",
    "Luitgard", "Mechthild", "Notburga", "Ortrud", "Richmut", "Sieglind", "Walburga", "Wiltrud"
]

# Kombinierte Liste fuer Rueckwaertskompatibilitaet
TARN_VORNAMEN = TARN_VORNAMEN_M + TARN_VORNAMEN_W

# Haeufige deutsche Vornamen fuer Gender-Erkennung
DEUTSCHE_VORNAMEN_M = {
    "max", "paul", "leon", "jonas", "felix", "lukas", "elias", "ben", "noah",
    "tim", "david", "jan", "finn", "niklas", "moritz", "julian", "erik", "tom", "luca",
    "michael", "thomas", "peter", "hans", "klaus", "christian", "andreas", "stefan",
    "markus", "daniel", "tobias", "sebastian", "florian", "matthias", "alexander",
    "johannes", "philipp", "simon", "marco", "oliver", "martin", "frank", "wolfgang",
    "karl", "josef", "heinrich", "werner", "günter", "jürgen", "horst", "dieter",
    "harald", "helmut", "manfred", "bernhard", "gerhard", "rainer", "rolf", "walter",
    # Zusätzliche Namen für bessere Erkennung
    "kevin", "justin", "jason", "brandon", "tyler", "ryan", "kyle",
    "pascal", "dennis", "sven", "lars", "nils", "björn", "jens", "uwe", "kai"
}

DEUTSCHE_VORNAMEN_W = {
    "marie", "sophie", "emma", "lena", "hannah", "mia", "clara", "lina", "lea", "anna",
    "laura", "sarah", "julia", "lisa", "emily", "nina", "amelie", "leonie", "johanna",
    "maria", "sabine", "petra", "susanne", "monika", "karin", "ursula", "renate",
    "brigitte", "helga", "ingrid", "gisela", "erika", "christa", "hildegard", "gertrud",
    "elisabeth", "christine", "andrea", "claudia", "martina", "nicole", "katrin",
    "birgit", "silke", "heike", "anja", "melanie", "stefanie", "sandra", "jennifer"
}

TARN_NACHNAMEN = [
    "Tarnau", "Tarnbeck", "Tarnberger", "Tarndorf", "Tarnegger", "Tarnfeldt",
    "Tarngruber", "Tarnhofer", "Tarnkamp", "Tarnleitner", "Tarnmoser", "Tarnreuter",
    "Tarnrieder", "Tarnsen", "Tarnstedt", "Tarntaler", "Tarnwalder", "Tarnwieser",
    "Tarnbichler", "Tarnbrunner", "Tarndahlke", "Tarndinger", "Tarneckart",
    "Tarnehmke", "Tarnfahrner", "Tarnfink", "Tarnforster", "Tarngasser",
    "Tarnglaser", "Tarngrabner", "Tarnhagen", "Tarnhainer", "Tarnheimer", "Tarnhellwig",
    "Tarnhilbert", "Tarnhorner", "Tarnjansen", "Tarnkessler", "Tarnkirchner", "Tarnkofler",
    "Tarnkreuter", "Tarnlechner", "Tarnlindner", "Tarnmarkert", "Tarnmeissner", "Tarnnagel",
    "Tarnobermann", "Tarnpichler", "Tarnrainer", "Tarnreisinger", "Tarnritter", "Tarnsander",
    "Tarnschuster", "Tarnseidel", "Tarnsteiner", "Tarnulmer", "Tarnvollmer",
    "Tarnwagner", "Tarnweidner", "Tarnwimmer", "Tarnzeller"
]

# Tarnadressen sind bewusst KEINE echten Orte (PB-15, Zweitpruefung O2): Frueher standen hier
# Orte aus einer Gegend: Wohnte jemand genau dort, blieb sein Wohnort mit einer Chance von 1 zu 6 stehen.
# PLZ 00xxx gibt es in Deutschland nicht, "Tarn..." ist als Pseudonym erkennbar.
TARN_STRASSEN = [
    "Tarnweg", "Tarnallee", "Tarnstraße", "Tarnring", "Tarnpfad", "Tarngasse",
]

TARN_STAEDTE = [f"{101 + i:05d} Tarnort {chr(65 + i)}" for i in range(12)]

_MONATE = ("Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August",
           "September", "Oktober", "November", "Dezember")
# Schreibweisen eines Datums (d, m, y als int); gleiche Formatfunktion fuer echt und Tarn,
# damit die Rueckuebersetzung die Schreibweise erhaelt.
_DATE_FORMATS = (
    lambda d, m, y: f"{d:02d}.{m:02d}.{y}",
    lambda d, m, y: f"{d}.{m}.{y}",
    lambda d, m, y: f"{d}.{m:02d}.{y}",
    lambda d, m, y: f"{d:02d}.{m}.{y}",
    lambda d, m, y: f"{d:02d}.{m:02d}.{y % 100:02d}",
    lambda d, m, y: f"{d}.{m}.{y % 100:02d}",
    lambda d, m, y: f"{d}. {_MONATE[m - 1]} {y}",
    lambda d, m, y: f"{d:02d}. {_MONATE[m - 1]} {y}",
    lambda d, m, y: f"{d}.{_MONATE[m - 1]} {y}",
    lambda d, m, y: f"{d}. {_MONATE[m - 1].replace('ä', 'ae')} {y}",
    lambda d, m, y: f"{y}-{m:02d}-{d:02d}",
)


# Kurzformen je Monat (Mai hat keine); Stil der echten Form bestimmt die Tarn-Schreibweise.
_MONAT_KURZ = (("Jan",), ("Feb",), ("Mär", "Mrz", "Mar"), ("Apr",), (), ("Jun",), ("Jul",), ("Aug",),
               ("Sep", "Sept"), ("Okt",), ("Nov",), ("Dez",))
# Englische Monatsnamen (R7-F6: "July 3, 2014" in englischen Befunden)
_MONTHS_EN = ("January", "February", "March", "April", "May", "June", "July", "August", "September",
              "October", "November", "December")


def _month_forms(m: int) -> List[Tuple[str, str]]:
    """(Stil, Schreibweise) eines Monatsnamens: voll, mit ae, Kuerzel mit und ohne Punkt, englisch, auch klein
    ("14 mai 2017"; zwischen Ziffern ist das unbedenklich, anders als bei Namen)."""
    full = _MONATE[m - 1]
    forms = [("full", full)] + ([("full_ae", full.replace("ä", "ae"))] if "ä" in full else [])
    for short in _MONAT_KURZ[m - 1]:
        forms += [("short_dot", short + "."), ("short", short)]
    en = _MONTHS_EN[m - 1]
    forms += [("en", en), ("en_short_dot", en[:3] + "."), ("en_short", en[:3])]
    return forms + [(style, name.lower()) for style, name in forms]


def _month_in_style(m: int, style: str) -> str:
    full = _MONATE[m - 1]
    short = _MONAT_KURZ[m - 1][0] if _MONAT_KURZ[m - 1] else full
    en = _MONTHS_EN[m - 1]
    return {"full": full, "full_ae": full.replace("ä", "ae"), "short": short,
            "short_dot": short + "." if _MONAT_KURZ[m - 1] else full,
            "en": en, "en_short": en[:3], "en_short_dot": en[:3] + "."}[style]


_MONTH_BY_NAME = {name.rstrip(".").casefold(): m for m in range(1, 13) for _, name in _month_forms(m)}
_MONTH_BY_NAME.update({"marz": 3, "maerz": 3})
_WEEKDAYS_DE = ("montag", "dienstag", "mittwoch", "donnerstag", "freitag", "samstag", "sonntag")
_WEEKDAYS_EN = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_CALENDAR_WORDS = frozenset(
    {*_MONTH_BY_NAME, *_WEEKDAYS_DE, *_WEEKDAYS_EN, "sonnabend", "tues", "thur", "thurs"}
    | {day[:2] for day in _WEEKDAYS_DE} | {day[:3] for day in _WEEKDAYS_EN}
)
_CALENDAR_FIRST_NAMES = frozenset({"jan", "april", "may", "mai", "june", "jun", "juni", "juli", "jul", "august"})
_DSEP = r"(?:\s*[./\-]\s*|\s+)"
_ORD = r"(?:st|nd|rd|th)?"
_DATE_INPUTS = (  # (Regex, Reihenfolge der Gruppen): Tag/Monat/Jahr; Monat als Zahl oder Name
    (re.compile(rf"(\d{{4}}){_DSEP}(\d{{1,2}}){_DSEP}(\d{{1,2}})"), "ymd"),
    (re.compile(rf"(\d{{1,2}}){_DSEP}(\d{{1,2}}){_DSEP}'?(\d{{4}}|\d{{2}})"), "dmy"),
    (re.compile(r"(\d{2})(\d{2})(\d{4}|\d{2})"), "dmy"),
    (re.compile(r"(\d{4})(\d{2})(\d{2})"), "ymd"),
    (re.compile(rf"(\d{{1,2}}){_ORD}\.?\s*([^\W\d_]+)\.?,?\s*'?(\d{{4}}|\d{{2}})"), "dmy"),
    # (?!\d): "Juli 2014" ist Monat+Jahr, nie "Juli 20 14" (erfundener Tag im Geburtsdatum, R8-a)
    (re.compile(rf"([^\W\d_]+)\.?\s*(\d{{1,2}})(?!\d){_ORD}\.?,?\s*'?(\d{{4}}|\d{{2}})"), "mdy"),
)


def _parse_date(value: str) -> Optional[Tuple[int, int, int]]:
    """(Tag, Monat, Jahr) aus jeder gaengigen Eingabeform (R7-F1): 03.07.2014, 3.7.14, 2014-07-03, 03/07/2014,
    03072014, 20140703, 3. Juli 2014, July 3, 2014, 3.7.'14. Nicht lesbar oder kein gueltiges Datum: None.

    Zweistellige Jahre: bis zum laufenden Jahr 20xx, sonst 19xx (Geburtsdaten). Zahlenformen gelten als
    Tag vor Monat (deutsche Akten).
    """
    text = unicodedata.normalize("NFC", str(value or "")).strip().rstrip(".").strip()
    for regex, order in _DATE_INPUTS:
        match = regex.fullmatch(text)
        if not match:
            continue
        a, b, c = match.groups()
        d, m, y = {"dmy": (a, b, c), "ymd": (c, b, a), "mdy": (b, a, c)}[order]
        m = int(m) if m.isdigit() else _MONTH_BY_NAME.get(m.casefold())
        if m is None:
            continue
        year = int(y)
        if len(y) == 2:
            year += 2000 if 2000 + year <= datetime.now().year else 1900
        try:
            dt = datetime(year, m, int(d))
        except ValueError:
            continue
        if 1900 <= dt.year <= 2100:
            return dt.day, dt.month, dt.year
    return None


def normalize_date(value: str) -> str:
    """Datum in der Hauptform TT.MM.JJJJ, oder "" wenn nicht lesbar."""
    parsed = _parse_date(value)
    return f"{parsed[0]:02d}.{parsed[1]:02d}.{parsed[2]}" if parsed else ""


def _generated_date_forms(r, f):
    """Systematische Schreibweisen (R6-2): Trenner . / - Leerzeichen, fuehrende Null, Jahr 4/2-stellig,
    Reihenfolge TMJ, JMT und (nur eindeutig, Tag > 12) MTJ, Monatsname und -kuerzel."""
    (rd, rm, ry), (fd, fm, fy) = r, f
    days = (lambda d: f"{d:02d}", str)
    years = (str, lambda y: f"{y % 100:02d}")
    for sep in (".", "/", "-", " ", ". ", " / ", " - "):
        for D in days:
            for M in days:
                for Y in years:
                    yield f"{D(rd)}{sep}{M(rm)}{sep}{Y(ry)}", f"{D(fd)}{sep}{M(fm)}{sep}{Y(fy)}"
                    if rd > 12 and sep in ("/", "-"):
                        yield f"{M(rm)}{sep}{D(rd)}{sep}{Y(ry)}", f"{M(fm)}{sep}{D(fd)}{sep}{Y(fy)}"
    for sep in ("-", "/", "."):
        for M in days:
            for D in days:
                yield f"{ry}{sep}{M(rm)}{sep}{D(rd)}", f"{fy}{sep}{M(fm)}{sep}{D(fd)}"
    for style, name in _month_forms(rm):
        fake_name = _month_in_style(fm, style)
        for D in days:
            for dsep in (". ", " ", "."):
                for ysep in (" ", "."):
                    if ysep == "." and name.endswith("."):
                        continue
                    for Y in years:
                        yield (f"{D(rd)}{dsep}{name}{ysep}{Y(ry)}",
                               f"{D(fd)}{dsep}{fake_name}{ysep if not fake_name.endswith('.') else ' '}{Y(fy)}")
            # Monat vorn ("July 3, 2014", "Juli 3 2014") und englische Ordnungszahl ("3rd July 2014", R7-F6)
            for ysep in (", ", " "):
                yield f"{name} {D(rd)}{ysep}{ry}", f"{fake_name} {D(fd)}{ysep}{fy}"
                yield (f"{name} {D(rd)}{_ordinal(rd)}{ysep}{ry}", f"{fake_name} {D(fd)}{_ordinal(fd)}{ysep}{fy}")
            yield f"{D(rd)}{_ordinal(rd)} {name} {ry}", f"{D(fd)}{_ordinal(fd)} {fake_name} {fy}"
    # Ohne Trenner (030714, 03072014, 20140703) und Jahr mit Apostroph (3.7.'14), R7-F6
    yield f"{rd:02d}{rm:02d}{ry % 100:02d}", f"{fd:02d}{fm:02d}{fy % 100:02d}"
    yield f"{rd:02d}{rm:02d}{ry}", f"{fd:02d}{fm:02d}{fy}"
    yield f"{ry}{rm:02d}{rd:02d}", f"{fy}{fm:02d}{fd:02d}"
    for sep in (".", "/", "-"):
        for D in days:
            for M in days:
                yield f"{D(rd)}{sep}{M(rm)}{sep}'{ry % 100:02d}", f"{D(fd)}{sep}{M(fm)}{sep}'{fy % 100:02d}"


def _ordinal(d: int) -> str:
    return "th" if 10 <= d % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(d % 10, "th")


def _date_variant_pairs(real: str, fake: str) -> List[Tuple[str, str]]:
    """(echte Schreibweise, Tarn-Schreibweise) fuer alle Formen; leer, wenn kein dd.mm.yyyy.

    Zuerst die bisherigen _DATE_FORMATS (Reihenfolge bestimmt bei gleicher Tarnform die Rueckuebersetzung),
    dann die systematisch erzeugten. Was keine Form trifft, faengt date_pattern() in der Sperre.
    """
    r, f = _parse_date(real), _parse_date(fake)
    if not (r and f):
        return []
    pairs: Dict[str, str] = {}
    for fmt in _DATE_FORMATS:
        pairs.setdefault(fmt(*r), fmt(*f))
    for real_form, fake_form in _generated_date_forms(r, f):
        pairs.setdefault(real_form, fake_form)
    return list(pairs.items())


@lru_cache(maxsize=64)
def date_pattern(value: str) -> Optional["re.Pattern"]:
    """Regex fuer ein Datum (dd.mm.yyyy) in jeder Schreibweise, fuer die Datenschutz-Sperre (R6-2).

    Beliebige Trenner (. / -, Leerzeichen, auch gemischt), fuehrende Null, Jahr vier- oder zweistellig,
    Reihenfolge TMJ und JMT, MTJ nur wenn eindeutig (Tag > 12), Monatsname oder -kuerzel davor/danach.
    """
    parsed = _parse_date(value)
    if not parsed:
        return None
    d, m, y = parsed
    day, mon, year = rf"0?{d}{_ORD}", rf"0?{m}", rf"(?:{y}|'?{y % 100:02d})"
    name = "(?:" + "|".join(re.escape(n.rstrip(".")) for _, n in _month_forms(m)) + r")\.?"
    sep = r"(?:\s*[./\-]\s*|\s+)"
    parts = [rf"{day}{sep}{mon}{sep}{year}", rf"{y}{sep}{mon}{sep}{day}",
             rf"{day}\.?\s*{name}\s*[.,]?\s*{year}", rf"{name}\s*{day}\.?,?\s*{year}",
             # ohne Trenner (R7-F6): 030714, 03072014, 20140703
             rf"{d:02d}{m:02d}(?:{y}|{y % 100:02d})", rf"{y}{m:02d}{d:02d}"]
    if d > 12:
        parts.append(rf"{mon}{sep}{day}{sep}{year}")
    return re.compile(r"(?<!\d)(?:" + "|".join(parts) + r")(?!\d)", re.IGNORECASE)


def _detect_gender(vorname: str) -> str:
    """
    Erkennt das Geschlecht anhand des Vornamens.

    Returns:
        'm' fuer maennlich, 'w' fuer weiblich, 'u' fuer unbekannt
    """
    vorname_lower = vorname.lower().strip()

    if vorname_lower in DEUTSCHE_VORNAMEN_M:
        return 'm'
    if vorname_lower in DEUTSCHE_VORNAMEN_W:
        return 'w'

    # Heuristiken fuer unbekannte Namen
    # Viele weibliche Namen enden auf -a, -e, -ie, -ine
    if vorname_lower.endswith(('a', 'ie', 'ine', 'ette', 'ella', 'ina')):
        return 'w'
    # Viele maennliche Namen enden auf Konsonanten oder -o, -us, -er
    if vorname_lower.endswith(('us', 'er', 'o', 'ian', 'en')):
        return 'm'

    return 'u'


def _generate_tarnname(
    used_names: set = None,
    gender: str = None,
    original_vorname: str = None,
    excluded_name_parts: Optional[Iterable[str]] = None,
    case_names: Iterable[str] = (),
) -> str:
    """
    Generiert einen zufaelligen Tarnnamen.

    Args:
        used_names: Set bereits verwendeter Namen (Kollisionsvermeidung)
        gender: 'm' fuer maennlich, 'w' fuer weiblich, None fuer auto-detect
        original_vorname: Echter Vorname fuer Gender-Erkennung
        excluded_name_parts: Echte Namen oder Namensbestandteile, die in keinem
                             Tarnnamen wiederverwendet werden duerfen
        case_names: Tarnnamen, die in diesem Fall schon vergeben sind. Weder ihr Vor- noch
                    ihr Nachname wird noch einmal benutzt, solange der Vorrat reicht.

    Returns:
        Tarnname im Format "Vorname Nachname"
    """
    used_names = {*(used_names or ()), *case_names}

    # Gender automatisch erkennen wenn nicht angegeben
    if gender is None and original_vorname:
        gender = _detect_gender(original_vorname)

    # Passende Vornamenliste waehlen
    if gender == 'm':
        vornamen_pool = TARN_VORNAMEN_M
    elif gender == 'w':
        vornamen_pool = TARN_VORNAMEN_W
    else:
        vornamen_pool = TARN_VORNAMEN  # Fallback: alle

    excluded_parts = set()
    for value in excluded_name_parts or ():
        excluded_parts.update(
            part.strip(" ,.;:").casefold()
            for part in value.split()
            if part.strip(" ,.;:")
        )
    if original_vorname:
        excluded_parts.update(
            part.strip(" ,.;:").casefold()
            for part in original_vorname.split()
            if part.strip(" ,.;:")
        )

    vornamen_pool = [name for name in vornamen_pool if name.casefold() not in excluded_parts]
    nachnamen_pool = [name for name in TARN_NACHNAMEN if name.casefold() not in excluded_parts]
    # Im Bericht steht oft nur der Vorname oder "Frau <Nachname>": Teilen ihn sich zwei Personen, kommt der
    # falsche Name zurueck. ponytail: 16 Vornamen je Geschlecht, 61 Nachnamen; danach ist nur der volle Name eindeutig.
    taken = {part.casefold() for name in case_names for part in name.split()}
    vornamen_pool = [name for name in vornamen_pool if name.casefold() not in taken] or vornamen_pool
    nachnamen_pool = [name for name in nachnamen_pool if name.casefold() not in taken] or nachnamen_pool
    if not vornamen_pool or not nachnamen_pool:
        return f"Person_{secrets.token_hex(4)}"

    for _ in range(100):
        name = f"{secrets.choice(vornamen_pool)} {secrets.choice(nachnamen_pool)}"
        if name not in used_names:
            return name
    return f"Person_{secrets.token_hex(4)}"


NAME_PARTICLES = frozenset("al da de del della den der di do dos du el la le ten ter van von zu zum zur".split())


def split_full_name(name: str) -> Tuple[List[str], List[str]]:
    """("Petra", "De Luca"): Der Nachname beginnt beim ersten Namenszusatz, sonst ist er das letzte Wort.

    Ob ein Wort davor Vor- oder Nachname ist ("Osei Boateng", "Maria Huber"), bleibt offen: map_extra_name_words
    gibt ihm einen eigenen Tarnnamen.
    """
    parts = name.split()
    start = next((i for i in range(1, len(parts)) if parts[i].casefold() in NAME_PARTICLES), len(parts) - 1)
    return parts[:start], parts[start:]


def surname_forms(words: List[str]) -> List[str]:
    """"De Luca", "de Luca", "Von der Heide", "Luca", nie der Zusatz allein. Ein Nachname, der nur so aussieht ("Le"), bleibt ganz.

    Vordere Teile ("Leonhardt" in "Leonhardt Vossen") gehören nicht dazu, siehe map_extra_name_words.
    """
    if all(w.casefold() in NAME_PARTICLES for w in words):
        return [" ".join(words)]
    lower = " ".join(w.lower() if w.casefold() in NAME_PARTICLES else w for w in words)
    upper = " ".join(w.capitalize() if w.casefold() in NAME_PARTICLES else w for w in words)
    return list(dict.fromkeys([" ".join(words), lower, lower[:1].upper() + lower[1:], upper,
                               *(w for w in words[-1:] if w.casefold() not in NAME_PARTICLES)]))


def map_extra_name_words(names: Dict[str, str], words: Iterable[str], excluded_name_parts: Iterable[str] = ()) -> None:
    """Weitere Vornamen und vordere Nachnamensteile bekommen je einen eigenen Tarnnamen.

    Teilen sie sich den Ersatz eines anderen Worts, wird aus "Frau Osei" im Bericht "Frau Petra". Erst nach den
    Haupt- und Rufnamen aller Personen aufrufen, denn die gehen vor.
    """
    for word in words:
        if word in names or word.casefold() in NAME_PARTICLES:
            continue
        fake = _generate_tarnname(case_names=names.values(), excluded_name_parts=excluded_name_parts).split()[-1]
        names[word] = fake
        names.setdefault(word.upper(), fake.upper())


def add_person_parts(names: Dict[str, str], name: str, fake: str, skip: Iterable[str] = ()) -> List[str]:
    """Vor- und Nachname einer weiteren Person einzeln zuordnen.

    Liefert die uebrigen Bestandteile (weitere Vornamen, vordere Nachnamensteile, Haelften von Doppelnamen),
    die ueber map_extra_name_words einen eigenen Tarnnamen bekommen.
    """
    words = re.sub(rf"^{_TITLE_CHAIN}", "", name).split()  # Titel sind keine Namen
    tarn = fake.split()
    if len(words) < 2 or len(tarn) < 2:
        return []
    given, surname = split_full_name(" ".join(words))
    if given[0].casefold() in NAME_PARTICLES:  # "von Kranewitter": kein Vorname
        given, surname = [], words
    # "von Kranewitter" behaelt seinen Zusatz, sonst kaeme "Kranewitter" allein als "von Kranewitter" zurueck.
    forms = [(w, " ".join([*w.split()[:-1], tarn[-1]])) for w in surname_forms(surname)]
    for word, part in [*((w, tarn[0]) for w in given[:1]), *forms]:
        if word not in skip:
            names.setdefault(word, part)
            names.setdefault(word.upper(), part.upper())
    halves = [half for word in words if "-" in word for half in word.split("-") if len(half) > 1]
    return [word for word in (*given[1:], *surname[:-1], *halves) if word not in skip]


# Namen, die auch gewoehnliche Woerter sind. ponytail: feste Liste; fehlt ein Wort, wird der Name ueberall ersetzt.
_WORD_NAMES = frozenset("""alt april august bach berg braun busch ernst fest fischer frank frei freitag frieden froh
    am an bauer lange müller neu schneider weber frühling fuchs gross groß gut hahn herbst horn jung juni juli kaiser klein koch könig kraft kurz lang liebe
    bald dorn engel herrlich profit richter
    mai mann may montag roth sauer schwarz sommer sonne sonntag stark stein stern vogel weiss weiß winter wolf""".split())
# Anreden und Titel, auch hintereinander ("Frau Dr. med.", "Dipl.-Psych.").
_TITLE_START = (r"(?:Frau(?!\w)|Herrn?(?!\w)|Fr\.|Hr\.|Dr\.(?:-Ing\.)?|Prof\.|PD(?!\w)"
                r"|Dipl\.-[A-ZÄÖÜ][a-zäöü]+\.?(?:-[A-ZÄÖÜa-zäöü]+\.?)?)")
_TITLE = rf"(?:{_TITLE_START}|(?:med|phil|jur|dent|rer|nat|habil)\.)"
_TITLE_CHAIN = rf"(?:{_TITLE}\s+)+"
_PERSON_TITLES = frozenset("frau herr herrn fr hr dr prof pd familie fam med phil jur dent nat habil dr.-ing".split())
# Nach diesen Woertern ist ein wortgleicher Name das gewoehnliche Wort ("der Bauer", "im Sommer").
_DETERMINERS = frozenset("""der die das den dem des ein eine einen einem einer eines kein keine keinen keinem im am
    zum zur beim vom ins ans dieser diese dieses diesen diesem jeder jede jedes jeden jedem sein seine seinen seinem
    ihr ihre ihren ihrem mein meine meinen meinem unser unsere unseren unserem""".split())


def _is_word_name(word: str) -> bool:
    return len(word) <= 2 or word.casefold() in _WORD_NAMES


class _WordName(str):
    """Suchbegriff, der nicht am Satzanfang und nicht nach einem Artikel als Name zaehlt, ausser nach einer Anrede."""


class _GluedName(str):
    """Eingetragener Name ohne Wortgrenze ("KranewitterMathe", "JKranewitter"); ersetzt nur, wo es sicher ist."""
    allowed: Tuple["re.Pattern", ...] = ()


def _is_delimited(text: str, start: int, end: int) -> bool:
    """Steht text[start:end] als eigenes Stück da: an Nicht-Buchstaben oder am Wechsel der Großschreibung?

    Klein an klein ("Sommerferien", "Herberger") ist nicht sicher, ebenso alles in Adressen und Links.
    """
    token = text[text.rfind(" ", 0, start) + 1:end] + text[end:].split(" ", 1)[0]
    if "@" in token or "://" in token:
        return False
    before = text[start - 1:start]
    if before.isalpha() and not (text[start].isupper() and (
            before.islower() or before.isupper() and text[start + 1:start + 2].islower())):
        return False
    if text[end:end + 1] == "s" and not text[end + 1:end + 2].islower():
        end += 1
    after = text[end:end + 1]
    return not after.isalpha() or after.isupper() and (text[end - 1].islower() or text[end + 1:end + 2].islower())


# Adressen, Pfade, Dateinamen, Verweise und Code: hier wird verklebt nichts ersetzt
_CODE_TOKEN = re.compile(r"[/\\@=!_<>{}\[\]|$]|\.\w")


def _replace_glued(text: str, old: "_GluedName", new: str, hold) -> Tuple[str, int]:
    """Ersetzt nur, wo der Rücktausch den Ersatznamen an derselben Stelle wiederfindet; fügt nie etwas ein."""
    if text.startswith("="):  # Formel: Verweise ziehen über die Bezeichner-Zuordnung nach
        return text, 0
    count = 0
    kept = [match.span() for pattern in old.allowed for match in pattern.finditer(text)]

    def replace(match):
        nonlocal count
        start, end = match.span()
        # Frei stehende Wörter regeln die Wortgrenzen-Einträge (Groß/klein, gewöhnliche Wörter).
        neighbours = match.string[max(0, start - 1):start] + match.string[end:end + 1]
        if not any(c.isalnum() or c == "_" for c in neighbours):
            return match.group(0)
        token = re.search(r"\S*$", match.string[:start]).group(0) + re.match(r"\S*", match.string[start:]).group(0)
        # Andere Schreibweise ("KRANEWITTER") käme verändert zurück: stehen lassen, die Prüfliste nennt sie
        if (_UNSEEN.sub("", match.group(0)) != old or _CODE_TOKEN.search(token) or not _is_delimited(match.string, start, end)
                or any(a <= start and end <= b for a, b in kept)):
            return match.group(0)
        count += 1
        return hold(new)

    text = re.sub(_spread(old), replace, text, flags=re.IGNORECASE)
    return text, count


class _DigitName(str):
    """Name direkt an Ziffer oder Unterstrich ("Brek12.03."). Nur für sichtbaren Text, nie für Attribute."""


# Adressen, Links, Code und Aktenzeichen ("A-7", "12/Brek"): dort nur die Prüfliste
_NOT_PROSE = re.compile(r"[/\\@=!<>{}\[\]|$#&?]|www\.|\w-\d|\d-[^\W\d_]")


def _replace_at_digit(text: str, old: str, new: str, hold) -> Tuple[str, int]:
    if text.startswith("="):  # Formel
        return text, 0
    count = 0

    def replace(match):
        nonlocal count
        start, end = match.span()
        left, right = _UNSEEN.sub("", match.string[:start]), _UNSEEN.sub("", match.string[end:])
        before, after = left[-1:], right[:1]
        head = re.search(r"\S*$", left).group(0)
        tail = re.match(r"\S*", right).group(0)
        if (before.isalpha() or after.isalpha() or not re.search(r"[\d_]", before + after)
                or _NOT_PROSE.search(head + match.group(0) + tail)
                or re.search(r"\.[A-Za-z]{2,5}\b", tail)):  # Dateiendung oder Domain
            return match.group(0)
        count += 1
        return hold(new)

    return re.sub(_spread(old), replace, text), count


def _plain(replacements: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """Ohne die Ziffern-Regel: für Attribute, Kennungen und Blattnamen."""
    return [(old, new) for old, new in replacements if not isinstance(old, _DigitName)]


def _leftover_words(text: str, replacements: List[Tuple[str, str]], profile: "AnonymProfile",
                    hits: Iterable[str]) -> set:
    """Schlusskontrolle: Was bliebe von Namen stehen? Jeder Treffer ist ganz ersetzt oder steht zum Prüfen da."""
    taken = bytearray(len(text))
    for old, _new in replacements:
        if isinstance(old, (_GluedName, _DigitName)):
            continue
        for match in _term_pattern(old, ignore_case=False).finditer(text):
            taken[match.start():match.end()] = b"\1" * len(match.group(0))
    left = set()
    for hit in dict.fromkeys(hits):
        for found in re.finditer(re.escape(hit), text):
            for word in re.finditer(r"[^\W\d_]{2,}", found.group(0)):
                start = found.start() + word.start()
                if (word.group(0).casefold() not in _NOT_A_NAME_PART | _PERSON_TITLES
                        and not all(taken[start:start + len(word.group(0))])):
                    left.add(word.group(0).casefold())

    # Ohne Wortgrenze: eingetragene und erkannte Namensteile, die im Ergebnis noch irgendwo stecken.
    result = _apply_replacements(text, replacements)[0]
    for value in sorted({new for _old, new in replacements if new}, key=len, reverse=True):
        result = result.replace(value, " ")
    for pattern in _whitelist_patterns(profile.whitelist or []):
        result = pattern.sub(" ", result)
    result = unicodedata.normalize("NFC", _UNSEEN.sub("", result))
    for key in profile.mappings.get("names", {}):
        for part in re.findall(r"[^\W\d_]{2,4}", unicodedata.normalize("NFC", key)):
            name = re.escape(part[:1].upper() + part[1:])
            if part.casefold() not in _NOT_A_NAME_PART and re.search(
                    rf"(?<=[\d_]){name}(?![^\W\d_])|(?<![^\W\d_]){name}(?=[\d_])", result):
                left.add(part.casefold())
    result = result.casefold()
    for key in profile.mappings.get("names", {}):
        for part in re.findall(r"[^\W\d_]{5,}", unicodedata.normalize("NFC", key)):
            if part.casefold() not in _NOT_A_NAME_PART and any(
                    form.casefold() in result for form in [part, *_spelling_variants(part)]):
                left.add(part.casefold())
    return left


def _names_a_person(match: "re.Match") -> bool:
    previous = re.search(r"([^\s<>]+)[ \t]+$", match.string[max(0, match.start() - 40):match.start()])
    word = previous.group(1).lstrip("([\"'„“") if previous else ""
    word = re.sub(r"^.*[.!?](?=[A-ZÄÖÜ])", "", word)  # "angerufen.Der": HTML-Lesart ohne Tags
    title = word.casefold().rstrip(".")
    if title in _PERSON_TITLES or title.startswith("dipl.-"):
        return True
    # Im Zweifel ersetzen: mitten im Satz und ohne Artikel davor.
    return bool(word) and (word[-1].isalpha() or word[-1] in ",)") and title not in _DETERMINERS


def _generate_relative_tarnname(name: str, names: Dict[str, str], **options) -> str:
    """Tarnname fuer eine weitere Person des Falls. ``names``: echte -> Tarnnamen, die schon vergeben sind.

    Traegt sie einen Ruf- oder Nachnamen, der schon einen Ersatz hat, bekommt sie denselben: Aus
    "Frau <Tarnnachname>" wird sonst nicht wieder der Nachname der Mutter.
    """
    fake = _generate_tarnname(case_names=names.values(), **options)
    words = name.split()
    if len(words) >= 2:
        first, last = fake.split()[0], fake.split()[-1]
        fake = f"{names.get(words[0], first).split()[0]} {names.get(words[-1], last).split()[-1]}"
    return fake


def _shift_date(date_str: str, days_offset: int) -> str:
    """
    Verschiebt ein Datum um eine feste Anzahl Tage.
    Akzeptiert jede Eingabeform von _parse_date, liefert TT.MM.JJJJ.
    """
    parsed = _parse_date(date_str)
    if not parsed:
        return date_str
    shifted = datetime(parsed[2], parsed[1], parsed[0]) + timedelta(days=days_offset)
    return shifted.strftime("%d.%m.%Y")


def _generate_fake_date_same_age(real_date: str) -> Tuple[str, int]:
    """
    Generiert ein falsches Geburtsdatum mit demselben Alter.
    Returns: (fake_date, days_offset)
    """
    # -150 bis -1 oder +1 bis +150 Tage. Ein Versatz von 0 wuerde das echte
    # Datum (und alle damit verschobenen Daten) unveraendert durchreichen.
    offset = (secrets.randbelow(150) + 1) * secrets.choice((-1, 1))
    fake = _shift_date(real_date, offset)
    return fake, offset


# Ersatz-Telefonnummern aus dem Bereich, den die Bundesnetzagentur fuer Medienproduktionen
# bereitstellt ("Drama Numbers", 030 23125 000-999): dauerhaft niemandem zugeteilt. Zufallsziffern hinter
# einer echten Vorwahl koennten dagegen die Nummer einer realen Person treffen.
TARN_TELEFON = [f"030/23125{i:03d}" for i in range(1000)]


def _generate_fake_phone(taken=()) -> str:
    """Erfundene, nie vergebene Telefonnummer. ``taken``: echte Nummern des Falls und schon vergebene
    Ersatznummern; verglichen werden die letzten acht Ziffern, also ueber alle Schreibweisen hinweg."""
    used = {re.sub(r"\D", "", number)[-8:] for number in taken}
    free = [number for number in TARN_TELEFON if number[-8:] not in used]
    if not free:
        raise ValueError("keine freie Ersatz-Telefonnummer mehr")
    return secrets.choice(free)


def _generate_fake_email(original: str = None, excluded_name_parts: Optional[Iterable[str]] = None) -> str:
    """Generiert eine falsche E-Mail-Adresse ohne echte Namensteile (sonst traefe die Sperre den Tarnwert)."""
    banned = {w.casefold() for part in (excluded_name_parts or []) for w in str(part).split()}
    vorname = secrets.choice([v for v in TARN_VORNAMEN if v.casefold() not in banned] or ["tarn"]).lower()
    nachname = secrets.choice([n for n in TARN_NACHNAMEN if n.casefold() not in banned] or ["person"]).lower()
    domain = secrets.choice(["beispiel.de", "muster.org", "test-mail.de", "privat.net"])
    return f"{vorname}.{nachname}@{domain}"


def _unused(make, taken) -> str:
    for _ in range(1000):
        value = make()
        if value not in taken:
            break
    return value


def _generate_fake_address() -> str:
    """Generiert eine falsche Adresse."""
    strasse = secrets.choice(TARN_STRASSEN)
    nr = secrets.randbelow(50) + 1
    stadt = secrets.choice(TARN_STAEDTE)
    return f"{strasse} {nr}, {stadt}"


_TARN_INSTITUTION_PREFIXES = [
    "Linden", "Eichen", "Birken", "Ahorn", "Buchen", "Tannen",
    "Sonnen", "Mond", "Stern", "Regen", "Bach", "Berg", "Wald",
]

def _generate_fake_institution(original: str, taken=()) -> str:
    # Suffix extrahieren (schule, klinik, heim, etc.)
    suffixes = ["schule", "klinik", "heim", "werkstatt", "zentrum", "praxis",
                "kindergarten", "kita", "hort", "internat", "wohnheim",
                "wohngruppe", "tagesstaette", "foerderzentrum"]
    found_suffix = ""
    for s in suffixes:
        if s in original.lower():
            found_suffix = s
            break
    if not found_suffix:
        found_suffix = "schule"
    for size in itertools.count(1):
        for parts in itertools.product(_TARN_INSTITUTION_PREFIXES, repeat=size):
            cover = f"Tarn{''.join(parts).lower()}{found_suffix}"
            if cover not in taken:
                return cover


def _add_institution(mappings: Dict[str, Dict[str, str]], institution: str) -> None:
    covers = mappings.setdefault("institutions", {})
    cover = _generate_fake_institution(institution, set(covers.values()))
    for form in (str, str.upper, str.lower):
        covers.setdefault(form(institution), form(cover))


# Beugungsendungen hinter Namen und Orten: Genitiv/Plural (-s, -es, -n, -en, -ns), weibliche Form
# (-in, -innen), Herkunft (-er, -ern, -ers: "Tarnorter", -erin: "Tarnorterin"), Ableitung (-sche: "die
# Tarnhofersche Villa", R7-F3). Gross/klein egal ("TARNHOFERS"). Komposita ("Tarnhoferhaus") ersetzt die
# Ersetzung bewusst nicht ("Tarnaue" bei Familie Tarnau); die Sperre faengt sie als Wortanfang.
INFLECTION_SUFFIX = r"(?i:erinnen|erin|innen|ern|ers|es|en|er|in|ns|s|n|sche[nmrs]?)"

_UMLAUT_AE = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "Ä": "Ae", "Ö": "Oe", "Ü": "Ue", "ß": "ss"})
_UMLAUT_PLAIN = str.maketrans({"ä": "a", "ö": "o", "ü": "u", "Ä": "A", "Ö": "O", "Ü": "U", "ß": "ss"})


_WORKING_COPY_SUFFIXES = frozenset(
    {".docx", ".doc", ".txt", ".md", ".pdf", ".xlsx", ".xls", ".eml", ".msg"}
)


def not_inside_range(term: str) -> str:
    return r"(?<!\d[–,;.-])(?<!\d bis )" if re.match(r"(?i)\d{1,3}\s*(?:Jahr|Monat)", term) else ""


# Wörter, die aussehen wie ein gebeugter Name mit zwei Buchstaben ("Al" + "s", "Da" + "s", "De" + "n").
_SHORT_WORDS = r"(?<![^\W_])(?i:als|ans|aus|bin|bis|das|dein|den|des|dies|din|las|los|ein|eis|hin|ihn|ins|man|obs|ums|uns|von|was|wen)(?![^\W_])"


# Weiches Trennzeichen und Zeichen ohne Breite: unsichtbar, teilen aber für den Abgleich keinen Namen
_INVISIBLE = "\u00ad\u200b\u200c\u200d\u2060\ufeff"
_UNSEEN = re.compile(f"[{_INVISIBLE}]")


def _spread(part: str) -> str:
    """Muster für ``part``, auch wenn unsichtbare Zeichen dazwischen stehen."""
    return f"[{_INVISIBLE}]*".join(map(re.escape, part))


@lru_cache(maxsize=8192)
def _term_pattern(old: str, *, ignore_case: bool = True) -> "re.Pattern":
    value = old.strip()
    if not value:
        return re.compile(r"(?!)")
    left = not_inside_range(value) + (r"(?<![^\W_])" if re.match(r"\w", value[0]) else "")
    right = r"(?![^\W_])" if re.match(r"\w", value[-1]) else ""
    sfx = f"(?P<sfx>{INFLECTION_SUFFIX})?" if value[-1].isalpha() and len(value) >= 3 else "(?P<sfx>)"
    if len(value) == 2 and value.isalpha():
        left, sfx = left + f"(?!{_SHORT_WORDS})", "(?P<sfx>s)?"
    body = r"([\s_]+)".join(_spread(part) for part in re.split(r"\s+", value))
    return re.compile(left + body + sfx + right, re.IGNORECASE if ignore_case else 0)


def _spelling_variants(term: str) -> List[str]:
    """Andere Schreibweisen desselben Begriffs (R6-3): ae/oe/ue/ss, ohne Umlautpunkte, zerlegte Umlaute (NFD)."""
    if term.isascii():
        return []
    ae = term.translate(_UMLAUT_AE)
    out = {ae.upper() if term.isupper() else ae, term.translate(_UMLAUT_PLAIN),
           unicodedata.normalize("NFD", term), unicodedata.normalize("NFC", term)}
    out.discard(term)
    return sorted(out)


# Zeilenende, Tabulator oder Trennzeichen zwischen Zellen, samt Leerraum darum
_LINE_OR_CELL = r"[^\S\n\r\t]*[\n\r\t\u241e]\s*"


def _replace_word_boundary(text: str, old: str, new: str, hold=str,
                           keys: frozenset = frozenset()) -> Tuple[str, int]:
    """
    Ersetzt `old` in `text` NUR an Wortgrenzen (nicht als blinder Teilstring).

    Verhindert kaputte Fragmente wie "Person026sbesonderheiten" statt
    "Wahrnehmungsbesonderheiten": Ein NER-erkannter Einzelwort-Name kann
    zufaellig Praefix eines laengeren deutschen Kompositums sein -- an DER
    Fundstelle greift die Wortgrenzen-Pruefung bei der Erkennung, aber die
    anschliessende Ersetzung ist global (jedes Vorkommen im Dokument), auch
    an Stellen, wo derselbe Teilstring OHNE Wortgrenze auftaucht.

    Python-`\\b` behandelt deutsche Umlaute/ß korrekt als Wortzeichen.
    "_" trennt dabei Woerter (Dateinamen wie "Bericht_Mueller_2025"), und gebeugte Formen
    ("Muellers", "Muellerin", "Freiburger") werden mit ersetzt; die Endung bleibt erhalten (R6-1/R6-3).
    `hold` siehe _replace_each_once.
    """
    if not old:
        return text, 0
    if isinstance(old, _GluedName):
        return _replace_glued(text, old, new, hold)
    if isinstance(old, _DigitName):
        return _replace_at_digit(text, old, new, hold)
    pattern = _term_pattern(old, ignore_case=False)
    # Addresses are replaced as whole identities. Replacing a name component
    # inside an allowed address corrupts it and can break the reverse mapping.
    email_spans = ([m.span("email") for m in EMAIL_PATTERN.finditer(text)]
                   if "@" in text and "@" not in old else [])
    count = 0

    def replace(match):
        nonlocal count
        if isinstance(old, _WordName) and not _names_a_person(match):
            return match.group(0)
        if any(start <= match.start() and match.end() <= end for start, end in email_spans):
            return match.group(0)
        *gaps, sfx = match.groups(default="")
        # Ein einzelner Platzhalter würde den Zeilenumbruch schlucken. Haben alle Teile einen eigenen Eintrag,
        # ersetzen die ihn; sonst bleibt es beim Ganzen, damit nichts stehen bleibt.
        if new.startswith("[PERSON_") and any(re.search(_LINE_OR_CELL, gap) for gap in gaps):
            parts = [p for p in old.split() if p.casefold().strip(".") not in _PERSON_TITLES]
            if parts and parts != [str(old)] and all(p in keys for p in parts):
                return match.group(0)
        count += 1
        gap = iter(gaps)
        value = re.sub(" ", lambda _space: next(gap, " "), new)
        if sfx == "s" and new[-1:].lower() in ("s", "ß", "x", "z") and not new.lower().startswith("tarn"):
            sfx = "'"
        return hold(value + sfx)

    text = pattern.sub(replace, text)
    return text, count


# ═══════════════════════════════════════════════════════════════
# RegEx-Patterns fuer automatische Erkennung
# ═══════════════════════════════════════════════════════════════

# Telefonnummern (deutsch): 069/90009123, +49 69 90009123, 0049-69-90009123, 069 90009123,
# 069-90 00 91 23 (Rufnummernblock durch Leerzeichen gruppiert), +49 (0)69 90009123, (069) 90009123 (R7-F2)
PHONE_PATTERN = re.compile(
    r'(?<!\w)(?:'
    r'(?:\+49|0049)(?:[ \t]*/[ \t]*|[ \t\-/]{1,3})\d{2,4}(?:(?:[ \t]*/[ \t]*|[ \t\-/]{0,3})\d{2,4}){1,3}|'
    r'(?:\+49|0049)[ \t]*\((?:0|\d{2,5})\)[ \t\-/]*\d{2,4}(?:(?:[ \t]*/[ \t]*|[ \t\-/]{0,3})\d{2,4}){0,3}|'
    r'0\d{2,4}(?:[ \t]*/[ \t]*|[ \t\-/]{0,3})\d{2,4}(?:(?:[ \t]*/[ \t]*|[ \t\-/]{0,3})\d{2,4}){0,2}|'
    r'\(0\d{2,4}\)[ \t\-/]*\d{2,4}(?:(?:[ \t]*/[ \t]*|[ \t\-/]{0,3})\d{2,4}){0,2}'
    r')(?!\w)',
    re.IGNORECASE
)

# Konto- und Kennnummern (R7-F2): IBAN kompakt oder in Vierergruppen, BIC (DE/AT/CH), Steuer-
# Identifikationsnummer, Krankenversicherten- und Rentenversicherungsnummer. Ersatz: KENNUNG_nn.
ID_PATTERNS = (
    re.compile(r'(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?(?![A-Za-z0-9])'),
    re.compile(r'(?<![A-Za-z0-9])[A-Z]{4}(?:DE|AT|CH)[A-Z0-9]{2}(?:[A-Z0-9]{3})?(?![A-Za-z0-9])'),
    re.compile(r'(?<!\d)[1-9]\d(?: ?\d{3}){3}(?!\d)'),
    re.compile(r'(?<![A-Za-z0-9])[A-Z]\d{9}(?![A-Za-z0-9])'),
    re.compile(r'(?<!\d)\d{2} ?\d{6} ?[A-Z] ?\d{3}(?!\d)'),
)
OCR_IBAN_PATTERN = re.compile(
    r'(?<![A-Z0-9])(?P<value>D[ \t\r\n]*E[ \t\r\n]*[0-9OIL]{2}'
    r'(?:(?:[ \t\r\n-]*[0-9OIL]){8,30}|(?:[ \t\r\n-]*[0-9OIL]){4,30}[ \t]*(?:\.{3}|…))'
    r')(?![A-Z0-9])',
    re.IGNORECASE,
)
# Was die Sperre in der Akte zusaetzlich als Muster sucht (Treffer, die kein Tarnwert sind, sperren).
CASE_NUMBER_PATTERNS = (PHONE_PATTERN, *ID_PATTERNS)

# E-Mail-Adressen
EMAIL_PATTERN = re.compile(
    # Consume the token boundary; only the named capture is the email identity.
    r'(?:^|[^a-zA-Z0-9._%+-])'
    r'(?P<email>[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})',
    re.IGNORECASE
)
_OFFICIAL_EMAIL_DOMAIN_LABELS = frozenset({"amt", "jugendamt", "firma"})

_OCR_TOKEN = r'(?:[A-Z0-9_%+-](?:[ \t]+[A-Z0-9_%+-]){1,63}(?![A-Z0-9_%+-])|[A-Z0-9_%+-]{1,64})'
_OCR_DOT = r'(?:[ \t]+\.[ \t]+|\.)'
OCR_EMAIL_PATTERN = re.compile(
    r'(?<![A-Z0-9._%+-])'
    r'(?P<email>' + _OCR_TOKEN + r'(?:' + _OCR_DOT + _OCR_TOKEN + r'){0,4}'
    r'\s*@\s*' + _OCR_TOKEN + r'(?:' + _OCR_DOT + _OCR_TOKEN + r'){1,4})',
    re.IGNORECASE
)

LABELED_PHONE_FRAGMENT_PATTERN = re.compile(
    r'(?ix)\b(?:tel(?:efon)?(?:\s*(?:nr\.?|nummer))?|fax|mobil|telefax|durchwahl|phone)\.?'
    r'(?:\s+(?:privat|dienstlich|geschäftlich))?\s*[:#]?\s*'
    r'(?P<value>[+0-9OIl()./ \t\-…]{3,32})'
)
_DATE_OR_TIME_PATTERN = re.compile(
    r'(?<!\d)(?:(?:0?[1-9]|[12]\d|3[01])\s?[./-]\s?(?:0?[1-9]|1[0-2])\s?[./-]\s?(?:19|20)\d{2}|'
    r'(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]))(?!\d)|'
    r'(?<![\d./-])(?:(?:19|20)\d{2}(?:/(?:(?:19|20)?\d{2}))?|'
    r'(?:0?[1-9]|[12]\d|3[01])\.(?:0?[1-9]|1[0-2])(?:\.\d{2})?|'
    r'(?:[01]?\d|2[0-3])\.[0-5]\d)(?![./-]?\d)'
)


def _labeled_phones(text: str, min_digits: int = 3) -> List[str]:
    values = []
    for match in LABELED_PHONE_FRAGMENT_PATTERN.finditer(text):
        value = match.group("value").strip().rstrip(".,;:")
        digits = len(re.findall(r"\d", _DATE_OR_TIME_PATTERN.sub(" ", value)))
        if digits >= min_digits or (min_digits <= 3 and "…" in value):
            values.append(value)
    return values


_SENSITIVE_ID_LABEL_SOURCE = (
    r'[i1l]\s*[b8]\s*a\s*n|b\s*[i1l]\s*c|'
    r'u\s*s\s*t(?:\s*[- ]?\s*id(?:nr)?\.?)?|'
    r'steuer(?:nummer|\s*[- ]?\s*nr\.?)|'
    r'blz|bankleitzahl|konto(?:nummer|\s*[- ]?\s*nr\.?)|kto\.?'
)
SENSITIVE_ID_LABEL_PATTERN = re.compile(r'(?ix)\b(?:' + _SENSITIVE_ID_LABEL_SOURCE + r')\b')
SENSITIVE_ID_VALUE_PATTERN = re.compile(
    r'(?ix)(?P<label>\b(?:' + _SENSITIVE_ID_LABEL_SOURCE + r')\b)\.?'
    r'(?:\s*[:#=]\s*|\s+)'
    r'(?P<value>(?:(?!\s+(?:' + _SENSITIVE_ID_LABEL_SOURCE + r')\b)[^\r\n,;|]){2,80})'
)
REGISTER_ID_VALUE_PATTERN = re.compile(
    r'(?ix)(?<![A-Z0-9])(?P<value>(?:HRB|HRA|VR)\s*[:#]?\s*\d{1,8}(?:[-/]\d{1,8})?)(?![A-Z0-9])'
)
REGISTER_CONTEXT_LABEL_PATTERN = re.compile(r'(?i)\b(?:handelsregister|vereinsregister|amtsgericht)\b')

SENSITIVE_CONTACT_LABEL_PATTERN = re.compile(
    r'(?ix)\b(?:tel(?:efon)?(?:\s*(?:nr\.?|nummer))?|fax|mobil|telefax|durchwahl|e\s*[- ]?mail|'
    r'www|https?\s*[:/]|kontakt|bankverbindung)\b'
)
SENSITIVE_PERSON_LABEL_PATTERN = re.compile(
    r'(?i)\b(?:name|person|anschrift|adresse|geburtsdatum|geburtstag|geboren)\b'
)
OCR_DOMAIN_PATTERN = re.compile(
    r'(?i)(?<![\w@.-])(?P<domain>(?:' + _OCR_TOKEN + _OCR_DOT + r'){1,6}(?-i:'
    + '|'.join(r'[ \t]*'.join(map(re.escape, tld)) for low in (
        "de", "com", "net", "org.uk", "org", "eu", "info", "biz", "clinic", "health", "care", "co.uk"
    ) for tld in (low, low.upper()))
    + r'))(?![\w-])'
)

# Mit www. oder http(s):// davor ist es eine Webadresse, auch mit einer Endung, die die Liste oben nicht kennt.
URL_DOMAIN_PATTERN = re.compile(
    r"(?i)(?<![\w@.-])(?:https?://(?P<host>(?:[a-z0-9äöüß-]+\.)+[a-z]{2,24})|(?P<www>www\.(?:[a-z0-9äöüß-]+\.)+[a-z]{2,24}))"
    r"(?![\w-])"
)

_PERSON_DATE_CONTEXT_PATTERN = re.compile(
    r'(?i)\b(?:geboren|geb\.?|geburtsdatum|geburtstag|heirat|heiratete|'
    r'eheschließung|eheschliessung|trauung|verheiratet|'
    r'mutter|vater|eltern|bruder|schwester|geschwister|'
    r'großmutter|grossmutter|großvater|grossvater|tante|onkel|'
    r'ehefrau|ehemann|angehörige|angehoerige)\b'
)
_REPORT_PERIOD_CONTEXT_PATTERN = re.compile(
    r'(?i)\b(?:berichtszeitraum|leistungszeitraum|förderzeitraum|'
    r'foerderzeitraum|fallzeitraum|zeitraum)\b'
)
_PERSONAL_DATE_VALUE_PATTERN = re.compile(
    r'(?i)(?<!\d)(?:'
    r'\d{1,2}[./-]\d{1,2}[./-]\d{2,4}|'
    r'\d{4}-\d{1,2}-\d{1,2}|'
    r'\d{1,2}\.\s*(?:jan(?:uar)?|feb(?:ruar)?|märz|maerz|apr(?:il)?|'
    r'mai|jun(?:i)?|jul(?:i)?|aug(?:ust)?|sep(?:tember)?|okt(?:ober)?|'
    r'nov(?:ember)?|dez(?:ember)?)\s+\d{4}'
    r')(?!\d)'
)
_AGE_VALUE_PATTERN = re.compile(
    r'(?i)(?<!\w)(?:'
    r'\d{1,2}\s*Jahren?\s+\d{1,2}\s*Monaten?|'
    r'\d{1,2}\s*[;,]\s*\d{1,2}(?:\s*Jahren?)?|'
    r'\d{1,2}\s*Jahren?\s+und\s+\d{1,2}\s*Monaten?|'
    r'\d{1,2}\s*Jahren?|'
    r'\d{1,3}\s*Monaten?'
    r')(?!\w)'
)
_AGE_CONTEXT_PATTERN = re.compile(
    r'(?i)\b(?:im\s+alter\s+von|alter|lebensalter)\b'
)
_AGE_TRAILING_CONTEXT_PATTERN = re.compile(r'(?i)\balt\b')
_AGE_QUANTITY_CONTEXT_PATTERN = re.compile(
    r'(?i)\b(?:stunden?|minuten?|einheiten?|sitzungen?)\b'
)
_GENETIC_PATTERNS = (
    re.compile(r'(?<!\w)[A-Z][A-Z0-9]{1,10}\s+(?:c|p)\.\s*\(?\*?[-+]?\d+(?:[+-]\d+)?(?:_\*?[-+]?\d+(?:[+-]\d+)?)?\)?(?:\s*(?:[ACGT]+\s*>\s*[ACGT]+|(?:del|dup|ins|inv)[ACGT]*))?(?!\w)'),
    re.compile(r'(?i)(?<![A-Z0-9])(?:c|p)\.\s*\(?\*?[-+]?\d+(?:[+-]\d+)?(?:_\*?[-+]?\d+(?:[+-]\d+)?)?(?:[A-Z]{1,3}|\([^)]{2,24}\)|\?|=|>|del|dup|ins|inv)[A-Z0-9>*?=().-]*(?![A-Z0-9])'),
    re.compile(r'(?i)(?<!\w)p\.\(?[A-Z][a-z]{2}\d+(?:[A-Z][a-z]{2}|Ter|\*)?\)?'),
    re.compile(r'(?i)(?<!\w)\d{1,2}[pq]\d{1,2}(?:\.\d+)?(?!\w)'),
    re.compile(r'(?i)(?<!\w)(?:45|46|47|48|49|69),\s*(?:XX|XY|X{1,3}Y?)(?:,[A-Z0-9()]+)*'),
)
_PARENT_PROFESSION_PATTERN = re.compile(
    r'(?i:\b(?:der\s+|die\s+)?(?:vater|mutter|eltern|bruder|schwester|'
    r'angehörige|angehoerige)\b[^.!?;\n]{0,60}?\b(?:arbeitet|arbeitete)\s+als\s+)'
    r'(?P<value>(?:[a-zäöüß]+(?:e|er|en|es)\s+){0,2}[A-ZÄÖÜ][\wäöüß-]*(?:\s+[A-ZÄÖÜ][\wäöüß-]*)?)'
)
_KIN_F = r'(?:mutter|schwester|großmutter|grossmutter|tante|ehefrau|geschwister|angehörige|angehoerige)'
_KIN_M = r'(?:vater|bruder|großvater|grossvater|onkel|ehemann)'
_KIN_SIDE = r'(?:[ \t]+(?:mütter|muetter|väter|vaeter)licherseits)?'
_KIN = (
    r'(?i:(?<!\w)(?:(?<!er )(?:die[ \t]+)?' + _KIN_F
    + r'|(?<!en )(?<![eiou]m )(?:der[ \t]+)?' + _KIN_M + r')(?!\w)' + _KIN_SIDE + r')'
)
_KIN_ANY_CASE = r'(?:' + _KIN_F + r'|' + _KIN_M + r's?)(?!\w)' + _KIN_SIDE
_KIN_ATTRIBUTE = (
    r'(?:[ \t]+(?:von|vom|des|der)(?:[ \t]+[\w-]+){1,3}?|(?:[ \t]+[A-ZÄÖÜ][\w-]+){1,2}?)?'
    r'(?:[ \t]*\([^)\r\n]{1,40}\))?'
)
_STATEMENT_END = (
    r'(?=[ \t]*(?:$|[.;:!?()\r\n])|,[ \t]+[a-zäöüß]|[ \t]+(?:und|oder|sowie|aber)[ \t]+[a-zäöüß]|'
    r'[ \t]+(?:seit|von[ \t]+Beruf|diagnostiziert)\b)'
)
_PARENT_PROFESSION_SIMPLE_PATTERN = re.compile(
    _KIN + _KIN_ATTRIBUTE + r'[ \t]+(?i:ist|war)[ \t]+(?P<job>(?i:von[ \t]+beruf)[ \t]+)?'
    r'(?P<value>(?:[a-zäöüß]+(?:e|er|en|es)[ \t]+){0,2}[A-ZÄÖÜ][\w-]*(?:[ \t]+[A-ZÄÖÜ][\w-]*)?)'
    r'(?(job)|' + _STATEMENT_END + r')', re.MULTILINE
)
_PARENT_PROFESSION_LABEL_PATTERN = re.compile(
    r'(?i:\bberuf[ \t]+(?:der[ \t]+|des[ \t]+)?(?:mutter|vaters?|eltern|angehörigen|angehoerigen)[ \t]*[:=][ \t]*)'
    r'(?P<value>(?:[a-zäöüß]+(?:e|er|en|es)[ \t]+){0,2}[A-ZÄÖÜ][\wäöüß-]*(?:[ \t]+[A-ZÄÖÜ][\wäöüß-]*)?)'
)
_PARENT_PROFESSION_PATTERNS = (
    _PARENT_PROFESSION_PATTERN,
    _PARENT_PROFESSION_SIMPLE_PATTERN,
    _PARENT_PROFESSION_LABEL_PATTERN,
)
_ARTICLE = r'(?:(?i:k?ein(?:e[nmrs]?)?|die|der|dem|den|das)[ \t]+)?'
_ADJECTIVES = (
    r'(?:(?!(?:wegen|gegen|neben|ohne|zwischen|über|unter|hinter|aber|oder|immer|wieder)\b)'
    r'[a-zäöüß-]+e[nmrs]?[ \t]+){0,3}'
)
_ICD_CODE = r'(?:ICD[ \t-]*(?:10|11)?[ \t:-]*)?[A-Z]\d{2}\.\d{1,2}'
_DISEASE = _ADJECTIVES + (
    r'(?:' + _ICD_CODE + r'|'
    r'(?:ADHS|ADS|Autismus|Epilepsie|Asthma|Depression|Chorea(?:[ \t]+Huntington)?|Huntington|Schizophrenie|'
    r'Diabetes(?:[ \t]+mellitus)?(?:[ \t]+Typ[ \t]+\w+)?|Migräne|Krebs|Herzfehler|'
    r'Alzheimer|Demenz|Parkinson)(?:en|s)?|'
    r'(?:[A-ZÄÖÜ][\w-]*)?(?:[Ee]rkrankung|[Ss]törung|[Kk]rankheit|[Ss]yndrom)(?:en|e|s)?|'
    r'[A-ZÄÖÜ][\w-]+(?:itis|krebs))(?![\w-])'
)
_LIST_SEPARATOR = r'(?:[ \t]*,[ \t]*|[ \t]+(?:und|oder|sowie)[ \t]+)' + _ARTICLE
_DISEASES = _DISEASE + r'(?:' + _LIST_SEPARATOR + _DISEASE + r')*(?!' + _LIST_SEPARATOR + _DISEASE + r')'
_CONDITION = _ADJECTIVES + r'(?:' + _ICD_CODE + r'|[A-ZÄÖÜ][\w-]*(?:[ \t]+[A-ZÄÖÜ][\w-]*)?)'
_CONDITIONS = (
    r'(?:' + _CONDITION + r'(?:' + _LIST_SEPARATOR + _CONDITION + r')+' + _STATEMENT_END + r'|' + _CONDITION + r')'
)
_SUFFER = r'[ \t]+(?i:leidet|litt|leiden|litten|erkrankte?n?)(?:[ \t]+[^.,;:!?\r\n]{1,40}?)?[ \t]+'
_FAMILY_HEALTH_PATTERNS = tuple(re.compile(pattern, re.MULTILINE) for pattern in (
    _KIN + _KIN_ATTRIBUTE + _SUFFER + r'an[ \t]+' + _ARTICLE + r'(?P<value>' + _CONDITIONS + r')',
    _KIN + _KIN_ATTRIBUTE + _SUFFER + r'unter[ \t]+' + _ARTICLE + r'(?P<value>' + _DISEASES + r')',
    _KIN + _KIN_ATTRIBUTE + r'[ \t]+(?i:hat|hatte|haben|hatten)[ \t]+(?:(?:auch|selbst|ebenfalls|vermutlich)[ \t]+)?'
    + _ARTICLE + r'(?P<value>' + _DISEASES + r')' + _STATEMENT_END,
    _KIN + _KIN_ATTRIBUTE + r'[ \t]+(?i:ist|war|starb)[ \t]+an[ \t]+' + _ARTICLE + r'(?P<value>' + _DISEASES + r')',
    r'(?i:\bbei(?:m|[ \t]+(?:der|dem|den))?[ \t]+' + _KIN_ANY_CASE + r')' + _KIN_ATTRIBUTE
    + r'[ \t]+(?:wurden?|ist|war|sind)[ \t]+(?:(?:im[ \t]+Jahr[ \t]+)?\d{4}[ \t]+)?' + _ARTICLE
    + r'(?P<value>' + _CONDITIONS + r')[ \t]+diagnostiziert\b',
    r'(?i:\bdiagnose[ \t]+(?:beim|bei[ \t]+der|bei[ \t]+dem|des|der)[ \t]+' + _KIN_ANY_CASE + r')' + _KIN_ATTRIBUTE
    + r'[ \t]*[:=][ \t]*' + _ARTICLE + r'(?P<value>' + _CONDITIONS + r')',
    r'(?i:(?<!\w)(?:(?:der|die)[ \t]+)?' + _KIN_ANY_CASE + r')' + _KIN_ATTRIBUTE + r'[ \t]*[:=][ \t]*' + _ARTICLE
    + r'(?P<value>' + _DISEASES + r')' + _STATEMENT_END,
    r'(?<![\w-])(?P<value>' + _DISEASES + r')[ \t]+(?i:beim|bei[ \t]+(?:der|dem|den))[ \t]+(?i:' + _KIN_ANY_CASE + r')',
))


def _append_unique(target: List[str], value: str) -> None:
    value = value.strip()
    if value and value not in target:
        target.append(value)


def _whitelist_patterns(whitelist: Iterable[str]) -> List["re.Pattern"]:
    patterns = []
    for value in whitelist:
        value = value.strip()
        if not value:
            continue
        title_prefix = ""
        name = value
        salutation = re.match(r"(?i)^(Frau|Herr|Fr\.|Hr\.)\s+", name)
        if salutation:
            name = name[salutation.end():]
            title_prefix = r"(?:(?:Frau|Herr|Fr\.|Hr\.)\s+)?"

        degree = r"(?:med|phil|jur|dent)\.|rer\.\s*nat\."
        academic = re.match(rf"(?i)^(Prof\.)\s+(Dr\.(?:\s+(?:{degree}))?)\s+", name)
        doctor = re.match(rf"(?i)^(Dr\.(?:\s+(?:{degree}))?)\s+", name)
        professor = re.match(r"(?i)^(Prof\.)\s+", name) if not academic else None
        if academic:
            name = name[academic.end():]
            title_prefix += r"(?:(?:Frau|Herr|Fr\.|Hr\.)\s+)?Prof\.\s+Dr\.(?:\s+(?:med|rer\.?\s*nat|phil|jur|dent)\.)?\s+"
        elif doctor:
            name = name[doctor.end():]
            title_prefix += r"(?:(?:Frau|Herr|Fr\.|Hr\.)\s+)?Dr\.(?:\s+(?:med|rer\.?\s*nat|phil|jur|dent)\.)?\s+"
        elif professor:
            name = name[professor.end():]
            title_prefix += r"(?:(?:Frau|Herr|Fr\.|Hr\.)\s+)?Prof\.(?:\s+Dr\.)?\s+"

        if (not title_prefix and _looks_like_person_name(name)
                and not _is_non_person_ner_candidate(name)):
            title_prefix = r"(?:(?:Frau|Herr|Fr\.|Hr\.)\s+)?"

        escaped = r"\s+".join(re.escape(part) for part in re.split(r"\s+", name))
        if "@" in value:
            left, right = r"(?<![\w.%+-])", r"(?![\w.-])"
        elif "." in name and " " not in name:
            left, right = r"(?<![\w.-])", r"(?![\w.-])"
        else:
            left, right = r"(?<!\w)", r"(?!\w)"
        patterns.append(re.compile(left + title_prefix + escaped + right, re.IGNORECASE))
    return patterns


def _is_fully_whitelisted(value: str, whitelist: Iterable[str]) -> bool:
    candidate = value.strip().strip("\t\r\n ,;:!?")
    return bool(candidate and any(pattern.fullmatch(candidate) for pattern in _whitelist_patterns(whitelist)))


def _whitelist_spans(text: str, whitelist: Iterable[str]) -> List[Tuple[int, int]]:
    return [match.span() for pattern in _whitelist_patterns(whitelist) for match in pattern.finditer(text)]


def _unprotected_segments(text: str, protected_spans: Iterable[Tuple[int, int]]) -> List[str]:
    merged = []
    for start, end in sorted(protected_spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    segments = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            segments.append(text[cursor:start])
        cursor = max(cursor, end)
    if cursor < len(text):
        segments.append(text[cursor:])
    result = []
    for segment in segments:
        residual = SENSITIVE_ID_LABEL_PATTERN.sub("", segment)
        residual = SENSITIVE_CONTACT_LABEL_PATTERN.sub("", residual)
        residual = SENSITIVE_PERSON_LABEL_PATTERN.sub("", residual)
        if re.search(r"[\w@]", residual):
            result.append(segment)
    return result


def _extract_labeled_id_values(text: str, whitelist: Iterable[str] = ()) -> List[str]:
    values = []
    allowed_patterns = _whitelist_patterns(whitelist)
    for match in SENSITIVE_ID_VALUE_PATTERN.finditer(text):
        value = re.split(r"(?:^|\s+)[a-zäöüß]{2,}(?!\w)", match.group("value"))[0]
        value = value.strip(" \t:#=-–").rstrip(" .")
        if "…" not in value and len(re.findall(r"\d", _DATE_OR_TIME_PATTERN.sub(" ", value))) < 4:
            number = re.search(r"\d(?:[ ./-]?\d){5,}", _DATE_OR_TIME_PATTERN.sub(" ", match.group("value")))
            value = number.group(0) if number else ""
        if value and not any(pattern.fullmatch(value) for pattern in allowed_patterns):
            _append_unique(values, value)
    for match in REGISTER_ID_VALUE_PATTERN.finditer(text):
        value = match.group("value").strip()
        if not any(pattern.fullmatch(value) for pattern in allowed_patterns):
            _append_unique(values, value)
    return values


def _valid_personal_date(value: str) -> bool:
    numeric_formats = ("%d.%m.%Y", "%d.%m.%y", "%d/%m/%Y", "%d/%m/%y",
                       "%d-%m-%Y", "%d-%m-%y", "%Y-%m-%d")
    for fmt in numeric_formats:
        try:
            datetime.strptime(value, fmt)
            return True
        except ValueError:
            pass
    month_names = {
        "jan": 1, "januar": 1, "feb": 2, "februar": 2,
        "märz": 3, "maerz": 3, "apr": 4, "april": 4, "mai": 5,
        "jun": 6, "juni": 6, "jul": 7, "juli": 7,
        "aug": 8, "august": 8, "sep": 9, "september": 9,
        "okt": 10, "oktober": 10, "nov": 11, "november": 11,
        "dez": 12, "dezember": 12,
    }
    match = re.fullmatch(r"(?i)(\d{1,2})\.\s*([a-zäöü]+)\s+(\d{4})", value.strip())
    if not match:
        return False
    month = month_names.get(match.group(2).casefold())
    if not month:
        return False
    try:
        datetime(int(match.group(3)), month, int(match.group(1)))
        return True
    except ValueError:
        return False


def _family_health_matches(text: str) -> List["re.Match"]:
    matches = []
    for pattern in _FAMILY_HEALTH_PATTERNS:
        for match in pattern.finditer(text):
            start, end = match.span("value")
            if not any(start < other.end("value") and other.start("value") < end for other in matches):
                matches.append(match)
    return sorted(matches, key=lambda match: match.start())


def _family_health_value_match(text: str):
    return next(iter(_family_health_matches(text)), None)


def _is_markdown_table_header_or_separator(line: str) -> bool:
    stripped = line.strip()
    if not (stripped.startswith("|") and stripped.endswith("|")):
        return False
    cells = [cell.strip() for cell in stripped.strip("|").split("|")]
    if len(cells) < 2:
        return False
    if all(re.fullmatch(r":?-{2,}:?", cell) for cell in cells):
        return True
    header_terms = {
        "name", "vorname", "nachname", "geburtsdatum", "datum", "adresse",
        "anschrift", "telefon", "telefonnummer", "kontakt", "status",
        "bereich", "thema", "maßnahme", "massnahme", "zeitraum",
    }
    normalized = {re.sub(r"[^a-zäöüß]", "", cell.casefold()) for cell in cells}
    return bool(normalized & header_terms) and all(
        cell and not re.search(r"\d|@", cell) for cell in cells
    )


def _coarse_age_range(value: str) -> str:
    match = re.search(r'(?i)(\d{1,2})\s*[;,]\s*\d{1,2}(?:\s*Jahren?)?', value)
    if not match:
        match = re.search(r'(?i)(\d{1,2})\s*Jahren?', value)
    if match:
        years = int(match.group(1))
    else:
        months = re.search(r'(?i)(\d{1,3})\s*Monaten?', value)
        years = int(months.group(1)) // 12 if months else 0
    return f"{years}–{years + 1} Jahre"


def _contextual_sensitive_values(text: str, whitelist: Iterable[str] = ()) -> Dict[str, List[str]]:
    found = {key: [] for key in (
        "person_dates", "ages", "genetics", "parent_professions", "family_health",
        "sensitive_lines",
    )}

    sentence_boundary = re.compile(r'(?<=[!?;])\s+|(?<!\d)\.\s+(?=[A-ZÄÖÜ])|[\r\n]+')
    for clause in sentence_boundary.split(text):
        for match in _PERSONAL_DATE_VALUE_PATTERN.finditer(clause):
            context = clause[max(0, match.start() - 48):min(len(clause), match.end() + 24)]
            if (_valid_personal_date(match.group(0))
                    and _PERSON_DATE_CONTEXT_PATTERN.search(context)
                    and not _REPORT_PERIOD_CONTEXT_PATTERN.search(context)):
                _append_unique(found["person_dates"], match.group(0))

    for match in _AGE_VALUE_PATTERN.finditer(text):
        value = match.group(0)
        preceding = text[max(0, match.start() - 40):match.start()]
        following = text[match.end():min(len(text), match.end() + 12)]
        context_match = re.search(
            r'(?i)\b(?P<context>im\s+alter\s+von|alter|lebensalter|mit)\s*[:=]?\s*$', preceding
        )
        has_leading_age_context = bool(context_match)
        if context_match and context_match.group("context").casefold() == "mit":
            has_explicit_age_unit = bool(re.search(r'(?i)\b(?:Jahren?|Monaten?)\b', value))
            same_clause_tail = re.split(r'[.!?;\n]', text[match.end():], maxsplit=1)[0][:48]
            has_quantity_context = bool(_AGE_QUANTITY_CONTEXT_PATTERN.search(same_clause_tail))
            has_leading_age_context = (has_explicit_age_unit and not has_quantity_context
                                       and not re.match(r"[ ][A-ZÄÖÜ]", following))
        if has_leading_age_context or _AGE_TRAILING_CONTEXT_PATTERN.search(following):
            _append_unique(found["ages"], value)

    for pattern in _GENETIC_PATTERNS:
        for match in pattern.finditer(text):
            _append_unique(found["genetics"], match.group(0))
            prefix = text[max(0, match.start() - 20):match.start()]
            gene = re.search(r'(?i)(?<!\w)([A-Z][A-Z0-9]{1,10})\s+$', prefix)
            if gene:
                _append_unique(found["genetics"], gene.group(1) + " " + match.group(0))

    for pattern in _PARENT_PROFESSION_PATTERNS:
        for match in pattern.finditer(text):
            _append_unique(found["parent_professions"], match.group(0).strip())

    for match in _family_health_matches(text):
        _append_unique(found["family_health"], match.group(0))

    lines = [line.strip() for line in text.splitlines() if line.strip()]
    line_counts: Dict[str, int] = {}
    for line in lines:
        line_counts[line] = line_counts.get(line, 0) + 1
    contact_marker = SENSITIVE_CONTACT_LABEL_PATTERN
    allowed = [value.casefold() for value in whitelist if value]
    for line in lines:
        has_email = bool(EMAIL_PATTERN.search(line) or ("@" in line and OCR_EMAIL_PATTERN.search(line)))
        has_phone = bool(PHONE_PATTERN.search(line) or _labeled_phones(line))
        has_street = bool(_find_street_addresses(line))
        has_domain = bool(OCR_DOMAIN_PATTERN.search(line))
        signals = sum((has_email, has_phone, has_street, has_domain, bool(_extract_labeled_id_values(line))))
        nonspace = [char for char in line if not char.isspace()]
        special_ratio = (sum(not char.isalnum() for char in nonspace) / len(nonspace)) if nonspace else 0
        repeated_ocr_signature = (
            not _is_markdown_table_header_or_separator(line)
            and line_counts[line] > 1 and len(nonspace) >= 14
            and re.search(r"(?:[^\W\d_][^\w\s]){4}", line)
        )
        protected_spans = _whitelist_spans(line, allowed)
        official_domains = _OFFICIAL_EMAIL_DOMAIN_LABELS
        allowed_values = {value.casefold().strip() for value in allowed if value.strip()}
        for pattern in (EMAIL_PATTERN, OCR_EMAIL_PATTERN):
            for match in pattern.finditer(line):
                email = match.groupdict().get("email") or match.group(0)
                compact = re.sub(r"\s+", "", email).casefold()
                domain = compact.rsplit("@", 1)[-1] if "@" in compact else ""
                if (domain.split(".", 1)[0] in official_domains
                        or compact in allowed_values or domain in allowed_values):
                    protected_spans.append(match.span("email") if "email" in match.groupdict() else match.span())
        starts_contact_field = bool(re.match(
            r'(?i)^\s*(?:kontakt|e\s*[- ]?mail|email|tel(?:efon)?|fax|mobil|telefax|durchwahl)\s*[:.@]', line
        ))
        contact_value = has_email or has_phone or has_street or has_domain
        marked_contact_line = bool(contact_marker.search(line)) and (
            (has_street and contact_value)
            or (starts_contact_field and (has_email or has_domain))
        )
        multi_signal_line = has_street and signals >= 2 and special_ratio >= 0.08
        is_sentence = bool(re.search(r"(?:(?<!\S)[a-zäöüß]{2,},?[ \t]+){3}", line))
        if (((marked_contact_line or multi_signal_line) and not is_sentence and not _has_content_beside_contact(line))
                or repeated_ocr_signature):
            for segment in _unprotected_segments(line, protected_spans):
                _append_unique(found["sensitive_lines"], segment)
        ocr_email_spans = ([match.span("email") for match in OCR_EMAIL_PATTERN.finditer(line)]
                           if "@" in line else [])
        for match in OCR_DOMAIN_PATTERN.finditer(line):
            if any(start <= match.start("domain") and match.end("domain") <= end
                   for start, end in ocr_email_spans):
                continue
            domain = match.group("domain")
            if domain.split(".", 1)[0].casefold() in _OFFICIAL_EMAIL_DOMAIN_LABELS:
                continue
            if any(domain.casefold() == value.casefold() or domain.casefold().endswith("." + value.casefold())
                   for value in allowed):
                continue
            _append_unique(found.setdefault("domains", []), domain)
        for match in URL_DOMAIN_PATTERN.finditer(line):
            domain = match.group("host") or match.group("www")
            label = domain.removeprefix("www.").removeprefix("WWW.").split(".", 1)[0].casefold()
            if label in _OFFICIAL_EMAIL_DOMAIN_LABELS or any(
                    domain.casefold() == value.casefold() or domain.casefold().endswith("." + value.casefold())
                    for value in allowed):
                continue
            _append_unique(found.setdefault("domains", []), domain)

    for value in _labeled_phones(text):
        _append_unique(found.setdefault("phones", []), value)

    for match in OCR_EMAIL_PATTERN.finditer(text) if "@" in text else ():
        value = match.group("email").strip()
        compact = re.sub(r"\s+", "", value)
        domain = compact.rsplit("@", 1)[-1].casefold() if "@" in compact else ""
        distorted = bool(re.search(r"\s|[01]", value))
        whitelisted = any(
            compact.casefold() == item.casefold() or domain == item.casefold()
            for item in allowed
        )
        official = domain.split(".", 1)[0] in _OFFICIAL_EMAIL_DOMAIN_LABELS
        if "@" in value and distorted and not whitelisted and not official:
            _append_unique(found.setdefault("ocr_emails", []), value)

    return found

# Straßenadressen: "Musterstr. 5", "Hauptstraße 123a", "Am Waldweg 7 b",
# optional gefolgt von ", PLZ Ort" (z.B. aus Tabellenzellen "Beispielstr. 4, 00000 Beispielort").
# HINWEIS: Deckt NICHT den Fall zweier direkt aneinandergereihter PLZ/Ort-Angaben
# in einer Zelle ab (OCR-Artefakt bei zusammengefuehrten Tabellenspalten) --
# dort bleibt nur die erste Ort-Angabe erfasst.
# "Beispielring 12 Hinterhaus, 00000 Beispielort": gehört zur Anschrift, anders als "Sportplatz 2 Runden".
_HOUSE_PART = (
    r'(?:(?:hinter|vorder|seiten|garten|neben|quer|rück)(?:haus|gebäude|flügel|eingang)|(?:erd|ober|unter|dach)geschoss|'
    r'souterrain|aufgang|eingang|wohnung|whg\.?|haus|(?:\d{1,2}\.[ \t]*)?(?:og|ug|eg|dg|stock|etage))(?![\wäöüß])'
)
STREET_PATTERN = re.compile(
    r'(?<!\w)(?:'
    r'[A-ZÄÖÜ][a-zäöüß]{0,59}(?:(?:str\.|stra(?:ß|ss)e|gasse|allee)[ \t]*\d{1,4}(?:[ \t]?[a-z](?![a-zäöüß]))?(?![\da-zäöüß])|'
    r'(?:weg|platz|ring|damm|ufer|berg|tal|hof|feld|wiese|grund|rain|steig|pfad)[ \t]*'
    r'\d{1,4}(?:[ \t]?[a-z](?![a-zäöüß]))?(?![\da-zäöüß])(?![ \t]*(?:(?:km|mal|min|x)\b|(?!' + _HOUSE_PART + r')(?-i:[A-ZÄÖÜ][a-zäöüß]))))'
    r'(?:(?:[ \t]*,?[ \t]*' + _HOUSE_PART + r'(?:[ \t]+(?:links|rechts|mitte|\d{1,3}|[a-z])(?![\wäöüß]))?){0,3}[ \t]*,[ \t]*\d{5}[ \t]+[A-ZÄÖÜ][a-zäöüß]+(?:[ \t\-](?-i:[A-ZÄÖÜ])[a-zäöüß]+)?)?'  # optional ", PLZ Ort"
    r')',
    re.IGNORECASE
)


_COUNTED_WORD_PATTERN = re.compile(
    r"(?:quar|digi|to|men|den|fron|horizon|kapi|hospi)tal|"
    r"(?:handlungs|lern|wort|spiel|arbeits|entwicklungs|förder|aufgaben|themen|tätigkeits|berufs|bildungs|einsatz|"
    r"beobachtungs|kompetenz|sprach|bild|such|text|eingabe|antwort|daten|zahlen|test|um|blick|problem)feld|"
    r"(?:arbeits|sitz|steh|steck|stell|park|therapie|warte|start|listen|tabellen|gruppen)platz|"
    r"(?:lösungs|rechen|lern|denk|therapie|förder|um|aus|flucht)weg|lernpfad|"
    r"(?:hinter|vorder|unter|beweg)grund|terrain|monitoring", re.IGNORECASE)


def _has_content_beside_contact(line: str) -> bool:
    for address in _find_street_addresses(line):
        line = line.replace(address, " ")
    for pattern in (EMAIL_PATTERN, OCR_EMAIL_PATTERN, PHONE_PATTERN, OCR_DOMAIN_PATTERN, SENSITIVE_CONTACT_LABEL_PATTERN):
        line = pattern.sub(" ", line)
    return len(re.findall(r"[^\W\d_]{4,}", line)) >= 4


def _find_street_addresses(text: str) -> List[str]:
    values = []
    seen = set()
    window, overlap = 512, 160
    for line in text.splitlines() or [text]:
        if len(line) <= window:
            chunks = (line,)
        else:
            step = window - overlap
            chunks = (line[start:start + window] for start in range(0, len(line), step))
        for chunk in chunks:
            for match in STREET_PATTERN.finditer(chunk):
                value = match.group(0).strip()
                if "," not in value and _COUNTED_WORD_PATTERN.fullmatch(re.split(r"[\s\d]", value)[0]):
                    continue
                if value and value not in seen:
                    seen.add(value)
                    values.append(value)
    return values

# Institutionsnamen (Schulen, Kliniken, Einrichtungen) + Ortsnamen
# Erkennt z.B. "Beispielschule Beispielort", "Rehaklinik Musterdorf"
INSTITUTION_PATTERN = re.compile(
    r'(?:[A-ZÄÖÜ][a-zäöüß]{2,}(?:schule|klinik|heim|werkstatt|zentrum|praxis|kindergarten|kita|hort|internat|wohnheim|wohngruppe|tagesstaette|foerderzentrum))(?=(?:s|es|en|n)?(?![a-zäöüß]))'
    r'(?:[ \t]+[A-ZÄÖÜ][a-zäöüß]+){0,2}',
    re.UNICODE
)
_GENERIC_INSTITUTION_LABELS = {
    "grundschule", "hauptschule", "realschule", "gesamtschule", "berufsschule",
    "kinderklinik", "klinik", "kindergarten", "kita", "hort", "heim",
    "werkstatt", "zentrum", "praxis", "internat", "wohnheim", "wohngruppe",
    "arztpraxis", "ergotherapiepraxis", "pflegedienst", "förderzentrum",
    "sozialpädiatrisches zentrum", "vorschule",
}
_BARE_INSTITUTION_WORDS = {
    "förderschule", "gemeinschaftsschule", "werkrealschule", "musikschule", "tagesklinik",
    "pflegeheim", "kinderheim", "autismuszentrum", "therapiezentrum",
    "einkaufszentrum", "bewegungszentrum", "sprachzentrum", "jugendzentrum", "familienzentrum", "stadtzentrum",
    "gemeindezentrum", "gesundheitszentrum", "beratungszentrum", "lernzentrum", "sportzentrum", "rechenzentrum",
    "holzwerkstatt", "lernwerkstatt", "schreibwerkstatt", "fahrradwerkstatt", "autowerkstatt",
    "hausarztpraxis", "kinderarztpraxis", "zahnarztpraxis", "facharztpraxis", "logopädiepraxis",
    "augenklinik", "fachklinik", "rehaklinik", "uniklinik", "universitätsklinik",
    "hochschule", "volkshochschule", "fahrschule", "sonderschule", "mittelschule", "privatschule", "regelschule",
    "schwimmschule", "tanzschule", "sprachschule", "ganztagsschule", "seniorenheim", "altenheim", "altersheim",
    "tierheim", "eigenheim", "waldkindergarten", "schulkindergarten", "regelkindergarten", "schülerhort",
}


def _is_generic_institution(value: str) -> bool:
    word = value.casefold().strip()
    return word in _GENERIC_INSTITUTION_LABELS


def _institution_name_end(value: str) -> str:
    words = value.split()
    if not words:
        return ""
    anchor, tail = words[0], words[1:]
    if _is_generic_institution(anchor):
        return ""
    if not tail or _is_common_german_word(tail[0]):
        return "" if anchor.casefold() in _BARE_INSTITUTION_WORDS else anchor
    if tail[0].casefold() in {"bad", "sankt"} and len(tail) > 1:
        return " ".join((anchor, *tail[:2]))
    return " ".join((anchor, tail[0]))

# Personennamen in Tabellenzeilen (Teilnehmerlisten, Gruppen-Protokolle):
# Faengt Zeilen wie "Timon Ackerknecht | Teilt seine technische Expertise..."
# oder "Amara Wanjiru Osei Boateng | Sehr fixiert auf Essen...".
# Eng verankert (Zeilenanfang + 2-4 grossgeschriebene Woerter + unmittelbar
# gefolgt von einem Tabellen-Trennzeichen), um Falsch-Positive bei normaler
# (grossschreibungsreicher) deutscher Fliesstext-Prosa zu vermeiden.
# Erfasst KEINE explizit uebergebenen Namen (Klient/Eltern) -- das ist die
# einzige automatische Erkennung fuer unbekannte Drittpersonen (z.B. andere
# Kinder in Gruppenprotokollen), die sonst nirgends erfasst werden.
TABLE_ROW_NAME_PATTERN = re.compile(
    r'^([A-ZÄÖÜ][a-zäöüß]+(?:[\s\-][A-ZÄÖÜ][a-zäöüß]+){1,3})\s*[|\t]',
    re.MULTILINE
)

_CONTACT_PERSON_LABEL = re.compile(
    r"(?i)^(?:(?:notfall)?kontakt(?:person)?|ansprechpartner(?:in)?|ansprechperson|bezugsperson|name|(?:kindes)?(?:mutter|vater)|"
    r"eltern(?:teil)?|sorgeberechtigte[rn]?|betreuer(?:in)?|leitung)(?![\wäöüß])[ \t]*:?[ \t]*"
)
_FULL_NAME = re.compile(
    r"[A-ZÄÖÜ][a-zäöüß]+(?:-[A-ZÄÖÜ][a-zäöüß]+)?"
    r"(?:[ \t]+(?:(?:von|van|der|den|de|zu|zur|zum|da|di|del|al|el|la|le)[ \t]+){0,2}[A-ZÄÖÜ][a-zäöüß]+(?:-[A-ZÄÖÜ][a-zäöüß]+)?){1,3}"
)


def _contact_line_names(text: str) -> List[str]:
    """Vor- und Nachname in einer Kontaktzeile, auch wenn die Namenserkennung sie übersieht.

    "Kontakt: Mareike Sonntag, Lindenweg 4, Tel. ..., Schulbegleitung ...": Steht viel Inhalt daneben, wird nicht die
    ganze Zeile ersetzt, und der Name bliebe stehen. Gesucht wird nur hinter einer Beschriftung, im ersten Feld der
    Zeile oder mit bekanntem Vornamen; "Tel. ..., Diagnose Autismus" bleibt.
    """
    names: List[str] = []
    for line in text.splitlines():
        if not (PHONE_PATTERN.search(line) or EMAIL_PATTERN.search(line) or _labeled_phones(line)
                or _find_street_addresses(line)):
            continue
        for index, part in enumerate(re.split(r"[,;]", line)):
            field = part.strip()
            value = _CONTACT_PERSON_LABEL.sub("", field)
            if not _FULL_NAME.fullmatch(value) or _find_street_addresses(value):
                continue
            words = value.split()
            # "Diagnose Autismus", "Praxis Ergotherapie" sind keine Namen, "Mareike Sonntag" schon.
            common = any(_is_common_german_word(word, text) and word.casefold() not in _CALENDAR_WORDS for word in words)
            if (words[0].casefold() in DEUTSCHE_VORNAMEN_M | DEUTSCHE_VORNAMEN_W
                    or (index == 0 or value != field) and not common):
                _append_unique(names, value)
    return names


# Private E-Mail-Domains (nicht-berufliche)
_PRIVATE_EMAIL_DOMAINS = {
    "gmail.com", "gmx.de", "gmx.net", "web.de", "yahoo.de", "yahoo.com",
    "hotmail.com", "hotmail.de", "outlook.com", "outlook.de", "live.de",
    "live.com", "t-online.de", "freenet.de", "arcor.de", "aol.com",
    "icloud.com", "me.com", "mail.de", "email.de", "posteo.de",
    "kabelbw.de", "kabelmail.de", "vodafone.de", "o2online.de",
    "unitymedia.de", "1und1.de", "ionos.de",
    "example.org", "example.com", "invalid", "test",
}


def _is_private_email_domain(domain: str) -> bool:
    """True if the domain itself or any of its subdomains is a known private domain."""
    return domain in _PRIVATE_EMAIL_DOMAINS or any(
        domain.endswith("." + d) for d in _PRIVATE_EMAIL_DOMAINS
    )


# ═══════════════════════════════════════════════════════════════
# Personennamen-Erkennung (spaCy NER, mehrsprachig)
# ═══════════════════════════════════════════════════════════════

# DE- und EN-Modell kombiniert: Klienten/Familien in diesem Kontext haben oft
# nicht-deutsche Namen (frankophon, afrikanisch, etc.), die ein rein deutsches
# NER-Modell seltener zuverlaessig als PERSON erkennt.
NER_MODELS = ("de_core_news_lg", "en_core_web_lg")
_NER_PERSON_LABELS = {"PER", "PERSON"}
_NER_KEEP_COMPONENTS = {"tok2vec", "tagger", "ner"}

# Sicherheits-Obergrenze: Ein einzelnes klientenbezogenes Dokument (Protokoll,
# Hilfeplan, Gruppenprotokoll) erwaehnt realistisch nur eine Handvoll Personen.
# Weit mehr Treffer deuten auf generisches Referenzmaterial (Fachbuch, Spiele-
# sammlung mit zitierten Autoren) oder fehlerhafte Text-Extraktion hin -- in
# dem Fall NICHT blind Dutzende/Hunderte Fake-Namen erzeugen (Korruptions-
# risiko bei ueberlappenden Ersetzungen), sondern das Dokument ueberspringen.
_NER_MAX_NAMES_PER_CHUNK = 60

# Deutsche Fuellwoerter/Praepositionen -- tauchen sie MITTEN in einem erkannten
# "Namen" auf, ist die Entitaetsgrenze falsch (typisches Symptom bei fehl-
# uebertragenen NER-Modellen, z.B. englisches Modell auf deutschem Fliesstext).
_NER_MID_SPAN_STOPWORDS = {
    "der", "die", "das", "des", "dem", "den", "und", "oder", "im", "am",
    "zu", "zur", "zum", "auf", "in", "an", "bei", "mit", "von", "vom",
    "fuer", "für", "ueber", "über", "unter", "durch", "ohne", "gegen", "um",
    "ist", "sind", "war", "hat", "eine", "einen", "einer",
}

# Generische Rollenbegriffe (Klient/Patient/Angehoerige) -- werden von NER
# gelegentlich als PERSON erkannt, sind aber KEINE identifizierenden Namen,
# sondern gewoehnliche deutsche Substantive. Client-unabhaengig, gilt fuer
# jeden Foerderbericht.
_NER_GENERIC_ROLE_NOUNS = {
    "klient", "klienten", "klientin", "klientinnen",
    "patient", "patienten", "patientin", "patientinnen",
    "kind", "kinder", "junge", "jungen", "mädchen",
    "schüler", "schülerin", "schülerinnen",
    "mutter", "vater", "eltern", "bruder", "schwester", "geschwister",
    "therapeut", "therapeutin", "betreuer", "betreuerin",
    "lehrer", "lehrerin", "mitarbeiter", "mitarbeiterin",
}


def _looks_like_person_name(name: str) -> bool:
    """
    Grobe Plausibilitaetsprüfung fuer einen von NER erkannten "Personennamen".

    Faengt falsche Entitaetsgrenzen ab (z.B. wenn ein Modell eine ganze
    mehrzeilige Phrase oder einen zusammengesetzten Fachbegriff faelschlich
    als EIN Name erkennt) -- typisches Symptom, wenn das englische Modell
    auf deutschem Fliesstext angewendet wird.
    """
    name = name.strip()
    if not name or len(name) > 40 or "\n" in name or "\t" in name:
        return False
    words = name.split()
    if not (1 <= len(words) <= 4):
        return False
    for word in words:
        cleaned = word.strip(".,;:!?()[]{}\"'-")
        if not cleaned:
            return False
        if cleaned.lower() in _NER_MID_SPAN_STOPWORDS:
            return False
        if not cleaned[0].isupper():
            return False
    if len(words) == 1 and words[0].lower() in _NER_GENERIC_ROLE_NOUNS:
        return False
    return True


# Rollenbegriffe, die NER gern als Namensbestandteil mitnimmt ("Freund Tim",
# "Mutter Erika"): fuehrend abschneiden, der Rest ist der eigentliche Name.
_NER_LEADING_ROLE_NOUNS = _NER_GENERIC_ROLE_NOUNS | {
    "freund", "freundin", "onkel", "tante", "oma", "opa", "nachbar", "nachbarin",
    "cousin", "cousine", "kollege", "kollegin", "sohn", "tochter",
}

# Gewoehnliche deutsche Woerter, die NER (v. a. das EN-Modell auf deutschem
# Fliesstext) als PERSON markiert. Ersetzung zerstoert den Satz ("Im Person008
# sagte ...") ohne Datenschutzgewinn. Gilt nur fuer EINZELWORT-Treffer ohne
# Anrede; erweiterbar.
_NER_COMMON_WORDS = {
    "alltag", "anziehen", "ausziehen", "daheim", "zuständig", "zustaendig", "situationen",
    "freizeit", "verhalten", "essen", "spielen", "lernen", "schlafen", "waschen",
    "wahrnehmung", "kommunikation", "sprache", "schule", "kindergarten", "beispiele",
    "anlage", "aktendeckblatt", "arztbrief", "familie",
    # Fachbegriffe aus Foerderberichten (PB-15): sonst werden sie zu "Person00X" und das Cloud-Modell
    # bekommt kaum Fachinhalt
    "fortschritte", "feinmotorik", "grobmotorik", "motorik", "sozialverhalten",
    "ziele", "lesen", "schreiben", "üben", "grundschule", "jugendamt", "klasse", "konzept", "termine",
    "alzheimer", "asperger", "autismus", "parkinson", "tourette",
}
# Endungen/Kopfwoerter typischer Gattungsbegriffe aus Foerderberichten. Bewusst
# KEIN "-lich"/"-ig" (Nachnamen wie Ehrlich, Hennig).
_NER_COMMON_SUFFIXES = ("ung", "ungen", "heit", "keit", "schaft", "tion", "tionen", "ismus", "tät")
_NER_COMMON_HEADS = (
    "bericht", "protokoll", "gespräch", "plan", "zeitraum", "therapie",
    "diagnostik", "gutachten", "bescheid", "antrag", "verlauf",
    "gespraech", "situation", "situationen",
)

# Anrede/Titel + Name: deterministisch, unabhaengig vom NER-Modell (NER verfehlt
# Nachnamen, die auch Gattungsbegriffe sind, z. B. "Frau Beispiel").
_TITLED_NAME_RE = re.compile(
    rf"(?<!\w)(?P<title>{_TITLE_START}(?:\s+{_TITLE})*)"
    r"\s+(?!(?:Frau|Herrn?|Dr|Prof|PD|Dipl)\b)(?P<n1>[A-ZÄÖÜ][a-zäöüß]+(?:-[A-ZÄÖÜ][a-zäöüß]+)?)"
    r"(?:[ \t]+(?P<n2>[A-ZÄÖÜ][a-zäöüß]+(?:-[A-ZÄÖÜ][a-zäöüß]+)?))?"
)


# Artikel/Praepositionen, die ein Substantiv einleiten. Eine Endung wie "-ung" allein belegt kein
# Substantiv (Nachname "Hartung"); erst ein Vorkommen MIT solchem Vorwort ("bei der Begruessung").
_NOUN_CONTEXT_RE = (
    r"(?:der|die|das|dem|den|des|ein|eine|einer|einen|einem|im|am|zum|zur|beim|vom|ins|"
    r"bei|mit|nach|von|durch|fuer|für|ohne|unsere|unser|seine|sein|ihre|ihr|diese|dieser|dieses)"
)


def _has_noun_context(word: str, text: str) -> bool:
    """True, wenn `word` irgendwo im Text direkt nach einem Artikel/Vorwort steht."""
    if not text:
        return False
    pat = r"(?<!\w)" + _NOUN_CONTEXT_RE + r"\s+" + re.escape(word) + r"(?!\w)"
    return re.search(pat, text, flags=re.IGNORECASE) is not None


def _follows_title(word: str, text: str) -> bool:
    return bool(text) and re.search(
        r"(?:Frau|Herrn?|Familie|Fr\.|Hr\.|Dr\.|Prof\.)\s+" + re.escape(word) + r"(?!\w)", text) is not None


_WEEKDAY_SHORT = r"(?:Mo|Di|Mi|Do|Fr|Sa|So)\b\.?"
_WEEKDAY_JOIN = r"\s*(?:[-–/+|,]|bis\b|und\b|oder\b)\s*"


def _is_calendar_word(word: str, text: str) -> bool:
    folded = word.casefold()
    if not text or folded not in _CALENDAR_WORDS:
        return False
    here = r"(?<!\w)" + re.escape(word) + r"(?!\w)"
    if _follows_title(word, text):
        return False
    if len(folded) == 2:
        in_week = (here + r"(?:\.?,?\s*\d{1,2}\s*(?:[.:–-]|Uhr\b|h\b)|\.?" + _WEEKDAY_JOIN + _WEEKDAY_SHORT + r")|"
                   + r"(?<!\w)" + _WEEKDAY_SHORT + _WEEKDAY_JOIN + here)
        return len(re.findall(here, text)) == len(re.findall(in_week, text))
    if folded not in _CALENDAR_FIRST_NAMES:
        return True
    in_date = (r"(?:\d{1,2}\.?\s*|\b(?:[Ii]m|Anfang|Mitte|Ende|Monat)\s+)" + re.escape(word) + r"(?!\w)|"
               + here + r"\.?\s+(?:\d{1,2},?\s+)?\d{4}(?!\d)")
    return len(re.findall(here, text)) == len(re.findall(in_date, text))


def _is_common_german_word(name: str, text: str = "") -> bool:
    """True, wenn ein Einzelwort-Treffer ein Gattungsbegriff und kein Name ist.

    - feste Wortliste und Kopfwoerter (-bericht, -protokoll, ...): immer
    - Endungen (-ung, -heit, ...): NUR mit Substantiv-Kontext im Text (`text`), sonst koennte es
      ein Nachname sein (Hartung, Rosenheit)
    """
    words = name.split()
    if len(words) != 1:
        return False
    bare = words[0].strip(".,;:!?()[]{}\"'-")
    w = bare.lower()
    if w in _NER_COMMON_WORDS or _is_calendar_word(bare, text):
        return True
    if w in _GENERIC_INSTITUTION_LABELS | _BARE_INSTITUTION_WORDS:
        return not _follows_title(bare, text)
    if re.fullmatch(r"(?:SGB|BGB)\s*(?:[IVX]+)?", name, re.IGNORECASE):
        return True
    if any(w.endswith(h) and len(w) > len(h) for h in _NER_COMMON_HEADS):
        return True
    if len(w) > 6 and w.endswith(_NER_COMMON_SUFFIXES):
        return _has_noun_context(words[0].strip(".,;:!?()[]{}\"'-"), text)
    return False


def _is_non_person_ner_candidate(name: str, text: str = "") -> bool:
    if re.search(r"(?i)(?:§|\bSGB\b|\bBGB\b)", name):
        return True
    if re.fullmatch(rf"{_TITLE}(?:\s+{_TITLE})*", name.strip()):
        return True
    if _TITLED_NAME_RE.fullmatch(name.strip()):
        return False
    words = name.split()
    return bool(words) and all(_is_common_german_word(word, text) for word in words)


def _strip_whitelisted_spans(name: str, whitelist: Iterable[str]) -> str:
    spans = _whitelist_spans(name, whitelist)
    if not spans:
        return name
    pieces = []
    cursor = 0
    for start, end in sorted(spans):
        if start > cursor:
            pieces.append(name[cursor:start])
        cursor = max(cursor, end)
    pieces.append(name[cursor:])
    return " ".join(" ".join(pieces).split())


def _strip_leading_role_noun(name: str) -> str:
    """'Freund Tim' -> 'Tim'; 'Mutter' bleibt unveraendert (wird anderweitig verworfen)."""
    if "\n" in name or "\t" in name:
        return name  # mehrzeilige Treffer weiter von _looks_like_person_name verwerfen lassen
    words = name.split()
    stripped = False
    while len(words) > 1 and words[0].lower() in _NER_LEADING_ROLE_NOUNS:
        words = words[1:]
        stripped = True
    return " ".join(words) if stripped else name


def _detect_titled_names(text: str, whitelist: Iterable[str]) -> set:
    """Namen mit Anrede/Titel ('Frau Beispiel', 'Dr. med. Weber', 'Herr Anna Kaiser').

    Liefert Anrede+Nachname sowie, falls ein zweites grossgeschriebenes Wort folgt,
    Anrede+beide Woerter (beide Formen, damit spaetere Kurzformen nicht lecken).
    Folgt auf den ersten Namen ein bekannter Vorname, kommt der Nachname einzeln dazu.
    Die Kandidaten behalten die EXAKTE Quell-Schreibweise (Mehrfach-Leerzeichen, Tab, Zeilenumbruch),
    weil die Ersetzung exakt matcht; zusaetzlich die normalisierte Einzelleerzeichen-Form. Bei
    Tab/Zeilenumbruch zwischen Anrede und Name steht der Nachname auch einzeln in der Liste (Absatz-
    und Zellgrenzen in DOCX/XLSX trennen die Teile).
    """
    found = set()
    for m in _TITLED_NAME_RE.finditer(text):
        title = re.sub(r"\s+", " ", m.group("title"))
        n1, n2 = m.group("n1"), m.group("n2")
        if n1.lower() in _NER_GENERIC_ROLE_NOUNS:
            continue
        start = m.start("title")
        full_name = text[start:(m.end("n2") if n2 else m.end("n1"))]
        if _is_fully_whitelisted(full_name, whitelist):
            continue
        candidates = [text[start:m.end("n1")], f"{title} {n1}", n1]
        # Nach einer Anrede steht der Nachname auch einzeln in der Liste ("Frau Beispiel
        # kommt." -> "Beispiel"), damit Kurzformen nicht lecken. Echte Gattungsbegriffe
        # ("Frau Alltag", "Frau Hilfeplanzeitraum") bleiben aussen vor: der Titel-Kontext
        # allein ist kein Beleg, `_is_common_german_word` entscheidet.
        if n2 and n2.lower() not in _NER_GENERIC_ROLE_NOUNS:
            candidates.extend((text[start:m.end("n2")], f"{title} {n1} {n2}"))
            if n1.lower() in DEUTSCHE_VORNAMEN_M or n1.lower() in DEUTSCHE_VORNAMEN_W:
                candidates.append(n2)
        if any(ch in text[start:m.end("n1")] for ch in "\n\t") or "  " in text[start:m.end("n1")]:
            candidates.append(n1)
        for candidate in candidates:
            c = _strip_whitelisted_spans(candidate, whitelist).strip()
            if (not c or _is_fully_whitelisted(candidate, whitelist)
                    or _is_common_german_word(c, text)):
                continue
            found.add(c)
    return found


_spacy_model_cache: Dict[str, "object"] = {}


def _get_spacy_model(model_name: str):
    if model_name in _spacy_model_cache:
        return _spacy_model_cache[model_name]
    if not SPACY_AVAILABLE:
        return None
    try:
        full_meta = spacy.load(model_name, exclude=[])
        exclude = [name for name in full_meta.pipe_names if name not in _NER_KEEP_COMPONENTS]
        nlp = spacy.load(model_name, exclude=exclude) if exclude else full_meta
    except Exception as e:
        # Modell nicht installiert (OSError) oder sonstiger Ladefehler --
        # NER ist optional, darf nie den restlichen Anonymisierungs-Ablauf stoppen.
        print(f"[WARN] spaCy-Modell '{model_name}' konnte nicht geladen werden: {e}")
        nlp = None
    _spacy_model_cache[model_name] = nlp
    return nlp


def ner_ready() -> Tuple[bool, str]:
    """(True, "") nur wenn spaCy und ALLE NER_MODELS laden; sonst (False, Grund).

    Voraussetzung fuer den Cloud-Modus: ohne NER bleiben Namen Dritter, Strassen und Orte im
    Freitext stehen, ohne dass es jemand merkt (PB-15, Zweitpruefung O2).
    """
    if not SPACY_AVAILABLE:
        return False, "spaCy ist nicht installiert"
    missing = [name for name in NER_MODELS if _get_spacy_model(name) is None]
    if missing:
        return False, "spaCy-Modelle fehlen: " + ", ".join(missing)
    return True, ""


# Eindeutige Fachwoerter aus Foerderberichten. Nichts aufnehmen, was ein Familienname sein kann (auch keine
# Wochentage, Monate oder Alltagswoerter wie "Gut", "Ziel", "Bericht"): Der Name bliebe unbemerkt stehen.
_REPORT_WORDS = frozenset("""
anamnese diagnostik einzelförderung elterngespräch entwicklungsbericht ergotherapie feinmotorik förderziel förderziele
frühförderung grobmotorik heilpädagogik hilfeplan logopädie physiotherapie sprachverständnis
""".split())


def _may_be_a_name_part(word: str, text: str) -> bool:
    """Grossgeschrieben, mindestens drei Buchstaben und kein gewoehnliches Wort aus dem Wortverzeichnis."""
    bare = word.strip(".,;:!?()[]{}\"'")
    return (len(bare) >= 3 and bare[0].isupper() and not _is_common_german_word(bare, text)
            and bare.casefold() not in (_PERSON_TITLES | _DETERMINERS | _REPORT_WORDS | _NER_COMMON_WORDS
                                        | _NER_GENERIC_ROLE_NOUNS | _CALENDAR_WORDS | {"vorname", "nachname", "name"}))


def _without_report_words(candidate: str) -> str:
    """Schneidet Berichtswoerter von den Raendern eines Treffers ("Ottilie Kranewitter  Logopaedie").

    Alles andere bleibt: Zu viel Ersetztes holt der Ruecktausch zurueck, ein stehen gebliebener Name bleibt
    unbemerkt. Steht nur ein Wort daneben und nur ein Leerzeichen dazwischen, bleibt es ebenfalls am Treffer.
    """
    tokens = re.split(r"(\s+)", candidate.strip())
    names = [i for i in range(0, len(tokens), 2)
             if tokens[i].strip(".,;:!?()[]{}\"'-").lower() not in _REPORT_WORDS]
    if not names:
        return ""  # "Logopaedie" allein ist kein Name; eingetragene Namen ersetzt das Profil
    first, last = names[0], names[-1]
    apart = all(len(gap) > 1 or gap != " " for gap in (tokens[first - 1:first] + tokens[last + 1:last + 2]))
    if first == last and not apart:
        return candidate.strip()
    return "".join(tokens[first:last + 1])


# Ein einzelner Zeilenumbruch oder Spaltenabstand zwischen zwei Woertern; eine Leerzeile bleibt Grenze
_FLOW = re.compile("(?<=\\S)(?:[ \\t\\u00a0]*\\r?\\n[ \\t\\u00a0]*|[ \\t\\u00a0]+)(?=\\S)")


def _from_flowing_reading(name: str, text: str) -> str:
    """Ein Treffer der fliessenden Lesart, am Umbruch im Original geprueft; "" verwirft ihn."""
    source = re.search(r"(?<!\w)" + r"\s+".join(map(re.escape, name.split())) + r"(?!\w)", text)
    if not source:
        return name
    segments = [line.strip() for line in source.group(0).splitlines()]
    if len(segments) > 1 and set(segments) <= {line.strip() for line in text.splitlines()}:
        return ""  # Zellen untereinander ("Name", "Telefon"), kein weicher Umbruch
    return " ".join(_without_report_words(source.group(0)).split())


_SEGMENT_GAP = r"</?[A-Za-z!][^<>]*>?|[<>]|[\t\r\n]|[ \u00a0]{2,}"


def _joined_overlaps(names: List[str], text: str) -> List[str]:
    """Bereiche, in denen sich Treffer ueberschneiden ("Ottilie Maria" und "Maria Freitag"), als ein Name.

    Sonst wird der laengere ersetzt, der zweite passt danach nicht mehr und sein Rest bleibt stehen. Nur
    echte Ueberschneidung: Zwei Personen nebeneinander haben kein gemeinsames Zeichen und bleiben zwei.
    """
    whole, pieces = [], []
    for name in dict.fromkeys(names):
        for match in re.finditer(rf"(?<!\w){re.escape(name)}(?!\w)", text):
            whole.append(match.span())
            position = match.start()
            # Zusätzlich je Abschnitt: Ein Bereich über Tag, Tab, Zeile oder Spaltenabstand passt später nirgends.
            for piece in re.split(f"({_SEGMENT_GAP})", match.group(0)):
                if re.search(r"[^\W\d_]", piece) and not re.fullmatch(_SEGMENT_GAP, piece):
                    pieces.append((position, position + len(piece)))
                position += len(piece)
    joined: List[str] = []
    for spans in (whole, pieces):
        start = end = 0
        members: set = set()
        for left, right in [*sorted(spans), (len(text) + 1, len(text) + 1)]:
            if left < end:
                end = max(end, right)
            else:
                if members and text[start:end] not in members:
                    _append_unique(joined, text[start:end])
                start, end, members = left, right, set()
            members.add(text[left:right])
    return joined


# Zwischen zwei Woertern steht ein Tag (Formatierung, Zelle) oder ein Spaltenabstand
_SPLIT_GAP = r"(?:[ \t\u00a0]*(?:<[^>\n]*>[ \t\u00a0]*)+|\t|[ \u00a0]{2,})"


def _split_off_surnames(names: List[str], text: str) -> List[str]:
    """Nachnamen, die nur ein Tag oder eine Spalte vom Vornamen trennt: zum Pruefen nennen.

    Ersetzt wird ueber ein Tag hinweg nie; ohne diesen Hinweis bliebe der Nachname wortlos stehen.
    """
    pairs = {(name.split()[0], name.split()[-1] if " " in name else r"[A-ZÄÖÜ][\w-]+") for name in names}
    return [found.group(1) for first, last in pairs for found in re.finditer(
        rf"(?<!\w){re.escape(first)}{_SPLIT_GAP}({last if last.startswith('[') else re.escape(last)})(?!\w)", text)]


_SEGMENT = re.compile(r"<[^>\n]*>|[\r\n\t|,;.!?()]+|[ \u00a0]{2,}")
_NAME_SHAPED = re.compile(r"(?:(?:[A-ZÄÖÜ][a-zäöüß]+(?:-[A-ZÄÖÜ][a-zäöüß]+)?|von|van|de|zu)(?:[ \u00a0]|$)){1,3}")


def _name_suspects(text: str, names: Iterable[str]) -> List[str]:
    """Zeilen, Zellen und Spalten, die wie ein Name aussehen und neben einem Namen stehen: zum Pruefen nennen.

    Ohne Satz drumherum findet das Modell oft nichts. Ein Nachbar eines Namens aus ein bis drei grossen Woertern
    ist dann womoeglich die naechste Person oder der Rest desselben Namens.
    """
    names = set(names)
    firsts = DEUTSCHE_VORNAMEN_M | DEUTSCHE_VORNAMEN_W
    known = {word for name in names for word in name.split() if word[:1].isupper()} - {"Frau", "Herr", "Dr.", "Prof."}
    segments = [part.strip() for part in _SEGMENT.split(text) if part.strip()]
    firsts |= {name.split()[0].lower() for name in names if len(name.split()) > 1}
    named = [any(word in known or word.lower() in firsts for word in part.split()) for part in segments]
    found = []
    for index, part in enumerate(segments):
        if part in names or not any(named[max(index - 1, 0):index + 2]) or not _NAME_SHAPED.fullmatch(part):
            continue
        # Direkt hinter einem Vornamen kann auch "Schule" oder "Familie" der Nachname sein
        after_first_name = index > 0 and segments[index - 1].split()[-1].lower() in firsts
        if after_first_name or not all(word.lower() in _REPORT_WORDS | _NER_COMMON_WORDS for word in part.split()):
            found.append(part)
    return found


_CAPS_RUN = re.compile(r"(?<![\w-])[A-ZÄÖÜ]{2,}(?:-[A-ZÄÖÜ]{2,})*(?:(?:,[ \u00a0]?|[ \u00a0])[A-ZÄÖÜ]{2,}(?:-[A-ZÄÖÜ]{2,})*)*(?![\w-])")
_CAPS_WORD = re.compile(r"[A-ZÄÖÜ-]+")
_CAPS_LEAD = re.compile(r"(?i)(?:\b(?:frau|herrn?|dr\.|prof\.)|:)[ \t\u00a0]*$")


def _capitalised_suspects(text: str, names: Iterable[str]) -> List[str]:
    """Namen in Großbuchstaben, die weder Modell noch Anrede-Regel erkennen: zum Prüfen nennen.

    Gemeldet werden zwei oder mehr Wörter nebeneinander, ein einzelnes nur hinter Anrede oder Doppelpunkt.
    Ersetzt wird nichts: Überschriften sehen genauso aus.
    """
    known = {word.casefold() for name in names for word in name.split()}
    stop = _NER_MID_SPAN_STOPWORDS | _DETERMINERS | _PERSON_TITLES
    harmless = (_REPORT_WORDS | _NER_COMMON_WORDS | _NER_GENERIC_ROLE_NOUNS | _CALENDAR_WORDS
                | _GENERIC_INSTITUTION_LABELS | _BARE_INSTITUTION_WORDS)

    def may_be_name(word: str) -> bool:
        lower = word.casefold()
        return (len(word) >= 3 and lower not in known and lower not in harmless
                and not lower.endswith(_NER_COMMON_HEADS)
                and not (len(lower) > 6 and lower.endswith(_NER_COMMON_SUFFIXES)))

    found = []
    for run in _CAPS_RUN.finditer(text):
        part: list = []
        for word in [*_CAPS_WORD.finditer(run.group()), None]:  # Stoppwörter trennen die Folge
            if word is not None and word.group().casefold() not in stop:
                part.append(word)
                continue
            if part and any(may_be_name(w.group()) for w in part):
                start = run.start() + part[0].start()
                if len(part) > 1 or _CAPS_LEAD.search(text[max(0, start - 12):start]):
                    found.append(text[start:run.start() + part[-1].end()])
            part = []
    return found


def detect_person_names_ner(text: str, whitelist: Optional[List[str]] = None, *,
                            fail_on_ambiguous: bool = False, rejected: Optional[set] = None) -> List[str]:
    """
    Erkennt Personennamen im Text via spaCy-NER (DE+EN kombiniert).

    Im Unterschied zu Regex-Heuristiken kann NER PERSON von Fachbegriffen,
    Orten und Institutionen unterscheiden -- wichtig im Deutschen, wo JEDES
    Substantiv grossgeschrieben wird. Erkennt auch unbekannte Namen und
    Schreibvarianten, die keine manuell gepflegte Liste je abdecken koennte.

    Args:
        text: Zu scannender Text
        whitelist: Namen, die trotz Erkennung NICHT zurueckgegeben werden
                   (z.B. Therapeut/Amtspersonen)
        rejected: nimmt Treffer auf, die eine Heuristik verwirft (fuer die Prueffliste)

    Returns:
        Sortierte Liste eindeutiger erkannter Personennamen
    """
    text = _UNSEEN.sub("", text)  # nur fürs Erkennen; ersetzt wird im unveränderten Text
    if not text.strip():
        return []

    whitelist_values = whitelist or []
    wl_lower = {w.lower() for w in whitelist_values}
    # Anrede+Name unabhaengig von spaCy (fail-closed auch ohne NER-Modelle)
    found = _detect_titled_names(text, whitelist_values)
    rejected = set() if rejected is None else rejected
    if not SPACY_AVAILABLE:
        return sorted(found)

    for model_name in NER_MODELS:
        nlp = _get_spacy_model(model_name)
        if nlp is None:
            continue
        # spaCy-Modelle haben ein Zeichenlimit (Default 1_000_000) -- bei sehr
        # langen Bundles in Bloecken verarbeiten, um Fehler zu vermeiden.
        max_len = nlp.max_length
        for offset in range(0, len(text), max_len):
            chunk = text[offset:offset + max_len]
            doc = nlp(chunk)
            chunk_names = set()
            allowed_spans = _whitelist_spans(chunk, whitelist_values)
            for ent in doc.ents:
                if ent.label_ not in _NER_PERSON_LABELS:
                    continue
                name = _without_report_words(ent.text)
                if not name or any(ch.isdigit() for ch in name):
                    continue
                if name.lower() in wl_lower or any(
                    start <= ent.start_char and end >= ent.end_char
                    for start, end in allowed_spans
                ):
                    continue
                name = _strip_leading_role_noun(name)
                if (not _looks_like_person_name(name)
                        or _is_common_german_word(name, chunk)
                        or _is_non_person_ner_candidate(name, chunk)):
                    rejected.add(name)
                    continue
                # Wortgrenzen-Check: folgt direkt (ohne Trennzeichen) ein
                # Kleinbuchstabe, ist die Entitaet nur der ANFANG eines
                # zusammengesetzten deutschen Wortes (z.B. NER erkennt
                # "Wahrnehmung" als Namensbeginn von "Wahrnehmungsbesonder-
                # heiten") -- Ersetzung wuerde ein Wortfragment hinterlassen.
                next_char = chunk[ent.end_char:ent.end_char + 1]
                if next_char and next_char.isalpha() and next_char.islower():
                    rejected.add(name)
                    continue
                chunk_names.add(name)

            if len(chunk_names) > _NER_MAX_NAMES_PER_CHUNK:
                if fail_on_ambiguous:
                    raise RuntimeError("NER result exceeds the reviewed per-section identity limit")
                print(
                    f"[WARN] NER ({model_name}): {len(chunk_names)} Personennamen in einem "
                    f"Textabschnitt gefunden (> {_NER_MAX_NAMES_PER_CHUNK}) -- vermutlich "
                    f"generisches Referenzmaterial statt Klientendaten, Abschnitt wird "
                    f"NICHT automatisch anonymisiert (Korruptionsrisiko)."
                )
                rejected.update(chunk_names)
                continue
            found.update(chunk_names)

    return sorted(found)


def _confirmed_names(names: List[str], text: str) -> List[str]:
    nlp = _spacy_model_cache.get("de_core_news_lg")
    if nlp is None or not names:
        return names
    def words(value):
        return set(re.findall(r"[^\W\d_]+", value))
    confirmed = {word.capitalize() for word in DEUTSCHE_VORNAMEN_M | DEUTSCHE_VORNAMEN_W | _CALENDAR_FIRST_NAMES}
    for name in _detect_titled_names(text, []):
        confirmed |= words(name)
    for doc in nlp.pipe(dict.fromkeys(line for line in text.splitlines() if any(name in line for name in names))):
        for token in doc:
            if token.tag_ == "NE" or token.ent_type_ in _NER_PERSON_LABELS:
                confirmed |= words(token.text)
    return [name for name in names if words(name) & confirmed]


def _find_sensitive_emails(text: str, known_names: Iterable[str], whitelist: Iterable[str],
                           manual_terms: Iterable[str] = (), *, trusted_names: Iterable[str] = ()) -> list[str]:
    """Private providers or evidenced identity parts, never a guessed domain policy."""
    def normalize(value):
        return value.casefold().translate(str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss"}))
    allowed = {value.strip().casefold() for value in whitelist if value.strip()}
    name_parts = set()
    full_names = set()
    # Explicit profile identities are authoritative, including short names and
    # names that also happen to be ordinary words. NER candidates remain filtered.
    trusted_parts = set()
    trusted_compounds = set()
    for name in trusted_names:
        if name.casefold() not in allowed:
            parts = [normalize(word) for word in re.findall(r"[^\W\d_]+", name)]
            trusted_parts.update(parts)
            if len(parts) > 1:
                trusted_compounds.add("".join(parts))
    excluded = _NER_LEADING_ROLE_NOUNS | _NER_MID_SPAN_STOPWORDS | {"frau", "herr", "dr", "prof", "med"}
    for name in known_names:
        if name.casefold() in allowed:
            continue
        parts = [normalize(word) for word in re.findall(r"[^\W\d_]+", name)
                 if len(word) >= 3 and word.casefold() not in excluded and not _is_common_german_word(word)]
        name_parts.update(parts)
        if len(parts) > 1:
            full_names.add("".join(parts))
    found = []
    manual_patterns = [_term_pattern(variant) for term in manual_terms
                       if term.strip() and not _is_fully_whitelisted(term, whitelist)
                       for variant in (term, *_spelling_variants(term))]
    for match in EMAIL_PATTERN.finditer(text):
        email = match.group("email")
        local, domain = email.casefold().rsplit("@", 1)
        if email.casefold() in allowed or domain in allowed:
            continue
        # Institutionsadresse: Das erste DNS-Label der Domain bezeichnet die
        # Einrichtung ("amt", "jugendamt", "firma").
        first_domain_label = domain.split(".")[0]
        if first_domain_label in _OFFICIAL_EMAIL_DOMAIN_LABELS:
            # Funktionsadressen (info@, poststelle@) bleiben; steht ein eingetragener Name davor, nicht.
            words = re.findall(r"[a-z]+", normalize(local))
            parts = trusted_parts - _NOT_A_NAME_PART
            # "Post" steckt in poststelle@, "Info" in info@: Eine reine Funktionsadresse bleibt
            if email not in found and not set(words) <= _FUNCTION_LOCAL_PARTS and (parts.intersection(words) or any(
                    len(part) >= 4 and part in "".join(words) for part in parts)):
                found.append(email)
            continue
        local_parts = re.findall(r"[a-z]+", normalize(local))
        compact = "".join(local_parts)
        # A terminal domain label is not evidence of a profile identity.
        domain_identity = domain.rpartition(".")[0]
        address_parts = set(re.findall(r"[a-z]+", normalize(local + " " + domain_identity)))
        # "vorname.nachname@" ist auch bei unbekannter Domain eine Person; Funktionspostfächer bleiben.
        personal = (re.fullmatch(r"[a-z]+[._][a-z]{2,}", normalize(local))
                    and not any(len(part) > 2 and part in normalize(" ".join(allowed)) for part in local_parts))
        if (email not in found and (personal or _is_private_email_domain(domain) or name_parts.intersection(local_parts)
                or trusted_parts.intersection(address_parts)
                or trusted_compounds.intersection(address_parts)
                or any(name in compact for name in full_names)
                or any(pattern.search(form) for pattern in manual_patterns
                       for form in (email, re.sub(r"[.-]", " ", email.rpartition(".")[0]))))):
            found.append(email)  # exact spelling is needed for replacement and roundtrip
    return found


def _terms_in_addresses(manual_terms: Iterable[str], found: Dict[str, List[str]]) -> List[str]:
    anchors = [_institution_name_end(name.split()[0]) for name in found["institutions"]]
    return [*manual_terms, *found["ner_person_names"], *found["table_row_names"], *found["institutions"],
            *filter(None, anchors)]


# ═══════════════════════════════════════════════════════════════
# Lokaler Schluessel-Speicher (NICHT in OneDrive)
# ═══════════════════════════════════════════════════════════════

def get_local_keys_dir() -> Path:
    """
    Gibt den lokalen Schlüssel-Ordner zurück (außerhalb OneDrive).

    Schlüssel-Dateien (.schluessel.enc) dürfen NICHT über Cloud-Dienste
    synchronisiert werden.

    Auflösung:
        1. ANONYMIZER_KEYS_DIR (ENV) — nach lokaler Pfadprüfung nutzen
        2. Windows: %LOCALAPPDATA%\\anonymizer\\keys
        3. Unix   : ~/.local/share/anonymizer/keys

    Returns:
        Path zum lokalen keys-Ordner
    """
    env_override = os.environ.get("ANONYMIZER_KEYS_DIR")
    if env_override:
        keys_dir = _entry_path(env_override)
        if _is_cloud_path(keys_dir):
            raise ValueError("ANONYMIZER_KEYS_DIR must not point to a cloud-synced location")
        _reject_symlink(keys_dir, allow_missing_leaf=True)
        keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        _reject_symlink(keys_dir)
        try:
            keys_dir.chmod(0o700)
        except OSError:
            pass
        return keys_dir.resolve(strict=True)

    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")))
    else:
        base = Path.home() / ".local" / "share"
    keys_dir = _entry_path(base / "anonymizer" / "keys")
    if _is_cloud_path(keys_dir):
        raise ValueError("Resolved key directory is cloud-synced")
    _reject_symlink(keys_dir, allow_missing_leaf=True)
    keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    _reject_symlink(keys_dir)
    try:
        keys_dir.chmod(0o700)
    except OSError:
        pass
    return keys_dir.resolve(strict=True)


SUPPORTED_SUFFIXES = frozenset({".docx", ".doc", ".txt", ".md", ".pdf", ".xlsx", ".eml", ".msg"})
_CLIENT_ID_PATTERN = re.compile(r"K_[A-Za-z0-9][A-Za-z0-9_-]{2,63}\Z")
_MAX_INPUT_BYTES = 100 * 1024 * 1024
_MAX_KEY_FILE_BYTES = 10 * 1024 * 1024
_MAX_ARCHIVE_ENTRIES = 10_000
_MAX_ARCHIVE_UNCOMPRESSED_BYTES = 500 * 1024 * 1024
_MAX_ARCHIVE_RATIO = 200
_CLOUD_PATH_MARKERS = (
    "onedrive", "dropbox", "google drive", "googledrive", "icloud drive",
    "box sync", "nextcloud", "mobile documents",  # iCloud Drive auf macOS
)
_UNVERIFIED_PACKAGE_PREFIXES = (
    "word/media/", "word/embeddings/", "word/activeX/",
    "xl/media/", "xl/embeddings/", "xl/activeX/",
)
# Nur Bild-/Medien-Einträge (nicht Embeddings/ActiveX) dürfen ueberhaupt gegen
# ein vertrauenswürdiges Template freigegeben werden; die anderen Praefixe in
# _UNVERIFIED_PACKAGE_PREFIXES bleiben unconditional gesperrt.
_TRUSTED_MEDIA_PREFIXES = ("word/media/", "xl/media/")


def _stays_inside(root: Path, relative: str) -> bool:
    """Ein gespeicherter relativer Pfad darf den Zielordner nicht verlassen."""
    parts = relative.split("/")
    return (all(part not in ("", ".", "..") for part in parts)
            and _is_relative_to((root / relative).resolve(), root.resolve()))


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _is_cloud_path(path: Path) -> bool:
    """Conservative local-path guard for secrets and restored plaintext."""
    resolved = str(path.expanduser().resolve(strict=False)).casefold()
    if any(marker in resolved for marker in _CLOUD_PATH_MARKERS):
        return True
    for env_name in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
        root = os.environ.get(env_name)
        if root and _is_relative_to(
            path.expanduser().resolve(strict=False),
            Path(root).expanduser().resolve(strict=False),
        ):
            return True
    return False


def _is_link_like(path: Path) -> bool:
    """Return true for symlinks and Windows junction/reparse-point objects."""
    try:
        metadata = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(metadata.st_mode):
        return True
    attributes = getattr(metadata, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_flag)


def _entry_path(path, *, whole: bool = False) -> Path:
    """Den gewählten Pfad einmal am Eingang auflösen (macOS: /tmp, /var, ~/OneDrive sind Verknüpfungen).

    Danach wird nur noch das Ergebnis benutzt. Der letzte Name bleibt, wie er ist (außer mit whole), damit eine
    gewählte Datei oder ein Ziel, das selbst eine Verknüpfung ist, weiter abgelehnt wird.
    """
    path = Path(path).expanduser()
    if whole or path.name in ("", ".."):
        return Path(os.path.realpath(path))
    return Path(os.path.realpath(path.parent)) / path.name


_OUTSIDE_ROOT = "Die Datei liegt außerhalb des gewählten Ordners"
_IO_FAILED = "Die Datei konnte nicht gelesen oder geschrieben werden (Rechte oder freien Speicher prüfen)"


def _outside(path, root) -> bool:
    if root is None:
        return False
    top = _entry_path(root, whole=True)

    def is_top(folder: Path) -> bool:
        try:
            return os.path.samefile(folder, top)
        except OSError:
            return False

    return not any(map(is_top, _entry_path(path).parents))


def _copy_without_following(source: Path, target: Path) -> None:
    """Wird die Datei nach der Prüfung gegen eine Verknüpfung getauscht, wird sie nicht gelesen."""
    _reject_symlink(source)  # Windows kennt O_NOFOLLOW nicht
    handle = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(handle, "rb") as stream, open(target, "wb") as copy:
        shutil.copyfileobj(stream, copy)


def _reject_symlink(path: Path, *, allow_missing_leaf: bool = False) -> None:
    """Reject link-like components so checks and writes address one object."""
    candidate = path.expanduser().absolute()
    parts = candidate.parts
    current = Path(parts[0])
    for index, part in enumerate(parts[1:], start=1):
        current = current / part
        if not current.exists():
            if allow_missing_leaf and index == len(parts) - 1:
                return
            continue
        if _is_link_like(current):
            raise ValueError("Links and reparse points are not accepted at this boundary")


def _validate_client_id(client_id: str) -> str:
    if not isinstance(client_id, str) or not _CLIENT_ID_PATTERN.fullmatch(client_id):
        raise ValueError("Invalid client_id; expected K_ followed by 3-64 safe characters")
    return client_id


def _validate_regular_input(path: Path) -> Path:
    path = _entry_path(path)
    _reject_symlink(path)
    if not path.is_file():
        raise ValueError("Input must be an existing regular file")
    size = path.stat().st_size
    if size > _MAX_INPUT_BYTES:
        raise ValueError("Input exceeds the 100 MiB safety limit")
    return path.resolve(strict=True)


def _collect_replacements(profile: AnonymProfile) -> List[Tuple[str, str]]:
    merged: Dict[str, str] = {}
    for category in profile.mappings.values():
        if isinstance(category, dict):
            for old, new in category.items():
                if isinstance(old, str) and isinstance(new, str) and old:
                    merged[old] = new
    return sorted(merged.items(), key=lambda item: len(item[0]), reverse=True)


def _replace_mapped_text(text: str, replacements: List[Tuple[str, str]]) -> Tuple[str, int]:
    return _apply_replacements(text, replacements)


def _residual_originals(text: str, replacements: List[Tuple[str, str]]) -> List[str]:
    residuals = []
    for old, _ in replacements:
        flags = re.IGNORECASE if EMAIL_PATTERN.fullmatch(old) else 0
        pattern = re.compile(r'\b' + re.escape(old) + r'\b', flags)
        if any(not isinstance(old, _WordName) or _names_a_person(m) for m in pattern.finditer(text)):
            residuals.append(old)
    return residuals


def _validate_archive(path: Path) -> List[zipfile.ZipInfo]:
    with zipfile.ZipFile(path, "r") as archive:
        infos = archive.infolist()
        if len(infos) > _MAX_ARCHIVE_ENTRIES:
            raise ValueError("Archive contains too many entries")
        total = 0
        for info in infos:
            normalized = info.filename.replace("\\", "/")
            if normalized.startswith("/") or ".." in Path(normalized).parts:
                raise ValueError("Archive contains an unsafe member path")
            total += info.file_size
            if total > _MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                raise ValueError("Archive expands beyond the safety limit")
            if info.compress_size and info.file_size / info.compress_size > _MAX_ARCHIVE_RATIO:
                raise ValueError("Archive entry exceeds the compression-ratio limit")
        return infos


# Bilder, die durch eine leere Fläche ersetzt werden können. Andere Medien (HD-Foto, Video, Ton)
# bleiben gesperrt.
_BLANKABLE_MEDIA = re.compile(r"(?:word|xl)/media/image\d*\.((?i:png|jpe?g|gif|bmp|svg|emf|wmf|tiff?))")
_BLANK_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR4nGP4zwAAAgEBADK6K5IAAAAASUVORK5CYII=")
_BLANK_SVG = b'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>'
# EMF, WMF und TIFF bekommen ein leeres Bild im eigenen Format, damit Endung und Inhalt zusammenpassen.
# EMF: Kopf (Rahmen 1 x 1 mm) und Ende-Satz, sonst nichts
_BLANK_EMF = (struct.pack("<II4i4iIIIIHHIII2i2i", 1, 88, 0, 0, 0, 0, 0, 0, 100, 100, 0x464D4520, 0x10000, 108, 2,
                          1, 0, 0, 0, 0, 1920, 1080, 508, 286) + struct.pack("<5I", 14, 20, 0, 16, 20))
# WMF: platzierbarer Kopf mit Prüfsumme, Standardkopf, Ende-Satz
_WMF_PLACEABLE = struct.pack("<IH4hHI", 0x9AC6CDD7, 0, 0, 0, 1, 1, 1440, 0)
_BLANK_WMF = (_WMF_PLACEABLE
              + struct.pack("<H", reduce(xor, struct.unpack("<10H", _WMF_PLACEABLE)))
              + struct.pack("<HHHIHIH", 1, 9, 0x300, 12, 0, 3, 0) + struct.pack("<IH", 3, 0))
# TIFF: ein weißes Pixel, acht Angaben (Breite, Höhe, Tiefe, Kompression, Farbraum, Lage, Zeilen, Länge)
_BLANK_TIFF = (b"II*\0" + struct.pack("<IH", 8, 8)
               + b"".join(struct.pack("<HHII", tag, 4, 1, value) for tag, value in (
                   (256, 1), (257, 1), (258, 8), (259, 1), (262, 1), (273, 110), (278, 1), (279, 1)))
               + struct.pack("<I", 0) + b"\xff")
_BLANKS = {"svg": _BLANK_SVG, "emf": _BLANK_EMF, "wmf": _BLANK_WMF, "tif": _BLANK_TIFF, "tiff": _BLANK_TIFF}
# Bildbeschreibung (Alternativtext, Dateiname) an Zeichnungs- und VML-Elementen
_PICTURE_TAG = re.compile(
    rb"""<(?:[\w-]+:)?(?:docPr|cNvPr|shape|rect|imagedata|hlinkClick|hlinkHover)\b(?:[^>"']|"[^"]*"|'[^']*')*>""")
_PICTURE_ATTR = re.compile(rb"""(\s(?:descr|title|alt|o:title|name|tooltip)=)("[^"]*"|'[^']*')""")


def _blocked_package_reason(path: Path, trusted_media_hashes: Optional[FrozenSet[str]] = None) -> str:
    """Grund, warum eine DOCX/XLSX wegen Medien, Einbettungen oder Makros gesperrt ist; sonst "".

    Gewöhnliche Bilder sperren nicht, sie werden beim Anonymisieren geleert. Medien, deren SHA-256
    in trusted_media_hashes steht (siehe _load_trusted_template_media_hashes), bleiben erhalten.
    Einbettungen, ActiveX, VBA- und OLE-Inhalte sperren immer.
    """
    infos = _validate_archive(path)
    with zipfile.ZipFile(path, "r") as archive:
        for info in infos:
            name = info.filename.replace("\\", "/").lstrip("/")
            if info.is_dir():
                continue
            if name.casefold().endswith(("vbaproject.bin", ".ole")) or (
                    name.startswith(_UNVERIFIED_PACKAGE_PREFIXES)
                    and not name.startswith(_TRUSTED_MEDIA_PREFIXES)):
                return "enthält eine eingebettete Datei oder ein Makro, das nicht gelesen wird"
            if (name.startswith(_TRUSTED_MEDIA_PREFIXES) and not _BLANKABLE_MEDIA.fullmatch(name)
                    and not (trusted_media_hashes and hashlib.sha256(
                        archive.read(info)).hexdigest() in trusted_media_hashes)):
                return "enthält ein Bild oder Video in einem Format, das nicht entfernt werden kann"
    return ""


def _blank_package_images(path: Path, trusted_media_hashes: Optional[FrozenSet[str]] = None) -> int:
    """Ersetzt Bilder einer DOCX/XLSX durch eine leere Fläche und leert deren Beschreibungen.

    Auf einem Bild kann ein Name stehen, und niemand liest es. Liefert die Zahl der Bilder.
    """
    with zipfile.ZipFile(path, "r") as archive:
        blank = {}
        for info in _validate_archive(path):
            match = _BLANKABLE_MEDIA.fullmatch(info.filename)
            if match and not (trusted_media_hashes and hashlib.sha256(
                    archive.read(info)).hexdigest() in trusted_media_hashes):
                blank[info.filename] = _BLANKS.get(match.group(1).lower(), _BLANK_PNG)
    if not blank:
        return 0

    def empty(tag):
        return _PICTURE_ATTR.sub(
            lambda a: a.group(1) + (b'"Bild"' if a.group(1).strip() == b"name=" else b'""'), tag.group(0))

    fd, temp_name = tempfile.mkstemp(prefix="anonymizer_ooxml_", suffix=path.suffix)
    os.close(fd)
    temp_path = Path(temp_name)
    try:
        with zipfile.ZipFile(path, "r") as source, zipfile.ZipFile(
            temp_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True
        ) as target:
            for info in source.infolist():
                data = blank.get(info.filename)
                if data is None:
                    data = source.read(info)
                    if info.filename.casefold().endswith((".xml", ".vml")):
                        data = _PICTURE_TAG.sub(empty, data)
                target.writestr(info, data)
        shutil.copy2(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)
    return len(blank)


def _load_trusted_template_media_hashes(
    template_path: Optional[str],
) -> Optional[FrozenSet[str]]:
    """Berechnet SHA-256-Hashes aller word/media|xl/media-Eintraege eines
    vertrauenswuerdigen Templates.

    Gibt None zurueck, wenn kein Template konfiguriert ist (unveraendertes
    Verhalten: jeder Medien-Eintrag in verarbeiteten Dateien sperrt weiterhin).
    Ein konfiguriertes, aber ungueltiges/fehlendes Template wirft bewusst
    (fail-closed statt eine vermeintlich aktive Freigabe still zu ignorieren).
    """
    if not template_path:
        return None
    path = _validate_regular_input(Path(template_path))
    infos = _validate_archive(path)
    hashes: set = set()
    with zipfile.ZipFile(path, "r") as archive:
        for info in infos:
            name = info.filename.replace("\\", "/").lstrip("/")
            if name.startswith(_TRUSTED_MEDIA_PREFIXES):
                hashes.add(hashlib.sha256(archive.read(info)).hexdigest())
    return frozenset(hashes)


def _extract_xml_payload_text(data: bytes) -> str:
    """Extract text and attribute values from one OOXML XML relationship part."""
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError as error:
        raise ValueError("OOXML contains an invalid textual package part") from error

    values: List[str] = []

    def append_if_textual(value: str) -> None:
        candidate = value.strip()
        if candidate:
            has_letters = any(character.isalpha() for character in candidate)
            has_digits = any(character.isdigit() for character in candidate)
            has_text = (
                "@" in candidate
                or (has_letters and not has_digits)
                or (has_letters and any(character.isspace() for character in candidate))
            )
            formatted_phone = bool(PHONE_PATTERN.fullmatch(candidate)) and any(
                separator in candidate for separator in ("+", "-", "/", " ")
            )
            if has_text or formatted_phone:
                values.append(candidate)

    for elem in root.iter():
        if elem.get("TargetMode") == "External":
            values.append(elem.get("Target", ""))  # Linkziele immer: mit Ziffern fielen sie sonst durchs Raster
        if elem.text:
            append_if_textual(elem.text)
        if elem.tail:
            append_if_textual(elem.tail)
        for value in elem.attrib.values():
            append_if_textual(value)
    # A visible record separator prevents regexes from joining unrelated XML
    # values across attribute/element boundaries via ``\s``.
    return "\u241e".join(values)


_BODY_PARTS = ("word/document.xml", "xl/sharedStrings.xml", "xl/worksheets/")
_LAYOUT_PART = re.compile(r"Content_Types|/theme/|styles|stylesWithEffects|fontTable|[Ss]ettings|numbering")
_TECHNICAL_VALUE = re.compile(r"(?:https?://schemas\.|http://purl\.org/|application/)[^\s\u241e]*")


def _extract_ooxml_package_text(path: Path) -> str:
    """Read every textual OOXML surface used by the later package sanitizer."""
    infos = _validate_archive(path)
    values: List[str] = []
    with zipfile.ZipFile(path, "r") as archive:
        for info in infos:
            if _LAYOUT_PART.search(info.filename):
                continue
            # Auch die .rels neben den Blaettern: dort stehen die Linkziele.
            if info.filename.casefold().endswith((".xml", ".rels", ".vml")) and (
                    info.filename.endswith(".rels") or not info.filename.startswith(_BODY_PARTS)):
                extracted = _extract_xml_payload_text(archive.read(info))
                extracted = _TECHNICAL_VALUE.sub("", extracted)
                if extracted:
                    values.append(extracted)
    return "\u241e".join(values)


# Namen von Textmarken, Blättern und definierten Namen sind Bezeichner: Verweise darauf müssen mitgehen.
_IDENTIFIER_ATTRS = {("bookmarkStart", "name"): "mark", ("definedName", "name"): "name", ("sheet", "name"): "sheet",
                     ("worksheetSource", "sheet"): "sheet"}
_REFERENCE_ATTRS = frozenset({("hyperlink", "anchor"), ("hyperlink", "location"), ("fldSimple", "instr")})
_REFERENCE_TEXT = frozenset({"instrText", "f", "definedName", "formula", "formula1", "formula2"})
_IDENTIFIER_LIMITS = {"mark": 40, "name": 255, "sheet": 31}
# Schriftangaben: hier steht nie ein eingetippter Name, aber "Roman" oder "Arial" können Nachnamen sein
_FONT_TAGS = frozenset({"rFonts", "rFont", "latin", "ea", "cs", "sym", "buFont", "font", "altName"})


def _names_a_font(tag: str, parent: str) -> bool:
    return tag in _FONT_TAGS or (tag == "name" and parent == "font")


def _identifiers(path: Path) -> List[Tuple[str, str]]:
    """(Art, Bezeichner) aller Blattnamen, Textmarken und definierten Namen eines Pakets."""
    found: List[Tuple[str, str]] = []
    with zipfile.ZipFile(path, "r") as archive:
        for name in archive.namelist():
            if name.startswith(("word/", "xl/workbook", "xl/pivotCache/")) and name.endswith(".xml"):
                try:
                    root = ElementTree.fromstring(archive.read(name))
                except ElementTree.ParseError:
                    continue
                for elem in root.iter():
                    for key, value in elem.attrib.items():
                        kind = _IDENTIFIER_ATTRS.get((elem.tag.rsplit("}", 1)[-1], key.rsplit("}", 1)[-1]))
                        if kind:
                            found.append((kind, value))
    return list(dict.fromkeys(found))


def _identifier_renames(path: Path, replacements: List[Tuple[str, str]],
                        restore: Optional[Dict[str, dict]] = None) -> Dict[str, Dict[str, str]]:
    """Bezeichner mit einem Namen darin -> gültiger Ersatz: {"sheets": {alt: neu}, "ids": {alt: neu}}.

    restore = bisherige Zuordnung der Akte: Ein dort vergebener Ersatz wird nicht für ein anderes Original
    wiederverwendet (gekürzte Namen wie "... 2023" und "... 2024" fielen sonst zusammen), sondern durchgezählt.
    """
    used: Dict[Tuple[str, str], set] = {}
    for entry in (restore or {}).values():
        for group_name in ("sheets", "ids"):
            for new_name, old_name in entry.get(group_name, {}).items():
                used.setdefault((group_name, new_name.casefold()), set()).add(old_name)
    found = _identifiers(path)
    taken = {value.casefold() for _kind, value in found}
    renames: Dict[str, Dict[str, str]] = {"sheets": {}, "ids": {}}
    for kind, old in found:
        group_name = "sheets" if kind == "sheet" else "ids"
        group = renames[group_name]
        new, count = _replace_mapped_text(old, replacements)
        if not count or old in group:
            continue
        if kind == "sheet":  # Leerzeichen und Satzzeichen bleiben, nur die in Excel verbotenen Zeichen entfallen
            base = re.sub(r"[\[\]:*?/\\]", "", new).strip("' ") or "Blatt"
        else:
            base = re.sub(r"\W+" if kind == "mark" else r"[^\w.]+", "_", new).rstrip("_") or "n"
            if not (base[0].isalpha() or base[0] == "_"):
                base = "n_" + base
        limit = _IDENTIFIER_LIMITS[kind]
        safe, number = base[:limit], 1
        while safe.casefold() in taken or used.get((group_name, safe.casefold()), {old}) != {old}:
            number += 1
            safe = f"{base[:limit - len(str(number)) - 1]}_{number}"
        taken.add(safe.casefold())
        group[old] = safe
    return renames


def _sheet_reference(name: str) -> str:
    plain = re.fullmatch(r"[^\W\d]\w*", name) and not re.fullmatch(r"[A-Za-z]{1,3}\d+", name)
    return name if plain else "'" + name.replace("'", "''") + "'"


def _rename_references(value: str, renames: Dict[str, Dict[str, str]]) -> str:
    """Verweise in Formeln und Feldern: Blattnamen vor "!", Textmarken und definierte Namen als ganzes Wort."""
    sheets, ids = renames["sheets"], renames["ids"]

    def any_of(words) -> str:
        return "|".join(map(re.escape, sorted(words, key=len, reverse=True)))

    patterns = []
    if sheets:
        quoted = any_of(old.replace("'", "''") for old in sheets)
        patterns += [rf"'(?P<quoted>{quoted})'(?=!)", rf"(?<![\w.'\]])(?P<sheet>{any_of(sheets)})(?=!)"]
    if ids:
        patterns.append(rf"(?<![\w.'])(?P<id>{any_of(ids)})(?![\w.!'(])")
    if not patterns:
        return value

    def rename(match) -> str:
        found = match.groupdict()
        if found.get("id") is not None:
            return ids[found["id"]]
        old = found["sheet"] if found.get("sheet") is not None else found["quoted"].replace("''", "'")
        return _sheet_reference(sheets[old])

    return re.sub("|".join(patterns), rename, value)


def _rename_identifiers(path: Path, renames: Dict[str, Dict[str, str]]) -> None:
    """Nur Bezeichner und Verweise umbenennen (Rücktausch über die Zuordnung)."""
    fd, temp_name = tempfile.mkstemp(prefix="anonymizer_ids_", suffix=path.suffix)
    os.close(fd)
    temp_path = Path(temp_name)
    try:
        with zipfile.ZipFile(path, "r") as source, zipfile.ZipFile(
            temp_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True
        ) as target:
            for info in source.infolist():
                data = source.read(info)
                if info.filename.casefold().endswith(".xml"):
                    data, _count = _rewrite_xml_payload(data, [], texts_too=False, renames=renames)
                target.writestr(info, data)
        shutil.copy2(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


def _restore_entry(profile: "AnonymProfile", key: str, present: set) -> Tuple[dict, set]:
    """Zuordnung am Inhalt finden, nicht am Dateinamen: Dateien werden vor und nach der KI umbenannt.

    present = {(Gruppe, Bezeichner)} der Datei. Liefert ({(Gruppe, neu): alt}, was fehlt oder mehrdeutig ist).
    Mehrdeutig (Schlüssel aus früheren Fassungen, "") wird nie geraten, auch nicht über den Dateinamen.
    """
    def items(entry: dict) -> dict:
        return {(group, new): old for group in ("sheets", "ids") for new, old in entry.get(group, {}).items()}

    entries = [items(entry) for entry in profile.restore.values()]
    olds: Dict[tuple, set] = {}
    for entry in entries:
        for item, old in entry.items():
            olds.setdefault(item, set()).add(old)
    known = present & set(olds)
    found = {item: next(iter(olds[item])) for item in known if len(olds[item]) == 1 and "" not in olds[item]}
    targets = [(item[0], old.casefold()) for item, old in found.items()]
    found = {item: old for item, old in found.items() if targets.count((item[0], old.casefold())) == 1}
    # Was zu dieser Datei gehörte und fehlt: der Eintrag unter ihrem Namen, sonst der eine mit den meisten Treffern
    named = items(profile.restore.get(unicodedata.normalize("NFC", key), {}))
    if not known & set(named):
        best = max((len(known & set(e)) for e in entries), default=0)
        matches = {tuple(sorted(e)) for e in entries if best and len(known & set(e)) == best}
        named = dict.fromkeys(matches.pop()) if len(matches) == 1 else (named if not known else {})
    restored = {(group, old.casefold()) for (group, _new), old in found.items()}
    # Derselbe Dateiname in zwei Laeufen: das Original kann unter einem anderen Ersatz wiederhergestellt sein
    missing = {item for item in set(named) - present
               if not (olds.get(item) and {(item[0], old.casefold()) for old in olds[item]} <= restored)}
    return found, missing | (known - set(found))


_PLACEHOLDER_IN_IDENTIFIER = re.compile(r"[A-Z]+(?:_[A-Z]+)*_\d+_ANON")


def _still_replaced(path: Path, profile: "AnonymProfile") -> set:
    """Bezeichner, die nach dem Rücktausch noch einen Ersatzwert oder Platzhalter tragen."""
    words = {word.casefold() for value in (profile.tarnname, *profile.mappings.get("names", {}).values())
             if not _PLACEHOLDER_IN_IDENTIFIER.search(value or "") for word in re.findall(r"[^\W\d_]{3,}", value or "")}
    patterns = [re.escape(w) if len(w) > 3 else rf"(?<![^\W\d_]){re.escape(w)}(?![^\W\d_])" for w in words]

    def cut_off(kind: str, value: str) -> bool:
        """Am Längenlimit abgeschnittener Ersatzwert ("... Tarnle", "... PERSON_0")."""
        if len(value) < _IDENTIFIER_LIMITS[kind] - 3:
            return False
        # Gross geschrieben, damit ein eigenes Blatt "... Person" nicht als Platzhalter gilt
        if re.search(r"(?<![^\W\d_])PER(?:S(?:O(?:N(?:_\d*)?)?)?)?(?:_\d+)?$", value):
            return True
        tail = re.search(r"([^\W\d_]{3,})(?:_\d+)?$", value.casefold())
        return bool(tail) and any(word.startswith(tail.group(1)) for word in words)

    return {value for kind, value in _identifiers(path)
            if _PLACEHOLDER_IN_IDENTIFIER.search(value) or cut_off(kind, value)
            or any(re.search(pattern, value.casefold()) for pattern in patterns)}


def _merge_restore(entry: dict, other: dict) -> None:
    """Zwei Stände derselben Datei zusammenführen; bei Widerspruch nicht raten ("")."""
    for field_name, value in other.items():
        if isinstance(value, dict):
            group = entry.setdefault(field_name, {})
            for new, old in value.items():
                group[new] = old if group.get(new, old) == old else ""
        else:
            entry[field_name] = value if entry.get(field_name, value) == value else ""


# Zwischen diesen steht im Absatz nichts Sichtbares: Text davor und danach ist ein Wort. Alles andere (Tabulator,
# Umbruch, geschützter Trennstrich, Zeichnung, Fußnotenzeichen, Unbekanntes) trennt.
_JOINING = frozenset("""
r t hyperlink ins del moveFrom moveTo fld fldSimple fldChar instrText delText sdt sdtContent smartTag customXml
dir bdo proofErr bookmarkStart bookmarkEnd commentRangeStart commentRangeEnd moveFromRangeStart moveFromRangeEnd
moveToRangeStart moveToRangeEnd permStart permEnd softHyphen lastRenderedPageBreak
""".split())
_NO_TEXT = frozenset({"pPr", "rPr", "sdtPr", "sdtEndPr", "endParaRPr"})  # nur Eigenschaften


def _paragraph_pieces(elem, joined: set, text_tag: str) -> Iterable[str]:
    """Der Text eines Absatzes über Laufgrenzen hinweg; Absätze darin (Textfeld) sind eigene."""
    for child in elem:
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p" or tag in _NO_TEXT:
            continue
        if tag == text_tag:
            joined.add(child)
            yield child.text or ""
            continue
        # Hoch- oder tiefgestellt ist sichtbar abgesetzt, etwa eine getippte Fußnotenziffer am Namen
        apart = tag not in _JOINING or any(node.tag.endswith("}vertAlign") for node in child.iterfind("*/*"))
        if apart:
            yield "\n"
        yield from _paragraph_pieces(child, joined, text_tag)
        if apart and tag == "r":
            yield "\n"


def _xml_values(data: bytes) -> Iterable[str]:
    """Jeder Text und Attributwert eines XML-Teils, ohne Schriftangaben; der Text eines Absatzes am Stück.

    Word teilt ein Wort beliebig auf Läufe auf. Je Lauf geprüft, sähe "Berg|werk" wie der Name "Berg" aus.
    """
    pending = [(ElementTree.fromstring(data), "")]
    joined: set = set()  # schon im Absatz gelesen
    while pending:
        elem, parent = pending.pop()
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag == "p":
            # sichtbarer und gelöschter Text getrennt, sonst läse sich "Krane(r)witter" nicht als Name
            # Feldanweisungen ebenso: Word teilt auch sie auf Läufe
            for text_tag in ("t", "delText", "instrText"):
                text = ""
                for piece in _paragraph_pieces(elem, joined, text_tag):
                    # Buchstabe an Ziffer über eine Laufgrenze bleibt Grenze ("Kranewitter|12.03.")
                    edge = text[-1:] + piece[:1]
                    if len(edge) == 2 and edge.isalnum() and edge[0].isalpha() != edge[1].isalpha():
                        text += "\n"
                    text += piece
                if text.strip():
                    yield text
        pending.extend((child, tag) for child in elem)
        values = [None if elem in joined else elem.text, elem.tail]
        if not _names_a_font(tag, parent):
            values += elem.attrib.values()
        yield from (value for value in values if value)


def _package_residuals(path: Path, replacements: List[Tuple[str, str]]) -> bool:
    """Steht irgendwo im Paket, auch in einem Attribut, noch etwas, das ersetzt werden müsste?"""
    replacements = _plain(replacements)  # sonst träfe die Ziffern-Regel Attribute wie Hex-Kennungen
    with zipfile.ZipFile(path, "r") as archive:
        for name in archive.namelist():
            if name.casefold().endswith((".xml", ".rels", ".vml")):
                try:
                    if any(_replace_mapped_text(value, replacements)[1]
                           for value in _xml_values(archive.read(name))):
                        return True
                except ElementTree.ParseError:
                    return True
    return False


def _rewrite_xml_payload(data: bytes, replacements: List[Tuple[str, str]], *, texts_too: bool = True,
                         renames: Optional[Dict[str, Dict[str, str]]] = None) -> Tuple[bytes, int]:
    """Ersetzt in Texten und Attributwerten; ohne Treffer bleibt der Teil Byte für Byte erhalten.

    minidom statt ElementTree: Es behält Präfixe und Namensraum-Deklarationen, auch die nur in
    mc:Ignorable oder xsi:type genannten. Ohne sie öffnet Word die Datei nicht.
    """
    try:
        document = minidom.parseString(data, forbid_dtd=True)
    except ExpatError:
        decoded = data.decode("utf-8", errors="strict")
        replaced, count = _replace_mapped_text(decoded, replacements)
        return (replaced.encode("utf-8") if count else data), count

    nodes, pending = [], [document]
    while pending:
        node = pending.pop()
        nodes.append(node)
        pending.extend(reversed(node.childNodes))
    elements = [node for node in nodes if node.nodeType == node.ELEMENT_NODE]
    texts = (document.TEXT_NODE, document.CDATA_SECTION_NODE)
    # Kommentare liest niemand: sie werden entfernt, auch wenn sonst nichts zu ersetzen ist
    notes = [node for node in nodes
             if node.nodeType in (node.COMMENT_NODE, node.PROCESSING_INSTRUCTION_NODE)]
    for node in notes:
        node.parentNode.removeChild(node)
    # Ein durch Kommentar oder CDATA geteilter Name wird wieder ein Textstück
    split = [node for node in nodes if node.nodeType == node.CDATA_SECTION_NODE and any(
        other is not None and other.nodeType in texts for other in (node.previousSibling, node.nextSibling))]
    for node in split:
        node.parentNode.replaceChild(document.createTextNode(node.data), node)
    document.normalize()
    nodes, pending = [], [document]
    while pending:
        node = pending.pop()
        nodes.append(node)
        pending.extend(reversed(node.childNodes))

    count = 0
    if renames:
        for elem in elements:
            tag = elem.tagName.rsplit(":", 1)[-1]
            for key, value in list(elem.attributes.items()):
                attribute = (tag, key.rsplit(":", 1)[-1])
                kind = _IDENTIFIER_ATTRS.get(attribute)
                if kind or attribute in _REFERENCE_ATTRS:
                    changed = (renames["sheets" if kind == "sheet" else "ids"].get(value, value) if kind
                               else _rename_references(value, renames))
                    if changed != value:
                        elem.setAttribute(key, changed)
                        count += 1
            if tag in _REFERENCE_TEXT:
                for node in elem.childNodes:
                    if node.nodeType in texts:
                        changed = _rename_references(node.data, renames)
                        count += changed != node.data
                        node.data = changed
    # Word commonly divides one visible name over several runs. Collapse only
    # paragraph text nodes when a mapped value crosses those run boundaries.
    for paragraph in [elem for elem in elements if texts_too and elem.tagName.rsplit(":", 1)[-1] == "p"]:
        runs, pending = [], [paragraph]
        while pending:
            node = pending.pop()
            pending.extend(reversed([c for c in node.childNodes if c.nodeType == c.ELEMENT_NODE]))
            if node.tagName.rsplit(":", 1)[-1] == "t":
                runs.append([c for c in node.childNodes if c.nodeType in texts])
        parts = [c for run in runs for c in run]
        if not parts:
            continue
        replaced, occurrences = _replace_mapped_text("".join(c.data for c in parts), replacements)
        if occurrences:
            parts[0].data = replaced
            for part in parts[1:]:
                part.data = ""
            count += occurrences

    for node in nodes:
        if texts_too and node.nodeType in texts:
            node.data, occurrences = _replace_mapped_text(node.data, replacements)
            count += occurrences
    for elem in elements:
        parent = getattr(elem.parentNode, "tagName", "")
        if _names_a_font(elem.tagName.rsplit(":", 1)[-1], parent.rsplit(":", 1)[-1]):
            continue
        for key, value in list(elem.attributes.items()):
            if key == "xmlns" or key.startswith("xmlns:"):
                continue
            replaced, occurrences = _replace_mapped_text(value, _plain(replacements))
            if occurrences:
                elem.setAttribute(key, replaced)
                count += occurrences
    if not count and not notes:
        return data, 0
    # toxml schreibt Umbruch und Tab in Attributen roh; beim nächsten Lesen würden daraus Leerzeichen
    marks = (("\n", "\ue000", b"&#10;"), ("\r", "\ue001", b"&#13;"), ("\t", "\ue002", b"&#9;"))
    for elem in elements:
        for key, value in list(elem.attributes.items()):
            if any(char in value for char, _mark, _ref in marks):
                for char, mark, _ref in marks:
                    value = value.replace(char, mark)
                elem.setAttribute(key, value)
    out = document.toxml(encoding="utf-8", standalone=document.standalone)
    for _char, mark, ref in marks:
        out = out.replace(mark.encode("utf-8"), ref)
    return out, count


def _sanitize_ooxml_package(path: Path, replacements: List[Tuple[str, str]],
                            restore: Optional[Dict[str, dict]] = None) -> int:
    _validate_archive(path)
    renames = _identifier_renames(path, _plain(replacements), restore)
    count = 0
    fd, temp_name = tempfile.mkstemp(prefix="anonymizer_ooxml_", suffix=path.suffix)
    os.close(fd)
    temp_path = Path(temp_name)
    try:
        with zipfile.ZipFile(path, "r") as source, zipfile.ZipFile(
            temp_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True
        ) as target:
            for info in source.infolist():
                data = source.read(info)
                lower_name = info.filename.casefold()
                if lower_name.startswith("docprops/thumbnail"):
                    continue  # Bild der ersten Seite, niemand kann es pruefen
                if info.filename == "_rels/.rels":
                    data = re.sub(rb'<Relationship [^>]*Target="/?docProps/thumbnail[^>]*/>', b"", data)
                if lower_name.endswith((".xml", ".rels", ".vml")):
                    # Den Fließtext ersetzen python-docx/openpyxl, seine Attribute und Verweise nicht.
                    data, occurrences = _rewrite_xml_payload(
                        data, replacements, renames=renames,
                        texts_too=lower_name.endswith(".rels") or not info.filename.startswith(_BODY_PARTS))
                    count += occurrences
                target.writestr(info, data)
        shutil.copy2(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)
    return count


_FUNCTION_LOCAL_PARTS = frozenset({"info", "poststelle", "sekretariat", "kontakt", "mail", "service"})
_NOT_A_NAME_PART = frozenset({"frau", "herr", "dr", "prof", "med", "von", "van", "der", "den", "zu"})
# Grenze eines Namens im Dateinamen: alles ausser Buchstaben ("_", "-", ".", Ziffern) und der Wechsel klein -> gross
_CAMEL = r"(?-i:(?<=[a-zäöüß])(?=[A-ZÄÖÜ]))"


def _replace_names_in_filename(name: str, profile: AnonymProfile, *, anywhere: bool = True,
                               short_hits: Optional[set] = None) -> str:
    """Eingetragene Namen in einem Datei- oder Ordnernamen ersetzen: ohne Gross-/Kleinschreibung, auch ae/oe/ue/ss.

    Mit anywhere zählen eingetragene Namen ab fünf Buchstaben auch mitten in einem Wort ("aktekranewitter").
    Kürzere und nur erkannte Namen (Platzhalter), die nur mitten in einem Wort stecken, bleiben stehen und landen in
    short_hits.
    """
    def spelling(word: str) -> str:
        pattern = re.escape(word.lower())
        for umlaut, written in (("ä", "ae"), ("ö", "oe"), ("ü", "ue"), ("ß", "ss")):
            bare = {"ä": "|a", "ö": "|o", "ü": "|u"}.get(umlaut, "") if umlaut in word.lower() else ""
            pattern = re.sub(f"{umlaut}|{written}", f"(?:{umlaut}|{written}{bare})", pattern)
        return pattern

    forms: Dict[str, str] = {}
    long_forms, short_forms = set(), set()
    for old, new in profile.mappings.get("names", {}).items():
        entered = not re.fullmatch(r"\[[A-Z_]+_\d+_ANON\]", new)
        words = re.findall(r"[^\W\d_]+", unicodedata.normalize("NFC", old))
        parts = [word for word in words if len(word) >= 3 and word.lower() not in _NOT_A_NAME_PART]
        if words:
            form = r"[\W\d_]*".join(map(spelling, words))
            forms[form] = new
            (long_forms if entered and len("".join(words)) >= 5 else short_forms).add(form)
        for part in parts if len(words) > 1 else []:
            forms.setdefault(spelling(part), new)
            (long_forms if entered and len(part) >= 5 else short_forms).add(spelling(part))

    name = unicodedata.normalize("NFC", name)
    held: List[str] = []

    def hold(new: str) -> str:
        held.append(re.sub(r'[\\/:*?"<>|]', "-", new))
        return f"\0{len(held) - 1}\0"

    for form, new in sorted(forms.items(), key=lambda item: len(item[0]), reverse=True):
        pattern = rf"(?:(?<![^\W\d_])|{_CAMEL})(?:{form})(?=s?(?:(?![^\W\d_])|{_CAMEL}))"
        if anywhere and form in long_forms:
            pattern = form
        name = re.sub(pattern, lambda match, new=new: hold(new), name, flags=re.IGNORECASE)
    if short_hits is not None:
        short_hits.update(form for form in short_forms if re.search(form, name, flags=re.IGNORECASE))
    return re.sub("\0(\\d+)\0", lambda match: held[int(match.group(1))], name)


def _safe_file_name(name: str, profile: AnonymProfile) -> str:
    """Dateiname ohne eingetragene Namen; die Endung bleibt."""
    path = Path(unicodedata.normalize("NFC", name))
    stem = _replace_names_in_filename(path.stem, profile)
    safe = _replace_mapped_text(stem + path.suffix, _collect_replacements(profile))[0]
    return name if safe == path.name else safe  # ohne Fund bleibt die Schreibweise der Platte


_REVIEW_PART_OF_NAME = "Teil eines eingetragenen Namens, hier als gewöhnliches Wort gelesen"
_REVIEW_DETECTED = "Erkannt, aber nicht sicher ein Name; nicht ersetzt"
_REVIEW_SPLIT = "Treffer über Zeilen oder Zellen; nur die Namensteile wurden ersetzt"
_REVIEW_FILE_NAME = "Kurzer Name mitten in einem Datei- oder Ordnernamen"
_REVIEW_LINK = "Pfad in einer externen Verknüpfung"
_REVIEW_LEFT = "Name oder Namensteil bleibt stehen, auch mitten in einem Wort"
_REVIEW_TAKEN = "Der Ersatzname stand schon im Text; beim Rücktausch prüfen"


def _without_fallback(element, inside: str = ""):
    """Alle Nachfahren ohne die Ersatzdarstellung (mc:Fallback); mit inside auch ohne verschachtelte solche Elemente."""
    for child in element:
        if child.tag.endswith("}Fallback") or (inside and child.tag.endswith(inside)):
            continue
        yield child
        yield from _without_fallback(child, inside)


def _located_segments(path: Path) -> List[Tuple[str, str]]:
    """(Fundstelle, Text) einer Datei; leer, wenn das Format keine Fundstellen hergibt."""
    suffix = path.suffix.lower()
    segments: List[Tuple[str, str]] = []
    try:
        if suffix == ".docx":
            labels = {"document": "", "header": "Kopfzeile, ", "footer": "Fußzeile, ",
                      "footnotes": "Fußnote, ", "endnotes": "Endnote, "}
            with zipfile.ZipFile(path) as archive:
                for name in archive.namelist():
                    part = re.fullmatch(r"word/([a-z]+?)\d*\.xml", name)
                    if not part or part.group(1) not in labels:
                        continue
                    root = ElementTree.fromstring(archive.read(name))
                    paragraphs = (e for e in _without_fallback(root) if e.tag.endswith("}p"))
                    for number, paragraph in enumerate(paragraphs, start=1):
                        text = "".join(t.text or "" if t.tag.endswith("}t") else "\n"
                                       for t in _without_fallback(paragraph, inside="}p")
                                       if t.tag.endswith(("}t", "}br", "}tab")))
                        segments.append((f"{labels[part.group(1)]}Absatz {number}", text))
        elif suffix == ".xlsx":
            book = _load_workbook(path)
            for sheet in book.worksheets:
                segments.append(("Blattname", sheet.title))
                segments.extend((f"Blatt {sheet.title}, Zelle {cell.coordinate}", str(cell.value))
                                for row in sheet.iter_rows() for cell in row if cell.value is not None)
            book.close()
        elif suffix == ".pdf":
            with open(path, "rb") as handle:
                segments = [(f"Seite {number}", page.extract_text() or "")
                            for number, page in enumerate(PdfReader(handle).pages, start=1)]
        elif suffix in (".txt", ".md"):
            segments = [(f"Zeile {number}", line) for number, line in
                        enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1)]
    except Exception:  # die Liste fällt dann auf den ganzen Text zurück
        return []
    return segments


def _review_entries(items, path: Path, text: str) -> List[ReviewEntry]:
    """items: (Wort, Grund, Filter für Fundstellen oder None). Gleiche Wörter werden zusammengefasst."""
    wanted: Dict[str, tuple] = {}
    for word, reason, accept in items:
        # "\u241e" trennt Werte aus dem Paket; derselbe Fund mit Umbruch oder doppeltem Leerzeichen zählt einmal
        word = next((" ".join(piece.split()) for piece in word.split("\u241e") if piece.split()), "")
        if word:
            wanted.setdefault(word.casefold(), (word, reason, accept))
    if not wanted:
        return []
    segments = _located_segments(path)
    entries = []
    for word, reason, accept in wanted.values():
        pattern = re.compile(r"(?<!\w)" + r"\s+".join(map(re.escape, word.split())) + r"(?!\w)",
                             0 if accept else re.IGNORECASE)
        if reason == _REVIEW_LEFT:  # steckt mitten in einem Wort
            pattern = re.compile(re.escape(word), re.IGNORECASE)
        entry = None
        # Ohne Fundstelle (Attribut, Zeilenumbruch mitten im Namen) im ganzen Text suchen
        for places in (segments, [("Text der Datei", text)]):
            for location, segment in places:
                for match in pattern.finditer(segment):
                    if accept and not accept(match):
                        continue
                    if entry:
                        entry.count += 1
                    else:
                        around = segment[max(0, match.start() - 30):match.end() + 30]
                        entry = ReviewEntry(word, " ".join(around.replace("\u241e", " ").split()), location, reason)
            if entry:
                break
        entries.append(entry or ReviewEntry(word, "", "Text der Datei", reason))
    return entries


_REVIEW_NEIGHBOR = "Steht direkt neben einem Namen; wahrscheinlich Teil davon"
_ARTICLES = r"(?:[Dd](?:er|ie|as|en|em|es)|[Ee]in(?:e[mnrs]?)?|[Ii]m|[Aa]m|[Zz]um|[Zz]ur|[Bb]eim|[Vv]om)"
_TITLE_BEFORE = r"(?:Frau|Herrn?|Fr\.|Hr\.|Familie|Fam\.|Dr\.|Prof\.)[ \t]+"


# Nur für die Rangfolge der Prüfliste: Berichtswörter und Füllwörter. Keine Wörter, die auch Nachnamen sind.
_RANK_WORDS = frozenset("""
abschluss anwesend ausblick ausdauer befund eltern empfehlung geboren konzentration lehrkraft motorik mutter pause
rückruf schulvorbereitung selbstständigkeit sprache stifthaltung teilhabe termin unterschrift vater verhalten
verlauf verordnung wahrnehmung wortschatz ziel ziele name
""".split())
# Füllwörter: vor einem Namen nie ein Nachname ("Mit Quirin")
_FUNCTION_WORDS = frozenset("""
aber am auch bei beim dann das dem den der des die durch ein eine einem einen einer eines für hat heute im ist
mehr meist mit nach nicht noch sehr seit sind soll täglich und vom von war werden wird zum zur
an auf aus bis dass denn in kein keine nur ob oder schon so um unter über vor weil wenn wie zu
""".split())
_RANK_WORDS |= _FUNCTION_WORDS
# Endungen, die in Nachnamen praktisch nicht vorkommen
_RANK_SUFFIXES = ("keit", "schaft", "tion", "tionen", "ungen")


def _first_names() -> set:
    return DEUTSCHE_VORNAMEN_M | DEUTSCHE_VORNAMEN_W


def _neighbor_words(segments, replacements: set) -> Dict[str, str]:
    """Großgeschriebene Wörter, die direkt neben einem Ersatzwert, Vornamen oder (dahinter) einer Anrede stehen
    bleiben: {casefold: Wort}. Direkt heißt: nur Leerzeichen oder Bindestrich, vor dem Namen auch ein Komma
    ("Nachname, Vorname"). Steht auch der Vorname noch da, zählen beide zusammen."""
    found: Dict[str, str] = {}
    capital = r"[A-ZÄÖÜ][^\W\d_]+(?:-[A-ZÄÖÜ][^\W\d_]+)?"
    after = re.compile(r"(?<!\w)(?=([^\W\d_]\w*)(\]?\.?[ \u00a0]+|\]?-)(" + capital + r"))")
    before = re.compile(r"(?<![\w-])(?=(" + capital + r")(?:,?[ \u00a0]+|-)\[?([^\W\d_]\w*))")
    skip = replacements | _PERSON_TITLES | _NOT_A_NAME_PART | _first_names()

    def is_name(anchor: str) -> Tuple[bool, bool]:
        replaced = anchor.casefold() in replacements or bool(re.fullmatch(r"[A-Z_]+_\d+_ANON", anchor))
        return replaced, anchor[:1].isupper() and anchor.casefold() in _first_names()

    for _location, segment in segments:
        for match in after.finditer(segment):
            anchor, gap, word = match.groups()
            title = anchor.casefold() in _PERSON_TITLES
            replaced, first = is_name(anchor)
            if not (replaced or title or first) or ("." in gap and not title) or word.casefold() in skip:
                continue
            if first and not replaced:
                word = f"{anchor} {word}"
            found.setdefault(word.casefold(), word)
        for match in before.finditer(segment):
            word, anchor = match.groups()
            replaced, first = is_name(anchor)
            if (replaced or first) and word.casefold() not in skip | _FUNCTION_WORDS:
                found.setdefault(word.casefold(), word)
    return found


def _has_title_or_first_name(word: str, text: str) -> bool:
    if any(token in _first_names() for token in word.casefold().split()):
        return True
    escaped = re.escape(word)
    if any(after.casefold() in _first_names()
           for after in re.findall(r"(?<!\w)" + escaped + r",[ \t]*([^\W\d_]+)", text, re.IGNORECASE)):
        return True
    return bool(re.search(_TITLE_BEFORE + escaped, text, re.IGNORECASE)) or any(
        before.casefold() in _first_names()
        for before in re.findall(r"([^\W\d_]+)[ \t]+" + escaped + r"(?!\w)", text, re.IGNORECASE))


def _is_probably_a_word(word: str, text: str) -> bool:
    """Nur belegte gewöhnliche Wörter kommen in die zweite Stufe, nie etwas mit Anrede oder Vorname.

    Ein Artikel davor belegt nichts ("die Kranewitter"). Im Zweifel erste Stufe.
    """
    if _has_title_or_first_name(word, text):
        return False
    vocabulary = {w.casefold() for w in _REPORT_WORDS | _NER_COMMON_WORDS | _CALENDAR_WORDS | _RANK_WORDS}

    def ordinary(token: str) -> bool:
        return (token in vocabulary
                # "Förderplan", "Schulbericht", aber nicht "Kaplan"
                or any(token.endswith(head) and len(token) >= len(head) + 4 for head in _NER_COMMON_HEADS)
                or (len(token) >= 9 and token.endswith(_RANK_SUFFIXES))
                # "logopädischer", "ärztliche", aber nicht "Fischer" oder "Ehrlich"
                or bool(re.fullmatch(r"\w{5,}isch(?:e[mnrs]?)?|\w{4,}liche[mnrs]?", token)))

    parts = [t for t in (part.strip(".,;:") for part in word.split()) if t]
    judged = [t.casefold() for t in parts if not (t.islower() and t in _FUNCTION_WORDS)]  # "weil die"
    return bool(parts) and all(map(ordinary, judged))


def _words_file() -> Path:
    return Path(os.environ.get("ANONYMIZER_HOME", Path.home() / ".anonymizer")) / "anonymizer_whitelist.json"


def _read_words_file() -> dict:
    """Inhalt der gemeinsamen Datei, {} wenn sie fehlt. Editoren unter Windows schreiben BOM oder cp1252."""
    path = _words_file()
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return {}
    try:
        try:
            content = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            content = raw.decode("cp1252")
        data = json.loads(content)
        words = data.get("words", []) if isinstance(data, dict) else None
        if isinstance(words, list) and all(isinstance(word, str) for word in words):
            return data
    except ValueError:
        pass
    raise ValueError(f"{path.name} ist nicht lesbar (kein JSON-Objekt oder „words“ ist keine Liste von Wörtern). Nächster Schritt: die Datei reparieren "
                     "oder wegräumen.")


def _shared_words() -> List[str]:
    """Für alle Akten gemerkte "ist kein Name". Sie sortieren nur die Prüfliste."""
    try:
        return _read_words_file().get("words", [])
    except (OSError, ValueError) as error:
        logger.warning("Gemerkte Wörter nicht gelesen: %s", error)
        return []


def mark_not_a_name(words: Iterable[str], profile: "AnonymProfile | None" = None) -> List[str]:
    """Merkt "ist kein Name": mit profile für diese Akte (Schlüssel danach neu speichern), sonst für alle.

    Gemerktes sortiert nur die Prüfliste: Der Eintrag rückt in die zweite Stufe. Ersetzt wird wie vorher, und kein
    Eintrag verschwindet. Nie angenommen: Anrede, Titel, Vorname, eingetragener Name; für alle nur einzelne Wörter.
    Liefert die angenommenen Wörter.
    """
    registered = set()
    if profile is not None:
        registered = {part.casefold() for name in profile.mappings.get("names", {}) for part in re.split(r"[\s-]+", name)}
    accepted = []
    for word in words:
        word = " ".join(word.split())
        parts = [part for part in re.split(r"[\s.]+", word) if part]  # "Dr.Vural" sind zwei
        tokens = [token.casefold() for part in parts for token in part.split("-") if token]
        if not tokens or registered.intersection(tokens):
            continue
        if any(token in _PERSON_TITLES or token in _first_names() for token in tokens):
            continue
        if profile is None and (len(parts) != 1 or not re.fullmatch(r"[^\W\d_]+(?:-[^\W\d_]+)*", parts[0])):
            continue
        accepted.append(" ".join(parts))
    if not accepted:
        return []
    if profile is not None:
        profile.not_names = sorted(set(profile.not_names) | set(accepted))
        profile.key_unsaved = True
    else:
        path = _words_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        with _file_lock(path):  # sonst gehen bei gleichzeitigen Läufen Einträge verloren
            data = _read_words_file()
            data["words"] = sorted(set(data.get("words", [])) | set(accepted))
            fd, temp = tempfile.mkstemp(prefix=".words-", suffix=".tmp", dir=path.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(data, handle, ensure_ascii=False, indent=2)
                os.replace(temp, path)
            finally:
                Path(temp).unlink(missing_ok=True)
    return accepted


def _external_paths(path: Path) -> List[ReviewEntry]:
    """Verweise auf andere Dateien: Ihr Pfad kann Namen tragen, die niemand eingetragen hat."""
    if path.suffix.lower() not in (".docx", ".xlsx"):
        return []
    found: Dict[str, int] = {}
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            if name.endswith(".rels"):
                for elem in ElementTree.fromstring(archive.read(name)):
                    target = elem.get("Target", "")
                    if (elem.get("TargetMode") == "External"
                            and not re.match(r"(?i)(https?|mailto|tel|ftp):", target)):
                        found[unquote(target)] = found.get(unquote(target), 0) + 1
    return [ReviewEntry(target, target, "Externe Verknüpfung", _REVIEW_LINK, number)
            for target, number in found.items()]


def _picture_only_reason(path: Path) -> str:
    """Eine Arbeitsmappe, die nur ein Bild enthält, hätte nach dem Leeren nichts Lesbares mehr."""
    if path.suffix.lower() != ".xlsx":
        return ""
    try:
        with zipfile.ZipFile(path) as archive:
            if not any(name.startswith("xl/media/") for name in archive.namelist()):
                return ""
        book = _load_workbook(path)
        empty = not any(cell.value not in (None, "") for sheet in book.worksheets
                        for row in sheet.iter_rows() for cell in row)
        book.close()
    except Exception:  # kaputte Dateien melden die nächsten Schritte
        return ""
    return "enthält keinen lesbaren Text" if empty else ""


def _restore_unchanged_parts(original: bytes, path: Path) -> None:
    """python-docx schreibt jeden XML-Teil neu. Wo sich am Inhalt nichts geändert hat, kommen die alten Bytes zurück."""
    def same(before: bytes, after: bytes) -> bool:
        try:  # mit Kommentaren: ein entfernter Kommentar ist eine Änderung
            return (_canonicalize(before, with_comments=True)
                    == _canonicalize(after, with_comments=True))
        except (ElementTree.ParseError, ValueError):
            return False

    with zipfile.ZipFile(io.BytesIO(original)) as source, zipfile.ZipFile(path) as current:
        old = set(source.namelist())
        parts = []
        for info in current.infolist():
            data = current.read(info)
            if info.filename in old and info.filename.casefold().endswith((".xml", ".rels", ".vml")):
                before = source.read(info.filename)
                if before != data and same(before, data):
                    data = before
            parts.append((info, data))
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as target:
        for info, data in parts:
            target.writestr(info, data)


def _anonymize_relative_path(relative_path: Path, profile: AnonymProfile) -> Path:
    replacements = _collect_replacements(profile)
    safe_parts: List[str] = []
    for part in relative_path.parts:
        replaced, _ = _replace_mapped_text(part, replacements)
        if replaced in ("", ".", "..") or Path(replaced).name != replaced:
            raise ValueError("Anonymized path component is unsafe")
        safe_parts.append(replaced)
    return Path(*safe_parts)


def _publish_tree_atomically(staging: Path, destination: Path) -> None:
    """Copy into a same-volume sibling and expose the complete tree in one rename."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlink(destination.parent)
    _reject_symlink(destination, allow_missing_leaf=True)

    publish_root = Path(
        tempfile.mkdtemp(prefix=".anonymizer-publish-", dir=destination.parent)
    )
    candidate = publish_root / "tree"
    try:
        shutil.copytree(staging, candidate)
        if destination.exists():
            if not destination.is_dir() or any(destination.iterdir()):
                raise ValueError("Der Zielordner ist inzwischen nicht mehr leer. "
                                 "Nächster Schritt: einen leeren oder neuen Ordner wählen und noch einmal starten.")
            destination.rmdir()
        os.replace(candidate, destination)
    finally:
        shutil.rmtree(publish_root, ignore_errors=True)


def get_key_path(client_id: str) -> Path:
    """
    Gibt den sicheren Pfad für eine Schlüssel-Datei zurück.

    Args:
        client_id: Klienten-ID (z.B. 'K_0042')

    Returns:
        Path zur .schluessel.enc Datei im lokalen Speicher
    """
    safe_client_id = _validate_client_id(client_id)
    keys_dir = get_local_keys_dir()
    result = keys_dir / f"{safe_client_id}.schluessel.enc"
    if result.parent.resolve(strict=True) != keys_dir.resolve(strict=True):
        raise ValueError("Key path escaped the local key directory")
    return result


def _clear_hidden_attribute(filepath: Path):
    """Entfernt das Windows Hidden-Attribut (noetig vor Ueberschreiben)."""
    if os.name == "nt" and filepath.exists():
        try:
            import ctypes
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(filepath))
            if attrs != -1 and (attrs & 0x02):
                ctypes.windll.kernel32.SetFileAttributesW(str(filepath), attrs & ~0x02)
        except Exception:
            pass


def _set_hidden_attribute(filepath: Path):
    """Setzt das Windows Hidden-Attribut auf eine Datei (nur Windows)."""
    if os.name == "nt":
        try:
            import ctypes
            FILE_ATTRIBUTE_HIDDEN = 0x02
            ctypes.windll.kernel32.SetFileAttributesW(str(filepath), FILE_ATTRIBUTE_HIDDEN)
        except Exception:
            pass  # Nicht kritisch


# ═══════════════════════════════════════════════════════════════
# AES-Verschluesselung fuer Schluessel
# ═══════════════════════════════════════════════════════════════

def _derive_key(password: str, salt: bytes) -> bytes:
    """Leitet AES-Schluessel aus Passwort ab (PBKDF2)."""
    if not CRYPTO_AVAILABLE:
        raise RuntimeError("cryptography-Paket nicht installiert: pip install cryptography")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


# Aufbau der Schlüsseldatei. Höher zählen, sobald eine ältere Fassung sie falsch lesen würde.
_KEY_LAYOUT = 2

_SHORT_PASSWORD = ("Das Passwort braucht mindestens 12 Zeichen. Nächster Schritt: ein längeres wählen. "
                   "Vorhandene Schlüssel lassen sich weiter mit ihrem alten Passwort öffnen.")
# Nur für Anwendungen mit Altbestand: vorhandene Schlüssel auch aus synchronisierten Ordnern lesen.
ALLOW_SYNCED_KEY_READ = False


_KEY_IN_THE_WAY = ("Dort liegt schon eine Schlüsseldatei, die dieser Schlüssel nicht ersetzen darf (anderer Fall, "
                   "anderes Passwort oder Zuordnungen würden fehlen, etwa aus einem gleichzeitigen Lauf). Nichts "
                   "löschen. Nächster Schritt: den Schlüssel neu laden und den Lauf erneut starten; gehört die Datei "
                   "zu einem anderen Fall, einen anderen Dateinamen wählen.")


@contextlib.contextmanager
def _file_lock(path: Path, wait: float = 10.0):
    """Sperre des Betriebssystems auf einer Nebendatei; sie faellt auch bei einem Absturz von selbst."""
    fd = os.open(path.parent / f".{path.name}.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        deadline = time.monotonic() + wait
        while True:
            try:
                if os.name == "nt":
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise TimeoutError("Ein anderer Lauf speichert gerade diese Datei. "
                                       "Nächster Schritt: warten, bis er fertig ist, und neu starten.") from None
                time.sleep(0.1)
        yield
    finally:
        os.close(fd)  # gibt die Sperre frei


def _may_replace_key(path: Path, profile: AnonymProfile, password: str) -> bool:
    """Nur derselbe Fall mit demselben Passwort, und nichts, was die alte Datei kennt, darf verloren gehen."""
    try:
        old = decrypt_key_file(str(path), password)
    except Exception:
        return False
    def kept(name: str, entry: dict) -> bool:  # "" steht fuer mehrdeutig und ersetzt den alten Wert
        new = profile.restore.get(name)
        return new is not None and all(
            new.get(group, {}).get(key) in (value, "")
            for group, values in entry.items() if isinstance(values, dict) for key, value in values.items())

    return old.client_id == profile.client_id and all(kept(*item) for item in old.restore.items()) and all(
        profile.mappings.get(category, {}).get(key) == value
        for category, mapping in old.mappings.items() for key, value in mapping.items())


def encrypt_key_file(profile: AnonymProfile, output_path: str, password: str) -> Path:
    """
    Speichert das AnonymProfile authentifiziert mit Fernet verschlüsselt.

    Args:
        profile: Das Anonymisierungsprofil mit allen Mappings
        output_path: Pfad für die verschlüsselte Datei (.schluessel.enc)
        password: Passwort für die Verschlüsselung
    """
    if not CRYPTO_AVAILABLE:
        raise RuntimeError("cryptography-Paket nicht installiert: pip install cryptography")
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError(_SHORT_PASSWORD)

    # Profil als JSON serialisieren
    data = {
        "version": profile.version,
        "client_id": profile.client_id,
        "tarnname": profile.tarnname,
        "fake_geburtsdatum": profile.fake_geburtsdatum,
        "mappings": profile.mappings,
        "created": profile.created or datetime.now().isoformat(),
        "word_names": profile.word_names,
        "not_names": profile.not_names,
        "layout": _KEY_LAYOUT,
        "restore": profile.restore,
        "whitelist": profile.whitelist or []
    }
    plaintext = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")

    # Verschlüsseln
    salt = os.urandom(16)
    key = _derive_key(password, salt)
    fernet = Fernet(key)
    encrypted = fernet.encrypt(plaintext)

    # Speichern: Salt (16 Bytes fest) + verschlüsselte Daten
    path = _entry_path(output_path)
    if _is_cloud_path(path):
        raise ValueError("Neue Schlüssel dürfen nicht in einem synchronisierten Ordner liegen (z. B. OneDrive). "
                         "Nächster Schritt: einen lokalen Ordner wählen.")
    _reject_symlink(path, allow_missing_leaf=True)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _reject_symlink(path.parent)
    with _file_lock(path):
        if path.exists() and not _may_replace_key(path, profile, password):
            raise FileExistsError(_KEY_IN_THE_WAY)
        _clear_hidden_attribute(path)  # Falls Datei existiert und Hidden ist

        temp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(temp_path, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(salt)  # genau 16 Bytes
                stream.write(encrypted)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_path, path)
            try:
                path.chmod(0o600)
            except OSError:
                pass
        finally:
            temp_path.unlink(missing_ok=True)

    # Hidden-Attribut setzen (Schutz vor versehentlichem Zugriff)
    _set_hidden_attribute(path)
    profile.key_unsaved = False

    return path


def decrypt_key_file(key_path: str, password: str) -> AnonymProfile:
    """
    Lädt und entschlüsselt ein AnonymProfile.

    Args:
        key_path: Pfad zur .schluessel.enc Datei
        password: Passwort für die Entschlüsselung
    """
    if not CRYPTO_AVAILABLE:
        raise RuntimeError("cryptography-Paket nicht installiert: pip install cryptography")

    path = _entry_path(key_path)
    if _is_cloud_path(path) and not ALLOW_SYNCED_KEY_READ:
        raise ValueError("Dieser Schlüssel liegt in einem synchronisierten Ordner. "
                         "Nächster Schritt: die Datei in einen lokalen Ordner verschieben.")
    path = _validate_regular_input(path)
    if path.stat().st_size > _MAX_KEY_FILE_BYTES:
        raise ValueError("Key file exceeds the 10 MiB safety limit")
    with open(path, "rb") as f:
        content = f.read(_MAX_KEY_FILE_BYTES + 1)
    if not 32 <= len(content) <= _MAX_KEY_FILE_BYTES:
        raise ValueError("Invalid encrypted key file length")

    # Salt (erste 16 Bytes) und verschlüsselte Daten trennen
    salt = content[:16]
    encrypted = content[16:]

    # Entschlüsseln
    key = _derive_key(password, salt)
    fernet = Fernet(key)
    plaintext = fernet.decrypt(encrypted)

    # JSON parsen
    data = json.loads(plaintext.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Invalid encrypted profile payload")
    if data.get("layout", 1) > _KEY_LAYOUT:
        raise ValueError("Dieser Schlüssel wurde mit einer neueren Fassung angelegt, bitte aktualisieren.")
    for required in ("client_id", "tarnname", "fake_geburtsdatum", "mappings"):
        if required not in data:
            raise ValueError("Invalid encrypted profile payload")
    _validate_client_id(data["client_id"])
    if not isinstance(data["mappings"], dict):
        raise ValueError("Invalid encrypted profile mappings")

    return AnonymProfile(
        client_id=data["client_id"],
        tarnname=data["tarnname"],
        fake_geburtsdatum=data["fake_geburtsdatum"],
        mappings=data.get("mappings", {}),
        created=data.get("created", ""),
        version=data.get("version", 1),
        whitelist=data.get("whitelist", []),
        word_names=data.get("word_names", []),
        not_names=data.get("not_names", []),
        # Schlüssel ohne "layout" kennen nur die Pfade
        restore=data.get("restore") or {new: {"path": old} for new, old in data.get("restore_paths", {}).items()},
    )


def _extract_legacy_doc_text(filepath: str) -> str:
    """
    Extrahiert Text aus altem Word-Binaerformat (.doc) via antiword oder
    LibreOffice (soffice). Spiegelt dieselbe Fallback-Kette wie
    document_pipeline.py::_extract_doc(), damit Sensible-Daten-Scan und
    LLM-Prompt-Buendelung denselben Dokumenteninhalt sehen.
    """
    if _validate_regular_input(Path(filepath)).stat().st_size > 25 * 1024 * 1024:
        raise ValueError('Legacy DOC exceeds the 25 MiB conversion limit')
    import subprocess
    import shutil

    if shutil.which("antiword"):
        try:
            result = subprocess.run(
                ["antiword", filepath],
                capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=30
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
        except Exception:
            pass

    if shutil.which("soffice"):
        try:
            import tempfile
            with tempfile.TemporaryDirectory() as tmpdir:
                result = subprocess.run(
                    ["soffice", "--headless", "--convert-to", "txt:Text",
                     "--outdir", tmpdir, filepath],
                    capture_output=True, timeout=60
                )
                if result.returncode == 0:
                    txt_file = Path(tmpdir) / (Path(filepath).stem + ".txt")
                    if txt_file.exists():
                        return txt_file.read_text(encoding="utf-8", errors="replace")
        except Exception:
            pass

    return ""


# ═══════════════════════════════════════════════════════════════
# E-Mail-Extraktion (.eml via Stdlib email, .msg via extract-msg)
# ═══════════════════════════════════════════════════════════════

# Header, deren Werte personenbezogene Daten tragen koennen (fuer .eml)
_EML_SENSITIVE_HEADERS = (
    "from", "to", "cc", "bcc", "reply-to", "sender", "subject",
    "resent-from", "resent-to", "resent-cc", "return-path",
)
# Header, deren Vorhandensein eine "echte" E-Mail belegt (Fail-closed-Kriterium:
# unlesbarer Muelleingang duerfe nicht als "erfolgreich anonymisiert" durchgehen)
_EML_VALIDITY_HEADERS = (
    "from", "to", "cc", "bcc", "subject", "date", "message-id",
    "received", "reply-to", "return-path", "delivered-to", "sender",
)


def _replace_header(value, replacements):
    """(neuer Kopfzeilenwert, Trefferzahl). Adressen werden neu aufgebaut: ein Platzhalter wie
    "[PERSON_001_ANON]" ohne Anführungszeichen macht die Zeile ungültig, die Rückübersetzung liest dann "<>"."""
    text, count = _apply_replacements(str(value), replacements)
    addresses = getattr(value, "addresses", ())
    if not count or not addresses or any(not a.domain for a in addresses):
        return text, count
    try:
        return [_Address(_apply_replacements(a.display_name, replacements)[0],
                         addr_spec=_apply_replacements(a.addr_spec, replacements)[0]) for a in addresses], count
    except (ValueError, _HeaderParseError):
        return text, count


def eml_date(value) -> str:
    moment = getattr(value, "datetime", None)
    return moment.strftime("%d.%m.%Y %H:%M") if moment else str(value)


_EML_KEPT_HEADERS = frozenset(_EML_SENSITIVE_HEADERS) | {
    "date", "mime-version", "content-type", "content-transfer-encoding", "content-disposition"}
_EML_CONTAINERS = ("multipart/mixed", "multipart/alternative", "multipart/related")


def _html_readings(markup: str) -> List[str]:
    """Der sichtbare Text eines HTML-Teils, mit und ohne Wortgrenze an den Tags."""
    return [html.unescape(re.sub(r"<[^>]+>", gap, markup)) for gap in ("", " ")]


_IMAGE_TAG = re.compile(r"""<(?:img|v:imagedata)\b(?:"[^"]*"|'[^']*'|[^'">])*>""", re.IGNORECASE)


def _inline_images(message) -> list:
    """Eingebettete Bilder (Logo, Signatur): inline oder per cid im HTML eingebunden, nie ein Anhang."""
    cids = {unquote(cid) for part in message.walk() if part.get_content_type() == "text/html"
            for cid in re.findall(r"""(?i)cid:([^"'\s>)]+)""", part.get_content())}
    return [part for part in message.walk()
            if part is not message and part.get_content_maintype() == "image"
            and part.get_content_disposition() != "attachment"
            and (part.get_content_disposition() == "inline" or str(part.get("Content-ID", "")).strip("<> ") in cids)]


_CSS_DATA_IMAGE = re.compile(
    r"""url\(\s*(?:"\s*data:image/[^"]*"|'\s*data:image/[^']*'|(?:&quot;|&#3[49];)?data:image/[^)\s]*)\s*\)""",
    re.IGNORECASE)
_ATTR_DATA_IMAGE = re.compile(
    r"""(\s(?:src|srcset|background|poster|data|href|xlink:href)\s*=\s*)"""
    r"""(?:"\s*data:image/[^"]*"|'\s*data:image/[^']*'|data:image/[^\s>]*)""",
    re.IGNORECASE)


def _inline_picture_reason(path: Path) -> str:
    """Hinweis für den lokalen Weg: Ein eingebettetes Bild liest dort niemand."""
    if path.suffix.lower() != ".eml":
        return ""
    message = _BytesParser(policy=_email_policy.default).parsebytes(path.read_bytes())
    in_markup = any("data:image/" in str(part.get_content()).lower() for part in message.walk()
                    if part.get_content_type() == "text/html")
    return "eingebettetes Bild" if _inline_images(message) or in_markup else ""


def _rejection_category(text: str, profile) -> str:
    """Grund einer Ablehnung durch die Rest-Pruefung, als Kategorie ohne den Namen."""
    names = (name for name in profile.mappings.get("names", {}) if name[:1].isupper() and " " not in name)
    if any(re.search(rf"(?<!\w){re.escape(name.lower())}(?!\w)", text) for name in names):
        return "Ein Namensteil kommt auch als gewöhnliches Wort vor"
    return "Nach dem Ersetzen könnte noch ein Name oder eine andere persönliche Angabe im Text stehen"


def _strip_html_images(markup: str, alts: set) -> Tuple[str, int]:
    """Entfernt cid- und data:-Bilder aus dem Markup, nie Fliesstext; liefert die Zahl der data:-Bilder."""
    count = 0

    def image(match):
        nonlocal count
        tag = match.group(0).lower()
        if "data:image/" not in tag and "cid:" not in tag:
            return match.group(0)
        alt = re.search(r"""(?i)\salt\s*=\s*(?:"([^"]*)"|'([^']*)')""", match.group(0))
        if alt:
            alts.add(html.unescape(alt.group(1) or alt.group(2) or "").strip().casefold())
        count += "data:image/" in tag
        return ""

    def attributes(match):
        nonlocal count
        tag, found = _ATTR_DATA_IMAGE.subn(r'\1""', match.group(0))
        count += found
        return tag

    def cid(match):  # die Kennung traegt oft den Dateinamen
        return re.sub(r"""(?i)cid:[^"'\s>)\]]+""", "cid:", match.group(0))

    markup, found = _CSS_DATA_IMAGE.subn("url()", _IMAGE_TAG.sub(image, markup))
    count += found
    markup = re.sub(r"<[^>]*>", attributes, markup)
    return re.sub(r"(?i)<[^>]*>|url\([^)]*\)", cid, markup), count


def _strip_inline_images(path: Path) -> int:
    """Entfernt eingebettete Bilder samt Verweis, auch data:-Bilder; liefert ihre Anzahl.

    Fliesstext bleibt Zeichen fuer Zeichen erhalten: Ein Bild heisst schnell "Bild" oder wie eine Person.
    """
    message = _BytesParser(policy=_email_policy.default).parsebytes(path.read_bytes())
    images = _inline_images(message)
    count, changed = len(images), bool(images)
    # Woran ein Platzhalter im Textteil sein Bild erkennt: Dateiname, cid, alt-Text.
    known = {str(value).strip("<> ").casefold()
             for image in images for value in (image.get_filename(), image.get("Content-ID")) if value}
    plain = []
    for part in message.walk():
        if part.is_multipart():
            part.set_payload([child for child in part.get_payload() if child not in images])
        elif part.get_content_maintype() == "text" and part.get_content_disposition() != "attachment":
            text = part.get_content()
            if part.get_content_subtype() != "html":
                plain.append(part)  # erst nach dem HTML: dort stehen die alt-Texte
                continue
            new, found = _strip_html_images(text, known)
            count += found
            if new != text:
                changed = True
                part.set_content(new, subtype=part.get_content_subtype())
    known.discard("")
    for part in plain:  # Platzhalter der Mailprogramme fuer ein entferntes Bild
        text = part.get_content()
        new = re.sub(r"(?i)\[(?:cid|image):([^\]\r\n]*)\]",
                     lambda m: "" if m.group(1).strip().casefold() in known else m.group(0), text)
        if new != text:
            changed = True
            part.set_content(new, subtype=part.get_content_subtype())
    if changed:
        path.write_bytes(message.as_bytes(policy=_email_policy.default))
    return count


def _unread_content_reason(path: Path) -> str:
    """Grund, falls die Datei Teile enthaelt, die weder gelesen noch ersetzt werden; sonst ""."""
    suffix = path.suffix.lower()
    try:
        if suffix == ".eml":
            message = _BytesParser(policy=_email_policy.default).parsebytes(path.read_bytes())
            images = _inline_images(message)  # werden vor dem Lesen entfernt
            for part in message.walk():
                if (part.get_content_type() in _EML_CONTAINERS and part.is_multipart()) or part in images:
                    continue
                if (part.get_content_type() not in ("text/plain", "text/html")
                        or part.get_content_disposition() == "attachment" or part.get_filename() is not None):
                    return ("E-Mail mit Anhang, eingebettetem Bild oder angehängter Mail; "
                            "Anhänge werden noch nicht verarbeitet")
                part.get_content()
        elif suffix == ".msg" and MSG_AVAILABLE:
            message = extract_msg.openMsg(str(path))
            try:
                if getattr(message, "attachments", None):
                    return "E-Mail mit Anhang; Anhänge werden noch nicht verarbeitet"
            finally:
                message.close()
        elif suffix == ".pdf" and PYPDF_AVAILABLE:
            with path.open("rb") as handle:
                reader = PdfReader(handle)
                annotations = (ref.get_object() for page in reader.pages for ref in page.get("/Annots") or [])
                if reader.attachments or any(a.get("/Subtype") == "/FileAttachment" for a in annotations):
                    return "PDF mit Anhang; Anhänge werden noch nicht verarbeitet"
        elif suffix in (".docx", ".xlsx"):
            for info in _validate_archive(path):
                name = info.filename.casefold()
                # Medien und Einbettungen prueft _has_unverified_package_content, Vorschaubilder werden entfernt.
                if (info.is_dir() or name.endswith((".xml", ".rels", ".vml", "vbaproject.bin", ".ole"))
                        or info.filename.startswith(_UNVERIFIED_PACKAGE_PREFIXES)
                        or name.startswith("docprops/thumbnail") or "/fonts/" in name
                        or (suffix == ".xlsx" and "/printersettings/" in name)):
                    continue
                return "enthält einen Teil, der nicht gelesen wird, z. B. eine eingebettete Datei"
            # z. B. ein eingescanntes Blatt: ohne die Bilder bliebe nichts übrig
            if suffix == ".docx" and DOCX_AVAILABLE and not _docx_text(Document(str(path))).strip():
                return "enthält keinen lesbaren Text, z. B. nur Bilder"
    except Exception:
        return "nicht prüfbar, ob die Datei ungelesene Teile enthält"
    return ""


def _extract_eml_text(filepath: str) -> str:
    """
    Extrahiert Kopfzeilen + Textkoerper aus einer .eml-Datei.

    Nutzung fuer die sensible-Daten-Suche (extract_text_from_file);
    liefert "" bei nicht lesbarer Datei (Aufrufer behandeln fail-closed).
    """
    try:
        msg = _BytesParser(policy=_email_policy.default).parsebytes(Path(filepath).read_bytes())
    except Exception:
        return ""

    lines = []
    for header in ("From", "To", "Cc", "Bcc", "Reply-To", "Subject", "Date"):
        value = msg.get(header)
        if value:
            lines.append(f"{header}: {eml_date(value) if header == 'Date' else value}")

    for part in msg.walk():
        fn = part.get_filename()
        if fn:
            lines.append(f"Anlage: {fn}")
            continue
        if part.get_content_maintype() == "text":
            try:
                payload = part.get_content()
            except Exception:
                continue
            if isinstance(payload, str):
                lines.append(payload)
                if part.get_content_subtype() == "html":
                    lines.append(_html_readings(payload)[1])

    return "\n".join(lines)


def _extract_msg_text(filepath: str) -> str:
    """
    Extrahiert Kopfzeilen + Textkoerper aus einer Outlook-.msg-Datei.

    Benoetigt die optionale Bibliothek extract-msg (MSG_AVAILABLE);
    liefert "" wenn sie fehlt oder die Datei nicht gelesen werden kann
    -- die Aufrufer behandeln das fail-closed (kein unanonymisiertes
    Original im Output-Ordner belassen, gleiche Philosophie wie .doc).
    """
    if not MSG_AVAILABLE:
        return ""

    try:
        m = extract_msg.openMsg(filepath)
    except Exception:
        return ""

    lines = []
    try:
        for label, value in (
            ("From", m.sender), ("To", m.to), ("Cc", m.cc),
            ("Subject", m.subject), ("Date", m.date),
        ):
            if value:
                lines.append(f"{label}: {value}")
        body = getattr(m, "body", None)
        if body:
            lines.append(str(body))
        for att in getattr(m, "attachments", None) or []:
            fn = getattr(att, "longFilename", None) or getattr(att, "shortFilename", None)
            if fn:
                lines.append(f"Anlage: {fn}")
    finally:
        try:
            m.close()
        except Exception:
            pass

    return "\n".join(lines)


_TWO_LETTER_WORDS = frozenset("ab al am an da de di du el er es im in ja la ob so um wo zu".split())


def _is_plain_lowercase_word(match: "re.Match", term: str) -> bool:
    """True, wenn der Treffer ein freistehendes, klein geschriebenes Wort ohne Anrede oder Vornamen davor ist.

    "an", "da", "de" sind auch dahinter Wörter: "Ben geht mit Anna an die Tafel", "Frau de Luca".
    """
    if not match.group(0).islower() or not term.isalpha():
        return False
    before, after = match.string[:match.start()], match.string[match.end():]
    if re.search(r"[@_/\\]$|\w[.-]$", before[-2:]) or re.match(r"[@_/\\]|[.-]\w", after[:2]):
        return False
    previous = re.search(r"([^\W\d_]+\.?)\s+$", before[-40:])
    title = previous.group(1) if previous else ""
    if term.casefold() in _TWO_LETTER_WORDS:
        return True
    if len(term) <= 2:
        title = title.casefold()  # "Herr li"
    return title not in DEUTSCHE_VORNAMEN_M | DEUTSCHE_VORNAMEN_W | {
        "frau", "herr", "herrn", "fr.", "hr.", "dr.", "prof.", "familie", "fam."}


def _without_short_words(text: str, term: str) -> str:
    """Text ohne die Stellen, an denen ein Zwei-Buchstaben-Name nur ein Wort ist ("an der Tafel", "li. Hand")."""
    return _term_pattern(term).sub(
        lambda m: " " if _is_plain_lowercase_word(m, term) else m.group(0), re.sub(_SHORT_WORDS, " ", text))


def _is_everyday_word(match: "re.Match", term: str, profile: "AnonymProfile") -> bool:
    if not _is_plain_lowercase_word(match, term):
        return False
    if len(term) <= 2:
        return True
    replacement = profile.mappings.get("names", {}).get(term, "")
    if (not re.fullmatch(r"\[PERSON_\d+_ANON\]|(?i:person)\d{3,}", replacement)
            or term.casefold() in DEUTSCHE_VORNAMEN_M | DEUTSCHE_VORNAMEN_W):
        return False
    nlp = _spacy_model_cache.get("de_core_news_lg")
    return nlp is None or nlp.vocab.has_vector(match.group(0))


PLACEHOLDER_PATTERN = re.compile(r"\[[A-Z0-9_ -]{1,80}_ANON\]|(?<![^\W_])(?:BEGRIFF|KENNUNG)_\d{2,}(?!\d)")


def _replace_each_once(text: str, sorted_replacements: List[Tuple[str, str]], replace) -> Tuple[str, int]:
    held: Dict[str, str] = {}

    def slot(value: str) -> str:
        return held.setdefault(value, chr(0xF0000 + len(held)))

    def hold(value: str) -> str:
        if PLACEHOLDER_PATTERN.search(value):
            return PLACEHOLDER_PATTERN.sub(lambda match: slot(match.group(0)), value)
        return slot(value)

    olds = "\n".join(old for old, _new in sorted_replacements)
    text = re.sub("[\U000F0000-\U0010FFFF]", lambda match: slot(match.group(0)), text)
    text = PLACEHOLDER_PATTERN.sub(
        lambda match: match.group(0) if match.group(0) in olds else slot(match.group(0)), text)
    count = 0
    for old, new in sorted_replacements:
        text, occurrences = replace(text, old, new, hold)
        count += occurrences
    values = {char: value for value, char in held.items()}
    return re.sub("[\U000F0000-\U0010FFFF]", lambda match: values[match.group(0)], text), count


def _apply_replacements(text: str, sorted_replacements: List[Tuple[str, str]]) -> Tuple[str, int]:
    keys = frozenset(str(old) for old, _new in sorted_replacements)
    return _replace_each_once(text, sorted_replacements,
                              lambda value, old, new, hold: _replace_word_boundary(value, old, new, hold, keys))


def _replace_in_filename(name: str, sorted_replacements: List[Tuple[str, str]]) -> Tuple[str, int]:
    """
    Ersetzt Mapping-Begriffe in einem Datei-/Anlagennamen (Teilstring-Ersetzung).

    Neben der Original-Schreibweise werden Unterstrich- und Zusammenschreib-
    Varianten geprueft ("Max Mustermann" -> "Max_Mustermann" / "MaxMustermann"),
    weil Dateinamen Leerzeichen haeufig ersetzen -- Wortgrenzen-Regex (\b)
    greift dort NICHT, da "_" ein Wortzeichen ist und somit keine Wortgrenze
    vor "Max" in "Bericht_Max_Mustermann.pdf" existiert.
    """
    def replace(name, old, new, hold):
        count = 0
        new = re.sub(r'[\\/:*?"<>|]', "-", new)
        for old_v, new_v in (
            (old, new),
            (old.replace(" ", "_"), new.replace(" ", "_")),
            (old.replace(" ", ""), new.replace(" ", "")),
        ):
            if old_v and old_v in name:
                count += name.count(old_v)
                name = name.replace(old_v, hold(new_v))
        return name, count

    return _replace_each_once(name, sorted_replacements, replace)


# ═══════════════════════════════════════════════════════════════
# Anonymisierer
# ═══════════════════════════════════════════════════════════════

def converted_output_name(path: Path) -> Path:
    """.doc/.msg -> <name>.txt, .pdf -> <name>.pdf.txt: Ein Bericht liegt oft als Word-Datei und als PDF in der Akte."""
    if path.suffix.lower() == ".pdf":
        return path.with_name(path.name + ".txt")
    return path.with_suffix(".txt") if path.suffix.lower() in (".doc", ".msg") else path


def claim_output_name(claimed: Dict[str, str], target: Path, source: Path, check_disk: bool = False) -> Path:
    """
    Reserviert den ENDGUELTIGEN Ausgabenamen fuer genau eine Quelle (VOR dem Kopieren).

    .doc/.msg werden zu <name>.txt konvertiert; zwei Quellen mit gleichem
    Basisnamen (Akte.doc + Akte.txt, in beliebiger Reihenfolge, oder gleicher Name
    aus Unterordnern) wuerden sonst still ueberschreiben. Mit check_disk wird
    zusaetzlich ein bereits vorhandener fremder Ausgabepfad abgelehnt (bleibt
    unveraendert). Wirft FileExistsError mit beiden Quellnamen.
    """
    final = converted_output_name(target)
    key = str(final).casefold()
    if key in claimed:
        raise FileExistsError(
            f"Ausgabename bereits belegt: {final.name} (Quellen: {claimed[key]} / {source.name})"
        )
    if check_disk:
        # Rohkopie-Ziel UND endgueltiger Pfad muessen frei sein; sonst gehoert die Datei nicht
        # diesem Aufruf (z.B. Ausgabeordner == Quellordner) und wird nie angefasst oder aufgeraeumt.
        for existing in (target, final):
            if existing.exists():
                raise FileExistsError(
                    f"Ausgabepfad existiert bereits (vorhandene Datei bleibt unveraendert): {existing.name}"
                )
    claimed[key] = source.name
    return final


class ArtifactCleanupError(RuntimeError):
    """Eigene, ggf. unmaskierte oder klarnamige Ausgaben liessen sich nicht entfernen.

    Sicherheitsfehler: Der Lauf darf NICHT als anonymisiert gelten. Die Meldung enthaelt
    bewusst nur eine Anzahl, keine Datei- oder Personennamen.
    """


def _file_identity(st) -> Tuple[int, int]:
    return (st.st_dev, st.st_ino)


def discard_own_artifacts(root: Path, *paths: Optional[Path]) -> None:
    """
    Entfernt NUR Dateien, die dieser Aufruf selbst unter ``root`` angelegt hat.

    Aufrufer uebergeben ausschliesslich Pfade, die dieser Aufruf selbst exklusiv angelegt hat
    (copy_exclusive bzw. die Konvertierungsausgabe, die der Konverter gemeldet hat). Zusaetzliche
    Sicherung: nur regulaere Dateien, keine Symlinks, nur strikt unterhalb von ``root``
    (Originale ausserhalb bleiben unberuehrt); kein Verzeichnis-Aufraeumen.

    Alle Pfade werden versucht. Laesst sich eine eigene Datei nicht entfernen, wird
    ArtifactCleanupError geworfen (nie still verschluckt): sie koennte unmaskierte Inhalte
    oder einen Klarnamen tragen.
    """
    import stat

    root_resolved = root.resolve()
    stuck = 0
    for path in paths:
        if path is None:
            continue
        try:
            st = path.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            stuck += 1
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            continue
        try:
            if root_resolved not in path.resolve().parents:
                continue
            path.unlink()
        except FileNotFoundError:
            continue
        except OSError:
            stuck += 1
    if stuck:
        raise ArtifactCleanupError(f"{stuck} eigene Ausgabe(n) konnten nicht entfernt werden")


def _remove_created_file(path: Path, identity: Optional[Tuple[int, int]]) -> None:
    """Entfernt eine soeben EXKLUSIV angelegte Datei -- nur wenn sie noch dieselbe Datei ist.

    Eine vorherige Abwesenheitspruefung oder Reservierung beweist kein Eigentum; hier zaehlt nur
    die erfolgreiche Exklusiverstellung (identity = dev/inode des offenen Handles). Wurde der
    Pfad inzwischen durch eine andere Datei ersetzt, bleibt sie unveraendert.
    """
    import stat

    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return
    if identity is None:
        # Eigentum nicht beweisbar (Identitaet des frisch angelegten Handles fehlt): nie blind loeschen.
        raise ArtifactCleanupError("1 eigene Ausgabe(n) konnten nicht entfernt werden (Dateiidentitaet fehlt)")
    if _file_identity(st) != identity:
        return
    try:
        path.unlink()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ArtifactCleanupError("1 eigene Ausgabe(n) konnten nicht entfernt werden") from exc


def copy_exclusive(src: Path, dest: Path) -> None:
    """Kopiert ``src`` nach ``dest`` und legt ``dest`` EXKLUSIV an (O_EXCL, nie ueberschreibend).

    Existiert ``dest`` (auch durch einen zwischen Reservierung und Kopie erschienenen Fremden),
    wirft FileExistsError, ohne etwas zu veraendern. Bricht der Kopiervorgang nach dem Anlegen ab,
    wird die Teilkopie entfernt (ArtifactCleanupError, falls das nicht gelingt).
    """
    import shutil

    with open(src, "rb") as reader:
        writer = open(dest, "xb")
        identity = None
        try:
            identity = _file_identity(os.fstat(writer.fileno()))
            with writer:
                shutil.copyfileobj(reader, writer)
            shutil.copystat(src, dest)
        except BaseException:
            writer.close()
            _remove_created_file(dest, identity)
            raise


def _stat_if_exists(path: Path):
    """os.stat oder None, wenn der Pfad nicht existiert. Andere Fehler -> ValueError (fail-closed)."""
    try:
        return os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        raise ValueError("Quell- und Ausgabeordner lassen sich nicht sicher vergleichen") from None


def ensure_disjoint_roots(source: Path, target: Path) -> None:
    """Lehnt gleiche oder ineinander liegende Quell-/Zielordner ab (ValueError).

    Muss vor jedem mkdir, Profil-/Schluesselschreiben oder Aufraeumen des Zielordners laufen:
    sonst koennten Originale ueberschrieben oder als 'Ausgabe' geloescht werden. Die Meldung
    enthaelt keine Pfade.

    Zwei Stufen, keine pauschale casefold-Annahme: (1) kanonischer Pfadvergleich (resolve + normcase);
    (2) tatsaechliche Dateiidentitaet (os.path.samestat) fuer jeden EXISTIERENDEN Vorfahren beider Seiten.
    Stufe 2 erkennt dasselbe Verzeichnis in anderer Schreibweise auf case-insensitiven Volumes (APFS,
    NTFS) und Hardlink-/Bind-Konstellationen, ohne etwas ueber das Dateisystem zu raten: auf einem
    case-sensitiven Volume sind 'Quelle' und 'quelle' verschiedene Verzeichnisse und bleiben erlaubt.
    Fehlt die Dateiidentitaet (st_ino == 0) oder ist ein Pfad nicht pruefbar, wird abgelehnt.
    """
    src = Path(os.path.normcase(str(source.resolve())))
    dst = Path(os.path.normcase(str(target.resolve())))
    if src == dst or src in dst.parents or dst in src.parents:
        raise ValueError("Quell- und Ausgabeordner duerfen weder gleich noch ineinander verschachtelt sein")

    src_st, dst_st = _stat_if_exists(src), _stat_if_exists(dst)

    def overlaps(chain_owner: Path, other_st) -> bool:
        if other_st is None:
            return False
        if other_st.st_ino == 0:
            raise ValueError("Quell- und Ausgabeordner lassen sich nicht sicher vergleichen")
        for ancestor in (chain_owner, *chain_owner.parents):
            st = _stat_if_exists(ancestor)
            if st is None:
                continue
            if st.st_ino == 0:
                raise ValueError("Quell- und Ausgabeordner lassen sich nicht sicher vergleichen")
            if os.path.samestat(st, other_st):
                return True
        return False

    if overlaps(dst, src_st) or overlaps(src, dst_st):
        raise ValueError("Quell- und Ausgabeordner duerfen weder gleich noch ineinander verschachtelt sein")


def _docx_parts(doc):
    """(Teil, Wurzel) für jeden Word-Teil mit Text: Haupttext zuerst, dann Kopf-/Fußzeilen, Fußnoten und Kommentare."""
    parts = [part for part in doc.part.package.iter_parts()
             if "wordprocessingml" in part.content_type and part.content_type.endswith("+xml")]
    for part in sorted(parts, key=lambda part: part is not doc.part):
        element = getattr(part, "element", None)
        yield part, element if element is not None else parse_xml(part.blob)


def _docx_text(doc) -> str:
    """Text aller Absätze, auch in verschachtelten Tabellen, Formularfeldern und Textfeldern."""
    return "\n".join(_docx_paragraph_text(p) for _part, root in _docx_parts(doc) for p in root.iter(docx_qn("w:p")))


def _in_this_paragraph(node, paragraph) -> bool:
    """False für Text eines Textfelds, das im Absatz verankert ist; er hat eigene Absätze."""
    return next(node.iterancestors(docx_qn("w:p")), None) is paragraph


def _docx_paragraph_text(paragraph) -> str:
    """Sichtbarer Text des Absatzes samt Links und Formularfeldern."""
    pieces = []
    for node in paragraph.iter(*map(docx_qn, ("w:t", "w:tab", "w:br", "w:cr"))):
        if _in_this_paragraph(node, paragraph):
            pieces.append((node.text or "") if node.tag == docx_qn("w:t")
                          else "\t" if node.tag == docx_qn("w:tab") else "\n")
    return "".join(pieces)


# Silbentrennung am Zeilenende ("Tarn-/hofer"), nicht "Eltern-/und Kindgespräch" oder "Hilfeplan-/Gespräch".
_LINE_END_HYPHEN = re.compile(r"(?<=[a-zäöüß])[-\u00ad] ?\n(?=[a-zäöüß])(?!(?:und|oder|bzw|sowie|bis)\b)")


def _pypdf_page_text(page) -> str:
    """pypdf schreibt die Zellen einer Tabellenzeile hintereinander; die Spaltenabstände zeigt nur der Layoutmodus."""
    text = page.extract_text() or ""
    for line in (page.extract_text(extraction_mode="layout") or "").splitlines():
        cells = re.split(r" {3,}", line.strip())
        if len(cells) > 1:
            text = text.replace(" ".join(cells), "\n".join(cells))
    return text


def _extract_pdf_text(path: Path) -> str:
    """Text aller Seiten samt ausgefüllter Formularfelder."""
    fields = []
    with path.open("rb") as handle:
        reader = PdfReader(handle)
        pages = [(_pypdf_page_text(page), bool(len(page.images))) for page in reader.pages]
        # Die eingetragenen Werte gehören bei pypdf nicht zum Seitentext.
        for name, entry in (reader.get_fields() or {}).items():
            value = str(entry.value or "").lstrip("/").strip()
            if value and value != "Off":
                fields.append(f"{name}: {value}")
    if any(has_image and not text.strip() for text, has_image in pages):
        raise ValueError("PDF enthält eine Bildseite ohne Textebene")
    return "\n".join([*(_LINE_END_HYPHEN.sub("", text) for text, _image in pages), *fields])


# Auch Diensthandy und Mobilrufnummer, nicht aber Telefonkosten, Hotel oder Mobilität.
_PHONE_LABEL = re.compile(r"(?i)(?:(?<![^\W\d_])(?:tel|mobil)|telefon|telefax|fax|handy|rufnummer|durchwahl)"
                          r"(?:nummern?|nr|n|liste)?(?![^\W\d_])")


def _load_workbook(path: Path):
    """Aus dem Speicher laden: openpyxl hält die Datei sonst offen, und Windows löscht eine abgewiesene Ausgabe nicht."""
    return openpyxl.load_workbook(io.BytesIO(path.read_bytes()), data_only=False)


def _numeric_phones(sheet) -> Dict[str, str]:
    """
    {"B2": "06990009123"}: Telefonnummern, die Excel als Zahl 6990009123 gespeichert hat.

    Unter neun Ziffern ist unklar, ob vorn eine Null fehlt: Die Zahl bleibt, wie Excel sie zeigt.
    Unter sechs Ziffern ist es eher eine Dauer oder ein Jahr.
    Nur wo links daneben oder darüber Telefon, Handy, Fax, ... steht: Beträge und Mitgliedsnummern bleiben Zahlen.
    Eine leere Zeile beendet die Tabelle, und was die Zelle rechts daneben beschriftet, ist kein Spaltenkopf.
    """
    phones, above = {}, {}
    for row in sheet.iter_rows():
        left, left_column = "", 0
        if all(cell.value is None for cell in row):
            above.clear()
        for cell in row:
            value = cell.value
            if value is None:
                continue
            if isinstance(value, str) and re.search(r"[^\W\d_]", value):  # Beschriftung oder anderer Text
                left, left_column = value, cell.column
                above[cell.column] = value
                continue
            beside = _PHONE_LABEL.search(left)
            if beside:
                above.pop(left_column, None)
            if (isinstance(value, (int, float)) and 10 ** 5 <= value < 10 ** 13 and value == int(value)
                    and (beside or _PHONE_LABEL.search(above.get(cell.column, "")))):
                number = str(int(value))
                prefix = "" if len(number) < 9 else "+" if number.startswith("49") and len(number) > 10 else "0"
                phones[cell.coordinate] = prefix + number
    return phones


def _phone_cores(digits: str) -> set[str]:
    """
    Kernziffern einer Telefonnummer: 069 90009123, 0049 6990009123, +49 (0) 69 90009123 und 6990009123 ergeben 6990009123.

    Mit und ohne „49“ vorn, weil auch eine Vorwahl wie 0491 so beginnt. Zu viel maskieren ist hier die sichere Seite.
    """
    digits = digits.removeprefix("00")
    cores = {digits.lstrip("0")}
    if digits.startswith("49"):
        cores.add(digits[2:].lstrip("0"))
    return {core for core in cores if len(core) >= 6}


def _phone_index(phone_mappings: dict[str, str]) -> dict[str, str]:
    index: dict[str, str] = {}
    for key, fake in phone_mappings.items():
        for core in _phone_cores(re.sub(r"\D", "", key)):
            index.setdefault(core, fake)
    return index


def _phone_cover(value, phone_index: dict[str, str]) -> str | None:
    """
    Ersatz für eine Zelle, deren Ziffern eine bekannte Telefonnummer sind.

    Excel zeigt 069 90009123 als 6990009123 und +49 69 ... als 4969...: Null, Plus und Leerzeichen fehlen.
    Als Text steht die Nummer oft ohne Leerzeichen da, die der Schlüssel hat.
    """
    if isinstance(value, str):
        if not re.fullmatch(r"\+?\d[\d /()-]{4,}", value.strip()):
            return None
        digits = re.sub(r"\D", "", value)
    elif (isinstance(value, bool) or not isinstance(value, (int, float)) or value < 10 ** 5
          or (isinstance(value, float) and not value.is_integer())):
        return None
    else:
        digits = str(int(value))
    return next((phone_index[core] for core in sorted(_phone_cores(digits)) if core in phone_index), None)


def _phone_cover_text(text: str, phone_index: dict[str, str]) -> str:
    """
    Text einer Zelle mit bekannten Telefonnummern ersetzt, auch mehreren ("6990009123 / 0171 3920012").

    Ein Schrägstrich ohne Leerzeichen gehört zur Nummer (069/90009123), deshalb erst die ganze Zelle prüfen.
    """
    whole = _phone_cover(text, phone_index)
    if whole:
        return whole
    parts = re.split(r"(\s+/\s+|\s*[;,]\s*)", text)
    return "".join(part if i % 2 else (_phone_cover(part, phone_index) or part) for i, part in enumerate(parts))


class DocumentAnonymizer:
    """
    Anonymisiert Dokumente durch konsistente Pseudonymisierung.

    Workflow:
        1. create_profile() - Profil mit Tarnnamen erstellen
        2. anonymize_folder() - Alle Dokumente im Ordner anonymisieren
        3. Schluessel wird AES-verschluesselt gespeichert
    """

    # Zielordner von anonymize_folder ohne output_folder; None = ANONYMIZER_HOME/klienten
    clients_dir: Optional[Path] = None

    def __init__(
        self,
        *,
        require_ner: bool = True,
        allow_unverified_media: bool = False,
        trusted_template_path: Optional[str] = None,
    ):
        self._progress = ProgressInfo()
        self._used_names: set = set()
        self.require_ner = require_ner
        self.allow_unverified_media = allow_unverified_media
        self.keep_images = False  # True nur beim Zurücksetzen: dort bleiben Bilder stehen
        self._removed_images = 0
        # ENV-Fallback nur wenn kein expliziter Parameter uebergeben wurde.
        resolved_template = trusted_template_path or os.environ.get(
            "ANONYMIZER_TRUSTED_TEMPLATE"
        )
        self.trusted_media_hashes = _load_trusted_template_media_hashes(resolved_template)
        self.global_whitelist = self._load_global_whitelist()

    def _load_global_whitelist(self) -> dict:
        """
        Lädt die optionale globale Whitelist.

        Sucht unter ANONYMIZER_HOME (ENV) → ~/.anonymizer/anonymizer_whitelist.json.
        """
        try:
            data = _read_words_file()
        except (OSError, ValueError) as error:
            print(f"[WARN] Anonymizer Whitelist konnte nicht geladen werden: {error}")
            data = {}
        return data or {"titles": [], "names": [], "organizations": []}

    @property
    def progress(self) -> ProgressInfo:
        return self._progress

    def scan_text_for_sensitive_data(self, text: str, *, known_names: Iterable[str] | None = None,
                                     manual_terms: Iterable[str] | None = None,
                                     whitelist: Iterable[str] | None = None,
                                     confirm_names: bool = True,
                                     own_profile: "AnonymProfile | None" = None) -> Dict[str, List[str]]:
        """
        Scannt Text nach sensiblen Daten (Telefon, E-Mail, Adressen, Institutionen).

        Args:
            text: Der zu scannende Text
            confirm_names: Nur Namen melden, die auch das deutsche Modell als Namen sieht (`_confirmed_names`)
            own_profile: Profil, mit dem der Text bereits pseudonymisiert wurde. Funde, die nur aus
                dessen Ersatzwerten bestehen, werden nicht gemeldet (Nachpruefung einer Ausgabe).

        Returns:
            Dict mit Listen: {"phones": [...], "emails": [...], "addresses": [...], "institutions": [...]}
            "ner_review_only" nennt erkannte, aber verworfene Namen; sie werden NICHT ersetzt und
            gehoeren von Hand geprueft.
        """
        found = {
            "phones": [],
            "ids": [],
            "emails": [],
            "addresses": [],
            "institutions": [],
            "table_row_names": [],
            "ner_person_names": [],
            "ner_review_only": [],
            "person_dates": [],
            "ages": [],
            "genetics": [],
            "parent_professions": [],
            "family_health": [],
            "sensitive_lines": [],
            "domains": [],
            "ocr_emails": [],
        }
        if self.require_ner and not (SPACY_AVAILABLE and any(_get_spacy_model(m) is not None for m in NER_MODELS)):
            raise RuntimeError(
                "Ohne Sprachmodell wird nichts anonymisiert. Nächster Schritt: das Modell installieren mit "
                "\"python -m spacy download de_core_news_lg\".")
        allowed = [*self.global_whitelist.get("names", []),
                   *self.global_whitelist.get("organizations", []), *(whitelist or [])]

        # Telefonnummern finden
        phones = PHONE_PATTERN.findall(text)
        for phone in phones:
            _append_unique(found["phones"], phone)

        # Konto- und Kennnummern (IBAN, BIC, Steuer-ID, Versichertennummern), R7-F2
        found["ids"] = list(dict.fromkeys(m.group(0) for regex in ID_PATTERNS for m in regex.finditer(text)))
        for match in OCR_IBAN_PATTERN.finditer(text):
            value = match.group("value").strip()
            compact = re.sub(r"[^A-Z0-9]", "", value.upper()).translate(str.maketrans({"O": "0", "I": "1", "L": "1"}))
            truncated = bool(re.search(r"(?:\.{3}|…)\s*$", value))
            if 15 <= len(compact) <= 34 or (truncated and len(compact) >= 8):
                _append_unique(found["ids"], value)
        for value in _extract_labeled_id_values(text, allowed):
            _append_unique(found["ids"], value)

        # Adressen finden
        addresses = _find_street_addresses(text)
        for addr in addresses:
            cleaned = addr.strip()
            if cleaned and cleaned not in found["addresses"]:
                found["addresses"].append(cleaned)

        # Institutionsnamen finden (Schulen, Kliniken, etc.)
        institutions = INSTITUTION_PATTERN.finditer(text)
        for match in institutions:
            cleaned = _institution_name_end(match.group(0).strip())
            if (cleaned and not _is_generic_institution(cleaned)
                    and cleaned not in found["institutions"]
                    and not _is_fully_whitelisted(cleaned, allowed)):
                found["institutions"].append(cleaned)

        # Personennamen in Tabellenzeilen (z.B. Teilnehmerlisten in Gruppenprotokollen)
        table_names = TABLE_ROW_NAME_PATTERN.findall(text)
        for name in table_names:
            cleaned = _without_report_words(name)
            if cleaned and cleaned not in found["table_row_names"]:
                if not any(pattern.fullmatch(cleaned) for pattern in _whitelist_patterns(allowed)):
                    found["table_row_names"].append(cleaned)

        for name in _contact_line_names(text):
            if not any(pattern.fullmatch(name) for pattern in _whitelist_patterns(allowed)):
                _append_unique(found["table_row_names"], name)

        # Generische Personennamen-Erkennung (spaCy NER, DE+EN) -- Hauptmechanismus
        # fuer unbekannte Drittpersonen; faengt auch Namen und Schreibvarianten,
        # die keine Regel/Liste explizit vorgesehen hat.
        ner_names = []
        rejected: set = set()
        # Zweite Lesart nur fuer die Suche: weich umbrochene Zeilen und Spalten als laufender Satz. Sie fuegt
        # nur Treffer hinzu; die Suche im Original bleibt, wie sie ist.
        flat = _FLOW.sub(" ", text)
        search_text = text if flat == text else f"{text}\n\n{flat}"
        candidates = detect_person_names_ner(text, whitelist=allowed, fail_on_ambiguous=self.require_ner,
                                             rejected=rejected)
        if flat != text:
            flowing = [_from_flowing_reading(name, text) for name in detect_person_names_ner(
                flat, whitelist=allowed, fail_on_ambiguous=self.require_ner, rejected=rejected)]
            # Ein neuer Treffer darf einen aus dem Original nur ganz enthalten. Zerschneidet er ihn oder steckt er
            # darin, bliebe ein Rest stehen, oder der Beleg fuer die Ablehnung ginge verloren.
            found_before = [name.split() for name in candidates]
            candidates += [name for name in flowing if all(
                not set(name.split()) & set(old) or f" {' '.join(old)} " in f" {name} " for old in found_before)]
        for raw_name in dict.fromkeys(filter(None, candidates)):
            name = _strip_whitelisted_spans(raw_name, allowed).strip()
            if (not name or _is_fully_whitelisted(raw_name, allowed)
                    or not _looks_like_person_name(name)
                    or _is_common_german_word(name, text)
                    or _is_non_person_ner_candidate(name, text)):
                if name and not _is_fully_whitelisted(raw_name, allowed):
                    rejected.add(name)
                continue
            _append_unique(ner_names, name)
        if confirm_names:
            confirmed = _confirmed_names(ner_names, search_text)
            rejected.update(set(ner_names) - set(confirmed))
            ner_names = confirmed
        ner_names += _joined_overlaps([*ner_names, *found["table_row_names"], *(known_names or [])], text)
        found["ner_person_names"] = ner_names
        rejected.update(_split_off_surnames(ner_names, text))
        rejected.update(_name_suspects(text, [*ner_names, *(known_names or [])]))
        rejected.update(_capitalised_suspects(text, [*ner_names, *(known_names or [])]))
        found["ner_review_only"] = sorted(rejected - set(ner_names))
        found["emails"] = _find_sensitive_emails(text, [*ner_names, *found["table_row_names"]], allowed,
            _terms_in_addresses(manual_terms or [], found), trusted_names=known_names or [])

        contextual = _contextual_sensitive_values(text, whitelist=allowed)
        for key in ("person_dates", "ages", "genetics", "parent_professions", "family_health",
                    "sensitive_lines", "domains", "ocr_emails", "phones"):
            for value in contextual.get(key, []):
                _append_unique(found[key], value)

        # Ein Treffer, an dem Markup haengt ("Anna Schule</li"), faellt unten weg: Sein Textanfang muss zum Pruefen
        # bleiben, wenn darin ein Wort steht, das kein brauchbarer Treffer ersetzt.
        usable = [name for name in [*found["ner_person_names"], *found["table_row_names"]] if "<" not in name]
        covered = {word for name in usable for word in name.split()}
        for value in [*found["ner_person_names"], *found["ner_review_only"]]:
            head = value.split("<")[0].strip()
            if head != value and set(head.split()) - covered:
                _append_unique(found["ner_review_only"], head)

        for key in ("table_row_names", "ner_person_names", "ner_review_only", "institutions"):
            # HTML-Teile werden mit Markup gescannt; der sichtbare Text folgt ohne Tags noch einmal.
            found[key] = [value for value in found[key] if "<" not in value and ">" not in value]

        if own_profile is not None:
            found = _without_own_values(found, own_profile)
        return found

    @staticmethod
    def _add_contextual_mappings(mappings: Dict[str, Dict[str, str]], scanned_data: Dict[str, List[str]]) -> None:
        labels = (
            ("person_dates", "PERSONENDATUM"),
            ("ages", "ALTER"),
            ("genetics", "GENETISCHE_ANGABE"),
            ("parent_professions", "BERUF_ANGEHOERIGE"),
            ("family_health", "FAMILIENANAMNESE"),
            ("sensitive_lines", "KONTAKTZEILE"),
            ("domains", "DOMAIN"),
            ("ocr_emails", "OCR_EMAIL"),
        )
        sensitive = mappings.setdefault("sensitive", {})
        source_values = {key for category in mappings.values() for key in category if key}
        all_values = {value for category in mappings.values() for value in category.values()}
        for field_name, label in labels:
            for value in scanned_data.get(field_name, []):
                if not value or value in source_values or value in all_values:
                    continue
                index = 1
                placeholder = f"[{label}_{index:03d}_ANON]"
                while any(placeholder in existing for existing in all_values):
                    index += 1
                    placeholder = f"[{label}_{index:03d}_ANON]"
                if field_name == "ages":
                    replacement = f"{_coarse_age_range(value)} {placeholder}"
                elif field_name == "parent_professions":
                    match = next((pattern.search(value) for pattern in _PARENT_PROFESSION_PATTERNS
                                  if pattern.search(value)), None)
                    replacement = (value[:match.start("value")] + placeholder + value[match.end("value"):]
                                   if match else placeholder)
                elif field_name == "family_health":
                    match = _family_health_value_match(value)
                    replacement = (value[:match.start("value")] + placeholder + value[match.end("value"):]
                                   if match else placeholder)
                else:
                    replacement = placeholder
                sensitive[value] = replacement
                source_values.add(value)
                all_values.add(replacement)

    @staticmethod
    def _scan_identity_terms(
        scanned_data: Dict[str, List[str]], whitelist: Optional[Iterable[str]] = None,
        source_text: str = "",
    ) -> List[str]:
        terms = []
        for field_name, values in scanned_data.items():
            if field_name == "ner_review_only":
                continue
            for value in values or []:
                candidate = value.strip()
                if field_name in ("ner_person_names", "table_row_names"):
                    candidate = _strip_whitelisted_spans(candidate, whitelist or []).strip()
                    first, _, rest = candidate.partition(" ")
                    if rest and first.casefold() in _DETERMINERS:  # "Ein Fuchs": kein Vorname
                        candidate = rest
                    if (not candidate or not _looks_like_person_name(candidate)
                            or _is_common_german_word(candidate, source_text)
                            or _is_non_person_ner_candidate(candidate, source_text)):
                        continue
                elif field_name == "institutions" and _is_generic_institution(candidate):
                    continue
                if candidate and not _is_fully_whitelisted(candidate, whitelist or []):
                    _append_unique(terms, candidate)
        return terms

    @staticmethod
    def _add_scanned_mappings(
        mappings: Dict[str, Dict[str, str]], scanned_data: Dict[str, List[str]],
        excluded_name_parts: Optional[Iterable[str]] = None,
        whitelist: Optional[Iterable[str]] = None,
        source_text: str = "",
    ) -> None:
        existing_keys = {key for category in mappings.values() for key in category}
        allowed_name_patterns = _whitelist_patterns(whitelist or [])
        names = mappings.setdefault("names", {})
        known_name_patterns = [
            re.compile(r"(?<!\w)" + re.escape(name) + r"(?!\w)", re.IGNORECASE)
            for name in names if name
        ]
        used_values = {value for category in mappings.values() for value in category.values()}
        candidates = [*scanned_data.get("table_row_names", []), *scanned_data.get("ner_person_names", [])]
        candidates += [name.upper() for name in candidates if not source_text or name.upper() in source_text]
        for candidate in candidates:
            if not candidate:
                continue
            name = _strip_whitelisted_spans(candidate, whitelist or []).strip()
            if not name or _is_fully_whitelisted(candidate, whitelist or []):
                continue
            if any(pattern.search(candidate) for pattern in known_name_patterns):
                remainder = name
                for pattern in known_name_patterns:
                    remainder = pattern.sub(" ", remainder)
                # Titel samt Punkt entfernen, sonst bleibt "Dr" aus "Frau Dr." als Name uebrig.
                remainder = re.sub(
                    rf"(?i)(?<![\w-])(?:{_TITLE}|(?:und|oder|sowie|frau|herrn?|dr|prof)\b)", " ", remainder)
                words = re.findall(r"[A-ZÄÖÜ][a-zäöüß]+(?:-[A-ZÄÖÜ][a-zäöüß]+)?", remainder)
                words = [word for word in words
                         if word.casefold() not in _DETERMINERS and not _is_common_german_word(word, remainder)]
                name = " ".join(words)
                if not name or not _looks_like_person_name(name):
                    continue
            if (_is_non_person_ner_candidate(name, source_text)
                    or _is_common_german_word(name, source_text)
                    or name in existing_keys
                    or any(pattern.fullmatch(name.strip()) for pattern in allowed_name_patterns)):
                continue
            pieces = [name]
            words = [w for w in re.split(r"[\s\u241e]+", name) if w]  # auch am Zellentrenner
            if re.search(_LINE_OR_CELL, name) or len(words) > 1 and any(
                    re.search(_LINE_OR_CELL, m.group())
                    for m in re.finditer(r"\s+".join(map(re.escape, words)), source_text)):
                # Ueber Zeilen oder Zellen bekommt nur ein Wort, das ein Name sein kann, eine Zuordnung. Sonst
                # wuerden "und" oder "Mutter" in der ganzen Akte ersetzt; das Ganze kommt dann auf die Pruefliste.
                pieces = [w for w in words if _may_be_a_name_part(w, source_text)]
                pieces = pieces or [name]  # ohne Zuordnung lehnt die Schlusskontrolle die ganze Datei ab
                if any(w not in pieces and w.casefold().strip(".") not in _PERSON_TITLES for w in words):
                    scanned_data.setdefault("split_hits", []).append(" ".join(words))
                # Steht der Name auch in einer Zeile, gilt dort das Ganze wie ohne Umbruch ("Amara Li")
                one_line = re.search(r"(?<!\w)" + r"[^\S\n\r\t]+".join(map(re.escape, words)) + r"(?!\w)", source_text)
                if one_line and len(words) > 1:
                    pieces = [one_line.group(0), *pieces]
            for piece in pieces:
                if piece in names or piece in existing_keys:
                    continue
                index = 1
                placeholder = f"[PERSON_{index:03d}_ANON]"
                while placeholder in used_values:
                    index += 1
                    placeholder = f"[PERSON_{index:03d}_ANON]"
                names[piece] = placeholder
                used_values.add(placeholder)
                existing_keys.add(piece)

        for phone in scanned_data.get("phones", []):
            if phone and phone not in existing_keys:
                mappings.setdefault("phones", {})
                mappings["phones"][phone] = _generate_fake_phone(
                    [*scanned_data.get("phones", []), *mappings["phones"], *mappings["phones"].values()]
                )
                existing_keys.add(phone)

        misc = mappings.setdefault("misc", {})
        used_values = {value for category in mappings.values() for value in category.values()}
        for value in scanned_data.get("ids", []):
            if not value or value in existing_keys:
                continue
            index = 1
            placeholder = f"[KENNUNG_{index:03d}_ANON]"
            while placeholder in used_values:
                index += 1
                placeholder = f"[KENNUNG_{index:03d}_ANON]"
            misc[value] = placeholder
            used_values.add(placeholder)
            existing_keys.add(value)

        for email in scanned_data.get("emails", []):
            if email and email not in existing_keys:
                mappings.setdefault("emails", {})
                mappings["emails"][email] = _unused(
                    lambda: _generate_fake_email(email, excluded_name_parts=excluded_name_parts)
                    if excluded_name_parts else _generate_fake_email(email), mappings["emails"].values()
                )
                existing_keys.add(email)

        for address in scanned_data.get("addresses", []):
            if address and address not in existing_keys:
                mappings.setdefault("addresses", {})
                mappings["addresses"][address] = _unused(_generate_fake_address, mappings["addresses"].values())
                existing_keys.add(address)

        for institution in scanned_data.get("institutions", []):
            if institution and institution not in existing_keys:
                _add_institution(mappings, institution)
                existing_keys.add(institution)

        DocumentAnonymizer._add_contextual_mappings(mappings, scanned_data)

    def create_profile(
        self,
        real_name: str,
        geburtsdatum: str,
        weitere_namen: Optional[List[str]] = None,
        weitere_daten: Optional[Dict[str, str]] = None,
        whitelist: Optional[List[str]] = None,
        scanned_data: Optional[Dict[str, List[str]]] = None
    ) -> AnonymProfile:
        """
        Erstellt ein Anonymisierungsprofil.

        Args:
            real_name: Echter Name des Klienten (z.B. "Max Mustermann")
            geburtsdatum: Echtes Geburtsdatum (dd.mm.yyyy)
            weitere_namen: Weitere zu ersetzende Namen (Aerzte, Angehoerige)
            weitere_daten: Weitere Daten {"adresse": "Musterstr. 5", "telefon": "069/90009123"}
            whitelist: Namen die NICHT anonymisiert werden (z.B. Sachbearbeiter vom Amt)
            scanned_data: Automatisch erkannte Daten aus scan_text_for_sensitive_data()
                          {"phones": [...], "emails": [...], "addresses": [...]}
        """
        # Whitelist zusammenstellen (Global + Parameter)
        whitelist_set = set(whitelist) if whitelist else set()
        whitelist_set.update(self.global_whitelist.get("names", []))
        whitelist_set.update(self.global_whitelist.get("organizations", []))

        # Titel fuer automatische Erkennung
        titles = self.global_whitelist.get("titles", [])
        # Client-ID generieren
        client_id = f"K_{secrets.token_hex(3).upper()}"

        # Vorname extrahieren für Gender-Erkennung
        real_parts = real_name.strip().split()
        original_vorname = real_parts[0] if real_parts else ""
        excluded_name_parts = [real_name, *(weitere_namen or [])]

        # Tarnname mit Geschlechts-Matching generieren
        tarnname = _generate_tarnname(
            used_names=self._used_names,
            original_vorname=original_vorname,
            excluded_name_parts=excluded_name_parts,
        )
        self._used_names.add(tarnname)

        # Falsches Geburtsdatum (gleiches Alter)
        fake_geb, date_offset = _generate_fake_date_same_age(geburtsdatum)

        # Mappings aufbauen
        mappings: Dict[str, Dict[str, str]] = {
            "names": {},
            "dates": {},
            "addresses": {},
            "phones": {},
            "emails": {},
            "misc": {},
            "sensitive": {},
        }

        # Hauptname
        real_parts = real_name.strip().split()
        tarn_parts = tarnname.strip().split()

        mappings["names"][real_name] = tarnname
        # Auch Vorname und Nachname einzeln
        if len(real_parts) >= 2 and len(tarn_parts) >= 2:
            mappings["names"][real_parts[0]] = tarn_parts[0]   # Vorname
            mappings["names"][real_parts[-1]] = tarn_parts[-1]  # Nachname

        # Weitere Namen (nur wenn nicht auf Whitelist und keine Amtsperson)
        own_keys = set(mappings["names"])
        extra_words: List[str] = []
        skipped_officials = 0
        if weitere_namen:
            for name in weitere_namen:
                # Check ob explizit whitelisted
                if name in whitelist_set:
                    continue

                # Gap 2620c: Titel-Anrede zerlegen, z.B. "Frau Beispiel" ->
                # Phrase "Frau Beispiel" UND Nachname "Beispiel" alleinstehend.
                m = re.match(rf"^{_TITLE_CHAIN}(.+)$", name)
                if m:
                    title_fake = _generate_relative_tarnname(
                        name, mappings["names"], excluded_name_parts=excluded_name_parts)
                    mappings["names"][name] = title_fake

                    bare = m.group(1)
                    if bare not in mappings["names"] and bare not in whitelist_set:
                        bare_fake = _generate_relative_tarnname(
                            bare, mappings["names"], excluded_name_parts=excluded_name_parts)
                        mappings["names"][bare] = bare_fake
                        extra_words += add_person_parts(mappings["names"], bare, bare_fake, whitelist_set)
                    continue

                # Check ob Amtsperson durch Titel (z.B. "Dr. Meyer" -> "Dr." ist Title)
                is_amtsperson = any(title in name for title in titles)
                if is_amtsperson:
                    skipped_officials += 1
                    continue

                fake = _generate_relative_tarnname(
                    name, mappings["names"], excluded_name_parts=excluded_name_parts)
                mappings["names"][name] = fake
                ordered = " ".join(reversed(name.split(", ", 1))) if ", " in name else name
                extra_words += add_person_parts(mappings["names"], ordered, fake, whitelist_set)

        if skipped_officials:
            logger.warning("%d Eintraege aus weitere_namen wegen der Titel-Ausnahme uebersprungen; "
                           "sie werden nicht ersetzt.", skipped_officials)
        map_extra_name_words(mappings["names"], extra_words, excluded_name_parts)
        for name, fake in list(mappings["names"].items()):
            mappings["names"].setdefault(name.upper(), fake.upper())
        word_names = sorted(word for word in set(mappings["names"]) - own_keys - set(weitere_namen or [])
                            if _is_word_name(word))

        # Geburtsdatum
        mappings["dates"][geburtsdatum] = fake_geb

        # Weitere Daten (explizit uebergeben)
        if weitere_daten:
            if "adresse" in weitere_daten:
                mappings["addresses"][weitere_daten["adresse"]] = _generate_fake_address()
            if "telefon" in weitere_daten:
                mappings["phones"][weitere_daten["telefon"]] = _generate_fake_phone(
                    [weitere_daten["telefon"], *mappings["phones"], *mappings["phones"].values()])
            if "email" in weitere_daten:
                mappings["emails"][weitere_daten["email"]] = _generate_fake_email(excluded_name_parts=excluded_name_parts)
            # Restliche als misc
            for key, val in weitere_daten.items():
                if key not in ("adresse", "telefon", "email") and val:
                    mappings["misc"][val] = f"[{key.upper()}_ANON]"

        # Automatisch gescannte Daten (Telefon, E-Mail, Adressen)
        if scanned_data:
            self._add_scanned_mappings(mappings, scanned_data, excluded_name_parts, whitelist_set)

        return AnonymProfile(
            word_names=word_names,
            skipped_officials=skipped_officials,
            client_id=client_id,
            tarnname=tarnname,
            fake_geburtsdatum=fake_geb,
            mappings=mappings,
            created=datetime.now().isoformat(),
            whitelist=sorted(whitelist_set)  # Task #801: im Profil fuehren
        )

    def extract_text_from_file(self, filepath: str) -> str:
        try:
            return self._extract_text_from_file(filepath, strict=False, require_content=False)
        except Exception as e:
            print(f"[WARN] Text-Extraktion fehlgeschlagen: {e}")
            return ""

    def extract_text_from_file_strict(self, filepath: str, *, require_content: bool = True) -> str:
        return self._extract_text_from_file(filepath, strict=True, require_content=require_content)

    def _package_reason(self, path: Path) -> str:
        if path.suffix.lower() not in (".docx", ".xlsx") or self.allow_unverified_media:
            return ""
        try:
            return _blocked_package_reason(path, self.trusted_media_hashes)
        except (ValueError, OSError, zipfile.BadZipFile):
            return "beschädigt oder in einem unbekannten Format"

    def unreadable_reason(self, filepath) -> str:
        try:
            self.extract_text_from_file_strict(str(filepath))
            return _unread_content_reason(Path(filepath)) or self._package_reason(Path(filepath))
        except Exception as exc:
            detail = f"{exc} {exc.__cause__ or ''}"
        for marker, reason in (
            ("Bildseite", "enthält eine Bildseite ohne Text, z. B. einen Scan"),
            ("extrahierbaren Text", "enthält keinen lesbaren Text"),
            ("nicht verfügbar", "das Leseprogramm für dieses Format fehlt"),
            ("not been decrypted", "mit einem Passwort geschützt"),
        ):
            if marker in detail:
                return reason
        return "beschädigt oder in einem unbekannten Format"

    def _extract_text_from_file(self, filepath: str, *, strict: bool, require_content: bool) -> str:
        path = Path(filepath)
        suffix = path.suffix.lower()
        if not path.is_file():
            raise FileNotFoundError(f"Eingabedatei fehlt: {path.name}")
        path = _validate_regular_input(path)  # ab hier nur noch der aufgelöste Pfad
        if suffix in (".docx", ".xlsx") and zipfile.is_zipfile(path):
            _validate_archive(path)
        text = ""

        try:
            if suffix == ".docx":
                if not DOCX_AVAILABLE:
                    raise RuntimeError("python-docx ist nicht verfügbar")
                text = _docx_text(Document(str(path)))
                text += "\n\u241e" + _extract_ooxml_package_text(path)

            elif suffix == ".doc":
                # Altes Word-Binaerformat -- python-docx kann das NICHT lesen.
                # Ohne diesen Zweig bleiben .doc-Dateien (z.B. Aktendeckblatt)
                # bei der Sensible-Daten-Suche komplett unerkannt (leerer Text),
                # obwohl ihr Inhalt sehr wohl in den LLM-Prompt gebuendelt wird
                # (document_pipeline.py nutzt dieselbe Extraktion fuers Bundling).
                text = _extract_legacy_doc_text(str(path))

            elif suffix in (".txt", ".md"):
                try:
                    text = path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    text = path.read_text(encoding="latin-1")

            elif suffix == ".pdf":
                if not PYPDF_AVAILABLE:
                    raise RuntimeError("pypdf ist nicht verfügbar")
                text = _extract_pdf_text(path)

            elif suffix in (".xlsx", ".xls"):
                if not EXCEL_AVAILABLE:
                    raise RuntimeError("openpyxl ist nicht verfügbar")
                wb = _load_workbook(path)
                extracted_lines = []
                for sheet in wb.worksheets:
                    extracted_lines.append(sheet.title)
                    phones = _numeric_phones(sheet)
                    # Die Beschriftung steht oft oben in der Spalte, nicht in der Zeile.
                    extracted_lines.extend(f"Telefon: {phone}" for phone in phones.values())
                    for row in sheet.iter_rows():
                        values = []
                        for cell in row:
                            value = phones.get(cell.coordinate, cell.value)
                            if isinstance(value, (datetime, date)):
                                values.append(value.isoformat()[:10])
                            else:
                                values.append(str(value).strip() if value is not None else "")
                        extracted_lines.extend(value for value in values if value)
                        for index, label in enumerate(values[:-1]):
                            value = values[index + 1]
                            if not label or not value:
                                continue
                            if (SENSITIVE_ID_LABEL_PATTERN.search(label)
                                    or REGISTER_CONTEXT_LABEL_PATTERN.search(label)
                                    or SENSITIVE_CONTACT_LABEL_PATTERN.search(label)
                                    or SENSITIVE_PERSON_LABEL_PATTERN.search(label)
                                    or _PERSON_DATE_CONTEXT_PATTERN.search(label)):
                                extracted_lines.append(f"{label.rstrip(' :#=')} : {value}")
                text = "\n".join(extracted_lines)
                wb.close()
                if suffix == ".xlsx":
                    text += "\n\u241e" + _extract_ooxml_package_text(path)

            elif suffix == ".eml":
                # RFC-822-E-Mail (Stdlib email-Modul, immer verfuegbar)
                text = _extract_eml_text(str(path))

            elif suffix == ".msg":
                # Outlook-Binaerformat (optionale extract-msg-Bibliothek)
                text = _extract_msg_text(str(path))
                if strict and not text.strip():
                    raise RuntimeError("extract-msg ist nicht verfügbar" if not MSG_AVAILABLE
                                       else ".msg-Datei nicht lesbar")
            elif strict:
                raise ValueError(f"Nicht unterstütztes Dateiformat: {suffix or '(ohne Endung)'}")
        except Exception as e:
            if strict:
                raise RuntimeError(f"Strenge Extraktion fehlgeschlagen für {path.name}") from e
            print(f"[WARN] Text-Extraktion fehlgeschlagen fuer {path.name}: {e}")

        if strict and require_content and path.stat().st_size > 0 and not text.strip():
            if suffix not in (".xlsx", ".xls"):
                raise ValueError(f"Nicht-leere Eingabe ohne extrahierbaren Text: {path.name}")

        return text

    def scan_folder_for_sensitive_data(self, folder: str, *, known_names: Iterable[str] | None = None,
                                       manual_terms: Iterable[str] | None = None,
                                       whitelist: Iterable[str] | None = None) -> Dict[str, List[str]]:
        """
        Scannt ALLE Dateien in einem Ordner (rekursiv) nach sensiblen Daten.

        VORSICHT bei generischen Klienten-Ordnern: Enthaelt der Ordner neben
        klientenbezogenen Dokumenten auch generische Referenz-/Methodenmaterialien
        (z.B. Spielesammlungen, Fachbuecher), werden auch DEREN Personennamen
        (z.B. zitierte Autoren) als "Drittpersonen" erkannt -- das ist meist
        nicht gewollt. Fuer Klienten-Akten mit CORE/STUFE2/EXTENDED-Struktur
        `scan_files_for_sensitive_data()` mit einer vorgefilterten Dateiliste
        bevorzugen (siehe ReportWorkflowService.create_temp_profile).

        Args:
            folder: Pfad zum Ordner

        Returns:
            Aggregierte gefundene Daten {"phones": [...], "emails": [...], "addresses": [...]}
        """
        src = _entry_path(folder, whole=True)
        supported = {".docx", ".doc", ".txt", ".md", ".pdf", ".xlsx", ".xls", ".eml", ".msg"}
        filepaths = [f for f in src.rglob("*") if f.is_file() and f.suffix.lower() in supported
                     # Eine Verknüpfung in der Akte, die nach außen zeigt, wird nicht gelesen.
                     and _is_relative_to(Path(os.path.realpath(f)), src)]
        return self.scan_files_for_sensitive_data(filepaths, known_names=known_names, manual_terms=manual_terms, whitelist=whitelist)

    def scan_files_for_sensitive_data(self, filepaths: List[Path], *, known_names: Iterable[str] | None = None,
                                      manual_terms: Iterable[str] | None = None,
                                      whitelist: Iterable[str] | None = None,
                                      skip_unreadable: bool = False,
                                      confirm_names: bool = True) -> Dict[str, List[str]]:
        """
        Scannt eine EXPLIZITE Liste von Dateien nach sensiblen Daten (statt
        blind einen ganzen Ordnerbaum zu durchsuchen). Damit lassen sich z.B.
        generische Referenzmaterialien gezielt von der Personennamen-Erkennung
        ausschliessen.

        Args:
            filepaths: Liste von Dateipfaden
            skip_unreadable: Nicht lesbare Dateien auslassen statt abzubrechen; der Aufrufer meldet sie
                (`unreadable_reason`) und gibt nichts aus ihnen aus. Ist keine Datei lesbar, bleibt der Abbruch.
            confirm_names: wie in `scan_text_for_sensitive_data`

        Returns:
            Aggregierte gefundene Daten {"phones": [...], "emails": [...], "addresses": [...], ...}
        """
        combined = {
            "phones": [],
            "ids": [],
            "emails": [],
            "addresses": [],
            "institutions": [],
            "table_row_names": [],
            "ner_person_names": [],
            "ner_review_only": [],
            "person_dates": [],
            "ages": [],
            "genetics": [],
            "parent_professions": [],
            "family_health": [],
            "sensitive_lines": [],
            "domains": [],
            "ocr_emails": [],
        }

        known_names = tuple(known_names or [])
        manual_terms = tuple(manual_terms or [])
        whitelist = tuple(whitelist or [])
        email_candidates = []
        readable = 0
        unreadable: Optional[Exception] = None

        for filepath in sorted((Path(path) for path in filepaths), key=lambda path: str(path).casefold()):
            if not filepath.is_file():
                raise FileNotFoundError(f"Scan-Datei fehlt oder ist keine Datei: {filepath.name}")
            try:
                text = self.extract_text_from_file_strict(str(filepath))
            except Exception as exc:
                if not skip_unreadable:
                    raise
                unreadable = exc
                continue
            readable += 1
            found = self.scan_text_for_sensitive_data(text, known_names=known_names, manual_terms=manual_terms,
                                                      whitelist=whitelist, confirm_names=confirm_names)
            email_candidates.extend(EMAIL_PATTERN.findall(text))

            for key in combined:
                for item in found.get(key, []):
                    if item not in combined[key]:
                        combined[key].append(item)

        if unreadable and not readable:
            raise unreadable

        # A titled person may be introduced in another file of the same dossier.
        allowed = [*self.global_whitelist.get("names", []), *self.global_whitelist.get("organizations", []), *whitelist]
        combined["emails"] = _find_sensitive_emails(" ".join(email_candidates),
            [*combined["ner_person_names"], *combined["table_row_names"]], allowed,
            _terms_in_addresses(manual_terms, combined), trusted_names=known_names)
        # Was eine andere Datei sicher als Namen erkennt, muss nicht mehr geprueft werden.
        combined["ner_review_only"] = [name for name in combined["ner_review_only"]
                                       if name not in combined["ner_person_names"]]
        return combined

    def anonymize_file(self, filepath: str, profile: AnonymProfile, *, root=None) -> Tuple[bool, int]:
        """
        Anonymisiert eine einzelne Datei.

        Returns:
            (success, replacement_count)

        Konvertierende Formate (.doc, .msg) ersetzen die Datei durch eine
        gleichnamige .txt; den dabei tatsaechlich entstandenen Pfad liefert
        anonymize_file_with_output().
        """
        name = Path(filepath).name
        if _safe_file_name(name, profile) != name:
            # Der Rückgabewert trägt keinen neuen Pfad: anonymize_file_with_output benennt um.
            self.rejection_reason = "Der Dateiname enthält noch einen Namen"
            return False, 0
        success, count, _output = self.anonymize_file_with_output(filepath, profile, rename=False, root=root)
        return success, count

    def anonymize_file_with_output(
        self, filepath: str, profile: AnonymProfile, *, rename: bool = True, root=None
    ) -> Tuple[bool, int, Optional[Path]]:
        """root: Ordner der Akte. Liegt die aufgelöste Datei nicht darunter, wird sie abgelehnt."""
        filepath = str(_entry_path(filepath))
        if _outside(filepath, root):
            self.rejection_reason = _OUTSIDE_ROOT
            return False, 0, None
        try:
            result = self._anonymize_checked(filepath, profile, rename=rename)
        except FileExistsError:
            raise
        except OSError:  # die Meldung des Systems trägt Pfad und Namen
            self.rejection_reason = _IO_FAILED
            return False, 0, None
        if not result[0]:
            self.rejection_reason = self.rejection_reason or "Die Datei konnte nicht sicher anonymisiert werden"
        return result

    def _anonymize_checked(
        self, filepath: str, profile: AnonymProfile, *, rename: bool
    ) -> Tuple[bool, int, Optional[Path]]:
        """
        Wie anonymize_file, liefert zusätzlich den verbindlichen Ausgabepfad.

        Steht ein eingetragener Name im Dateinamen, bekommt die Ausgabe den Ersatznamen und die Eingabe
        entfällt. Der zurückgegebene Pfad zählt.

        .doc, .msg und .pdf werden zu <name>.txt bzw. <name>.pdf.txt. Bearbeitet wird eine Kopie; erst ein
        vollständig geprüftes Ergebnis ersetzt die Eingabe. Bei einem Fehlschlag bleibt sie unverändert.

        Returns:
            (success, replacement_count, output_path)
        """
        self._removed_images = 0
        self._renames: Dict[str, Dict[str, str]] = {}
        self.review_list: List[ReviewEntry] = []  # Stellen zum Nachsehen der letzten Datei (Klarnamen)
        self.rejection_reason = ""  # Kategorie ohne Namen, warum die letzte Datei abgelehnt wurde
        source = Path(filepath)
        if source.suffix.lower() not in SUPPORTED_SUFFIXES:
            self.rejection_reason = "Dieses Dateiformat wird nicht unterstützt"
            return False, 0, None
        try:
            source = _validate_regular_input(source)
        except (OSError, ValueError):
            self.rejection_reason = ("Die Datei ist eine Verknüpfung und wird nicht verfolgt" if _is_link_like(source)
                                     else "Die Datei fehlt, ist zu groß oder ist keine gewöhnliche Datei")
            return False, 0, None
        reason = _unread_content_reason(source) or self._package_reason(source) or _picture_only_reason(source)
        if reason:
            print(f"[WARN] Datei abgelehnt: {reason}")  # ohne Dateinamen, der kann identifizieren
            self.rejection_reason = reason
            return False, 0, None
        self._review_count = 0
        result = self._on_copy(source, profile, self._anonymize_work_copy,
                               rename=(lambda name: _safe_file_name(name, profile)) if rename else None)
        if result[0]:
            short = self._short_names(source.stem, profile)
            links = _external_paths(result[2])
            self.review_list += short + links
            self._review_count = len(self.review_list)
            entry = dict(self._renames)
            if result[2].name != source.name:
                entry["path"] = source.name
            if entry:
                _merge_restore(profile.restore.setdefault(unicodedata.normalize("NFC", result[2].name), {}), entry)
            if not profile.key_unsaved:
                logger.warning("Der Schlüssel muss neu gespeichert werden, sonst ist der Rücktausch unvollständig.")
            profile.key_unsaved = True
        return result

    @staticmethod
    def _short_names(name: str, profile: AnonymProfile) -> List[ReviewEntry]:
        hits: set = set()
        _replace_names_in_filename(name, profile, short_hits=hits)
        if hits:
            logger.warning("%d kurze Namen stecken noch in einem Datei- oder Ordnernamen; bitte prüfen.", len(hits))
        name = unicodedata.normalize("NFC", name)
        found = (re.search(form, name, flags=re.IGNORECASE) for form in sorted(hits))
        return [ReviewEntry(match.group(0), name, "Dateiname", _REVIEW_FILE_NAME) for match in found if match]

    @staticmethod
    def _on_copy(source: Path, profile: AnonymProfile, process, rename=None) -> Tuple[bool, int, Optional[Path]]:
        with tempfile.TemporaryDirectory(prefix="anonymizer_work_") as temp_dir:
            work = Path(temp_dir).resolve() / source.name
            shutil.copyfile(source, work)
            success, count, output = process(str(work), profile)
            if not success or output is None or not Path(output).is_file():
                return False, 0, None
            final_name = rename(Path(output).name) if rename else Path(output).name
            final = source if final_name == source.name else source.with_name(final_name)
            _reject_symlink(final, allow_missing_leaf=True)
            if final != source and final.exists():
                raise FileExistsError(f"Konvertierungsziel existiert bereits: {final.name}")
            fd, name = tempfile.mkstemp(prefix=".anonymizer-", suffix=".tmp", dir=final.parent)
            os.close(fd)
            staged = Path(name)
            try:
                shutil.copyfile(output, staged)
                os.replace(staged, final)
                ours = _file_identity(os.lstat(final))
            finally:
                staged.unlink(missing_ok=True)
            if final != source:
                try:
                    source.unlink(missing_ok=True)
                except OSError:
                    if _file_identity(os.lstat(final)) == ours:
                        final.unlink(missing_ok=True)
                    raise
        return True, count, final

    def _anonymize_work_copy(
        self, filepath: str, profile: AnonymProfile
    ) -> Tuple[bool, int, Optional[Path]]:
        """Eine Arbeitskopie scannen und an Ort und Stelle pseudonymisieren."""
        try:
            if Path(filepath).suffix.lower() == ".eml":
                self._removed_images = _strip_inline_images(Path(filepath))
                if self._removed_images:
                    logger.warning("%d eingebettete Bilder wurden entfernt.", self._removed_images)
            text = self.extract_text_from_file_strict(filepath)
        except Exception:
            self.rejection_reason = self.unreadable_reason(filepath)
            if Path(filepath).suffix.lower() in _WORKING_COPY_SUFFIXES:
                Path(filepath).unlink(missing_ok=True)
            return False, 0, None
        scanned = self.scan_text_for_sensitive_data(
            text,
            known_names=profile.mappings.get("names", {}).keys(),
            manual_terms=profile.mappings.get("misc", {}).keys(),
            whitelist=profile.whitelist,
            confirm_names=True,
        )
        left = {word for word in profile.word_names
                if any(not _names_a_person(m) for m in _term_pattern(word, ignore_case=False).finditer(text))}
        self._add_scanned_mappings(profile.mappings, scanned, whitelist=profile.whitelist, source_text=text)
        # Ein Treffer über Zeilen oder Zellen steht je Teil auf der Liste
        detected = {piece.strip().rstrip(".") for hit in scanned["ner_review_only"]
                    for piece in re.split(r"[\n\r\t\u241e]+", hit) if piece.strip(" .\n\r\t")}
        detected -= set(profile.mappings.get("names", {}))
        glued = _leftover_words(text, self._sorted_replacements(profile), profile,
                                [*scanned["ner_person_names"], *scanned["table_row_names"]])
        glued -= {word.casefold() for word in left | detected}
        # "JanKranewitter": der Name wird ersetzt, "Jan" bleibt. Das ganze Wort kommt auf die Liste.
        parts = {part.casefold() for name in profile.mappings.get("names", {}) for part in name.split()}
        for token in set(re.findall(r"[^\W\d_]+", text)):
            pieces = re.split(_CAMEL, token)
            if len(pieces) > 1 and 0 < sum(p.casefold() in parts for p in pieces) < len(pieces):
                glued.add(token)
        # Steht ein Ersatzname schon vorher im Text, kann der Rücktausch ihn nicht vom eigenen unterscheiden
        taken = {new for new in profile.mappings.get("names", {}).values() if len(new) >= 5 and new in text}
        entries = _review_entries(
            [(word, _REVIEW_PART_OF_NAME, lambda match: not _names_a_person(match)) for word in sorted(left)]
            + [(word, _REVIEW_DETECTED, None) for word in sorted(detected)]
            + [(word, _REVIEW_SPLIT, None) for word in sorted(set(scanned.get("split_hits", ())))]
            + [(word, _REVIEW_LEFT, None) for word in sorted(glued)]
            + [(word, _REVIEW_TAKEN, None) for word in sorted(taken)],
            Path(filepath), text)
        profile.identity_terms = sorted(set(profile.identity_terms or []) | set(
            self._scan_identity_terms(scanned, profile.whitelist, text)
        ))

        result = self._apply_profile_to_file_with_output(filepath, profile)
        if not result[0]:
            self.rejection_reason = _rejection_category(text, profile)
            logger.warning("Datei abgelehnt: %s", self.rejection_reason)
        self.review_list = self._ranked(entries, text, result[2] if result[0] else None, profile)
        self._review_count = len(self.review_list)
        if self._review_count:
            logger.warning("%d unsichere Namen wurden nicht ersetzt; vorher mit scan_* ansehen.", self._review_count)
        return result

    def _ranked(self, entries: List[ReviewEntry], text: str, output: Optional[Path],
                profile: AnonymProfile) -> List[ReviewEntry]:
        """Nachbarwörter ergänzen, "ist kein Name" abziehen, wahrscheinliche Namen zuerst. Sonst fällt nichts weg."""
        remembered = {w.casefold() for w in [*profile.not_names, *_shared_words()]}
        neighbors: Dict[str, str] = {}
        registered_parts = {part.casefold() for name in profile.mappings.get("names", {}) for part in name.split()}
        if output:
            try:
                segments = _located_segments(output) or [
                    ("Text der Datei", self.extract_text_from_file_strict(str(output)))]
                replacements = {word.casefold() for value in (profile.tarnname, *profile.mappings.get("names", {}).values())
                                for word in re.findall(r"[^\W\d_]{2,}", value or "")}
                neighbors = _neighbor_words(segments, replacements)
                # Ein Teil eines eingetragenen Namens, der in der Ausgabe nicht mehr steht, ist ersetzt
                written = "\n".join(segment for _location, segment in segments).casefold()
                gone = {part for part in registered_parts
                        if not re.search(r"(?<!\w)" + re.escape(part) + r"(?!\w)", written)}
                pieces = []
                for entry in entries:
                    if entry.reason != _REVIEW_DETECTED:
                        pieces.append(entry)
                        continue
                    runs = [[]]  # was zusammen stehen bleibt, bleibt zusammen; nie zwei Wörter neu aneinander
                    for token in entry.word.split():
                        if token.casefold().strip(".,:") in gone:
                            runs.append([])
                        else:
                            runs[-1].append(token)
                    pieces += [ReviewEntry(" ".join(run), entry.context, entry.location, entry.reason, entry.count)
                               for run in runs if run]
                entries = list({(e.word.casefold(), e.reason): e for e in pieces}.values())
            except Exception:  # die Liste darf eine gelungene Ausgabe nicht verhindern
                logger.warning("Nachbarwörter konnten nicht geprüft werden")
            listed = {token for entry in entries for token in entry.word.casefold().split()}
            entries = entries + _review_entries(
                [(word, _REVIEW_NEIGHBOR, None) for key, word in sorted(neighbors.items())
                 if not set(key.split()) <= listed], output, "")
        own = {part.casefold() for part in getattr(profile, "word_names", ())}
        for entry in entries:
            key = entry.word.casefold()
            registered = entry.reason == _REVIEW_PART_OF_NAME or bool(set(key.split()) & own)
            # Was direkt neben einem Namen steht, bleibt vorn, auch wenn es ein Wort sein kann ("Ida Schule")
            # Anrede, Vorname oder ersetzter Name daneben schlägt Gemerktes und Wortliste
            entry.likely = registered or not (
                entry.reason == _REVIEW_DETECTED and key not in neighbors
                and not _has_title_or_first_name(entry.word, text)
                and (key in remembered or set(key.split()) <= remembered or _is_probably_a_word(entry.word, text)))
        return sorted(entries, key=lambda entry: not entry.likely)

    def _apply_profile_to_file(self, filepath: str, profile: AnonymProfile) -> tuple[bool, int]:
        """Apply existing mappings only; inverse profiles must never be enriched."""
        success, count, _output = self._apply_profile_to_file_with_output(
            filepath, profile, verify_anonymized_output=False
        )
        return success, count

    def _apply_profile_to_file_with_output(
        self, filepath: str, profile: AnonymProfile, *, verify_anonymized_output: bool = True
    ) -> tuple[bool, int, Optional[Path]]:
        """Wie _apply_profile_to_file, mit verbindlichem Ausgabepfad (None = keine Ausgabe)."""
        path = Path(filepath)
        suffix = path.suffix.lower()
        input_nonempty = path.exists() and path.stat().st_size > 0
        if suffix == ".doc":
            success, count, output_path = self._convert_doc_to_txt(path, profile)
        elif suffix == ".msg":
            success, count, output_path = self._convert_msg_to_txt(path, profile)
        elif suffix == ".pdf":
            success, count, output_path = self._convert_pdf_to_txt(path, profile)
        else:
            success, count = self._apply_profile_in_place(path, profile)
            output_path = path if path.exists() else None
        if not success or output_path is None:
            return False, 0, None

        if not verify_anonymized_output:
            return True, count, output_path

        try:
            post_text = self.extract_text_from_file_strict(
                str(output_path), require_content=input_nonempty
            )
        except Exception:
            post_text = None
        if post_text is None or self._has_unmasked_sensitive_findings(post_text, profile) or (
                output_path.suffix.lower() in (".docx", ".xlsx")
                and _package_residuals(output_path, self._sorted_replacements(profile))):
            output_path.unlink(missing_ok=True)
            if output_path != path:
                path.unlink(missing_ok=True)
            return False, 0, None
        return True, count, output_path

    def _apply_profile_in_place(self, path: Path, profile: AnonymProfile) -> tuple[bool, int]:
        extra = 0
        original = path.read_bytes() if path.suffix.lower() == ".docx" else None
        if path.suffix.lower() in (".docx", ".xlsx"):
            # Kommentare, Eigenschaften, Diagramme: vorher zählen, der Lauf über den Fließtext zählt sie nicht.
            if not self.keep_images and not self._package_reason(path):
                blanked = 0 if self.allow_unverified_media else _blank_package_images(
                    path, self.trusted_media_hashes)
                if blanked:
                    self._removed_images += blanked
                    logger.warning("%d eingebettete Bilder wurden entfernt.", blanked)
            extra = _replace_mapped_text(_extract_ooxml_package_text(path), self._sorted_replacements(profile))[1]
            renames = _identifier_renames(path, self._sorted_replacements(profile), profile.restore)
            self._renames = {kind: {new: old for old, new in group.items()} for kind, group in renames.items() if group}
            # Vor dem Fließtext, weil dessen Schlusskontrolle das ganze Paket liest.
            _sanitize_ooxml_package(path, self._sorted_replacements(profile), profile.restore)
        success, count = self._apply_to_body(path, profile)
        if success and original is not None:
            _restore_unchanged_parts(original, path)
        return success, count + extra

    def _apply_to_body(self, path: Path, profile: AnonymProfile) -> tuple[bool, int]:
        """Formate, die am selben Pfad bleiben (oder fail-closed entfernt werden)."""
        suffix = path.suffix.lower()

        if self._package_reason(path):
            return False, 0
        if suffix == ".docx":
            return self._anonymize_docx(path, profile)
        elif suffix == ".txt" or suffix == ".md":
            return self._anonymize_text(path, profile)
        elif suffix in (".xlsx", ".xls"):
            return self._anonymize_excel(path, profile)
        elif suffix == ".eml":
            return self._anonymize_eml(path, profile)
        else:
            return False, 0

    def anonymize_folder(
        self,
        folder: str,
        profile: AnonymProfile,
        password: str,
        output_folder: Optional[str] = None
    ) -> AnonymResult:
        """
        Anonymisiert alle Dokumente in einem Ordner.

        Das Ziel erscheint nur vollständig: Scheitert eine Datei, wird nichts veröffentlicht.

        Args:
            folder: Quellordner
            profile: Anonymisierungsprofil (wird um die Funde aller Dateien ergänzt)
            password: Passwort für den Schlüssel (mindestens 12 Zeichen)
            output_folder: Zielordner (default: ANONYMIZER_HOME/klienten/<client_id>)
        """
        if not isinstance(password, str) or len(password) < 12:
            raise ValueError(_SHORT_PASSWORD)
        result = AnonymResult()
        src = _entry_path(folder, whole=True)
        if output_folder:
            dest = Path(output_folder)
        else:
            anon_home = Path(os.environ.get("ANONYMIZER_HOME", Path.home() / ".anonymizer"))
            dest = (Path(self.clients_dir) if self.clients_dir else anon_home / "klienten") / _validate_client_id(profile.client_id)

        dest = _entry_path(dest)
        _reject_symlink(src)
        if not src.is_dir():
            raise ValueError("Der Quellordner fehlt oder ist kein Ordner. Nächster Schritt: einen vorhandenen wählen.")
        source_root = src.resolve(strict=True)
        destination = dest.resolve(strict=False)
        if (_residual_originals(str(destination), _collect_replacements(profile))
                or _replace_names_in_filename(str(destination), profile, anywhere=False)
                != unicodedata.normalize("NFC", str(destination))):
            raise ValueError("Der Pfad des Ausgabeordners enthält einen Namen. Nächster Schritt: einen Ordner ohne Namen wählen.")
        if destination == source_root or _is_relative_to(destination, source_root):
            raise ValueError("Quell- und Ausgabeordner dürfen nicht ineinander liegen. Nächster Schritt: einen getrennten Ordner wählen.")
        ensure_disjoint_roots(source_root, destination)
        _reject_symlink(dest, allow_missing_leaf=True)
        if dest.exists() and any(dest.iterdir()):
            raise ValueError("Der Ausgabeordner ist nicht leer. Nächster Schritt: einen leeren oder neuen Ordner wählen.")

        files: List[Path] = []
        for root, directories, names in os.walk(source_root, followlinks=False):
            root_path = Path(root)
            for directory in list(directories):
                if _is_link_like(root_path / directory):
                    result.errors.append("link-like directory")
                    directories.remove(directory)
            for name in names:
                if name.startswith((".", "~$")):  # "~$": Sperrdateien von Office
                    continue
                if _is_link_like(root_path / name):
                    result.errors.append("link-like file")
                else:
                    files.append(root_path / name)
        files.sort(key=lambda path: str(path.relative_to(source_root)).casefold())

        # Erst alle Eingaben gemeinsam scannen und das Profil anreichern: unabhängig von der Reihenfolge.
        scan_files = [path for path in files if path.suffix.lower() in SUPPORTED_SUFFIXES]
        if scan_files:
            if self.require_ner:
                self.scan_text_for_sensitive_data("")  # fehlendes Namensmodell: mit Begründung abbrechen
            try:
                scanned = self.scan_files_for_sensitive_data(
                    scan_files,
                    known_names=profile.mappings.get("names", {}).keys(),
                    manual_terms=profile.mappings.get("misc", {}).keys(),
                    whitelist=profile.whitelist,
                    skip_unreadable=True,
                    confirm_names=True,
                )
                self._add_scanned_mappings(profile.mappings, scanned, whitelist=profile.whitelist)
                profile.identity_terms = sorted(set(profile.identity_terms or []) | set(
                    self._scan_identity_terms(scanned, profile.whitelist)
                ))
            except Exception:
                # Die Meldung enthält bewusst keine Aktenwerte.
                result.errors.append("Vorab-Scan fehlgeschlagen; es wurde keine Ausgabe geschrieben.")
                self._progress.status = "error"
                return result

        self._progress = ProgressInfo(total_files=len(files), status="anonymizing")
        with tempfile.TemporaryDirectory(prefix="anonymizer_folder_") as staging_dir:
            staging = Path(staging_dir).resolve() / "publish"
            staging.mkdir()
            claimed: Dict[str, str] = {}
            restore: Dict[str, dict] = {}
            kept = dict(profile.restore)  # die Läufe über die Arbeitskopien tragen sonst deren Namen ein
            profile.key_unsaved = True  # der Lauf speichert selbst, keine Warnung je Datei
            for index, filepath in enumerate(files, start=1):
                self._progress.current_file = f"file-{index}"
                self._progress.processed_files += 1
                result.processed_files += 1
                self.rejection_reason = ""
                suffix = filepath.suffix.lower()
                label = f"file-{index}"
                if suffix not in SUPPORTED_SUFFIXES:
                    result.skipped_files += 1
                    result.errors.append(f"file-{index}: unsupported format")
                    continue
                try:
                    relative = filepath.relative_to(source_root)
                    safe = Path(*(_replace_names_in_filename(part, profile) for part in relative.parts[:-1]),
                                _safe_file_name(relative.name, profile))
                    rel = _anonymize_relative_path(safe, profile)
                    label = f"file-{index} ({rel.as_posix()})"  # der Name ohne die eingetragenen Namen
                    staged = staging / rel
                    number = 1
                    while rel != relative and (str(converted_output_name(staged)).casefold() in claimed
                                               or staged.exists()):
                        number += 1  # zwei Schreibweisen wurden zum selben Namen
                        staged = staging / rel.with_name(f"{rel.stem}_{number}{rel.suffix}")
                    staged.parent.mkdir(parents=True, exist_ok=True)
                    claim_output_name(claimed, staged, filepath, check_disk=True)
                    raw = Path(staging_dir).resolve() / f"raw-{index}{suffix}"
                    _copy_without_following(filepath, raw)
                    success, count, output = self.anonymize_file_with_output(str(raw), profile)
                    if not success or output is None:
                        raise ValueError("no verified output")
                    target = converted_output_name(staged) if output != raw else staged
                    shutil.move(str(output), target)
                    original = converted_output_name(filepath) if output != raw else filepath
                    restore[unicodedata.normalize("NFC", target.relative_to(staging).as_posix())] = {
                        "path": original.relative_to(source_root).as_posix(), **getattr(self, "_renames", {})}
                    result.anonymized_files += 1
                    result.replacements_total += count
                    short = self._short_names(str(relative.with_suffix("")), profile)
                    entries = sorted(self.review_list + short, key=lambda entry: not entry.likely)
                    if entries:
                        result.review_names[f"file-{index}"] = len(entries)
                        result.review_list[f"file-{index}"] = entries
                        result.sources[f"file-{index}"] = relative.as_posix()
                    if self._removed_images:
                        result.removed_images[f"file-{index}"] = self._removed_images
                except ArtifactCleanupError:
                    raise
                except Exception:
                    result.skipped_files += 1
                    reason = self.unreadable_reason(filepath) or self.rejection_reason
                    result.errors.append(f"{label}: {reason or 'nicht anonymisiert'}")

            profile.restore = kept
            if result.errors:
                result.anonymized_files = 0
                result.replacements_total = 0
                result.errors.append("Nichts wurde ausgegeben, weil mindestens eine Datei nicht sicher anonymisiert werden konnte")
                self._progress.status = "error"
                return result

            for new, entry in restore.items():
                # Zwei Läufe mit demselben neuen Namen für Verschiedenes: nicht raten.
                merged = {key: dict(value) if isinstance(value, dict) else value
                          for key, value in profile.restore.get(new, {}).items()}
                _merge_restore(merged, entry)
                profile.restore[new] = merged
            encrypt_key_file(profile, str(get_key_path(profile.client_id)), password)
            profil_info = {
                "client_id": profile.client_id,
                "tarnname": profile.tarnname,
                "fake_geburtsdatum": profile.fake_geburtsdatum,
                "created": profile.created,
                "files_anonymized": result.anonymized_files,
                "key_info": "Encrypted key is stored in the configured local key directory",
            }
            (staging / ".profil.json").write_text(
                json.dumps(profil_info, indent=2, ensure_ascii=False), encoding="utf-8")
            _publish_tree_atomically(staging, dest)

        self._progress.current_file = ""
        self._progress.status = "done"
        return result

    def _anonymize_docx(self, path: Path, profile: AnonymProfile) -> Tuple[bool, int]:
        """Anonymisiert ein Word-Dokument."""
        if not DOCX_AVAILABLE:
            return False, 0

        doc = Document(str(path))
        count = 0
        sorted_replacements = self._sorted_replacements(profile)

        for part, root in _docx_parts(doc):
            for paragraph in root.iter(docx_qn("w:p")):
                # Läufe mit gleichem Elternteil (Absatz, Link, Formularfeld) gehören zusammen: So wird auch ein Wort
                # ersetzt, das mitten drin die Formatierung wechselt, und der Link bleibt erhalten. Läufe ohne Text
                # (Bild, Fußnotenzeichen, Feldgrenze) bleiben unberührt.
                groups: Dict[Any, list] = {}
                for run in paragraph.iter(docx_qn("w:r")):
                    if run.text and _in_this_paragraph(run, paragraph):
                        groups.setdefault(run.getparent(), []).append(run)
                for runs in groups.values():
                    text = "".join(run.text for run in runs)
                    new_text, n = _apply_replacements(text, sorted_replacements)
                    count += n
                    if new_text != text:
                        for run in runs:
                            run.text = ""
                        runs[0].text = new_text
            # Gelöschter Text (Änderungen nachverfolgen), Feldbefehle und Linkziele sieht nur, wer die Datei untersucht.
            for node in root.iter(docx_qn("w:delText"), docx_qn("w:instrText")):
                node.text = _apply_replacements(node.text or "", sorted_replacements)[0]
            for rel in part.rels.values():
                if rel.is_external:
                    rel._target = _apply_replacements(rel.target_ref, sorted_replacements)[0]
            if getattr(part, "element", None) is None:
                part._blob = serialize_part_xml(root)
            if profile.tarnname:  # leer beim Rückweg: Der fertige Bericht behält seine Angaben.
                for node in root.iter():
                    for name in (docx_qn("w:author"), docx_qn("w:initials")):
                        if name in node.attrib:
                            node.set(name, "")
        if profile.tarnname:
            for prop in ("author", "last_modified_by", "title", "subject", "keywords", "comments", "category"):
                setattr(doc.core_properties, prop, "")

        doc.save(str(path))
        return True, count

    def _anonymize_text(self, path: Path, profile: AnonymProfile) -> Tuple[bool, int]:
        """Anonymisiert eine Textdatei."""
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            text = path.read_text(encoding="latin-1")

        text, count = _apply_replacements(text, self._sorted_replacements(profile))
        path.write_text(text, encoding="utf-8")
        return True, count

    def _anonymize_doc(self, path: Path, profile: AnonymProfile) -> Tuple[bool, int]:
        """Kompatibilitaets-Wrapper; den Ausgabepfad liefert _convert_doc_to_txt."""
        success, count, _output = self._convert_doc_to_txt(path, profile)
        return success, count

    @staticmethod
    def _write_converted_txt(path: Path, text: str) -> Path:
        """
        Schreibt die Konvertierung nach <name>.txt -- exklusiv, nie ueberschreibend.

        Existiert die Zieldatei schon (gleicher Basisname, z.B. foo.doc + foo.txt),
        wird die unkonvertierte Kopie entfernt (fail-closed, kein Klartext-Rest) und
        FileExistsError geworfen; die vorhandene Datei bleibt unveraendert.
        """
        txt_path = converted_output_name(path)
        try:
            handle = txt_path.open("x", encoding="utf-8")
        except FileExistsError:
            path.unlink(missing_ok=True)
            raise FileExistsError(
                f"Konvertierungsziel existiert bereits (gleicher Basisname): {txt_path.name}"
            ) from None
        # Ab hier gehoert txt_path nachweislich diesem Aufruf (Exklusiverstellung). Schlaegt
        # Schreiben oder das Entfernen der Stage-Kopie fehl, wird genau diese Datei entfernt --
        # nie ein Pfad, der inzwischen durch eine fremde Datei ersetzt wurde.
        identity = None
        try:
            identity = _file_identity(os.fstat(handle.fileno()))
            with handle:
                handle.write(text)
            path.unlink(missing_ok=True)
        except BaseException:
            handle.close()
            _remove_created_file(txt_path, identity)
            raise
        return txt_path

    def _convert_doc_to_txt(
        self, path: Path, profile: AnonymProfile
    ) -> Tuple[bool, int, Optional[Path]]:
        """
        "Anonymisiert" ein altes Word-Binaerdokument (.doc).

        python-docx kann das binaere .doc-Format NICHT schreiben -- ohne
        diese Methode wird die Datei nur roh kopiert und bleibt zu 100%
        im Klartext (empirisch gefunden: Aktendeckblatt.doc landete
        unveraendert in data_ano/, Name/Diagnose/E-Mail vollstaendig lesbar).

        Workaround: Text extrahieren (antiword/LibreOffice), Ersetzungen
        anwenden, als GLEICHNAMIGE .txt-Datei speichern und das Original
        .doc loeschen. document_pipeline.py/DocumentCollector erkennt den
        Dokumenttyp anhand des Dateinamens (nicht der Endung), daher bleibt
        die Kategorisierung (z.B. "aktendeckblatt") beim Bundling erhalten.
        """
        text = _extract_legacy_doc_text(str(path))
        if not text:
            # Extraktion fehlgeschlagen (kein antiword/soffice verfuegbar o.ae.)
            # -- Datei NICHT unveraendert im "anonymisierten" Ordner belassen.
            path.unlink(missing_ok=True)
            return False, 0, None

        text, count = _apply_replacements(text, self._sorted_replacements(profile))
        return True, count, self._write_converted_txt(path, text)

    @staticmethod
    def _sorted_replacements(profile: AnonymProfile) -> List[Tuple[str, str]]:
        """
        Sammelt alle Mapping-Paare des Profils und sortiert sie
        laengestens-zuerst (verhindert Teilersetzungen, z.B. Nachname
        innerhalb "Vorname Nachname").

        Task #801: Schluessel auf der Profil-Whitelist (Amtspersonen/
        Sachbearbeiter) werden als LETZTE Verteidigungslinie gefiltert --
        selbst wenn doch ein Mapping fuer sie existiert (z.B. durch
        spaetere Profilanreicherung), werden sie hier NICHT ersetzt.
        """
        all_replacements = {}
        for category in profile.mappings.values():
            all_replacements.update(category)
        wl_lower = {w.strip().lower() for w in (profile.whitelist or []) if w.strip()}
        if wl_lower:
            all_replacements = {
                k: v for k, v in all_replacements.items()
                if k.strip().lower() not in wl_lower
                and not ("@" in k and k.rsplit("@", 1)[-1].lower() in wl_lower)
            }
        # Umschriften (Mueller, Muller, zerlegte Umlaute) bekommen denselben Tarnwert (R6-3).
        for key, value in list(all_replacements.items()):
            for variant in _spelling_variants(key):
                if variant.strip().lower() not in wl_lower:
                    all_replacements.setdefault(variant, value)
        ordered = sorted(all_replacements.items(), key=lambda x: len(x[0]), reverse=True)
        guarded = set(profile.word_names)
        # Danach dieselben eingetragenen Namen ohne Wortgrenze; Ersetztes ist dann schon geschützt.
        allowed = tuple(_whitelist_patterns(profile.whitelist or []))
        back = reverse_mapping(all_replacements)
        glued = []
        for old, new in ordered:
            if (len(old) >= 5 and old.isalpha() and old not in guarded and old.casefold() not in _NOT_A_NAME_PART
                    and len(new) >= 5 and new.isalpha() and back.get(new) == old):  # sonst kein Rücktausch
                name = _GluedName(old)
                name.allowed = allowed
                glued.append((name, new))
        # Ab vier Buchstaben in beide Richtungen, sonst käme der Name beim Rücktausch nicht zurück
        digits = [(_DigitName(old), new) for old, new in ordered
                  if len(old) >= 4 and old.isalpha() and old[0].isupper() and old not in guarded
                  and old.casefold() not in _NOT_A_NAME_PART
                  and (re.fullmatch(r"\[PERSON_\d+_ANON\]", new)
                       or len(new) >= 4 and new.isalpha() and back.get(new) == old)]
        return [(_WordName(old) if old in guarded else old, new) for old, new in ordered] + digits + glued + [
            (str(old), new) for old, new in glued]  # was das Trennen erst freigelegt hat ("OttilieKranewitter")

    def _anonymize_eml(self, path: Path, profile: AnonymProfile) -> Tuple[bool, int]:
        """
        Anonymisiert eine EML-Datei strukturerhaltend (Task #802).

        Kopfzeilen (From/To/Cc/Bcc/Subject/...), Textkoerper (text/plain,
        text/html) und Anlage-DATEINAMEN werden an Wortgrenzen ersetzt;
        Multipart-Struktur und Anlagen-Inhalte (z.B. base64-Binaerdaten)
        bleiben unveraendert, damit die E-Mail in Mail-Programmen lesbar
        bleibt. Die De-Anonymisierung laeuft ueber deanonymize_file mit
        invertierten Mappings ueber denselben Codepfad.

        Fail-closed: Ungueltiger Eingang wird aus dem Output-Ordner entfernt
        statt unanonymisiert liegenzubleiben (Philosophie wie _anonymize_doc).
        """
        try:
            msg = _BytesParser(policy=_email_policy.default).parsebytes(path.read_bytes())
        except Exception:
            path.unlink(missing_ok=True)
            return False, 0

        # parsebytes erzeugt auch fuer Muelleingang ein (fast) leeres
        # Message-Objekt -- ohne echtes Mail-Merkmal nicht als "erfolgreich
        # anonymisiert" durchwinken.
        if not any(msg.get(h) for h in _EML_VALIDITY_HEADERS) and not msg.is_multipart():
            path.unlink(missing_ok=True)
            return False, 0

        sorted_replacements = self._sorted_replacements(profile)
        count = 0

        # 1) Kopfzeilen-Werte (personenbezogene Header) ersetzen.
        #    Mehrfachvorkommen gleicher Header in Reihenfolge wieder anhaengen
        #    (replace_header behandelte nur das erste Vorkommen).
        for name in list(msg.keys()):
            if name.lower() not in _EML_SENSITIVE_HEADERS:
                continue
            values = msg.get_all(name)
            if not values:
                continue
            try:
                del msg[name]  # entfernt ALLE Vorkommen dieses Headers
            except Exception:
                continue
            for value in values:
                new_value, n = _replace_header(value, sorted_replacements)
                count += n
                msg[name] = new_value  # Message.__setitem__ haengt an

        # 2) Textkoerper + Anlage-DATEINAMEN (Anlagen-Inhalte bleiben unberuehrt)
        for part in msg.walk():
            # Was niemand liest (Received, X-..., Vor- und Nachspann), geht nicht mit hinaus.
            for name in {key for key in part.keys() if key.lower() not in _EML_KEPT_HEADERS}:
                del part[name]
            part.preamble = part.epilogue = None
            fn = part.get_filename()
            if fn:
                # Dateinamen-Ersetzung inkl. Unterstrich-/Zusammenschreib-Varianten
                # (s. _replace_in_filename): "Bericht_Max_Mustermann.pdf" enthaelt
                # das Mapping "Max Mustermann" nur als "Max_Mustermann".
                new_fn, n = _replace_in_filename(fn, sorted_replacements)
                if n:
                    part.set_param("filename", new_fn, header="content-disposition")
                    if part.get_param("name", header="content-type"):
                        part.set_param("name", new_fn, header="content-type")
                    count += n
                continue
            if part.get_content_maintype() == "text":
                try:
                    payload = part.get_content()
                except Exception:
                    continue
                if not isinstance(payload, str):
                    continue
                new_payload, n = _apply_replacements(payload, sorted_replacements)
                if part.get_content_subtype() == "html" and any(
                        _residual_originals(reading, sorted_replacements)
                        for reading in _html_readings(new_payload)):
                    path.unlink(missing_ok=True)  # Name steht kodiert oder durch Tags geteilt im HTML
                    return False, 0
                if n:
                    try:
                        part.set_content(new_payload, subtype=part.get_content_subtype())
                    except Exception:
                        path.unlink(missing_ok=True)
                        return False, 0
                    count += n

        try:
            path.write_bytes(msg.as_bytes(policy=_email_policy.default))
        except Exception as e:
            print(f"[WARN] EML-Serialisierung fehlgeschlagen fuer {path.name}: {e}")
            path.unlink(missing_ok=True)
            return False, 0

        return True, count

    def _anonymize_msg(self, path: Path, profile: AnonymProfile) -> Tuple[bool, int]:
        """Kompatibilitaets-Wrapper; den Ausgabepfad liefert _convert_msg_to_txt."""
        success, count, _output = self._convert_msg_to_txt(path, profile)
        return success, count

    def _convert_msg_to_txt(
        self, path: Path, profile: AnonymProfile
    ) -> Tuple[bool, int, Optional[Path]]:
        """
        Anonymisiert eine Outlook-.msg-Datei (Task #802).

        Das binaere OLE-Format ist ohne die optionale extract-msg-Bibliothek
        nicht lesbar. Wie beim .doc-Binaerformat wird deshalb der Text
        (Kopfzeilen + Body + Anlagenamen) extrahiert, anonymisiert und als
        GLEICHNAMIGE .txt-Datei gespeichert; das binaere Original wird aus dem
        Output-Ordner entfernt (document_pipeline.py kategorisiert nach
        Dateiname, nicht nach Endung).

        Fail-closed: Fehlt extract-msg (MSG_AVAILABLE False) oder scheitert
        das Lesen, wird die Kopie geloescht -- unanonymisierte .msg duerfen
        nicht im "anonymisierten" Klienten-Ordner landen.
        """
        text = _extract_msg_text(str(path))
        if not text:
            path.unlink(missing_ok=True)
            return False, 0, None

        sorted_replacements = self._sorted_replacements(profile)
        text, count = _apply_replacements(text, sorted_replacements)

        return True, count, self._write_converted_txt(path, text)

    def _anonymize_excel(self, path: Path, profile: AnonymProfile) -> Tuple[bool, int]:
        """
        Anonymisiert eine Excel-Datei (.xlsx, .xls).

        Ersetzt sensible Begriffe in allen Zellen aller Tabellenblätter.
        """
        if not EXCEL_AVAILABLE:
            return False, 0

        try:
            wb = _load_workbook(path)
        except Exception:
            return False, 0

        count = 0
        sorted_replacements = self._sorted_replacements(profile)

        date_mappings = {}
        for category in ("dates", "sensitive", "misc"):
            date_mappings.update(profile.mappings.get(category, {}))
        phone_mappings = profile.mappings.get("phones", {})
        phone_index = _phone_index(phone_mappings)

        # Alle Tabellenblätter durchgehen
        for sheet_name in wb.sheetnames:
            sheet = wb[sheet_name]
            title, _n = _apply_replacements(sheet.title, _plain(sorted_replacements))
            if title != sheet.title:
                sheet.title = re.sub(r"[\[\]:*?/\\]", "", title)[:31]
            for lines in (sheet.oddHeader, sheet.evenHeader, sheet.firstHeader,
                          sheet.oddFooter, sheet.evenFooter, sheet.firstFooter):
                lines.left.text = lines.center.text = lines.right.text = None
            phones = _numeric_phones(sheet)
            for row in sheet.iter_rows():
                for cell in row:
                    if cell.comment is not None:  # verbundene Zellen lassen sich nicht beschreiben
                        cell.comment = None
                    if cell.coordinate in phones:
                        cell.value = phones[cell.coordinate]
                    if cell.value and isinstance(cell.value, str):
                        new_value, occurrences = _apply_replacements(cell.value, sorted_replacements)
                        # Auch nach dem Ersetzen: In "069 90009123 / 6990009123" trifft der Schlüssel nur die erste
                        # Nummer. Der Index kennt nur echte Nummern, Ersatzwerte trifft er nicht.
                        covered = _phone_cover_text(new_value, phone_index)
                        count += occurrences + (covered != new_value)
                        if covered != cell.value:
                            cell.value = covered
                    elif str(cell.value) in phone_mappings:
                        # Dieselbe Zahl steht auch dort, wo kein „Telefon“ daneben steht.
                        cell.value = phone_mappings[str(cell.value)]
                        count += 1
                    elif _phone_cover(cell.value, phone_index):
                        cell.value = _phone_cover(cell.value, phone_index)
                        count += 1
                    elif isinstance(cell.value, (datetime, date)) and date_mappings:
                        # Excel speichert Datumszellen (z.B. Geburtsdatum in
                        # Zeitnachweis-Tabellen) oft als natives datetime/date-
                        # Objekt, NICHT als Text "TT.MM.JJJJ" -- der str()-Zweig
                        # oben griff hier nie, das echte Datum blieb also in
                        # jeder Datums-formatierten Zelle unanonymisiert.
                        cell_date_forms = (
                            cell.value.strftime("%d.%m.%Y"),
                            cell.value.strftime("%Y-%m-%d"),
                        )
                        fake_str = next((date_mappings[value] for value in cell_date_forms
                                         if value in date_mappings), None)
                        if fake_str:
                            try:
                                fake_dt = datetime.strptime(fake_str, "%d.%m.%Y")
                                if isinstance(cell.value, datetime):
                                    cell.value = fake_dt.replace(
                                        hour=cell.value.hour,
                                        minute=cell.value.minute,
                                        second=cell.value.second,
                                    )
                                else:
                                    cell.value = fake_dt.date()
                                count += 1
                            except ValueError:
                                cell.value = fake_str
                                count += 1

        wb.properties = type(wb.properties)()
        wb.save(str(path))
        wb.close()
        try:
            post_text = self.extract_text_from_file_strict(str(path))
        except Exception:
            path.unlink(missing_ok=True)
            return False, 0
        if self._has_unmasked_sensitive_findings(post_text, profile):
            path.unlink(missing_ok=True)
            return False, 0
        return True, count

    @staticmethod
    def _has_unmasked_sensitive_findings(text: str, profile: AnonymProfile) -> bool:
        # Auch hinter HTML-Entities und URL-Kodierung (Linkziele, alt/title, Kommentare) darf nichts stehen.
        decoded = html.unescape(unquote_plus(text))
        if decoded != text and DocumentAnonymizer._has_unmasked_sensitive_findings(decoded, profile):
            return True
        normalized_text = PLACEHOLDER_PATTERN.sub(
            lambda match: " " * len(match.group(0)), unicodedata.normalize("NFC", text))
        originals = {
            re.sub(r"\s+", "", key).casefold()
            for mapping in profile.mappings.values() for key in mapping if key
        }
        mapped_outputs = [
            value for mapping in profile.mappings.values() for value in mapping.values()
            if value and re.sub(r"\s+", "", value).casefold() not in originals
        ]
        whitelist = profile.whitelist or []

        def is_safe_email(value: str) -> bool:
            compact = re.sub(r"\s+", "", value).casefold()
            domain = compact.rsplit("@", 1)[-1] if "@" in compact else ""
            if not domain:
                return False
            if domain.split(".", 1)[0] in _OFFICIAL_EMAIL_DOMAIN_LABELS:
                return True
            for allowed_value in [*mapped_outputs, *whitelist]:
                allowed = re.sub(r"\s+", "", allowed_value).casefold()
                if allowed == compact or ("@" not in allowed and allowed == domain):
                    return True
            return False

        safe_email_spans = []
        for pattern in (EMAIL_PATTERN, OCR_EMAIL_PATTERN):
            for match in pattern.finditer(text) if pattern is not OCR_EMAIL_PATTERN or "@" in text else ():
                value = match.groupdict().get("email") or match.group(0)
                if is_safe_email(value):
                    safe_email_spans.append(match.span("email") if "email" in match.groupdict() else match.span())

        identity_terms = {
            term for mapping in profile.mappings.values() for term in mapping if term
        }
        identity_terms.update(getattr(profile, "identity_terms", []) or [])
        word_names = {word.casefold() for word in profile.word_names}
        for url in re.findall(r"(?i)\b(?:https?|mailto|file):[^\s)>\]\"'\u241e]+", text):
            joined = re.sub(r"[\W_]", "", url).casefold()
            if any(len(t.split()) > 1 and re.sub(r"[\W_]", "", t).casefold() in joined for t in identity_terms):
                return True
        for term in identity_terms:
            if not term or re.fullmatch(r"\[[A-Z0-9_ -]{1,80}_ANON\]", term, re.IGNORECASE):
                continue
            if _is_fully_whitelisted(term, profile.whitelist or []):
                continue
            for variant in (term, *_spelling_variants(term)):
                for match in _term_pattern(variant).finditer(normalized_text):
                    if any(start <= match.start() and match.end() <= end for start, end in safe_email_spans):
                        continue
                    if _is_everyday_word(match, term, profile):
                        continue
                    # Ein wortgleicher Name in Kleinschreibung ist das Wort ("wir warten lange"); auch in
                    # entkodierten Fassungen und Linkzielen zaehlt dort nur der volle Name.
                    if term.casefold() in word_names and (match.group(0)[:1].islower() or not _names_a_person(match)):
                        continue
                    return True

        def is_safe_value(value: str, kind: str) -> bool:
            if not value or re.fullmatch(r"\[[A-Z0-9_ -]{1,80}_ANON\]", value.strip(), re.IGNORECASE):
                return True
            if kind in ("email", "ocr_email"):
                return is_safe_email(value)
            allowed = [*mapped_outputs, *whitelist]
            if kind == "phone":
                def normalize(item):
                    return re.sub(r"\D", "", item)
            elif kind in ("email", "ocr_email"):
                def normalize(item):
                    return re.sub(r"\s+", "", item).casefold()
            else:
                def normalize(item):
                    return re.sub(r"[^A-Z0-9]", "", item.upper())
            candidate = normalize(value)
            return bool(candidate and any(candidate == normalize(item) for item in allowed))

        hard_matches: List[Tuple[str, str]] = []
        hard_matches.extend((value, "email") for value in _find_sensitive_emails(
            text, profile.mappings.get("names", {}), whitelist))
        for match in OCR_EMAIL_PATTERN.finditer(text) if "@" in text else ():
            if re.search(r"\s", match.group("email")):
                hard_matches.append((match.group("email"), "ocr_email"))
        # "030 23125001 / 0171 3920002" aus zwei Ersatznummern liest PHONE_PATTERN als eine unbekannte Nummer.
        # Ersatznummern sind geprüfte Ausgaben; ohne Ziffer davor oder danach, damit keine echte Nummer mitverschwindet.
        phone_text = text
        fakes = (value for value in profile.mappings.get("phones", {}).values()
                 if value and re.sub(r"\s+", "", value).casefold() not in originals)
        for fake in sorted(fakes, key=len, reverse=True):
            phone_text = re.sub(rf"(?<![\d+]){re.escape(fake)}(?!\d)", lambda m: " " * len(m.group(0)), phone_text)
        for match in PHONE_PATTERN.finditer(phone_text):
            if len(re.findall(r"\d", match.group(0))) >= 7:
                hard_matches.append((match.group(0), "phone"))
        hard_matches.extend((value, "phone") for value in _labeled_phones(phone_text, min_digits=7))
        identifier_text = re.sub(
            r"\[[A-Z0-9_ -]{1,80}_ANON\]", " ", text, flags=re.IGNORECASE
        )
        for regex in (*ID_PATTERNS, OCR_IBAN_PATTERN):
            for match in regex.finditer(identifier_text):
                value = match.groupdict().get("value") or match.group(0)
                if re.search(r"\d", value):
                    hard_matches.append((value, "id"))
        hard_matches.extend((value, "id") for value in _extract_labeled_id_values(identifier_text)
                            if re.search(r"\d", value))

        return any(not is_safe_value(value, kind) for value, kind in hard_matches)

    def _anonymize_filename(self, filepath: Path, profile: AnonymProfile) -> Path:
        """
        Anonymisiert einen Dateinamen, falls er sensible Begriffe enthält.

        Returns:
            Neuer Pfad (umbenannt) oder urspruenglicher Pfad (unveraendert)
        """
        filename = filepath.stem
        suffix = filepath.suffix

        all_replacements = {}
        for category in profile.mappings.values():
            all_replacements.update(category)

        sorted_replacements = sorted(all_replacements.items(), key=lambda x: len(x[0]), reverse=True)

        # _replace_in_filename deckt auch Unterstrich-/Zusammenschreib-Varianten
        # des Namens ab ("Mail_Max_Mustermann.eml" statt "Mail Max Mustermann.eml")
        new_filename, _ = _replace_in_filename(filename, sorted_replacements)
        changed = new_filename != filename

        if changed:
            new_path = filepath.parent / f"{new_filename}{suffix}"
            if new_path.exists():
                # Path.rename ersetzt unter POSIX still; nie eine vorhandene Datei ueberschreiben
                raise FileExistsError(f"Anonymisierter Dateiname existiert bereits: {new_path.name}")
            filepath.rename(new_path)
            return new_path
        return filepath

    def _anonymize_pdf(self, path: Path, profile: AnonymProfile) -> Tuple[bool, int]:
        """Entfallen: die PDF-Schwärzung ließ Namen im Dokument stehen."""
        raise RuntimeError("PDF-Schwärzung gibt es nicht mehr. anonymize_file_with_output() "
                           "liefert den pseudonymisierten Text als <name>.pdf.txt.")

    def _convert_pdf_to_txt(self, path: Path, profile: AnonymProfile) -> Tuple[bool, int, Optional[Path]]:
        """PDF -> <name>.pdf.txt mit Tarnnamen, wie bei .doc und .msg.

        Geschwärzt stand im Prompt "Frau  berichtete", von "Tarn-/hofer" blieb "hofer" stehen, und Stempel,
        Anmerkungen und Dokumenteigenschaften behielten den Klartext.
        """
        text, count = _apply_replacements(
            self.extract_text_from_file_strict(str(path)), self._sorted_replacements(profile))
        return True, count, self._write_converted_txt(path, text)


# ═══════════════════════════════════════════════════════════════
# De-Anonymisierer
# ═══════════════════════════════════════════════════════════════

def reverse_pairs(mapping: Dict[str, str]) -> List[Tuple[str, str]]:
    pairs = []
    for original, tarn in mapping.items():
        pairs.append((tarn, original))
        match = re.search(r"\[[A-Z0-9_]+_ANON\]", tarn)
        if not match or match.group(0) == tarn:
            continue
        before, after = tarn[:match.start()], tarn[match.end():]
        if original.startswith(before) and original.endswith(after):
            pairs.append((match.group(0), original[len(before):len(original) - len(after)]))
        else:
            pairs += [(match.group(0), original), (tarn.replace(" Jahre [", " Jahren ["), original)]
    return pairs


def reverse_mapping(mapping: Dict[str, str]) -> Dict[str, str]:
    """Tarnwert -> Original. Teilen sich mehrere Originale einen Tarnwert, gewinnt das längste (vollständigste)."""
    result: Dict[str, str] = {}
    for tarn, original in reverse_pairs(mapping):
        if tarn not in result or len(original) > len(result[tarn]):
            result[tarn] = original
    return result


def _without_own_values(found: Dict[str, List[str]], profile: "AnonymProfile") -> Dict[str, List[str]]:
    """Funde verwerfen, von denen ohne die Ersatzwerte des Profils nur Anreden uebrig bleiben."""
    own = {value for category in profile.mappings.values() for value in category.values() if value}
    own |= {profile.tarnname, profile.fake_geburtsdatum}
    names = [profile.tarnname, *profile.mappings.get("names", {}).values()]
    own |= {part for name in names for part in name.split() if len(part) > 2 and not part.endswith(".")}
    patterns = [re.compile(r"(?<!\w)" + re.escape(value) + r"(?!\w)", re.IGNORECASE)
                for value in sorted(own, key=len, reverse=True) if value]

    def foreign(finding: str) -> bool:
        # auch ein Teilstueck eines Ersatzwerts (z. B. die Postleitzahl der Ersatzadresse) ist ein eigener Wert
        # ohne Satzzeichen am Ende: aus "Tarnort D" plus Satzpunkt liest die Erkennung sonst "Tarnort D."
        part = re.compile(r"(?<!\w)" + re.escape(finding.rstrip(" .,;:")) + r"(?!\w)", re.IGNORECASE)
        if any(part.search(value) for value in own):
            return False
        for pattern in patterns:
            finding = pattern.sub(" ", finding)
        return bool(re.search(r"\w", re.sub(r"(?i)\b(?:frau|herrn?|fr|hr|dr|prof|familie)\b", " ", finding)))

    return {key: [value for value in values if foreign(value)] for key, values in found.items()}


class DocumentDeanonymizer:
    """
    Stellt anonymisierte Dokumente wieder her.
    Ersetzt Tarnnamen durch echte Namen basierend auf dem Schluessel.
    """

    def deanonymize_file(
        self,
        filepath: str,
        profile: AnonymProfile,
        trusted_template_path: Optional[str] = None,
        *,
        root=None,
        restore_key: Optional[str] = None,
    ) -> Tuple[bool, int]:
        """
        De-anonymisiert eine einzelne Datei (umgekehrte Mappings). root wie beim Anonymisieren.

        Blattnamen, Textmarken und definierte Namen kommen aus profile.restore, gefunden über den Inhalt
        (restore_key, sonst der Dateiname, entscheidet nur mit). self.unrestored zählt, was nicht wiederfindbar oder
        mehrdeutig ist oder danach noch einen Ersatzwert trägt.
        """
        # Umgekehrte Mappings erstellen
        reverse_profile = AnonymProfile(
            client_id=profile.client_id,
            tarnname="",
            fake_geburtsdatum="",
            mappings={}
        )

        for category, mapping in profile.mappings.items():
            reverse_profile.mappings[category] = reverse_mapping(mapping)
            if category == "dates":  # Datumsvarianten mit gleicher Tarnform: Hauptform (erste) gewinnt
                reverse_profile.mappings[category] = {v: k for k, v in reversed(list(mapping.items()))}

        self.rejection_reason = ""
        self.unrestored = 0
        if _outside(filepath, root):
            self.rejection_reason = _OUTSIDE_ROOT
            return False, 0
        # Anonymizer mit umgekehrten Mappings nutzen
        anon = DocumentAnonymizer(require_ner=False, trusted_template_path=trusted_template_path)
        anon.keep_images = True
        self.unrestored = 0
        office = Path(filepath).suffix.lower() in (".docx", ".xlsx")
        lost: set = set()

        def restore(work, p):
            if office:
                present = {("sheets" if kind == "sheet" else "ids", value) for kind, value in _identifiers(Path(work))}
                found, missing = _restore_entry(profile, restore_key or Path(filepath).name, present)
                lost.update(new for _group, new in missing)
                renames = {group: {new: old for (g, new), old in found.items() if g == group}
                           for group in ("sheets", "ids")}
                if found:
                    _rename_identifiers(Path(work), renames)
            return anon._apply_profile_to_file_with_output(work, p, verify_anonymized_output=False)

        try:
            source = _validate_regular_input(Path(filepath))
        except (OSError, ValueError):
            self.rejection_reason = "Die Datei fehlt, ist eine Verknüpfung oder keine gewöhnliche Datei"
            return False, 0
        try:
            success, count, _output = anon._on_copy(source, reverse_profile, restore)
        except FileExistsError:
            raise
        except OSError:
            self.rejection_reason = _IO_FAILED
            return False, 0
        if not success:
            self.rejection_reason = "Die Datei konnte nicht zurückgesetzt werden"
            return False, 0
        if office:
            lost |= _still_replaced(source, profile)
        self.unrestored = len(lost)
        if self.unrestored:
            logger.warning("%d Blattnamen, Textmarken oder definierte Namen nicht wiederhergestellt; bitte prüfen.",
                           self.unrestored)
        return success, count

    def deanonymize_folder(
        self,
        folder: str,
        schluessel_path: str,
        password: str,
        output_folder: str,
        client_id: str = None,
        trusted_template_path: Optional[str] = None,
    ) -> AnonymResult:
        """
        De-anonymisiert alle Dokumente in einem Ordner.

        Args:
            folder: Anonymisierter Ordner (z.B. klienten/K_0042/)
            schluessel_path: Pfad zur .schluessel.enc Datei (oder None wenn client_id gegeben)
            password: Passwort für den Schlüssel
            output_folder: Zielordner (z.B. _ready_for_export/Max_Mustermann/)
            trusted_template_path: siehe DocumentAnonymizer/deanonymize_file
            client_id: Klienten-ID — wenn angegeben, wird der lokale Schlüssel genutzt
        """
        # Schlüssel laden
        if client_id and not schluessel_path:
            schluessel_path = str(get_key_path(client_id))
        profile = decrypt_key_file(schluessel_path, password)

        result = AnonymResult()
        src = _entry_path(folder, whole=True)
        dest = _entry_path(output_folder)
        _reject_symlink(src)
        if not src.is_dir():
            raise ValueError("Source folder must be an existing directory")
        source_root = src.resolve(strict=True)
        destination = dest.expanduser().resolve(strict=False)
        if _is_cloud_path(destination):
            raise ValueError("Restored plaintext must not be written to a cloud-synced path")
        if destination == source_root or _is_relative_to(destination, source_root):
            raise ValueError("Destination must be outside the source tree")
        _reject_symlink(dest, allow_missing_leaf=True)
        if dest.exists() and any(dest.iterdir()):
            raise ValueError("Destination must be absent or empty")

        # Dateien kopieren und de-anonymisieren
        deanon_suffixes = {".docx", ".xlsx", ".txt", ".md", ".eml"}
        copy_only_suffixes = {".pdf"}
        all_suffixes = deanon_suffixes | copy_only_suffixes

        files: List[Path] = []
        unhandled: List[str] = []  # kommen nicht in den Zielordner und werden deshalb genannt
        for root, directories, names in os.walk(source_root, followlinks=False):
            root_path = Path(root)
            for directory in list(directories):
                if _is_link_like(root_path / directory):
                    result.errors.append("link-like directory")
                    directories.remove(directory)
            for name in names:
                candidate = root_path / name
                if name.startswith("~$"):
                    continue
                elif _is_link_like(candidate):
                    result.errors.append("link-like file")
                elif candidate.suffix.lower() in all_suffixes and not name.startswith("."):
                    files.append(candidate)
                elif name.casefold() not in (".ds_store", "thumbs.db", "desktop.ini", ".profil.json"):  # letzteres legt der Lauf selbst an
                    unhandled.append(candidate.relative_to(source_root).as_posix())

        reverse_profile = AnonymProfile(
            client_id=profile.client_id,
            tarnname="",
            fake_geburtsdatum="",
            mappings={category: reverse_mapping(mapping)
                      for category, mapping in profile.mappings.items()},
        )

        with tempfile.TemporaryDirectory(prefix="deanonymizer_folder_") as staging_dir:
            staging = Path(staging_dir) / "publish"
            staging.mkdir()
            seen: set[Path] = set()
            for index, filepath in enumerate(files, start=1):
                result.processed_files += 1
                try:
                    current = filepath.relative_to(source_root)
                    key = unicodedata.normalize("NFC", current.as_posix())
                    old = profile.restore.get(key, {}).get("path")
                    if old and _stays_inside(staging, old):
                        rel = Path(old)
                    else:
                        rel = _anonymize_relative_path(current, reverse_profile)
                        if any("path" in entry for entry in profile.restore.values()):  # umbenannt oder neu
                            result.review_names[f"file-{index}"] = 1
                    if rel in seen:
                        raise ValueError("restored path collision")
                    seen.add(rel)
                    staged_file = staging / rel
                    staged_file.parent.mkdir(parents=True, exist_ok=True)
                    _copy_without_following(filepath, staged_file)

                    if filepath.suffix.lower() in copy_only_suffixes:
                        continue
                    success, count = self.deanonymize_file(
                        str(staged_file), profile, trusted_template_path=trusted_template_path, restore_key=key
                    )
                    if not success:
                        raise ValueError("de-anonymization failed")
                    result.anonymized_files += 1
                    result.replacements_total += count
                    if self.unrestored:
                        result.unrestored[f"file-{index}"] = self.unrestored
                except Exception:
                    name = filepath.relative_to(source_root).as_posix()  # Name im anonymisierten Ordner
                    result.errors.append(f"file-{index} ({name}): de-anonymization failed")

            if result.errors:
                result.anonymized_files = 0
                result.replacements_total = 0
                result.errors.append("No restored output was published because validation failed")
                return result
            _publish_tree_atomically(staging, dest)

        # Erst nach der Veröffentlichung: Ein fremdes Format hält die übrigen Dateien nicht zurück.
        for name in sorted(unhandled):
            result.skipped_files += 1
            result.errors.append(f"nicht übernommen (Format wird nicht zurückgesetzt): {name}")

        return result


# ═══════════════════════════════════════════════════════════════
# CLI Interface
# ═══════════════════════════════════════════════════════════════

def main(argv: Optional[List[str]] = None) -> int:
    """Sicherer CLI-Einstiegspunkt ohne Geheimnisse in Prozessargumenten."""
    import argparse
    import getpass

    try:
        from . import __version__ as cli_version
    except ImportError:
        cli_version = "0.3.1"

    parser = argparse.ArgumentParser(
        prog="anonymizer",
        description=f"Anonymizer-Modul v{cli_version}",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {cli_version}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("self-test", aliases=["test"], help="lokalen Selbsttest ausführen")

    anonymize_parser = subparsers.add_parser("anonymize", help="Ordner anonymisieren")
    anonymize_parser.add_argument("source")
    anonymize_parser.add_argument("output")
    anonymize_parser.add_argument(
        "--review-list", action="store_true",
        help="Stellen zum Nachsehen ausgeben (enthält Klarnamen, nur für den eigenen Bildschirm)",
    )
    anonymize_parser.add_argument(
        "--allow-reduced-ner", action="store_true",
        help="bewusst ohne vollständige NER-Abdeckung arbeiten",
    )
    anonymize_parser.add_argument(
        "--trusted-template", dest="trusted_template", default=None,
        help=(
            "Pfad zu einer vertrauenswürdigen DOCX/XLSX-Vorlage; deren "
            "word/media|xl/media-Einträge dürfen byte-identisch übernommen "
            "werden (sonst ANONYMIZER_TRUSTED_TEMPLATE-Env)"
        ),
    )

    words_parser = subparsers.add_parser(
        "not-a-name", help="Wörter der Prüfliste für alle Akten als \"kein Name\" merken (sortiert nur)")
    words_parser.add_argument("words", nargs="+")

    deanonymize_parser = subparsers.add_parser("deanonymize", help="Ordner lokal wiederherstellen")
    deanonymize_parser.add_argument("source")
    deanonymize_parser.add_argument("key")
    deanonymize_parser.add_argument("output")
    deanonymize_parser.add_argument(
        "--trusted-template", dest="trusted_template", default=None,
        help="siehe anonymize --trusted-template",
    )

    args = parser.parse_args(argv)
    # Umgeleitet schreibt Windows sonst cp1252 und bricht bei Namen mit "ł" ab
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(**({"errors": "backslashreplace"} if stream.isatty() else {"encoding": "utf-8"}))

    if args.command == "not-a-name":
        try:
            accepted = mark_not_a_name(args.words)
        except (OSError, ValueError) as error:
            print(f"Nicht gemerkt: {error}", file=sys.stderr)
            return 1
        print(f"Gemerkt: {len(accepted)} von {len(args.words)} (nur einzelne Wörter, keine Anreden oder Vornamen)")
        return 0 if len(accepted) == len(args.words) else 1

    if args.command in ("self-test", "test"):
        print("[TEST] Erstelle Testprofil...")
        anon = DocumentAnonymizer(require_ner=False)
        profile = anon.create_profile(
            real_name="Max Mustermann",
            geburtsdatum="15.03.2016",
            weitere_namen=["Dr. Meyer", "Frau Schmidt"],
            weitere_daten={"adresse": "Musterstr. 5, 00000 Musterstadt", "telefon": "030 23125005"}
        )
        print(f"  Client-ID: {profile.client_id}")
        print(f"  Tarnname : {profile.tarnname}")
        print(f"  Fake-Geb.: {profile.fake_geburtsdatum}")
        print("  Mappings:")
        for cat, mapping in profile.mappings.items():
            print(f"    {cat}:")
            for k, v in mapping.items():
                print(f"      {k} -> {v}")

        # Verschlüsselungstest
        if CRYPTO_AVAILABLE:
            import tempfile
            with tempfile.TemporaryDirectory() as td:
                test_path = Path(td) / "__test_schluessel.enc"
                encrypt_key_file(profile, str(test_path), "testpasswort123")
                print(f"\n  Schlüssel gespeichert: {test_path}")

                loaded = decrypt_key_file(str(test_path), "testpasswort123")
                print(f"  Entschlüsselt: {loaded.tarnname} (ID: {loaded.client_id})")
                assert loaded.tarnname == profile.tarnname
                assert loaded.mappings == profile.mappings
                print("  [OK] Verschlüsselungstest bestanden")
        else:
            print("\n  [WARN] cryptography nicht installiert, Verschlüsselungstest übersprungen")

        print("\n[OK] Test abgeschlossen")
        return 0

    if args.command == "anonymize":
        real_name = getpass.getpass("Echter Name (verborgene Eingabe): ")
        birth_date = getpass.getpass("Geburtsdatum TT.MM.JJJJ (verborgene Eingabe): ")
        password = getpass.getpass("Schlüsselpasswort (mindestens 12 Zeichen): ")
        anonymizer = DocumentAnonymizer(
            require_ner=not args.allow_reduced_ner,
            trusted_template_path=args.trusted_template,
        )
        scanned = anonymizer.scan_folder_for_sensitive_data(args.source)
        profile = anonymizer.create_profile(real_name, birth_date, scanned_data=scanned)
        result = anonymizer.anonymize_folder(
            args.source, profile, password, output_folder=args.output
        )
        print(
            f"Verarbeitet: {result.processed_files}; "
            f"veröffentlicht: {result.anonymized_files}; Fehler: {len(result.errors)}"
        )
        if result.review_names:
            print(f"Stellen zum Nachsehen: {sum(result.review_names.values())} "
                  f"in {len(result.review_names)} Dateien")
        if args.review_list:
            for name, entries in result.review_list.items():
                for entry in entries:
                    stage = "wahrscheinlich Name" if entry.likely else "vermutlich Wort"
                    print(f"  {stage} | {result.sources[name]} | {entry.location} | {entry.word} ({entry.count}x) | {entry.reason} "
                          f"| {entry.context}")
        return 0 if not result.errors else 1

    if args.command == "deanonymize":
        password = getpass.getpass("Schlüsselpasswort: ")
        result = DocumentDeanonymizer().deanonymize_folder(
            args.source, args.key, password, args.output,
            trusted_template_path=args.trusted_template,
        )
        print(
            f"Verarbeitet: {result.processed_files}; "
            f"wiederhergestellt: {result.anonymized_files}; Fehler: {len(result.errors)}"
        )
        if result.review_names:
            print(f"Dateinamen zum Prüfen (nicht in der Zuordnung): {len(result.review_names)}")
        if result.unrestored:
            print("Blattnamen, Textmarken oder definierte Namen nicht wiederhergestellt: "
                  + ", ".join(f"{name} ({number})" for name, number in result.unrestored.items()))


        published = result.skipped_files and len(result.errors) == result.skipped_files
        if result.errors:  # Namen nicht übernommener Dateien sind unverändert und können Klarnamen sein
            print("Die folgende Liste kann Klarnamen enthalten; bitte nicht weitergeben.")
        for error in result.errors:
            print(f"  {error}")
        return 0 if not result.errors else 3 if published else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
