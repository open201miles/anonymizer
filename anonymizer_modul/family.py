"""Profil aus den bekannten Angaben eines Falls: betreute Person, Bezugspersonen, Anschrift, eigene Begriffe."""
import re
import secrets
from datetime import datetime
from typing import Dict, Iterable, List, Tuple

from .core import (
    DEUTSCHE_VORNAMEN_M, DEUTSCHE_VORNAMEN_W, AnonymProfile, _date_variant_pairs, _detect_gender,
    _generate_fake_address, _generate_fake_date_same_age, _generate_relative_tarnname, _generate_tarnname,
    _is_fully_whitelisted, map_extra_name_words, normalize_date, split_full_name, surname_forms,
)

_MANUAL_TITLES = ("Frau", "Herr", "Dr.", "Prof.", "Frau Dr.", "Herr Dr.", "Frau Prof.", "Herr Prof.")
_STREET_TYPES = ("straße", "strasse", "str.", "str", "weg", "gasse", "platz", "allee", "ring", "pfad")


def _street_name_pairs(street: str) -> List[Tuple[str, str]]:
    """(echter, Tarn-)Strassenname ohne Hausnummer: "Lindenweg 12a" -> Lindenweg, Lindenstr.,
    Lindenstraße, ... Je Strassentyp ein eigener Tarnname ("Tarnweg", "Tarnstr."), damit die
    Rueckuebersetzung eindeutig bleibt. Ohne erkennbaren Typ ("Am Bach") nur der Name selbst."""
    name = re.sub(r"(?i)\s*(?:nr\.?\s*)?\d+\s*[a-z]?\s*$", "", street or "").strip()
    match = re.fullmatch(r"(?P<stem>.{3,}?)(?P<type>(?i:" + "|".join(map(re.escape, _STREET_TYPES)) + "))", name)
    if not match:
        return [(name, "Tarnweg")] if len(name) >= 4 else []
    case = str.capitalize if match["type"][0].isupper() else str
    return [(match["stem"] + case(t), "Tarn" + t) for t in _STREET_TYPES]


def _expand_manual_terms(terms, whitelist):
    """Manuelle Begriffsliste -> [(Schreibweise, Platzhalter)], laengste zuerst gleichrangig.

    - jeder Begriff und jede Variante bekommt einen eigenen Platzhalter BEGRIFF_nn (ohne Klammern: die Rueckuebersetzung arbeitet mit Wortgrenzen)
    - Namen (1-3 grossgeschriebene Woerter ohne Ziffern) zusaetzlich mit Anrede (Frau/Herr/Dr./Prof.)
    - zweiteilige Namen mit bekanntem Vornamen zusaetzlich einzeln (Vor- und Nachname)
    - jeweils auch GROSSgeschrieben (Ueberschriften)
    """
    out, seen = [], set()

    def add(form):
        form = form.strip()
        if not form or form in seen or form in whitelist:
            return
        seen.add(form)
        out.append((form, f"BEGRIFF_{len(out) + 1:02d}"))
        up = form.upper()
        if up != form and up not in seen and up not in whitelist:
            seen.add(up)
            out.append((up, out[-1][1]))  # gleicher Platzhalter wie die Normalform

    for term in terms or []:
        term = (term or "").strip()
        if not term:
            continue
        add(term)
        words = term.split()
        is_name = (
            1 <= len(words) <= 3
            and not any(ch.isdigit() for ch in term)
            and all(w[:1].isupper() for w in words)
        )
        if not is_name:
            continue
        for title in _MANUAL_TITLES:
            add(f"{title} {term}")
        if len(words) == 2 and (
            words[0].lower() in DEUTSCHE_VORNAMEN_M or words[0].lower() in DEUTSCHE_VORNAMEN_W
        ):
            for w in words:
                add(w)
                for title in ("Frau", "Herr", "Dr."):
                    add(f"{title} {w}")
    return out


def create_family_profile(client_name: str, geburtsdatum: str = "", *, parent_names: Iterable[str] = (),
                          client_address: str = "", additional_terms: Iterable[str] = (), vorname: str = "",
                          nachname: str = "", whitelist: Iterable[str] = ()) -> AnonymProfile:
    """
    Profil für eine betreute Person samt Familie, ohne Akten zu lesen.

    Funde aus den Dokumenten ergänzt anonymize_folder() selbst.

    Args:
        client_name: echter Name, auch "Nachname, Vorname"
        geburtsdatum: in jeder üblichen Schreibweise
        parent_names: Eltern oder andere Bezugspersonen
        client_address: "Straße Nr, PLZ Ort"
        additional_terms: eigene Begriffe, gewinnen vor den übrigen Zuordnungen
        vorname, nachname: nur nötig, wenn sich mehrteilige Namen nicht von selbst trennen lassen
        whitelist: bleibt unverändert stehen
    """
    client_name = client_name.strip()
    if not client_name:
        raise ValueError("client_name is required")
    wl, parent_names, additional_terms = set(whitelist), list(parent_names), list(additional_terms)
    words = client_name.split()
    excluded = [client_name, vorname, nachname, *parent_names, *additional_terms]
    tarnname = _generate_tarnname(gender=_detect_gender(words[0]), original_vorname=words[0],
                                  excluded_name_parts=excluded)
    geburtsdatum = normalize_date(geburtsdatum) if geburtsdatum else ""
    fake_date = _generate_fake_date_same_age(geburtsdatum)[0] if geburtsdatum else ""
    mappings: Dict[str, Dict[str, str]] = {key: {} for key in (
        "names", "dates", "addresses", "phones", "ids", "emails", "misc", "sensitive")}
    names = mappings["names"]

    def put(category: str, real: str, fake: str) -> None:
        mappings[category].setdefault(real, fake)
        mappings[category].setdefault(real.upper(), fake.upper())

    put("names", client_name, tarnname)
    extra: List[str] = []
    if not (vorname and nachname) and ", " in client_name:
        nachname, vorname = (part.strip() for part in client_name.split(", ", 1))
    if not (vorname and nachname) and len(words) >= 2:
        given, surname = split_full_name(client_name)
        vorname, nachname = given[0], " ".join(surname)
        extra.extend(given[1:])
    tarn = tarnname.split()
    if vorname and nachname:
        extra.extend(nachname.split()[:-1])
        for real, fake, parts in ((vorname, tarn[0], vorname.split()),
                                  (nachname, tarn[-1], surname_forms(nachname.split()))):
            for word in (real, *parts):
                put("names", word, fake)

    if geburtsdatum:
        mappings["dates"][geburtsdatum] = fake_date
        for real, fake in _date_variant_pairs(geburtsdatum, fake_date):
            mappings["dates"].setdefault(real, fake)

    for parent in parent_names:
        parent = parent.strip()
        if not parent or parent in wl:
            continue
        first = parent.split()[0]
        fake_parent = _generate_relative_tarnname(parent, names, gender=_detect_gender(first),
                                                  original_vorname=first, excluded_name_parts=excluded)
        put("names", parent, fake_parent)
        fake_parts = fake_parent.split()
        if len(parent.split()) >= 2 and len(fake_parts) >= 2:
            given, surname = split_full_name(parent)
            extra.extend([*given[1:], *surname[:-1]])
            put("names", given[0], fake_parts[0])
            for word in surname_forms(surname):
                put("names", word, fake_parts[-1])
    map_extra_name_words(names, extra, excluded)

    if client_address and client_address not in wl:
        fake_address = _generate_fake_address()
        mappings["addresses"][client_address] = fake_address
        # Teile einzeln, sonst bleibt "... 18 in <Ort>" im Fließtext stehen.
        pattern = r"^\s*(?P<street>[^,]+?\s\d+\w?)\s*,\s*(?P<plz>\d{5})\s+(?P<city>.+?)\s*$"
        parts, fake_parts = re.match(pattern, client_address), re.match(pattern, fake_address)
        if parts and fake_parts:
            for key in ("street", "plz", "city"):
                put("addresses", parts[key], fake_parts[key])
        for real, fake in _street_name_pairs(parts["street"] if parts else client_address.split(",")[0]):
            put("addresses", real, fake)

    for form, placeholder in _expand_manual_terms(additional_terms, wl):
        mappings["misc"][form] = placeholder

    identity = {key for category in ("names", "dates", "addresses", "misc") for key in mappings[category]}
    return AnonymProfile(
        client_id=f"K_{secrets.token_hex(3).upper()}", tarnname=tarnname, fake_geburtsdatum=fake_date,
        mappings=mappings, created=datetime.now().isoformat(), whitelist=sorted(wl),
        identity_terms=sorted(t for t in identity if t.strip() and not _is_fully_whitelisted(t, wl)),
    )
