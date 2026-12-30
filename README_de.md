<img src="assets/banner.png" width="100%" alt="Anonymizer Banner">

# anonymizer — Standalone-Modul für lokale Dokument-Pseudonymisierung

[English](README.md) | **Deutsch**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](pyproject.toml)
[![CI](https://github.com/open201miles/anonymizer/actions/workflows/ci.yml/badge.svg)](https://github.com/open201miles/anonymizer/actions/workflows/ci.yml)
[![Security: Fail--Closed](https://img.shields.io/badge/Security-Fail--Closed-red.svg)](RELEASE_GATE.md)
[![DSGVO: Art. 4(5)](https://img.shields.io/badge/DSGVO-Art._4%285%29_Pseudonymisierung-green.svg)](#rechtlicher-rahmen-und-verantwortung)
[![Code style: ruff](https://img.shields.io/badge/Code--Stil-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![LLM-Ready: llms.txt](https://img.shields.io/badge/LLM--Friendly-llms.txt-blueviolet.svg)](llms.txt)
[![Language: Deutsch](https://img.shields.io/badge/Language-Deutsch-de.svg)](README_de.md)
[![Ecosystem: ELLMOS / open-bricks](https://img.shields.io/badge/Ecosystem-ELLMOS%20%2F%20open--bricks-orange.svg)](https://github.com/ellmos-ai)

> [!NOTE]
> **KI-Agenten- & LLM-Integration:** `anonymizer` stellt eine maschinenlesbare Spezifikation [`llms.txt`](llms.txt) für autonome Agenten (Claude Code, Antigravity, Open-WebUI) bereit. Lokale Agenten können vertrauliche Klientendaten vor der Übergabe an externe Cloud-LLMs vollständig offline pseudonymisieren.

> [!IMPORTANT]
> **Datenschutz & Fail-Closed-Sicherheitsvertrag:** Das Modul verarbeitet sensible Dokumente ausschließlich lokal und offline ohne jeglichen Netzwerkverkehr. Werden nicht verifizierbare Mediendateien, Parserfehler oder Symlinks erkannt, stoppt die Publikation sofort vollständig (`Fail-Closed`), um unvollständige Datenabflüsse auszuschließen.

> [!TIP]
> **Ökosystem-Synergien:** Arbeitet nahtlos mit anderen `ellmos-ai`- und `open-bricks`-Bausteinen zusammen, z. B. [foerderplaner](https://github.com/ellmos-ai/foerderplaner) (Förderplanung mit pseudonymisierten Daten), [worksheet-generator](https://github.com/open201miles/worksheet-generator) (personenbezugfreie Arbeitsblätter) und [ellmos-homebase-mcp](https://github.com/open201miles/homebase-mcp).

---

## Schnellnavigation

- [Funktionsumfang](#funktionsumfang)
- [Schnellstart](#schnellstart)
- [Systemarchitektur](#systemarchitektur)
- [Arbeitsablauf-Sequenz](#arbeitsablauf-sequenz)
- [Sicherheitsvertrag](#sicherheitsvertrag)
- [Governance- & Laufzeit-Invarianten](#governance--und-laufzeit-invarianten)
- [Modellversions-Sensitivität](#modellversions-sensitivitaet)
- [Unterstützte Formate](#unterstuetzte-formate)
- [Rechtlicher Rahmen und Verantwortung](#rechtlicher-rahmen-und-verantwortung)
- [Ökosystem und Geschwister-Module](#oekosystem-und-geschwister-module)
- [Tests und Status](#tests-und-status)
- [Lizenz](#lizenz)

---

## Funktionsumfang

`anonymizer` 0.3.1 pseudonymisiert Dokumente (`.txt`, `.md`, `.docx`, `.xlsx`, `.pdf`) vollständig lokal ohne jegliche Cloud-Abhängigkeit.

| Feature | Beschreibung |
|---|---|
| **Lokale Sicherheit** | Authentifizierte Key-Verschlüsselung (Fernet + PBKDF2), Fail-Closed-Publikationsvertrag |
| **Multi-Format-Unterstützung** | DOCX (inkl. OOXML, Tabellen, Header/Footer), XLSX (Tabellenblätter, Kommentare), PDF, TXT, MD |
| **Namenerkennung** | spaCy-basierte NER (`de_core_news_lg`) mit POS-Filterung (`POS == PROPN`) & Anker-Validierung |
| **Oberflächen-Härtung** | Modellversionsunabhängige Abwehr von Kontraktionen („Beim", „Zum") und Verwaltungswort-Filter |
| **Template-Schutz** | Hash-verifizierte Referenztemplates für Logos & Briefköpfe ohne Pauschalfreigabe (`SHA-256`) |
| **Lizenz-Isolation** | MIT; keine Copyleft-Abhängigkeit |
| **Crawler- & Agent-Ready** | Maschinenlesbares `llms.txt` im Root für direkte Erkennung durch KI-Agenten |

---

## Schnellstart

### Installation

Virtuelle Umgebungen und Schlüssel gehören außerhalb von Cloud-Sync-Ordnern:

```powershell
py -m venv C:\_Local_Anon\venv
C:\_Local_Anon\venv\Scripts\python -m pip install -e "C:\Pfad\zu\anonymizer[all]"
```

`cryptography` und `defusedxml` sind Kernabhängigkeiten. Format-Extras können gezielt als `docx`, `pdf`, `excel` oder gemeinsam als `all` installiert werden — alle vier bleiben vollständig AGPL-frei.

```powershell
python -m pip install -e ".[all]"

# spaCy Sprachmodelle laden
python -m spacy download de_core_news_lg
```

### CLI-Befehlszeile

Passwörter, Name und Geburtsdatum werden verborgen abgefragt und erscheinen nicht in den Prozessargumenten:

```powershell
# 1. Selbsttest ausführen
anonymizer self-test

# 2. Eingangsordner pseudonymisieren
anonymizer anonymize C:\Eingang\Fallakte C:\Ausgang\K_ABC123

# 3. Bei Bedarf de-pseudonymisieren
anonymizer deanonymize C:\Ausgang\K_ABC123 C:\_Local_Anon\keys\K_ABC123.schluessel.enc C:\_Local_Anon\Wiederhergestellt

# 4. Mit verifiziertem Template für Briefkopf-Logos
anonymizer anonymize --trusted-template C:\Vorlagen\bericht.docx C:\Eingang\Fallakte C:\Ausgang\K_ABC123
```

### Python-API

Das empfohlene Nutzungsmuster scannt zuerst, erstellt ein Profil und veröffentlicht anschließend atomar:

```python
import os
from anonymizer_modul import DocumentAnonymizer

# Schlüsselverzeichnis sicher lokal setzen
os.environ["ANONYMIZER_KEYS_DIR"] = r"C:\_Local_Anon\keys"

anonymizer = DocumentAnonymizer()
scanned = anonymizer.scan_folder_for_sensitive_data(r"C:\Eingang\Fallakte")

profile = anonymizer.create_profile(
    real_name="Max Mustermann",  # Synthetisches Beispiel
    geburtsdatum="15.03.2016",
    scanned_data=scanned,
)

result = anonymizer.anonymize_folder(
    folder=r"C:\Eingang\Fallakte",
    profile=profile,
    password=os.environ["ANONYMIZER_PASSPHRASE"],
    output_folder=r"C:\Ausgang\K_ABC123",
)

if result.errors:
    raise RuntimeError(f"Anonymisierung fehlgeschlagen: {result.errors}")

print(f"Erfolgreich pseudonymisiert: {len(result.processed_files)} Dateien.")
```

---

## Systemarchitektur

```mermaid
flowchart TD
    subgraph Input ["📄 Dokumenten-Eingabe (Offline / Lokal)"]
        DOCX["DOCX (OOXML, Absätze, Kopf-/Fußzeilen)"]
        XLSX["XLSX (Tabellen, Kommentare)"]
        PDF["PDF (Text & Metadaten)"]
        TXT["TXT / MD (Fließtext)"]
    end

    subgraph Core ["🛡️ Anonymizer Engine"]
        NER["spaCy NER (de_core_news_lg)<br/>+ POS (PROPN) Filterung"]
        Anchor["Anker-Validierung<br/>(Lexikon & Titel-/Anredeanker)"]
        Harden["Oberflächen-Härtung<br/>(Kontraktionen & Denylist)"]
        FailClosed{"Fail-Closed-Vertragsprüfung<br/>(Parserfehler / ungeprüfte Medien?)"}
    end

    subgraph Security ["🔒 Kryptographie & Dateisystem"]
        Fernet["Fernet Authentifizierte Verschlüsselung"]
        PBKDF["PBKDF2-HMAC-SHA256 Schlüsselableitung"]
        Atomic["Atomare Bereitstellung im Zielordner"]
    end

    Input --> NER
    NER --> Anchor --> Harden --> FailClosed
    FailClosed -- "Fehler / Unbekanntes Medium" --> STOP["⛔ Publikation gestoppt / Fail-Closed"]
    FailClosed -- "Freigabe" --> Fernet
    Fernet --> PBKDF --> Atomic
    Atomic --> Output["✅ Pseudonymisierter Ausgabeordner"]

    style STOP fill:#ffcccc,stroke:#ff0000
    style Output fill:#ccffcc,stroke:#00aa00
```

---

## Arbeitsablauf-Sequenz

Das folgende Sequenzdiagramm veranschaulicht den zweistufigen Ablauf aus Analyse, Sicherheits-Gates und verschlüsselter Veröffentlichung:

```mermaid
sequenceDiagram
    autonumber
    actor Caller as "Aufrufer / KI-Agent"
    participant Anon as "DocumentAnonymizer"
    participant Scan as "SensitiveDataScanner"
    participant NER as "spaCy-NER-Engine (de_core_news_lg)"
    participant Guard as "POS- & Anker-Wächter"
    participant Gate as "Fail-Closed-Sicherheitsgate"
    participant Crypto as "Fernet- & PBKDF2-Krypto"
    participant FS as "Atomares Dateisystem"

    Caller->>Anon: "scan_folder_for_sensitive_data(input_dir)"
    Anon->>Scan: "Textextraktion (DOCX, XLSX, PDF, TXT)"
    Scan->>NER: "PER-Spans ermitteln (POS == PROPN)"
    NER-->>Scan: "Rohe Kandidatenspans"
    Scan->>Guard: "Anker prüfen (Lexikon / Titel & Anrede)"
    Guard-->>Scan: "Verifizierte sensible Entitäten"
    Scan-->>Anon: "ScannedData-Ergebnis"
    Anon-->>Caller: "Scan-Ergebnisse zurückgeben"

    Caller->>Anon: "anonymize_folder(input_dir, profile, password, output_dir)"
    Anon->>Gate: "Dateiaudit (Nicht verifizierte Medien, Symlinks, Fehler)"
    alt "Validierungsfehler (Ungeprüfte Medien oder Parserfehler)"
        Gate-->>Anon: "Ablehnen & Stoppen"
        Anon-->>Caller: "Stopp mit Fehlermeldung (Fail-Closed-Vertrag)"
    else "Validierung bestanden"
        Gate-->>Anon: "Freigabe"
        Anon->>Crypto: "Schlüssel ableiten (PBKDF2-HMAC-SHA256)"
        Crypto->>Crypto: "Pseudonym-Zuordnung verschlüsseln (Fernet)"
        Anon->>FS: "Pseudonymisierte Dateien in Staging schreiben"
        FS->>FS: "Atomares Umbenennen Staging -> output_dir"
        Anon-->>Caller: "AnonymizationResult (Erfolg, 0 Fehler)"
    end
```

---

## Sicherheitsvertrag

- `anonymize_folder()` veröffentlicht entweder einen vollständig geprüften Zielbaum oder gar keinen (`All-or-Nothing`). Nicht unterstützte Dateien, Parserfehler, symbolische Links, Namenskollisionen und Restdaten stoppen die Veröffentlichung.
- Relative Ordner- und Dateinamen werden pseudonymisiert. `anonymize_file_with_output` benennt eine solche Datei um und liefert den neuen Pfad; `anonymize_file` lehnt sie ab, da ihr Rückgabewert keinen Pfad trägt. In Dateinamen gelten `_`, `-`, `.`, Ziffern und der Wechsel von klein zu groß als Wortgrenze, Groß-/Kleinschreibung ist egal, Umlaute zählen auch als ae/oe/ue/ss. Eingetragene Namen ab fünf Buchstaben werden auch mitten im Wort ersetzt (`aktekranewitter`); kürzere werden dort nur zum Prüfen gezählt. Nicht eingetragene Namen werden in Dateinamen nicht gesucht. `anonymize_file` ersetzt die übergebene Datei an Ort und Stelle, bei PDF, .doc und .msg entsteht eine Textdatei und die Eingabe entfällt; deshalb immer eine Kopie übergeben. Adressen an `amt.`-, `jugendamt.`- und `firma.`-Domains werden ersetzt, wenn vor dem `@` ein eingetragener Name oder ein Teil davon steht.
- Der Ordner-Rücktausch nimmt die Dateinamen aus der Zuordnung im verschlüsselten Schlüssel. Bei umbenannten oder neu dazugekommenen Dateien und bei älteren Schlüsseln werden die Namen nur aus den Ersatznamen zurückgebildet. Dasselbe gilt für Blattnamen, Textmarken und definierte Namen; was davon nicht mehr zu finden ist, wird gemeldet. Nach dem Anonymisieren einzelner Dateien muss die Anwendung den Schlüssel neu speichern (`profile.key_unsaved`), sonst fehlt ihm diese Zuordnung; der Rücktausch meldet das. Ein Schlüssel dieser Fassung gehört nicht in eine ältere: Sie liest die Zuordnung nicht und meldet das nicht.
- `anonymizer deanonymize` endet mit 0, wenn alles fertig ist, mit 3, wenn veröffentlicht, aber etwas nicht übernommen wurde, und mit 1, wenn nichts veröffentlicht wurde. Die Liste der nicht übernommenen Dateien kann Klarnamen enthalten.
- Was noch jemand ansehen muss, steht in `AnonymResult.review_list` (Wort, Zusammenhang, Fundstelle, Grund, Anzahl); `anonymize --review-list` gibt es aus. Die Liste enthält Klarnamen: nur lokal anzeigen, nicht neben dem Ergebnis speichern und nicht protokollieren.
- Die Liste ist gestuft (`likely`): „wahrscheinlich Name“ zuerst, „vermutlich Wort“ danach. „Ist kein Name“ merkt `mark_not_a_name(words, profile)` für eine Akte (Schlüssel neu speichern) oder ohne `profile` bzw. `anonymizer not-a-name Wort` für alle. Gemerktes sortiert nur: Der Eintrag rückt in die zweite Stufe, ersetzt wird wie vorher, nichts fällt von der Liste. Eine Anrede, ein Vorname oder ein ersetzter Name daneben geht vor.
- Grenze: Eine nicht eingetragene Person, deren Nachname wie ein gewöhnliches Wort aussieht, kann ganz stehen bleiben, ohne auf der Liste zu stehen (erfundenes Beispiel: „Amara Gruppe“). Bekannte Personen deshalb immer eintragen.
- Schlüsseldateien werden mit Fernet authentifiziert verschlüsselt; der Schlüssel wird per PBKDF2-HMAC-SHA256 (480.000 Iterationen) aus einem Passwort abgeleitet. Die Ablage und ENV-Overrides in bekannten Cloud-Sync-Pfaden werden aktiv abgelehnt.
- De-anonymisierte Klartextordner dürfen nicht in bekannte Cloud-Sync-Pfade geschrieben werden.
- Die automatische Personennamenerkennung arbeitet standardmäßig fail-closed: Fehlen spaCy oder die konfigurierten Modelle, bricht der Scan ab. Ein reduzierter Modus muss explizit mit `require_ner=False` gewählt werden.
- Die Namenserkennung verbindet spaCy-NER, Anreden und eine Vornamenliste. Standardmäßig (`confirm_names=True`) werden nur Namen ersetzt, die das deutsche Modell, die Liste oder eine Anrede bestätigt.
- **Prüfliste:** Erkannte, aber verworfene Namen stehen in `ner_review_only`. Sie werden nicht ersetzt und gehören von Hand geprüft. Ein Eintrag dort gilt nicht als Rest. `anonymize_file` und `anonymize_folder` nennen nur die Anzahl; wer die Namen sehen will, ruft vorher `scan_*` auf. Die Liste nennt außerdem Zeilen, Zellen und Spalten aus ein bis drei großgeschriebenen Wörtern neben einem Namen. Sie findet nicht jeden Namen: Wer allein in einer Liste steht, ohne Namen oder bekannten Vornamen daneben, bleibt unbemerkt, ebenso ein gewöhnliches Wort als Nachname hinter einem Vornamen, den das Werkzeug nicht kennt.
- Bilder in DOCX/XLSX (PNG, JPEG, GIF, BMP, SVG, EMF, WMF, TIFF, z. B. Logo oder Briefkopf) werden durch eine leere Fläche ersetzt und ihre Beschreibungen geleert, denn einen Namen auf einem Bild liest niemand; die Anzahl wird gemeldet. Ein vertrauenswürdiges Referenztemplate (`trusted_template_path`) behält Bilder, deren SHA-256-Hash byte-identisch aus dem Template stammt. Eingebettete Dateien, ActiveX, Makros und andere Medienformate (HD-Foto, Video, Ton) lassen die Datei scheitern, `rejection_reason` nennt den Grund.
- PDFs werden als Text ausgegeben; das Original-Layout lässt sich daraus nicht wiederherstellen.

---

## Governance- & Laufzeit-Invarianten

| Invariante | Name | Beschreibung & Sicherheitsgarantie |
|---|---|---|
| `INV-LOCAL-01` | Zero Network Egress | Das Modul führt keinerlei ausgehende Netzwerkverbindungen oder Cloud-Telemetrie durch; alle Scans und Transformationen sind 100% lokal. |
| `INV-LOCAL-02` | Fail-Closed Contract | Bei jedem unerwarteten Dateityp, Parserfehler oder Symlink bricht der Veröffentlichungsprozess vor dem Schreiben ab. |
| `INV-LOCAL-03` | Authenticated Encryption | Schlüsseldateien werden per Fernet mit PBKDF2-HMAC-SHA256 verschlüsselt; Ablage in Cloud-Sync-Verzeichnissen wird strikt verhindert. |
| `INV-LOCAL-04` | Name Confirmation | Ersetzte Namen sind durch das deutsche Modell, die Vornamenliste oder eine Anrede bestätigt (`confirm_names=True`). |
| `INV-LOCAL-05` | Review List | Erkannte, aber verworfene Namen stehen in `ner_review_only`. |
| `INV-LOCAL-06` | No Unread Content | Mail-Anhänge, PDF-Anhänge und ungelesene Teile von Office-Dateien werden abgelehnt. |
| `INV-LOCAL-07` | Trusted Template SHA-256 | Ein Bild in einem Office-Dokument bleibt nur bei exakter SHA-256-Byte-Übereinstimmung mit einem Referenztemplate stehen, sonst wird es geleert. |
| `INV-LOCAL-08` | AGPL Licensing Boundary | PyMuPDF ist weder im Code noch in den Abhängigkeiten. |
| `INV-LOCAL-09` | DSGVO Art. 4(5) Parität | Technische Umsetzung als Pseudonymisierung mit Re-Identifizierungsoption für Berechtigte, nicht als irreversible Zerstörung. |
| `INV-LOCAL-10` | Atomic Directory Publish | Zielverzeichnisse werden in einer isolierten Staging-Zone erzeugt und per atomarem Filesystem-Rename bereitgestellt. |

---

## Bekannte Grenzen

Diese Fälle bleiben in der Ausgabe stehen; bitte von Hand danach suchen:

1. Eine gesperrt geschriebene Webadresse (Leerzeichen zwischen den Buchstaben).
2. Das Hochzeitsdatum eines Angehörigen in manchem Satzbau.
3. Der Karyotyp `47,XXY`.
4. Manche Krankheit in einer Zeile zur Familienanamnese.
5. "Vorname von Nachname" in einer Kontaktzeile.

Weitere Grenzen:

- `.eml` und `.msg` mit Anhang oder angehängter Mail werden abgelehnt. Anhänge werden noch nicht verarbeitet.
- Der übergebene Pfad wird einmal aufgelöst (auf macOS sind `/tmp`, `/var` und `~/OneDrive` Verknüpfungen). Ohne `root` wird eine Datei hinter einem verknüpften Ordner dort bearbeitet, wo sie wirklich liegt; mit `root=<Aktenordner>` wird alles abgelehnt, was außerhalb davon landet. Eine Datei oder ein Ziel, das selbst eine Verknüpfung ist, wird abgelehnt.
- Warum eine Datei abgelehnt wurde, steht als Kategorie ohne Namen in `rejection_reason` und im Ordnerlauf in `AnonymResult.errors`. Steht ein einzelner Namensteil auch als gewöhnliches Wort klein im Text ("Sie ist reich"), kann die Datei scheitern; das ist Absicht, weil Adressen, Links und formlose Mails Namen ebenfalls klein schreiben.
- `.eml`: Eingebettete Bilder (inline oder per `cid` eingebunden, z. B. ein Logo in der Signatur) werden samt Verweis entfernt, ebenso `data:`-Bilder in HTML und CSS; aus dem Textteil verschwinden nur Klammern mit Dateiname, `cid` oder alt-Text eines entfernten Bildes, der übrige Fließtext bleibt unverändert. Die Anzahl steht im Protokoll und in `AnonymResult.removed_images`. Auch ein Bild mit Inhalt (ein inline eingefügtes, abfotografiertes Schreiben) wird entfernt. Bei `.msg` lassen sich eingebettete Bilder nicht sicher von Anhängen unterscheiden, deshalb wird weiter abgelehnt.
- Weitere Personen (`weitere_namen`, Eltern): Vor- und Nachname werden auch allein ersetzt. Ein Bestandteil, der zugleich ein gewöhnliches Wort ist (feste Liste, z. B. Sommer, Klein, Mai), wird allein nach einer Anrede, einem Titel oder einem bekannten Vornamen ersetzt, mitten im Satz auch ohne diese, sofern kein Artikel davorsteht; sonst bleibt er stehen und zählt als unsicher. Bestandteile mit höchstens zwei Buchstaben gelten ebenso.
- Einträge aus `weitere_namen`, die zu einem eingestellten Amtstitel passen (Liste `titles`), werden absichtlich nicht ersetzt; ihre Anzahl steht im Protokoll und in `profile.skipped_officials`. Ein Wort, das in der Liste fehlt, wird überall ersetzt.
- `own_profile` übergeht die Ersatzwerte des Profils. Ein echter Name, der nur aus diesen Ersatzwörtern besteht, gilt deshalb als sauber.
- `allow_unverified_media=True` ist eine ausdrückliche Ausnahme: Bilder, eingebettete Objekte und Makros in Office-Dateien werden dann ungelesen veröffentlicht.

---

## Modellversions-Sensitivität

Die Qualität der automatischen Personennamenerkennung hängt vom installierten spaCy-Modell ab — getestet und empfohlen ist `de_core_news_lg` **3.8.0** (spaCy **3.8.14**). Andere Modellversionen können andere Namen finden.

`en_core_web_lg` nur installieren, wenn tatsächlich englischsprachige Dokumente verarbeitet werden; auf deutschem Fließtext meldet es Wörter als Personen.


---

## Unterstützte Formate

| Format | Verhalten |
|---|---|
| `.txt`, `.md` | Wortgrenzensichere Ersetzung von Namen, Adressen und Entitäten |
| `.docx` | Absätze, Tabellen und paketweite OOXML-Texte/-Attribute einschließlich Kopf-/Fußzeilen, Kommentaren und Metadaten |
| `.xlsx` | Zelleninhalte, Datumswerte und OOXML-Attribute inklusive Kommentare, Blatt- und Dokumentmetadaten |
| `.pdf` | Text wird gelesen und als `<name>.pdf.txt` ausgegeben; PDFs mit Anhang werden abgelehnt |
| `.eml` | Kopfzeilen und Textteile; eingebettete Bilder werden entfernt; Mails mit Anhang werden abgelehnt |
| `.msg` | Ausgabe als `.txt` (braucht `extract-msg`); Mails mit Anhang werden abgelehnt |
| `.doc` | Begrenzte externe Textextraktion; sichere Ausgabe als `.txt` |

### PDF: Ausgabe als Text

PDFs werden mit [`pypdf`](https://pypi.org/project/pypdf/) gelesen und als pseudonymisierte Textdatei `<name>.pdf.txt` ausgegeben. Die frühere Schwärzung im PDF ist entfallen, weil sie Namen stehen lassen konnte. PyMuPDF (AGPL) ist keine Abhängigkeit; `tests/test_no_agpl.py` hält das fest.

## Rechtlicher Rahmen und Verantwortung

`anonymizer` **pseudonymisiert** Dokumente — es anonymisiert im datenschutzrechtlichen Sinn nicht. Nach Art. 4 Nr. 5 DSGVO ersetzt Pseudonymisierung identifizierende Merkmale durch ein Pseudonym, ohne den Personenbezug technisch endgültig aufzuheben: Die verschlüsselte Zuordnungstabelle macht eine Re-Identifizierung durch den Verwender bewusst möglich (`DocumentDeanonymizer`). Die verarbeiteten Dokumente bleiben daher personenbezogene Daten im Sinne der DSGVO, und die Verantwortung für Rechtsgrundlage, Zweckbindung, Speicherbegrenzung und technisch-organisatorische Maßnahmen (Art. 5, 6, 24, 32 DSGVO) verbleibt vollständig beim Verwender.

> [!NOTE]
> **Haftungsausschluss (§ 521 BGB):** Die Bereitstellung dieser Open-Source-Software erfolgt unentgeltlich. Die Haftung der Urheber und Mitwirkenden ist gemäß § 521 BGB auf Vorsatz und grobe Fahrlässigkeit beschränkt. Die Software wird „wie besehen“ ohne ausdrückliche oder stillschweigende Gewährleistung für Eignung, Vollständigkeit oder Fehlerfreiheit zur Verfügung gestellt.

Für **Berufsgeheimnisträger** (§ 203 StGB, z. B. Ärzt:innen, Psychotherapeut:innen, Rechtsanwält:innen, Sozialarbeiter:innen) gilt: Der Einsatz entbindet nicht von den berufsrechtlichen Schweigepflichten. Die Weitergabe an Dritte bleibt eigenverantwortlich zu prüfen. Das Modul gibt **keine Garantie**, dass sämtliche personenbezogenen Daten lückenlos erkannt werden (NER ist modellbasiert und fehleranfällig). Vor jeder Weitergabe ist eine manuelle Endkontrolle durch den Verwender erforderlich.

---

## Ökosystem und Geschwister-Module

`anonymizer` ist ein zentraler Sicherheitsbaustein des lokalen Open-Source-Ökosystems:

| Modul / Repository | Rolle & Schnittstelle |
|---|---|
| [foerderplaner](https://github.com/ellmos-ai/foerderplaner) | Erstellung von pädagogischen Förderberichten mit pseudonymisierten Klientendaten |
| [worksheet-generator](https://github.com/open201miles/worksheet-generator) | Generierung von Unterrichtsmaterialien ohne Klientenbezug |
| [report-forge](https://github.com/open201miles/report-forge) | Automatisierte Berichtsgenerierung auf Basis bereinigter Aktenbestände |
| [usmc](https://github.com/open201miles/usmc) / [memoryhooker](https://github.com/open201miles/memoryhooker) | Lokales Agentengedächtnis ohne Speicherung sensibler Klarnamen |
| [ellmos-homebase-mcp](https://github.com/open201miles/homebase-mcp) | MCP-Gateway für sichere Werkzeugausführung in Agenten-Setups |
| [open-bricks](https://github.com/open-bricks) | Dachorganisation und Standardisierung für alle modularen Desktop- & CLI-Tools |

---

## Tests und Status

```powershell
# Syntaxprüfung
python -m py_compile anonymizer_modul\core.py

# Vollständige Testsuite ausführen (96 Vertragstests & Modultests bestanden)
python -m pytest -v

# AGPL-Schutzgrenzen-Test
python -m pytest tests\test_no_agpl.py

# CLI-Selbsttest
python -m anonymizer_modul.core self-test
```

Prüfstände und Sicherheitsdokumentation:
- `RELEASE_GATE.md`: Release- und Verifikations-Gate
- `SECURITY.md`: Sicherheitsmodell und Meldewege
- `SECURITY_REVIEW_2026-07-16.md`: Detaillierte Datenschutzanalyse
- `THIRD_PARTY_LICENSES.md`: Vollständige SBOM und Lizenzdokumentation

---

## Lizenz

Dieses Projekt ist unter der **MIT-Lizenz** lizenziert — siehe [LICENSE](LICENSE) für Details. Drittanbieter-Lizenzen und Governance-Grenzen sind in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) dokumentiert.

Ursprung: Extrahiert aus BACH `hub/_services/document/anonymizer_service.py` v1.2.0 und als eigenständiges, modulares Werkzeug neutralisiert.
