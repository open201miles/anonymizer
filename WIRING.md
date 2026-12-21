# WIRING — tatsächliche foerderplaner-Anbindung

Stand: 2026-07-16

## Nachgewiesener Verbraucher

Der aktuelle Checkout enthält genau eine direkte Integration:

```text
anonymizer/anonymizer_modul/core.py
        │
        ▼ Reexport
foerderplaner/scripts/services/anonymizer_service.py
        │
        ▼ Nutzung
foerderplaner/scripts/services/document_pipeline.py
```

`foerderplaner` ist ein separater, nicht veröffentlichter Konsument; die Pfade
oben sind relativ zu dessen Projektwurzel angegeben.

Der Shim stellt die Modul-API für den Skill bereit. `document_pipeline.py`
verwendet unter anderem Mapping-, Extraktions-, Scan- und
Anonymisierungsabläufe. In diesem Checkout existieren weder eine verdrahtete
`FoerderDB` noch die früher genannten Dateien `report_workflow_service.py` oder
`foerderbericht_pipeline.py`. Solche Komponenten dürfen nicht als Ist-Zustand
dokumentiert oder importiert werden.

## Verantwortungsgrenze

1. Der Konsument übergibt ausschließlich explizit ausgewählte lokale
   Quelldateien bzw. einen Quellordner.
2. `anonymizer` scannt den Inhalt. Ohne spaCy/NER bricht der Standardmodus ab;
   ein reduzierter Modus braucht eine bewusste Entscheidung des Konsumenten.
3. Alle erkannten E-Mails, Institutionen, Tabellen- und NER-Personennamen
   fließen in `AnonymProfile.mappings` ein.
4. `anonymize_folder()` veröffentlicht erst nach erfolgreicher Verarbeitung
   aller sichtbaren Dateien. Bei Fehlern darf der Konsument keinen Zielbaum
   erwarten oder weiterreichen.
5. Die verschlüsselte Mapping-Datei verbleibt im lokalen
   `ANONYMIZER_KEYS_DIR`; sie wird nicht an den foerderplaner-Skill übergeben.

## Kompatibilitätsanforderungen für den Konsumenten

- `result.errors` muss als harter Stop behandelt werden.
- Nicht unterstützte Dateien und Medieninhalte müssen vorab getrennt oder über
  einen separat geprüften OCR-Pfad behandelt werden.
- Der Zielordner muss neu oder leer und außerhalb des Quellbaums sein.
- Der Konsument darf Quellnamen nicht selbst in Logs, Fehlertexte oder
  Telemetrie schreiben; das Modul liefert absichtlich opake Dateiindizes.
- Eine De-anonymisierung erzeugt Klartext und darf nur in einen lokalen,
  nicht cloud-synchronisierten Zielpfad erfolgen.

## Beispiel: direkte Modulnutzung

```python
from anonymizer_modul import DocumentAnonymizer

anonymizer = DocumentAnonymizer()
scan = anonymizer.scan_files_for_sensitive_data(selected_paths)
profile = anonymizer.create_profile(
    real_name=fictional_or_secure_input_name,
    geburtsdatum=secure_input_birth_date,
    scanned_data=scan,
)
result = anonymizer.anonymize_folder(
    folder=source_folder,
    profile=profile,
    password=secret_from_prompt,
    output_folder=fresh_output_folder,
)
if result.errors:
    raise RuntimeError("Anonymisierung nicht veröffentlicht")
```

Das Beispiel zeigt den Vertrag, nicht die interne Implementierung des
foerderplaner-Skills. Änderungen am Konsumenten gehören in einen eigenen Lauf
mit dessen Lock, Tests und Dokumentations-Writeback.

## Optionale Prüfung der Rückübersetzung

`profile.validate_reverse_mapping()` prüft die Einträge eines lokalen
`AnonymProfile` im Speicher. Die Methode gibt bei Erfolg `None` zurück und
ändert das Profil nicht. Bei `TypeError` oder `ValueError` muss der Host
abbrechen. Die Fehlermeldung enthält keine Werte aus dem Profil.

Identische Paare in mehreren Kategorien zählen einmal. Mehrdeutige Zuordnungen,
Verkettungen und Ersetzungen innerhalb eines anderen Eintrags werden abgelehnt.
Eine Ausnahme gilt für zweiteilige Namen, deren Teile jeweils aus Wortzeichen
bestehen und durch ein einzelnes Leerzeichen getrennt sind. Beide Teile müssen
in der Kategorie `names` einzeln und in derselben Reihenfolge genau auf die
beiden Teile des Tarnnamens abgebildet sein. Die umgekehrte Zuordnung muss
ebenfalls eindeutig sein. Unvollständige oder abweichende Teilzuordnungen
bestehen die Prüfung nicht.

Die Prüfung verwendet die Wortgrenzen des vorhandenen Textersetzers. Dabei
bleibt die Schreibweise gewöhnlicher Wörter relevant. Für E-Mail-Adressen
gilt dessen Vergleich ohne Beachtung der Groß- und Kleinschreibung. Eingeklammerte
Platzhalter wie `[ID_001_ANON]` sind mit diesen Wortgrenzen allein nicht zuverlässig
ersetzbar und bestehen die Prüfung nicht.

Ein Host, der Inhalte zur externen Verarbeitung vorbereitet, muss vor der
Übermittlung folgende Schritte ausführen.

1. Alle Quellen desselben Falls und Laufs mit einem gemeinsam fortgeführten
   Profil verarbeiten. Den fertigen Stand gegen Änderungen sichern.
2. Die Prüfung auf diesem Stand aufrufen. Zusätzlich die Vollständigkeit
   der Belege für Fall, Lauf und jede Quellrevision kontrollieren. Für die
   Rückübersetzung genau diesen lokalen Profilstand verwenden.
3. Das tatsächliche Ersetzungsverhalten im Text prüfen. Die Profilprüfung
   erkennt weder bereits im Quelltext vorhandene Tarnwerte noch über
   Eintragsgrenzen hinweg neu entstehende Wortfolgen. Bei unklarer Zuordnung,
   fehlenden Belegen oder nicht unterstützten Formaten die Verarbeitung sperren.
   Unabhängige Restprüfungen und Freigaben bleiben erforderlich.

Die Dateimethoden rufen diese optionale Prüfung nicht automatisch auf.
Sie erteilt keine Übermittlungsfreigabe. Profilinhalte gehören weder in
Rückmeldungen an den Nutzer noch in Protokolle oder externe Anfragen.


### Grenzen anderer Ersetzungswege

Die Prüfung belegt keinen vollständigen Dokumentdurchlauf. Die DOCX-Verarbeitung
ersetzt im zusammenhängenden Absatz über mehrere Textabschnitte hinweg und
unterscheidet dort auch bei E-Mail-Adressen Groß- und Kleinschreibung.
`_anonymize_filename` ersetzt im Dateistamm exakte Teilzeichenfolgen ohne
Wortgrenzen. Dagegen verwendet `_anonymize_relative_path` für die einzelnen
Pfadbestandteile den Textersetzer mit Wortgrenzen. Der Host muss die tatsächlich
verwendeten Wege separat prüfen, einschließlich verbleibender Originalwerte
und möglicher Namenskollisionen.
