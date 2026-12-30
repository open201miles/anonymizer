<img src="assets/banner.png" width="100%" alt="Anonymizer Banner">

# anonymizer — Standalone Module for Local Document Pseudonymization

**English** | [Deutsch](README_de.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](pyproject.toml)
[![CI](https://github.com/open201miles/anonymizer/actions/workflows/ci.yml/badge.svg)](https://github.com/open201miles/anonymizer/actions/workflows/ci.yml)
[![Security: Fail--Closed](https://img.shields.io/badge/Security-Fail--Closed-red.svg)](RELEASE_GATE.md)
[![GDPR: Art. 4(5)](https://img.shields.io/badge/GDPR-Art._4%285%29_Pseudonymization-green.svg)](#legal-framework-and-gdpr-responsibility)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![LLM-Ready: llms.txt](https://img.shields.io/badge/LLM--Friendly-llms.txt-blueviolet.svg)](llms.txt)
[![Language: English](https://img.shields.io/badge/Language-English-blue.svg)](README.md)
[![Ecosystem: ELLMOS / open-bricks](https://img.shields.io/badge/Ecosystem-ELLMOS%20%2F%20open--bricks-orange.svg)](https://github.com/ellmos-ai)
[![Checked: 2026-11-27](https://img.shields.io/badge/Checked-2026--11--27-brightgreen.svg)](#security-contract)

> [!NOTE]
> **AI Agent & LLM Integration Notice:** `anonymizer` provides a machine-readable specification [`llms.txt`](llms.txt) designed for autonomous AI agents (Claude Code, Antigravity, Open-WebUI). Local AI agents requiring privacy-preserving pre-cleared text inputs prior to sending prompts to external LLMs can utilize `anonymizer` completely locally and offline.

> [!IMPORTANT]
> **Privacy & Fail-Closed Security Guarantee:** The core engine processes sensitive personal documents entirely offline without network traffic. If unverified media files, parser errors, or symlinks are detected, publication is halted immediately (`Fail-Closed`) to prevent partial data leakage.

> [!TIP]
> **Ecosystem Synergies:** Integrates seamlessly with other `ellmos-ai` and `open-bricks` components, including [foerderplaner](https://github.com/ellmos-ai/foerderplaner) (educational therapy planning with pseudonymized records), [worksheet-generator](https://github.com/open201miles/worksheet-generator) (client-free educational worksheets), and [ellmos-homebase-mcp](https://github.com/open201miles/homebase-mcp).

---

## Quick Navigation

- [Features](#features)
- [Quick Start](#quick-start)
- [System Architecture](#system-architecture)
- [Workflow Sequence](#workflow-sequence)
- [Security Contract](#security-contract)
- [Governance and Runtime Invariants](#governance-and-runtime-invariants)
- [Model Version Sensitivity](#model-version-sensitivity)
- [Supported Formats](#supported-formats)
- [Legal Framework and GDPR Responsibility](#legal-framework-and-gdpr-responsibility)
- [Ecosystem and Sister Modules](#ecosystem-and-sister-modules)
- [Testing and Status](#testing-and-status)
- [License](#license)

---

## Features

`anonymizer` 0.3.1 pseudonymizes documents (`.txt`, `.md`, `.docx`, `.xlsx`, `.pdf`) completely locally without any cloud dependency.

| Feature | Description |
|---|---|
| **Local Security** | Authenticated key encryption (Fernet + PBKDF2), strict fail-closed publication contract |
| **Multi-Format Support** | DOCX (OOXML, paragraphs, tables, headers/footers), XLSX (sheets, comments), PDF, TXT, MD |
| **Named Entity Recognition** | spaCy-based NER (`de_core_news_lg`) with structural POS filtering (`POS == PROPN`) & anchor verification |
| **Surface-Level Hardening** | Model-independent protection against German contraction words ("Beim", "Zum") and role vocabulary |
| **Template Protection** | Hash-verified reference templates for official logos & letterheads without blanket exemptions (`SHA-256`) |
| **Licensing Isolation** | MIT; no copyleft dependency |
| **Crawler- & Agent-Ready** | Machine-readable `llms.txt` in root directory for seamless autonomous discovery |

---

## Quick Start

### Installation

Virtual environments and keys must reside outside cloud synchronization folders:

```powershell
py -m venv C:\_Local_Anon\venv
C:\_Local_Anon\venv\Scripts\python -m pip install -e "C:\Path\to\anonymizer[all]"
```

`cryptography` and `defusedxml` are mandatory core dependencies. Format extras can be installed selectively as `docx`, `pdf`, `excel`, or collectively as `all` — all four options remain 100% AGPL-free.

```powershell
python -m pip install -e ".[all]"

# Download spaCy language model
python -m spacy download de_core_news_lg
```

### CLI Command Line

Passwords, name, and birthdate are prompted interactively and securely hidden from process arguments:

```powershell
# 1. Run diagnostic self-test
anonymizer self-test

# 2. Anonymize input case folder
anonymizer anonymize C:\Input\CaseRecords C:\Output\K_ABC123

# 3. Deanonymize when authorized
anonymizer deanonymize C:\Output\K_ABC123 C:\_Local_Anon\keys\K_ABC123.schluessel.enc C:\_Local_Anon\Restored

# 4. Using verified template for letterhead logos
anonymizer anonymize --trusted-template C:\Templates\report_template.docx C:\Input\CaseRecords C:\Output\K_ABC123
```

### Python API

The recommended usage pattern scans first, constructs a profile, and publishes atomically:

```python
import os
from anonymizer_modul import DocumentAnonymizer

# Set secure local key storage directory
os.environ["ANONYMIZER_KEYS_DIR"] = r"C:\_Local_Anon\keys"

anonymizer = DocumentAnonymizer()
scanned = anonymizer.scan_folder_for_sensitive_data(r"C:\Input\CaseRecords")

profile = anonymizer.create_profile(
    real_name="Max Mustermann",  # Synthetic reference name
    geburtsdatum="15.03.2016",
    scanned_data=scanned,
)

result = anonymizer.anonymize_folder(
    folder=r"C:\Input\CaseRecords",
    profile=profile,
    password=os.environ["ANONYMIZER_PASSPHRASE"],
    output_folder=r"C:\Output\K_ABC123",
)

if result.errors:
    raise RuntimeError(f"Anonymization contract violated: {result.errors}")

print(f"Successfully pseudonymized {len(result.processed_files)} documents.")
```

---

## System Architecture

```mermaid
flowchart TD
    subgraph Input ["📄 Document Input (Offline / Local)"]
        DOCX["DOCX (OOXML, Paragraphs, Headers/Footers)"]
        XLSX["XLSX (Sheets, Comments)"]
        PDF["PDF (Text & Metadata)"]
        TXT["TXT / MD (Plaintext)"]
    end

    subgraph Core ["🛡️ Anonymizer Engine"]
        NER["spaCy NER (de_core_news_lg)<br/>+ POS (PROPN) Filtering"]
        Anchor["Anchor Verification<br/>(Lexicon & Title Anchors)"]
        Harden["Surface-Level Hardening<br/>(Contractions & Denylist)"]
        FailClosed{"Fail-Closed Contract Check<br/>(Parser Error / Unverified Media?)"}
    end

    subgraph Security ["🔒 Cryptography & Storage"]
        Fernet["Fernet Authenticated Encryption"]
        PBKDF["PBKDF2-HMAC-SHA256 Key Derivation"]
        Atomic["Atomic Staging & Publish to Destination"]
    end

    Input --> NER
    NER --> Anchor --> Harden --> FailClosed
    FailClosed -- "Fail (Unverified Media / Error)" --> STOP["⛔ Publication Blocked / Fail-Closed"]
    FailClosed -- "Pass" --> Fernet
    Fernet --> PBKDF --> Atomic
    Atomic --> Output["✅ Pseudonymized Output Folder"]

    style STOP fill:#ffcccc,stroke:#ff0000
    style Output fill:#ccffcc,stroke:#00aa00
```

---

## Workflow Sequence

The sequence diagram below illustrates the two-phase analysis, security gates, and authenticated encrypted publishing:

```mermaid
sequenceDiagram
    autonumber
    actor Caller as "Caller / AI Agent"
    participant Anon as "DocumentAnonymizer"
    participant Scan as "SensitiveDataScanner"
    participant NER as "spaCy NER Engine (de_core_news_lg)"
    participant Guard as "POS & Anchor Guard"
    participant Gate as "Fail-Closed Security Gate"
    participant Crypto as "Fernet & PBKDF2 Engine"
    participant FS as "Atomic File System"

    Caller->>Anon: "scan_folder_for_sensitive_data(input_dir)"
    Anon->>Scan: "Extract text (DOCX, XLSX, PDF, TXT)"
    Scan->>NER: "Find PER spans (POS == PROPN)"
    NER-->>Scan: "Raw candidate spans"
    Scan->>Guard: "Verify anchors (Lexicon / Honorific titles)"
    Guard-->>Scan: "Filtered sensitive entities"
    Scan-->>Anon: "ScannedData collection"
    Anon-->>Caller: "Return scan results"

    Caller->>Anon: "anonymize_folder(input_dir, profile, password, output_dir)"
    Anon->>Gate: "Audit files (Unverified media, symlinks, errors)"
    alt "Validation failure (Unverified media or parser error)"
        Gate-->>Anon: "Reject & halt"
        Anon-->>Caller: "Halt with errors (Fail-Closed contract)"
    else "Validation passed"
        Gate-->>Anon: "Proceed"
        Anon->>Crypto: "Derive key (PBKDF2-HMAC-SHA256)"
        Crypto->>Crypto: "Encrypt pseudonym mapping (Fernet)"
        Anon->>FS: "Write pseudonymized files to staging"
        FS->>FS: "Atomic rename staging -> output_dir"
        Anon-->>Caller: "AnonymizationResult (Success, 0 errors)"
    end
```

---

## Security Contract

- `anonymize_folder()` publishes either a fully verified target tree or nothing at all (`All-or-Nothing`). Unsupported files, parser failures, symbolic links, naming collisions, and leftover residue halt publication.
- Relative folder and file names are pseudonymized. `anonymize_file_with_output` renames such a file and returns the new path; `anonymize_file` rejects it because its return value does not transport a path. In file names `_`, `-`, `.`, digits and a change from lower to upper case count as word boundaries, case is ignored and umlauts also match ae/oe/ue/ss. Entered names of five or more letters are also replaced in the middle of a word (`aktekranewitter`); shorter ones are only counted for review there. Names that were not entered are not searched in file names. `anonymize_file` replaces the given file in place; for PDF, .doc and .msg a text file is created and the input is removed, so always pass a copy. E-mail addresses at `amt.`, `jugendamt.` and `firma.` domains are replaced when an entered name or part of it stands before the `@`.
- Restoring a folder takes the file names from the mapping stored in the encrypted key file. For renamed or newly added files, and with older keys, names are only rebuilt from the alias names.
- Keyfiles are authenticated and encrypted with Fernet; the key is derived via PBKDF2-HMAC-SHA256 (480,000 iterations) from a passphrase. Storage and ENV overrides within known cloud synchronization paths are actively rejected.
- Deanonymized plaintext folders must not be written to known cloud sync paths.
- Automatic person name recognition operates fail-closed by default: if spaCy or configured language models are missing, the scan terminates. A reduced mode must be explicitly opted into with `require_ner=False`.
- Name detection combines spaCy NER, forms of address and a first-name list. By default (`confirm_names=True`) only names confirmed by the German model, the list or a form of address are replaced.
- **Review list:** Names that were recognised but rejected are returned in `ner_review_only`. They are not replaced; check them by hand. A review entry is not a residue finding. `anonymize_file` and `anonymize_folder` report only the count; call `scan_*` beforehand to see the names. The list also names lines, cells and columns of one to three capitalised words next to a name. It does not catch every name: a person who stands alone in a list, without a neighbouring name or known first name, stays unnoticed, and so does an ordinary word used as surname behind a first name the tool does not know.
- Pictures in DOCX/XLSX (PNG, JPEG, GIF, BMP, SVG, EMF, WMF, TIFF, e.g. a logo or letterhead) are replaced by an empty area and their descriptions cleared, because nobody reads a name on a picture; the count is reported. A trusted reference template (`trusted_template_path`) keeps pictures whose SHA-256 matches the template byte for byte. Embedded files, ActiveX, macros and other media formats (HD Photo, video, audio) refuse the file, and `rejection_reason` says why.
- PDFs are written as text; the original layout cannot be restored from it.
- Restoring takes file names, sheet names, bookmarks and defined names from the mapping in the encrypted key; what can no longer be found is reported. After anonymizing single files the host must save the key again (`profile.key_unsaved`). Do not use a key written by this version with an older one: it ignores the mapping without saying so.
- What still needs a look is listed in `AnonymResult.review_list` (word, context, place, reason, count); `anonymize --review-list` prints it. The list contains real names: show it locally, never store it next to the output or log it.
- The list is ranked (`likely`): probable names first, probable ordinary words after them. `mark_not_a_name(words, profile)` remembers "not a name" for one case (save the key again); without `profile`, or `anonymizer not-a-name Word`, for all cases. This only sorts: the entry moves to the second stage; nothing is excluded from replacing and nothing leaves the list. A title, first name or replaced name next to the word wins.
- Limit: a person who is not registered and whose surname looks like an ordinary word can stay in the text without being listed (invented example: "Amara Gruppe"). Register every known person.
- `anonymizer deanonymize` exits with 0 when done, 3 when the output was published but some files were not taken over, 1 when nothing was published. The list of files not taken over can contain real names.

---

## Governance and Runtime Invariants

| Invariant | Name | Guarantee & Security Specification |
|---|---|---|
| `INV-LOCAL-01` | Zero Network Egress | The engine performs zero outgoing network requests or cloud telemetry; all scans and transformations are 100% offline. |
| `INV-LOCAL-02` | Fail-Closed Contract | Any unexpected file format, parser failure, or symbolic link immediately halts publication before disk commit. |
| `INV-LOCAL-03` | Authenticated Encryption | Keyfiles are Fernet-encrypted via PBKDF2-HMAC-SHA256; storage inside cloud sync directories is actively blocked. |
| `INV-LOCAL-04` | Name Confirmation | Replaced names are confirmed by the German model, the first-name list or a form of address (`confirm_names=True`). |
| `INV-LOCAL-05` | Review List | Recognised but rejected names are listed in `ner_review_only`. |
| `INV-LOCAL-06` | No Unread Content | Mail attachments, PDF attachments and unread parts of office files are refused. |
| `INV-LOCAL-07` | Trusted Template SHA-256 | A picture in an office file stays only upon byte-identical SHA-256 match against a trusted template; otherwise it is emptied. |
| `INV-LOCAL-08` | AGPL Licensing Boundary | PyMuPDF appears neither in code nor in dependencies. |
| `INV-LOCAL-09` | GDPR Art. 4(5) Parity | Architected as pseudonymization with authorized re-identification capabilities, not destructive irreversible destruction. |
| `INV-LOCAL-10` | Atomic Directory Publish | Destination directories are assembled in isolated staging and swapped via atomic filesystem rename to prevent partial exposures. |

---

## Known Limits

These cases stay in the output; check for them by hand:

1. A web address written with spaces between the letters.
2. A relative's wedding date in some sentence constructions.
3. The karyotype `47,XXY`.
4. Some diseases in a family history line.
5. "First name von Surname" in a contact line.

Further limits:

- `.eml` and `.msg` with an attachment or attached mail are refused. Processing attachments is not implemented.
- The path you pass is resolved once (on macOS `/tmp`, `/var` and `~/OneDrive` are links). Without `root`, a file behind a linked folder is processed where it really lies; pass `root=<case folder>` to refuse anything that resolves outside it. A file or destination that is itself a link is refused.
- Why a file was refused is stated as a category without the name in `rejection_reason` and, for folder runs, in `AnonymResult.errors`. A single name part that also appears in lower case as an ordinary word ("Sie ist reich") can make the file fail; this is deliberate, because addresses, links and casual mails write names in lower case too.
- `.eml`: embedded pictures (inline or referenced by `cid`, e.g. a signature logo) are removed together with their reference, as are `data:` pictures in HTML and CSS; from the plain text only brackets naming the file, `cid` or alt text of a removed picture are dropped, the rest of the running text is left as it is. The number is logged and returned in `AnonymResult.removed_images`. A picture that carries content (a photographed letter pasted inline) is removed as well. `.msg` cannot tell embedded pictures from attachments reliably, so it is still refused.
- Further persons (`weitere_namen`, parents): first name and surname are also replaced on their own. A part that is also an ordinary word (fixed list, e.g. Sommer, Klein, Mai, and every part of up to two letters) is replaced on its own after a form of address, a title or a known first name, and in the middle of a sentence unless an article precedes it; otherwise it stays and is counted as uncertain.
- Entries of `weitere_namen` that match a configured official title (`titles` list) are deliberately not replaced; their number is logged and returned as `profile.skipped_officials`. A word missing from the list is replaced everywhere.
- `own_profile` ignores the profile's own replacement values. A real name that consists only of those replacement words therefore counts as clean.
- `allow_unverified_media=True` is an explicit opt-out: images, embedded objects and macros in office files are then published unread.

---

## Model Version Sensitivity

Automatic person name detection relies on installed spaCy models — tested and recommended is `de_core_news_lg` **3.8.0** (spaCy **3.8.14**). Different model versions may find different names.

Install `en_core_web_lg` only if English documents are actually processed; on German running text it reports words as persons.


---

## Supported Formats

| Format | Redaction & Parsing Behavior |
|---|---|
| `.txt`, `.md` | Word-boundary safe replacement of names, addresses, and entities |
| `.docx` | Paragraphs, tables, and package-wide OOXML text/attributes including headers/footers, comments, and document metadata |
| `.xlsx` | Cell values, dates, and package-wide OOXML attributes including comments, sheet metadata, and chart titles |
| `.pdf` | Text is read and written as `<name>.pdf.txt`; PDFs with attachments are refused |
| `.eml` | Headers and text parts; embedded pictures are removed; mails with attachments are refused |
| `.msg` | Written as `.txt` (needs `extract-msg`); mails with attachments are refused |
| `.doc` | Limited external text extraction; safe plaintext output as `.txt` |

### PDF: text output

PDFs are read with [`pypdf`](https://pypi.org/project/pypdf/) and written as a pseudonymised text file `<name>.pdf.txt`. The former in-PDF redaction was removed because it could leave names behind. PyMuPDF (AGPL) is not a dependency; `tests/test_no_agpl.py` enforces this.

## Legal Framework and GDPR Responsibility

`anonymizer` **pseudonymizes** documents — it does not anonymize in the absolute legal sense. Under Art. 4(5) GDPR, pseudonymization replaces identifying attributes with a pseudonym without permanently eliminating the personal reference: the encrypted keyfile explicitly allows authorized re-identification (`DocumentDeanonymizer`). Processed documents therefore remain personal data under the GDPR, and legal compliance (Art. 5, 6, 24, 32 GDPR) remains the sole responsibility of the operator.

> [!NOTE]
> **Statutory Liability Disclaimer (German Law § 521 BGB):** This open-source software is provided free of charge. Under § 521 of the German Civil Code (BGB), liability of the authors and contributors is restricted to intent and gross negligence. The software is provided "as is", without warranty of any kind, express or implied, regarding merchantability, fitness for a particular purpose, or non-infringement.

For **professionals bound by statutory confidentiality duties** (e.g. German § 203 StGB — medical doctors, therapists, attorneys, social workers): using `anonymizer` does not discharge professional secrecy obligations. Sharing pseudonymized documents with third parties must be evaluated independently. The module gives **no guarantee** that all personal data is detected (NER is model-based and fallible). A manual final review before disclosure is always required.

---

## Ecosystem and Sister Modules

`anonymizer` serves as a core privacy building block across the local open-source ecosystem:

| Module / Repository | Role & Interface |
|---|---|
| [foerderplaner](https://github.com/ellmos-ai/foerderplaner) | Structured educational therapy reporting using pseudonymized records |
| [worksheet-generator](https://github.com/open201miles/worksheet-generator) | Educational worksheet generation operating completely free of personal data |
| [report-forge](https://github.com/open201miles/report-forge) | Automated reporting pipelines for sanitized institutional dossiers |
| [usmc](https://github.com/open201miles/usmc) / [memoryhooker](https://github.com/open201miles/memoryhooker) | Local agent memory without persistent storage of sensitive plaintext identities |
| [ellmos-homebase-mcp](https://github.com/open201miles/homebase-mcp) | MCP gateway for secure, isolated local agent tool execution |
| [open-bricks](https://github.com/open-bricks) | Umbrella initiative and distribution hub for modular desktop & CLI utilities |

---

## Testing and Status

```powershell
# Bytecode verification
python -m py_compile anonymizer_modul\core.py

# Full test suite (96 contract & unit tests passed)
python -m pytest -v

# AGPL boundary guardian test
python -m pytest tests\test_no_agpl.py

# CLI self-test
python -m anonymizer_modul.core self-test
```

Auditing and compliance documents:
- `RELEASE_GATE.md`: Security release verification gate
- `SECURITY.md`: Vulnerability reporting and security model
- `SECURITY_REVIEW_2026-07-16.md`: In-depth GDPR privacy audit
- `THIRD_PARTY_LICENSES.md`: Comprehensive SBOM and dependency licensing audit

---

## License

This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for details. Third-party package licenses and governance boundaries are documented in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

Origin: Extracted from BACH `hub/_services/document/anonymizer_service.py` v1.2.0 and neutralized as an autonomous standalone tool.
