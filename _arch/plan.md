# NIST-NVD-Tracker – Plan

## Purpose

Kernzweck: Aus einer Input-Liste (`products.csv`, 100+ Einträge) nach jedem Run eine **kleine, sofort lesbare Übersicht (Liste/Diff)** erzeugen. Bei 2–3 Runs pro Woche erkennt der Nutzer direkt, was sich seit dem letzten Run geändert hat (neu/aufgehoben/unchanged).

**Warum kein NVD-API-Query als Quelle:** Die NVD-Schnittstelle ist bei 100+ Einträgen nicht sinnvoll nutzbar – sie ist oft überlastet und API-Token stossen an ihre Grenzen. Deshalb nutzt das Design **Download der DB-Files (NVD Data Feeds) + eine eigene lokale SQLite-DB** als SSOT.

**Ausführung:** Der Run (inkl. Diff-Erzeugung) erfolgt voraussichtlich in einem **GitHub Workflow** (scheduled, 2–3x/Woche).

Optionale Ergänzungen: Read-Only Webserver mit Suchfunktion, statische Landing Page.

## Domain

Software

## Measurement Criteria

| # | Kriterium | Methode |
|---|-----------|---------|
| 1 | Bei 10 Input-Einträgen: Tabelle mit CVE-ID, Severity, CVSS innerhalb 30s (nach erstem Download) | `time python tracker.py run` |
| 2 | Diff zeigt nur neue/entfernte Einträge seit letztem Commit | Manueller Abgleich `table.diff` vs. NVD-Feed |
| 3 | Approved-Einträge erscheinen nicht im Diff | Approval setzen, Run ausführen, diff prüfen |
| 4 | `render.py --at <hash>` erzeugt HTML für historischen Stand | `git log` → hash wählen → render → Browser öffnen |
| 5 | Normaler Run (nur Daily changed): < 15 s | `time python tracker.py run` bei bestehendem Index |
| 6 | Kein Download wenn Feed unchanged (HEAD-Check) | 2. Run am selben Tag → "Index up to date" |
| 7 | Webserver: CVE-Suche + Product-Suche < 500 ms | `python web.py` → Browser → Suche |

## Assumptions

- Input-Liste ist CPE-konform (Vendor, Product, Version). Mapping: `cpe:2.3:a:[vendor]:[product]:[version]:*:*:*:*:*:*:*`
- NVD Data Feeds sind öffentlich ohne Token erreichbar.
- Yearly Feeds (`nvdcve-2.0-{year}.json.gz`) sind vollständige Snapshots, die NVD täglich aktualisiert.
- Daily Feed (`nvdcve-2.0-modified`) enthält alle CVEs, die in den letzten 24h geändert wurden.
- Git ist lokal verfügbar und initialisiert.

## SSOT-Matrix

| Datenart | SSOT | Persistenz | Git-tracked |
|----------|------|-----------|-------------|
| Vuln-Rohdaten (CPE + CVE) | `data/index.db` (SQLite) | Disk (~600 MB) | Nein |
| Feed-Zustand (HEAD-Check) | `data/*.meta` | Disk (~120 B je Datei) | **Ja** |
| Produkt-Ergebnisliste | `table.current` | Disk (JSON) | Ja |
| Diff | `table.diff` | Disk (JSON) | Ja |
| Approvals | `approvals.json` | Disk (JSON) | Ja |
| Historie / Audit-Trail | Git-Repo | `.git/` | – |
| Landing Page | `html/index.html` | Disk (gerendert) | Nein (via `--at <hash>` reproduzierbar) |

**Regel:** Keine Feed-Rohdaten (`.json`, `.gz`) persistent auf Disk. JSON existiert nur in Memory während des Downloads und wird danach verworfen. SQLite ist die einzige persistente Datenquelle für Vuln-Daten.

## Decisions

| Entscheidung | Begründung |
|---|---|
| SQLite als SSOT für Vuln-Daten | Lookup < 1 ms (B-Tree), inkrementeller Upsert < 0.5 s, ACID, ~600 MB vs. 1.5 GB JSON |
| `.meta`-Dateien git-tracked | HEAD-Check-Checkpoint. Ohne Meta → Full Rebuild nach Clone. Winzig (~120 B) |
| Yearly Feeds als Basis (nicht Full-Feed) | NVD bietet keine einzelne Gesamtdatei. Yearly sind vollständige Snapshots pro Jahr |
| Inkrementeller Update (Daily → Upsert) | Typischer Run: nur Daily Feed geändert → 500 CVEs upserten in < 1 s |
| HEAD-Check als Gate | 4 HTTP-Requests (~2 s) entscheiden: Full Rebuild / Incremental / No-op |
| Data Feeds statt API-Queries (Standard) | Kein Token, kein Rate-Limit, ein Download deckt alle CVEs ab |
| NVD-API-Supplement (opt-in `--api`) | Füllt Lücken bei Produkten, die im Feed keine CPE-Matches haben. 5 req/min, ~13 s/Produkt |
| CPE-Matching lokal (configurations-Baum) | Robuster als flache Listen. Alle `cpeMatch`-Einträge extrahieren |
| Version-Normalisierung: Zero-Pad | Beide Seiten auf gleiche Komponentenzahl auffüllen. SemVer-Vergleich. String-Fallback |
| Git als Storage + History | Jeder Run = Commit. Rücksprung via `git show <hash>:table.current` |
| Statisches HTML (kein Daemon) | `render.py` generiert `index.html`. Funktioniert lokal und auf Pages |
| Webserver (web.py) als optionales Add-on | Read-Only-Zugriff auf `index.db`. Kein Daemon im CLI-Workflow. Eigenes Port 8765 |
| `table.current` / `table.previous` / `table.diff` als JSON | Maschinenlesbar, diff-bar, versionierbar |
| Approvals in separater Datei (`approvals.json`) | Entkoppelt vom Feed-Lebenzyklus. Nur Diff-Filter |
| Input: `products.csv` im Root | Simpler für User, 3 Spalten: Vendor,Product,Version |
| Landing Page: Gruppen-Ansicht pro Produkt | Übersicht + Detail in einer Ansicht, aufklappbar |
| Git: lokal zuerst, GitHub als Remote später | Erst testen, dann pushen. `data/` bleibt local (zu gross für Cloud) |
| Run via GitHub Workflow (scheduled) | Kein lokaler Cron nötig. Diff-Liste entsteht automatisch pro Run; 2–3x/Woche per schedule |
| Full Rebuild im GitHub Runner (kein DB-Cache) | Runner ist ephemeral, kein persistentes State. Full Rebuild (~2 min) hält jeden Run unabhängig und fehlertolerant. Aktivierung: `--full-rebuild` oder env `NVD_FULL_REBUILD=1`. Lokale Runs bleiben inkrementell (HEAD-Check) |

## Architecture

```
NIST-NVD-Tracker/
├── plan.md
├── products.csv                 ← Input: Vendor,Product,Version
├── tracker.py                   ← CLI-Orchestrierung (run/approve/unapprove/no-fetch)
├── .github/workflows/run-tracker.yml ← GitHub Actions: scheduled Run (Mo/Do), Full Rebuild, Push der Tabellen
├── download.py                  ← HEAD-Check + Feed-Download + SQLite-Upsert + API-Supplement
├── matcher.py                   ← CPE-Matching (produkte × index.db)
├── diff_engine.py               ← Diff-Berechnung + Approvals
├── git_repo.py                  ← Git-Helfer (commit, show-at-hash)
├── render.py                    ← Statisches HTML-Rendering (--at <hash>)
├── web.py                       ← Optional: Read-Only Webserver (Port 8765)
├── approvals.json               ← { "CVE-2024-1234": true, ... }
├── table.current                ← JSON: aktuelle Matches
├── table.previous               ← JSON: Stand vor dem letzten Run
├── table.diff                   ← JSON: added, removed, unchanged
├── data/
│   ├── index.db                 ← SQLite SSOT (~600 MB, gitignored)
│   ├── nvdcve-2.0-2024.meta     ← Feed-Meta (gittracked)
│   ├── nvdcve-2.0-2025.meta     ← Feed-Meta (gittracked)
│   ├── nvdcve-2.0-2026.meta     ← Feed-Meta (gittracked)
│   └── nvdcve-2.0-modified.meta ← Daily-Feed-Meta (gittracked)
├── html/
│   └── index.html               ← Gerenderte Landing Page (gitignored)
└── .gitignore                   ← data/index.db, data/*.gz, html/, __pycache__/, *.lock
```

### Datenfluss

```
NVD Feeds (HTTPS)
    │  HEAD-Check (4 Requests, ~2 s)
    ▼
download.py ──▶ data/*.meta (geändert?)
    │  ja → .gz transient → parse in Memory → SQLite Upsert
    ▼
data/index.db (SSOT: cpe_index + cve_details)
    │
products.csv ──▶ matcher.py ──SQLite Lookup + Version-Range-Check──▶ table.current
    │
table.previous vs table.current + approvals.json
    │
    ▼
diff_engine.py ──▶ table.diff
    │
    ├──▶ render.py ──▶ html/index.html
    └──▶ git_repo.py ──▶ commit

web.py (optional, unabhängig)
    │  Read-Only
    ▼
data/index.db ──▶ /api/cve, /api/product
```

### SQLite-Schema

**Tabelle `cpe_index`** (Haupttabelle für Matching):
```sql
CREATE TABLE cpe_index (
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    severity TEXT,
    cvss_score REAL,
    description TEXT,
    version_start_inc TEXT,
    version_end_inc TEXT,
    version_start_exc TEXT,
    version_end_exc TEXT,
    PRIMARY KEY (vendor, product, cve_id)
);
CREATE INDEX idx_vendor_product ON cpe_index(vendor, product);
CREATE INDEX idx_cve ON cpe_index(cve_id);
```

**Tabelle `cve_details`** (Raw-JSON für Webserver-Detailansicht):
```sql
CREATE TABLE cve_details (
    cve_id TEXT PRIMARY KEY,
    affected_json TEXT,
    configurations_json TEXT,
    metrics_json TEXT
);
```

> `cve_details` wird ausschliesslich von `web.py` genutzt. Der CLI-Workflow (matcher, diff, render) liest nur `cpe_index`.

## Download-Logik (`download.py`)

### Strategie: 3-Pfad-Entscheidung

```
HEAD-Check (4 Requests, ~2 s)   ← übersprungen im Full-Rebuild-Modus (--full-rebuild / NVD_FULL_REBUILD=1)
  │
  ├─ Yearly Feed geändert? ──→ FULL REBUILD (~60–110 s, selten; im CI-Run immer)
  │     alle Yearly + Daily parsen → DROP TABLE → INSERT all
  │
  ├─ Nur Daily geändert? ────→ INCREMENTAL UPSERT (~5–10 s, typisch)
  │     nur Daily parsen → INSERT OR REPLACE
  │
  └─ Nichts geändert? ───────→ NO-OP (< 2 s)
        "Index up to date. Nothing to do."
```

### Yearly Feeds (`nvdcve-2.0-{year}.json.gz`)
- URL: `https://nvd.nist.gov/feeds/json/cves/2.0/nvdcve-2.0-{year}.json.gz`
- Vollständige Snapshots pro Jahr, von NVD täglich aktualisiert.
- Decken alle Lücken zwischen eigenen Runs ab (2–3x/Woche → max. 3 Tage Gap).
- HEAD-Check: `Content-Length` vs. lokale Meta. Geändert → Download + Full Rebuild.

### Daily Feed (`nvdcve-2.0-modified.json.gz`)
- URL: `https://nvd.nist.gov/feeds/json/cves/2.0/nvdcve-2.0-modified.json.gz`
- Enthält alle CVEs, die in den letzten 24h geändert wurden (~100–500 Einträge).
- HEAD-Check: `Content-Length` vs. lokale Meta. Geändert → Download + Upsert.
- Bei Gap > 24h: Yearly Feed ist ebenfalls geändert → Full Rebuild deckt Lücke ab.

### Meta-Datei-Format (lokal, gittracked)
```
lastModifiedDate:2026-11-30T06:00:06-05:00
gzSize:3749508
sha256:E4057F64DE3FE7402A902EB5EA6BED952C7E01DAEDED8BBBE39ACFA7CF542D1D
```

### NVD-API-Supplement (opt-in, `--api`)
- Füllt Lücken bei Produkten ohne CPE-Match im Feed.
- Rate-Limit: 5 req/min ohne Token → Pacing 13 s zwischen Requests.
- Ergebnis wird in `cpe_index` upsertet (gleiche Tabelle wie Feed-Daten).
- Typischer Fall: 10 Produkte × 13 s = ~2 min zusätzlich.

### Performance-Ziele

| Szenario | Dauer |
|----------|-------|
| Normaler Run (Daily changed) | 5–10 s |
| Run ohne Änderung | < 2 s |
| Full Rebuild (Yearly changed, erster Run) | 60–110 s |
| Lookup (Matcher, pro Produkt) | < 1 ms |
| Webserver-Query (CVE oder Product) | < 500 ms |

## Matching-Logik (`matcher.py`)

1. `products.csv` einlesen → Liste von `(vendor, product, version)`.
2. Für jedes `(vendor, product)`: SQLite `cpe_index` abfragen (< 1 ms).
3. Version-Range-Check pro CVE:
   - **Normalisierung:** Zero-Pad auf gleiche Komponentenzahl (`1.4` → `1.4.0`).
   - **SemVer-Vergleich:** `versionStartIncluding` ≤ installed < `versionEndExcluding`, etc.
   - Keine Range → Match (CVE betrifft alle Versionen).
   - Fallback: String-Vergleich bei nicht-parsebaren Versionen (z.B. `RC1`, `2023.1`).
4. Output: Liste von `{cve_id, vendor, product, version, severity, cvss_score, description}`.

## Webserver (`web.py`) – Optional

**Zweck:** Interaktive Suche im NVD-Index ohne CLI. Read-Only-Zugriff auf `data/index.db`.

| Aspekt | Wert |
|--------|------|
| Port | 8765 (konfigurierbar via CLI-Arg) |
| Bind | `0.0.0.0` (lokal; bei Exponierung: Firewall/Auth nötig) |
| Endpunkte | `GET /` (HTML-UI), `GET /api/cve?cve=CVE-XXXX-XXXXX`, `GET /api/product?vendor=X&product=Y` |
| Datenquelle | `data/index.db` (direkt, keine Abhängigkeit von CLI-Workflow) |
| Integration | Unabhängig. Wird nicht von `tracker.py` aufgerufen. Kein Daemon im Pipeline |
| Auth | Keine (lokal). Bei Exponierung: Reverse Proxy mit Token |

**Nutzung:**
```bash
python web.py          # Port 8765
python web.py 9000     # anderer Port
```

## CLI-Interface (`tracker.py`)

```
python tracker.py run [--products PATH] [--api]   # Full Run (Default)
python tracker.py approve CVE-XXXX-XXXXX           # CVE als akzeptiert markieren
python tracker.py unapprove CVE-XXXX-XXXXX         # Approval entfernen
python tracker.py no-fetch                         # Re-Diff + Render ohne Download
```

## Git-Strategie

**Getrackt:** `table.current`, `table.previous`, `table.diff`, `approvals.json`, `data/*.meta`, alle `.py`-Dateien, `products.csv`, `plan.md`

**Ignoriert (`.gitignore`):** `data/index.db`, `data/*.gz`, `html/`, `__pycache__/`, `*.lock`

**Commit-Naming:** `run: YYYY-MM-DD HH:MM`, `approve: CVE-...`, `unapprove: CVE-...`

**Historie:** `git show <hash>:table.current` → beliebiger past Stand. `render.py --at <hash>` → HTML für diesen Stand.

## Risks

| Risiko | Mitigation |
|--------|-----------|
| Yearly Feed sehr gross (~500 MB unpacked) | Einmaliger Full Rebuild. Danach nur Daily (klein). JSON nicht persistent – nur in Memory |
| Version-Matching ungenau (z.B. `RC1`, `2023.1`) | Zero-Pad + SemVer für parsebare. String-Fallback + Logging bei unsicheren Matches |
| NVD-Feed down / Timeout | Retry mit Backoff (3x). HEAD-Check schlägt fehl → "assume unchanged" → alter Stand bleibt gültig |
| Offline-Phase > 1 Tag | Yearly Feed ist ebenfalls geändert → Full Rebuild deckt komplette Lücke ab |
| `configurations`-Baum komplex (AND/OR, nested) | Alle `cpeMatch`-Einträge extrahieren (flach). Dedup via Primary Key |
| Git-Repo wird gross über Zeit | `data/` aus Repo ausgeschlossen. Nur `table.*` + `approvals.json` + `.meta` werden versioniert |
| SQLite-Datei korrupt (Crash während Write) | ACID: Transaction rollt zurück. Meta-Dateien bleiben konsistent. Im Zweifel: Full Rebuild |
| Webserver exponiert ohne Auth | Nur lokal nutzen. Bei Exponierung: Reverse Proxy + Token. Kein Daemon im Pipeline |
| `index.db` nicht in Cloud (Git excludes data/) | Backup via `sqlite3 .backup`. Oder: separater rsync/cron |

## Resolved

- [x] `.gitignore` anpassen: `data/index.db` + `data/*.gz` ignorieren, `data/*.meta` tracken
- [x] `*.lock`-Dateien aus Git entfernen
- [x] `matcher.py`: `query_index()` direkt in matcher (Coupling zu download.py entfernt)
- [x] Dead Code: View `v_cve_full` entfernen
- [x] Webserver: CVE-Format-Validierung (Regex), DB-Pfad absolut

## Design-Notiz: Kein index.db-Backup nötig

Die SQLite-DB ist zu 100% reproduzierbar aus den NVD-Feeds (Full Rebuild: 60–110 s).
Ein separates Backup-System wäre Over-Engineering. Bei Datenverlust: `rm data/index.db && python tracker.py run`.
