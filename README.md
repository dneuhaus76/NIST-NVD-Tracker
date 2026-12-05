# NVD Tracker

Ueberwacht eine Liste von Produkten taeglich auf neue Schwachstellen in der
[NIST NVD](https://nvd.nist.gov)-Datenbank und zeigt die Aenderungen als
statische Landingpage (`html/index.html`).

## Anwendung

### 1. Produkte eintragen

Die Beobachtungsliste liegt in `products.csv` (Projektroot):

```csv
vendor,product,version
citrix,workspace,26.7.1
notepad-plus-plus,notepad++,8.8.9
oracle,jdk,17.0.18
```

- `vendor`/`product`: Werte wie in NVD-CPE-Namen (klein geschrieben).
- `version`: die installierte Version; das Tool prueft, welche CVEs per
  Versionsbereich darauf zutreffen.

### 2. Lauf starten

```bash
python3 src/tracker.py run                  # inkrementell (nutzt Cache in data/)
python3 src/tracker.py run --full-rebuild   # alle Feeds neu laden (~1-2 min)
python3 src/tracker.py no-fetch             # nur Diff + Render aus vorhandenen Tabellen
```

Danach: `html/index.html` ist die Landingpage, `output/table.diff` zeigt
neu hinzugekommene und entfernte CVEs. Jede Aenderung wird automatisch als
Git-Commit in `output/` festgehalten (Historie per `git log`).

### 3. CVE ignorieren (Approve)

```bash
python3 src/tracker.py approve CVE-2019-11634
```

Ignorierte CVEs landen in `output/approvals.json` und tauchen nicht mehr als
"Aenderungen" auf.

### 4. Web-Suche (optional)

```bash
python3 src/web.py [port]    # Default 8765
```

Sucht in der lokalen DB nach CVE, Produkt (`vendor,product` oder
`vendor/product`), Beschreibung oder CPE-Name.

### 5. Historische Ansicht

```bash
python3 src/render.py --at <git-hash>
```

Rendert die Tabelle, wie sie zum Zeitpunkt eines frueheren Commits war.

## Entwicklung

```bash
python3 -m pytest tests/ -v    # Unit-Tests (nur Entwicklung, nicht im Workflow)
```

Alle Pfade kommen aus `src/config.py` (Single Source of Truth). Details zur
Architektur: `AGENTS.md`.

## Landingpage auf GitHub Pages zeigen

`html/index.html` ist eine reine, statische Seite ohne JavaScript-Abhaengigkeit.
Sie laesst sich direkt mit **GitHub Pages** veroeffentlichen. Zwei Wege:

1. **Branch-Deployment (empfohlen):** Repo -> Settings -> Pages ->
   Source: *Deploy from a branch*, Branch `gh-pages`, Ordner `/ (root)`.
   Dafuer muss `html/` aus `.gitignore` entfernt und der Inhalt nach
   `gh-pages` gepusht werden, z.B. per GitHub Action nach jedem Tracker-Lauf:

   ```yaml
   - name: Deploy landing page
     uses: peaceiris/actions-gh-pages@v4
     with:
       github_token: ${{ secrets.GITHUB_TOKEN }}
       publish_dir: html/
   ```

2. **Actions-Artefakt (ohne Pages):** Der Workflow laedt `output/table.*`
   bereits als Artefakt hoch; fuer die Seite selbst waere ein eigener
   `upload-artifact`-Schritt fuer `html/` noetig. Artefakte sind aber nur
   fuer eingeloggte Repo-Besucher sichtbar - Pages ist die bessere Wahl.

Hinweis: Die Seite enthaelt nur oeffentliche CVE-Daten, keine Secrets.