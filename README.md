# NVD Tracker

Watches a list of products daily for new vulnerabilities in the
[NIST NVD](https://nvd.nist.gov) database and shows the changes as a
static landing page.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Live:** [dneuhaus76.github.io/NIST-NVD-Tracker](https://dneuhaus76.github.io/NIST-NVD-Tracker/)

![delta](_assets/delta.jpg)

## Usage

### 1. Add products

The watch list lives in `products.csv` (project root):

```csv
vendor,product,version
citrix,workspace,26.7.1
notepad-plus-plus,notepad++,8.8.9
oracle,jdk,17.0.18
```

- `vendor`/`product`: values as used in NVD CPE names (lowercase).
- `version`: the installed version; the tool checks which CVEs apply to it
  via version ranges.

### 2. Start a run

```bash
python3 src/tracker.py run                  # incremental (uses cache in data/)
python3 src/tracker.py run --full-rebuild   # reload all feeds (~1-2 min)
python3 src/tracker.py no-fetch             # diff + render only, from existing tables
```

Afterwards: `html/index.html` is the landing page, and `output/table.diff`
shows newly added and removed CVEs. Every change is automatically recorded
as a Git commit in `output/` (history via `git log`).

### 3. Ignore a CVE (approve)

```bash
python3 src/tracker.py approve CVE-2019-11634
```

Ignored CVEs are stored in `output/approvals.json` and no longer appear as
"changes".

### 4. Web search (optional)

```bash
python3 src/web.py [port]    # default 8765
```

Searches the local DB by CVE, product (`vendor,product` or `vendor/product`),
description, or CPE name.

### 5. Historical view

```bash
python3 src/render.py --at <git-hash>
```

Renders the table as it looked at the time of an earlier commit.

## Development

```bash
python3 -m pytest tests/ -v    # unit tests (development only, not in the workflow)
```

All paths come from `src/config.py` (single source of truth). Architecture
details: see `AGENTS.md`.

## Landing page on GitHub Pages

The landing page is live: **[dneuhaus76.github.io/NIST-NVD-Tracker](https://dneuhaus76.github.io/NIST-NVD-Tracker/)**

Deployment runs automatically: `.github/workflows/run-tracker.yml` renders the
page from the committed tables and deploys it to GitHub Pages (source: *GitHub
Actions*). `html/index.html` stays out of git; every run rebuilds it.

`html/index.html` is pure static HTML with no JavaScript dependency - it can
also be opened locally or hosted on any other static host.

## License

| License | NIST-NVD-Tracker |
| :--- | :---: |
| [Apache-2.0](LICENSE) (permissive + patent grant) — keep notices; state changes in modified files.<br><br>Copyright (C) 2026 Daniel Neuhaus | ![delta](_assets/delta.jpg) |