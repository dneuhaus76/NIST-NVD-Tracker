# AGENTS.md

## Project Info

The main task of this project: check an input list daily against new vulnerabilities (downloaded NIST/NVD data). Write the difference to the last run as output in a simple form, for example HTML or Markdown.

## Role

Act as `/home/ai-agent/agent/skills/create-code/SKILL.md`

Follow these rules from that skill: architecture, modularization, guard clauses, error handling, resource cleanup, performance, structure, naming, one config point (SSOT), security.

## Required

**Env check:** At session start (first turn), run `bash /app/env-snapshot.sh` to ground yourself. No prompt needed.
Load `/home/ai-agent/agent/skills/INDEX.md` first. This is an instruction, not background.

## Global Rules

- **Language rule:** Never write the eszett character; use "ss" instead. No CJK characters in DE/EN texts.
- Search: use `fd` and `rg` where available.
- Skills: load only the matching skill. The index is already in context.
- Paths: file tools (read_file, write_file, edit_file, grep) do not expand `~`. Use absolute paths (`/home/ai-agent/...`). In bash, `~` is OK.
- **Do not read** `_arch/`

## Project Structure (Entry Points)

```
NIST-NVD-Tracker/
├── AGENTS.md          # this file: rules and entry points
├── products.csv       # INPUT FILE: list of products to watch (vendor,product,version)
├── src/               # all Python code
│   ├── tracker.py     # CLI entry point (run / approve / unapprove / no-fetch)
│   ├── web.py         # web UI for search against index.db. Start: python3 src/web.py [port]
│   ├── render.py      # renders html/index.html from the tables
│   ├── config.py      # SSOT: all paths and constants in one place
│   ├── download.py    # feed strategy (incremental vs. full rebuild)
│   ├── feed_io.py     # HTTP download, HEAD check, .gz unpack
│   ├── index_db.py    # build and update the SQLite index
│   ├── matcher.py     # product matching + version range logic
│   ├── nvd_api.py     # NVD API (cpeName lookup)
│   ├── diff_engine.py # diff previous vs. current + approvals
│   └── git_repo.py    # git as storage and history layer
├── output/            # runtime data, tracked in git (history)
│   ├── table.current  # current table (JSON)
│   ├── table.previous # previous table (for diff)
│   ├── table.diff     # diff result (JSON)
│   └── approvals.json # ignored CVEs (created on demand)
├── data/              # cache, not tracked: index.db, *.gz, web.log
├── html/              # generated landing page, gitignored; CI pushes it to the `pages` branch
└── _arch/             # old documents - DO NOT READ
```

### Important Commands

```bash
python3 src/tracker.py run                  # full run (incremental)
python3 src/tracker.py run --full-rebuild   # CI mode: load all feeds fresh
python3 src/tracker.py approve CVE-XXXX-YYYY
python3 src/tracker.py no-fetch             # diff + render only, from existing tables
python3 src/web.py [port]                   # web UI, default port 8765
```

Note: All paths come from `src/config.py` (SSOT). Do not hardcode paths in modules. GitHub Actions (`.github/workflows/run-tracker.yml`) calls `python src/tracker.py run --full-rebuild` with env `NVD_FULL_REBUILD=1`.

## Test for Development (development only, do not add to the GitHub workflow)

Example check for data correctness (live NIST vs. local DB):
When you search live on nvd.nist.gov for "cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.8.9:*:*:*:*:*:*:*" or "cpe:2.3:a:7-zip:7-zip:24.09:*:*:*:*:*:*:*", you should see the same result in our local DB (small differences are OK, because live data can update a few minutes earlier).

Input file with products to watch: `products.csv` (project root)

## Unit Tests

Design tests so that prepared "working examples" can be used. Also create at least one failing test case.

Test file: `tests/test_tracker.py`. Run with `python3 -m pytest tests/ -v` from the project root. Development only: the GitHub workflow does not run these tests. The tests use the existing `data/index.db` (read-only, no downloads), so they are fast (<1 s) and repeatable. If the DB is missing, DB tests skip with a clear message. One test is marked `xfail` (strict): it documents a known bug and fails on purpose until the bug is fixed - then remove the marker.