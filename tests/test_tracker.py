"""Unit tests for the NVD Tracker. Development only - not part of GitHub Actions.

Run: python3 -m pytest tests/ -v   (from the project root)

Design: tests use the existing data/index.db when it is present (fast, no
downloads). If the DB is missing, tests that need it are skipped with a clear
message. One test is expected to FAIL on purpose (marked xfail): it documents
a known bug so we see it in every run until it is fixed.
"""

import os
import sqlite3
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from config import INDEX_DB  # noqa: E402
from matcher import _compare_versions, _version_in_range  # noqa: E402

DB_EXISTS = os.path.exists(INDEX_DB)
needs_db = pytest.mark.skipif(not DB_EXISTS, reason=f"index.db missing at {INDEX_DB}; run tracker.py first")


# ---------------------------------------------------------------------------
# Version comparison (pure logic, no DB needed) - working examples
# ---------------------------------------------------------------------------

def test_compare_equal_versions():
    assert _compare_versions("8.8.9", "8.8.9") == 0


def test_compare_numeric_not_string():
    # Numeric compare: 8.8.10 > 8.8.9 (string compare would say the opposite)
    assert _compare_versions("8.8.10", "8.8.9") == 1


def test_compare_padding():
    assert _compare_versions("1.0", "1.0.0") == 0


def test_compare_unparseable_returns_none():
    assert _compare_versions("abc", "8.8.9") is None


# ---------------------------------------------------------------------------
# Version range logic (pure logic, no DB needed) - working examples
# ---------------------------------------------------------------------------

def test_range_no_bounds_matches_all():
    assert _version_in_range("1.2.3", {}) is True


def test_range_end_excluding_is_exclusive():
    row = {"version_end_exc": "8.8.9"}
    assert _version_in_range("8.8.8", row) is True
    assert _version_in_range("8.8.9", row) is False


def test_range_end_including_is_inclusive():
    row = {"version_end_inc": "8.8.9"}
    assert _version_in_range("8.8.9", row) is True


def test_range_start_including_lower_bound():
    row = {"version_start_inc": "9.34"}
    assert _version_in_range("9.34", row) is True
    assert _version_in_range("9.33", row) is False


def test_range_wildcard_version_matches_any():
    # CPE semantics: version "*" means any version.
    row = {"version_start_inc": "9.34"}
    assert _version_in_range("*", row) is True


# ---------------------------------------------------------------------------
# KNOWN BUG - expected to fail (xfail). Remove the marker when fixed.
# ---------------------------------------------------------------------------

@pytest.mark.xfail(reason="Known bug: version suffix comparison treats 'rc1' as higher than a plain release; CPE spec says the opposite. Documents the gap.", strict=True)
def test_known_bug_suffix_order():
    # CPE semantics: 8.8.9rc1 (release candidate) < 8.8.9 (final release).
    # Current code returns 1 here (suffix sorts higher). When fixed, this
    # test passes and the xfail marker can be removed.
    assert _compare_versions("8.8.9rc1", "8.8.9") == -1


# ---------------------------------------------------------------------------
# DB-backed tests (use existing data/index.db, no downloads, repeatable)
# ---------------------------------------------------------------------------

@needs_db
def test_db_has_index_tables():
    conn = sqlite3.connect(INDEX_DB)
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    assert "cpe_index" in tables
    assert "cve_details" in tables


@needs_db
def test_db_search_7zip_2409():
    # Working example from AGENTS.md: 7-zip 24.09 must match live NVD (15 CVEs).
    import web
    hits = {x["cve_id"] for x in web.query_search("cpe", "cpe:2.3:a:7-zip:7-zip:24.09:*:*:*:*:*:*:*")}
    assert len(hits) == 15, f"expected 15 CVEs like live NVD, got {len(hits)}"


@needs_db
def test_db_search_notepad_889():
    # Working example from AGENTS.md: notepad++ 8.8.9 -> 5 CVEs (live check 2026-12-05).
    import web
    hits = {x["cve_id"] for x in web.query_search("cpe", "cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.8.9:*:*:*:*:*:*:*")}
    assert len(hits) == 5, f"expected 5 CVEs like live NVD, got {len(hits)}"


@needs_db
def test_db_search_wildcard_version():
    # 7-zip with version "*" must return all indexed 7-zip/7-zip CVEs.
    import web
    conn = sqlite3.connect(INDEX_DB)
    try:
        expected = {r[0] for r in conn.execute("SELECT DISTINCT cve_id FROM cpe_index WHERE vendor='7-zip' AND product='7-zip'")}
    finally:
        conn.close()
    hits = {x["cve_id"] for x in web.query_search("cpe", "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*", limit=1000)}
    assert hits == expected


@needs_db
def test_db_missing_product_returns_empty():
    import web
    hits = web.query_search("cpe", "cpe:2.3:a:no-such-vendor-xyz:no-such-product-xyz:1.0:*:*:*:*:*:*:*")
    assert hits == []


@needs_db
def test_products_csv_readable():
    # The input file must exist and have the required columns.
    import csv
    from config import PRODUCTS_CSV
    assert os.path.exists(PRODUCTS_CSV), f"input file missing: {PRODUCTS_CSV}"
    with open(PRODUCTS_CSV, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        assert {"vendor", "product", "version"} <= set(reader.fieldnames or [])

# --- render.py: product badge with change markers ---

def test_change_label_unchanged():
    from render import _change_label, _change_class
    assert _change_label(6, 0, 0) == "[6]"
    assert _change_class(0, 0) == ""


def test_change_label_added_red():
    from render import _change_label, _change_class
    assert _change_label(6, 6, 0) == "[+6 (6)]"
    assert _change_class(6, 0) == "chg-added"


def test_change_label_removed_green():
    from render import _change_label, _change_class
    assert _change_label(4, 0, 2) == "[-2 (4)]"
    assert _change_class(0, 2) == "chg-removed"


def test_change_label_both_shows_both():
    from render import _change_label, _change_class
    assert _change_label(7, 2, 1) == "[+2 / -1 (7)]"
    assert _change_class(2, 1) == "chg-both"


def test_render_html_badge_in_summary():
    from render import render_html
    entries = [
        {"cve_id": "CVE-1", "vendor": "a", "product": "b", "version": "1.0",
         "severity": "HIGH", "cvss_score": 8.0, "description": "x"},
        {"cve_id": "CVE-2", "vendor": "a", "product": "b", "version": "1.0",
         "severity": "LOW", "cvss_score": 3.0, "description": "y"},
    ]
    diff = {
        "added": [entries[0]],
        "removed": [],
        "unchanged": [entries[1]],
    }
    doc = render_html(entries, diff)
    assert "[+1 (2)]" in doc
    assert "chg-added" in doc


def test_render_html_removed_badge():
    from render import render_html
    entries = [
        {"cve_id": "CVE-1", "vendor": "a", "product": "b", "version": "1.0",
         "severity": "HIGH", "cvss_score": 8.0, "description": "x"},
    ]
    diff = {
        "added": [],
        "removed": [{"cve_id": "CVE-9", "vendor": "a", "product": "b", "version": "1.0"}],
        "unchanged": entries,
    }
    doc = render_html(entries, diff)
    assert "[-1 (1)]" in doc
    assert "chg-removed" in doc
