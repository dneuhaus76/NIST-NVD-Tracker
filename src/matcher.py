"""Local CPE matcher: match products against the SQLite index.

Reads products.csv, queries the index for each (vendor, product), and
applies version-range checks to determine which CVEs apply.
"""

import contextlib
import csv
import os
import re
import sqlite3

from config import INDEX_DB, PRODUCTS_CSV


def query_index(vendor: str, product: str) -> list[dict]:
    """Query the index for all CVEs matching a vendor/product pair."""
    if not os.path.exists(INDEX_DB):
        raise RuntimeError(f"Index not found: {INDEX_DB}. Run tracker.py run first.")
    with contextlib.closing(sqlite3.connect(INDEX_DB)) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(
            "SELECT * FROM cpe_index WHERE vendor = ? AND product = ?",
            (vendor.lower(), product.lower()),
        )
        rows = [dict(r) for r in cur.fetchall()]
    return rows


def load_products(path: str | None = None) -> list[dict[str, str]]:
    """Read a CSV with columns vendor,product,version. Return list of dicts.

    Default path comes from config (SSOT), not the CWD-relative name.
    """
    path = path or PRODUCTS_CSV
    if not os.path.exists(path):
        raise FileNotFoundError(f"Product file not found: {path}")
    products = []
    with open(path, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        required = {"vendor", "product", "version"}
        if reader.fieldnames is None or not required.issubset(set(reader.fieldnames)):
            raise ValueError(f"CSV must have columns: {', '.join(sorted(required))}")
        for i, row in enumerate(reader, start=2):
            vendor = (row["vendor"] or "").strip()
            product = (row["product"] or "").strip()
            version = (row["version"] or "").strip()
            if not vendor or not product:
                raise ValueError(f"Row {i}: vendor and product must not be empty")
            products.append({"vendor": vendor, "product": product, "version": version})
    if not products:
        raise ValueError(f"No products found in {path}")
    return products


def _parse_version(v: str) -> tuple[list[int], str] | None:
    """Parse a version string into (numeric parts, suffix). Return None if unparseable.

    The suffix keeps the text after the numeric part, e.g. "8.8.9rc1" ->
    ([8, 8, 9], "rc1"). Dropping the suffix would make different releases
    look identical; a missing suffix counts as lower than any present one.
    """
    v = v.strip()
    if not v:
        return None
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return None
    try:
        parts = [int(p) for p in m.group(1).split(".")]
    except ValueError:
        return None
    suffix = m.group(2).lstrip("-_.")
    return (parts, suffix)


def _pad_numbers(a: list[int], b: list[int]) -> tuple[list[int], list[int]]:
    """Zero-pad two numeric version lists to the same length."""
    max_len = max(len(a), len(b))
    return a + [0] * (max_len - len(a)), b + [0] * (max_len - len(b))


def _compare_versions(v1: str, v2: str) -> int | None:
    """Compare two version strings. Return -1, 0, 1, or None if unparseable.

    Numeric parts compare component-wise; the suffix breaks ties and is
    compared as a string (missing suffix = lower).
    """
    p1 = _parse_version(v1)
    p2 = _parse_version(v2)
    if p1 is None or p2 is None:
        return None
    n1, s1 = p1
    n2, s2 = p2
    n1, n2 = _pad_numbers(n1, n2)
    if n1 != n2:
        return -1 if n1 < n2 else 1
    if s1 == s2:
        return 0
    if not s1:
        return -1
    if not s2:
        return 1
    # Both have a suffix: compare as strings (release labels like "rc" sort by name).
    return -1 if s1 < s2 else 1


def _version_in_range(installed: str, row: dict) -> bool:
    """Check if installed version falls within the CVE's version range.

    If no range fields are set, the CVE applies to all versions.
    Version "*" means "any version" (CPE wildcard) and matches every range.
    Falls back to string comparison for unparseable versions.
    """
    # CPE wildcard: "*" in the version field means any version.
    if installed.strip() == "*":
        return True

    vsi = row.get("version_start_inc", "")
    vsei = row.get("version_end_inc", "")
    vse = row.get("version_start_exc", "")
    vsee = row.get("version_end_exc", "")

    # No range constraints: matches all versions
    if not vsi and not vsei and not vse and not vsee:
        return True

    # Check lower bound
    if vsi:
        cmp = _compare_versions(installed, vsi)
        if cmp is None:
            # Fallback: string comparison
            if installed < vsi:
                return False
        elif cmp < 0:
            return False

    if vse:
        cmp = _compare_versions(installed, vse)
        if cmp is None:
            if installed <= vse:
                return False
        elif cmp <= 0:
            return False

    # Check upper bound
    if vsee:
        cmp = _compare_versions(installed, vsee)
        if cmp is None:
            if installed >= vsee:
                return False
        elif cmp >= 0:
            return False

    if vsei:
        cmp = _compare_versions(installed, vsei)
        if cmp is None:
            if installed > vsei:
                return False
        elif cmp > 0:
            return False

    return True


def match_products(products: list[dict[str, str]] | None = None) -> list[dict]:
    """Match products against the index. Return list of matching entries.

    Each entry: {cve_id, vendor, product, version, severity, cvss_score, description}
    """
    if products is None:
        products = load_products()

    results = []
    seen: set[tuple[str, str, str]] = set()  # (vendor, product, cve_id) to dedupe

    for p in products:
        vendor = p["vendor"]
        product = p["product"]
        version = p["version"]

        rows = query_index(vendor, product)
        for row in rows:
            key = (vendor, product, row["cve_id"])
            if key in seen:
                continue
            if not _version_in_range(version, row):
                continue
            seen.add(key)
            results.append({
                "cve_id": row["cve_id"],
                "vendor": vendor,
                "product": product,
                "version": version,
                "severity": row.get("severity", "N/A"),
                "cvss_score": row.get("cvss_score"),
                "description": row.get("description", ""),
            })

    return results
