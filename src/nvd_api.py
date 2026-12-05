"""NVD API supplement: cpeName lookups with pagination and retry.

Used only when use_api=True. No token needed (5 req/min limit, enforced by
the caller via PACING_SECONDS).
"""

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from config import NVD_API_URL, MAX_RETRIES
from feed_io import _extract_vuln_data
from index_db import _init_db, _connect


def _api_get(params: dict) -> dict:
    """GET the NVD API with retry. No token needed (5 req/min limit)."""
    url = f"{NVD_API_URL}?{urllib.parse.urlencode(params)}"
    last_err: Exception | None = None
    for attempt in range(1, MAX_RETRIES + 1):
        req = urllib.request.Request(url, headers={"User-Agent": "NIST-NVD-Tracker/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code == 429 or e.code >= 500:
                time.sleep(2 ** attempt * 5)
                continue
            if e.code == 404:
                return {"vulnerabilities": [], "totalResults": 0}
            raise RuntimeError(f"NVD API error {e.code}: {e.reason}") from e
        except (urllib.error.URLError, TimeoutError) as e:
            last_err = e
            time.sleep(2 ** attempt)
    raise RuntimeError(f"NVD API unreachable after {MAX_RETRIES} retries: {last_err}")


def _cpe_escape(value: str) -> str:
    """Escape special characters per CPE 2.3 spec."""
    escape_chars = set('#$%,:\\=?[]^`{|}+')
    return ''.join('\\' + c if c in escape_chars else c for c in value)


def _fetch_product_from_api(vendor: str, product: str, version: str) -> list[dict]:
    """Query the NVD API for vulnerabilities matching a specific CPE."""
    cpe = f"cpe:2.3:a:{_cpe_escape(vendor)}:{_cpe_escape(product)}:{_cpe_escape(version) if version else '*'}:*:*:*:*:*:*:*"
    page_size = 2000
    max_pages = 10  # safety cap: 20,000 results per product
    results = []
    start_index = 0
    for _ in range(max_pages):
        data = _api_get({"cpeName": cpe, "resultsPerPage": page_size, "startIndex": start_index})
        vulns = data.get("vulnerabilities", [])
        for item in vulns:
            cve_obj = item.get("cve", {})
            vuln = _extract_vuln_data(cve_obj)
            if vuln is None:
                continue
            cve_id, severity, cvss_score, description = vuln
            results.append({
                "vendor": vendor, "product": product, "cve_id": cve_id,
                "severity": severity, "cvss_score": cvss_score, "description": description,
                "version_start_inc": "", "version_end_inc": "",
                "version_start_exc": "", "version_end_exc": "",
            })
        total = data.get("totalResults", 0)
        start_index += page_size
        if start_index >= total or not vulns:
            break
    return results


def _upsert_api_results(rows: list[dict]) -> int:
    """Insert API results into the index. Return count inserted."""
    if not rows:
        return 0
    _init_db()
    with _connect() as conn:
        for r in rows:
            conn.execute(
                "INSERT OR REPLACE INTO cpe_index VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (r["vendor"], r["product"], r["cve_id"], r["severity"],
                 r["cvss_score"], r["description"],
                 r.get("version_start_inc", ""), r.get("version_end_inc", ""),
                 r.get("version_start_exc", ""), r.get("version_end_exc", ""), 0),
            )
        conn.commit()
    return len(rows)