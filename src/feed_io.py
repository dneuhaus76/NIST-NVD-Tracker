"""Feed downloads (network) and feed parsing (CPE extraction).

Downloads are transient: gz files live on disk only during a run.
Parsing streams the decompressed JSON so memory stays low even for
multi-hundred-MB yearly feeds.

Uses only the standard library.
"""

import gzip
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from collections.abc import Iterable

from config import (
    DATA_DIR, YEARLY_URL, DAILY_URL, MAX_RETRIES,
)


def _ensure_data_dir() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)


def _download(url: str, dest_gz: str) -> tuple[int, str]:
    """Download a .gz file with retry. Return (size_in_bytes, sha256_hex)."""
    last_err: Exception | None = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "NIST-NVD-Tracker/1.0"})
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = resp.read()
            sha = _sha256_bytes(data)
            with open(dest_gz, "wb") as f:
                f.write(data)
            return len(data), sha
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = e
            if attempt < MAX_RETRIES:
                time.sleep(2 ** attempt)
    raise RuntimeError(f"Download failed after {MAX_RETRIES} retries: {last_err}")


def _iter_feed_items(src_gz: str):
    """Yield each element of the feed's top-level vulnerabilities array.

    NVD feeds are pretty-printed JSON, so we cannot rely on one object per
    line. Instead we stream the decompressed text and use a brace counter
    (string-aware) to split complete objects out of the vulnerabilities
    array. Memory stays low even for multi-hundred-MB yearly feeds.

    Invariant: buf always starts at the first char of a top-level object
    inside the vulnerabilities array (state "object"), or holds text we are
    still scanning toward that point (state "seek"/"array").
    """
    decoder = json.JSONDecoder()
    buf = ""
    state = "seek"  # seek -> array -> object
    obj_start = 0   # index in buf where the current top-level object starts

    def _scan_object(buf, start):
        """Scan one complete JSON object starting at buf[start].

        Return (end_index_inclusive, new_state) or None if incomplete.
        Tracks depth from the opening brace; strings and escapes respected.
        """
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(buf)):
            ch = buf[i]
            if esc:
                esc = False
            elif in_str:
                if ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch in "{[":
                    depth += 1
                elif ch in "}]":
                    depth -= 1
                    if depth == 0 and ch == "}":
                        return (i, "array")
        return None

    with gzip.open(src_gz, "rt", encoding="utf-8") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            buf += chunk
            while True:
                if state == "seek":
                    pos = buf.find('"vulnerabilities"', obj_start)
                    if pos == -1:
                        # keep the tail so a split key is still found
                        drop = max(0, len(buf) - (1 << 16))
                        buf = buf[drop:]
                        obj_start = 0
                        break
                    open_pos = buf.find("[", pos)
                    if open_pos == -1:
                        break
                    state = "array"
                    buf = buf[open_pos + 1:]
                    obj_start = 0
                elif state == "array":
                    # skip whitespace, commas; stop at '{' or ']'
                    i = obj_start
                    while i < len(buf) and buf[i] in " \t\r\n,":
                        i += 1
                    if i >= len(buf):
                        obj_start = i
                        buf = ""
                        break
                    if buf[i] == "]":
                        return  # end of the array; done
                    if buf[i] != "{":
                        # unexpected content: skip to next '{'
                        nxt = buf.find("{", i)
                        if nxt == -1:
                            obj_start = i
                            break
                        obj_start = nxt
                        continue
                    obj_start = i
                # state == "object" (obj_start points at the opening brace)
                result = _scan_object(buf, obj_start)
                if result is None:
                    break  # incomplete; need more data
                end_i, new_state = result
                yield decoder.decode(buf[obj_start:end_i + 1])
                buf = buf[end_i + 1:]
                obj_start = 0
                state = new_state
            if not chunk:
                # EOF reached inside the loop; flush final object if complete
                if state == "object":
                    result = _scan_object(buf, obj_start)
                    if result is not None:
                        end_i, _ = result
                        yield decoder.decode(buf[obj_start:end_i + 1])
                break


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def _write_meta(meta_path: str, last_modified: str, gz_size: int, sha: str = "") -> None:
    content = (
        f"lastModifiedDate:{last_modified}\n"
        f"gzSize:{gz_size}\n"
        f"sha256:{sha}\n"
    )
    with open(meta_path, "w", encoding="utf-8") as f:
        f.write(content)


def _read_meta(meta_path: str) -> dict[str, str]:
    if not os.path.exists(meta_path):
        return {}
    result = {}
    with open(meta_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if ":" in line:
                k, v = line.split(":", 1)
                result[k] = v
    return result


def _head_check(url: str, meta_path: str) -> bool:
    """Compare HEAD response with local meta. Return True only if unchanged.

    On network errors return False so the caller treats the feed as changed
    and downloads it again. Returning True here would silently keep a stale
    index when the server is unreachable.
    """
    meta = _read_meta(meta_path)
    if not meta:
        return False
    try:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "NIST-NVD-Tracker/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            remote_len = resp.headers.get("Content-Length")
    except (urllib.error.URLError, TimeoutError) as e:
        print(f"  Warning: HEAD-check failed ({e}); treating feed as changed.")
        return False

    local_gz_size = meta.get("gzSize", "")
    if remote_len and local_gz_size and str(int(remote_len)) != local_gz_size:
        return False
    return True


def _download_yearly(year: int, force: bool = False) -> str | None:
    """Download a yearly feed to disk. Return gz path or None if unchanged."""
    url = YEARLY_URL.format(year=year)
    gz_path = os.path.join(DATA_DIR, f"nvdcve-2.0-{year}.json.gz")
    meta_path = os.path.join(DATA_DIR, f"nvdcve-2.0-{year}.meta")

    if not force and _head_check(url, meta_path):
        print(f"  Yearly {year}: unchanged, skipping.")
        return None

    print(f"  Downloading yearly feed {year} ...")
    gz_size, sha = _download(url, gz_path)
    _write_meta(meta_path, "", gz_size, sha)
    return gz_path


def _download_daily(force: bool = False) -> str | None:
    """Download the daily feed to disk. Return gz path or None if unchanged."""
    gz_path = os.path.join(DATA_DIR, "nvdcve-2.0-modified.json.gz")
    meta_path = os.path.join(DATA_DIR, "nvdcve-2.0-modified.meta")

    if not force and _head_check(DAILY_URL, meta_path):
        print("  Daily feed: unchanged, skipping.")
        return None

    print("  Downloading daily feed ...")
    gz_size, sha = _download(DAILY_URL, gz_path)
    _write_meta(meta_path, "", gz_size, sha)
    return gz_path


# ---------------------------------------------------------------------------
# CPE parsing helpers (feed objects -> index rows)
# ---------------------------------------------------------------------------

_CPE_ESCAPE_RE = re.compile(r'\\([!"+:#$%&\'()*+,./;=<>\[\]^`{|}~])')


def _unescape_cpe(s: str) -> str:
    """Unescape CPE 2.3 special characters (backslash escapes)."""
    return _CPE_ESCAPE_RE.sub(r'\1', s)


def _extract_cpe_fields(criteria: str) -> tuple[str, str] | None:
    """Parse vendor and product from a CPE 2.3 criteria string."""
    parts = criteria.split(":")
    if len(parts) < 6 or parts[2] != "a":
        return None
    vendor = _unescape_cpe(parts[3])
    product = _unescape_cpe(parts[4])
    if not vendor or not product:
        return None
    return (vendor, product)


def _extract_vuln_data(cve_obj: dict) -> tuple[str, str, float | None, str] | None:
    """Extract (cve_id, severity, cvss_score, description) from a CVE object."""
    cve_id = cve_obj.get("id", "")
    if not cve_id:
        return None

    severity = "N/A"
    cvss_score: float | None = None
    metrics = cve_obj.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            if score is not None:
                cvss_score = float(score)
            sev = data.get("baseSeverity")
            if sev:
                severity = sev.upper()
            break

    description = ""
    for d in cve_obj.get("descriptions", []):
        if d.get("lang") == "en":
            description = d.get("value", "")
            break

    return (cve_id, severity, cvss_score, description)


def _extract_cpe_matches(cve_obj: dict) -> list[dict]:
    """Extract all vulnerable cpeMatch entries from a CVE's configurations tree.

    Entries with vulnerable=false mark non-vulnerable configurations and must
    not enter the index, or they cause false positives against NVD live data.
    """
    matches = []
    for config in cve_obj.get("configurations", []):
        for node in config.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable", True):
                    continue
                matches.append(m)
    return matches


def _feed_to_rows(items: Iterable[dict]) -> list[tuple]:
    """Convert vulnerability items (from a feed) into index rows."""
    rows = []
    for v in items:
        cve_obj = v.get("cve", {})
        vuln = _extract_vuln_data(cve_obj)
        if vuln is None:
            continue
        cve_id, severity, cvss_score, description = vuln

        match_idx = 0
        for m in _extract_cpe_matches(cve_obj):
            fields = _extract_cpe_fields(m.get("criteria", ""))
            if fields is None:
                continue
            vendor, product = fields
            vsi = m.get("versionStartIncluding") or ""
            vei = m.get("versionEndIncluding") or ""
            vse = m.get("versionStartExcluding") or ""
            vee = m.get("versionEndExcluding") or ""
            # Exact-version CPE: no range fields, version is in criteria part[5]
            if not any((vsi, vei, vse, vee)):
                crit_parts = m.get("criteria", "").split(":")
                ver_field = crit_parts[5] if len(crit_parts) > 5 else "*"
                if ver_field not in ("*", "-"):
                    vsi = vei = ver_field  # exact match: start == end
            rows.append((
                vendor, product, cve_id, severity, cvss_score, description,
                vsi, vei, vse, vee, match_idx,
            ))
            match_idx += 1
    return rows