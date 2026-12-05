"""Minimal web UI for querying the NVD index.

Usage: python3 web.py [port]
Default port: 8765
"""

import contextlib
import json
import os
import re
import sqlite3
import sys

import matcher
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

from config import INDEX_DB as DB_PATH, WEB_HOST


@contextlib.contextmanager
def _connect():
    """Open the index DB and always close it, even on errors."""
    conn = sqlite3.connect(DB_PATH)
    try:
        yield conn
    finally:
        conn.close()


CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _parse_port(argv: list[str]) -> int:
    """Read the port from argv[1]. Default 8765; fail early on bad input."""
    if len(argv) < 2:
        return 8765
    try:
        port = int(argv[1])
    except ValueError:
        raise SystemExit(f"Invalid port '{argv[1]}': must be an integer.")
    if not (1 <= port <= 65535):
        raise SystemExit(f"Invalid port {port}: must be between 1 and 65535.")
    return port


def _escape_like(term: str) -> str:
    """Escape LIKE wildcards in user input so % and _ stay literal."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_CPE_RE = re.compile(r"^cpe:2\.3:[aho]:([^:]+):([^:]+):([^:]*)(?::[^:]*){0,8}$")


def _parse_cpe_name(term: str) -> tuple[str, str, str] | None:
    """Parse a full CPE name. Return (vendor, product, version) or None.

    Unescapes CPE special chars ("\\+" -> "+"). Version "*" means "any".
    """
    m = _CPE_RE.match(term.strip())
    if not m:
        return None
    vendor, product, version = m.groups()
    un = lambda s: s.replace("\\+", "+").replace("\\&", "&").replace("\\#", "#")
    return un(vendor), un(product), version


def query_cve(cve_id: str) -> dict | None:
    """Query the DB for a single CVE. Return dict or None."""
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT cve_id, affected_json, configurations_json, metrics_json FROM cve_details WHERE cve_id = ?",
            (cve_id,),
        ).fetchone()
        if row is None:
            return None
        cpe_rows = conn.execute(
            "SELECT vendor, product, severity, cvss_score, description, version_start_inc, version_end_inc FROM cpe_index WHERE cve_id = ?",
            (cve_id,),
        ).fetchall()

    def _parse(json_text):
        try:
            return json.loads(json_text) if json_text else None
        except json.JSONDecodeError:
            return None  # corrupted stored JSON: show nothing, do not crash

    return {
        "cve_id": row["cve_id"],
        "affected": _parse(row["affected_json"]),
        "configurations": _parse(row["configurations_json"]),
        "metrics": _parse(row["metrics_json"]),
        "cpe_index": [dict(r) for r in cpe_rows],
    }


def query_product(vendor: str, product: str) -> list[dict]:
    """Query the DB for all CVEs matching vendor/product."""
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT cve_id, severity, cvss_score, description FROM cpe_index WHERE vendor = ? AND product = ? ORDER BY cvss_score DESC",
            (vendor.lower(), product.lower()),
        ).fetchall()
    return [dict(r) for r in rows]


def query_search(mode: str, term: str, limit: int = 200) -> list[dict]:
    """Search the index by mode: cve, product, description, or cpe.

    Returns up to `limit` rows from cpe_index (distinct CVEs).
    """
    term = term.strip()
    if not term:
        return []

    # Full CPE name input: parse it and use exact vendor/product lookup plus
    # version-range matching (same semantics as the live NVD API). A plain
    # LIKE on the stored JSON fails here: stored criteria escape "+" as "\\+"
    # and versions often appear as range bounds, not literals.
    if mode == "cpe":
        parsed = _parse_cpe_name(term)
        if parsed is not None:
            vendor, product, version = parsed
            rows = matcher.query_index(vendor, product)
            hits = [r for r in rows if matcher._version_in_range(version, r)]
            seen: set[str] = set()
            out: list[dict] = []
            for r in sorted(hits, key=lambda r: -(r.get("cvss_score") or 0)):
                if r["cve_id"] in seen:
                    continue
                seen.add(r["cve_id"])
                out.append({
                    "cve_id": r["cve_id"],
                    "vendor": vendor,
                    "product": product,
                    "severity": r.get("severity", ""),
                    "cvss_score": r.get("cvss_score"),
                    "description": r.get("description", ""),
                })
                if len(out) >= limit:
                    break
            return out

    like = "%" + _escape_like(term.lower()) + "%"
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        if mode == "cve":
            rows = conn.execute(
                "SELECT cve_id, vendor, product, severity, cvss_score, description FROM cpe_index WHERE lower(cve_id) LIKE ? ESCAPE '\\' ORDER BY cve_id LIMIT ?",
                (like.upper(), limit),
            ).fetchall()
        elif mode == "product":
            # Accept both separators: "vendor/product" and "vendor, product"
            like = "%" + _escape_like(term.replace(",", "/").lower()) + "%"
            rows = conn.execute(
                "SELECT cve_id, vendor, product, severity, cvss_score, description FROM cpe_index WHERE lower(vendor || '/' || product) LIKE ? ESCAPE '\\' ORDER BY vendor, product, cvss_score DESC LIMIT ?",
                (like, limit),
            ).fetchall()
        elif mode == "description":
            rows = conn.execute(
                "SELECT cve_id, vendor, product, severity, cvss_score, description FROM cpe_index WHERE lower(description) LIKE ? ESCAPE '\\' ORDER BY cvss_score DESC LIMIT ?",
                (like, limit),
            ).fetchall()
        elif mode == "cpe":
            # Match against raw CPE criteria stored in configurations_json.
            # JSON escapes colons as \: -> also try the escaped form.
            like_esc = like.replace(":", "\\\\:")
            rows = conn.execute(
                "SELECT i.cve_id AS cve_id, i.vendor AS vendor, i.product AS product, i.severity AS severity, i.cvss_score AS cvss_score, i.description AS description FROM cpe_index i JOIN (SELECT cve_id FROM cve_details WHERE lower(configurations_json) LIKE ? ESCAPE '\\' OR lower(configurations_json) LIKE ? ESCAPE '\\' GROUP BY cve_id) d ON d.cve_id = i.cve_id ORDER BY i.cvss_score DESC LIMIT ?",
                (like, like_esc, limit),
            ).fetchall()
        else:
            return []
    return [dict(r) for r in rows]

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>NVD Tracker</title>
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', monospace; background: #1a1a2e; color: #e0e0e0; padding: 2rem; }
h1 { font-size: 1.4rem; margin-bottom: 1rem; color: #7fdbca; }
.search-box { display: flex; gap: 0.5rem; margin-bottom: 1.5rem; }
input[type=text] { flex: 1; padding: 0.6rem 0.8rem; border: 1px solid #333; border-radius: 4px; background: #16213e; color: #e0e0e0; font-size: 0.95rem; }
input[type=text]:focus { outline: none; border-color: #7fdbca; }
select { padding: 0.6rem 0.5rem; border: 1px solid #333; border-radius: 4px; background: #16213e; color: #e0e0e0; font-size: 0.95rem; cursor: pointer; }
select:focus { outline: none; border-color: #7fdbca; }
button { padding: 0.6rem 1.2rem; border: none; border-radius: 4px; background: #7fdbca; color: #1a1a2e; font-weight: bold; cursor: pointer; }
button:hover { background: #5ebfa8; }
.card { background: #16213e; border: 1px solid #333; border-radius: 6px; padding: 1rem; margin-bottom: 1rem; }
.card h2 { font-size: 1.1rem; color: #7fdbca; margin-bottom: 0.5rem; }
.badge { display: inline-block; padding: 0.15rem 0.5rem; border-radius: 3px; font-size: 0.8rem; font-weight: bold; margin-right: 0.4rem; }
.badge.CRITICAL { background: #e74c3c; color: #fff; }
.badge.HIGH { background: #e67e22; color: #fff; }
.badge.MEDIUM { background: #f1c40f; color: #000; }
.badge.LOW { background: #2ecc71; color: #000; }
table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
th, td { text-align: left; padding: 0.4rem 0.6rem; border-bottom: 1px solid #333; }
th { color: #7fdbca; font-weight: 600; }
tr:hover { background: #1a2744; }
pre { font-size: 0.75rem; overflow-x: auto; white-space: pre-wrap; word-break: break-all; color: #aaa; margin-top: 0.5rem; max-height: 300px; overflow-y: auto; }
.muted { color: #666; font-size: 0.85rem; }
.cpe-cell { margin: 0; max-height: none; white-space: pre-wrap; word-break: break-all; font-family: monospace; font-size: 0.72rem; color: #ccc; }
a { color: #6db3f2; text-decoration: none; }
a:hover { color: #9fd0ff; text-decoration: underline; }
#results { min-height: 10rem; }
</style>
</head>
<body>
<h1>NVD Tracker</h1>
<div class="search-box">
  <select id="mode" title="Search field">
    <option value="cve">CVE</option>
    <option value="product">Vendor,Product</option>
    <option value="description">Description</option>
    <option value="cpe">CPE</option>
  </select>
  <input type="text" id="q" placeholder="Search term..." autofocus>
  <button onclick="search()">Search</button>
</div>
<div id="results"><p class="muted">Enter a CVE ID or vendor,product to search (comma or slash).</p></div>

<script>
function esc(s) {
  const d = document.createElement('div');
  d.textContent = String(s == null ? '' : s);
  return d.innerHTML;
}

async function search() {
  const q = document.getElementById('q').value.trim();
  const mode = document.getElementById('mode').value;
  if (!q) return;
  const el = document.getElementById('results');
  el.innerHTML = '<p class="muted">Searching...</p>';

  let url, data;
  if (mode === 'cve' && /^CVE-\d{4}-\d{4,}$/.test(q.toUpperCase())) {
    // Exact CVE ID -> detail view
    const resp = await fetch('/api/cve?cve=' + encodeURIComponent(q.toUpperCase()));
    data = await resp.json();
    el.innerHTML = render(data, q);
    return;
  }
  const resp = await fetch('/api/search?mode=' + mode + '&q=' + encodeURIComponent(q));
  data = await resp.json();
  el.innerHTML = renderList(data, q);
}

function renderList(rows, q) {
  if (rows.error) return '<p class="muted">' + esc(rows.error) + '</p>';
  if (!Array.isArray(rows)) return '<p class="muted">Unknown response.</p>';
  if (!rows.length) return '<p class="muted">No results for "' + esc(q) + '".</p>';
  let html = '<div class="card"><h2>' + rows.length + ' CVEs (showing max. 200)</h2><table><tr><th>CVE</th><th>Vendor/Product</th><th>Severity</th><th>CVSS</th><th>Description</th></tr>';
  for (const r of rows) {
    const desc = r.description ? r.description.substring(0, 100) + '...' : '';
    html += '<tr><td><a href="#" data-cve="' + esc(r.cve_id) + '">' + esc(r.cve_id) + '</a></td><td>' + esc(r.vendor || '') + '/' + esc(r.product || '') + '</td><td>' + badge(r.severity) + '</td><td>' + esc(r.cvss_score || '') + '</td><td class="muted">' + esc(desc) + '</td></tr>';
  }
  html += '</table></div>';
  return html;
}

function openCve(cveId) {
  document.getElementById('mode').value = 'cve';
  document.getElementById('q').value = cveId;
  search();
}

function badge(sev) {
  if (!sev) return '';
  const allowed = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  const s = String(sev).toUpperCase();
  if (!allowed.includes(s)) return esc(sev);
  return '<span class="badge ' + s + '">' + s + '</span>';
}

function render(data, q) {
  if (data.error) return '<p class="muted">' + esc(data.error) + '</p>';

  // CVE view
  if (data.cve_id) {
    let html = '<div class="card"><h2>' + esc(data.cve_id) + '</h2>';
    if (data.metrics) {
      for (const [k, v] of Object.entries(data.metrics)) {
        if (Array.isArray(v)) {
          const scores = v.map(x => x.cvssData ? x.cvssData.baseScore : '?').join(', ');
          html += '<p>' + esc(k) + ': <b>' + esc(scores) + '</b></p>';
        }
      }
    }
    html += '</div>';

    if (data.cpe_index && data.cpe_index.length) {
      const cpeByProduct = {};
      for (const c of (data.configurations || [])) {
        for (const n of (c.nodes || [])) {
          for (const m of (n.cpeMatch || [])) {
            if (!m.vulnerable) continue;
            const parts = m.criteria.split(':');
            if (parts.length < 5) continue;
            const unesc = s => s.replace(/\\(.)/g, '$1').toLowerCase();
            const key = unesc(parts[3]) + '|' + unesc(parts[4]);
            (cpeByProduct[key] = cpeByProduct[key] || []).push(m.criteria);
          }
        }
      }
      html += '<div class="card"><h2>Affected Products (' + data.cpe_index.length + ')</h2><table><tr><th>Vendor</th><th>Product</th><th>Severity</th><th>CVSS</th><th>CPE Strings</th></tr>';
      for (const r of data.cpe_index) {
        const key = ((r.vendor || '') + '|' + (r.product || '')).replace(/\\(.)/g, '$1').toLowerCase();
        const cpes = cpeByProduct[key] || [];
        const cpeHtml = cpes.length
          ? '<pre class="cpe-cell">' + cpes.map(esc).join('\n') + '</pre>'
          : '<span class="muted">&ndash;</span>';
        html += '<tr><td>' + esc(r.vendor) + '</td><td>' + esc(r.product) + '</td><td>' + badge(r.severity) + '</td><td>' + esc(r.cvss_score || '') + '</td><td>' + cpeHtml + '</td></tr>';
      }
      html += '</table></div>';
    }

    if (data.affected) {
      html += '<div class="card"><h2>Affected (raw)</h2><pre>' + esc(JSON.stringify(data.affected, null, 2)) + '</pre></div>';
    }
    return html;
  }

  // Product view
  if (Array.isArray(data)) {
    if (!data.length) return '<p class="muted">No results.</p>';
    let html = '<div class="card"><h2>' + data.length + ' CVEs</h2><table><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>Description</th></tr>';
    for (const r of data) {
      const desc = r.description ? r.description.substring(0, 80) + '...' : '';
      html += '<tr><td><a href="#" data-cve="' + esc(r.cve_id) + '">' + esc(r.cve_id) + '</a></td><td>' + badge(r.severity) + '</td><td>' + esc(r.cvss_score || '') + '</td><td class="muted">' + esc(desc) + '</td></tr>';
    }
    html += '</table></div>';
    return html;
  }

  return '<p class="muted">Unknown response.</p>';
}

document.getElementById('q').addEventListener('keydown', e => { if (e.key === 'Enter') search(); });
document.getElementById('results').addEventListener('click', e => {
  const a = e.target.closest('a[data-cve]');
  if (!a) return;
  e.preventDefault();
  openCve(a.dataset.cve);
});
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(HTML.encode())
        elif parsed.path == "/api/cve":
            params = parse_qs(parsed.query)
            cve_id = params.get("cve", [""])[0].upper()
            if not CVE_RE.match(cve_id):
                body = json.dumps({"error": f"Invalid CVE format: {cve_id}"}).encode()
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            result = query_cve(cve_id)
            if result is None:
                body = json.dumps({"error": f"{cve_id} not found"}).encode()
            else:
                body = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/api/search":
            params = parse_qs(parsed.query)
            mode = params.get("mode", ["cve"])[0]
            q = params.get("q", [""])[0]
            results = query_search(mode, q)
            body = json.dumps(results).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/api/product":
            params = parse_qs(parsed.query)
            vendor = params.get("vendor", [""])[0]
            product = params.get("product", [""])[0]
            results = query_product(vendor, product)
            body = json.dumps(results).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass  # silence request logs


if __name__ == "__main__":
    port = _parse_port(sys.argv)
    print(f"NVD Tracker UI: http://{WEB_HOST}:{port}")
    # Bind local by default; override with env NVD_WEB_HOST (trusted LAN only,
    # no auth or rate limit exists).
    server = HTTPServer((WEB_HOST, port), Handler)
    server.serve_forever()
