"""Render a static landing page (html/index.html) from the tables.

Reads table.current, table.diff, and approvals.json by default.
With --at <hash> it reads a historical table.current from that git commit.
"""

import argparse
import csv
import html
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import diff_engine  # noqa: E402
import git_repo  # noqa: E402
from config import (
    BASE_DIR, CURRENT_TABLE, DIFF_TABLE, APPROVALS_FILE, PRODUCTS_CSV, INDEX_DB,
)

HTML_OUT = os.path.join(BASE_DIR, "html", "index.html")
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"


def load_current(path: str = CURRENT_TABLE) -> list[dict]:
    return diff_engine.load_table(path)


def load_diff(path: str = DIFF_TABLE) -> dict[str, list[dict]]:
    if not os.path.exists(path):
        return {"added": [], "removed": [], "unchanged": []}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_approvals(path: str = APPROVALS_FILE) -> dict[str, bool]:
    return diff_engine.load_approvals(path)


def _cpe_map() -> dict[str, list[str]]:
    """Map cve_id -> vulnerable CPE criteria strings from index.db."""
    if not os.path.exists(INDEX_DB):
        return {}
    import sqlite3
    out: dict[str, list[str]] = {}
    try:
        conn = sqlite3.connect(f"file:{INDEX_DB}?mode=ro", uri=True)
        rows = conn.execute(
            "SELECT cve_id, configurations_json FROM cve_details"
        ).fetchall()
        conn.close()
    except sqlite3.Error:
        return {}
    for cve_id, cfg_json in rows:
        try:
            configs = json.loads(cfg_json) if cfg_json else []
        except (json.JSONDecodeError, TypeError):
            continue
        cpes: list[str] = []
        for config in configs:
            for node in config.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    if m.get("vulnerable", True) and m.get("criteria"):
                        cpes.append(m["criteria"])
        if cpes:
            out.setdefault(cve_id, []).extend(dict.fromkeys(cpes))
    return out


def _status_for(entry: dict, added_keys: set[tuple[str, str]], approvals: dict[str, bool]) -> str:
    """Label an entry by how it changed since the last commit."""
    if entry.get("cve_id", "") in approvals:
        return "approved"
    key = (entry.get("cve_id", ""), f"{entry.get('vendor', '')}/{entry.get('product', '')}")
    if key in added_keys:
        return "added"
    return "unchanged"


def load_products_csv(path: str = PRODUCTS_CSV) -> list[tuple[str, str, str]]:
    """Read products.csv and return list of (vendor, product, version) tuples."""
    if not os.path.exists(path):
        return []
    rows = []
    with open(path, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append((row["vendor"].strip(), row["product"].strip(), row["version"].strip()))
    return rows


def group_by_product(
    entries: list[dict], all_products: list[tuple[str, str, str]] | None = None
) -> dict[tuple[str, str, str], list[dict]]:
    """Group entries by (vendor, product, version). Keep insertion order."""
    groups: dict[tuple[str, str, str], list[dict]] = {}
    if all_products:
        for pk in all_products:
            groups.setdefault(pk, [])
    for e in entries:
        gk = (e.get("vendor", "?"), e.get("product", "?"), e.get("version", "?"))
        groups.setdefault(gk, []).append(e)
    return groups


def _group_key(entry: dict) -> tuple[str, str, str]:
    return (entry.get("vendor", "?"), entry.get("product", "?"), entry.get("version", "?"))


def _change_label(total: int, added: int, removed: int) -> str:
    """Badge text for one product group: total plus change markers."""
    if added == 0 and removed == 0:
        return f"[{total}]"
    parts = []
    if added:
        parts.append(f"+{added}")
    if removed:
        parts.append(f"-{removed}")
    return f"[{' / '.join(parts)} ({total})]"


def _change_class(added: int, removed: int) -> str:
    """CSS class for the badge: red on new vulns, green on removed ones."""
    if added and not removed:
        return "chg-added"
    if removed and not added:
        return "chg-removed"
    if added and removed:
        return "chg-both"
    return ""


def render_html(
    entries: list[dict],
    diff: dict[str, list[dict]],
    all_products: list[tuple[str, str, str]] | None = None,
    approvals: dict[str, bool] | None = None,
) -> str:
    """Build the full HTML document as a string."""
    if approvals is None:
        approvals = {}
    added_keys = {
        (a.get("cve_id", ""), f"{a.get('vendor', '')}/{a.get('product', '')}")
        for a in diff.get("added", [])
    }
    removed = diff.get("removed", [])
    groups = group_by_product(entries, all_products)
    cpe_map = _cpe_map()

    parts: list[str] = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en"><head><meta charset="utf-8">')
    parts.append("<meta name='viewport' content='width=device-width, initial-scale=1'>")
    parts.append("<title>NVD Tracker</title>")
    parts.append(_css())
    parts.append("</head><body>")
    parts.append("<h1>NVD Vulnerability Tracker</h1>")

    total = len(entries)
    new_count = len(diff.get("added", []))
    gone_count = len(removed)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    parts.append(
        f"<p class='summary'>{total} vulnerabilities &middot; "
        f"{new_count} new &middot; {gone_count} removed</p>"
    )
    parts.append(f"<p class='generated'>Generated at: {generated_at}</p>")

    for (vendor, product, version), vulns in groups.items():
        gk = (vendor, product, version)
        added_n = sum(1 for a in diff.get("added", []) if _group_key(a) == gk)
        removed_n = sum(1 for r in removed if _group_key(r) == gk)
        badge_cls = _change_class(added_n, removed_n)
        badge_txt = _change_label(len(vulns), added_n, removed_n)
        parts.append("<details>")
        parts.append(
            f"<summary><span class='p-info'><span class='p-name'>{html.escape(vendor)} / {html.escape(product)}</span>"
            f"<span class='p-ver'>v{html.escape(version)}</span></span>"
            f"<span class='p-badge {badge_cls}'>{badge_txt}</span></summary>"
        )
        parts.append("<table>")
        parts.append(
            "<tr><th>CVE</th><th>Severity</th><th>CVSS</th>"
            "<th>Description</th><th>Status</th><th>CPE</th></tr>"
        )
        for e in vulns:
            status = _status_for(e, added_keys, approvals)
            cvss = e.get("cvss_score")
            cvss_txt = f"{cvss:.1f}" if cvss is not None else "&ndash;"
            cpes = cpe_map.get(e.get("cve_id", ""), [])
            cpe_html = "<br>".join(html.escape(c) for c in cpes) if cpes else "&ndash;"
            parts.append(
                "<tr>"
                f"<td class='cve'><a href='{NVD_DETAIL_URL}{html.escape(e.get('cve_id', ''))}' "
                f"target='_blank' rel='noopener'>{html.escape(e.get('cve_id', ''))}</a></td>"
                f"<td>{html.escape(str(e.get('severity', 'N/A')))}</td>"
                f"<td>{cvss_txt}</td>"
                f"<td>{html.escape(e.get('description', ''))}</td>"
                f"<td class='st-{status}'>{status}</td>"
                f"<td class='cpe-cell'>{cpe_html}</td>"
                "</tr>"
            )
        parts.append("</table>")
        parts.append("</details>")

    if removed:
        parts.append("<h2>Removed since last run</h2>")
        parts.append("<table><tr><th>CVE</th><th>Product</th></tr>")
        for e in removed:
            prod = f"{e.get('vendor', '')}/{e.get('product', '')}:{e.get('version', '')}"
            parts.append(
                f"<tr><td class='cve'>{html.escape(e.get('cve_id', ''))}</td>"
                f"<td>{html.escape(prod)}</td></tr>"
            )
        parts.append("</table>")

    parts.append("</body></html>")
    return "\n".join(parts)


def _css() -> str:
    return """<style>
body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:1100px;color:#1a1a1a;padding:0 1rem}
h1{margin-bottom:.25rem}
.summary{color:#555;margin-top:0}
.generated{font-size:.8rem;color:#999;margin-top:-.75rem;font-family:monospace}
details{border:1px solid #ddd;border-radius:6px;padding:.5rem 1rem;margin:1rem 0;overflow-x:auto}
summary{cursor:pointer;font-weight:600;display:flex;align-items:center;gap:.75rem;padding:.25rem 0}
.p-info{display:flex;align-items:center;gap:.6rem}
.p-name{color:#1a1a1a}
.p-ver{font-family:monospace;font-size:.85rem;color:#666;background:#f2f2f2;border-radius:4px;padding:.1rem .5rem}
.p-badge{margin-left:auto;font-family:monospace;white-space:nowrap}
table{width:100%;border-collapse:collapse;margin-top:.75rem;font-size:.9rem}
th,td{text-align:left;padding:.4rem .5rem;border-bottom:1px solid #eee;vertical-align:top}
th{background:#f6f6f6}
.cve{font-family:monospace;white-space:nowrap}
td.cpe-cell{white-space:nowrap}
.cpe-cell{font-family:monospace;font-size:.75rem;color:#555}
.st-added{color:#b30000;font-weight:700}
.st-approved{color:#2e7d32}
.st-unchanged{color:#888}
.chg-added,.chg-both{color:#b30000;font-weight:700}
.chg-removed{color:#2e7d32;font-weight:700}
</style>"""


def render_at_hash(hash_: str, cwd: str = ".") -> str:
    """Render the historical table.current stored at a git commit."""
    raw = git_repo.show_table_at_hash(hash_, "output/table.current", cwd=cwd)
    entries = json.loads(raw)
    return render_html(entries, {"added": [], "removed": [], "unchanged": entries})


def main(argv=None):
    parser = argparse.ArgumentParser(description="Render the static landing page.")
    parser.add_argument("--at", metavar="HASH", help="render a historical commit")
    parser.add_argument("--out", default=HTML_OUT, help="output path")
    args = parser.parse_args(argv)

    if args.at:
        html_doc = render_at_hash(args.at)
    else:
        entries = load_current()
        diff = load_diff()
        approvals = load_approvals()
        all_products = load_products_csv()
        html_doc = render_html(entries, diff, all_products, approvals)

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(html_doc)
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
