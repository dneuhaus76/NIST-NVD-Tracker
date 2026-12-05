"""SQLite index: schema, full rebuild, incremental upsert.

The DDL lives in one constant so _init_db and _full_rebuild cannot drift
apart. All writes commit explicitly; connections close after each operation.
"""

import contextlib
import json
import os
import sqlite3

from config import DATA_DIR, INDEX_DB
from feed_io import _iter_feed_items, _feed_to_rows

BATCH_SIZE = 5000  # rows per SQLite executemany batch

# Single source of truth for the schema.
_SCHEMA = """
CREATE TABLE IF NOT EXISTS cpe_index (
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
    cpe_match_id INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (vendor, product, cve_id, cpe_match_id)
);
CREATE TABLE IF NOT EXISTS cve_details (
    cve_id TEXT PRIMARY KEY,
    affected_json TEXT,
    configurations_json TEXT,
    metrics_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_vendor_product ON cpe_index(vendor, product);
CREATE INDEX IF NOT EXISTS idx_cve ON cpe_index(cve_id);
"""


@contextlib.contextmanager
def _connect():
    """Open the index DB and always close it, even on errors."""
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(INDEX_DB)
    try:
        yield conn
    finally:
        conn.close()


def _init_db() -> None:
    """Create the index tables if they don't exist."""
    with _connect() as conn:
        conn.executescript(_SCHEMA)
        conn.commit()


def _extract_cve_details(cve_obj: dict) -> tuple[str, str | None, str | None, str | None]:
    """Extract (cve_id, affected_json, configurations_json, metrics_json) from a CVE object."""
    cve_id = cve_obj.get("id", "")
    affected = cve_obj.get("affected")
    configs = cve_obj.get("configurations")
    metrics = cve_obj.get("metrics")
    return (
        cve_id,
        json.dumps(affected) if affected else None,
        json.dumps(configs) if configs else None,
        json.dumps(metrics) if metrics else None,
    )


def _full_rebuild(gz_paths: list[str]) -> int:
    """Full rebuild: DROP + recreate index, stream feeds into the DB.

    Items are inserted in batches so memory stays low. Return row count.
    """
    with _connect() as conn:
        conn.execute("DROP TABLE IF EXISTS cpe_index")
        conn.execute("DROP TABLE IF EXISTS cve_details")
        conn.executescript(_SCHEMA)

        batch_rows: list[tuple] = []
        batch_details: list[tuple] = []
        for gz_path in gz_paths:
            for item in _iter_feed_items(gz_path):
                batch_rows.extend(_feed_to_rows([item]))
                batch_details.append(_extract_cve_details(item.get("cve", {})))
                if len(batch_rows) >= BATCH_SIZE:
                    conn.executemany(
                        "INSERT OR REPLACE INTO cpe_index VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        batch_rows,
                    )
                    conn.executemany(
                        "INSERT OR REPLACE INTO cve_details VALUES (?,?,?,?)",
                        batch_details,
                    )
                    batch_rows.clear()
                    batch_details.clear()
        if batch_rows:
            conn.executemany(
                "INSERT OR REPLACE INTO cpe_index VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                batch_rows,
            )
            conn.executemany(
                "INSERT OR REPLACE INTO main.cve_details VALUES (?,?,?,?)",
                batch_details,
            )
        # Without this commit the open transaction is rolled back on close()
        # and the rebuilt index would be empty.
        conn.commit()
        count = conn.execute("SELECT COUNT(*) FROM cpe_index").fetchone()[0]
    return count


def _upsert_feed(gz_path: str) -> int:
    """Incremental upsert from one feed file, streamed in batches. Return row count."""
    _init_db()
    count = 0
    with _connect() as conn:
        batch_rows: list[tuple] = []
        batch_details: list[tuple] = []
        for item in _iter_feed_items(gz_path):
            batch_rows.extend(_feed_to_rows([item]))
            batch_details.append(_extract_cve_details(item.get("cve", {})))
            if len(batch_rows) >= BATCH_SIZE:
                conn.executemany(
                    "INSERT OR REPLACE INTO cpe_index VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    batch_rows,
                )
                conn.executemany(
                    "INSERT OR REPLACE INTO cve_details VALUES (?,?,?,?)",
                    batch_details,
                )
                count += len(batch_rows)
                batch_rows.clear()
                batch_details.clear()
        if batch_rows:
            conn.executemany(
                "INSERT OR REPLACE INTO cpe_index VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                batch_rows,
            )
            conn.executemany(
                "INSERT OR REPLACE INTO cve_details VALUES (?,?,?,?)",
                batch_details,
            )
            count += len(batch_rows)
        conn.commit()
    return count