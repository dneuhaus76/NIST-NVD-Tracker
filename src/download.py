"""Orchestration: decide download strategy, keep the index fresh.

Strategy (incremental):
  - HEAD-check all feeds; on change, re-download and upsert or rebuild.
  - Full rebuild mode for CI runners without persistent state.
Uses only the standard library.
"""

import datetime
import os
import time

from config import (
    DATA_DIR, INDEX_DB, YEARLY_URL, DAILY_URL, FIRST_YEAR, PACING_SECONDS,
)
from feed_io import _ensure_data_dir, _head_check, _download_yearly, _download_daily
from index_db import _full_rebuild, _upsert_feed
from nvd_api import _fetch_product_from_api, _upsert_api_results


def ensure_fresh(
    products: list[dict[str, str]] | None = None,
    use_api: bool = False,
    full_rebuild: bool | None = None,
) -> None:
    """Ensure the SQLite index is up to date.

    Full rebuild mode (`full_rebuild=True` or env NVD_FULL_REBUILD=1):
      Skip HEAD-checks, download all feeds fresh, rebuild the index.
      This is the mode for GitHub Actions: the runner has no persistent
      state, so a full rebuild (~2 min) keeps every run independent.

    Typical incremental run (2-3x/week): only daily changed -> ~5-10 s.
    """
    _ensure_data_dir()
    if full_rebuild is None:
        full_rebuild = os.environ.get("NVD_FULL_REBUILD", "") == "1"
    current_year = datetime.datetime.now().year
    years = list(range(FIRST_YEAR, current_year + 1))

    # --- Phase 1: HEAD checks (fast, ~4 requests) - skipped in full rebuild mode ---
    yearly_changed_years: list[int] = []
    daily_changed = False
    if not full_rebuild:
        print(f"  Checking feeds ({FIRST_YEAR}-{current_year}) ...")
        for year in years:
            url = YEARLY_URL.format(year=year)
            meta_path = os.path.join(DATA_DIR, f"nvdcve-2.0-{year}.meta")
            if not _head_check(url, meta_path):
                yearly_changed_years.append(year)

        daily_meta_path = os.path.join(DATA_DIR, "nvdcve-2.0-modified.meta")
        daily_changed = not _head_check(DAILY_URL, daily_meta_path)

    # --- Phase 2: Decide strategy ---
    needs_full_rebuild = full_rebuild or (not os.path.exists(INDEX_DB)) or bool(yearly_changed_years)

    if needs_full_rebuild:
        reason = "full rebuild mode" if full_rebuild else ("no index" if not os.path.exists(INDEX_DB) else f"yearly changed: {yearly_changed_years}")
        print(f"  Full rebuild needed (reason: {reason})")
        gz_paths: list[str] = []
        for year in years:
            gz_path = _download_yearly(year, force=full_rebuild)
            if gz_path is not None:
                gz_paths.append(gz_path)

        daily_gz = _download_daily(force=full_rebuild)
        if daily_gz is not None:
            gz_paths.append(daily_gz)

        if gz_paths:
            try:
                count = _full_rebuild(gz_paths)
                print(f"  Index rebuilt: {count} rows")
            finally:
                # Feeds are transient: remove them after import.
                for p in gz_paths:
                    if os.path.exists(p):
                        os.remove(p)
        else:
            raise RuntimeError("No feed data available. Cannot build index.")

    elif daily_changed:
        print("  Incremental update (daily feed changed)")
        daily_gz = _download_daily()
        if daily_gz is not None:
            try:
                count = _upsert_feed(daily_gz)
                print(f"  Upserted {count} rows")
            finally:
                if os.path.exists(daily_gz):
                    os.remove(daily_gz)

    else:
        print("  Index up to date. Nothing to do.")

    # --- Phase 3: API supplement (opt-in) ---
    if products is None or not use_api:
        return
    total_new = 0
    for i, p in enumerate(products):
        print(f"  [{i + 1}/{len(products)}] API: {p['vendor']}/{p['product']}")
        rows = _fetch_product_from_api(p["vendor"], p["product"], p["version"])
        n = _upsert_api_results(rows)
        total_new += n
        if i < len(products) - 1:
            time.sleep(PACING_SECONDS)
    print(f"  API update: {total_new} entries upserted")