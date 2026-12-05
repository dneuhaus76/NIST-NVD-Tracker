"""Diff engine: compare table.previous with table.current.

Produces table.diff with added, removed and unchanged entries.
Approved entries (from approvals.json) are excluded from added/removed.
"""

import json
import os

from config import (
    CURRENT_TABLE, PREVIOUS_TABLE, DIFF_TABLE, APPROVALS_FILE,
)


def load_table(path: str) -> list[dict]:
    """Load a table JSON file. Return an empty list if the file is absent."""
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_table(path: str, entries: list[dict]) -> None:
    """Write a table JSON file atomically."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def load_approvals(path: str = APPROVALS_FILE) -> dict[str, bool]:
    """Load the approvals file. Return empty dict if absent."""
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_approvals(approvals: dict[str, bool], path: str = APPROVALS_FILE) -> None:
    """Write the approvals file atomically."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(approvals, f, indent=2)
    os.replace(tmp, path)


def _key(entry: dict) -> tuple[str, str]:
    """Identity of an entry: CVE id + vendor/product."""
    return (entry.get("cve_id", ""), f"{entry.get('vendor', '')}/{entry.get('product', '')}")


def compute_diff(
    previous: list[dict],
    current: list[dict],
    approvals: dict[str, bool] | None = None,
) -> dict[str, list[dict]]:
    """Compare two entry lists.

    Return a dict with keys added, removed, unchanged.
    Approved CVEs never appear in added or removed.
    """
    if approvals is None:
        approvals = {}

    prev_by_key = {_key(e): e for e in previous}
    curr_by_key = {_key(e): e for e in current}

    added = []
    removed = []
    unchanged = []

    for key, entry in curr_by_key.items():
        if key not in prev_by_key:
            if entry.get("cve_id", "") in approvals:
                unchanged.append(entry)
            else:
                added.append(entry)
        else:
            unchanged.append(entry)

    for key, entry in prev_by_key.items():
        if key not in curr_by_key and entry.get("cve_id", "") not in approvals:
            removed.append(entry)

    return {"added": added, "removed": removed, "unchanged": unchanged}


def run_diff(
    current_path: str = CURRENT_TABLE,
    previous_path: str = PREVIOUS_TABLE,
    diff_path: str = DIFF_TABLE,
    approvals_path: str = APPROVALS_FILE,
) -> dict[str, list[dict]]:
    """Load both tables and approvals, compute the diff, write table.diff."""
    current = load_table(current_path)
    previous = load_table(previous_path)
    approvals = load_approvals(approvals_path)
    diff = compute_diff(previous, current, approvals)
    save_table(diff_path, diff)
    return diff
