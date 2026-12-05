"""NIST-NVD-Tracker CLI.

One run: download feeds, match products, write tables, diff, commit, render.

Usage:
  python tracker.py                 # full run
  python tracker.py approve CVE-... # mark a CVE approved
  python tracker.py unapprove CVE-..# remove approval
  python tracker.py no-fetch        # re-diff and render from existing tables
"""

import argparse
import datetime
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import download  # noqa: E402
import matcher  # noqa: E402
import diff_engine  # noqa: E402
import git_repo  # noqa: E402
import render  # noqa: E402

from config import (
    CURRENT_TABLE as CURRENT,
    PREVIOUS_TABLE as PREVIOUS,
    DIFF_TABLE as DIFF,
    APPROVALS_FILE as APPROVALS,
    PRODUCTS_CSV,
)


def do_approve(cve_id: str) -> int:
    """Add a CVE to approvals. Return count of entries affected."""
    approvals = diff_engine.load_approvals(APPROVALS)
    if cve_id in approvals:
        raise RuntimeError(f"{cve_id} is already approved.")
    approvals[cve_id] = True
    diff_engine.save_approvals(approvals, APPROVALS)

    # Re-diff so the approval takes effect immediately.
    diff_engine.run_diff(CURRENT, PREVIOUS, DIFF, APPROVALS)
    git_repo.init_repo()
    git_repo.commit_all(f"approve: {cve_id}")
    render.main([])
    return 1


def do_unapprove(cve_id: str) -> int:
    """Remove a CVE from approvals."""
    approvals = diff_engine.load_approvals(APPROVALS)
    if cve_id not in approvals:
        raise RuntimeError(f"{cve_id} is not approved.")
    del approvals[cve_id]
    diff_engine.save_approvals(approvals, APPROVALS)

    diff_engine.run_diff(CURRENT, PREVIOUS, DIFF, APPROVALS)
    git_repo.init_repo()
    git_repo.commit_all(f"unapprove: {cve_id}")
    render.main([])
    return 1


def do_run(products_path: str = PRODUCTS_CSV, use_api: bool = False, full_rebuild: bool = False) -> dict:
    """Full run: download feeds, match, write tables, diff, commit, render."""
    print("Step 1: Loading products ...")
    products = matcher.load_products(products_path)

    print("Step 2: Ensuring index is fresh ...")
    download.ensure_fresh(products, use_api=use_api, full_rebuild=full_rebuild)

    print("Step 3: Matching products ...")
    entries = matcher.match_products(products)
    print(f"  {len(entries)} vulnerabilities found for {len(products)} products")

    # Rotate current -> previous atomically; copyfile can leave a half file.
    if os.path.exists(CURRENT):
        tmp_prev = PREVIOUS + ".tmp"
        shutil.copyfile(CURRENT, tmp_prev)
        os.replace(tmp_prev, PREVIOUS)
    diff_engine.save_table(CURRENT, entries)

    diff = diff_engine.run_diff(CURRENT, PREVIOUS, DIFF, APPROVALS)
    print(
        f"  {len(entries)} vulns | "
        f"{len(diff['added'])} added, {len(diff['removed'])} removed"
    )

    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    git_repo.init_repo()
    commit_hash = git_repo.commit_all(f"run: {stamp}")
    print(f"  committed {commit_hash[:8]}")

    render.main([])
    return diff


def main(argv=None):
    parser = argparse.ArgumentParser(description="NIST-NVD-Tracker")
    sub = parser.add_subparsers(dest="cmd")

    p_run = sub.add_parser("run", help="full run (default)")
    p_run.add_argument("--products", default=PRODUCTS_CSV)
    p_run.add_argument("--api", action="store_true", help="also query NVD API per product (slow: ~13s each)")
    p_run.add_argument("--full-rebuild", action="store_true", help="download all feeds fresh and rebuild the index (GitHub Actions mode; also via env NVD_FULL_REBUILD=1)")

    p_appr = sub.add_parser("approve", help="mark a CVE approved")
    p_appr.add_argument("cve_id")

    p_unappr = sub.add_parser("unapprove", help="remove approval for a CVE")
    p_unappr.add_argument("cve_id")

    sub.add_parser("no-fetch", help="re-diff and render from existing tables")

    args = parser.parse_args(argv)

    if args.cmd == "approve":
        try:
            do_approve(args.cve_id)
            print(f"Approved {args.cve_id}")
        except RuntimeError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
    elif args.cmd == "unapprove":
        try:
            do_unapprove(args.cve_id)
            print(f"Removed approval for {args.cve_id}")
        except RuntimeError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
    elif args.cmd == "no-fetch":
        diff = diff_engine.run_diff(CURRENT, PREVIOUS, DIFF, APPROVALS)
        git_repo.init_repo()
        git_repo.commit_all("run: no-fetch")
        render.main([])
        print(f"  {len(diff['added'])} added, {len(diff['removed'])} removed")
    else:
        products = getattr(args, "products", PRODUCTS_CSV)
        use_api = getattr(args, "api", False)
        full_rebuild = getattr(args, "full_rebuild", False)
        do_run(products, use_api=use_api, full_rebuild=full_rebuild)


if __name__ == "__main__":
    main()
