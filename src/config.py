"""Central configuration: all paths and constants in one place (SSOT).

All modules import from here. No module defines its own paths.
Paths are absolute, derived from this file's location, so the tools work
from any working directory.
"""

import os

# Project root: config.py lives in src/, so go one level up.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_DIR = os.path.join(BASE_DIR, "data")
INDEX_DB = os.path.join(DATA_DIR, "index.db")

OUTPUT_DIR = os.path.join(BASE_DIR, "output")

CURRENT_TABLE = os.path.join(OUTPUT_DIR, "table.current")
PREVIOUS_TABLE = os.path.join(OUTPUT_DIR, "table.previous")
DIFF_TABLE = os.path.join(OUTPUT_DIR, "table.diff")
APPROVALS_FILE = os.path.join(OUTPUT_DIR, "approvals.json")
PRODUCTS_CSV = os.path.join(BASE_DIR, "products.csv")

# NVD feeds
FEED_BASE = "https://nvd.nist.gov/feeds/json/cve/2.0"
YEARLY_URL = f"{FEED_BASE}/nvdcve-2.0-{{year}}.json.gz"
DAILY_URL = f"{FEED_BASE}/nvdcve-2.0-modified.json.gz"

# NVD API (cpeName lookup). No token needed: 5 requests per minute limit.
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# First year we care about (older CVEs are rarely relevant for active products)
FIRST_YEAR = 2002
MAX_RETRIES = 3
PACING_SECONDS = 13  # stay under 5 req/min without token for API calls

# Web UI bind address. Default: local only. Override with env NVD_WEB_HOST
# (e.g. 0.0.0.0) to expose it in a trusted LAN. No auth or rate limit exists,
# so do not expose it to untrusted networks.
WEB_HOST = os.environ.get("NVD_WEB_HOST", "127.0.0.1")