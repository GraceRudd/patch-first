"""All tunable numbers live here. design.md explains the why; this file holds the values."""

# --- Data sources ---------------------------------------------------------
# KEV started in Nov 2021; older CVEs were bulk-added at launch, so their
# "time to KEV" is meaningless. We only use CVEs published from this year on.
FIRST_CVE_YEAR = 2021
LAST_CVE_YEAR = 2026
NVD_YEARS = range(FIRST_CVE_YEAR, LAST_CVE_YEAR + 1)

NVD_FEED_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
NVD_META_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.meta"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz"
EPSS_CURRENT_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

# Historical EPSS snapshots: candidate split cutoffs (final choice made after exploration).
EPSS_SNAPSHOT_DATES = (
    "2022-01-01",
    "2023-01-01",
    "2024-01-01",
    "2025-01-01",
    "2026-01-01",
)

# Weekly EPSS snapshots across the test period, so each test CVE can be given
# the first EPSS score published after its CVE publication date.
EPSS_WEEKLY_START = "2025-01-01"
EPSS_WEEKLY_END = "2025-12-31"
EPSS_WEEKLY_STEP_DAYS = 7


def epss_snapshot_dates() -> list[str]:
    """Yearly snapshots plus weekly snapshots over the test period, sorted."""
    from datetime import date, timedelta

    start, end = date.fromisoformat(EPSS_WEEKLY_START), date.fromisoformat(EPSS_WEEKLY_END)
    weekly = []
    d = start
    while d <= end:
        weekly.append(d.isoformat())
        d += timedelta(days=EPSS_WEEKLY_STEP_DAYS)
    return sorted(set(EPSS_SNAPSHOT_DATES) | set(weekly))

# --- Labels and split ----------------------------------------------------------
# Exploited = added to KEV within this many days of NVD publication (zero-days,
# added before publication, count too). 90% of KEV additions happen within a year.
LABEL_WINDOW_DAYS = 365
TRAIN_END = "2023-12-31"   # train: published FIRST_CVE_YEAR .. TRAIN_END
VAL_END = "2024-12-31"     # validation: after TRAIN_END .. VAL_END
# test: after VAL_END .. (latest KEV date - LABEL_WINDOW_DAYS), so every test CVE
# has had a full window to be observed.

# Metric sources never used as features: CISA's ADP enrichment is applied
# preferentially to exploited CVEs, so its presence leaks the label.
LEAKY_METRIC_SOURCES = frozenset({"134c704f-9b21-4f2e-91b3-4a467353bcc0"})
NVD_SOURCE = "nvd@nist.gov"

RANDOM_SEED = 42

# --- Features and models ----------------------------------------------------
TOP_CNAS = 60            # assigners kept as their own category; the rest -> "other"
TOP_CWES = 40
TFIDF_MAX_FEATURES = 5000
TFIDF_MIN_DF = 5
LR_C_GRID = (0.03, 0.1, 0.3, 1.0)
HGB_GRID = ({"learning_rate": 0.05, "max_leaf_nodes": 15},
            {"learning_rate": 0.05, "max_leaf_nodes": 31},
            {"learning_rate": 0.1, "max_leaf_nodes": 15})
HGB_MAX_ITER = 400
OOF_FOLDS = 5

# --- Evaluation ---------------------------------------------------------------
PATCH_BUDGETS = (0.01, 0.02, 0.05, 0.10)   # share of all CVEs a team can patch
CVSS_HIGH = 7.0                            # "patch all highs and criticals" policy
BOOTSTRAP_ROUNDS = 500

# --- Context layer ------------------------------------------------------------
# Multipliers on exploit likelihood. Rules, not ML: there is no public ground
# truth for "exploited given this environment".
INTERNET_EXPOSED_MULT = 3.0     # applies only to network-reachable CVEs (CVSS AV:N)
ADMIN_PRIVILEGES_MULT = 2.0
SENSITIVE_DATA_MULT = 2.0
KEV_BASE_PRIORITY = 1.0         # already exploited in the wild: treat as certain
TOXIC_MIN_PERCENTILE = 95.0     # "likely exploited" for toxic-combination purposes
LIKELY_PERCENTILE = 90.0        # wording thresholds for plain-English reasons
VERY_LIKELY_PERCENTILE = 99.0
TOP_FEATURES_SHOWN = 3

# --- Web app limits -------------------------------------------------------------
MAX_INPUT_CHARS = 2_000_000     # pasted text; larger input is rejected, not truncated
MAX_CVES = 2_000                # unique CVE IDs per request
FINDINGS_SHOWN = 10             # client view: "patch these first"

# --- HTTP -------------------------------------------------------------------
USER_AGENT = "patch-first-research/0.1"
HTTP_TIMEOUT_SECONDS = 60
HTTP_RETRIES = 3
HTTP_BACKOFF_SECONDS = 5

# --- Trivy (demo scanner) ---------------------------------------------------
# Pinned after the March 2026 Trivy release compromise (CVE-2026-33634).
# Hashes copied from the official v0.76.2 checksums file; downloads must match.
TRIVY_VERSION = "0.76.2"
TRIVY_RELEASE_URL = "https://github.com/aquasecurity/trivy/releases/download/v{version}/{asset}"
TRIVY_ASSETS = {
    ("Windows", "AMD64"): ("trivy_0.76.2_windows-64bit.zip",
                           "691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6"),
    ("Darwin", "arm64"): ("trivy_0.76.2_macOS-ARM64.tar.gz",
                          "ae7ea358326960406b703c77b2ac490190797d80b306b5b50c2a27221da0a5b8"),
    ("Darwin", "x86_64"): ("trivy_0.76.2_macOS-64bit.tar.gz",
                           "e08bb9ea449ecf66c6bfb03cbb8697c503ff33d35fc585c9747e3eaeb7ed4c7b"),
    ("Linux", "x86_64"): ("trivy_0.76.2_Linux-64bit.tar.gz",
                          "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf"),
}
