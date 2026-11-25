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

# Historical EPSS snapshots: candidate split cutoffs (final choice made after exploration).
EPSS_SNAPSHOT_DATES = (
    "2022-01-01",
    "2023-01-01",
    "2024-01-01",
    "2025-01-01",
    "2026-01-01",
)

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
