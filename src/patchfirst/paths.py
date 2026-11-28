"""Project paths, built with pathlib so they work on Mac, Windows and Linux."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

DATA = ROOT / "data"
RAW = DATA / "raw"
PROCESSED = DATA / "processed"
MODELS = ROOT / "models"
REPORTS = ROOT / "reports"
FIGURES = REPORTS / "figures"
SAMPLES = ROOT / "samples"
TOOLS = ROOT / "tools"

APP_DATA = ROOT / "app" / "data"          # committed: what the deployed app reads
SCORE_TABLE = APP_DATA / "score_table.parquet"
APP_METADATA = APP_DATA / "metadata.json"

NVD_DIR = RAW / "nvd"
EPSS_DIR = RAW / "epss"
KEV_FILE = RAW / "kev" / "known_exploited_vulnerabilities.json"
MANIFEST = RAW / "manifest.json"
