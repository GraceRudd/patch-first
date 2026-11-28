"""Build the committed files the web app reads: app/data/score_table.parquet + metadata.json.

Usage:  python scripts/build_app_bundle.py   (after score_cves.py)

Only the columns the app needs are kept, so the deployed app loads quickly and
never makes a network call.
"""

import gzip
import json
import re
import sys
from datetime import datetime, timezone

import pandas as pd

from patchfirst import epss, labels, paths

COLUMNS = ["cve_id", "exploit_probability", "percentile", "cvss_score", "cvss_AV", "in_kev",
           "epss", "top_features"]


def epss_score_date(path) -> str:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        header = fh.readline()
    m = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", header)
    return m.group(1) if m else "unknown"


def main() -> int:
    scores = pd.read_parquet(paths.PROCESSED / "scores.parquet")
    epss_path = paths.EPSS_DIR / "epss_scores-current.csv.gz"
    current = epss.read_snapshot(epss_path)
    scores["epss"] = scores["cve_id"].map(current)
    scores["top_features"] = scores["top_features"].map(
        lambda fs: json.dumps([dict(f) for f in fs]) if fs is not None else "[]")

    paths.APP_DATA.mkdir(parents=True, exist_ok=True)
    scores[COLUMNS].to_parquet(paths.SCORE_TABLE, index=False, compression="zstd")

    kev = labels.load_kev(paths.KEV_FILE)
    meta = {
        "built_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cves_scored": int(scores["exploit_probability"].notna().sum()),
        "kev_as_of": str(kev["kev_date"].max().date()),
        "epss_as_of": epss_score_date(epss_path),
    }
    paths.APP_METADATA.write_text(json.dumps(meta, indent=2), encoding="utf-8", newline="\n")
    size_mb = paths.SCORE_TABLE.stat().st_size / 1e6
    print(f"wrote {paths.SCORE_TABLE.relative_to(paths.ROOT).as_posix()} ({size_mb:.1f} MB), {meta}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
