"""Attach historical EPSS scores without look-ahead."""

import gzip
from pathlib import Path

import pandas as pd


def read_snapshot(path: Path) -> pd.Series:
    """EPSS daily CSV: a '#model_version...' comment line, then cve,epss,percentile."""
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        snap = pd.read_csv(fh, comment="#", usecols=["cve", "epss"])
    return snap.set_index("cve")["epss"]


def first_score_after_publication(cves: pd.DataFrame, snapshots: dict[str, Path],
                                  max_lookahead: int = 4) -> pd.Series:
    """For each CVE, the EPSS score from the first snapshot on/after its publication date.

    If a CVE isn't in that snapshot yet (EPSS can lag a few days), the next
    snapshots are tried, up to max_lookahead. CVEs never found stay NaN.
    """
    dates = sorted(snapshots)
    loaded = {d: read_snapshot(snapshots[d]) for d in dates}
    stamps = pd.to_datetime(pd.Series(dates))
    first_idx = stamps.searchsorted(cves["published"], side="left")
    out = pd.Series(float("nan"), index=cves.index)
    for row, start, cve in zip(cves.index, first_idx, cves["cve_id"]):
        for d in dates[start:start + max_lookahead]:
            if cve in loaded[d].index:
                out[row] = loaded[d][cve]
                break
    return out
