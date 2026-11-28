"""Exploitation labels from CISA KEV and the time-based split."""

import json
from pathlib import Path

import pandas as pd

from patchfirst import config


def load_kev(path: Path) -> pd.DataFrame:
    rows = json.loads(path.read_text(encoding="utf-8"))["vulnerabilities"]
    kev = pd.DataFrame(rows)[["cveID", "dateAdded", "vendorProject", "product"]]
    kev = kev.rename(columns={"cveID": "cve_id", "dateAdded": "kev_date",
                              "vendorProject": "kev_vendor", "product": "kev_product"})
    kev["kev_date"] = pd.to_datetime(kev["kev_date"])
    return kev.drop_duplicates("cve_id")


def add_labels(cves: pd.DataFrame, kev: pd.DataFrame) -> pd.DataFrame:
    """Label = added to KEV within the window after publication (or before it)."""
    df = cves.merge(kev, on="cve_id", how="left")
    df["days_to_kev"] = (df["kev_date"] - df["published"]).dt.days
    df["exploited"] = (df["days_to_kev"] <= config.LABEL_WINDOW_DAYS).astype(int)
    return df


def label_cutoff(kev: pd.DataFrame) -> pd.Timestamp:
    """Latest publication date that has had a full label window observed."""
    return kev["kev_date"].max() - pd.Timedelta(days=config.LABEL_WINDOW_DAYS)


def assign_split(published: pd.Series, cutoff: pd.Timestamp) -> pd.Series:
    train_end, val_end = pd.Timestamp(config.TRAIN_END), pd.Timestamp(config.VAL_END)
    split = pd.Series("unlabeled", index=published.index)
    split[published <= train_end] = "train"
    split[(published > train_end) & (published <= val_end)] = "val"
    split[(published > val_end) & (published <= cutoff)] = "test"
    return split
