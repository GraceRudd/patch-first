"""Build the labeled CVE table: data/processed/cves.parquet (gitignored).

Usage:  python scripts/build_dataset.py

Every CVE published from FIRST_CVE_YEAR on gets publication-time fields, its
exploitation label and a split (train / val / test / unlabeled). Unlabeled
CVEs are too recent to label, but are still scored for the app.
"""

import sys

import pandas as pd

from patchfirst import config, labels, nvd, paths


def main() -> int:
    rows = []
    for year in config.NVD_YEARS:
        path = paths.NVD_DIR / f"nvdcve-2.0-{year}.json.gz"
        print(f"parse {path.name}")
        rows.extend(nvd.iter_feed(path))

    cves = pd.DataFrame(rows).drop_duplicates("cve_id")
    cves["published"] = pd.to_datetime(cves["published"])
    cves = cves[cves["published"].dt.year >= config.FIRST_CVE_YEAR]

    kev = labels.load_kev(paths.KEV_FILE)
    df = labels.add_labels(cves, kev)
    cutoff = labels.label_cutoff(kev)
    df["split"] = labels.assign_split(df["published"], cutoff)
    df = df.sort_values(["published", "cve_id"]).reset_index(drop=True)

    paths.PROCESSED.mkdir(parents=True, exist_ok=True)
    out = paths.PROCESSED / "cves.parquet"
    df.to_parquet(out, index=False)

    print(f"label cutoff (latest fully observed publication date): {cutoff.date()}")
    summary = df.groupby("split").agg(cves=("cve_id", "size"), exploited=("exploited", "sum"),
                                      first=("published", "min"), last=("published", "max"))
    summary["rate_%"] = (100 * summary["exploited"] / summary["cves"]).round(2)
    print(summary.to_string())
    print(f"wrote {out.relative_to(paths.ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
