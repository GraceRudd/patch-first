"""Score every CVE with the app model: data/processed/scores.parquet (gitignored).

Usage:  python scripts/score_cves.py   (after train.py)

One row per CVE: calibrated exploit probability, its percentile among all
scored CVEs, current KEV status, CVSS fields, and the features that pushed
its score up most, so the app never has to recompute anything.
"""

import sys

import joblib
import numpy as np
import pandas as pd

from patchfirst import config, features, labels, paths


def top_contributions(model, frame: pd.DataFrame, n: int) -> list[list[dict]]:
    """Per row: the n features adding the most to the logit (exact for logistic regression)."""
    prep, clf = model.named_steps["prep"], model.named_steps["clf"]
    x = prep.transform(frame).tocsr()
    names = prep.get_feature_names_out()
    contrib = x.multiply(clf.coef_[0]).tocsr()
    out = []
    for i in range(contrib.shape[0]):
        start, end = contrib.indptr[i], contrib.indptr[i + 1]
        vals, cols = contrib.data[start:end], contrib.indices[start:end]
        keep = np.argsort(-vals)[:n]
        out.append([{"feature": features.readable(names[cols[k]]), "weight": round(float(vals[k]), 3)}
                    for k in keep if vals[k] > 0])
    return out


def main() -> int:
    bundle = joblib.load(paths.MODELS / "lr.joblib")
    model, calibrator = bundle["model"], bundle["calibrator"]

    df = pd.read_parquet(paths.PROCESSED / "cves.parquet")
    df = df.join(features.cna_history(df))
    frame = features.prepare(df, bundle["top_cnas"], bundle["top_cwes"])

    logit = model.decision_function(frame)
    scores = df[["cve_id", "published", "cvss_score", "cvss_AV", "kev_date"]].copy()
    scores["exploit_probability"] = calibrator.predict_proba(logit.reshape(-1, 1))[:, 1]
    scores["percentile"] = scores["exploit_probability"].rank(pct=True) * 100
    scores["in_kev"] = scores["kev_date"].notna()
    scores["top_features"] = top_contributions(model, frame, config.TOP_FEATURES_SHOWN)
    scores = scores.drop(columns="kev_date")

    # KEV entries older than the model covers: no score, but the app must still
    # flag them as already exploited rather than "unknown".
    kev = labels.load_kev(paths.KEV_FILE)
    old = kev[~kev["cve_id"].isin(scores["cve_id"])]
    kev_only = pd.DataFrame({"cve_id": old["cve_id"], "in_kev": True,
                             "top_features": [[] for _ in range(len(old))]})
    scores = pd.concat([scores, kev_only], ignore_index=True)

    out = paths.PROCESSED / "scores.parquet"
    scores.to_parquet(out, index=False)
    print(f"scored {len(scores) - len(kev_only)} CVEs + {len(kev_only)} KEV-only rows "
          f"-> {out.relative_to(paths.ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
