"""Train the exploit-likelihood models and score every CVE.

Usage:  python scripts/train.py

1. Tune logistic regression and gradient boosting on train, pick settings on val.
2. Refit the chosen settings on train+val and predict the untouched test set.
3. Refit the app model on all labeled data (scripts/score_cves.py then scores every CVE).

Outputs (gitignored): models/lr.joblib, data/processed/test_predictions.parquet;
reports/model_selection.json (committed).
"""

import json
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import Pipeline

from patchfirst import config, features, paths


def make_lr(c: float) -> Pipeline:
    return Pipeline([
        ("prep", features.linear_preprocessor()),
        ("clf", LogisticRegression(C=c, class_weight="balanced", solver="liblinear",
                                   max_iter=2000, random_state=config.RANDOM_SEED)),
    ])


def fit_calibrated_lr(c: float, df: pd.DataFrame):
    """Fit the LR plus a 1-D calibrator mapping its logit to a real probability.

    Class weighting inflates raw probabilities. The calibrator is fit on
    out-of-fold logits, is monotonic (rankings don't change) and works on the
    logit, so per-feature contributions stay exact.
    """
    folds = StratifiedKFold(config.OOF_FOLDS, shuffle=True, random_state=config.RANDOM_SEED)
    oof_logit = cross_val_predict(make_lr(c), df, df["exploited"], cv=folds, method="decision_function")
    calibrator = LogisticRegression().fit(oof_logit.reshape(-1, 1), df["exploited"])
    return make_lr(c).fit(df, df["exploited"]), calibrator


def calibrated_proba(model: Pipeline, calibrator: LogisticRegression, df: pd.DataFrame) -> np.ndarray:
    return calibrator.predict_proba(model.decision_function(df).reshape(-1, 1))[:, 1]


def make_text_lr() -> Pipeline:
    """Text-only model whose score feeds gradient boosting as one feature."""
    from sklearn.compose import ColumnTransformer
    from sklearn.feature_extraction.text import TfidfVectorizer
    prep = ColumnTransformer([("text", TfidfVectorizer(
        max_features=config.TFIDF_MAX_FEATURES, min_df=config.TFIDF_MIN_DF, ngram_range=(1, 2),
        sublinear_tf=True, stop_words="english"), features.TEXT)])
    return Pipeline([("prep", prep), ("clf", LogisticRegression(
        C=0.3, class_weight="balanced", solver="liblinear", random_state=config.RANDOM_SEED))])


def text_scores(fit_df: pd.DataFrame, apply_df: pd.DataFrame | None):
    """Out-of-fold text scores for fit_df (no self-leakage) and fitted scores for apply_df."""
    folds = StratifiedKFold(config.OOF_FOLDS, shuffle=True, random_state=config.RANDOM_SEED)
    oof = cross_val_predict(make_text_lr(), fit_df, fit_df["exploited"], cv=folds,
                            method="predict_proba")[:, 1]
    applied = None
    if apply_df is not None:
        applied = make_text_lr().fit(fit_df, fit_df["exploited"]).predict_proba(apply_df)[:, 1]
    return oof, applied


def make_hgb(params: dict) -> HistGradientBoostingClassifier:
    return HistGradientBoostingClassifier(
        **params, max_iter=config.HGB_MAX_ITER, class_weight="balanced",
        categorical_features="from_dtype", early_stopping=True, validation_fraction=0.15,
        random_state=config.RANDOM_SEED)


def hgb_frame(df: pd.DataFrame, text_score: np.ndarray, categories: dict | None = None):
    frame = features.tree_frame(df)
    frame["text_score"] = text_score
    if categories is not None:  # same category codes as at fit time
        frame = frame.assign(**{col: pd.Categorical(frame[col], categories=cats)
                                for col, cats in categories.items()})
    return frame


def main() -> int:
    df = pd.read_parquet(paths.PROCESSED / "cves.parquet")
    df = df.join(features.cna_history(df))

    labeled = df[df["split"].isin(["train", "val", "test"])]
    train = labeled[labeled["split"] == "train"]
    top_cnas = features.top_values(train["cna"], config.TOP_CNAS)
    top_cwes = features.top_values(train["cwe"].dropna(), config.TOP_CWES)
    prep = lambda d: features.prepare(d, top_cnas, top_cwes)  # noqa: E731

    tr, va = prep(train), prep(labeled[labeled["split"] == "val"])
    selection = {"logistic_regression": {}, "gradient_boosting": {}}

    # --- 1. model selection on validation ---------------------------------
    for c in config.LR_C_GRID:
        p = make_lr(c).fit(tr, tr["exploited"]).predict_proba(va)[:, 1]
        selection["logistic_regression"][str(c)] = average_precision_score(va["exploited"], p)
        print(f"LR  C={c:<5} val PR-AUC={selection['logistic_regression'][str(c)]:.4f}")
    best_c = float(max(selection["logistic_regression"], key=selection["logistic_regression"].get))

    oof_tr, txt_va = text_scores(tr, va)
    x_tr = hgb_frame(tr, oof_tr)
    cats = {c: x_tr[c].cat.categories for c in features.CATEGORICAL}
    for i, params in enumerate(config.HGB_GRID):
        p = make_hgb(params).fit(x_tr, tr["exploited"]).predict_proba(hgb_frame(va, txt_va, cats))[:, 1]
        selection["gradient_boosting"][json.dumps(params)] = average_precision_score(va["exploited"], p)
        print(f"HGB {params} val PR-AUC={selection['gradient_boosting'][json.dumps(params)]:.4f}")
    best_hgb = json.loads(max(selection["gradient_boosting"], key=selection["gradient_boosting"].get))

    # --- 2. refit on train+val, predict untouched test --------------------
    trva = prep(labeled[labeled["split"].isin(["train", "val"])])
    te = prep(labeled[labeled["split"] == "test"])
    lr, lr_cal = fit_calibrated_lr(best_c, trva)
    oof_trva, txt_te = text_scores(trva, te)
    x_trva = hgb_frame(trva, oof_trva)
    cats = {c: x_trva[c].cat.categories for c in features.CATEGORICAL}
    hgb = make_hgb(best_hgb).fit(x_trva, trva["exploited"])

    preds = te[["cve_id", "published", "exploited", "cvss_score", "cna", "cwe", "days_to_kev",
                *features.FLAGS]].copy()
    preds["lr"] = calibrated_proba(lr, lr_cal, te)
    preds["hgb"] = hgb.predict_proba(hgb_frame(te, txt_te, cats))[:, 1]
    preds.to_parquet(paths.PROCESSED / "test_predictions.parquet", index=False)

    # --- 3. app model: logistic regression on all labeled data ------------
    # Logistic regression gives exact per-feature contributions for every
    # ranking, which the app needs. Gradient boosting is the comparison.
    alldf = prep(labeled)
    app_model, app_cal = fit_calibrated_lr(best_c, alldf)
    paths.MODELS.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": app_model, "calibrator": app_cal, "top_cnas": top_cnas,
                 "top_cwes": top_cwes}, paths.MODELS / "lr.joblib")

    paths.REPORTS.mkdir(parents=True, exist_ok=True)
    (paths.REPORTS / "model_selection.json").write_text(json.dumps(
        {"validation_pr_auc": selection, "chosen": {"lr_C": best_c, "hgb": best_hgb}},
        indent=2), encoding="utf-8")
    print(f"chosen LR C={best_c}, HGB {best_hgb}. Next: python scripts/score_cves.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
