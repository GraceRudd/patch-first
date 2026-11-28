"""Compare prioritization strategies on the untouched test set.

Usage:  python scripts/evaluate.py

Writes reports/metrics.json and charts in reports/figures/ (both committed).
"""

import json
import sys

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.calibration import calibration_curve  # noqa: E402
from sklearn.metrics import average_precision_score  # noqa: E402

from patchfirst import config, epss, features, paths  # noqa: E402

# Reference palette, fixed categorical order (see dataviz skill palette.md).
INK, INK2, MUTED, GRID, AXIS, SURFACE = "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7", "#fcfcfb"
STRATEGIES = {  # key -> (label, color)
    "lr": ("Patch First model", "#2a78d6"),
    "epss": ("EPSS", "#eb6834"),
    "cvss": ("CVSS score", "#1baf7a"),
    "hgb": ("Gradient boosting", "#eda100"),
}


def ranking_score(df: pd.DataFrame, key: str, rng: np.random.Generator) -> np.ndarray:
    """Higher = patch sooner. Ties broken randomly (CVSS has many ties); missing = last."""
    s = df[key].to_numpy(dtype=float)
    s = np.where(np.isnan(s), -1.0, s)
    return s + rng.uniform(0, 1e-9, len(s))


def coverage_curve(y: np.ndarray, score: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    order = np.argsort(-score)
    covered = np.cumsum(y[order]) / y.sum()
    patched = np.arange(1, len(y) + 1) / len(y)
    return patched, covered


def at_budget(y: np.ndarray, score: np.ndarray, budget: float) -> dict:
    k = max(1, int(round(budget * len(y))))
    top = np.argsort(-score)[:k]
    hits = int(y[top].sum())
    return {"patched": k, "exploited_covered": hits,
            "recall": hits / y.sum(), "precision": hits / k}


def bootstrap_ci(y, score, fn, rounds, rng):
    vals = []
    for _ in range(rounds):
        i = rng.integers(0, len(y), len(y))
        if y[i].sum() > 0:
            vals.append(fn(y[i], score[i]))
    return [float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))]


def style(ax, title, xlabel, ylabel):
    ax.set_facecolor(SURFACE)
    ax.set_title(title, loc="left", color=INK, fontsize=12, fontweight="bold", pad=12)
    ax.set_xlabel(xlabel, color=INK2)
    ax.set_ylabel(ylabel, color=INK2)
    ax.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=MUTED)


def main() -> int:
    rng = np.random.default_rng(config.RANDOM_SEED)
    df = pd.read_parquet(paths.PROCESSED / "test_predictions.parquet")
    snaps = {p.name[len("epss_scores-"):-len(".csv.gz")]: p
             for p in sorted(paths.EPSS_DIR.glob("epss_scores-*.csv.gz")) if "current" not in p.name}
    df["epss"] = epss.first_score_after_publication(df, snaps)
    df["cvss"] = df["cvss_score"]
    y = df["exploited"].to_numpy()

    scores = {k: ranking_score(df, k, rng) for k in STRATEGIES}
    metrics = {"test_set": {
        "cves": int(len(df)), "exploited": int(y.sum()),
        "published_from": str(df["published"].min().date()), "published_to": str(df["published"].max().date()),
        "epss_missing_share": float(df["epss"].isna().mean()),
        "cvss_missing_share": float(df["cvss"].isna().mean())}, "strategies": {}}

    for key, (label, _) in STRATEGIES.items():
        s = scores[key]
        metrics["strategies"][key] = {
            "label": label,
            "pr_auc": float(average_precision_score(y, s)),
            "pr_auc_95ci": bootstrap_ci(y, s, average_precision_score, config.BOOTSTRAP_ROUNDS, rng),
            "budgets": {str(b): at_budget(y, s, b) for b in config.PATCH_BUDGETS},
        }

    high = (df["cvss"] >= config.CVSS_HIGH).to_numpy()
    metrics["cvss_high_policy"] = {
        "threshold": config.CVSS_HIGH, "share_patched": float(high.mean()), "patched": int(high.sum()),
        "exploited_covered": int(y[high].sum()), "recall": float(y[high].sum() / y.sum()),
        "precision": float(y[high].mean())}
    # Model at the same effort as "patch all highs": how much does it cover?
    k = int(high.sum())
    top = np.argsort(-scores["lr"])[:k]
    metrics["cvss_high_policy"]["model_recall_same_effort"] = float(y[top].sum() / y.sum())
    # Effort the model needs to match the CVSS-high policy's coverage.
    patched, covered = coverage_curve(y, scores["lr"])
    target = metrics["cvss_high_policy"]["recall"]
    metrics["cvss_high_policy"]["model_share_patched_same_coverage"] = float(patched[np.argmax(covered >= target)])

    # Leakage check: is the "actively exploited" phrase only on true zero-days?
    flag = df["kw_actively_exploited"] == 1
    metrics["leakage_checks"] = {
        "actively_exploited_phrase_cves": int(flag.sum()),
        "of_which_exploited": int(df.loc[flag, "exploited"].sum()),
        "of_which_kev_on_or_before_publication": int((df.loc[flag, "days_to_kev"] <= 0).sum()),
    }

    paths.FIGURES.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.family": "DejaVu Sans", "figure.facecolor": SURFACE})

    # 1. Patch-budget curve
    fig, ax = plt.subplots(figsize=(8, 5))
    hp = metrics["cvss_high_policy"]
    max_x = max(0.30, hp["share_patched"] + 0.05)
    ends = []
    for key, (label, color) in STRATEGIES.items():
        px, cy = coverage_curve(y, scores[key])
        m = px <= max_x
        ax.plot(px[m] * 100, cy[m] * 100, color=color, linewidth=2, label=label)
        ends.append([cy[m][-1] * 100, label])
    ends.sort()
    for i in range(1, len(ends)):  # keep end labels at least 4 points apart
        ends[i][0] = max(ends[i][0], ends[i - 1][0] + 4)
    for yv, label in ends:
        ax.annotate(label, (max_x * 100, yv), xytext=(6, 0), textcoords="offset points",
                    va="center", color=INK2, fontsize=9)
    ax.scatter([hp["share_patched"] * 100], [hp["recall"] * 100], s=64, color=INK, zorder=5,
               edgecolor=SURFACE, linewidth=2)
    ax.annotate(f"Patch every CVSS ≥ {config.CVSS_HIGH:g}", (hp["share_patched"] * 100, hp["recall"] * 100),
                xytext=(0, -18), textcoords="offset points", ha="center", color=INK, fontsize=9)
    style(ax, "Exploited CVEs covered for a given patching effort (2025 test set)",
          "CVEs patched, highest-ranked first (%)", "Exploited CVEs covered (%)")
    ax.set_xlim(0, max_x * 100)
    ax.set_ylim(0, 100)
    ax.legend(frameon=False, loc="lower right", labelcolor=INK2)
    fig.tight_layout()
    fig.savefig(paths.FIGURES / "patch_budget_curve.png", dpi=160)
    plt.close(fig)

    # 2. Calibration of the model's probabilities
    # Bins on the model's score; compare mean predicted vs observed rate per bin.
    fig, ax = plt.subplots(figsize=(7, 4.5))
    frac, mean_pred = calibration_curve(y, df["lr"], n_bins=10, strategy="quantile")
    x = np.arange(1, len(frac) + 1)
    ax.bar(x - 0.18, mean_pred * 100, width=0.34, color=STRATEGIES["lr"][1], label="Model's predicted rate")
    ax.bar(x + 0.18, frac * 100, width=0.34, color=MUTED, label="Actual exploited rate")
    style(ax, "Predicted vs. actual exploitation (2025 test set)",
          "Model score tenth (1 = lowest, 10 = highest)", "Exploited (%)")
    ax.set_xticks(x)
    ax.grid(axis="x", visible=False)
    ax.legend(frameon=False, loc="upper left", labelcolor=INK2)
    fig.tight_layout()
    fig.savefig(paths.FIGURES / "calibration.png", dpi=160)
    plt.close(fig)
    metrics["calibration"] = {"mean_predicted": float(df["lr"].mean()), "observed_rate": float(y.mean())}

    # 3. What drives the model: largest logistic-regression weights
    bundle = joblib.load(paths.MODELS / "lr.joblib")
    model = bundle["model"]
    names = model.named_steps["prep"].get_feature_names_out()
    coefs = model.named_steps["clf"].coef_[0]
    order = np.argsort(coefs)
    # The chart shows the structured, client-explainable signals; individual
    # description words are listed in metrics.json instead.
    structured = np.array([not n.startswith("text__") for n in names])
    s_order = [i for i in order if structured[i]]
    picks = np.r_[s_order[:8], s_order[-12:]]
    fig, ax = plt.subplots(figsize=(8, 6.5))
    labels = [features.readable(names[i]) for i in picks]
    ax.barh(range(len(picks)), coefs[picks], height=0.7,
            color=[STRATEGIES["lr"][1] if coefs[i] > 0 else MUTED for i in picks])
    ax.set_yticks(range(len(picks)), labels, fontsize=9, color=INK2)
    ax.axvline(0, color=AXIS, linewidth=1)
    style(ax, "What pushes a CVE toward 'likely exploited'\n(structured signals; blue = more likely)",
          "Model weight", "")
    ax.grid(axis="y", visible=False)
    fig.tight_layout()
    fig.savefig(paths.FIGURES / "top_features.png", dpi=160)
    plt.close(fig)
    metrics["top_features"] = {
        "toward_exploited": [features.readable(names[i]) for i in order[::-1][:15]],
        "toward_safe": [features.readable(names[i]) for i in order[:10]],
        "structured_toward_exploited": [features.readable(names[i]) for i in s_order[::-1][:12]],
        "structured_toward_safe": [features.readable(names[i]) for i in s_order[:8]]}

    (paths.REPORTS / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    for key, m in metrics["strategies"].items():
        b5 = m["budgets"]["0.05"]
        print(f"{m['label']:<18} PR-AUC {m['pr_auc']:.3f} {np.round(m['pr_auc_95ci'], 3)}  "
              f"top 5%: {b5['exploited_covered']}/{int(y.sum())} exploited ({b5['recall']:.0%})")
    print("CVSS>=7 policy:", json.dumps(hp))
    print("leakage:", metrics["leakage_checks"], "| calibration:", metrics["calibration"])
    print("missing EPSS share:", round(metrics["test_set"]["epss_missing_share"], 3))
    return 0


if __name__ == "__main__":
    sys.exit(main())
