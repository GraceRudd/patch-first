# Findings (draft)

Test set: every CVE published 1 January to 25 November 2025 (42,074 CVEs, 168 of them added to CISA KEV within a year). The model never saw these CVEs during training or tuning. Numbers come from `reports/metrics.json`; rerun `scripts/evaluate.py` to regenerate them.

## In plain English

**"Patch everything rated High or Critical" wastes most of the effort.** That rule meant patching 38% of all 2025 vulnerabilities, and it still missed 1 in 5 of the ones attackers actually used.

**Ranking by likelihood of attack needs about a quarter of the work for the same protection.** Patching the model's top 10% caught the same share of exploited vulnerabilities (79%) that "patch all highs" caught with 38%. With the same effort as "patch all highs", the model caught 96%.

**With a tight budget, the order matters most.** If a team can patch only 1 in 20 new vulnerabilities:

| Ranking method | Exploited vulnerabilities caught |
|---|---|
| Patch First model | 66% |
| EPSS (industry exploit-prediction score) | 53% |
| Severity score (CVSS) | 32% |

**EPSS is still the better pick for the very top of the list.** For the first 1–2% of patches, EPSS was more precise. A sensible practice is to patch anything already known to be exploited, then EPSS's top picks, then this model's ranking.

**Where a vulnerability sits matters as much as what it is.** The same flaw is far more urgent on an internet-facing server with admin rights than on an internal machine. In the sample client (three servers, 949 findings), five vulnerabilities are already being exploited in the wild. The next most urgent is a "toxic combination" on the patient portal, which is internet-facing, over-privileged and connected to patient data.

![Exploited CVEs covered for a given patching effort](figures/patch_budget_curve.png)

## For analysts

**Metrics (2025 test set, 95% bootstrap CIs):**

| Strategy | PR-AUC | Recall @1% | Recall @5% | Recall @10% |
|---|---|---|---|---|
| Logistic regression (app model) | 0.072 [0.053, 0.108] | 21% | 66% | 79% |
| Gradient boosting | 0.121 [0.084, 0.174] | 32% | 65% | 77% |
| EPSS, first weekly snapshot after publication | 0.174 [0.123, 0.253] | 36% | 53% | 67% |
| CVSS base score | 0.020 [0.014, 0.033] | 11% | 32% | 48% |

- **The models win on coverage and lose on precision at the very top.** Gradient boosting is more precise in the top 1–2%. Logistic regression powers the app because it gives exact per-feature contributions for every ranking, and from 5% onward the two are equivalent.
- **Calibration:** class weighting inflated raw probabilities (mean 9.3% against 0.4% actual). A one-dimensional logistic calibrator fit on out-of-fold logits brings the mean to 0.37% against 0.40% actual without changing the ranking ([chart](figures/calibration.png)).
- **Strongest signals** ([chart](figures/top_features.png)):
  - Pushing a CVE up: the vendor saying a flaw "may have been exploited"; assigners such as Microsoft, VMware, Google/Chrome, Fortinet, Apache and F5; code-injection and deserialization weaknesses; authentication bypass.
  - Pushing it down: WordPress plugins and the assigners that bulk-report them (Patchstack), huntr, Talos, industrial-control assigners, NULL-pointer and resource-exhaustion weaknesses.

**Leakage controls (each one found in the data, not assumed):**
- **Only CVEs published after KEV launched in November 2021.** Older CVEs were bulk-added at launch, so their "time to KEV" is meaningless.
- **CISA's enrichment scores were excluded.** CISA's ADP enrichment had attached CVSS scores to 56% of exploited 2021 CVEs, against 4% of the rest. CVSS and CWE come from the CVE's assigner first, then NVD.
- **References, product data (CPE) and NVD analysis status were dropped.** Exploited CVEs collect about twice as many references, and get NVD product data and analysis preferentially, *after* exploitation.
- **Assigner exploit history is time-aware.** It counts only earlier KEV additions, never the CVE's own entry (unit-tested).
- **The "vendor says exploited" phrase is kept, with a known risk.** It appears in 41 test CVEs, 17 of them exploited. Most come from vendors (mainly Apple) writing it at disclosure, with KEV following 0–5 days later. A few later additions could reflect edited descriptions.
- **The split is by publication date** (train 2021–2023, validate 2024, test 2025), and the test set ends when CVEs stop having a full year of observation.

**Limitations:**
- KEV records only *known*, US-government-confirmed exploitation, so "not exploited" sometimes means "not seen."
- 168 test positives give wide confidence intervals.
- The EPSS comparison slightly favors EPSS. Its score can come up to 7 days after publication, and its current model (v4, March 2025) was trained on data overlapping the test year.
- The context multipliers are judgment, not measured. No public dataset records exploitation per environment.
- NVD yearly files group CVEs by ID year, so a few CVEs with older IDs published in 2021+ are missing.
