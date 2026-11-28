# Patch First

> **Status: design phase. Code coming.** The commands below are the planned interface.

A scanner finds hundreds of vulnerabilities; a small team can patch a few. **Patch First** ranks them by
(1) an explainable ML model of how likely each CVE is to be exploited in the wild, and
(2) the client's environment: internet exposure, admin permissions, access to sensitive data.
Every ranking comes with a plain-English reason. Inspired by contextual prioritization in cloud security platforms (CNAPPs) such as Wiz. Why it's built this way: [design.md](design.md).

## Run

Requires Python 3.12.

| | Mac / Linux | Windows (PowerShell) |
|---|---|---|
| Create env | `python3.12 -m venv .venv` | `py -3.12 -m venv .venv` |
| Activate | `source .venv/bin/activate` | `.venv\Scripts\Activate.ps1` |

Then, on any OS:

```
pip install -r requirements.txt
python scripts/download_data.py
python scripts/build_dataset.py
python scripts/train.py
python scripts/score_cves.py
streamlit run app/streamlit_app.py
```

Optional: `python scripts/get_trivy.py` fetches a hash-verified Trivy scanner to regenerate the sample scan in `samples/`.

## Test

```
pytest
python scripts/evaluate.py
```

`pytest` checks input parsing, the context rules, label boundaries and the leakage rules. `evaluate.py` writes metrics and charts to `reports/`; results are in [reports/findings.md](reports/findings.md).

Don't paste real scan results into the app: they show what's vulnerable.
