# Patch First

**Live app:** [patch-first.streamlit.app](https://patch-first.streamlit.app/) · **Results:** [reports/findings.md](reports/findings.md) · **Why it's built this way:** [design.md](design.md)

A scanner finds hundreds of vulnerabilities; a small team can patch a few. **Patch First** ranks them by
(1) an explainable ML model of how likely each CVE is to be exploited in the wild, and
(2) the client's environment: internet exposure, admin permissions, access to sensitive data.
Every ranking comes with a plain-English reason. Inspired by contextual prioritization in cloud security platforms (CNAPPs) such as Wiz.

## Run

Requires Python 3.12.

| | Mac / Linux | Windows (PowerShell) |
|---|---|---|
| Create env | `python3.12 -m venv .venv` | `py -3.12 -m venv .venv` |
| Activate | `source .venv/bin/activate` | `.venv\Scripts\Activate.ps1` |

Then, on any OS:

```
pip install -r requirements.txt
streamlit run app/streamlit_app.py
```

The app reads the committed score table in `app/data/`. To rebuild it from the raw data:
`download_data.py` → `build_dataset.py` → `train.py` → `score_cves.py` → `build_app_bundle.py` (all in `scripts/`).

## Test

```
pytest
python scripts/evaluate.py
```

`pytest` checks input validation, the app end to end (including hostile input), the context rules and the leakage rules. `evaluate.py` (needs the rebuilt data) regenerates `reports/`.

Don't paste real scan results into the app: they show what's vulnerable.
