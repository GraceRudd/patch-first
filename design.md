# Design

Why Patch First is built the way it is. Numbers (limits, windows, split dates, thresholds) live in code constants in `src/patchfirst/config.py`, not here.

## API contract

### App input (exactly one source, plus context)
- **Sample environment:** a built-in fictional client from `samples/`.
- **Pasted text** (one box, `app_input.parse_pasted`): if it parses as a Trivy JSON report, CVE IDs are read from its results; otherwise only tokens matching the CVE ID pattern are kept and everything else is ignored.
- A pasted list or report becomes a one-asset `Environment` whose flags come from the context toggles, so every input goes through the same scoring path.
- **Context per asset:** `internet_exposed`, `admin_privileges`, `sensitive_data` (booleans).
- Input over the size or item limits is rejected with a message, not truncated silently.

### Environment file (`samples/*.json`)
```
{ "client": str, "assets": [ { "id": str, "name": str, "type": str,
    "internet_exposed": bool, "admin_privileges": bool, "sensitive_data": bool,
    "cves": [str] } ] }
```

### Scoring function
`context.score(environment: Environment, table: Mapping[str, CveScore]) -> Report`

`table` is the precomputed score table (`scripts/score_cves.py`): one `CveScore` per CVE with calibrated probability, percentile, CVSS, attack vector, current KEV status and top contributing features.

`Report.findings`: one `Finding` per (asset, CVE), sorted by priority:
| Field | Meaning |
|---|---|
| `rank` | Patch order, 1 = first |
| `cve_id`, `asset_id` | What and where |
| `exploit_probability` | Calibrated model output (Layer 1); empty for KEV entries older than the model covers |
| `cvss`, `epss` | Industry baselines, shown side by side |
| `priority` | Exploit probability adjusted by context (Layer 2) |
| `reason` | One or two plain-English sentences for the client view |
| `top_features` | Signed feature contributions for the analyst view |
| `rules_fired` | Context rules that changed the priority |

`Report.unknown`: CVE IDs not in the score table, listed for manual review, never guessed.

`context.tier(finding, cve)`: the client-view verdict: **Patch now** (already exploited, or a toxic combination), **Patch soon** (model ranks it among the likeliest), or **Routine**.

## Decisions
- **Exploited in the wild = listed in CISA KEV**: the best public label, but it only counts *known* exploitation.
- **Only CVEs published after KEV launched**: older CVEs were bulk-added at launch, so their "time to exploitation" is meaningless.
- **Fixed label window after publication**: so recent CVEs aren't counted as "never exploited" just because time hasn't passed.
- **Split by publication date, not randomly**: mimics real use and stops the future leaking into training.
- **Features use only what was knowable at publication**: fields that change after exploitation are excluded.
- **References, product data (CPE) and NVD analysis status dropped**: exploited CVEs gain all three after the fact.
- **CVSS and CWE from the CVE's assigner first, then NVD, never CISA's ADP enrichment**: ADP and NVD's backlog both favor already-exploited CVEs.
- **The assigner stands in for the vendor**: always present at publication, unlike product data.
- **Assigner exploit history counts only earlier KEV entries, never the CVE's own**: same leakage rule.
- **EPSS baseline uses the first snapshot after each CVE's publication**: today's EPSS already "knows" the answer.
- **Logistic regression and gradient boosting, no deep learning**: every ranking must be explainable.
- **Logistic regression powers the app; gradient boosting is the comparison**: it gives exact per-feature reasons for every ranking.
- **Class weights, and precision-recall metrics instead of accuracy**: exploited CVEs are rare, so accuracy is meaningless.
- **Probabilities calibrated on out-of-fold scores**: class weights inflate them; calibration fixes the numbers without changing the ranking.
- **Headline metric = exploited CVEs covered for a given patch budget**: the question a client actually asks.
- **Context layer is rules, not ML**: there is no public ground truth for "exploited in *this* environment."
- **Current KEV status outranks any model score in the app**: the model is for vulnerabilities not yet known to be exploited.
- **Internet exposure only raises network-reachable CVEs**: a local-only flaw isn't reachable just because the server is public.
- **Toxic combination = likely exploited + internet-exposed + admin rights or sensitive data**: the pattern cloud security tools flag first.
- **Percentiles in plain-English reasons round down**: never overstate risk to a client.
- **AWS-style terms, fictional environment**: matches job postings; costs nothing; contains no real client data.
- **Trivy scan of a public outdated image for the demo**: realistic input without touching anyone's systems.
- **Precomputed score table, committed with the app, no network calls at runtime**: user input never leaves the app, and the deployed app needs no data pipeline.
- **Allowlist parsing, size limits, escaped output, no uploads, no storage or logging of input**: pasted content is untrusted and potentially sensitive.
- **Every dynamic string escaped before Markdown; never `unsafe_allow_html`**: pasted text can't become HTML or a link.
- **Streamlit hardened in `.streamlit/config.toml`**: no telemetry, no tracebacks shown to visitors, no "magic" auto-rendering.
- **Hostile-input tests run the real app headless**: security claims are checked on every test run, not just asserted.
- **Hosted on Streamlit Community Cloud**: free for public apps and deploys straight from this repo; Hugging Face's free tier was in flux.
- **Three plain verdicts in the client view, numbers in the analyst view**: clients need a decision; analysts need the evidence.
- **The local dev server binds to localhost only**: nothing on the network can reach a work-in-progress app.
- **Python 3.12, pinned requirements, pathlib everywhere**: identical results on Mac, Windows and Linux.
- **Data downloaded by script, never committed**: keeps the repo small and licenses respected.
- **Downloads verified by hash**: NVD files against NVD's published checksums; Trivy against a hash pinned in this repo, after its 2026 release compromise.
- **CISA Vulnrichment not used**: it adds KEV and exploitation fields to records, which would leak the label.
- **Public data only**: no proprietary or employer data, ever.
