# Design

Why Patch First is built the way it is. Numbers (limits, windows, split dates, thresholds) live in code constants in `src/patchfirst/config.py`, not here.

## API contract

### App input (exactly one source, plus context)
- **Sample environment:** a built-in fictional client from `samples/`.
- **CVE list:** pasted text; only tokens matching the CVE ID pattern are kept; everything else is ignored.
- **Trivy report:** pasted JSON *text*, parsed as data; only CVE IDs and package names are extracted.
- **Context per asset:** `internet_exposed`, `admin_privileges`, `sensitive_data` (booleans).
- Input over the size or item limits is rejected with a message, not truncated silently.

### Environment file (`samples/*.json`)
```
{ "client": str, "assets": [ { "id": str, "name": str, "type": str,
    "internet_exposed": bool, "admin_privileges": bool, "sensitive_data": bool,
    "cves": [str] } ] }
```

### Scoring function
`score(cve_ids: list[str], environment: Environment) -> Report`

`Report.findings`: one `Finding` per (asset, CVE), sorted by priority:
| Field | Meaning |
|---|---|
| `rank` | Patch order, 1 = first |
| `cve_id`, `asset_id` | What and where |
| `exploit_probability` | Model output (Layer 1) |
| `cvss`, `epss` | Industry baselines, shown side by side |
| `priority` | Exploit probability adjusted by context (Layer 2) |
| `reason` | One or two plain-English sentences for the client view |
| `top_features` | Signed feature contributions for the analyst view |
| `rules_fired` | Context rules that changed the priority |

`Report.unknown`: CVE IDs not in the score table, listed for manual review, never guessed.

## Decisions
- **Exploited in the wild = listed in CISA KEV**: the best public label, but it only counts *known* exploitation.
- **Only CVEs published after KEV launched**: older CVEs were bulk-added at launch, so their "time to exploitation" is meaningless.
- **Fixed label window after publication**: so recent CVEs aren't counted as "never exploited" just because time hasn't passed.
- **Split by publication date, not randomly**: mimics real use and stops the future leaking into training.
- **Features use only what was knowable at publication**: fields that change after exploitation are excluded.
- **Vendor exploit history comes only from earlier KEV entries**: same leakage rule.
- **EPSS baseline uses historical scores from the cutoff date**: today's EPSS already "knows" the answer.
- **Logistic regression and gradient boosting, no deep learning**: every ranking must be explainable.
- **Class weights, and precision-recall metrics instead of accuracy**: exploited CVEs are rare, so accuracy is meaningless.
- **Headline metric = exploited CVEs covered for a given patch budget**: the question a client actually asks.
- **Context layer is rules, not ML**: there is no public ground truth for "exploited in *this* environment."
- **AWS-style terms, fictional environment**: matches job postings; costs nothing; contains no real client data.
- **Trivy scan of a public outdated image for the demo**: realistic input without touching anyone's systems.
- **Precomputed score table, no network calls at runtime**: user input never leaves the app.
- **Allowlist parsing, size limits, escaped output, no uploads, no storage or logging of input**: pasted content is untrusted and potentially sensitive.
- **Python 3.12, pinned requirements, pathlib everywhere**: identical results on Mac, Windows and Linux.
- **Data downloaded by script, never committed**: keeps the repo small and licenses respected.
- **Downloads verified by hash**: NVD files against NVD's published checksums; Trivy against a hash pinned in this repo, after its 2026 release compromise.
- **CISA Vulnrichment not used**: it adds KEV and exploitation fields to records, which would leak the label.
- **Public data only**: no proprietary or employer data, ever.
