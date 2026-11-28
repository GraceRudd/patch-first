"""Parse NVD CVE JSON 2.0 records into flat rows of publication-time fields.

Only fields knowable when a CVE is published are kept. References, CPE
configurations and NVD analysis status are dropped on purpose: they get added
or changed after exploitation, so they would leak the label.
"""

import gzip
import json
from collections.abc import Iterator
from pathlib import Path

from patchfirst import config

CVSS_KEYS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40")
# CVSS vector components shared by v3.x and v4 (v4 splits impact into VC/VI/VA).
VECTOR_FIELDS = ("AV", "AC", "PR", "UI")
IMPACT_FIELDS = {"C": ("C", "VC"), "I": ("I", "VI"), "A": ("A", "VA")}


def pick_by_source(items: list[dict], assigner: str) -> dict | None:
    """Prefer the CVE's own assigner, then NVD; never a leaky enrichment source."""
    usable = [x for x in items if x.get("source") not in config.LEAKY_METRIC_SOURCES]
    for wanted in (assigner, config.NVD_SOURCE):
        for x in usable:
            if x.get("source") == wanted:
                return x
    return None


def parse_vector(vector: str) -> dict[str, str]:
    parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    out = {f: parts.get(f) for f in VECTOR_FIELDS}
    for name, keys in IMPACT_FIELDS.items():
        out[name] = next((parts[k] for k in keys if k in parts), None)
    return out


def cvss_fields(metrics: dict, assigner: str) -> dict:
    for key in CVSS_KEYS:
        chosen = pick_by_source(metrics.get(key, []), assigner)
        if chosen:
            data = chosen["cvssData"]
            return {
                "cvss_score": data.get("baseScore"),
                "cvss_version": data.get("version"),
                "cvss_from_assigner": chosen["source"] == assigner,
                **{f"cvss_{k}": v for k, v in parse_vector(data.get("vectorString", "")).items()},
            }
    return {"cvss_score": None, "cvss_version": None, "cvss_from_assigner": None,
            **{f"cvss_{k}": None for k in (*VECTOR_FIELDS, *IMPACT_FIELDS)}}


def primary_cwe(weaknesses: list[dict], assigner: str) -> str | None:
    chosen = pick_by_source(weaknesses, assigner)
    if not chosen:
        return None
    for d in chosen.get("description", []):
        if d.get("value", "").startswith("CWE-"):
            return d["value"]
    return None


def english_description(descriptions: list[dict]) -> str:
    return next((d["value"] for d in descriptions if d.get("lang") == "en"), "")


def parse_record(cve: dict) -> dict:
    assigner = cve.get("sourceIdentifier", "")
    return {
        "cve_id": cve["id"],
        "published": cve["published"][:10],
        "cna": assigner,
        "description": english_description(cve.get("descriptions", [])),
        "cwe": primary_cwe(cve.get("weaknesses", []), assigner),
        **cvss_fields(cve.get("metrics", {}), assigner),
    }


def iter_feed(path: Path) -> Iterator[dict]:
    """Yield parsed rows from one yearly feed, skipping rejected CVEs."""
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        data = json.load(fh)
    for item in data["vulnerabilities"]:
        cve = item["cve"]
        if cve.get("vulnStatus") == "Rejected":
            continue
        yield parse_record(cve)
