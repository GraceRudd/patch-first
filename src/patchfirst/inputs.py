"""Turn untrusted pasted input into CVE ID lists. Allowlist only: anything that
isn't a well-formed CVE ID is ignored, never interpreted."""

import re

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def cves_from_text(text: str) -> list[str]:
    return sorted({m.upper() for m in CVE_PATTERN.findall(text)})


def cves_from_trivy(report: dict) -> list[str]:
    """CVE IDs from a parsed Trivy JSON report (non-CVE IDs like GHSA-... are skipped)."""
    ids = set()
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            vid = str(vuln.get("VulnerabilityID", ""))
            if CVE_PATTERN.fullmatch(vid):
                ids.add(vid.upper())
    return sorted(ids)
