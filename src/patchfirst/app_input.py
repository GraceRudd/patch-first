"""Validate pasted web-app input. Everything pasted is untrusted plain text.

Never stored, logged, executed, or fetched: it is only searched for CVE IDs.
"""

import json
from dataclasses import dataclass

from patchfirst import config, inputs
from patchfirst.context import Asset, Environment


@dataclass(frozen=True)
class ParsedInput:
    cve_ids: tuple[str, ...] = ()
    source: str = ""          # "trivy" or "text"
    error: str | None = None


def parse_pasted(text: str) -> ParsedInput:
    if len(text) > config.MAX_INPUT_CHARS:
        return ParsedInput(error=f"That's too much text (limit: {config.MAX_INPUT_CHARS:,} characters). "
                                 "Paste just the CVE IDs instead.")
    if not text.strip():
        return ParsedInput(error="Paste some CVE IDs or a scanner report first.")

    ids, source = None, "text"
    if text.lstrip().startswith("{"):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict) and "Results" in data:
            ids, source = inputs.cves_from_trivy(data), "trivy"
    if ids is None:
        ids = inputs.cves_from_text(text)

    if not ids:
        return ParsedInput(error="No CVE IDs found. They look like CVE-2024-3400.")
    if len(ids) > config.MAX_CVES:
        return ParsedInput(error=f"Found {len(ids):,} CVE IDs; the limit is {config.MAX_CVES:,} per check.")
    return ParsedInput(cve_ids=tuple(ids), source=source)


def single_asset_environment(cve_ids, internet_exposed: bool, admin_privileges: bool,
                             sensitive_data: bool) -> Environment:
    """A pasted list becomes a one-asset environment, so it uses the same scoring path."""
    asset = Asset(id="your-system", name="This system", type="pasted list",
                  internet_exposed=internet_exposed, admin_privileges=admin_privileges,
                  sensitive_data=sensitive_data, cves=tuple(cve_ids))
    return Environment(client="Your system", assets=(asset,))
