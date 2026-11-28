"""Layer 2: adjust exploit likelihood for where each CVE sits in the client's environment.

Explainable rules, not ML. Each rule that fires is recorded and turned into a
plain-English reason, so every ranking can be explained to a client.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field

from patchfirst import config


@dataclass(frozen=True)
class Asset:
    id: str
    name: str
    type: str
    internet_exposed: bool
    admin_privileges: bool
    sensitive_data: bool
    cves: tuple[str, ...]


@dataclass(frozen=True)
class Environment:
    client: str
    assets: tuple[Asset, ...]

    @classmethod
    def from_dict(cls, data: dict) -> "Environment":
        assets = []
        for a in data["assets"]:
            flags = {k: a[k] for k in ("internet_exposed", "admin_privileges", "sensitive_data")}
            if not all(isinstance(v, bool) for v in flags.values()):
                raise ValueError(f"asset {a.get('id')}: context flags must be true/false")
            assets.append(Asset(id=str(a["id"]), name=str(a["name"]), type=str(a["type"]),
                                cves=tuple(str(c).upper() for c in a["cves"]), **flags))
        return cls(client=str(data["client"]), assets=tuple(assets))


@dataclass(frozen=True)
class CveScore:
    """What the model knows about one CVE (one row of the score table)."""
    cve_id: str
    exploit_probability: float | None   # None: older than the model covers (KEV-only row)
    percentile: float | None
    cvss: float | None
    attack_vector: str | None
    in_kev: bool
    epss: float | None = None
    top_features: tuple[dict, ...] = ()


@dataclass
class Finding:
    rank: int
    cve_id: str
    asset_id: str
    exploit_probability: float | None
    cvss: float | None
    epss: float | None
    priority: float
    reason: str
    top_features: tuple[dict, ...]
    rules_fired: list[str] = field(default_factory=list)


@dataclass
class Report:
    findings: list[Finding]
    unknown: list[str]   # CVE IDs not in the score table: review manually, never guessed


def likelihood_phrase(cve: CveScore) -> str:
    if cve.in_kev:
        return "Attackers are already exploiting this (listed in CISA's Known Exploited Vulnerabilities catalog)."
    if cve.percentile is None:
        return "No model score for this vulnerability."
    pct = int(cve.percentile)  # floor, so 98.6 reads "98%", never overstating
    if cve.percentile >= config.VERY_LIKELY_PERCENTILE:
        return f"Very likely to be exploited: riskier than {pct}% of known vulnerabilities."
    if cve.percentile >= config.LIKELY_PERCENTILE:
        return f"More likely than most to be exploited: riskier than {pct}% of known vulnerabilities."
    return "Unlikely to be targeted soon based on similar past vulnerabilities."


def assess(cve: CveScore, asset: Asset) -> tuple[float, list[str], str]:
    """Return (priority, rules fired, plain-English reason) for one CVE on one asset."""
    base = config.KEV_BASE_PRIORITY if cve.in_kev else (cve.exploit_probability or 0.0)
    priority, rules, where = base, [], []
    network_reachable = cve.attack_vector in (None, "N")  # unknown vector: assume reachable

    if asset.internet_exposed and network_reachable:
        priority *= config.INTERNET_EXPOSED_MULT
        rules.append("internet_exposed")
        where.append("is reachable from the internet")
    elif asset.internet_exposed:
        rules.append("internet_exposed_but_local_only")
    if asset.admin_privileges:
        priority *= config.ADMIN_PRIVILEGES_MULT
        rules.append("admin_privileges")
        where.append("runs with admin permissions")
    if asset.sensitive_data:
        priority *= config.SENSITIVE_DATA_MULT
        rules.append("sensitive_data")
        where.append("can reach sensitive data")

    likely = cve.in_kev or (cve.percentile or 0.0) >= config.TOXIC_MIN_PERCENTILE
    toxic = likely and "internet_exposed" in rules and (asset.admin_privileges or asset.sensitive_data)
    if toxic:
        rules.insert(0, "toxic_combination")

    reason = likelihood_phrase(cve)
    if where:
        reason += f" {asset.name} " + _join(where) + "."
    if "internet_exposed_but_local_only" in rules:
        reason += " It needs local access, so internet exposure alone doesn't make it reachable."
    if toxic:
        reason = "Toxic combination. " + reason
    return priority, rules, reason


def score(environment: Environment, table: Mapping[str, CveScore]) -> Report:
    """Rank every (asset, CVE) pair in the environment, highest priority first."""
    findings, unknown = [], set()
    for asset in environment.assets:
        for cve_id in dict.fromkeys(asset.cves):  # de-duplicate, keep order
            cve = table.get(cve_id)
            if cve is None:
                unknown.add(cve_id)
                continue
            priority, rules, reason = assess(cve, asset)
            findings.append(Finding(0, cve_id, asset.id, cve.exploit_probability, cve.cvss, cve.epss,
                                    priority, reason, cve.top_features, rules))
    findings.sort(key=lambda f: (-f.priority, -(f.cvss or 0), f.cve_id, f.asset_id))
    for i, f in enumerate(findings, start=1):
        f.rank = i
    return Report(findings=findings, unknown=sorted(unknown))


PATCH_NOW, PATCH_SOON, ROUTINE = "Patch now", "Patch soon", "Routine"


def tier(finding: Finding, cve: CveScore) -> str:
    """Three plain verdicts for the client view."""
    if cve.in_kev or "toxic_combination" in finding.rules_fired:
        return PATCH_NOW
    if (cve.percentile or 0.0) >= config.LIKELY_PERCENTILE:
        return PATCH_SOON
    return ROUTINE


def _join(parts: list[str]) -> str:
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]
