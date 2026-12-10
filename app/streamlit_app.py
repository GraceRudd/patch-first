"""Patch First web app.

Security design (see design.md): pasted input is plain text only, searched for
CVE IDs and nothing else; nothing is stored or logged; no URL is ever fetched;
no file uploads; every dynamic string is escaped before display.
"""

import json
import re
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

try:
    from patchfirst import app_input, config, context, paths, table
except ImportError:  # running without `pip install -e .`
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from patchfirst import app_input, config, context, paths, table

MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~])")
TIER_ICON = {context.PATCH_NOW: "🔴", context.PATCH_SOON: "🟠", context.ROUTINE: "⚪"}


def md_escape(text: object) -> str:
    """Escape Markdown/HTML-significant characters so text displays literally."""
    return MD_SPECIAL.sub(r"\\\1", str(text))


@st.cache_resource(show_spinner="Loading vulnerability scores…")
def load_table() -> table.ScoreTable:
    return table.ScoreTable.load(paths.SCORE_TABLE)


@st.cache_resource
def load_metadata() -> dict:
    return json.loads(paths.APP_METADATA.read_text(encoding="utf-8"))


@st.cache_resource
def load_sample() -> context.Environment:
    data = json.loads((paths.SAMPLES / "environment.json").read_text(encoding="utf-8"))
    return context.Environment.from_dict(data)


def pct(value) -> str:
    return "–" if value is None else f"{value:.1%}" if value >= 0.001 else "<0.1%"


def render_report(env: context.Environment, scores: table.ScoreTable) -> None:
    report = context.score(env, scores)
    names = {a.id: a.name for a in env.assets}
    rows = []
    for f in report.findings:
        cve = scores[f.cve_id]
        rows.append({"finding": f, "cve": cve, "tier": context.tier(f, cve)})

    counts = pd.Series([r["tier"] for r in rows]).value_counts()
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Findings", f"{len(rows):,}")
    c2.metric(f"{TIER_ICON[context.PATCH_NOW]} Patch now", int(counts.get(context.PATCH_NOW, 0)))
    c3.metric(f"{TIER_ICON[context.PATCH_SOON]} Patch soon", int(counts.get(context.PATCH_SOON, 0)))
    c4.metric("Not scored", len(report.unknown))

    if not rows:
        st.warning("None of these CVEs are in the score table (it covers CVEs published since 2021, "
                   "plus every CVE known to be exploited).")
    else:
        st.subheader("Patch these first")
        for r in rows[: config.FINDINGS_SHOWN]:
            f = r["finding"]
            with st.container(border=True):
                where = "" if len(env.assets) == 1 else f" · {md_escape(names[f.asset_id])}"
                st.markdown(f"**{f.rank}. {TIER_ICON[r['tier']]} {r['tier']}: "
                            f"[{md_escape(f.cve_id)}](https://nvd.nist.gov/vuln/detail/{f.cve_id})**{where}")
                st.markdown(md_escape(f.reason))

    with st.expander("Analyst view: scores, signals and every finding"):
        st.markdown(
            "**Model probability**: calibrated chance of being added to CISA KEV within a year of "
            "publication. **Priority**: that probability (or 1.0 if already exploited) multiplied by "
            "the context rules. **Signals**: what raised the model score most.")
        table_rows = [{
            "Rank": r["finding"].rank,
            "Verdict": r["tier"],
            "CVE": r["finding"].cve_id,
            "System": names[r["finding"].asset_id],
            "Model probability": pct(r["cve"].exploit_probability),
            "Percentile": None if r["cve"].percentile is None else round(r["cve"].percentile, 1),
            "EPSS": pct(r["cve"].epss),
            "CVSS": r["cve"].cvss,
            "In KEV": "yes" if r["cve"].in_kev else "",
            "Priority": round(r["finding"].priority, 4),
            "Context rules": ", ".join(r["finding"].rules_fired),
            "Signals": "; ".join(t["feature"] for t in r["finding"].top_features),
        } for r in rows]
        st.dataframe(pd.DataFrame(table_rows), hide_index=True, width="stretch")
        if report.unknown:
            st.markdown("**Not scored** (published before 2021 and not known to be exploited, or "
                        "newer than the score table). Review these manually:")
            st.text(", ".join(report.unknown))


def main() -> None:
    st.set_page_config(page_title="Patch First", page_icon="🩹", layout="wide")
    st.title("Patch First")
    st.markdown("Which vulnerabilities to patch first, and why, based on how likely attackers are to "
                "use them and where they sit in your environment.")
    st.info("**Please don't paste real scan results or anything confidential.** Scan output shows what "
            "is vulnerable. Nothing you enter is stored or logged, and no links are ever visited.",
            icon="🔒")

    scores = load_table()
    mode = st.radio("Try it with", ["A sample client", "Your own CVE list or scan"], horizontal=True)

    if mode == "A sample client":
        env = load_sample()
        st.caption(f"{md_escape(env.client)}: three servers scanned with Trivy (old public container images).")
        st.dataframe(pd.DataFrame([{
            "System": a.name, "Type": a.type, "Internet-facing": "yes" if a.internet_exposed else "",
            "Admin permissions": "yes" if a.admin_privileges else "",
            "Sensitive data": "yes" if a.sensitive_data else "", "CVEs found": len(a.cves),
        } for a in env.assets]), hide_index=True, width="stretch")
        render_report(env, scores)
    else:
        with st.form("paste"):
            text = st.text_area(
                "Paste CVE IDs, or a Trivy JSON report as text",
                max_chars=config.MAX_INPUT_CHARS, height=180,
                placeholder="CVE-2024-3400\nCVE-2023-4863\nCVE-2025-27363")
            st.markdown("**Where does this system sit?**")
            exposed = st.toggle("Reachable from the internet")
            admin = st.toggle("Runs with admin permissions")
            sensitive = st.toggle("Can reach sensitive data")
            submitted = st.form_submit_button("Prioritize", type="primary")
        if submitted:
            parsed = app_input.parse_pasted(text)
            if parsed.error:
                st.error(parsed.error)
            else:
                st.caption(f"Found {len(parsed.cve_ids):,} CVE IDs.")
                env = app_input.single_asset_environment(parsed.cve_ids, exposed, admin, sensitive)
                render_report(env, scores)

    meta = load_metadata()
    st.divider()
    st.caption(
        f"Model scores {meta['cves_scored']:,} CVEs published since 2021. CISA KEV as of "
        f"{meta['kev_as_of']}; EPSS as of {meta['epss_as_of']}. "
        "This product uses data from the NVD but is not endorsed or certified by the NVD. "
        "EPSS scores from FIRST (first.org/epss). Known-exploited data: CISA KEV catalog (CC0). "
        "A portfolio project, not a substitute for professional advice. "
        "[Client brief](https://github.com/GraceRudd/patch-first/blob/main/docs/client_brief.md) · "
        "[Source code and method](https://github.com/GraceRudd/patch-first)")


main()
