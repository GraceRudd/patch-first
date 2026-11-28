"""Feature engineering. Every feature is knowable at CVE publication time."""

import re

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from patchfirst import config

# Plain-language attack phrases. Readable flags make explanations clear to a client.
KEYWORDS = {
    "kw_remote_code_execution": r"remote code execution|execute arbitrary code|arbitrary code execution",
    "kw_unauthenticated": r"unauthenticated|without authentication|no authentication|pre-auth",
    "kw_auth_bypass": r"authentication bypass|bypass authentication|bypass the authentication",
    "kw_command_injection": r"command injection|os command|inject commands",
    "kw_deserialization": r"deserializ",
    "kw_path_traversal": r"path traversal|directory traversal",
    "kw_sql_injection": r"sql injection",
    "kw_privilege_escalation": r"privilege escalation|escalate privileges|elevation of privilege",
    "kw_memory_corruption": r"use[- ]after[- ]free|out[- ]of[- ]bounds write|heap overflow|buffer overflow|type confusion",
    "kw_actively_exploited": r"exploited in the wild|actively exploited|may have been exploited",
    "kw_xss": r"cross[- ]site scripting|\bxss\b",
    "kw_wordpress_plugin": r"wordpress|plugin for wordpress",
    "kw_denial_of_service": r"denial of service|\bdos\b|crash",
}

CVSS_CATS = ["cvss_AV", "cvss_AC", "cvss_PR", "cvss_UI", "cvss_C", "cvss_I", "cvss_A"]
CATEGORICAL = [*CVSS_CATS, "cwe", "cna"]
NUMERIC = ["cvss_score", "cvss_missing", "cna_prior_kev_log", "cna_prior_cves_log"]
FLAGS = list(KEYWORDS)
TEXT = "description"


def keyword_flags(text: pd.Series) -> pd.DataFrame:
    lower = text.fillna("").str.lower()
    return pd.DataFrame({name: lower.str.contains(pat, regex=True).astype(int)
                         for name, pat in KEYWORDS.items()}, index=text.index)


def cna_history(df: pd.DataFrame) -> pd.DataFrame:
    """For each CVE: how many earlier CVEs, and earlier KEV additions, its assigner had.

    Counts only events strictly before the CVE's publication date and never
    the CVE's own KEV entry, so nothing from the future leaks in.
    """
    prior_cves = np.zeros(len(df), dtype=np.int64)
    prior_kev = np.zeros(len(df), dtype=np.int64)
    pos = {idx: i for i, idx in enumerate(df.index)}
    for _, group in df.groupby("cna", sort=False):
        pub = group["published"].to_numpy(dtype="datetime64[ns]")
        kev_dates = np.sort(group["kev_date"].dropna().to_numpy(dtype="datetime64[ns]"))
        sorted_pub = np.sort(pub)
        n_cves = np.searchsorted(sorted_pub, pub, side="left")
        n_kev = np.searchsorted(kev_dates, pub, side="left")
        own = group["kev_date"].to_numpy(dtype="datetime64[ns]")
        n_kev = n_kev - ((~np.isnat(own)) & (own < pub)).astype(int)
        rows = [pos[i] for i in group.index]
        prior_cves[rows] = n_cves
        prior_kev[rows] = n_kev
    return pd.DataFrame({"cna_prior_cves": prior_cves, "cna_prior_kev": prior_kev}, index=df.index)


def top_values(values: pd.Series, n: int) -> list[str]:
    return values.value_counts().head(n).index.tolist()


def prepare(df: pd.DataFrame, top_cnas: list[str], top_cwes: list[str]) -> pd.DataFrame:
    """Add derived columns. top_cnas/top_cwes come from training data only."""
    out = df.copy()
    for col in CVSS_CATS:
        out[col] = out[col].fillna("missing").astype(str)
    out["cwe"] = out["cwe"].where(out["cwe"].isin(top_cwes), np.where(out["cwe"].isna(), "missing", "other"))
    out["cna"] = out["cna"].where(out["cna"].isin(top_cnas), "other")
    out["cvss_missing"] = out["cvss_score"].isna().astype(int)
    out["cna_prior_kev_log"] = np.log1p(out["cna_prior_kev"])
    out["cna_prior_cves_log"] = np.log1p(out["cna_prior_cves"])
    out[FLAGS] = keyword_flags(out[TEXT])
    out[TEXT] = out[TEXT].fillna("")
    return out


def linear_preprocessor() -> ColumnTransformer:
    """Sparse design matrix for logistic regression."""
    return ColumnTransformer([
        ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL),
        ("num", make_pipeline(SimpleImputer(strategy="median"), StandardScaler()), NUMERIC),
        ("flag", "passthrough", FLAGS),
        ("text", TfidfVectorizer(max_features=config.TFIDF_MAX_FEATURES, min_df=config.TFIDF_MIN_DF,
                                 ngram_range=(1, 2), sublinear_tf=True, stop_words="english",
                                 token_pattern=r"(?u)\b[a-zA-Z][a-zA-Z]+\b"), TEXT),
    ], sparse_threshold=1.0)


def tree_frame(df: pd.DataFrame) -> pd.DataFrame:
    """Dense frame for gradient boosting: categoricals as pandas categories."""
    frame = df[[*CATEGORICAL, *NUMERIC, *FLAGS]].copy()
    for col in CATEGORICAL:
        frame[col] = frame[col].astype("category")
    return frame


CWE_NAMES = {
    "CWE-20": "improper input validation", "CWE-22": "path traversal", "CWE-77": "command injection",
    "CWE-78": "OS command injection", "CWE-79": "cross-site scripting", "CWE-89": "SQL injection",
    "CWE-94": "code injection", "CWE-119": "memory buffer error", "CWE-125": "out-of-bounds read",
    "CWE-200": "information exposure", "CWE-269": "improper privilege management",
    "CWE-284": "improper access control", "CWE-287": "improper authentication",
    "CWE-288": "authentication bypass", "CWE-306": "missing authentication",
    "CWE-352": "cross-site request forgery", "CWE-400": "resource exhaustion",
    "CWE-416": "use after free", "CWE-434": "unrestricted file upload",
    "CWE-476": "NULL pointer dereference", "CWE-502": "unsafe deserialization",
    "CWE-787": "out-of-bounds write", "CWE-862": "missing authorization",
    "CWE-863": "incorrect authorization", "CWE-918": "server-side request forgery",
}


def readable(name: str) -> str:
    """Turn a transformed feature name into a short plain-English label."""
    name = re.sub(r"^(cat|num|flag|text)__", "", name)
    cvss_names = {"AV": "attack vector", "AC": "attack complexity", "PR": "privileges required",
                  "UI": "user interaction", "C": "confidentiality impact", "I": "integrity impact",
                  "A": "availability impact"}
    m = re.match(r"cvss_(AV|AC|PR|UI|C|I|A)_(.+)", name)
    if m:
        return f"CVSS {cvss_names[m.group(1)]} = {m.group(2)}"
    if name.startswith("kw_"):
        return "mentions " + name[3:].replace("_", " ")
    if name.startswith("cna_prior_kev"):
        return "assigner's past exploited CVEs"
    if name.startswith("cna_prior_cves"):
        return "assigner's past CVE volume"
    if name.startswith("cna_"):
        return "assigner: " + name[4:]
    if name.startswith("cwe_"):
        cwe = name[4:]
        return f"weakness: {CWE_NAMES[cwe]} ({cwe})" if cwe in CWE_NAMES else f"weakness: {cwe}"
    if name == "cvss_score":
        return "CVSS base score"
    if name == "cvss_missing":
        return "no CVSS score"
    return f'description word "{name}"'
