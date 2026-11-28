"""Read-only lookup over the committed score table, shaped for context.score()."""

import json
from collections.abc import Iterator, Mapping
from pathlib import Path

import pandas as pd

from patchfirst.context import CveScore


def _none(value):
    if pd.isna(value):
        return None
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else value


class ScoreTable(Mapping):
    """Maps CVE ID -> CveScore, built row by row on lookup (cheap on memory)."""

    def __init__(self, frame: pd.DataFrame):
        self._df = frame.set_index("cve_id")

    @classmethod
    def load(cls, path: Path) -> "ScoreTable":
        return cls(pd.read_parquet(path))

    def __getitem__(self, cve_id: str) -> CveScore:
        r = self._df.loc[cve_id]
        return CveScore(
            cve_id=cve_id,
            exploit_probability=_none(r["exploit_probability"]),
            percentile=_none(r["percentile"]),
            cvss=_none(r["cvss_score"]),
            attack_vector=_none(r["cvss_AV"]),
            in_kev=bool(r["in_kev"]),
            epss=_none(r["epss"]),
            top_features=tuple(json.loads(r["top_features"] or "[]")),
        )

    def __contains__(self, cve_id: object) -> bool:
        return cve_id in self._df.index

    def get(self, cve_id, default=None):
        return self[cve_id] if cve_id in self else default

    def __iter__(self) -> Iterator[str]:
        return iter(self._df.index)

    def __len__(self) -> int:
        return len(self._df)
