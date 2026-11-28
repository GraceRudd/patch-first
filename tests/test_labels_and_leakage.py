import pandas as pd

from patchfirst import config, features, labels, nvd

W = config.LABEL_WINDOW_DAYS


def frame(rows):
    df = pd.DataFrame(rows, columns=["cve_id", "published", "kev_date", "cna"])
    df["published"] = pd.to_datetime(df["published"])
    df["kev_date"] = pd.to_datetime(df["kev_date"])
    return df


def test_label_window_boundaries():
    pub = pd.Timestamp("2024-01-01")
    cves = pd.DataFrame({"cve_id": ["at", "after", "zero_day", "never"], "published": [pub] * 4})
    kev = pd.DataFrame({"cve_id": ["at", "after", "zero_day"],
                        "kev_date": [pub + pd.Timedelta(days=W), pub + pd.Timedelta(days=W + 1),
                                     pub - pd.Timedelta(days=3)]})
    out = labels.add_labels(cves, kev).set_index("cve_id")["exploited"]
    assert out.to_dict() == {"at": 1, "after": 0, "zero_day": 1, "never": 0}


def test_split_boundaries_and_unlabeled_tail():
    cutoff = pd.Timestamp("2025-06-30")
    pub = pd.Series(pd.to_datetime([config.TRAIN_END, "2024-01-01", config.VAL_END, "2025-01-01",
                                    "2025-06-30", "2025-07-01"]))
    assert labels.assign_split(pub, cutoff).tolist() == ["train", "val", "val", "test", "test", "unlabeled"]


def test_cna_history_ignores_future_and_own_kev_entry():
    df = frame([
        ("A1", "2022-01-01", "2022-01-10", "x"),   # exploited 9 days after publication
        ("A2", "2022-02-01", "2022-01-25", "x"),   # zero-day: own KEV date precedes publication
        ("A3", "2022-03-01", None, "x"),
        ("B1", "2022-03-01", None, "y"),
    ])
    h = features.cna_history(df).set_index(df["cve_id"])
    assert h.loc["A1"].tolist() == [0, 0]
    assert h.loc["A2"].tolist() == [1, 1]          # A1's KEV only; its own entry is excluded
    assert h.loc["A3"].tolist() == [2, 2]
    assert h.loc["B1"].tolist() == [0, 0]          # other assigner's history never counts


def test_metric_source_prefers_assigner_then_nvd_never_leaky():
    leaky = next(iter(config.LEAKY_METRIC_SOURCES))
    items = [{"source": leaky, "v": 1}, {"source": config.NVD_SOURCE, "v": 2}, {"source": "cna", "v": 3}]
    assert nvd.pick_by_source(items, "cna")["v"] == 3
    assert nvd.pick_by_source(items[:2], "cna")["v"] == 2
    assert nvd.pick_by_source(items[:1], "cna") is None


def test_parse_record_drops_post_publication_fields():
    record = {"id": "CVE-2025-0001", "published": "2025-01-02T00:00:00", "sourceIdentifier": "cna",
              "descriptions": [{"lang": "en", "value": "Remote code execution."}],
              "references": [{"url": "u", "tags": ["Exploit"]}], "configurations": [{}],
              "vulnStatus": "Analyzed", "metrics": {}, "weaknesses": []}
    row = nvd.parse_record(record)
    assert not {"references", "configurations", "vulnStatus"} & set(row)
    assert row["cvss_score"] is None and row["published"] == "2025-01-02"
