import pytest

from patchfirst import config, context


def asset(aid="a", exposed=False, admin=False, sensitive=False, cves=("CVE-2025-0001",)):
    return context.Asset(aid, f"Asset {aid}", "test", exposed, admin, sensitive, tuple(cves))


def cve(cid="CVE-2025-0001", p=0.01, pct=50.0, av="N", kev=False):
    return context.CveScore(cid, p, pct, 7.5, av, kev)


def test_kev_outranks_any_model_score():
    table = {"CVE-1": cve("CVE-1", p=0.9, pct=99.9), "CVE-2": cve("CVE-2", p=0.001, pct=10, kev=True)}
    env = context.Environment("c", (asset(cves=("CVE-1", "CVE-2")),))
    report = context.score(env, table)
    assert [f.cve_id for f in report.findings] == ["CVE-2", "CVE-1"]
    assert [f.rank for f in report.findings] == [1, 2]


def test_internet_exposure_ignored_for_local_only_vulnerabilities():
    p_net, rules_net, _ = context.assess(cve(av="N"), asset(exposed=True))
    p_local, rules_local, reason = context.assess(cve(av="L"), asset(exposed=True))
    assert p_net == pytest.approx(0.01 * config.INTERNET_EXPOSED_MULT)
    assert p_local == pytest.approx(0.01)
    assert "internet_exposed" in rules_net and "internet_exposed_but_local_only" in rules_local
    assert "local access" in reason


def test_toxic_combination_needs_likely_exploit_exposure_and_impact():
    likely = cve(pct=config.TOXIC_MIN_PERCENTILE + 1)
    unlikely = cve(pct=config.TOXIC_MIN_PERCENTILE - 1)
    assert "toxic_combination" in context.assess(likely, asset(exposed=True, sensitive=True))[1]
    assert "toxic_combination" not in context.assess(unlikely, asset(exposed=True, sensitive=True))[1]
    assert "toxic_combination" not in context.assess(likely, asset(exposed=False, sensitive=True))[1]
    assert "toxic_combination" not in context.assess(likely, asset(exposed=True))[1]


def test_same_cve_ranks_higher_on_riskier_asset():
    env = context.Environment("c", (asset("internal"), asset("exposed", exposed=True, admin=True)))
    report = context.score(env, {"CVE-2025-0001": cve()})
    assert [f.asset_id for f in report.findings] == ["exposed", "internal"]


def test_unknown_cves_are_listed_not_guessed():
    env = context.Environment("c", (asset(cves=("CVE-2025-0001", "CVE-1999-0001")),))
    report = context.score(env, {"CVE-2025-0001": cve()})
    assert report.unknown == ["CVE-1999-0001"]
    assert len(report.findings) == 1


def test_percentile_wording_never_rounds_up():
    reason = context.likelihood_phrase(cve(pct=98.9))
    assert "98%" in reason and "Very likely" not in reason


def test_kev_only_row_without_model_score():
    priority, _, reason = context.assess(cve(p=None, pct=None, kev=True), asset())
    assert priority == config.KEV_BASE_PRIORITY
    assert "already exploiting" in reason


def test_environment_rejects_non_boolean_flags():
    data = {"client": "c", "assets": [{"id": "a", "name": "A", "type": "t", "internet_exposed": "yes",
                                       "admin_privileges": False, "sensitive_data": False, "cves": []}]}
    with pytest.raises(ValueError):
        context.Environment.from_dict(data)
