import json

from patchfirst import app_input, config


def test_rejects_oversized_input_instead_of_truncating():
    parsed = app_input.parse_pasted("CVE-2024-3400 " + "x" * config.MAX_INPUT_CHARS)
    assert parsed.error and not parsed.cve_ids


def test_rejects_empty_and_id_free_input():
    assert app_input.parse_pasted("   ").error
    assert app_input.parse_pasted("<img src=x onerror=alert(1)> http://evil.example").error


def test_rejects_too_many_ids():
    text = " ".join(f"CVE-2025-{i:05d}" for i in range(config.MAX_CVES + 1))
    assert "limit" in app_input.parse_pasted(text).error


def test_trivy_json_is_parsed_as_data():
    report = {"Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-2023-4863"},
                                               {"VulnerabilityID": "GHSA-aaaa"}]}]}
    parsed = app_input.parse_pasted(json.dumps(report))
    assert parsed.cve_ids == ("CVE-2023-4863",) and parsed.source == "trivy"


def test_broken_json_falls_back_to_text_search():
    parsed = app_input.parse_pasted('{"Results": [ CVE-2024-3400')
    assert parsed.cve_ids == ("CVE-2024-3400",) and parsed.source == "text"


def test_single_asset_environment_carries_toggles():
    env = app_input.single_asset_environment(("CVE-2024-3400",), True, False, True)
    (asset,) = env.assets
    assert asset.internet_exposed and not asset.admin_privileges and asset.sensitive_data
