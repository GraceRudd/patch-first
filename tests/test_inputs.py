from patchfirst import inputs


def test_text_keeps_only_well_formed_cve_ids():
    text = "<script>alert(1)</script> cve-2024-3400, CVE-2024-3400 CVE-21-1 CVE-2023-44487x GHSA-abcd"
    assert inputs.cves_from_text(text) == ["CVE-2024-3400"]


def test_text_normalizes_case_and_sorts():
    assert inputs.cves_from_text("cve-2025-0002 CVE-2025-0001") == ["CVE-2025-0001", "CVE-2025-0002"]


def test_trivy_skips_non_cve_ids_and_missing_sections():
    report = {"Results": [
        {"Vulnerabilities": [{"VulnerabilityID": "CVE-2023-4863"}, {"VulnerabilityID": "GHSA-xxxx-yyyy"}]},
        {"Vulnerabilities": None},
        {},
    ]}
    assert inputs.cves_from_trivy(report) == ["CVE-2023-4863"]
    assert inputs.cves_from_trivy({}) == []
