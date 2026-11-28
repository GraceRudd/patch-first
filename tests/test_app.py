"""End-to-end checks of the Streamlit app, run headless with Streamlit's AppTest."""

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "app" / "streamlit_app.py")


def all_text(at: AppTest) -> str:
    parts = [m.value for m in at.markdown] + [c.value for c in at.caption] + [e.value for e in at.error]
    return "\n".join(parts)


@pytest.fixture
def app():
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception, at.exception
    return at


def test_sample_client_renders_ranked_findings(app):
    text = all_text(app)
    assert "Patch these first" in [s.value for s in app.subheader]
    assert "Patch now" in text
    assert "don't paste real scan results" in [i.value for i in app.info][0]


def test_pasted_html_is_never_rendered_as_html(app):
    app.radio[0].set_value("Your own CVE list or scan").run()
    app.text_area[0].input("<script>alert(1)</script> CVE-2023-4863 <img src=x onerror=alert(2)>")
    app.toggle[0].set_value(True)
    app.button[0].click().run()
    assert not app.exception
    text = all_text(app)
    assert "CVE\\-2023\\-4863" in text or "CVE-2023-4863" in text
    assert "<script>" not in text and "onerror" not in text


def test_pasted_input_without_cves_shows_error(app):
    app.radio[0].set_value("Your own CVE list or scan").run()
    app.text_area[0].input("hello http://example.com")
    app.button[0].click().run()
    assert app.error and "No CVE IDs found" in app.error[0].value
