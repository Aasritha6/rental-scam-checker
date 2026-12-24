"""Runs the real page without a browser. The checks are replaced, so there is no network."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from rental_scam_checker import daily_limits, pipeline

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def page(monkeypatch):
    # Empty values stop load_dotenv from reading real keys out of a local .env file.
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("ANAKIN_API_KEY", "")
    return AppTest.from_file(str(ROOT / "app.py"), default_timeout=30)


def click(page, label):
    next(b for b in page.button if b.label == label).click().run()
    assert not page.exception


def test_example_works_without_keys_and_says_so(page):
    page.run()
    assert "No language model is used" in page.info[0].value
    click(page, "Try an example")
    assert any("risk" in m.value and "HIGH_RISK" in m.value for m in page.markdown)


def test_check_stops_at_the_daily_limit(page, monkeypatch):
    checked = []

    async def fake_verify(text):
        checked.append(text)
        yield {"type": "verdict", "data": {"verdict": "LOW_RISK", "risk": 0, "summary": "", "next_steps": []}}

    monkeypatch.setenv("GEMINI_API_KEY", "not-a-real-key")
    monkeypatch.setattr(pipeline, "verify", fake_verify)
    monkeypatch.setattr(daily_limits, "LIMITS", daily_limits.DailyLimits("test", per_visitor=1, total=9))
    page.run()
    click(page, "Try an example")
    click(page, "Try an example")
    assert len(checked) == 1
    assert "your limit of 1" in page.warning[0].value
