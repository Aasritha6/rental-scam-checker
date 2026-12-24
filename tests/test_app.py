"""Runs the real page without a browser. The checks are replaced, so there is no network."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from rental_scam_checker import daily_limits, limits, pipeline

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


def results(page):
    return " ".join(m.value for m in page.markdown)


def test_wording_check_still_runs_over_the_daily_limit(page, monkeypatch):
    used = []

    async def fake_verify(text, keys):
        used.append(keys)
        async for event in real_verify(text, pipeline.Keys()):
            yield event

    real_verify = pipeline.verify
    monkeypatch.setenv("GEMINI_API_KEY", "not-a-real-key")
    monkeypatch.setattr(pipeline, "verify", fake_verify)
    monkeypatch.setattr(daily_limits, "LIMITS", daily_limits.DailyLimits("test", per_visitor=1, total=9))
    page.run()
    click(page, "Try an example")
    click(page, "Try an example")
    assert used == [pipeline.Keys(gemini="not-a-real-key"), pipeline.Keys()]
    assert "your limit of 1" in page.warning[0].value and "your own key" in page.warning[0].value
    assert "Listing wording" in results(page) and "HIGH_RISK" in results(page)


def test_wording_check_still_runs_over_the_shared_minute_limit(page, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "not-a-real-key")
    monkeypatch.setattr(limits, "app_limiter", limits.RateLimiter(max_calls=0, per_seconds=60))
    page.run()
    click(page, "Try an example")
    assert "Too many checks" in page.warning[0].value
    assert "Listing wording" in results(page) and "HIGH_RISK" in results(page)
