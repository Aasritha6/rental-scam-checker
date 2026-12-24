"""The whole pipeline with a fake network."""
import asyncio

import httpx
import pytest

from rental_scam_checker import pipeline, sources


@pytest.fixture(autouse=True)
def no_llm(monkeypatch):
    async def fail(*args, **kwargs):
        raise RuntimeError("no LLM in tests")

    monkeypatch.setattr(pipeline.llm, "extract_details", fail)
    monkeypatch.setattr(pipeline.llm, "explain", fail)


def run(text):
    async def collect():
        return [event async for event in pipeline.verify(text)]

    events = asyncio.run(collect())
    checks = {e["data"]["name"]: e["data"] for e in events if e["type"] == "check"}
    return checks, events[-1]["data"]


def use_search(monkeypatch, result):
    async def fake_search(client, query, key, limit=8):
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(sources, "search", fake_search)


def test_search_timeout_does_not_crash_the_run(monkeypatch):
    use_search(monkeypatch, httpx.ReadTimeout("slow"))
    checks, verdict = run("9876543210")
    assert checks["Complaints about the number"]["status"] == "no data"
    assert verdict["verdict"] == "INCONCLUSIVE"


def test_scrape_timeout_does_not_crash_the_run(monkeypatch):
    async def slow_scrape(client, url, key):
        raise httpx.ConnectTimeout("slow")

    monkeypatch.setattr(sources, "scrape", slow_scrape)
    use_search(monkeypatch, [])
    checks, verdict = run("https://example.com/flat/1")
    assert checks["Listing page"]["status"] == "no data"
    assert verdict["verdict"] == "INCONCLUSIVE"


def test_phone_only_with_no_results_is_inconclusive(monkeypatch):
    use_search(monkeypatch, [])
    checks, verdict = run("9876543210")
    assert checks["Complaints about the number"]["status"] == "no data"
    assert checks["Number on other listings"]["status"] == "no data"
    assert verdict["verdict"] == "INCONCLUSIVE"


def test_results_about_another_number_are_not_evidence(monkeypatch):
    use_search(monkeypatch, [{"url": "https://a.example", "title": "Flats for rent", "snippet": "call 9123456780"}])
    _, verdict = run("9876543210")
    assert verdict["verdict"] == "INCONCLUSIVE"


def test_phone_seen_in_a_normal_listing_counts_as_evidence(monkeypatch):
    use_search(monkeypatch, [{"url": "https://a.example", "title": "2BHK", "snippet": "call 9876543210"}])
    checks, verdict = run("9876543210")
    assert checks["Complaints about the number"]["status"] == "ok"
    assert verdict["verdict"] == "LOW_RISK"


def test_reply_that_is_not_json_does_not_crash_the_run(monkeypatch):
    use_search(monkeypatch, ValueError("not JSON"))
    _, verdict = run("9876543210")
    assert verdict["verdict"] == "INCONCLUSIVE"


def test_link_that_loads_but_has_no_other_evidence_is_inconclusive(monkeypatch):
    async def login_page(client, url, key):
        return {"markdown": "Please log in to see the details of this flat", "json": {}}

    monkeypatch.setattr(sources, "scrape", login_page)
    use_search(monkeypatch, [])
    _, verdict = run("https://example.com/flat/1")
    assert verdict["verdict"] == "INCONCLUSIVE"


def test_rent_is_picked_over_the_deposit():
    assert pipeline.parse_input("deposit Rs 1,50,000, rent Rs 30,000").rent == 30000


def test_unrelated_search_result_is_not_a_copied_description(monkeypatch):
    use_search(monkeypatch, [{"url": "https://dentist.example", "title": "Dentist", "snippet": "call 9123456780"}])
    checks, verdict = run("Sunny 2BHK facing the park with a big balcony and covered parking. Call 9876543210")
    assert checks["Copied description"]["status"] == "no data"
    assert verdict["risk"] == 0 and verdict["verdict"] == "INCONCLUSIVE"


def test_link_labels_have_no_line_breaks_or_brackets():
    link = pipeline.link({"title": "2 BHK Flats · [\n\t  Koramangala](x)", "url": "https://example.com"})
    assert link == {"label": "2 BHK Flats · Koramangala (x)", "url": "https://example.com"}
