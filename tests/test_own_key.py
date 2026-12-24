"""Visitors with their own API key. The network is replaced by a function that writes down which key
each request carried, so these tests see what a real provider would see."""
import json
import os
from pathlib import Path

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from rental_scam_checker import daily_limits

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def network(monkeypatch):
    class Network:
        rejected = set()
        while_waiting = None

    net = Network()
    net.requests = []

    async def send(client, request, **kwargs):
        key = request.headers.get("X-API-Key") or request.headers["x-goog-api-key"]
        net.requests.append((key, request.content.decode()))
        if net.while_waiting and True:
            other_visitor, net.while_waiting = net.while_waiting, None
            other_visitor()
        if key in net.rejected:
            return httpx.Response(401, json={}, request=request)
        if "anakin" in request.url.host:
            return httpx.Response(200, json={"results": []}, request=request)
        answer = json.dumps({"rent": 9000, "city": "Bengaluru", "locality": "Koramangala", "bhk": "2BHK",
                             "summary": f"summary for {key}", "next_steps": []})
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": answer}]}}]}, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    monkeypatch.setenv("GEMINI_API_KEY", "server-gemini-key")
    monkeypatch.setenv("ANAKIN_API_KEY", "server-anakin-key")
    monkeypatch.setattr(daily_limits, "LIMITS", daily_limits.DailyLimits("test", per_visitor=0, total=0))
    return net


def keys_used(network):
    return {key for key, _ in network.requests}


def click(page, label):
    next(b for b in page.button if b.label == label).click().run()
    assert not page.exception


def open_page(gemini="", anakin=""):
    page = AppTest.from_file(str(ROOT / "app.py"), default_timeout=30).run()
    page.text_input(key="own_Gemini").set_value(gemini)
    page.text_input(key="own_Anakin").set_value(anakin).run()
    assert not page.exception
    return page


def text(page):
    return " ".join(m.value for m in page.markdown)


def check(page, name):
    page.text_area[0].set_value(f"This is {name}. I am an army officer, keys will be sent by courier to your home. "
                                f"The rent is Rs 9,000 a month. Call 9876543210")
    click(page, "Check")


def test_two_visitors_at_the_same_time_only_use_their_own_keys(network):
    ann, bob = open_page("ann-gemini-key", "ann-anakin-key"), open_page("bob-gemini-key", "bob-anakin-key")
    network.while_waiting = lambda: check(bob, "bob")  # Bob checks while Ann's first request is still open
    check(ann, "ann")
    assert keys_used(network) == {"ann-gemini-key", "ann-anakin-key", "bob-gemini-key", "bob-anakin-key"}
    for key, body in network.requests:
        assert "This is ann" not in body or key.startswith("ann")
        assert "This is bob" not in body or key.startswith("bob")
    assert "summary for ann-gemini-key" in text(ann) and "summary for bob-gemini-key" in text(bob)


def test_wrong_keys_give_clear_errors_and_the_server_keys_are_not_used(network, caplog):
    network.rejected = {"ann-gemini-key", "ann-anakin-key"}
    page = open_page("ann-gemini-key", "ann-anakin-key")
    check(page, "ann")
    assert {e.value.split(" rejected")[0] for e in page.error} == {"Gemini", "Anakin"}
    assert "Listing wording" in text(page) and "HIGH_RISK" in text(page)
    assert keys_used(network) == {"ann-gemini-key", "ann-anakin-key"}
    assert "ann-gemini-key" not in text(page) + str(page.error) + caplog.text
    assert "ann-gemini-key" not in os.environ.values()


def test_one_own_key_is_not_completed_with_a_server_key(network):
    page = open_page(gemini="ann-gemini-key")
    check(page, "ann")
    assert "Add your Anakin key too" in page.info[0].value
    assert keys_used(network) == {"ann-gemini-key"}
    assert "Listing wording" in text(page)


def test_remove_key_goes_back_to_the_free_tries(network):
    page = open_page("ann-gemini-key", "ann-anakin-key")
    click(page, "Remove key")
    check(page, "ann")
    assert "your limit of 0" in page.warning[0].value
    assert "Listing wording" in text(page)
    assert network.requests == []
