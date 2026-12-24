import asyncio
import json

import httpx

from rental_scam_checker import llm


def test_gemini_key_is_sent_in_a_header_and_not_in_the_url(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "not-a-real-key")
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    sent = []

    def answer(request):
        sent.append(request)
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": "{}"}]}}]})

    async def call():
        async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
            return await llm.extract_details(client, "2BHK, rent 20000", "not-a-real-key")

    assert asyncio.run(call()) == {}
    assert "not-a-real-key" not in str(sent[0].url)
    assert sent[0].headers["x-goog-api-key"] == "not-a-real-key"


def tactics_for(message, reply):
    def answer(request):
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": json.dumps(reply)}]}}]})

    async def call():
        async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
            return await llm.find_tactics(client, message, "not-a-real-key")

    return asyncio.run(call())


def test_a_quote_that_is_not_in_the_message_is_dropped():
    message = "Pay 2500 for the gate pass first"
    real = {"id": "gate_pass_fee", "quote": "Pay 2500 for the gate pass"}
    assert tactics_for(message, [real]) == [real]
    assert tactics_for(message, [{"id": "keys_courier", "quote": "keys by courier"}]) == []


def test_unknown_patterns_and_odd_replies_are_dropped():
    assert tactics_for("Pay 2500 now", [{"id": "made_up", "quote": "Pay 2500 now"}]) == []
    assert tactics_for("Pay 2500 now", {"id": "urgency"}) == []
