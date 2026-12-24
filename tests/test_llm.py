import asyncio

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
