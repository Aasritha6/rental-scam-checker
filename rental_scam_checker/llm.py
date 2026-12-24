"""Gemini, called over REST. Used for two things only:

1. pulling rent/city/address out of free text when the regexes can't;
2. writing the plain-English explanation of a verdict.

It never decides the verdict or the score; signals.py does.
"""
from __future__ import annotations

import json
import os

import httpx

URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"


async def _generate(client: httpx.AsyncClient, prompt: str, schema: dict, key: str) -> dict:
    if not key:
        raise RuntimeError("there is no Gemini key")
    model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json", "responseSchema": schema, "temperature": 0.2},
    }
    for attempt in range(3):  # Gemini returns 503 under load; back off and retry
        r = await client.post(URL.format(model=model), headers={"x-goog-api-key": key}, json=body, timeout=60)
        if r.status_code != 503:
            break
        await _sleep(1.5 * 2**attempt)
    if r.status_code in (401, 403) or (r.status_code == 400 and "API key" in r.text):
        raise RuntimeError("Gemini rejected the API key")
    if r.status_code >= 400:
        raise RuntimeError(f"Gemini HTTP {r.status_code}: {r.text[:200]}")
    text = r.json()["candidates"][0]["content"]["parts"][0]["text"]
    return json.loads(text)


async def _sleep(s: float) -> None:
    import asyncio

    await asyncio.sleep(s)


async def extract_details(client: httpx.AsyncClient, text: str, key: str) -> dict:
    schema = {
        "type": "OBJECT",
        "properties": {
            "rent": {"type": "NUMBER", "nullable": True, "description": "monthly rent in rupees"},
            "city": {"type": "STRING", "nullable": True},
            "locality": {"type": "STRING", "nullable": True, "description": "neighbourhood, e.g. Koramangala"},
            "bhk": {"type": "STRING", "nullable": True, "description": "e.g. 2BHK"},
        },
    }
    prompt = ("Extract the monthly rent, city, locality and BHK from this Indian rental listing. "
              f"Use null for anything not stated.\n\n\"\"\"{text[:4000]}\"\"\"")
    return await _generate(client, prompt, schema, key)


async def explain(client: httpx.AsyncClient, verdict: str, risk: int, signals: list[dict], checks: list[dict],
                  key: str) -> dict:
    schema = {
        "type": "OBJECT",
        "properties": {
            "summary": {"type": "STRING"},
            "next_steps": {"type": "ARRAY", "items": {"type": "STRING"}},
        },
        "required": ["summary", "next_steps"],
    }
    prompt = f"""You are explaining a rental-fraud check to a flat-hunter in India.
The verdict and score are already decided; don't change them and don't add facts
that aren't below.

Verdict: {verdict} (risk {risk}/100)
Signals that fired: {json.dumps(signals) if signals else "none"}
Checks run: {json.dumps(checks)}

Write a 2-3 sentence summary in plain words, then 2-4 concrete next steps
(for example: visit before paying anything, ask for the owner's ID and an
electricity bill in their name, pay only by bank transfer against a signed agreement)."""
    return await _generate(client, prompt, schema, key)
