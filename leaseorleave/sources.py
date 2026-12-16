"""Anakin.io API: URL scraper (async job + polling) and web search."""
from __future__ import annotations

import asyncio
import os

import httpx

BASE = "https://api.anakin.io/v1"


class SourceError(RuntimeError):
    pass


def _headers() -> dict:
    key = os.getenv("ANAKIN_API_KEY")
    if not key:
        raise SourceError("ANAKIN_API_KEY is not set")
    return {"X-API-Key": key}


async def scrape(client: httpx.AsyncClient, url: str, timeout_s: float = 45) -> dict:
    """Returns {'markdown': str, 'json': dict}. Listing sites are JS-heavy, so a
    real browser is used and requests go through Indian proxies."""
    r = await client.post(f"{BASE}/url-scraper", headers=_headers(),
                          json={"url": url, "country": "in", "useBrowser": True, "generateJson": True})
    if r.status_code >= 400:
        raise SourceError(f"scraper HTTP {r.status_code}")
    job_id = r.json()["jobId"]

    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    while loop.time() < deadline:
        job = (await client.get(f"{BASE}/url-scraper/{job_id}", headers=_headers())).json()
        if job.get("status") == "completed":
            return {"markdown": job.get("markdown") or "", "json": job.get("generatedJson") or {}}
        if job.get("status") == "failed":
            raise SourceError(job.get("error") or "scrape failed")
        await asyncio.sleep(1.5)
    raise SourceError(f"scrape timed out after {timeout_s:.0f}s")


async def search(client: httpx.AsyncClient, query: str, limit: int = 8) -> list[dict]:
    """Returns [{'url','title','snippet'}]."""
    r = await client.post(f"{BASE}/search", headers=_headers(), json={"prompt": query, "limit": limit})
    if r.status_code >= 400:
        raise SourceError(f"search HTTP {r.status_code}")
    return [
        {"url": x.get("url", ""), "title": x.get("title", ""), "snippet": x.get("snippet", "")}
        for x in r.json().get("results", [])
    ]
