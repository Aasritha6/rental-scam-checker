"""Anakin.io API: URL scraper (async job + polling) and web search."""
from __future__ import annotations

import asyncio

import httpx

BASE = "https://api.anakin.io/v1"


class SourceError(RuntimeError):
    pass


def _headers(key: str) -> dict:
    if not key:
        raise SourceError("web lookups are off")
    return {"X-API-Key": key}


def _check_status(what: str, r: httpx.Response) -> None:
    if r.status_code == 401:
        raise SourceError("Anakin rejected the API key")
    if r.status_code >= 400:
        raise SourceError(f"{what} HTTP {r.status_code}")


async def scrape(client: httpx.AsyncClient, url: str, key: str, timeout_s: float = 45) -> dict:
    """Returns {'markdown': str, 'json': dict}. Listing sites are JS-heavy, so a
    real browser is used and requests go through Indian proxies."""
    r = await client.post(f"{BASE}/url-scraper", headers=_headers(key),
                          json={"url": url, "country": "in", "useBrowser": True, "generateJson": True})
    _check_status("scraper", r)
    job_id = r.json()["jobId"]

    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    while loop.time() < deadline:
        job = (await client.get(f"{BASE}/url-scraper/{job_id}", headers=_headers(key))).json()
        if job.get("status") == "completed":
            return {"markdown": job.get("markdown") or "", "json": job.get("generatedJson") or {}}
        if job.get("status") == "failed":
            raise SourceError(job.get("error") or "scrape failed")
        await asyncio.sleep(1.5)
    raise SourceError(f"scrape timed out after {timeout_s:.0f}s")


async def search(client: httpx.AsyncClient, query: str, key: str, limit: int = 8) -> list[dict]:
    """Returns [{'url','title','snippet'}]."""
    r = await client.post(f"{BASE}/search", headers=_headers(key), json={"prompt": query, "limit": limit})
    _check_status("search", r)
    return [
        {"url": x.get("url", ""), "title": x.get("title", ""), "snippet": x.get("snippet", "")}
        for x in r.json().get("results", [])
    ]
