"""FastAPI with a server-sent-events endpoint, so a client sees each check as it finishes.

    uvicorn rental_scam_checker.api:app --port 8000
    curl -N -X POST localhost:8000/api/verify -H 'content-type: application/json' -d '{"input": "..."}'
"""
from __future__ import annotations

import json

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from rental_scam_checker.limits import MAX_INPUT_CHARS, RateLimiter
from rental_scam_checker.pipeline import verify

load_dotenv()
app = FastAPI(title="Rental Scam Checker")
limiter = RateLimiter(max_calls=10, per_seconds=60)


class VerifyIn(BaseModel):
    input: str = Field(..., min_length=5, max_length=MAX_INPUT_CHARS)


@app.post("/api/verify")
async def verify_endpoint(body: VerifyIn, request: Request):
    if not limiter.allow(request.client.host):
        raise HTTPException(429, "Too many checks. Try again in a minute.")

    async def stream():
        async for event in verify(body.input):
            yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
        yield "data: {\"type\": \"done\"}\n\n"

    return StreamingResponse(stream(), media_type="text/event-stream")
