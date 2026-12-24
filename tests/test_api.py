import pytest
from fastapi.testclient import TestClient

from rental_scam_checker import api
from rental_scam_checker.limits import RateLimiter


@pytest.fixture
def client(monkeypatch):
    async def fake_verify(text):
        yield {"type": "verdict", "data": {"verdict": "INCONCLUSIVE"}}

    monkeypatch.setattr(api, "verify", fake_verify)
    monkeypatch.setattr(api, "limiter", RateLimiter(max_calls=2, per_seconds=60))
    return TestClient(api.app)


def test_too_long_input_is_rejected(client):
    assert client.post("/api/verify", json={"input": "x" * 5001}).status_code == 422


def test_third_request_in_a_minute_is_rejected(client):
    codes = [client.post("/api/verify", json={"input": "9876543210"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_limiter_counts_each_caller_and_forgets_old_calls():
    limiter = RateLimiter(max_calls=1, per_seconds=60)
    assert limiter.allow("a", now=0)
    assert not limiter.allow("a", now=59)
    assert limiter.allow("b", now=59)
    assert limiter.allow("a", now=61)
    assert limiter.allow("c", now=500)
    assert list(limiter.calls) == ["c"]  # callers with no recent calls are dropped
