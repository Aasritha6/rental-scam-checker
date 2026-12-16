# LeaseOrLeave

Checks an Indian rental listing for the usual scam signs before you pay a token deposit.
Paste a listing link, the owner's phone number, or the WhatsApp message they sent you.

Started at the Anakin AI Hackathon 2026 (first version in Next.js, live at
https://leaseorleave-m45x.vercel.app/). This version is Python.

## The scam it targets

A flat is listed well below the going rent. The "owner" can't show it (posted elsewhere,
often claiming to be in the army; or abroad), offers to courier the keys, and asks for a
token amount over UPI to "hold" it because other families are interested. The listing is
often a real one copied from another site with the number swapped. Once the money is sent
the number goes dead.

## What it checks

| check | how | weight |
|-------|-----|-------:|
| Listing wording | regex rules for the scripts above: pay before visit, token to hold, UPI advance, defence-officer transfer, keys by courier, owner abroad, urgency | 10-35 each |
| Rent vs. the area | searches 99acres, MagicBricks, NoBroker, Housing and Square Yards for the same BHK and locality, pulls rupee amounts from the results, compares with the median (needs at least 3) | 12 if 25-40% below, 30 if more |
| Complaints about the number | web search for the number with scam/fraud words; only counts a page if the number and the complaint are in the same snippet | 40 |
| Copied description | exact-phrase search for a distinctive sentence from the description; the same text elsewhere with a *different* number is a cloned listing | 35 (8 if same number) |
| Number on other listings | the same number on 4+ listings | 10 |
| Caller ID | a Truecaller link to check yourself (their pages aren't scraped) | - |

**Verdict:** the weights of every signal that fired are added up (capped at 100).
50+ is high risk, 20+ is medium. Below that it's low risk only if at least two checks
actually completed; otherwise it says *inconclusive* rather than giving a false all-clear.

The score is decided by these rules, not by the LLM. Gemini does two small jobs: pulling
rent/locality/BHK out of free text when regexes can't, and writing a short explanation of
a verdict that's already been decided. If Gemini is down, you still get the verdict.

The web checks run concurrently (`asyncio.as_completed`), and each result is shown as soon
as it arrives, in the Streamlit UI or over server-sent events from the API.

## Run

```bash
pip install -r requirements.txt
cp .env.example .env          # GEMINI_API_KEY, ANAKIN_API_KEY
streamlit run app.py          # "Try an example" works without keys (wording check only)
pytest -q                     # 15 tests, no network
```

API: `uvicorn leaseorleave.api:app --port 8000`, then

```bash
curl -N -X POST localhost:8000/api/verify -H 'content-type: application/json' \
     -d '{"input": "2BHK Koramangala Rs 9000, pay token on GPay to hold, call 9876543210"}'
```

## Layout

```
leaseorleave/
  signals.py    every rule and the scoring, pure functions
  pipeline.py   parse input -> scrape -> concurrent checks -> verdict, as an async event stream
  sources.py    Anakin URL scraper + search
  llm.py        Gemini REST: field extraction, explanation
  api.py        FastAPI SSE endpoint
app.py          Streamlit UI
tests/
```

## Limits

It recognises known patterns; a careful scammer with a fair rent and a fresh number will
pass. Rent comparison depends on how many prices the search snippets contain. Treat
"low risk" as "nothing obvious", and never pay before seeing the flat and the owner's ID.
