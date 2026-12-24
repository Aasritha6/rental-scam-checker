# Rental Scam Checker

Checks an Indian rental listing for the usual scam signs before you pay a token deposit.

**[Live demo](https://rental-scam-checker.onrender.com)** · [Original hackathon version](https://leaseorleave.vercel.app) · [Portfolio](https://portfolio-coral-two-53.vercel.app)

[![tests](https://github.com/Aasritha6/rental-scam-checker/actions/workflows/tests.yml/badge.svg?branch=fix/resume)](https://github.com/Aasritha6/rental-scam-checker/actions/workflows/tests.yml)

<img src="docs/screenshot.png" alt="The built-in example: five checks, a high-risk verdict and next steps" width="620">

*The built-in example with real web checks and a Gemini explanation.*

Paste a listing link, the owner's phone number, or the WhatsApp message they sent you.
Started at the Anakin AI Hackathon 2026 as LeaseOrLeave, written in Next.js. This version is a rewrite
in Python.

## Try it in a minute

The demo runs on a free server, so the first load can take a minute.

1. Press "Try an example". Each check appears as soon as it finishes.
2. Paste a message of your own, such as one from WhatsApp, and press "Check".

## The scam it targets

A flat is listed well below the going rent. The "owner" can't show it (posted elsewhere,
often claiming to be in the army; or abroad), offers to courier the keys, and asks for a
token amount over UPI to "hold" it because other families are interested. The listing is
often a real one copied from another site with the number swapped. Once the money is sent
the number goes dead.

## What it checks

| check | how | weight |
|-------|-----|-------:|
| Listing wording | regex rules in English and romanised Hindi: pay before visit, token to hold, gate-pass fee, visit charge, QR-code "refund", defence-officer transfer, keys by courier, owner abroad, urgency and a few more. Warnings such as "never pay before visiting" are recognised and ignored | 10-35 each |
| Rent vs. the area | searches 99acres, MagicBricks, NoBroker, Housing and Square Yards for the same BHK and locality, pulls the rents (not the deposits) from the results, compares with the median (needs at least 3) | 12 if 25-40% below, 30 if more |
| Complaints about the number | web search for the number with scam/fraud words; only counts a page if the number and the complaint are in the same snippet | 40 |
| Copied description | searches for a distinctive sentence from the description and keeps only pages that contain its first 8 words; the same text elsewhere with a *different* number is a cloned listing | 35 (8 if same number) |
| Number on other listings | the same number on 4+ listings | 10 |
| Caller ID | a Truecaller link to check yourself (their pages aren't scraped) | - |

**Verdict:** the weights of every signal that fired are added up (capped at 100).
50+ is high risk, 20+ is medium. Below that it's low risk only if at least two checks
found something to look at. A check that times out or finds no page about the number is
marked "no data" and doesn't count. Otherwise it says *inconclusive* rather than giving a false all-clear.

## Use your own key

Nobody needs a key to try the live demo. The wording
check always runs. After the free checks, only the web checks and the written explanation are off. To carry on with the real model, open "Use your own
key" in the sidebar and add your own Gemini and Anakin keys. The demo's limits then don't apply, and its own key is
never used for you, even if yours fails.

Your key is kept only in your browser session's memory on the server. It is passed along as a function
argument (`rental_scam_checker/own_key.py`), and never put in a global variable, an environment variable, a shared
cache, a log or a file. A test lets two visitors use the app at the same time and checks which key every
request carried.

## Run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py          # "Try an example" works without keys (wording check only)
```

For the web checks and the written explanation, run `cp .env.example .env` and fill in
`ANAKIN_API_KEY` and `GEMINI_API_KEY`. Tests: `pytest -q` (no keys, no network).

API: `uvicorn rental_scam_checker.api:app --port 8000`, then

```bash
curl -N -X POST localhost:8000/api/verify -H 'content-type: application/json' \
     -d '{"input": "2BHK Koramangala Rs 9000, pay token on GPay to hold, call 9876543210"}'
```

The API takes at most 5,000 characters per message and 10 checks a minute per IP address.
The Streamlit app allows 20 full checks a minute in total, and has a limit per visitor and per day
(`rental_scam_checker/daily_limits.py`). Over a limit, the wording check still runs. People on one
network share the visitor limit, because a visitor is recognised by a hash of their IP address.

## Results

How well the wording rules alone separate scam messages from genuine ones. A message counts
as flagged at a risk of 20 or more. **All 140 messages are synthetic**: they were invented for
this project, not collected from real chats, so these numbers don't say how the rules do on
real messages. Half of each set is scams, which is far more than in real life.

| set | rules | precision | recall | scams caught | genuine flagged |
|-----|-------|----------:|-------:|-------------:|----------------:|
| dev (70) | original | 0.50 | 0.23 | 8/35 | 8/35 |
| dev (70) | current | 1.00 | 1.00 | 35/35 | 0/35 |
| **test (70)** | original | 0.29 | 0.06 | 2/35 | 5/35 |
| **test (70)** | current | **0.93** | **0.40** | 14/35 | 1/35 |

The rules were written against the dev set, so its perfect score means nothing by itself. The
test set was committed before the current rules were written. One rule was changed after the test
set was first scored: "pay before visit" no longer fires on "visit the flat, and after that pay the
deposit". That false alarm was found in a code review, not from the test set, and re-scoring gave
the same numbers. Two more false alarms were fixed the same way: army words in an address
("Military Road, posted by owner") and a free gate pass ("gate pass, no charge"). Both sets were
made up in one go, so even the test score is probably optimistic. The gap is the main weakness of regex rules: they rarely raise a false
alarm, but they miss a scam that is worded in a new way.

Reproduce with `python eval/evaluate.py`. The messages are in `eval/dev.csv` and `eval/test.csv`;
the `source` column says `synthetic` for every row.

## How it works

The score is decided by these rules, not by the LLM. Gemini does two small jobs: pulling
rent/locality/BHK out of free text when regexes can't, and writing a short explanation of
a verdict that's already been decided. If Gemini is down, you still get the verdict.

The web checks run concurrently (`asyncio.as_completed`), and each result is shown as soon
as it arrives, in the Streamlit UI or over server-sent events from the API.

```
rental_scam_checker/
  signals.py    every rule and the scoring, pure functions
  pipeline.py   parse input -> scrape -> concurrent checks -> verdict, as an async event stream
  sources.py    Anakin URL scraper + search
  llm.py        Gemini REST: field extraction, explanation
  limits.py     per-minute limit and input length cap
  daily_limits.py  per-visitor and daily limits for the app
  api.py        FastAPI SSE endpoint
app.py          Streamlit UI
eval/           labelled messages and the script that measures the rules
tests/
```

## Known limits

- On the synthetic test set the wording rules missed 21 of 35 scams. Treat "low risk" as
  "nothing obvious", and never pay before seeing the flat and the owner's ID.
- Hindi is only understood in Latin letters, and only for a few phrases. Other languages aren't covered.
- A careful scammer with a fair rent and a fresh number will pass.
- An unrelated negative in the same part of a sentence can hide a scam: "Don't miss this flat pay
  token 5000 to hold" and "100% genuine no fraud pay Rs 5000 to hold" are both missed.
- The copied-description check compares only the first 8 words of one sentence, and only with the
  title and snippet the search returns.
- Rent comparison depends on how many prices the search snippets contain.
- The per-minute limits are kept in memory and reset on restart. Behind a proxy, the API can see all
  visitors as one IP address. The daily limits recognise a visitor by a hash of their IP address.
