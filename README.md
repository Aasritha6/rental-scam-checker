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
| Message read by Gemini | with a key: looks for the same patterns in any language. Each one needs a quote that is really in the message, and it can only add risk | same as the rule |
| Trained model | TF-IDF + logistic regression on English, Hindi and Telugu messages. Counts only if nothing above fired | 20 |
| Rent vs. the area | searches 99acres, MagicBricks, NoBroker, Housing and Square Yards for the same BHK and locality, pulls the rents (not the deposits) from the results, compares with the cheapest tenth of them (needs at least 8) | 10 if under 80% of it, 30 if under 40% |
| Complaints about the number | web search for the number with scam/fraud words; only counts a page if the number and the complaint are in the same snippet | 40 |
| Copied description | searches for a distinctive sentence from the description and keeps only pages that contain its first 8 words; the same text elsewhere with a *different* number is a cloned listing. Text that a site writes itself is ignored | 35 |
| Number on other listings | the same number on 4+ listings | 10 |
| Caller ID | a Truecaller link to check yourself (their pages aren't scraped) | - |

**Verdict:** the weights of every signal that fired are added up (capped at 100).
50+ is high risk, 20+ is medium. Below that it's low risk only if at least two checks
found something to look at (the three readings of the message count as one). A check that times out or finds no page about the number is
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

### Messages

A message counts as flagged at a risk of 20 or more. **All the rental messages are synthetic**: they
were invented for this project, not collected from real chats, so these numbers don't say how the app
does on real messages. Half of each set is scams, which is far more than in real life.

| set | check | precision | recall | scams caught | genuine flagged |
|-----|-------|----------:|-------:|-------------:|----------------:|
| test (70) | original rules | 0.29 | 0.06 | 2/35 | 5/35 |
| test (70) | current rules | 0.94 | 0.43 | 15/35 | 1/35 |
| **test (70)** | **rules + trained model** | **0.96** | **0.74** | 26/35 | 1/35 |
| Hindi and Telugu script (20) | rules | - | 0.00 | 0/10 | 0/10 |
| Hindi and Telugu script (20) | rules + trained model | 0.78 | 0.70 | 7/10 | 2/10 |

- The model never saw the test messages in training, and its threshold comes from cross-validation on the
  training rows. There it caught 45% of scams, so 26/35 is probably optimistic.
- Logistic regression, a linear SVM, naive Bayes and a random forest were compared. The test scores were
  visible while choosing the training weights and the false-alarm limit.
- The rule for scams aimed at owners was written after the test mistakes had been read. It added 1 of the 15.
- The rules were written against the dev set (35/35 there), so that score means nothing by itself.
- None of 3,018 real everyday texts that weren't used in training were flagged.
- The Gemini reading isn't measured yet: `python eval/evaluate_gemini.py`.

### Rents

The first rule compared a rent with the area's median. Real listings showed why that fails: for the same
area, one site's typical 2BHK cost about twice the other's (owners on one, mostly agents on the other), so
a real Rs 17,000 flat was called "72% below the area". The rule now compares with the cheapest tenth.

`data/listing_rents.csv` has 198 advertised 2BHK rents from two sites. Each was compared with the rest of
its own site and with the other site:

| areas | comparisons | median rule: medium risk | current rule: medium risk |
|-------|------------:|-------------------------:|--------------------------:|
| Koramangala (used to design the rule) | 82 | 15 | 0 |
| **HSR Layout, Kondapur, Andheri West (unseen)** | 314 | 33 | **4** |

All 4 are two Andheri West flats at Rs 15,000 and 16,000, where the others start at 60,000. The price of
fewer false alarms is that a bait rent has to be very low to count: Rs 9,000 in Koramangala is strong
evidence against one site's rents and only a small note against the other's.

Reproduce with `python eval/evaluate.py` and `python eval/evaluate_rents.py`. Retrain with
`pip install -r requirements-train.txt && python scripts/train_model.py`. The messages are in `eval/`;
the `source` column says `synthetic` for every row. The everyday texts in `data/sms_ham.txt` are the
genuine messages of the [SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection)
by Almeida and Hidalgo (CC BY 4.0).

## How it works

The weights and the verdict come from fixed rules, not from the LLM. Gemini pulls rent/locality/BHK out
of free text when regexes can't, reads the message for the listed scam patterns, and writes a short
explanation of a verdict that's already been decided. If Gemini is down, you still get a verdict.

The web checks run concurrently (`asyncio.as_completed`), and each result is shown as soon
as it arrives, in the Streamlit UI or over server-sent events from the API.

```
rental_scam_checker/
  signals.py    every rule and the scoring, pure functions
  pipeline.py   parse input -> scrape -> concurrent checks -> verdict, as an async event stream
  sources.py    Anakin URL scraper + search
  classifier.py runs the trained model in plain Python (weights in model.json)
  llm.py        Gemini REST: field extraction, scam patterns, explanation
  limits.py     per-minute limit and input length cap
  daily_limits.py  per-visitor and daily limits for the app
  api.py        FastAPI SSE endpoint
app.py          Streamlit UI
scripts/        trains the model
data/           advertised rents and everyday texts
eval/           labelled messages and the script that measures the rules
tests/
```

## Known limits

- 9 of 35 scams in the synthetic test set are still missed. Treat "low risk" as "nothing obvious", and
  never pay before seeing the flat and the owner's ID.
- Hindi and Telugu script were trained on only 20 messages each, and 2 of 10 genuine ones were flagged.
  Other Indian languages need a Gemini key.
- A careful scammer with a fair rent and a fresh number will pass.
- An unrelated negative in the same part of a sentence can hide a scam: "Don't miss this flat pay
  token 5000 to hold" and "100% genuine no fraud pay Rs 5000 to hold" are both missed.
- The copied-description check compares only the first 8 words of one sentence, and only with the
  title and snippet the search returns.
- Rent comparison depends on how many prices the search snippets contain.
- The per-minute limits are kept in memory and reset on restart. Behind a proxy, the API can see all
  visitors as one IP address. The daily limits recognise a visitor by a hash of their IP address.
