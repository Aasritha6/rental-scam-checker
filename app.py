"""Rental Scam Checker UI.  streamlit run app.py"""
from __future__ import annotations

import asyncio
import os

import streamlit as st
from dotenv import load_dotenv

from rental_scam_checker import daily_limits
from rental_scam_checker.limits import MAX_INPUT_CHARS, app_limiter
from rental_scam_checker.pipeline import verify

load_dotenv()
st.set_page_config(page_title="Rental Scam Checker", layout="centered")
st.markdown(
    """<style>
    .block-container{padding-top:2.2rem;max-width:760px}
    .pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:.78rem;margin-left:6px}
    .ok{background:#e7f3ec;color:#1f6b45}.flagged{background:#fbe9e7;color:#a33b2f}
    .no,.skipped{background:#f0f0f0;color:#666}
    .verdict{padding:14px 16px;border-radius:8px;margin:8px 0 4px}
    .HIGH_RISK{background:#fbe9e7;border-left:4px solid #a33b2f}
    .MEDIUM_RISK{background:#fff4e0;border-left:4px solid #b7791f}
    .LOW_RISK{background:#e7f3ec;border-left:4px solid #1f6b45}
    .INCONCLUSIVE{background:#f0f0f0;border-left:4px solid #888}
    </style>""",
    unsafe_allow_html=True,
)

LABEL = {"HIGH_RISK": "High risk: don't pay anything yet", "MEDIUM_RISK": "Some warning signs",
         "LOW_RISK": "No warning signs found", "INCONCLUSIVE": "Not enough to go on"}

st.title("Rental Scam Checker")
st.write("Paste a rental listing link, the owner's number, or the message they sent you. "
         "It checks the wording, the rent against the area, complaints about the number, and "
         "whether the description was copied from another listing.")

HAS_KEYS = bool(os.getenv("GEMINI_API_KEY") or os.getenv("ANAKIN_API_KEY"))
if HAS_KEYS:
    st.caption("The listing text goes to Gemini and to a web search service. This app does not save what you paste.")
else:
    st.info("Demo mode: there are no API keys, so only the wording check runs. No language model is used.")

example = ("2BHK in Koramangala, Bengaluru for Rs 9,000. I am an army officer posted to Jammu, "
           "keys will be sent by courier. Pay 5000 token amount on GPay to hold the flat, "
           "3 other families are interested. Call 9876543210")
text = st.text_area("Listing", height=130, max_chars=MAX_INPUT_CHARS, placeholder="https://www.nobroker.in/property/...  or  9876543210  or  paste the message")
c1, c2 = st.columns([1, 1])
run = c1.button("Check", type="primary", width="stretch")
if c2.button("Try an example", width="stretch"):
    text, run = example, True
    st.info(example)

run = run and bool(text.strip())
if run and not app_limiter.allow("app"):
    st.warning("Too many checks right now. Try again in a minute.")
    run = False
if run and HAS_KEYS:
    over_limit = daily_limits.LIMITS.take(daily_limits.visitor_id(st.context.headers))
    if over_limit:
        st.warning(over_limit)
        run = False
if run:
    checks_box = st.container()

    async def go():
        async for event in verify(text.strip()):
            if event["type"] == "check":
                c = event["data"]
                with checks_box.container(border=True):
                    st.markdown(f"**{c['name']}** <span class='pill {c['status']}'>{c['status']}</span>", unsafe_allow_html=True)
                    st.write(c["detail"])
                    for s in c["signals"]:
                        st.markdown(f"- {s['message']} *(+{s['weight']})*")
                    if c["links"]:
                        st.caption(" · ".join(f"[{l['label']}]({l['url']})" for l in c["links"]))
            elif event["type"] == "verdict":
                v = event["data"]
                st.markdown(
                    f"<div class='verdict {v['verdict']}'><b>{LABEL[v['verdict']]}</b> · risk {v['risk']}/100</div>",
                    unsafe_allow_html=True,
                )
                if v["summary"]:
                    st.write(v["summary"])
                for step in v["next_steps"]:
                    st.markdown(f"- {step}")

    with st.spinner("Checking..."):
        asyncio.run(go())

st.caption("This flags common scam patterns; it can't prove a listing is genuine. "
           "Never pay a deposit before you've seen the flat and the owner's documents.")
