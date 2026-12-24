"""The trained scam-message model, in plain Python.

scripts/train_model.py trains it with scikit-learn and saves the weights as JSON. Running it
here without scikit-learn keeps the app small enough for a free server.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path

WORD = re.compile(r"\S+")


@lru_cache(maxsize=1)
def _model() -> dict:
    return json.loads((Path(__file__).parent / "model.json").read_text(encoding="utf-8"))


def word_terms(text: str) -> list[str]:
    words = WORD.findall(text.lower())
    return words + [f"{a} {b}" for a, b in zip(words, words[1:])]


def char_terms(text: str) -> list[str]:
    """2 to 5 letter pieces of each word with a space on both sides (scikit-learn's "char_wb")."""
    terms = []
    for word in re.sub(r"\s\s+", " ", text.lower()).split():
        padded = f" {word} "
        for n in range(2, 6):
            terms.append(padded[:n])
            if len(padded) <= n:  # a short word counts once, not once per length
                break
            terms.extend(padded[i:i + n] for i in range(1, len(padded) - n + 1))
    return terms


def _part(terms: list[str], vocabulary: dict) -> float:
    total = length = 0.0
    for term, count in Counter(terms).items():
        if term in vocabulary:
            idf, weight = vocabulary[term]
            value = (1 + math.log(count)) * idf
            total += value * weight
            length += value * value
    return total / math.sqrt(length) if length else 0.0


def decision(text: str) -> float:
    """The higher, the more it reads like a scam message. Not a probability."""
    m = _model()
    return m["intercept"] + _part(word_terms(text), m["words"]) + _part(char_terms(text), m["chars"])


def is_scam(text: str) -> bool:
    return decision(text) > _model()["threshold"]
