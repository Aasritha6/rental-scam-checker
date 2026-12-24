"""Train the scam-message model and write rental_scam_checker/model.json.

    pip install -r requirements-train.txt
    python scripts/train_model.py

TF-IDF (words + character n-grams) into logistic regression. Trained on eval/dev.csv,
eval/indic_train.csv and 1,500 real everyday texts from the SMS Spam Collection. The flagging
threshold comes from cross-validation on the training rows; the test files are only scored.
The weights are saved as JSON, so the app needs neither scikit-learn nor pickle.
"""
from __future__ import annotations

import csv
import json
import random
import sys
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold
from sklearn.pipeline import make_pipeline, make_union

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
OUT = ROOT / "rental_scam_checker" / "model.json"
HAM_IN_TRAINING = 1500
HAM_WEIGHT = 0.02  # there are far more everyday texts than rental messages
MAX_FALSE_ALARMS = 0.10  # share of genuine training messages that may be flagged in cross-validation


def rows(name: str) -> tuple[list[str], np.ndarray]:
    with open(ROOT / "eval" / f"{name}.csv", encoding="utf-8", newline="") as f:
        data = list(csv.DictReader(f))
    return [r["text"] for r in data], np.array([r["label"] == "scam" for r in data])


def everyday_texts() -> list[str]:
    lines = (ROOT / "data" / "sms_ham.txt").read_text(encoding="utf-8").splitlines()
    texts = sorted({line.strip() for line in lines if line.strip()})
    random.Random(0).shuffle(texts)
    return texts


def build():
    return make_pipeline(
        make_union(TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, token_pattern=r"\S+"),
                   TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True)),
        LogisticRegression(C=10, max_iter=3000))


def fit(texts, labels, ham):
    weights = np.r_[np.ones(len(texts)), np.full(len(ham), HAM_WEIGHT)]
    return build().fit(list(texts) + ham, np.r_[labels, np.zeros(len(ham), bool)],
                       logisticregression__sample_weight=weights)


def main() -> None:
    dev, indic = rows("dev"), rows("indic_train")
    texts, labels = dev[0] + indic[0], np.r_[dev[1], indic[1]]
    ham = everyday_texts()
    train_ham, unseen_ham = ham[:HAM_IN_TRAINING], ham[HAM_IN_TRAINING:]

    held_out = np.zeros(len(texts))
    for seed in range(5):
        for train, test in StratifiedKFold(5, shuffle=True, random_state=seed).split(texts, labels):
            m = fit([texts[i] for i in train], labels[train], train_ham)
            held_out[test] += m.decision_function([texts[i] for i in test]) / 5
    threshold = float(np.quantile(held_out[~labels], 1 - MAX_FALSE_ALARMS))
    print(f"cross-validation: {np.mean(held_out[labels] > threshold):.0%} of scams caught, "
          f"{np.mean(held_out[~labels] > threshold):.0%} of genuine flagged")

    model = fit(texts, labels, train_ham)
    words, chars = (v for _, v in model[0].transformer_list)
    coef = model[1].coef_[0]
    split = len(words.vocabulary_)
    # Each entry is [idf, weight]. idf is needed for the length normalisation, so weights near 0 stay.
    OUT.write_text(json.dumps({
        "threshold": round(threshold, 4), "intercept": round(float(model[1].intercept_[0]), 5),
        "words": {t: [round(float(words.idf_[i]), 4), round(float(coef[i]), 4)]
                  for t, i in sorted(words.vocabulary_.items())},
        "chars": {t: [round(float(chars.idf_[i]), 4), round(float(coef[split + i]), 4)]
                  for t, i in sorted(chars.vocabulary_.items())},
    }, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")

    from rental_scam_checker import classifier
    check = rows("test")[0] + unseen_ham[:300]
    gap = np.abs(model.decision_function(check) - [classifier.decision(t) for t in check]).max()
    print(f"wrote {OUT.name} ({OUT.stat().st_size / 1e6:.1f} MB); largest difference from scikit-learn {gap:.4f}")
    assert gap < 0.02
    print(f"unseen everyday texts flagged: {sum(map(classifier.is_scam, unseen_ham))}/{len(unseen_ham)}")


if __name__ == "__main__":
    main()
