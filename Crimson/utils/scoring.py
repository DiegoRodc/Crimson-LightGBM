"""Load a trained model and score feature dicts: shared by training and the pipeline.

scripts/train.py writes a model directory:
  model.txt       LightGBM booster
  artifact.json   features (ordered), categorical vocabularies, PU constant,
                  decision thresholds, feature version, metrics summary
The encoding below is the only place categorical values are mapped, so the
training script and the live pipeline turn a feature dict into model input
the same way.

Decision (research log, Phase 3):
  score >= t_high -> "scam"       (chosen for the target precision)
  score <  t_low  -> "benign"     (chosen to keep ~99% recall)
  otherwise       -> "uncertain"  (sent to the LLM)
"""
import json
import math
import os

import pandas as pd

OTHER = "__other__"


def fit_vocab(df, categorical, min_count=20):
    """Category values seen >= min_count times in training; the rest -> OTHER."""
    vocab = {}
    for c in categorical:
        counts = df[c].dropna().astype(str).value_counts()
        vocab[c] = sorted(counts[counts >= min_count].index.tolist()) + [OTHER]
    return vocab


def encode(df, features, vocab):
    """-> DataFrame with exactly `features`, categoricals as fixed-vocabulary pandas categories."""
    out = pd.DataFrame(index=df.index)
    for c in features:
        col = df[c] if c in df else pd.Series([None] * len(df), index=df.index)
        if c in vocab:
            cats = vocab[c]
            known = set(cats)
            s = col.astype(object).map(lambda v: None if _missing(v) else (str(v) if str(v) in known else OTHER))
            out[c] = pd.Categorical(s, categories=cats)
        else:
            out[c] = pd.to_numeric(col.astype(object).map(lambda v: float(v) if isinstance(v, bool) else v),
                                   errors="coerce")
    return out


def _missing(v):
    # None, NaN and pd.NA (parquet string columns) are all "missing"
    try:
        return v is None or bool(pd.isna(v))
    except (TypeError, ValueError):
        return False


def pu_adjust(p, c):
    """Elkan & Noto (2008): P(y=1|x) = P(s=1|x) / c, c = P(s=1|y=1)."""
    if not c:
        return p
    return (p / c).clip(upper=1.0) if hasattr(p, "clip") else min(p / c, 1.0)


class Scorer:
    def __init__(self, model_dir):
        import lightgbm as lgb  # only needed where models are scored
        with open(os.path.join(model_dir, "artifact.json"), encoding="utf-8") as f:
            self.artifact = json.load(f)
        self.booster = lgb.Booster(model_file=os.path.join(model_dir, "model.txt"))
        self.features = self.artifact["features"]
        self.vocab = self.artifact["vocab"]
        self.c = self.artifact.get("pu_c")
        self.t_high = self.artifact["thresholds"]["t_high"]
        self.t_low = self.artifact["thresholds"]["t_low"]

    def frame(self, rows):
        return encode(pd.DataFrame(rows), self.features, self.vocab)

    def predict(self, X):
        return pu_adjust(pd.Series(self.booster.predict(X), index=X.index), self.c)

    def decide(self, score):
        if self.t_high is not None and score >= self.t_high:
            return "scam"
        if self.t_low is not None and score < self.t_low:
            return "benign"
        return "uncertain"

    def score(self, feats, top=5):
        """One feature dict -> {'score', 'decision', 'top'}; top = largest SHAP contributions."""
        X = self.frame([feats])
        s = float(self.predict(X).iloc[0])
        contrib = self.booster.predict(X, pred_contrib=True)[0][:-1]  # last value is the bias
        order = sorted(range(len(contrib)), key=lambda i: -abs(contrib[i]))[:top]
        return {"score": round(s, 6), "decision": self.decide(s),
                "model_version": self.artifact.get("model_version"),
                "top": [{"feature": self.features[i], "value": _jsonable(feats.get(self.features[i])),
                         "shap": round(float(contrib[i]), 4)} for i in order]}


def _jsonable(v):
    if v is None or isinstance(v, (bool, int, str)):
        return v
    try:
        return None if math.isnan(float(v)) else float(v)
    except (TypeError, ValueError):
        return str(v)
