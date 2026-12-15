"""End-to-end check of scripts/train.py + utils/scoring.py on synthetic domains.

Synthetic data only exercises the code path; its metrics mean nothing.
"""
import json
import os
import random
import sys

import numpy as np
import pandas as pd
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))

lgb = pytest.importorskip("lightgbm")
pytest.importorskip("sklearn")

from utils import features as F  # noqa: E402
from utils import scoring as S  # noqa: E402
import train  # noqa: E402

SCAM = ["apex", "nova", "crypto", "trade", "invest", "capital", "fx", "global", "bit", "coin",
        "asset", "wealth", "prime", "profit", "vault", "yield", "chain", "mining", "options"]
PLAIN = ["garden", "bakery", "studio", "law", "dental", "photo", "travel", "home", "design", "shop",
         "blog", "music", "river", "family", "kitchen", "pets", "auto", "repair", "yoga", "books"]


def make_table(path, seed=0):
    rnd = random.Random(seed)
    rows = []
    for fam in range(300):                       # 300 scam families x 5 sites
        stem = rnd.choice(SCAM) + rnd.choice(SCAM)
        tld = rnd.choice(["com", "live", "online", "pro", "ltd"])
        for j in range(5):
            dom = f"{stem}{rnd.choice(['', 'pro', 'hub', str(rnd.randint(1, 99))])}{j}.{tld}"
            rows.append({"domain": dom, "label": 1, "group_id": fam, "source": "team_csv",
                         "observed_at": None, "sample_rate": 1.0})
    for i in range(4000):                        # unlabeled, ~3% hidden scams
        hidden = rnd.random() < 0.03
        words = SCAM if hidden else PLAIN
        dom = f"{rnd.choice(words)}{rnd.choice(PLAIN)}{rnd.randint(0, 999)}.{rnd.choice(['com', 'org', 'net', 'de'])}"
        rows.append({"domain": dom, "label": 0, "group_id": 1000 + i, "source": "certstream",
                     "observed_at": None, "sample_rate": rnd.choice([1.0, 0.01])})
    df = pd.DataFrame(rows).drop_duplicates("domain")
    feats = pd.DataFrame([F.domain_features(d) for d in df["domain"]], index=df.index)
    df = pd.concat([df, feats], axis=1)
    for c in F.CATEGORICAL & set(df.columns):
        df[c] = df[c].astype("string")
    df.to_parquet(path, index=False)
    return df


def test_train_end_to_end(tmp_path):
    data = tmp_path / "model_a.parquet"
    df = make_table(data)
    out = tmp_path / "model"
    m = train.main(["--data", str(data), "--model", "A", "--out", str(out), "--folds", "3",
                    "--rounds", "300", "--priors", "0.05,0.01", "--target-precision", "0.9"])

    for f in ("model.txt", "artifact.json", "metrics.json", "importance.csv", "oof.parquet", "test_scores.parquet"):
        assert (out / f).exists(), f
    art = json.loads((out / "artifact.json").read_text())
    assert art["features"] and art["feature_version"] == F.FEATURE_VERSION
    assert "e_registrar" in m["features_dropped"]          # all-missing in this data
    assert 0 < art["pu_c"] <= 1
    assert m["test"]["roc_auc"] > 0.9                       # synthetic task is easy
    assert m["t_high"] is not None and m["t_low"] is not None and m["t_low"] <= m["t_high"]

    # grouped split: no group on both sides
    oof = pd.read_parquet(out / "oof.parquet")
    test = pd.read_parquet(out / "test_scores.parquet")
    assert not set(oof.group_id) & set(test.group_id)

    # the pipeline's Scorer reproduces the training script's test scores
    sc = S.Scorer(str(out))
    row = df.set_index("domain").loc[test.domain.iloc[0]]
    res = sc.score(F.domain_features(test.domain.iloc[0]))
    assert res["score"] == pytest.approx(test.score.iloc[0], abs=1e-6)
    assert res["decision"] in {"scam", "benign", "uncertain"} and len(res["top"]) == 5
    assert row["label"] == test.label.iloc[0]


def test_encode_maps_unknown_and_missing():
    df = pd.DataFrame({"d_tld": pd.array(["com", "zz", None], dtype="string"), "d_len": [3, None, True]})
    X = S.encode(df, ["d_tld", "d_len"], {"d_tld": ["com", S.OTHER]})
    assert X["d_tld"].iloc[0] == "com" and X["d_tld"].isna().iloc[2]   # pd.NA -> missing, not OTHER
    assert X["d_tld"].iloc[1] == S.OTHER and X["d_len"].iloc[2] == 1.0 and np.isnan(X["d_len"].iloc[1])


def test_precision_at_prior_math():
    # TPR 0.9, FPR 0.001 at 1% prevalence -> 0.009 / (0.009 + 0.00099)
    p = train.precision_at_prior(np.array([0.9]), np.array([0.001]), 0.01)[0]
    assert p == pytest.approx(0.009 / (0.009 + 0.00099))
