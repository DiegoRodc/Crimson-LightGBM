# /// script
# requires-python = ">=3.10"
# dependencies = ["lightgbm>=4.3", "scikit-learn>=1.4", "pandas>=2.2", "pyarrow>=15", "numpy",
#                 "tldextract>=5", "beautifulsoup4", "lxml", "nltk", "wordninja-enhanced"]
# ///
"""Train and evaluate a LightGBM model (A = pre-visit, B = content).

Input: a table from scripts/build_dataset.py (label 1 = known scam, 0 =
unlabeled certstream data). Output: a model directory that
Crimson/utils/scoring.py loads, plus evaluation reports.

Method (research log, Phase 3):
  Features   features.feature_names(model), minus features the builder
             flagged as source-confounded, all-missing or constant, and
             optionally minus TIME_DEPENDENT ones.
  Test set   held out before anything else. --test-mode group: one fold of
             StratifiedGroupKFold over group_id (related sites never split).
             --test-mode time: rows observed in the last --test-frac of time;
             groups that also appear earlier are dropped from training.
  CV         StratifiedGroupKFold on the rest; each fold early-stops on a
             grouped inner split of its own training part, so out-of-fold
             (OOF) scores are clean. Thresholds are chosen on OOF scores,
             never on the test set.
  PU         --pu elkan-noto: unlabeled rows contain undetected scams, so the
             classifier learns P(labeled|x); dividing by c = mean OOF score of
             labeled positives estimates P(scam|x).
  Precision  reported at real-world prevalences (--priors) from the ROC:
             precision = pi*TPR / (pi*TPR + (1-pi)*FPR). The dataset's own
             positive share is not realistic. Unlabeled rows include hidden
             scams, so FPR is over-estimated and these precisions are lower
             bounds. sample_rate (send.py sampling) is undone with weights.
  Decision   t_high = lowest OOF threshold reaching --target-precision at the
             first prior (-> "scam"); t_low = threshold keeping --band-recall
             of positives (below -> "benign"); between -> LLM.

  uv run scripts/train.py --data data/datasets/X/model_a.parquet --model A \
      --out models/a-20261215 --priors 0.001,0.005,0.02
"""
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve
from sklearn.model_selection import StratifiedGroupKFold

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Crimson"))
from utils import features as F  # noqa: E402
from utils import scoring as S  # noqa: E402

PARAMS = {
    "objective": "binary",
    "learning_rate": 0.05,
    "num_leaves": 31,
    "min_child_samples": 20,
    "feature_fraction": 0.8,
    "bagging_fraction": 0.8,
    "bagging_freq": 1,
    "lambda_l2": 1.0,
    "cat_smooth": 10,
    "max_cat_to_onehot": 8,
    "metric": "average_precision",
    "verbosity": -1,
    "deterministic": True,
    "force_col_wise": True,
}


# --- data ------------------------------------------------------------------
def select_features(df, model, missingness_csv=None, drop_time=False, exclude=()):
    feats = [c for c in F.feature_names(model) if c in df.columns]
    dropped = {}
    if missingness_csv and os.path.exists(missingness_csv):
        m = pd.read_csv(missingness_csv)
        for c in m.loc[m.confounded == True, "feature"]:  # noqa: E712
            dropped[c] = "confounded"
    if drop_time:
        for c in F.TIME_DEPENDENT:
            dropped[c] = "time_dependent"
    for c in exclude:
        dropped[c] = "excluded"
    for c in feats:
        if c in dropped:
            continue
        s = df[c]
        if s.isna().all():
            dropped[c] = "all_missing"
        elif s.dropna().astype(str).nunique() <= 1:
            dropped[c] = "constant"
    return [c for c in feats if c not in dropped], dropped


def eval_weights(df):
    if "sample_rate" not in df:
        return np.ones(len(df))
    r = pd.to_numeric(df["sample_rate"], errors="coerce").fillna(1.0).clip(lower=1e-6)
    return (1.0 / r).to_numpy()


def split_test(df, mode, frac, seed):
    y, g = df["label"].to_numpy(), df["group_id"].to_numpy()
    if mode == "group":
        k = max(2, round(1 / frac))
        _, test_idx = next(StratifiedGroupKFold(n_splits=k, shuffle=True, random_state=seed).split(df, y, g))
        test = np.zeros(len(df), bool)
        test[test_idx] = True
        return test
    t = pd.to_datetime(pd.to_numeric(df["observed_at"], errors="coerce"), unit="s", utc=True)
    if t.isna().mean() > 0.5:
        sys.exit("--test-mode time needs observed_at on most rows (team-CSV positives have none)")
    cutoff = t.quantile(1 - frac)
    test = (t >= cutoff).to_numpy()
    # rows without a time can't be placed in time: keep them in training,
    # unless their group is in the test period
    test_groups = set(g[test])
    purge = ~test & np.isin(g, list(test_groups))
    df.attrs["purged"] = int(purge.sum())
    test = test.astype(bool)
    test[purge] = False  # never test on them either
    df.attrs["purge_mask"] = purge
    return test


# --- metrics ---------------------------------------------------------------
def prior_curve(y, s, w):
    fpr, tpr, thr = roc_curve(y, s, sample_weight=w)
    return fpr, tpr, thr


def precision_at_prior(tpr, fpr, pi):
    num = pi * tpr
    den = num + (1 - pi) * fpr
    return np.divide(num, den, out=np.ones_like(num), where=den > 0)


def threshold_for_precision(y, s, w, pi, target):
    """Lowest threshold whose prior-adjusted precision >= target (max recall)."""
    fpr, tpr, thr = prior_curve(y, s, w)
    prec = precision_at_prior(tpr, fpr, pi)
    ok = np.where((prec >= target) & np.isfinite(thr) & (tpr > 0))[0]
    if not len(ok):
        return None
    i = ok[np.argmax(tpr[ok])]
    return float(thr[i])


def threshold_for_recall(y, s, recall):
    pos = np.sort(s[y == 1])
    if not len(pos):
        return None
    return float(pos[int(np.floor((1 - recall) * len(pos)))])


def rates_at(y, s, w, t):
    pred = s >= t
    wp, wn = w[y == 1], w[y == 0]
    tpr = float((pred[y == 1] * wp).sum() / wp.sum()) if wp.sum() else float("nan")
    fpr = float((pred[y == 0] * wn).sum() / wn.sum()) if wn.sum() else float("nan")
    return tpr, fpr


def report(y, s, w, priors, target, thresholds=None):
    """Metrics on one set. thresholds: {prior: t} chosen elsewhere (OOF) -> applied here."""
    out = {"n": int(len(y)), "n_pos": int(y.sum()),
           "pr_auc_dataset": round(float(average_precision_score(y, s, sample_weight=w)), 4) if 0 < y.sum() < len(y) else None,
           "roc_auc": round(float(roc_auc_score(y, s, sample_weight=w)), 4) if 0 < y.sum() < len(y) else None,
           "at_prior": {}}
    if not 0 < y.sum() < len(y):
        return out
    fpr, tpr, _ = prior_curve(y, s, w)
    for pi in priors:
        prec = precision_at_prior(tpr, fpr, pi)
        r = {"pr_auc": round(float(np.trapezoid(prec[1:], tpr[1:]) if hasattr(np, "trapezoid") else np.trapz(prec[1:], tpr[1:])), 4)}
        for rec in (0.5, 0.8, 0.9, 0.95):
            i = np.searchsorted(tpr, rec)
            r[f"precision_at_recall_{rec}"] = round(float(prec[min(i, len(prec) - 1)]), 4)
        t = (thresholds or {}).get(str(pi)) if thresholds else threshold_for_precision(y, s, w, pi, target)
        if t is not None:
            tp, fp = rates_at(y, s, w, t)
            r.update({"threshold": round(t, 6), "recall": round(tp, 4), "fpr": round(fp, 6),
                      "precision": round(float(precision_at_prior(np.array([tp]), np.array([fp]), pi)[0]), 4)})
        else:
            r.update({"threshold": None, "recall": 0.0, "note": f"precision {target} not reachable"})
        out["at_prior"][str(pi)] = r
    return out


# --- training --------------------------------------------------------------
def fit_one(X, y, w, groups, params, rounds, seed, es_frac=0.15):
    """Train with early stopping on a grouped inner split; returns (booster, best_iter)."""
    k = max(2, round(1 / es_frac))
    fit_idx, es_idx = next(StratifiedGroupKFold(n_splits=k, shuffle=True, random_state=seed).split(X, y, groups))
    dtr = lgb.Dataset(X.iloc[fit_idx], y[fit_idx], weight=w[fit_idx], free_raw_data=False)
    des = lgb.Dataset(X.iloc[es_idx], y[es_idx], weight=w[es_idx], reference=dtr)
    b = lgb.train({**params, "seed": seed}, dtr, num_boost_round=rounds, valid_sets=[des],
                  callbacks=[lgb.early_stopping(50, verbose=False)])
    return b, max(b.best_iteration, 1)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True)
    ap.add_argument("--model", choices=["A", "B"], required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--missingness", help="default: <data>_missingness.csv next to the table")
    ap.add_argument("--drop-time-dependent", action="store_true")
    ap.add_argument("--exclude", default="", help="comma list of features to leave out")
    ap.add_argument("--test-mode", choices=["group", "time"], default="group")
    ap.add_argument("--test-frac", type=float, default=0.2)
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--pu", choices=["none", "elkan-noto"], default="elkan-noto")
    ap.add_argument("--priors", default="0.001,0.005,0.02",
                    help="real-world scam prevalence(s) among scored domains; first one sets t_high")
    ap.add_argument("--target-precision", type=float, default=0.95)
    ap.add_argument("--band-recall", type=float, default=0.99)
    ap.add_argument("--scale-pos-weight", choices=["none", "auto"], default="none",
                    help="auto = n_unl/n_pos; distorts probabilities, so off by default with PU")
    ap.add_argument("--train-weights", action="store_true", help="also apply 1/sample_rate when training")
    ap.add_argument("--min-cat-count", type=int, default=20)
    ap.add_argument("--rounds", type=int, default=2000)
    ap.add_argument("--learning-rate", type=float, default=PARAMS["learning_rate"])
    ap.add_argument("--seed", type=int, default=13)
    a = ap.parse_args(argv)

    priors = [float(p) for p in a.priors.split(",") if p.strip()]
    os.makedirs(a.out, exist_ok=True)
    df = pd.read_parquet(a.data).reset_index(drop=True)
    if df["label"].nunique() < 2:
        sys.exit("need both labels: no unlabeled rows yet (deploy Phase 1 to collect the certstream pool)")
    miss = a.missingness or a.data.replace(".parquet", "_missingness.csv")
    feats, dropped = select_features(df, a.model, miss, a.drop_time_dependent,
                                     [c for c in a.exclude.split(",") if c])

    test = split_test(df, a.test_mode, a.test_frac, a.seed)
    purge = df.attrs.get("purge_mask", np.zeros(len(df), bool))
    tr = df[~test & ~purge].reset_index(drop=True)
    te = df[test].reset_index(drop=True)

    vocab = S.fit_vocab(tr, [c for c in feats if c in F.CATEGORICAL], a.min_cat_count)
    Xtr, Xte = S.encode(tr, feats, vocab), S.encode(te, feats, vocab)
    ytr, yte = tr["label"].to_numpy(int), te["label"].to_numpy(int)
    gtr = tr["group_id"].to_numpy()
    wtr_eval, wte_eval = eval_weights(tr), eval_weights(te)
    wtr = wtr_eval if a.train_weights else np.ones(len(tr))
    params = {**PARAMS, "learning_rate": a.learning_rate}
    if a.scale_pos_weight == "auto":
        params["scale_pos_weight"] = float((ytr == 0).sum() / max((ytr == 1).sum(), 1))

    # cross-validated OOF scores on the training part
    oof = np.zeros(len(tr))
    iters = []
    cv = StratifiedGroupKFold(n_splits=a.folds, shuffle=True, random_state=a.seed)
    for k, (i_fit, i_val) in enumerate(cv.split(Xtr, ytr, gtr)):
        b, it = fit_one(Xtr.iloc[i_fit], ytr[i_fit], wtr[i_fit], gtr[i_fit], params, a.rounds, a.seed + k)
        oof[i_val] = b.predict(Xtr.iloc[i_val], num_iteration=it)
        iters.append(it)

    c = float(oof[ytr == 1].mean()) if a.pu == "elkan-noto" else None
    oof_adj = np.asarray(S.pu_adjust(pd.Series(oof), c))

    thresholds = {str(pi): threshold_for_precision(ytr, oof_adj, wtr_eval, pi, a.target_precision) for pi in priors}
    t_high = thresholds[str(priors[0])]
    t_low = threshold_for_recall(ytr, oof_adj, a.band_recall)
    if t_high is not None and t_low is not None and t_low > t_high:
        t_low = t_high

    # final model on all training rows
    n_final = int(np.median(iters))
    dall = lgb.Dataset(Xtr, ytr, weight=wtr)
    final = lgb.train({**params, "seed": a.seed}, dall, num_boost_round=n_final)
    te_adj = np.asarray(S.pu_adjust(pd.Series(final.predict(Xte)), c)) if len(te) else np.array([])

    cv_report = report(ytr, oof_adj, wtr_eval, priors, a.target_precision)
    test_report = report(yte, te_adj, wte_eval, priors, a.target_precision, thresholds) if len(te) else None
    if test_report is not None:
        band = (te_adj >= (t_low if t_low is not None else -1)) & (te_adj < (t_high if t_high is not None else 2))
        test_report["uncertain_band_share"] = round(float(band.mean()), 4)

    # explanations
    imp = pd.DataFrame({"feature": feats, "gain": final.feature_importance("gain"),
                        "splits": final.feature_importance("split")})
    sample = Xte if len(Xte) else Xtr
    sample = sample.sample(min(len(sample), 5000), random_state=a.seed)
    contrib = final.predict(sample, pred_contrib=True)[:, :-1]
    imp["mean_abs_shap"] = np.abs(contrib).mean(axis=0)
    imp.sort_values("mean_abs_shap", ascending=False).to_csv(os.path.join(a.out, "importance.csv"), index=False)

    pd.DataFrame({"domain": tr["domain"], "label": ytr, "group_id": gtr, "oof_score": oof_adj}).to_parquet(
        os.path.join(a.out, "oof.parquet"), index=False)
    if len(te):
        pd.DataFrame({"domain": te["domain"], "label": yte, "group_id": te["group_id"], "score": te_adj}).to_parquet(
            os.path.join(a.out, "test_scores.parquet"), index=False)

    final.save_model(os.path.join(a.out, "model.txt"))
    with open(a.data, "rb") as f:
        data_sha = hashlib.sha256(f.read()).hexdigest()[:16]
    version = f"{a.model}-{datetime.now(timezone.utc):%Y%m%d%H%M%S}-{data_sha[:8]}"
    artifact = {
        "model_version": version, "model": a.model, "feature_version": F.FEATURE_VERSION,
        "features": feats, "vocab": vocab, "pu_c": c,
        "thresholds": {"t_high": t_high, "t_low": t_low, "by_prior": thresholds,
                       "target_precision": a.target_precision, "band_recall": a.band_recall},
        "trained_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "data": {"path": a.data, "sha256_16": data_sha, "rows_train": int(len(tr)),
                 "rows_test": int(len(te)), "rows_purged": int(purge.sum())},
        "params": {**params, "num_boost_round": n_final, "cv_best_iters": iters},
        "args": vars(a),
    }
    with open(os.path.join(a.out, "artifact.json"), "w", encoding="utf-8") as f:
        json.dump(artifact, f, indent=2)
    metrics = {"model_version": version, "features_used": len(feats), "features_dropped": dropped,
               "pu_c": c, "t_high": t_high, "t_low": t_low, "cv_oof": cv_report, "test": test_report,
               "top_features": imp.sort_values("mean_abs_shap", ascending=False).head(15)["feature"].tolist()}
    with open(os.path.join(a.out, "metrics.json"), "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)
    print(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    main()
