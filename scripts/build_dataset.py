# /// script
# requires-python = ">=3.10"
# dependencies = ["pandas>=2.2", "pyarrow>=15", "tldextract>=5", "beautifulsoup4", "lxml",
#                 "nltk", "wordninja-enhanced"]
# ///
"""Build the Model A / Model B training tables from whatever data exists.

Every row goes through Crimson/utils/features.py, the same code the live
pipeline will use. Labels: 1 = known scam, 0 = unlabeled (certstream pool:
mostly benign, some undetected scams -- treat as PU data, not as clean
negatives).

Model A (pre-visit), one row per domain:
  positives  --team-sites CSVs (registration/hosting enrichment, no cert)
  unlabeled  --certs send.py cert logs (cert, no enrichment yet)
Model B (content), one row per fetched page:
  positives  --captures capture_sites.py manifests
  pool       --pool recv.py pool.jsonl files; labeled 1 when the domain is
             a known scam (team sites or --confirmed validate.py output)

group_id links rows that must stay on one side of a split (union-find over
registrable domain, non-CDN IP, shared wallet, DOM template).

The run also writes a missingness report: for each feature, the share of
missing values per label. A large gap means the feature mostly encodes
*which source* a row came from (e.g. team positives carry registrar data,
certstream rows don't yet). Those are flagged "confounded" and must not be
used until both classes are collected the same way.

  uv run scripts/build_dataset.py --out data/datasets/20261215 \
      --team-sites active_sites_20260811.csv sites_US_20260811.csv \
      --dns data/enrich/dns_resolved_20261215.csv \
      --wallets data/enrich/wallets_past_90_days_20260811_fixed.csv \
      [--certs 'results/sender*/certs.jsonl.*'] [--pool 'results/recv*/pool.jsonl.*'] \
      [--html-root .] [--captures 'captures/*/manifest.jsonl'] \
      [--confirmed 'results/validate/confirmed_scams_*.jsonl']
"""
import argparse
import csv
import glob
import gzip
import json
import os
import sys
from collections import Counter, defaultdict

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Crimson"))
from utils import features as F  # noqa: E402

CONFOUND_GAP = 0.20


# --- inputs -----------------------------------------------------------------
def read_csv_rows(paths):
    for p in paths:
        with open(p, newline="", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                yield os.path.basename(p), r


def read_jsonl(pattern):
    for p in sorted(glob.glob(pattern)) if pattern else []:
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield p, json.loads(line)
                    except ValueError:
                        pass


def load_team_sites(paths):
    sites = {}
    for src, r in read_csv_rows(paths):
        k = (r.get("site_key") or "").strip().lower()
        if k and k not in sites:
            sites[k] = {**{c: v for c, v in r.items() if c not in F.LEAKY_INPUTS}, "_file": src}
    return sites


def load_dns(path):
    return {r["site_key"].strip().lower(): r for _, r in read_csv_rows([path])} if path else {}


def repair_enrichment(row, dns):
    """Replace Cisco OpenDNS block-page IP/ASN (research log, Phase 1).

    Prefer a real IP recorded at detection time (current_ips_json); the ASN
    then is unknown (the CSV's ASN describes the block page), unless today's
    re-resolution reached a real host.
    """
    e = dict(row)
    ip = (row.get("last_seen_ip") or "").strip()
    if not (F._is_block_ip(ip) or (row.get("asn") or "").upper() == F.OPENDNS_ASN):
        return e, "none"
    try:
        orig = [i for i in json.loads(row.get("current_ips_json") or "[]") if not F._is_block_ip(i)]
    except ValueError:
        orig = []
    d = dns.get((row.get("site_key") or "").lower())
    e["last_seen_ip"] = orig[0] if orig else None
    e["asn"] = (d or {}).get("asn") or None
    for c in ("country_code", "rir", "asn_organization", "asn_org_normalized"):
        e[c] = None
    if e["asn"] and d:
        e["country_code"] = d.get("asn_cc") or None
    return e, ("orig_ip" if orig else "no_ip") + ("+dns_asn" if e["asn"] else "")


def load_wallets(path):
    by_site = defaultdict(set)
    for _, r in read_csv_rows([path] if path else []):
        if str(r.get("address_truncated")) == "True":
            continue
        by_site[(r.get("site_key") or "").strip().lower()].add(r.get("wallet_address") or "")
    return by_site


def read_html(root, rel):
    if not rel:
        return None
    p = rel if os.path.isabs(rel) else os.path.join(root, rel)
    try:
        with gzip.open(p, "rb") as f:
            return f.read().decode("utf-8", "replace")
    except OSError:
        return None


# --- grouping ---------------------------------------------------------------
class UnionFind:
    def __init__(self):
        self.p = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        self.p[self.find(a)] = self.find(b)


def assign_groups(keys_by_row, template_bits=3):
    """keys_by_row: list of features.group_keys() dicts -> list of group ids."""
    uf = UnionFind()
    owner = {}
    for i, k in enumerate(keys_by_row):
        uf.find(i)
        links = [("reg", k["registrable"]), ("ip", k["ip"])] + [("w", w) for w in k["wallets"]]
        if k["template"] is not None:
            # 4 bands of 16 bits: SimHashes within <=3 bits share >= 1 band.
            links += [("t%d" % b, (k["template"] >> (16 * b)) & 0xFFFF) for b in range(4)]
        for key in links:
            if key[1] is None:
                continue
            if key in owner:
                uf.union(i, owner[key])
            else:
                owner[key] = i
    roots = {}
    return [roots.setdefault(uf.find(i), len(roots)) for i in range(len(keys_by_row))]


# --- report -----------------------------------------------------------------
def missingness(df, feats):
    out = []
    for c in feats:
        m1 = df.loc[df.label == 1, c].isna().mean() if (df.label == 1).any() else float("nan")
        m0 = df.loc[df.label == 0, c].isna().mean() if (df.label == 0).any() else float("nan")
        gap = abs(m1 - m0) if pd.notna(m1) and pd.notna(m0) else float("nan")
        out.append({"feature": c, "missing_pos": round(m1, 4), "missing_unl": round(m0, 4),
                    "gap": round(gap, 4), "confounded": bool(gap > CONFOUND_GAP) if pd.notna(gap) else None})
    return pd.DataFrame(out)


def finish(rows, keys, model, out, report):
    if not rows:
        report[model] = {"rows": 0}
        return
    df = pd.DataFrame(rows)
    df["group_id"] = assign_groups(keys)
    feats = F.feature_names(model)
    for c in F.CATEGORICAL & set(feats):
        df[c] = df[c].astype("string")
    df.to_parquet(os.path.join(out, f"model_{model.lower()}.parquet"), index=False)
    miss = missingness(df, feats)
    miss.to_csv(os.path.join(out, f"model_{model.lower()}_missingness.csv"), index=False)
    sizes = df.groupby("group_id").size()
    pos_sizes = df[df.label == 1].groupby("group_id").size()
    report[model] = {
        "rows": len(df),
        "by_source_label": {f"{s}|{l}": int(n) for (s, l), n in df.groupby(["source", "label"]).size().items()},
        "groups": int(sizes.size),
        "positive_groups": int(pos_sizes.size),
        "largest_positive_group": int(pos_sizes.max()) if len(pos_sizes) else 0,
        "positives_in_groups_of_10plus": int(pos_sizes[pos_sizes >= 10].sum()),
        "confounded_features": miss.loc[miss.confounded == True, "feature"].tolist(),  # noqa: E712
        "all_missing_features": miss.loc[(miss.missing_pos.fillna(1) == 1) & (miss.missing_unl.fillna(1) == 1), "feature"].tolist(),
    }
    if "d_url_filter_pass" in df:
        report[model]["url_filter_pass_rate_positives"] = round(float(df.loc[df.label == 1, "d_url_filter_pass"].mean()), 4)


# --- main -------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--team-sites", nargs="*", default=[])
    ap.add_argument("--dns")
    ap.add_argument("--wallets")
    ap.add_argument("--certs", help="glob of send.py certs.jsonl.* files")
    ap.add_argument("--only-url-filter-pass", action="store_true",
                    help="Model A: keep only cert rows that passed the URL filter (where Model A runs)")
    ap.add_argument("--pool", help="glob of recv.py pool.jsonl.* files")
    ap.add_argument("--captures", help="glob of capture_sites.py manifest.jsonl files")
    ap.add_argument("--confirmed", help="glob of validate.py confirmed_scams_*.jsonl")
    ap.add_argument("--html-root", default=".", help="where pool html_path values are relative to")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    team = load_team_sites(a.team_sites)
    dns = load_dns(a.dns)
    wallets = load_wallets(a.wallets)
    positives = set(team)
    for _, r in read_jsonl(a.confirmed):
        if r.get("url"):
            positives.add(r["url"].strip().lower())
    report = {"feature_version": F.FEATURE_VERSION, "team_sites": len(team),
              "known_positive_domains": len(positives)}

    # Model A
    rows, keys, repairs = [], [], Counter()
    for dom, r in team.items():
        enrich, how = repair_enrichment(r, dns)
        repairs[how] += 1
        # observed_at=None: detection time of team sites is unknown, so
        # time-dependent features stay missing rather than measured at the
        # Aug-11 snapshot (that would make every positive look old).
        rows.append({"domain": dom, "label": 1, "source": "team_csv", "observed_at": None,
                     **F.domain_features(dom, enrich=enrich)})
        keys.append(F.group_keys(dom, enrich=enrich, wallets=wallets.get(dom, ())))
    seen = set(team)
    for _, c in read_jsonl(a.certs):
        dom = (c.get("domain") or "").lower()
        if not dom or dom in seen or (a.only_url_filter_pass and not c.get("passed_url_filter")):
            continue
        seen.add(dom)
        rows.append({"domain": dom, "label": int(dom in positives), "source": "certstream",
                     "observed_at": c.get("seen"), "sample_rate": c.get("sample_rate"),
                     **F.domain_features(dom, cert=c, observed_at=c.get("seen"))})
        keys.append(F.group_keys(dom))
    report["enrichment_repairs"] = dict(repairs)
    finish(rows, keys, "A", a.out, report)

    # Model B
    rows, keys = [], []
    for path, r in read_jsonl(a.captures):
        html = read_html(os.path.dirname(path), r.get("html_path"))
        dom = r["domain"]
        rows.append({"domain": dom, "label": 1, "source": "capture", "outcome": r.get("outcome"),
                     **F.content_features(r, html)})
        keys.append(F.group_keys(dom, enrich=team.get(dom), html=html, wallets=wallets.get(dom, ())))
    for _, r in read_jsonl(a.pool):
        html = read_html(a.html_root, r.get("html_path"))
        dom = r["domain"]
        rows.append({"domain": dom, "label": int(dom in positives), "source": "pool",
                     "outcome": r.get("outcome"), **F.content_features(r, html)})
        keys.append(F.group_keys(dom, html=html))
    finish(rows, keys, "B", a.out, report)

    with open(os.path.join(a.out, "report.json"), "w") as f:
        json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
