# Research log: LightGBM classification for Crimson

A dated record of what was changed, measured and decided, kept for a future
paper. Each entry says what was done, what was found (with the numbers and
how they were obtained), and why decisions were made. Code references point
to the commit that introduced them. Newest entries go at the bottom.

**Project.** Crimson-LightGBM extends Crimson ("The Poorest Man in Babylon",
WWW'25, pragseclab/Crimson; GPL-3.0) via the team's maintained fork
hyper-lang/crimson-agentic-browsing @ `990700a`. Crimson finds crypto
investment scam sites from Certificate Transparency logs: domain keyword
filter -> fetch + screenshot + OCR keyword filter -> LLM (llama3:70b) yes/no
-> agentic wallet extraction. Our goal is to add LightGBM classifiers that
reach >= 95% precision at high recall on a realistic held-out set.

---

## 2026-12-15 — Phase 0: baseline and problem framing

**Starting point.** Fresh single-commit import of the fork at `990700a` into
DiegoRodc/Crimson-LightGBM (`cead718`). The previous evaluation reported
about 70% "positive outcome".

**Metric decision.** Accuracy is not used. Scam sites are a very small share
of certstream domains, so a constant "not scam" classifier scores near-100%
accuracy. Primary metrics: precision at a fixed recall, PR-AUC, and the
recall reached at >= 95% precision, all measured on a held-out set whose
class balance matches certstream after the domain filter. The baseline
(keyword filter + LLM) will be scored on the same held-out set.

**Model plan.**
- Model A (pre-visit): domain string, certificate, registration and hosting
  features. Runs at the URL-filter stage as a cheap prefilter.
- Model B (content): page HTML, OCR text, forms, wallet IOCs, plus Model A's
  score. Runs after the fetch.
- LightGBM decides confident cases; the LLM is consulted only in an
  uncertain band. SHAP explanation logged per decision.
- Positive-Unlabeled learning: the certstream pool is unlabeled, not
  negative, since it contains undetected scams.

**Team data (snapshot 2026-08-11, all positives).**

| File | Rows | Notes |
|---|---|---|
| `sites_US_20260811.csv` | 7,002 | registrar, created_date, ASN, IPs, liveness |
| `active_sites_20260811.csv` | 9,092 | same columns + status |
| union by `site_key` | 11,701 | 8,715 live on 2026-08-11 |
| `wallets_past_90_days_20260811.csv` | 16,430 addresses | 6,196 sites |

**Data issues found.**
1. *Resolver block-page leak.* The team's liveness checker resolves through
   Cisco OpenDNS (208.67.222.222), which answers with its own block page
   (146.112.61.104/29) for domains it already flags. 1,096 of 11,701 sites
   have a block-page IP in `current_ips_json`; for 653 it is `last_seen_ip`
   and the ASN is AS36692 (Cisco OpenDNS). Because OpenDNS flags exactly the
   domains we label positive, these IP/ASN values would leak the label.
2. *Near-duplicate sites.* 46% of sites share `last_seen_ip` with >= 10
   others. Random train/test splits would put siblings on both sides and
   overstate performance; splits must be grouped (IP, ASN, shared wallet,
   HTML template).
3. *Post-hoc columns.* `status`, `is_live`, `live_check_count`,
   `consecutive_down_count`, `lifetime_failure_count` are measured after
   detection and are never used as features.
4. *Age confound.* Median domain age at snapshot is 163 days and 60% were
   created in 2025 or later. Negatives must come from the same certstream
   source, or the model learns "new domain = scam".
5. *Missing enrichment.* About 17% of rows lack registrar/created date (RDAP
   errors). Kept as missing (NaN); negatives must be enriched the same way so
   missingness is not itself a label signal.
6. *Wallet column swap.* See Phase 1.

**Pipeline gap.** recv.py deleted all data for domains that failed the
content filter, so the pipeline retained no negatives at all.

---

## 2026-12-15 — Phase 1: data collection (`3d76085`, branch `phase1/data-collection`)

**Unlabeled pool in recv.py.** Every domain a recv worker checks now yields
one JSON record (`results/{worker}/pool.jsonl.{date}`) regardless of
outcome: resolved IPs (with an OpenDNS block-page flag), HTTP status, final
URL, redirect hosts, headers, title, word count, script sources, IOCs (via
iocsearcher), OCR text, which keyword buckets matched, and the outcome
(`unreachable`, `http_error`, `too_few_words`, `screenshot_failure`,
`no_keyword_match`, `keyword_positive`, `timeout`, ...). Raw HTML of every
fetched page is kept gzipped. Records store raw material only; features are
computed by one shared module (Phase 2) so training and live inference
cannot drift. The pipeline's own decisions are unchanged.

**Certificate records in send.py.** Issuer, validity, SAN count, wildcard,
CT log and fingerprint are recorded for every domain that passes the URL
filter and for a 1% random sample of those that fail
(`CRIMSON_CERT_SAMPLE_RATE`; the sampling rate is stored per record so
counts can be reweighted). This sample is the realistic background
distribution for Model A.

**Wallet CSV repair.** All 372 `is_valid=False / "Invalid network"` rows had
`wallet_chain` and `wallet_address` swapped, and so did their `wallet_key`
(ADDRESS:chain instead of CHAIN:address). The swap therefore happened before
the key was built and before the validation API call: the API was sent the
address as the network. All 372 were repaired (`scripts/fix_wallet_csv.py`,
detection by value shape, not by the error flag) and need revalidation; one
address was stored truncated ("..."). The writer lives outside this repo.

**DNS re-resolution (2026-12-15).** All 11,701 sites re-resolved through
non-filtering resolvers (1.1.1.1, 8.8.8.8) with ASN mapping via Team Cymru
(`scripts/resolve_dns.py`):

| Result | Sites | Share |
|---|---|---|
| NOERROR (resolves) | 1,892 | 16.2% |
| TIMEOUT (nameservers unresponsive) | 5,942 | 50.8% |
| NXDOMAIN | 3,476 | 29.7% |
| SERVFAIL | 294 | 2.5% |
| NOANSWER | 97 | 0.8% |

12 randomly chosen TIMEOUT domains were re-queried one at a time against
8.8.8.8 and all timed out again, so timeouts are dead delegations rather
than rate limiting. No site resolved to a block-page IP through these
resolvers, confirming the block page came from the team's resolver. Of the
653 sites with a block-page `last_seen_ip`, 521 have a real IP elsewhere in
`current_ips_json` (repairable as of detection time), 26 more resolve today,
and 132 have no recoverable IP (set to missing). Live hosting today:
Cloudflare 506, Amazon 212, Hostinger 134, FranTech 90, Namecheap 83, OVH 83.

*Implication:* about 84% of scam sites detected by mid-August no longer
resolve four months later. Content for positives has to be collected while
sites are live, which the pool now does continuously; the one-off capture
(`Crimson/tools/capture_sites.py`) can recover at most the ~1,900 still
resolving.

**Not yet done.** The capture job has not been run (needs the server's
Docker image). Pool and certificate logs start accumulating once this branch
is deployed. Pool HTML has no retention policy yet; size to be measured after
the first day.

---

## 2026-12-15 — Phase 2: shared feature module and dataset builder (branch `phase2/features`)

**Shared module.** `Crimson/utils/features.py` (feature version 1) is imported
by both training and the live pipeline, so every feature is computed by the
same code. Pure functions, no network access, missing values as None/NaN.

| Set | Function | Prefixes | Inputs |
|---|---|---|---|
| Model A, pre-visit (39 features) | `domain_features()` | `d_` lexical, `c_` certificate, `e_` registration/hosting | domain string, send.py cert record, enrichment row |
| Model B, content (65 features) | `content_features()` | `f_` fetch, `h_` HTML structure/widgets, `t_` text patterns, `w_` wallets/contacts | pool/capture record + raw HTML + OCR text |
| Grouping keys (not features) | `group_keys()` | | registrable domain, non-CDN IP, wallets, DOM-template SimHash |

Lexical features include length, entropy, digit/hyphen counts, word
segmentation (the pipeline's wordninja model), keyword groups (invest /
trade / crypto / corporate), brand impersonation outside the brand's own
domain, free-hosting platforms, nested domains such as
`zentroxtrade.com.neotrustbank.com`, and the paper's own URL-filter
decision. Content features include ROI language ("5% daily", "per day after
24 hours"), investment-plan tiers, minimum deposits, guarantees, referral
schemes, password/email forms, live-chat/TradingView/price-ticker widgets,
JS redirects and obfuscation, wallet addresses by chain, Telegram/WhatsApp
links, and parked/suspended-page markers.

**Design rules adopted to prevent leakage.**
1. *Source-invariant content features.* recv.py stores IOCs and keyword
   matches; the capture tool does not. Content features therefore read only
   fields every source writes (HTML, OCR text, status, headers, title) and
   re-derive wallets and keywords themselves. A unit test asserts that
   adding recv-only fields leaves every feature unchanged.
2. *No environment-dependent features* (fetch latency, resolver, collection
   date).
3. *Time-dependent features need a comparable observation time.* Domain age
   and certificate age are computed relative to `observed_at` and are
   missing otherwise. Team-CSV sites have no detection timestamp; measuring
   their age at the Aug-11 snapshot would make every positive look months
   old next to fresh certstream negatives, so their age is left missing.
4. *Block-page values are missing, not values.* OpenDNS IPs/ASN map to None.
5. *Post-hoc columns are never read* (`LEAKY_INPUTS`); a test asserts none
   is a feature name.

Tests: `Crimson/tests/test_features.py`, 11 tests, all passing.

**Dataset builder.** `scripts/build_dataset.py` turns every available source
into `model_a.parquet` / `model_b.parquet` with label, source, observation
time and `group_id`. Unlabeled pool rows are label 0 but are treated as PU
data. Groups come from union-find over registrable domain, non-CDN IP,
shared wallet, and DOM-template SimHash (4x16-bit LSH bands, about 3 bits
tolerance). The builder writes a per-feature missingness report by label and
flags features whose missing rate differs by more than 20 points between
classes as source-confounded. Example: team positives carry registrar data
and no certificate; certstream rows carry a certificate and no registrar
data. Such features are excluded until both classes are collected the same
way.

**First build (team positives only, 2026-12-15).** 11,701 Model A rows.
Enrichment repairs: 11,048 untouched, 495 block-page IP replaced by a
detection-time IP, 26 also given today's ASN, 132 set to missing.

*Finding: the paper's URL keyword filter passes only 45.9% of known scam
domains.* `d_url_filter_pass` (the pipeline's own stage-2 function) is True
for 5,365 of 11,701 team positives. Misses include misspellings and
synonyms outside the 36-word list (`cazoofinace.com`, `gentrustvest.com`,
`astrivahodl.com`, `luxefortunois.com`, `quantixhive.com`). Pass rate by
TLD: .com 46.3%, .org 56.6%, .net 43.7%, .live 55.2%, .cc 28.4%. Caveat: the
team's list comes partly from sources other than Crimson, so this measures
the filter's coverage of the known scam population, not Crimson's own
recall. It motivates using Model A as a learned replacement or complement
for the keyword filter rather than only after it.

*Finding: positives are heavily clustered.* 5,472 groups; median size 1,
but 4,773 positives (41%) sit in groups of >= 10. Largest groups:
- 640 sites linked mainly through 52.223.13.41 (AWS Global Accelerator,
  515 sites). Kept as a link, a judgment call: it may be a shared
  site-builder platform rather than one operator. Over-merging only makes
  evaluation stricter.
- 259 sites: Netim registrar, AS51852.
- 248 sites: Netim, AS202412.

Both Netim groups have Scandinavian/Czech-style names
(`tryggsparingai.com`, `siroky-ziskovna.com`), consistent with one operation
each. Grouped splits are therefore essential; a random split would leak
whole families across train and test.

**Not yet possible.** No unlabeled rows exist until Phase 1 is deployed, so
the confounding report is empty and Model B has no rows. Certificate
features are entirely missing for team positives; Model A training will use
pipeline-native data (cert records labeled by later confirmation) for
`c_` features.

---

## 2026-12-15 — Phase 3: training and evaluation code (branch `phase3/training`)

**Code.** `scripts/train.py` trains one LightGBM model (A or B) from a
`build_dataset.py` table. `Crimson/utils/scoring.py` holds the
categorical encoding, the PU adjustment and a `Scorer` that the pipeline will
use in Phase 4; training imports the same encoder, so a feature dict becomes
model input the same way in both places. Output per model: `model.txt`,
`artifact.json` (ordered features, category vocabularies, PU constant,
thresholds, feature version, data hash), `metrics.json`, `importance.csv`
(gain and mean |SHAP|), out-of-fold and test scores.

**Evaluation protocol (decided before any real training run).**
1. *Held-out test set first.* Default: one fold of StratifiedGroupKFold over
   `group_id`, so a scam family is never on both sides. Alternative
   `--test-mode time`: the last 20% by observation time, with groups that
   also appear earlier purged from training (requires pipeline-native data;
   team-CSV positives have no detection time).
2. *Cross-validation on the rest* (StratifiedGroupKFold, 5 folds). Each fold
   early-stops on a grouped inner split of its own training part, so
   out-of-fold scores never saw their labels. The final model is trained on
   all training rows for the median best iteration count.
3. *Thresholds are chosen on out-of-fold scores, never on the test set*, and
   then applied unchanged to the test set.
4. *Positive-Unlabeled learning* (Elkan & Noto 2008, default). Certstream rows
   are unlabeled, not negative. The classifier estimates P(labeled | x);
   dividing by c = mean out-of-fold score of labeled positives estimates
   P(scam | x). Class re-weighting (`scale_pos_weight`) is off by default
   because it distorts the probabilities this correction relies on.
5. *Precision at real-world prevalence.* The dataset's positive share is not
   realistic: team positives span months, the pool spans days. Precision is
   computed from the ROC at stated prevalences (`--priors`) as
   precision = pi*TPR / (pi*TPR + (1-pi)*FPR). Rejected domains sampled by
   send.py at rate r get weight 1/r in evaluation. Because unlabeled rows
   include undetected scams, FPR is over-estimated and the reported
   precision is a lower bound.
6. *Decision band.* t_high = lowest threshold reaching the target precision
   (default 0.95) at the first prior -> "scam"; t_low = threshold keeping 99%
   of positives -> below is "benign"; between -> LLM. The share of test rows
   in the band is reported, since it sets the LLM's load.
7. *Explanations.* Per-decision SHAP contributions come from LightGBM's
   `pred_contrib`; no extra dependency.

**Open parameter: the prevalence prior.** It must be estimated from the
deployed pipeline (confirmed scams per day / domains scored per day at the
stage where the model runs). Until then results are reported for 0.1%,
0.5% and 2%.

**Verification.** 14 tests pass (11 feature tests, 3 training tests). The
end-to-end test generates synthetic scam-like and ordinary domains with
families of 5 and ~3% hidden scams among the unlabeled rows, runs them
through `features.py` and `train.py`, and checks: no group on both sides of
the split; t_low <= t_high; the pipeline `Scorer` reproduces the training
script's test scores to 1e-6. Synthetic metrics only show the mechanics
work and are not results. With target precision 0.90 at 5% prevalence, the
out-of-fold threshold gave 0.90 precision / 0.96 recall in CV and 0.87 / 0.99
on the test set, i.e. slightly under target on unseen groups, as expected
when thresholds are not tuned on the test set.

**Not yet run on real data.** Needs certstream unlabeled rows (Phase 1
deployment). Model B stacking on Model A's score is deferred: it needs
out-of-fold Model A scores for every Model B row, otherwise A's
in-sample scores would leak labels into B.

---

## 2026-12-15 — Deployment preparation for Phase 1

- *Import integrity check.* All file contents of our import (`cead718`)
  match upstream `990700a` blob for blob. The one difference was a file mode:
  `scripts/prune_data.py` lost its executable bit when imported on Windows.
  If the server's cron invokes it directly, deploying would have silently
  stopped the 6-hourly cleanup (~14 GB/day). Restored; with it, the tree is
  identical to upstream apart from our changes, so the server can verify its
  starting point by tree hash.
- *Pool retention.* `prune_data.py` never touches the pool (training data),
  reports its size, and deletes pool date folders only when
  `PRUNE_POOL_DAYS` is set. Tested on a synthetic layout (dry run, then
  apply).
- *Runbook.* `docs/DEPLOY_PHASE1.md`: pre-checks, review, restart of only the
  senders and recv workers, verification with the read-only
  `scripts/check_data_collection.sh`, storage decision after 24 h, capture
  job, rollback. The repo is public, so the server fetches it without
  credentials.
- Deployment itself is pending (no server access from the development
  machine).
