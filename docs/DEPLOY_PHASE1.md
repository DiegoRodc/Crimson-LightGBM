# Deploying the LightGBM data collection (Phase 1)

What changes on the server: `recv.py` writes one record per checked domain
plus gzipped HTML, and `send.py` writes certificate records. What reaches
`ocr_results`, `confirmed_scams` and the crawler does not change. Only the
two sender and six recv containers are restarted; RabbitMQ, certstream, the
listener, validate and the crawler keep running.

Deploy branch: `phase3/training` (it contains Phases 1-3; only the Phase 1
part changes running services, the rest adds offline scripts we will run on
this data). Do this with the team's OK: it changes the live pipeline.

All commands run on the server, in the compose directory (the clone of
hyper-lang/crimson-agentic-browsing; `prune_data.py` assumes
`~/crimson-agentic-browsing`).

## 1. Pre-checks (read-only)

```bash
cd ~/crimson-agentic-browsing
git status --short                 # expect nothing tracked as modified
git rev-parse HEAD                 # expect 990700a...
git rev-parse 'HEAD^{tree}'        # expect ad24a9ee4d3a6b31b7561d83d52031247419cda7
docker compose ps                  # everything Up
df -h .                            # note free space
crontab -l | grep -n prune         # how prune_data.py is invoked
git rev-parse HEAD > ~/crimson-before-lightgbm.commit   # rollback point
```

If HEAD is not `990700a` or tracked files are modified, stop: the server has
changes the new branch doesn't include. Diff them first
(`git diff`, `git log 990700a..HEAD`).

## 2. Fetch and review the change

```bash
git remote add lightgbm https://github.com/DiegoRodc/Crimson-LightGBM.git
git fetch lightgbm
git diff --stat 990700a lightgbm/phase3/training
```

Our repo was imported as a fresh one-commit copy of `990700a`, so its history
is not connected to the team's, but the files are identical: the diff shows
only our changes. Running services are affected by `Crimson/src/recv.py`,
`Crimson/src/send.py` and `compose.yml`; everything else is new offline
scripts, docs and tests (plus `scripts/prune_data.py`, below).

## 3. Switch and restart

```bash
git switch -c lightgbm-data lightgbm/phase3/training
mkdir -p results/sender1 results/sender2       # new bind mounts for send.py
docker compose build crimson-recv-1           # rebuilds the shared crimson-python-env image
docker compose up -d crimson-sender crimson-sender-2 \
  crimson-recv-1 crimson-recv-2 crimson-recv-3 crimson-recv-4 crimson-recv-5 crimson-recv-6
```

`data/`, `logs/`, `results/` and `.env` are untracked and stay as they are.
A recv worker restarted mid-domain leaves that message un-acked, and RabbitMQ
redelivers it. The senders' in-memory dedup cache starts empty, so some
recently seen domains go through the URL filter again (harmless).

`scripts/prune_data.py` keeps its executable bit and behaves as before; it
now also reports pool size, and deletes pool days only if `PRUNE_POOL_DAYS`
is set.

## 4. Verify

After ~10 minutes, then again after an hour:

```bash
bash scripts/check_data_collection.sh
```

Read-only. Expect pool records from all six workers with a mix of outcomes
(mostly `unreachable` / `no_keyword_match`), HTML files under
`data/recvN/N/pool/`, certificate records under `results/sender{1,2}/`, no
`write_pool_record` / `save_pool_html` errors, and `ocr_results` /
keyword-positive counts in line with a normal day.

## 5. After 24 hours: storage

Run the check for the full day and note pool HTML size per day. Then decide
with the team:
- copy `data/recv*/*/pool/` and `results/recv*/*/pool.jsonl.*` somewhere
  durable (these are the training negatives), and
- set retention, e.g. `PRUNE_POOL_DAYS=14` in the prune cron line.

`results/` already rsyncs to the central box, so `pool.jsonl.*` and
`certs.jsonl.*` travel with it; `data/.../pool/` does not.

## 6. One-off capture of still-live known scams

Copy the team CSVs and `dns_resolved_20261215.csv` (from
`scripts/resolve_dns.py`) to `team-data/` on the server, then:

```bash
docker compose run --rm --no-deps \
  -v "$PWD/captures:/app/captures" -v "$PWD/team-data:/in:ro" \
  crimson-recv-1 python tools/capture_sites.py /app/captures/$(date +%Y%m%d) \
    /in/active_sites_20260811.csv /in/sites_US_20260811.csv \
    --dns /in/dns_resolved_20261215.csv --skip-rcodes NXDOMAIN,NOANSWER,TIMEOUT,SERVFAIL \
    --workers 6
```

About 1,900 sites; resumable if interrupted. If the server's resolver is a
filtering one, those sites come back as `resolver_blocked`: rerun with a
non-filtering resolver.

## Rollback

```bash
git switch --detach "$(cat ~/crimson-before-lightgbm.commit)"
docker compose build crimson-recv-1
docker compose up -d crimson-sender crimson-sender-2 \
  crimson-recv-1 crimson-recv-2 crimson-recv-3 crimson-recv-4 crimson-recv-5 crimson-recv-6
```

Data collected so far stays on disk.
