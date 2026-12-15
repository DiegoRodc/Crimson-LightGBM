#!/usr/bin/env bash
# Read-only health check for the LightGBM data collection (docs/DEPLOY_PHASE1.md).
# Run from the compose directory on the server:  bash scripts/check_data_collection.sh [YYMMDD]
# Changes nothing.
set -u
DAY="${1:-$(TZ=America/New_York date +%y%m%d)}"   # recv/send name files by New York date
echo "== day $DAY  ($(date -u +%FT%TZ))"

echo; echo "== recv pool records (results/recvN/N/pool.jsonl.$DAY)"
total=0
for f in results/recv*/*/pool.jsonl."$DAY"; do
  [ -e "$f" ] || continue
  n=$(wc -l < "$f"); total=$((total + n))
  printf '  %-40s %8d lines  %s\n' "$f" "$n" "$(du -h "$f" | cut -f1)"
done
echo "  total: $total"
[ "$total" -eq 0 ] && echo "  !! no pool records yet: recv workers not on the new code, or no domains reached them"

echo; echo "== outcomes (all workers)"
cat results/recv*/*/pool.jsonl."$DAY" 2>/dev/null | python3 -c '
import sys, json, collections
c = collections.Counter()
for line in sys.stdin:
    try: c[json.loads(line).get("outcome")] += 1
    except Exception: c["<unparseable>"] += 1
for k, v in c.most_common(): print(f"  {k:<22} {v}")'

echo; echo "== pool HTML (data/recvN/N/pool/$DAY)"
for d in data/recv*/*/pool/"$DAY"; do
  [ -d "$d" ] || continue
  printf '  %-40s %8d files  %s\n' "$d" "$(find "$d" -type f | wc -l)" "$(du -sh "$d" | cut -f1)"
done
echo "  all pool days: $(du -sch data/recv*/*/pool 2>/dev/null | tail -1 | cut -f1)"

echo; echo "== send.py certificate records (results/senderN/certs.jsonl.$DAY)"
for f in results/sender*/certs.jsonl."$DAY"; do
  [ -e "$f" ] || { echo "  !! none yet"; break; }
  passed=$(grep -c '"passed_url_filter": true' "$f")
  printf '  %-40s %8d lines (%d passed URL filter)  %s\n' "$f" "$(wc -l < "$f")" "$passed" "$(du -h "$f" | cut -f1)"
done

echo; echo "== pool-related errors (logs/recvN/N/$DAY/errors.txt)"
grep -hE 'write_pool_record|save_pool_html' logs/recv*/*/"$DAY"/errors.txt 2>/dev/null | tail -5 || true
echo "  count: $(cat logs/recv*/*/"$DAY"/errors.txt 2>/dev/null | grep -cE 'write_pool_record|save_pool_html')"

echo; echo "== pipeline still flowing (should look like before the deploy)"
docker exec rabbitmq rabbitmqctl -q list_queues name messages consumers 2>/dev/null \
  | grep -E 'cryptoscams|ocr_results|confirmed_scams' | sed 's/^/  /'
echo "  keyword positives today (recv results.log): $(cat results/recv*/*/results.log."$DAY" 2>/dev/null | wc -l)"
docker compose ps --format '  {{.Name}}  {{.Status}}' 2>/dev/null | grep -E 'sender|recv'

echo; echo "== disk"
df -h . | sed 's/^/  /'
