#!/usr/bin/env python3
"""One-off capture of the team's known scam sites, in the same shape as recv.py's pool.

The team CSVs (sites_US_*.csv, active_sites_*.csv) are confirmed scams but
hold only registrar/ASN metadata -- no page content, which the content
model needs. Scam sites die fast, so this snapshots whatever is still up:
raw HTML, a full-page screenshot and its OCR text, fetched the same way
recv.py fetches (http://{domain}, same timeout, same Chromium options, same
OCR cleanup), so positives and the recv.py unlabeled pool are comparable.

Writes under OUT/:
  manifest.jsonl          one line per site (recv.py pool-record field names,
                          plus label_source / site_url_original)
  html/{domain}.html.gz   raw response body
  screenshots/{domain}.png
Resumable: sites already in manifest.jsonl are skipped.

Run inside the pipeline image, e.g. on the server:
  docker compose run --rm --no-deps \
    -v "$PWD/captures:/app/captures" -v "$PWD/team-data:/in:ro" \
    crimson-recv-1 python tools/capture_sites.py /app/captures/20261215 \
      /in/active_sites_20260811.csv /in/sites_US_20260811.csv \
      --dns /in/dns_resolved_20261215.csv --workers 6
--dns: output of scripts/resolve_dns.py; sites whose rcode there is in
--skip-rcodes (default NXDOMAIN,NOANSWER) are skipped, since fetching them
would only fail.
"""
import argparse
import csv
import gzip
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse

import html2text
import pytesseract
import requests
from bs4 import BeautifulSoup
from PIL import Image

import utils.screenshot

SCHEMA = 1
TEXT_MAX_CHARS = 10000
HTML_MAX_BYTES = 2_000_000
OPENDNS_BLOCK_NET = ipaddress.ip_network("146.112.61.104/29")

text_converter = html2text.HTML2Text()
text_converter.ignore_links = True
text_converter.ignore_images = True
_write_lock = threading.Lock()


def ocr_clean(png_path):
    # Kept identical to recv.py OCR() so the two sources produce the same text.
    text = str(pytesseract.image_to_string(Image.open(png_path))).lower().encode("utf-8")
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s,.!?\-\'\"]+", "", re.sub(r"[\n\r\t]+", " ", re.sub(r"[^\x00-\x7F]+", " ", text.decode("utf-8", "replace"))))).strip()


def load_sites(paths):
    sites = {}
    for p in paths:
        with open(p, newline="", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                k = (r.get("site_key") or "").strip().lower()
                if k and k not in sites:
                    sites[k] = {"site_url_original": r.get("site_url_original"),
                                "label_source": os.path.basename(p)}
    return sites


def load_dead(path, rcodes):
    dead = set()
    if path:
        with open(path, newline="", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                if r.get("rcode") in rcodes:
                    dead.add(r["site_key"].strip().lower())
    return dead


def capture(domain, meta, out, shooter):
    t0 = time.time()
    rec = {"schema": SCHEMA, "domain": domain,
           "ts_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "worker": "capture", "outcome": "exception", **meta}
    try:
        try:
            ips = sorted(set(socket.gethostbyname_ex(domain)[2]))
            rec["ips"] = ips
            rec["ips_opendns_block"] = any(ipaddress.ip_address(i) in OPENDNS_BLOCK_NET for i in ips)
        except Exception as e:
            rec["dns_error"] = type(e).__name__
        if rec.get("ips_opendns_block"):
            # This host's resolver filters: we'd capture Cisco's block page.
            rec["outcome"] = "resolver_blocked"
            return rec
        try:
            resp = requests.get("http://" + domain, timeout=10)
        except Exception as e:
            rec["fetch_error"] = type(e).__name__
            rec["outcome"] = "unreachable"
            return rec
        raw = resp.content or b""
        rec.update({
            "http_status": resp.status_code,
            "final_url": resp.url,
            "redirect_hosts": [urlparse(r.url).hostname for r in resp.history],
            "content_type": resp.headers.get("Content-Type"),
            "server": resp.headers.get("Server"),
            "html_bytes": len(raw),
            "fetch_seconds": round(resp.elapsed.total_seconds(), 3),
            "html_sha256": hashlib.sha256(raw).hexdigest(),
        })
        if str(resp.status_code)[0] in "45":
            rec["outcome"] = "http_error"
            return rec
        if raw:
            path = os.path.join(out, "html", f"{domain}.html.gz")
            with gzip.open(path, "wb") as f:
                f.write(raw[:HTML_MAX_BYTES])
            rec["html_path"] = os.path.relpath(path, out)
            rec["html_truncated"] = len(raw) > HTML_MAX_BYTES
        html = resp.text
        try:
            t = BeautifulSoup(html, "html.parser").find("title")
            rec["title"] = t.get_text() if t is not None else "No Title."
            rec["js_libraries"] = [s["src"] for s in BeautifulSoup(html, "html.parser").find_all("script", src=True)]
        except Exception:
            pass
        try:
            rec["word_count"] = len(str(text_converter.handle(html)).split())
        except Exception as e:
            rec["parse_error"] = type(e).__name__
        # Screenshot even when recv.py would have stopped at <20 words: these
        # are known positives, and JS-rendered pages are a real share of them.
        shot_dir = os.path.join(out, "screenshots", domain)
        os.makedirs(shot_dir, exist_ok=True)
        if shooter.take_screenshot(domain, None, shot_dir, "capture"):
            png = os.path.join(shot_dir, "full_page.png")
            final_png = os.path.join(out, "screenshots", f"{domain}.png")
            os.replace(png, final_png)
            rec["screenshot_path"] = os.path.relpath(final_png, out)
            try:
                rec["ocr_text"] = ocr_clean(final_png)[:TEXT_MAX_CHARS]
            except Exception as e:
                rec["ocr_error"] = type(e).__name__
            rec["outcome"] = "captured"
        else:
            rec["outcome"] = "screenshot_failure"
        try:
            os.rmdir(shot_dir)
        except OSError:
            pass
        return rec
    except Exception as e:
        rec["exception"] = f"{type(e).__name__}: {e}"[:300]
        return rec
    finally:
        rec["seconds"] = round(time.time() - t0, 2)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("sites", nargs="+")
    ap.add_argument("--dns", help="scripts/resolve_dns.py output; skip sites whose rcode is in --skip-rcodes")
    ap.add_argument("--skip-rcodes", default="NXDOMAIN,NOANSWER",
                    help="comma list; add TIMEOUT,SERVFAIL to also skip dead-nameserver domains")
    ap.add_argument("--workers", type=int, default=6, help="parallel sites (each runs its own Chromium)")
    ap.add_argument("--limit", type=int, default=0, help="only the first N sites (testing)")
    a = ap.parse_args()

    os.makedirs(os.path.join(a.out, "html"), exist_ok=True)
    os.makedirs(os.path.join(a.out, "screenshots"), exist_ok=True)
    manifest = os.path.join(a.out, "manifest.jsonl")
    done = set()
    if os.path.exists(manifest):
        with open(manifest, encoding="utf-8") as f:
            for line in f:
                try:
                    done.add(json.loads(line)["domain"])
                except Exception:
                    pass

    sites = load_sites(a.sites)
    dead = load_dead(a.dns, set(a.skip_rcodes.split(",")))
    todo = [(d, m) for d, m in sites.items() if d not in done and d not in dead]
    if a.limit:
        todo = todo[:a.limit]
    print(f"sites: {len(sites)} | already captured: {len(done)} | dead in DNS: {len(dead & set(sites))} | "
          f"to capture: {len(todo)}", file=sys.stderr, flush=True)

    shooter = utils.screenshot.SeleniumScreenshot()  # stateless: a new Chromium per call
    counts = {}
    with open(manifest, "a", encoding="utf-8") as mf, ThreadPoolExecutor(a.workers) as pool:
        for i, rec in enumerate(pool.map(lambda dm: capture(dm[0], dm[1], a.out, shooter), todo), 1):
            with _write_lock:
                mf.write(json.dumps(rec, default=str, ensure_ascii=False) + "\n")
                mf.flush()
            counts[rec["outcome"]] = counts.get(rec["outcome"], 0) + 1
            if i % 100 == 0 or i == len(todo):
                print(f"{i}/{len(todo)} {counts}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
