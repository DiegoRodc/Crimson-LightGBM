# /// script
# requires-python = ">=3.10"
# dependencies = ["dnspython>=2.6"]
# ///
"""Re-resolve the team's site lists through non-filtering resolvers.

The team's liveness checker resolves through Cisco OpenDNS (208.67.222.222),
which answers with its own block page (146.112.61.104-.111) for domains it
already flags. For 1,096 of the 11,701 Aug-11 sites the IP/ASN columns
describe that block page (ASN AS36692, Cisco OpenDNS), not the scam's host;
653 have it as last_seen_ip. Since OpenDNS flags exactly the domains we label
positive, those columns leak the label. This re-resolves every site through
resolvers that don't filter (Cloudflare 1.1.1.1, Google 8.8.8.8 -- NOT
Quad9 9.9.9.9 or OpenDNS, which block malicious domains) and maps each IP to
its origin ASN with Team Cymru's DNS service (no API key, bulk-friendly).

It also writes the "best" pre-existing non-block IP from current_ips_json,
so rows can be repaired as of their original date even when the domain no
longer resolves today.

  uv run scripts/resolve_dns.py OUT.csv SITES.csv [SITES2.csv ...]
  options: --resolvers 1.1.1.1,8.8.8.8  --workers 32

Output, one row per unique site_key:
  site_key, rcode, a_records, any_block_ip, asn, asn_prefix, asn_cc, asn_name,
  orig_last_seen_ip, orig_last_seen_is_block, orig_asn, orig_nonblock_ips,
  resolved_ts_utc
Today's resolution is post-hoc for sites detected months ago: use it to
replace block-page values, not as a time-of-detection feature.
"""
import argparse
import csv
import ipaddress
import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import dns.exception
import dns.resolver

BLOCK_NET = ipaddress.ip_network("146.112.61.104/29")
_asn_name_cache = {}
_asn_lock = threading.Lock()


def is_block(ip):
    try:
        return ipaddress.ip_address(ip) in BLOCK_NET
    except ValueError:
        return False


def make_resolver(servers):
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = servers
    r.timeout = 3
    r.lifetime = 8
    return r


def resolve_a(res, name):
    try:
        ans = res.resolve(name, "A")
        return "NOERROR", sorted({a.address for a in ans})
    except dns.resolver.NXDOMAIN:
        return "NXDOMAIN", []
    except dns.resolver.NoAnswer:
        return "NOANSWER", []
    except dns.resolver.NoNameservers:
        return "SERVFAIL", []
    except dns.exception.Timeout:
        return "TIMEOUT", []
    except Exception as e:  # noqa: BLE001 -- record, don't crash the batch
        return type(e).__name__, []


def txt(res, name):
    try:
        return [b"".join(r.strings).decode() for r in res.resolve(name, "TXT")]
    except Exception:
        return []


def cymru_origin(res, ip):
    """-> (asn, prefix, cc, name) for an IPv4 address via origin.asn.cymru.com."""
    rev = ".".join(reversed(ip.split(".")))
    recs = txt(res, f"{rev}.origin.asn.cymru.com")
    if not recs:
        return None
    # "13335 | 104.16.0.0/13 | US | arin | 2014-03-28" (MOAS: first ASN wins)
    parts = [p.strip() for p in recs[0].split("|")]
    asn = parts[0].split()[0]
    prefix, cc = parts[1], parts[2]
    with _asn_lock:
        name = _asn_name_cache.get(asn)
    if name is None:
        r2 = txt(res, f"AS{asn}.asn.cymru.com")
        name = r2[0].split("|")[-1].strip() if r2 else ""
        with _asn_lock:
            _asn_name_cache[asn] = name
    return f"AS{asn}", prefix, cc, name


def load_sites(paths):
    sites = {}
    for p in paths:
        with open(p, newline="", encoding="utf-8-sig") as f:  # -sig: Excel exports carry a BOM
            for r in csv.DictReader(f):
                k = (r.get("site_key") or "").strip().lower()
                if k and k not in sites:
                    sites[k] = r
    return sites


def process(res, key, row):
    rcode, ips = resolve_a(res, key)
    good = [ip for ip in ips if not is_block(ip)]
    origin = cymru_origin(res, good[0]) if good else None
    try:
        orig_ips = json.loads(row.get("current_ips_json") or "[]")
    except ValueError:
        orig_ips = []
    last = (row.get("last_seen_ip") or "").strip()
    return {
        "site_key": key,
        "rcode": rcode,
        "a_records": json.dumps(ips),
        "any_block_ip": any(is_block(ip) for ip in ips),
        "asn": origin[0] if origin else "",
        "asn_prefix": origin[1] if origin else "",
        "asn_cc": origin[2] if origin else "",
        "asn_name": origin[3] if origin else "",
        "orig_last_seen_ip": last,
        "orig_last_seen_is_block": is_block(last),
        "orig_asn": row.get("asn") or "",
        "orig_nonblock_ips": json.dumps([ip for ip in orig_ips if not is_block(ip)]),
        "resolved_ts_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("sites", nargs="+")
    ap.add_argument("--resolvers", default="1.1.1.1,8.8.8.8")
    ap.add_argument("--workers", type=int, default=32)
    a = ap.parse_args()

    servers = [s.strip() for s in a.resolvers.split(",") if s.strip()]
    for s in servers:
        if s.startswith(("208.67.", "9.9.9.", "149.112.")):
            sys.exit(f"{s} is a filtering resolver (OpenDNS/Quad9); that's the bug this script fixes.")
    sites = load_sites(a.sites)
    local = threading.local()

    def job(item):
        if not hasattr(local, "res"):
            local.res = make_resolver(servers)
        return process(local.res, *item)

    fields = ["site_key", "rcode", "a_records", "any_block_ip", "asn", "asn_prefix", "asn_cc",
              "asn_name", "orig_last_seen_ip", "orig_last_seen_is_block", "orig_asn",
              "orig_nonblock_ips", "resolved_ts_utc"]
    done = 0
    with open(a.out, "w", newline="", encoding="utf-8") as f, ThreadPoolExecutor(a.workers) as pool:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for row in pool.map(job, sites.items()):
            w.writerow(row)
            done += 1
            if done % 500 == 0:
                print(f"{done}/{len(sites)}", file=sys.stderr, flush=True)
    print(f"resolved {done} sites -> {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
