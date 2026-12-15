#!/usr/bin/env python3
"""Repair rows of the team wallet export whose chain and address are swapped.

In wallets_past_90_days_20260811.csv every `is_valid=False` / "Invalid
network" row has wallet_chain and wallet_address swapped, and so does its
wallet_key (ADDRESS:chain instead of CHAIN:address). The swap happened
before the key was built and before CheckCryptoAddress was called, which is
why the API rejected the *network*: it was sent the address as the network.
So the stored is_valid/status_code/error of those rows say nothing about the
address itself.

Swaps are detected by what the values look like, not by the error flag: the
chain field holds no spaces and looks like an address, while the address
field looks like a "Name (TICKER) - Network (net)" chain label.

For each swapped row this:
  - swaps wallet_chain / wallet_address back,
  - rebuilds wallet_key as UPPER(chain):lower(address), the format the
    correct rows use,
  - blanks is_valid, status_code and error (they described the bad request)
    and sets needs_revalidation=True, swap_fixed=True.
Adds swap_fixed / needs_revalidation / address_truncated columns to every
row (a few addresses were saved cut short with "..."). The original
writer is not in this repo (it's the team's wallet validation job): fix the
argument order there as well, or new exports will have the same problem.

  python3 -I fix_wallet_csv.py IN.csv OUT.csv
"""
import csv
import re
import sys

CHAIN_LABEL = re.compile(r"^.+\(.+\)\s*-\s*.+\(.+\)\s*$")  # "Tether (USDT) - Ethereum ERC-20 (eth)"
ADDRESS_LIKE = re.compile(r"^[A-Za-z0-9:_\-]{20,}(\.\.\.|\u2026)?$")  # some were saved truncated, e.g. "bnb14clx...c60..."


def is_swapped(row):
    chain = (row.get("wallet_chain") or "").strip()
    addr = (row.get("wallet_address") or "").strip()
    return bool(ADDRESS_LIKE.match(chain)) and bool(CHAIN_LABEL.match(addr))


def main(src, dst):
    with open(src, newline="", encoding="utf-8-sig") as f:  # -sig: Excel exports carry a BOM
        reader = csv.DictReader(f)
        fields = list(reader.fieldnames) + ["swap_fixed", "needs_revalidation", "address_truncated"]
        rows = list(reader)

    fixed = 0
    invalid_network_unfixed = 0
    truncated = 0
    for row in rows:
        row["swap_fixed"] = False
        row["needs_revalidation"] = False
        if is_swapped(row):
            chain, addr = row["wallet_address"].strip(), row["wallet_chain"].strip()
            row["wallet_chain"], row["wallet_address"] = chain, addr
            row["wallet_key"] = f"{chain.upper()}:{addr.lower()}"
            row["is_valid"] = row["status_code"] = row["error"] = ""
            row["swap_fixed"] = row["needs_revalidation"] = True
            fixed += 1
        elif "Invalid network" in (row.get("error") or ""):
            invalid_network_unfixed += 1
        # Saved already cut short ("..."): useless as an IOC or for lookups.
        row["address_truncated"] = (row.get("wallet_address") or "").strip().endswith(("...", "\u2026"))
        truncated += row["address_truncated"]

    with open(dst, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    print(f"rows: {len(rows)} | swapped rows fixed: {fixed} | "
          f"'Invalid network' rows NOT recognised as swapped: {invalid_network_unfixed} | "
          f"truncated addresses: {truncated}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
