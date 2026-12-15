"""Feature extraction shared by LightGBM training and live inference.

One module, imported both by the training scripts and by the pipeline
workers, so a feature is computed by exactly the same code whichever side
uses it. Functions are pure: same input, same output, no network access.

Two feature sets:
  domain_features()  -> Model A, pre-visit: the domain string, its TLS
                        certificate (send.py cert record) and registration /
                        hosting enrichment. Prefixes d_, c_, e_.
  content_features() -> Model B, post-fetch: the fetched page (pool record
                        written by recv.py or tools/capture_sites.py, plus
                        raw HTML). Prefixes f_, h_, t_, w_.
Plus group_keys() (not features): values used to keep related sites on the
same side of a train/test split.

Rules that keep the features honest (see docs/RESEARCH_LOG.md, Phase 2):
  - Content features read only raw material every source records (HTML,
    OCR text, status, headers, title). Never fields that only one source
    computes (recv.py's ioc / keyword_matches): the model would learn the
    source instead of the label. Wallets, handles and keywords are
    re-derived from the HTML here.
  - Nothing that depends on the collection environment (fetch latency,
    resolver, collection date) is a feature.
  - Time-dependent features (domain/cert age) need an observation time that
    means the same thing for every class; they are listed in TIME_DEPENDENT
    and come out missing when observed_at is not given.
  - Post-hoc liveness columns are never read (see LEAKY_INPUTS).
Missing values are None (NaN in a DataFrame); LightGBM handles them natively.
"""
import ipaddress
import math
import re
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlparse

import tldextract
from bs4 import BeautifulSoup

from utils import keyword_utils as kw

FEATURE_VERSION = "1"

# Bundled public-suffix snapshot only: no download, same answer everywhere.
_tld = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Columns of the team CSVs measured after detection: never features.
LEAKY_INPUTS = frozenset({
    "status", "is_live", "last_live_check_ts_utc", "live_check_count",
    "consecutive_down_count", "lifetime_failure_count", "liveness_error",
    "last_seen_date", "enriched_ts_utc", "is_complete", "error",
})
TIME_DEPENDENT = frozenset({"e_domain_age_days", "c_cert_age_hours"})

OPENDNS_BLOCK_NET = ipaddress.ip_network("146.112.61.104/29")
OPENDNS_ASN = "AS36692"
# Shared CDN / proxy networks: one IP serves thousands of unrelated sites,
# so sharing an IP there says nothing about being the same operator.
CDN_ASNS = frozenset({"AS13335", "AS209242", "AS54113", "AS20940", "AS16625", "AS15169"})

# --- lexicons -------------------------------------------------------------
_DOMAIN_GROUPS = {
    "invest": {"invest", "capital", "fund", "wealth", "asset", "profit", "earn",
               "trust", "income", "yield", "rich", "money", "finance", "financ"},
    "trade": {"trade", "trader", "trading", "fx", "forex", "option", "exchange",
              "market", "broker", "stock", "signal"},
    "crypto": {"crypto", "bit", "btc", "eth", "coin", "chain", "mining", "miner",
               "mine", "token", "defi", "block", "nft", "usdt", "satoshi"},
    "corp": {"ltd", "limited", "global", "group", "inc", "llc", "pro", "prime",
             "plc", "corp", "international", "holdings", "partners", "bank"},
}
_STEMMED_DOMAIN_GROUPS = {g: {kw.stemmer.stem(w) for w in ws} for g, ws in _DOMAIN_GROUPS.items()}
# Brands that scam domains imitate. A hit on a domain that isn't the
# brand's own registrable domain is a strong impersonation signal.
_BRANDS = ("binance", "coinbase", "kraken", "bybit", "okx", "kucoin", "bitget",
           "metamask", "trustwallet", "etoro", "robinhood", "gemini",
           "bitfinex", "huobi", "htx", "crypto.com", "uniswap", "pancakeswap",
           "tether", "ledger", "trezor", "exodus", "phantom", "opensea", "bitstamp",
           "fidelity", "vanguard", "schwab", "goldman", "jpmorgan", "blackrock", "grayscale")
_BRAND_HOMES = {"binance.com", "coinbase.com", "kraken.com", "bybit.com", "okx.com",
                "kucoin.com", "bitget.com", "metamask.io", "trustwallet.com",
                "blockchain.com", "etoro.com", "robinhood.com", "gemini.com",
                "bitfinex.com", "huobi.com", "htx.com", "crypto.com", "uniswap.org",
                "pancakeswap.finance", "tether.to", "ledger.com", "trezor.io",
                "exodus.com", "phantom.app", "opensea.io", "bitstamp.net",
                "fidelity.com", "vanguard.com", "schwab.com", "goldmansachs.com",
                "jpmorgan.com", "blackrock.com", "grayscale.com"}
_FREE_HOSTS = ("vercel.app", "netlify.app", "github.io", "web.app", "firebaseapp.com",
               "pages.dev", "workers.dev", "herokuapp.com", "wixsite.com", "weebly.com",
               "blogspot.com", "godaddysites.com", "square.site", "webflow.io",
               "glitch.me", "onrender.com", "replit.app", "framer.website", "ngrok.io",
               "ngrok-free.app", "000webhostapp.com", "azurewebsites.net")
_COMMON_TLD_LABELS = {"com", "net", "org", "io", "co", "info", "biz", "online", "site", "xyz"}
_VOWELS = set("aeiou")
_CONSONANT_RUN = re.compile(r"[bcdfghjklmnpqrstvwxyz]+")
_DIGIT_RUN = re.compile(r"\d+")

_ISSUERS = (("let's encrypt", "letsencrypt"), ("zerossl", "zerossl"),
            ("google trust", "google"), ("cloudflare", "cloudflare"),
            ("sectigo", "sectigo"), ("comodo", "sectigo"), ("digicert", "digicert"),
            ("cpanel", "cpanel"), ("globalsign", "globalsign"), ("amazon", "amazon"),
            ("go daddy", "godaddy"), ("godaddy", "godaddy"), ("microsoft", "microsoft"),
            ("buypass", "buypass"), ("ssl.com", "sslcom"))
_SERVERS = ("cloudflare", "nginx", "apache", "litespeed", "openresty", "microsoft-iis",
            "caddy", "vercel", "netlify", "awselb", "cloudfront", "gws", "envoy", "imunify360")

# Text patterns of investment-scam pages (Model B). Counted, not just
# flagged, so the model can weigh intensity.
_P = lambda s: re.compile(s, re.I)  # noqa: E731
_TEXT_PATTERNS = {
    "t_roi_period": _P(r"\d+(?:\.\d+)?\s?%\s*(?:roi\s*)?(?:daily|per\s+day|a\s+day|weekly|per\s+week|monthly|per\s+month|hourly|per\s+hour|after\s+\d+\s*(?:hours?|days?|weeks?))"),
    "t_pct": _P(r"\d+(?:\.\d+)?\s?%"),
    "t_money": _P(r"(?:[$â‚¬Â£]\s?\d[\d,]*(?:\.\d+)?|\d[\d,]*(?:\.\d+)?\s?(?:usd|usdt|btc|eth)\b)"),
    "t_min_deposit": _P(r"\b(?:min(?:imum|\.)?\s+(?:deposit|investment|invest))\b"),
    "t_max_deposit": _P(r"\b(?:max(?:imum|\.)?\s+(?:deposit|investment|invest))\b"),
    "t_plans": _P(r"\b(?:investment|investing|trading|mining)\s+plans?\b|\b(?:basic|starter|silver|gold|platinum|premium|vip|diamond|standard|advanced)\s+plan\b"),
    "t_referral": _P(r"\breferral|\baffiliate\s+(?:program|commission)|\brefer\s+(?:a\s+)?friend"),
    "t_guarantee": _P(r"\bguarantee[ds]?\b|\brisk[\s-]?free\b|\bno\s+risk\b|\b100%\s+(?:secure|safe|guaranteed)"),
    "t_withdraw": _P(r"\b(?:instant|fast|quick|daily)\s+(?:withdrawals?|payouts?)\b|\bwithdraw"),
    "t_deposit": _P(r"\bdeposit"),
    "t_mining": _P(r"\bcloud\s+mining\b|\bmining\s+(?:contract|pool|power)\b|\bhash\s*rate\b"),
    "t_trading": _P(r"\bcopy\s+trading\b|\bforex\b|\bbinary\s+options?\b|\btrading\s+signals?\b|\bcfds?\b"),
    "t_passive": _P(r"\bpassive\s+income\b|\bfinancial\s+freedom\b|\bearn\s+(?:daily|while|up\s+to)\b"),
    "t_support_247": _P(r"\b24\s*/\s*7\b|\b24\s+hours?\s+support\b"),
    "t_regulated": _P(r"\bregulated\b|\blicensed\b|\bregistered\s+(?:company|with)\b|\bcertificate\s+of\s+incorporation\b"),
    "t_testimonial": _P(r"\btestimonials?\b|\bwhat\s+(?:our|people)\s+(?:clients|investors|users|customers)\s+say\b|\btrusted\s+by\b"),
    "t_experience": _P(r"\byears?\s+of\s+experience\b|\bsince\s+(?:19|20)\d\d\b"),
    "t_account": _P(r"\bsign\s*up\b|\bregister\b|\bcreate\s+(?:an\s+)?account\b|\bopen\s+(?:an\s+)?account\b|\bget\s+started\b"),
    "t_login": _P(r"\blog\s*in\b|\bsign\s*in\b"),
    "t_crypto_terms": _P(r"\b(?:bitcoin|btc|ethereum|eth|usdt|tether|crypto(?:currency|currencies)?|blockchain|altcoins?|wallet|binance|solana|xrp|litecoin|dogecoin|tron|trc20|erc20|bep20)\b"),
    "t_legit_pages": _P(r"\bprivacy\s+policy\b|\bterms\s+(?:of\s+(?:service|use)|and\s+conditions)\b|\bcookie\s+policy\b"),
    "t_parked": _P(r"\bdomain\s+(?:is\s+)?(?:for\s+sale|may\s+be\s+for\s+sale|parked)\b|\bbuy\s+this\s+domain\b|\bthis\s+domain\s+(?:has\s+expired|is\s+parked)\b|\bparked\s+(?:free|domain)\b"),
    "t_suspended": _P(r"\baccount\s+(?:has\s+been\s+)?suspended\b|\bthis\s+site\s+can.t\s+be\s+reached\b|\bweb\s+page\s+not\s+available\b|\bdefault\s+(?:web\s+)?page\b|\bindex\s+of\s+/"),
}

# Wallet / contact patterns. Shape checks only; not checksummed.
_WALLETS = {
    "w_btc": re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "w_eth": re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
    "w_trx": re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b"),
    "w_ltc": re.compile(r"\b(?:ltc1[ac-hj-np-z02-9]{25,87}|[LM][a-km-zA-HJ-NP-Z1-9]{26,33})\b"),
    "w_xrp": re.compile(r"\br[1-9A-HJ-NP-Za-km-z]{24,34}\b"),
}
_TELEGRAM = re.compile(r"(?:t\.me|telegram\.me|telegram\.org)/[A-Za-z0-9_+]{3,}", re.I)
_WHATSAPP = re.compile(r"(?:wa\.me|api\.whatsapp\.com|chat\.whatsapp\.com)/", re.I)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE = re.compile(r"(?:\+\d{1,3}[\s.-]?)?\(?\d{2,4}\)?[\s.-]\d{3,4}[\s.-]\d{3,4}")

# Third-party widgets common on scam templates (and some legit sites).
_WIDGETS = {
    "h_chat_widget": ("tawk.to", "smartsupp", "livechatinc", "jivosite", "jivo.chat", "crisp.chat",
                      "tidio", "zopim", "zdassets", "livechat.com", "chatra", "purechat", "getbutton.io"),
    "h_tradingview": ("tradingview.com", "s3.tradingview.com", "tradingview-widget"),
    "h_crypto_ticker": ("coinmarketcap.com/widget", "files.coinmarketcap.com", "widgets.cryptocompare",
                        "coinlib.io", "coingecko.com/widget", "widgets.coingecko", "cryptohopper"),
    "h_translate": ("translate.google", "gtranslate", "google_translate_element"),
    "h_wallet_connect": ("walletconnect", "web3modal", "ethers.min.js", "web3.min.js", "window.ethereum"),
}
_HTML_KEYS = ("h_n_forms", "h_n_inputs", "h_n_password", "h_n_email_inputs", "h_n_tel_inputs",
              "h_n_hidden_inputs", "h_n_iframes", "h_n_scripts", "h_n_ext_scripts", "h_n_links",
              "h_ext_link_ratio", "h_n_imgs", "h_meta_refresh", "h_js_redirect", "h_obfuscation",
              "h_inline_js_kb") + tuple(_WIDGETS)
_OBFUSCATION = re.compile(r"\beval\s*\(|\batob\s*\(|\bunescape\s*\(|fromCharCode|\\x[0-9a-f]{2}\\x", re.I)
_JS_REDIRECT = re.compile(r"(?:window|document|top|self)\.location(?:\.href)?\s*=|location\.replace\s*\(", re.I)


# --- helpers --------------------------------------------------------------
def _parse_time(v):
    """datetime | epoch seconds | ISO string | 'YYYY-MM-DD' -> aware datetime, else None."""
    if v is None or v == "":
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    try:
        x = float(v)
        if math.isfinite(x) and x > 0:
            return datetime.fromtimestamp(x, tz=timezone.utc)
        return None
    except (TypeError, ValueError):
        pass
    s = str(v).strip().replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(k / n * math.log2(k / n) for k in c.values())


def _max_run(rx, s):
    return max((len(m) for m in rx.findall(s)), default=0)


def split_domain(domain):
    """-> (fqdn, subdomain, label, suffix, registrable). Strips a leading '*.'."""
    d = (domain or "").strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    ext = _tld(d)
    reg = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
    return d, ext.subdomain, ext.domain, ext.suffix, reg


def _is_block_ip(ip):
    try:
        return ipaddress.ip_address(str(ip).strip()) in OPENDNS_BLOCK_NET
    except ValueError:
        return False


def _cat(v, lower=True):
    if v is None:
        return None
    s = str(v).strip()
    if not s or s.lower() in ("nan", "none", "null", "notfound"):
        return None
    return s.lower() if lower else s


def _norm_issuer(o, cn):
    s = f"{o or ''} {cn or ''}".lower()
    if not s.strip():
        return None
    for needle, name in _ISSUERS:
        if needle in s:
            return name
    return "other"


def _norm_server(v):
    s = (v or "").lower()
    if not s:
        return None
    for name in _SERVERS:
        if name in s:
            return name
    return "other"


# --- Model A --------------------------------------------------------------
def domain_features(domain, cert=None, enrich=None, observed_at=None):
    """Pre-visit features.

    domain       FQDN as seen in the certificate.
    cert         send.py cert record (issuer_o, issuer_cn, not_before,
                 not_after, san_count, wildcard) or None.
    enrich       registration/hosting: registrar_normalized|registrar,
                 created_date, asn, country_code, rir, ip. Team-CSV column
                 names work as-is. A Cisco OpenDNS block-page IP/ASN is
                 treated as missing.
    observed_at  when the domain was observed (cert seen time for pipeline
                 data). Without it the TIME_DEPENDENT features are missing.
    """
    cert = cert or {}
    enrich = enrich or {}
    fqdn, sub, label, suffix, reg = split_domain(domain)
    labels = [p for p in fqdn.split(".") if p]
    sub_labels = [p for p in sub.split(".") if p] if sub else []
    tokens = kw.lm_ninja.split(label) if label else []
    stems = {kw.stemmer.stem(t) for t in tokens}
    sub_tokens = kw.lm_ninja.split(sub.replace(".", " ")) if sub else []
    all_stems = stems | {kw.stemmer.stem(t) for t in sub_tokens}
    letters = [ch for ch in label if ch.isalpha()]
    digits = sum(ch.isdigit() for ch in fqdn)

    f = {
        "d_len": len(fqdn),
        "d_n_labels": len(labels),
        "d_sub_depth": len(sub_labels),
        "d_label_len": len(label),
        "d_tld": suffix or None,
        "d_tld_len": len(suffix),
        "d_n_digits": digits,
        "d_digit_ratio": digits / len(fqdn) if fqdn else 0.0,
        "d_n_hyphens": fqdn.count("-"),
        "d_entropy": round(_entropy(label), 4),
        "d_vowel_ratio": (sum(ch in _VOWELS for ch in letters) / len(letters)) if letters else 0.0,
        "d_max_consonant_run": _max_run(_CONSONANT_RUN, label),
        "d_max_digit_run": _max_run(_DIGIT_RUN, label),
        "d_is_idn": "xn--" in fqdn,
        "d_has_www": bool(sub_labels) and sub_labels[0] == "www",
        "d_n_tokens": len(tokens),
        "d_mean_token_len": (sum(map(len, tokens)) / len(tokens)) if tokens else 0.0,
        "d_single_char_tokens": sum(len(t) == 1 for t in tokens),
        "d_url_kw_hits": len(all_stems & kw.stemmed_keyword_in_url),
        # The paper's stage-2 filter decision, so we can measure what it misses.
        "d_url_filter_pass": kw.match_domain_name_with_keywords(fqdn),
        "d_brand": any(b in fqdn.replace("-", "") for b in _BRANDS) and reg not in _BRAND_HOMES,
        "d_free_host": any(fqdn == h or fqdn.endswith("." + h) for h in _FREE_HOSTS),
        # zentroxtrade.com.neotrustbank.com: a whole domain nested as a subdomain
        "d_embedded_tld": any(p in _COMMON_TLD_LABELS for p in sub_labels),
    }
    for g, ws in _STEMMED_DOMAIN_GROUPS.items():
        f[f"d_kw_{g}"] = len(all_stems & ws)

    # certificate
    nb, na = _parse_time(cert.get("not_before")), _parse_time(cert.get("not_after"))
    obs = _parse_time(observed_at)
    f["c_issuer"] = _norm_issuer(cert.get("issuer_o"), cert.get("issuer_cn"))
    f["c_validity_days"] = round((na - nb).total_seconds() / 86400, 2) if nb and na else None
    f["c_san_count"] = cert.get("san_count")
    f["c_wildcard"] = cert.get("wildcard")
    f["c_cert_age_hours"] = round((obs - nb).total_seconds() / 3600, 2) if obs and nb else None

    # registration / hosting
    ip = enrich.get("ip") or enrich.get("last_seen_ip")
    asn = _cat(enrich.get("asn"), lower=False)
    blocked = (ip is not None and _is_block_ip(ip)) or (asn or "").upper() == OPENDNS_ASN
    created = _parse_time(enrich.get("created_date") or enrich.get("creation_date"))
    f["e_registrar"] = _cat(enrich.get("registrar_normalized") or enrich.get("registrar"))
    f["e_domain_age_days"] = round((obs - created).total_seconds() / 86400, 2) if obs and created else None
    f["e_asn"] = None if blocked else (asn.upper() if asn else None)
    f["e_cdn"] = None if (blocked or not asn) else asn.upper() in CDN_ASNS
    f["e_country"] = None if blocked else _cat(enrich.get("country_code"), lower=False)
    f["e_rir"] = None if blocked else _cat(enrich.get("rir"))
    f["e_has_registration"] = f["e_registrar"] is not None or created is not None
    return f


# --- Model B --------------------------------------------------------------
def _visible_text(soup):
    for t in soup(["script", "style", "noscript", "template"]):
        t.extract()
    return soup.get_text(separator=" ", strip=True)


def content_features(rec, html=None):
    """Post-fetch features from a pool/capture record and its raw HTML.

    rec   pool record (recv.py) or capture manifest record. Only fields both
          write are read: domain, http_status, final_url, redirect_hosts,
          server, content_type, html_bytes, title, ocr_text.
    html  decoded page HTML (str), or None if not kept.
    """
    domain = rec.get("domain") or ""
    _, _, _, _, reg = split_domain(domain)
    final_host = (urlparse(rec.get("final_url") or "").hostname or "").lower()
    redirects = rec.get("redirect_hosts") or []
    ocr = (rec.get("ocr_text") or "").lower()
    html_bytes = rec.get("html_bytes")

    f = {
        "f_http_status": rec.get("http_status"),
        "f_n_redirects": len(redirects),
        "f_cross_domain_redirect": (split_domain(final_host)[4] != reg) if final_host else None,
        "f_https_final": (rec.get("final_url") or "").startswith("https://") if rec.get("final_url") else None,
        "f_log_html_bytes": round(math.log1p(html_bytes), 4) if isinstance(html_bytes, (int, float)) else None,
        "f_server": _norm_server(rec.get("server")),
        "f_title_len": None if rec.get("title") is None else (0 if rec["title"] == "No Title." else len(rec["title"])),
    }

    if html:
        low = html.lower()
        soup = BeautifulSoup(html, "lxml")
        inputs = soup.find_all("input")
        itype = Counter((i.get("type") or "text").lower() for i in inputs)
        scripts = soup.find_all("script")
        ext_scripts = [s.get("src") for s in scripts if s.get("src")]
        inline_js = " ".join(s.get_text() for s in scripts if not s.get("src"))
        links = [a.get("href") or "" for a in soup.find_all("a")]
        ext_links = [h for h in links if h.startswith(("http://", "https://"))
                     and split_domain(urlparse(h).hostname or "")[4] != reg]
        f.update({
            "h_n_forms": len(soup.find_all("form")),
            "h_n_inputs": len(inputs),
            "h_n_password": itype.get("password", 0),
            "h_n_email_inputs": itype.get("email", 0),
            "h_n_tel_inputs": itype.get("tel", 0),
            "h_n_hidden_inputs": itype.get("hidden", 0),
            "h_n_iframes": len(soup.find_all("iframe")),
            "h_n_scripts": len(scripts),
            "h_n_ext_scripts": len(ext_scripts),
            "h_n_links": len(links),
            "h_ext_link_ratio": (len(ext_links) / len(links)) if links else 0.0,
            "h_n_imgs": len(soup.find_all("img")),
            "h_meta_refresh": soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)}) is not None,
            "h_js_redirect": bool(_JS_REDIRECT.search(inline_js)),
            "h_obfuscation": len(_OBFUSCATION.findall(inline_js)),
            "h_inline_js_kb": round(len(inline_js) / 1024, 2),
        })
        for name, needles in _WIDGETS.items():
            f[name] = any(n in low for n in needles)
        text = _visible_text(soup).lower()
    else:
        # Same columns either way: HTML features are missing, not zero.
        f.update({k: None for k in _HTML_KEYS})
        text = ""

    both = f"{text} {ocr}".strip()
    f["t_html_words"] = len(text.split())
    f["t_ocr_words"] = len(ocr.split())
    # Little HTML text but a full screenshot -> content rendered by JS/images
    f["t_ocr_html_ratio"] = round(f["t_ocr_words"] / (f["t_html_words"] + 1), 4)
    for name, rx in _TEXT_PATTERNS.items():
        f[name] = len(rx.findall(both))

    raw = html or ""
    found = {}
    for name, rx in _WALLETS.items():
        found[name] = set(rx.findall(raw)) | set(rx.findall(rec.get("ocr_text") or ""))
        f[name] = len(found[name])
    f["w_total"] = len(set().union(*found.values()))
    f["w_distinct_types"] = sum(1 for v in found.values() if v)
    f["w_telegram"] = len(set(_TELEGRAM.findall(raw)))
    f["w_whatsapp"] = len(_WHATSAPP.findall(raw))
    f["w_emails"] = len({e.lower() for e in _EMAIL.findall(raw)
                         if not e.lower().endswith((".png", ".jpg", ".gif", ".webp", ".svg"))})
    f["w_phones"] = len(set(_PHONE.findall(text)))
    return f


# --- grouping keys (not features) -----------------------------------------
_TAG = re.compile(r"<\s*([a-zA-Z][a-zA-Z0-9-]*)")


def template_hash(html, n_tags=1500):
    """64-bit SimHash of the page's tag sequence (4-gram shingles).

    Sites built from the same scam kit share their DOM skeleton even when the
    text, brand name and wallet differ. Hamming distance <= 3 ~ same template.
    """
    tags = [t.lower() for t in _TAG.findall(html or "")[:n_tags]]
    if len(tags) < 8:
        return None
    v = [0] * 64
    for i in range(len(tags) - 3):
        h = hash_64(" ".join(tags[i:i + 4]))
        for b in range(64):
            v[b] += 1 if (h >> b) & 1 else -1
    return sum(1 << b for b in range(64) if v[b] > 0)


def hash_64(s):
    # FNV-1a 64: stable across processes (Python's hash() is salted per run).
    h = 0xcbf29ce484222325
    for byte in s.encode("utf-8"):
        h = ((h ^ byte) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h


def group_keys(domain, enrich=None, html=None, wallets=()):
    """Keys that link related sites for grouped splits.

    registrable  sibling subdomains of one registered domain
    ip           host IP, unless block page or a shared CDN network
    wallets      deposit addresses (strongest operator link)
    template     DOM-skeleton SimHash
    """
    enrich = enrich or {}
    ip = enrich.get("ip") or enrich.get("last_seen_ip")
    asn = (_cat(enrich.get("asn"), lower=False) or "").upper()
    usable_ip = ip if ip and not _is_block_ip(ip) and asn not in CDN_ASNS and asn != OPENDNS_ASN else None
    return {
        "registrable": split_domain(domain)[4] or None,
        "ip": usable_ip,
        "wallets": sorted({w.strip().lower() for w in wallets if w and not w.strip().endswith("...")}),
        "template": template_hash(html) if html else None,
    }


# --- spec -------------------------------------------------------------------
CATEGORICAL = frozenset({"d_tld", "c_issuer", "e_registrar", "e_asn", "e_country", "e_rir", "f_server"})


def feature_names(model):
    """Stable, ordered feature names for 'A' (pre-visit) or 'B' (content)."""
    if model == "A":
        return list(domain_features("example.com").keys())
    if model == "B":
        return list(content_features({"domain": "example.com"}, "<html></html>").keys())
    raise ValueError(model)
