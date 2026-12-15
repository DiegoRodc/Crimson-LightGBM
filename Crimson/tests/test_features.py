import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from utils import features as F  # noqa: E402

SCAM_HTML = """<html><head><title>Apex Crypto Capital - Invest Today</title>
<script src="https://embed.tawk.to/abc/default"></script>
<script>var a = atob('aGk='); window.location.href = '/home';</script></head>
<body><h1>Earn 5% daily with our investment plans</h1>
<div>Basic Plan: minimum deposit $100, 2.5% per day after 24 hours. Gold Plan 10% weekly.</div>
<p>Guaranteed profit, risk-free. Instant withdrawal. 24/7 support. Referral commission 10%.</p>
<form action="/register"><input type="email" name="e"><input type="password" name="p">
<input type="hidden" name="ref" value="x"></form>
<p>Deposit BTC or USDT (TRC20) to 0x04eD19F978EB59341e455568D6a52f929E762d2f</p>
<a href="https://t.me/apexsupport">Telegram</a> <a href="/login">Login</a>
<a href="https://wa.me/15551234567">WhatsApp</a>
<div class="tradingview-widget-container"></div></body></html>"""

LEGIT_HTML = """<html><head><title>City Bakery</title></head><body>
<nav><a href="/menu">Menu</a><a href="/about">About</a></nav>
<h1>Fresh bread every morning</h1><p>Visit us downtown. Open Monday to Saturday.</p>
<footer><a href="/privacy">Privacy Policy</a> <a href="/terms">Terms of Service</a></footer>
</body></html>"""

REC = {"domain": "apexcryptocapital.com", "http_status": 200,
       "final_url": "http://apexcryptocapital.com/", "redirect_hosts": [],
       "server": "nginx/1.18", "html_bytes": len(SCAM_HTML), "title": "Apex Crypto Capital",
       "ocr_text": "earn 5% daily guaranteed"}


def test_split_domain():
    assert F.split_domain("*.247.FundzCapital.online") == ("247.fundzcapital.online", "247", "fundzcapital", "online", "fundzcapital.online")
    assert F.split_domain("a.b.example.co.uk")[4] == "example.co.uk"


def test_domain_features_stable_and_complete():
    a = F.domain_features("globalswissgain.com")
    assert list(a) == F.feature_names("A")
    assert a == F.domain_features("globalswissgain.com")
    assert a["d_url_filter_pass"] is True
    assert a["d_kw_invest"] >= 1 or a["d_kw_corp"] >= 1


def test_lexical_signals():
    assert F.domain_features("zentroxtrade.com.neotrustbank.com")["d_embedded_tld"] is True
    assert F.domain_features("binance-bonus-claim.com")["d_brand"] is True
    assert F.domain_features("binance.com")["d_brand"] is False
    assert F.domain_features("myscam.vercel.app")["d_free_host"] is True
    assert F.domain_features("xn--bnance-o4a.com")["d_is_idn"] is True


def test_opendns_block_page_is_missing_not_a_value():
    row = {"asn": "AS36692", "last_seen_ip": "146.112.61.108", "country_code": "US", "rir": "ARIN",
           "registrar_normalized": "Namecheap"}
    f = F.domain_features("x.com", enrich=row)
    assert f["e_asn"] is None and f["e_country"] is None and f["e_cdn"] is None
    assert f["e_registrar"] == "namecheap"
    assert F.group_keys("x.com", enrich=row)["ip"] is None


def test_time_dependent_needs_observation_time():
    cert = {"not_before": 1765700000, "not_after": 1773476000}
    enrich = {"created_date": "2025-08-21"}
    f = F.domain_features("x.com", cert=cert, enrich=enrich)
    assert f["e_domain_age_days"] is None and f["c_cert_age_hours"] is None
    assert f["c_validity_days"] == 90.0
    g = F.domain_features("x.com", cert=cert, enrich=enrich, observed_at="2025-09-20T00:00:00Z")
    assert g["e_domain_age_days"] == 30.0
    assert set(F.TIME_DEPENDENT) <= set(g)


def test_content_scam_page():
    f = F.content_features(REC, SCAM_HTML)
    assert list(f) == F.feature_names("B")
    assert f["t_roi_period"] >= 3          # 5% daily, 2.5% per day, 10% weekly
    assert f["t_plans"] >= 2 and f["t_min_deposit"] == 1
    assert f["t_guarantee"] >= 2 and f["t_referral"] >= 1
    assert f["h_n_password"] == 1 and f["h_n_email_inputs"] == 1 and f["h_n_hidden_inputs"] == 1
    assert f["h_chat_widget"] and f["h_tradingview"] and f["h_js_redirect"] and f["h_obfuscation"] >= 1
    assert f["w_eth"] == 1 and f["w_telegram"] == 1 and f["w_whatsapp"] == 1
    assert f["f_server"] == "nginx"


def test_content_legit_page():
    f = F.content_features({"domain": "citybakery.com", "http_status": 200}, LEGIT_HTML)
    assert f["t_roi_period"] == 0 and f["t_plans"] == 0 and f["w_total"] == 0
    assert f["h_chat_widget"] is False and f["t_legit_pages"] == 2


def test_source_only_fields_do_not_change_features():
    # recv.py stores ioc / keyword_matches, capture_sites.py doesn't: they must not leak the source.
    extra = dict(REC, ioc={"ethereum": "0xabc"}, keyword_matches={"invest": ["invest"]},
                 fetch_seconds=9.9, worker="3", outcome="keyword_positive")
    assert F.content_features(extra, SCAM_HTML) == F.content_features(REC, SCAM_HTML)


def test_no_html_gives_same_columns_with_missing_values():
    f = F.content_features({"domain": "x.com", "fetch_error": "ConnectionError"})
    assert list(f) == F.feature_names("B")
    assert f["h_n_forms"] is None and f["h_chat_widget"] is None


def test_template_hash_groups_same_kit():
    other_brand = SCAM_HTML.replace("Apex Crypto Capital", "Nova Trade Group").replace("5%", "7%")
    a, b = F.template_hash(SCAM_HTML), F.template_hash(other_brand)
    c = F.template_hash(LEGIT_HTML)
    assert a == b
    assert bin(a ^ c).count("1") > 10


def test_no_leaky_or_unprefixed_features():
    names = F.feature_names("A") + F.feature_names("B")
    assert not set(names) & F.LEAKY_INPUTS
    assert len(names) == len(set(names))
    assert all(n.split("_")[0] in {"d", "c", "e", "f", "h", "t", "w"} for n in names)
    assert F.CATEGORICAL <= set(names)
