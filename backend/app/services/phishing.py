"""Rule-based phishing heuristics. These are NOT a trained model; results are labelled accordingly."""
import re
from app.ml.features import SHORTENERS, host_of, normalize_url, url_features
from app.ml.registry import predict_phishing_url

BRANDS = ["paypal", "microsoft", "apple", "google", "amazon", "netflix", "facebook", "instagram",
          "sbi", "hdfc", "icici", "paytm", "whatsapp", "linkedin", "dhl", "fedex"]
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "icloud.com"}
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
_HREF_RE = re.compile(r'<a\s[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.I | re.S)


def severity_for(score: float) -> str:
    return "CRITICAL" if score >= 85 else "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"


def verdict_for(score: float) -> str:
    return ("LIKELY_PHISHING" if score >= 70 else "SUSPICIOUS" if score >= 40
            else "LOW_RISK" if score >= 25 else "NO_STRONG_INDICATORS")


def _registered(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def analyze_url_rules(url: str) -> dict:
    f, host, ind = url_features(url), host_of(url), []

    def add(rid, weight, text):
        ind.append({"id": rid, "weight": weight, "description": text})

    if f["has_ip_host"]: add("ip_host", 35, "Host is a raw IP address instead of a domain name")
    if f["has_at"]: add("at_symbol", 25, "URL contains '@', which can disguise the real destination")
    if f["has_punycode"]: add("punycode", 25, "Internationalised (xn--) domain; possible look-alike characters")
    if f["is_shortener"]: add("shortener", 15, "Link shortener hides the final destination")
    if f["num_subdomains"] >= 3: add("subdomains", 15, f"Unusually many subdomains ({f['num_subdomains']})")
    if f["num_hyphens_host"] >= 3: add("hyphens", 10, "Many hyphens in the domain name")
    if f["url_length"] > 100: add("long_url", 10, f"Very long URL ({f['url_length']} characters)")
    if not f["is_https"]: add("no_https", 10, "Connection is not HTTPS")
    if f["suspicious_tld"]: add("tld", 15, "Top-level domain frequently abused in phishing")
    if f["digit_ratio_host"] > 0.3 and not f["has_ip_host"]: add("digits", 10, "Domain contains many digits")
    if f["has_port"]: add("port", 10, "Non-standard port in URL")
    if f["num_special"] >= 5: add("special_chars", 10, "Unusual number of special characters")
    kw_host = [k for k in ("login", "signin", "verify", "secure", "account", "update", "banking", "confirm") if k in host]
    if kw_host: add("keyword_host", 15, f"Sensitive keywords in the domain: {', '.join(kw_host)}")
    elif f["keyword_count"] >= 2: add("keyword_path", 8, "Several credential/account keywords in the URL")
    reg = _registered(host)
    for b in BRANDS:
        if b in host and not (reg.startswith(b + ".") and reg.count(".") == 1):
            add("brand_impersonation", 30, f"Contains brand name '{b}' but the registered domain is '{reg}'")
            break
    score = min(100, sum(i["weight"] for i in ind))
    return {"url": url, "host": host, "score": score, "indicators": ind, "features": f}


def _link_domains(links):
    return {_registered(host_of(l)) for l in links if host_of(l)}


def analyze(url: str | None = None, sender: str | None = None,
            subject: str | None = None, body: str | None = None) -> dict:
    ind, urls = [], []
    if url:
        urls.append(url.strip())
    text = f"{subject or ''}\n{body or ''}"
    html_pairs = _HREF_RE.findall(body or "")
    for m in _URL_RE.findall(text):
        if m not in urls:
            urls.append(m)
    for href, _ in html_pairs:
        if href.startswith("http") and href not in urls:
            urls.append(href)
    urls = urls[:20]

    def add(rid, weight, desc):
        ind.append({"id": rid, "weight": weight, "description": desc, "source": "email"})

    if re.search(r"(verify|confirm|update|validate|re-?enter).{0,40}(password|account|credentials|identity|card|bank|login|details)", text, re.I) \
       or re.search(r"(enter|provide|send|share).{0,25}(password|otp|\bpin\b|ssn|card number|cvv)", text, re.I):
        add("credential_request", 30, "Message asks the recipient to verify, update or provide credentials/account details")
    if re.search(r"urgent|immediately|within \d+ ?hours|account (will be )?(suspended|locked|closed|limited)|final notice|act now|verify now", text, re.I):
        add("urgency", 20, "Urgency or threat language used to pressure the recipient")
    if re.search(r"you have won|prize|lottery|gift card|claim your|refund|inheritance", text, re.I):
        add("reward_lure", 15, "Reward or refund lure")
    if re.search(r"dear (customer|user|member|account holder|client)", text, re.I):
        add("generic_greeting", 10, "Generic greeting instead of the recipient's name")
    sender_dom = (sender or "").split("@")[-1].strip().lower() if sender and "@" in sender else ""
    link_doms = _link_domains(urls)
    if sender_dom and sender_dom not in FREE_MAIL and link_doms and _registered(sender_dom) not in link_doms:
        add("sender_link_mismatch", 25, f"Sender domain '{sender_dom}' does not match link domain(s): {', '.join(sorted(link_doms))}")
    for href, label in html_pairs:
        shown = re.search(r"https?://[^\s<]+|(?:[\w-]+\.)+[a-z]{2,}", re.sub(r"<[^>]+>", "", label), re.I)
        if shown and host_of(shown.group(0)) and _registered(host_of(shown.group(0))) != _registered(host_of(href)):
            add("display_href_mismatch", 30, f"Link text shows '{shown.group(0)}' but points to '{host_of(href)}'")
            break
    link_results = [analyze_url_rules(u) for u in urls]
    best = max(link_results, key=lambda r: r["score"], default=None)
    email_score = sum(i["weight"] for i in ind)
    url_part = 0 if not best else (best["score"] if url else 0.7 * best["score"])
    score = round(min(100, email_score + url_part), 1)
    all_ind = ind + ([{**i, "source": "url"} for i in best["indicators"]] if best else [])
    if score >= 40:
        top = "; ".join(i["description"] for i in sorted(all_ind, key=lambda i: -i["weight"])[:4])
        explanation = (f"Flagged by rule-based heuristics (not a trained ML model) with risk score {score}/100. "
                       f"Main reasons: {top}.")
    else:
        explanation = (f"Rule-based heuristics found limited indicators (score {score}/100). "
                       "This does not prove the content is safe.")
    ml = predict_phishing_url(url) if url else {"available": False,
                                                 "reason": "ML model applies to a single URL input only."}
    return {"analysis_source": "rule_based_heuristic", "score": score, "verdict": verdict_for(score),
            "severity": severity_for(score), "indicators": all_ind, "links_analyzed": [
                {"url": r["url"], "score": r["score"]} for r in link_results],
            "explanation": explanation, "ml_prediction": ml}
