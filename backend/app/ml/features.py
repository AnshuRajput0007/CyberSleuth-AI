"""URL feature extraction shared by rule-based analysis and the ML training/prediction code."""
import math
import re
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country",
                   "work", "support", "loan", "icu", "rest", "monster", "cyou"}
KEYWORDS = ["login", "signin", "verify", "account", "update", "secure", "banking", "confirm",
            "password", "wallet", "webscr", "suspend", "billing", "invoice"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
              "rebrand.ly", "cutt.ly", "shorturl.at"}
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

FEATURE_NAMES = ["url_length", "host_length", "path_length", "num_dots", "num_hyphens_host",
                 "num_digits", "digit_ratio_host", "num_subdomains", "is_https", "has_at",
                 "has_ip_host", "has_port", "num_special", "host_entropy", "suspicious_tld",
                 "keyword_count", "has_punycode", "is_shortener", "num_query_params"]


def normalize_url(url: str) -> str:
    url = url.strip()
    return url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) else "http://" + url


def host_of(url: str) -> str:
    try:
        return (urlparse(normalize_url(url)).hostname or "").lower()
    except ValueError:
        return ""


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))


def url_features(raw: str) -> dict:
    url = raw.strip()
    try:
        p = urlparse(normalize_url(url))
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:
        p, host, port = urlparse("http://invalid"), "", None
    labels = [l for l in host.split(".") if l]
    tld = labels[-1] if labels else ""
    lowered = url.lower()
    return {
        "url_length": len(url), "host_length": len(host), "path_length": len(p.path or ""),
        "num_dots": host.count("."), "num_hyphens_host": host.count("-"),
        "num_digits": sum(c.isdigit() for c in url),
        "digit_ratio_host": (sum(c.isdigit() for c in host) / len(host)) if host else 0.0,
        "num_subdomains": max(0, len(labels) - 2),
        "is_https": int(p.scheme == "https"), "has_at": int("@" in url),
        "has_ip_host": int(bool(_IP_RE.match(host))), "has_port": int(port not in (None, 80, 443)),
        "num_special": sum(url.count(c) for c in "%@!$*;=&~"),
        "host_entropy": _entropy(host), "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "keyword_count": sum(k in lowered for k in KEYWORDS),
        "has_punycode": int("xn--" in host), "is_shortener": int(host in SHORTENERS),
        "num_query_params": len([q for q in (p.query or "").split("&") if q]),
    }


def feature_vector(url: str) -> list[float]:
    f = url_features(url)
    return [float(f[n]) for n in FEATURE_NAMES]
