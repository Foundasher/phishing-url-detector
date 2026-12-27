import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "bank",
    "paypal", "confirm", "password", "signin", "security", "alert",
    "gift", "winner", "claim", "free"
]

def has_ip_address(url: str) -> int:
    return int(bool(re.search(r"(\d{1,3}\.){3}\d{1,3}", url)))

def extract_features(url: str) -> dict:
    parsed = urlparse(url if "://" in url else "http://" + url)
    hostname = parsed.netloc.lower()
    path = parsed.path.lower()
    full = url.lower()

    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "at_count": url.count("@"),
        "question_count": url.count("?"),
        "equal_count": url.count("="),
        "slash_count": url.count("/"),
        "digit_count": sum(ch.isdigit() for ch in url),
        "has_https": int(parsed.scheme == "https"),
        "has_ip_address": has_ip_address(url),
        "suspicious_word_count": sum(word in full for word in SUSPICIOUS_WORDS),
        "uses_shortener": int(any(x in hostname for x in ["bit.ly", "tinyurl", "t.co", "goo.gl"])),
    }
