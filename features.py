"""
features.py
-----------
Extracts lexical and structural features from a URL that are known
(from phishing-detection literature, see References [1]-[5],[10] in the
project report) to correlate with phishing vs. legitimate websites.

No live network calls (no WHOIS / DNS / page-content fetch) are made,
so this works fully offline and instantly - matching the project's goal
of a "quick, simple, lightweight" detector.
"""

import re
import math
from urllib.parse import urlparse

# A short, well-known list of URL-shortening services often abused by
# attackers to hide the real destination of a phishing link.
SHORTENING_SERVICES = {
    "bit.ly", "goo.gl", "tinyurl.com", "ow.ly", "t.co", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "cutt.ly", "rebrand.ly", "shorte.st",
}

# Words frequently found in phishing URLs, imitating trustworthy brands
# or trying to create urgency ("verify your account now").
SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "banking",
    "confirm", "signin", "webscr", "ebayisapi", "password", "urgent",
    "suspend", "limited", "click", "wallet", "recover", "unlock",
]

IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d?\d)$"
)

# Well-known brand "core names" used for typosquatting detection, e.g.
# catching "paypa1.com", "arnazon.com", "goggle-mail.com". Distance is
# computed against the registrable domain label (the part right before
# the TLD), not the full hostname.
TOP_BRANDS = [
    "google", "paypal", "apple", "amazon", "microsoft", "netflix",
    "facebook", "instagram", "bankofamerica", "chase", "wellsfargo",
    "linkedin", "twitter", "dropbox", "adobe", "spotify", "github",
    "wordpress", "ebay", "yahoo", "outlook", "icloud", "whatsapp",
]


def _levenshtein(a: str, b: str) -> int:
    """Classic edit-distance, pure python (no extra dependency)."""
    if a == b:
        return 0
    if len(a) == 0:
        return len(b)
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr[j] = min(
                prev[j] + 1,       # deletion
                curr[j - 1] + 1,   # insertion
                prev[j - 1] + cost,  # substitution
            )
        prev = curr
    return prev[-1]


def _registrable_label(hostname: str) -> str:
    """Best-effort extraction of the main domain label, e.g.
    'accounts.paypa1-secure.com' -> 'paypa1-secure'."""
    parts = hostname.split(".")
    if len(parts) >= 2:
        return parts[-2]
    return hostname


def _closest_brand(hostname: str):
    """Return (brand, distance) for the closest known brand name to this
    hostname's main label. Distance 0 means it's an exact match (real
    or same-named domain); small positive distances (1-2) on a
    non-matching TLD/domain are a strong typosquatting signal."""
    label = _registrable_label(hostname)
    best_brand, best_dist = None, 99
    for brand in TOP_BRANDS:
        d = _levenshtein(label, brand)
        if d < best_dist:
            best_brand, best_dist = brand, d
    return best_brand, best_dist


def _shannon_entropy(s: str) -> float:
    """Higher entropy => more 'random looking' string, common in
    algorithmically generated phishing domains."""
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def extract_features(url: str) -> dict:
    """Return an ordered dict of numeric features for a single URL."""
    url = url.strip()
    if not re.match(r"^[a-zA-Z]+://", url):
        # Assume http if no scheme given, so parsing still works
        url_for_parse = "http://" + url
    else:
        url_for_parse = url

    parsed = urlparse(url_for_parse)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    features = {}

    # --- Length based features ---
    features["url_length"] = len(url)
    features["hostname_length"] = len(hostname)
    features["path_length"] = len(path)

    # --- Character / symbol based features ---
    features["num_dots"] = url.count(".")
    features["num_hyphens"] = url.count("-")
    features["num_underscores"] = url.count("_")
    features["num_slashes"] = url.count("/")
    features["num_at_symbol"] = url.count("@")
    features["num_question_marks"] = url.count("?")
    features["num_equal_signs"] = url.count("=")
    features["num_digits"] = sum(c.isdigit() for c in url)
    features["digit_ratio"] = features["num_digits"] / max(len(url), 1)

    # --- Structural features ---
    features["has_ip_address"] = 1 if IP_PATTERN.match(hostname) else 0
    features["uses_https"] = 1 if parsed.scheme == "https" else 0
    features["num_subdomains"] = max(hostname.count(".") - 1, 0)
    features["has_port"] = 1 if parsed.port else 0
    features["double_slash_redirect"] = 1 if "//" in path else 0

    # --- Shortening services ---
    features["is_shortened"] = 1 if hostname in SHORTENING_SERVICES else 0

    # --- Suspicious keyword count ---
    lowered = url.lower()
    features["suspicious_word_count"] = sum(
        1 for w in SUSPICIOUS_WORDS if w in lowered
    )

    # --- Entropy ---
    features["hostname_entropy"] = round(_shannon_entropy(hostname), 3)

    # --- @ symbol trick: everything before @ is ignored by browsers,
    # attackers hide the real host after it ---
    features["at_symbol_trick"] = 1 if "@" in url else 0

    # --- Brand name lookalike heuristic: hostname contains a well
    # known brand but is NOT that brand's real domain ---
    KNOWN_BRANDS = ["paypal", "google", "apple", "amazon", "microsoft",
                    "netflix", "facebook", "instagram", "bankofamerica"]
    features["brand_in_subdomain_or_path"] = 0
    for brand in KNOWN_BRANDS:
        if brand in hostname and not hostname.endswith(f"{brand}.com"):
            features["brand_in_subdomain_or_path"] = 1
        elif brand in path.lower() or brand in query.lower():
            features["brand_in_subdomain_or_path"] = 1

    # --- Typosquatting: is the domain a near-miss spelling of a
    # well-known brand while NOT actually being that brand's domain? ---
    brand, dist = _closest_brand(hostname)
    is_real_brand_domain = hostname == f"{brand}.com" or hostname == f"www.{brand}.com"
    features["typosquat_brand"] = brand if (0 < dist <= 2 and not is_real_brand_domain) else ""
    features["typosquat_distance"] = dist if (0 < dist <= 2 and not is_real_brand_domain) else -1
    features["is_typosquat"] = 1 if features["typosquat_distance"] >= 0 else 0

    return features


FEATURE_NAMES = [
    k for k, v in extract_features("http://example.com/").items()
    if isinstance(v, (int, float))
]


if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "http://192.168.1.1/login/verify-account",
        "http://paypal-secure-login.verify-account.tk/update",
        "https://bit.ly/3xYzT",
        "http://paypa1.com/login",
    ]
    for u in test_urls:
        print(u, "->", extract_features(u))
