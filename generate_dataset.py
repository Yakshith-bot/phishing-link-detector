"""
generate_dataset.py
--------------------
Builds a labeled dataset of legitimate and phishing-style URLs so the
classifier has something to learn from. Since the deployment environment
has no access to a live phishing-feed / Kaggle dataset, this script
constructs a realistic synthetic dataset using:

  1. A curated list of real, well-known legitimate domains.
  2. Programmatically generated phishing-style URLs that follow the
     well-documented patterns from the literature review: IP-address
     hosts, brand lookalikes, excessive hyphens/subdomains, suspicious
     keywords, URL shorteners, the '@' trick, high-entropy domains,
     and typosquatted brand names.

The result is saved to dataset.csv and used by train_model.py.
"""

import random
import csv
import string
from features import extract_features, FEATURE_NAMES

random.seed(42)

LEGIT_DOMAINS = [
    "google.com", "wikipedia.org", "github.com", "stackoverflow.com",
    "microsoft.com", "apple.com", "amazon.com", "netflix.com",
    "nytimes.com", "bbc.com", "reddit.com", "linkedin.com",
    "python.org", "mozilla.org", "cloudflare.com", "espn.com",
    "nih.gov", "who.int", "harvard.edu", "mit.edu", "un.org",
    "adobe.com", "spotify.com", "dropbox.com", "salesforce.com",
    "wordpress.org", "zoom.us", "slack.com", "paypal.com",
    "bankofamerica.com", "chase.com", "wellsfargo.com", "irs.gov",
    "nasa.gov", "twitter.com", "instagram.com", "facebook.com",
]

LEGIT_PATHS = [
    "", "/", "/about", "/contact", "/products", "/blog/2024/report",
    "/login", "/account/settings", "/help/faq", "/news/latest",
    "/search?q=weather", "/docs/api/reference", "/support",
    "/en/index.html", "/careers", "/pricing",
]

BRANDS = ["paypal", "google", "apple", "amazon", "microsoft", "netflix",
          "facebook", "instagram", "bankofamerica", "chase"]

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "banking",
    "confirm", "signin", "password", "urgent", "suspend", "limited",
    "wallet", "recover", "unlock",
]

FAKE_TLDS = [".tk", ".ml", ".ga", ".cf", ".xyz", ".top", ".click", ".gq"]
SHORTENERS = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "cutt.ly", "is.gd"]


def random_ip():
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def random_token(n=8):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def make_legit_url():
    domain = random.choice(LEGIT_DOMAINS)
    path = random.choice(LEGIT_PATHS)
    scheme = "https"
    sub = random.choice(["", "www.", "www.", "www."])  # www is common
    return f"{scheme}://{sub}{domain}{path}"


def typosquat_domain(brand):
    """Introduce a single character-level typo into a brand name -
    substitution, deletion, or a lookalike digit swap (e.g. 'o'->'0')."""
    swaps = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4"}
    idx = random.randint(0, len(brand) - 1)
    kind = random.choice(["swap_lookalike", "delete", "double"])
    if kind == "swap_lookalike" and brand[idx] in swaps:
        return brand[:idx] + swaps[brand[idx]] + brand[idx + 1:]
    if kind == "delete":
        return brand[:idx] + brand[idx + 1:]
    return brand[:idx] + brand[idx] + brand[idx:]  # double a letter


def make_phishing_url():
    """Generate a phishing-style URL using one of several common attack
    patterns documented in the literature."""
    pattern = random.choice([
        "ip_host", "brand_lookalike", "shortener", "at_trick",
        "many_hyphens_subdomains", "fake_tld_random", "suspicious_path",
        "typosquat",
    ])

    if pattern == "typosquat":
        brand = random.choice(BRANDS)
        fake = typosquat_domain(brand)
        tld = random.choice([".com", ".net"] + FAKE_TLDS)
        return f"http://{fake}{tld}/{random.choice(['login', 'account', 'signin'])}"

    if pattern == "ip_host":
        path = random.choice(["/login", "/verify-account", "/secure/update",
                               "/signin.php", "/bank/confirm"])
        return f"http://{random_ip()}{path}"

    if pattern == "brand_lookalike":
        brand = random.choice(BRANDS)
        filler = random.choice(["secure", "verify", "login", "account", "update"])
        tld = random.choice(FAKE_TLDS + [".com"])
        return f"http://{brand}-{filler}-{random_token(4)}.{random_token(6)}{tld}/login"

    if pattern == "shortener":
        return f"http://{random.choice(SHORTENERS)}/{random_token(7)}"

    if pattern == "at_trick":
        brand = random.choice(BRANDS)
        return f"http://{brand}.com@{random_token(6)}.{random.choice(FAKE_TLDS)[1:]}/login"

    if pattern == "many_hyphens_subdomains":
        parts = [random_token(5) for _ in range(random.randint(3, 5))]
        tld = random.choice(FAKE_TLDS + [".com"])
        return f"http://{'-'.join(parts)}.{random_token(4)}{tld}/{random.choice(SUSPICIOUS_WORDS)}"

    if pattern == "fake_tld_random":
        tld = random.choice(FAKE_TLDS)
        return f"http://{random_token(10)}{tld}/{random.choice(SUSPICIOUS_WORDS)}-{random_token(4)}"

    # suspicious_path
    domain = f"{random_token(6)}{random.choice(FAKE_TLDS)}"
    words = "-".join(random.sample(SUSPICIOUS_WORDS, 2))
    return f"http://{domain}/{words}.php?id={random.randint(1000,9999)}"


def build_dataset(n_legit=400, n_phish=400):
    rows = []
    for _ in range(n_legit):
        url = make_legit_url()
        feats = extract_features(url)
        feats["url"] = url
        feats["label"] = 0  # legitimate
        rows.append(feats)

    for _ in range(n_phish):
        url = make_phishing_url()
        feats = extract_features(url)
        feats["url"] = url
        feats["label"] = 1  # phishing
        rows.append(feats)

    random.shuffle(rows)
    return rows


if __name__ == "__main__":
    rows = build_dataset()
    fieldnames = ["url"] + FEATURE_NAMES + ["typosquat_brand", "label"]
    with open("dataset.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to dataset.csv")
