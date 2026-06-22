"""
model.py - Train and save the Random Forest phishing detection model.
Run this file once to generate model.pkl before starting the app.
"""

import pandas as pd
import numpy as np
import pickle
import re
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Feature extraction helpers
# ---------------------------------------------------------------------------

def extract_features(url: str) -> list:
    """Extract numeric features from a URL string."""
    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    # 1. URL length
    url_length = len(url)

    # 2. Number of dots in hostname
    dot_count = hostname.count(".")

    # 3. Uses HTTPS
    https = 1 if url.startswith("https") else 0

    # 4. Number of special characters (-, _, @, ?, =, &)
    special_chars = sum(url.count(c) for c in ["-", "_", "@", "?", "=", "&", "%", "#"])

    # 5. Number of subdomains (parts of hostname minus TLD + domain)
    subdomains = max(0, len(hostname.split(".")) - 2)

    # 6. Presence of IP address instead of domain
    ip_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    has_ip = 1 if ip_pattern.match(hostname) else 0

    # 7. URL contains suspicious keywords
    suspicious_keywords = ["login", "secure", "account", "update", "verify",
                           "banking", "paypal", "signin", "confirm", "free",
                           "lucky", "prize", "click", "buy", "cheap"]
    has_suspicious = 1 if any(kw in url.lower() for kw in suspicious_keywords) else 0

    # 8. Path length
    path_length = len(parsed.path)

    # 9. Number of redirects (// in path)
    redirect_count = url.count("//") - 1  # subtract the protocol //

    # 10. Domain length
    domain_length = len(hostname)

    return [
        url_length, dot_count, https, special_chars, subdomains,
        has_ip, has_suspicious, path_length, redirect_count, domain_length
    ]


FEATURE_NAMES = [
    "url_length", "dot_count", "https", "special_chars", "subdomains",
    "has_ip", "has_suspicious", "path_length", "redirect_count", "domain_length"
]


# ---------------------------------------------------------------------------
# Dataset loading / synthetic generation
# ---------------------------------------------------------------------------

def load_dataset(csv_path: str = "phishing.csv"):
    """
    Try to load phishing.csv.  If not found, generate a synthetic dataset
    so the project works out-of-the-box without an external file.
    """
    try:
        df = pd.read_csv(csv_path)
        print(f"[model.py] Loaded dataset from {csv_path} ({len(df)} rows)")

        # Expect columns: 'url' and 'label' (0=safe, 1=malicious)
        if "url" not in df.columns or "label" not in df.columns:
            raise ValueError("CSV must have 'url' and 'label' columns.")

        features = df["url"].apply(extract_features).tolist()
        X = pd.DataFrame(features, columns=FEATURE_NAMES)
        y = df["label"]

    except (FileNotFoundError, ValueError) as e:
        print(f"[model.py] {e} — generating synthetic dataset instead.")
        X, y = _generate_synthetic_dataset()

    return X, y


def _generate_synthetic_dataset():
    """Generate a balanced synthetic dataset for demo purposes."""
    rng = np.random.default_rng(42)

    safe_urls = [
        "https://www.google.com", "https://www.amazon.com", "https://github.com",
        "https://www.wikipedia.org", "https://stackoverflow.com",
        "https://www.youtube.com", "https://www.microsoft.com",
        "https://www.apple.com", "https://www.linkedin.com",
        "https://www.reddit.com",
    ] * 60   # 600 safe

    malicious_urls = [
        "http://paypal-login-secure.xyz/verify?account=update",
        "http://192.168.1.1/free-prize-click-here",
        "http://secure-banking-update.tk/signin?redirect=confirm",
        "http://amazon-account-verify.ml/login?user=lucky",
        "http://microsoft-secure.gq/update-verify-account",
        "http://free-iphone-prize.cf/claim?token=abc",
        "http://paypal-confirm.pw/account/login",
        "http://banking-alert.ml/secure/verify",
        "http://apple-id-confirm.tk/signin/verify",
        "http://google-prize-winner.xyz/claim",
    ] * 60   # 600 malicious

    urls = safe_urls + malicious_urls
    labels = [0] * len(safe_urls) + [1] * len(malicious_urls)

    # Add some random noise
    features = [extract_features(u) for u in urls]
    X = pd.DataFrame(features, columns=FEATURE_NAMES)

    # Small amount of noise to avoid a trivially perfect model
    noise = rng.normal(0, 0.5, X.shape)
    X = X + noise
    X = X.clip(lower=0)

    y = pd.Series(labels)
    return X, y


# ---------------------------------------------------------------------------
# Train and save
# ---------------------------------------------------------------------------

def train_and_save(model_path: str = "model.pkl"):
    X, y = load_dataset()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"[model.py] Model accuracy: {acc * 100:.2f}%")
    print(classification_report(y_test, y_pred, target_names=["Safe", "Malicious"]))

    with open(model_path, "wb") as f:
        pickle.dump(clf, f)
    print(f"[model.py] Model saved to {model_path}")
    return clf


if __name__ == "__main__":
    train_and_save()
