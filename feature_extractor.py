import re
import numpy as np
from scipy.sparse import hstack, csr_matrix
from preprocessor import clean_text


SUSPICIOUS_TLDS = [".ru", ".cn", ".tk", ".xyz", ".top", ".click", ".zip"]
URGENCY_PHRASES = [
    "urgent", "immediately", "final warning", "action required",
    "within 24 hours", "today", "limited time", "critical"
]
PHISHING_PHRASES = [
    "verify your account", "verify your password", "confirm your identity",
    "account locked", "suspended", "login now", "click here",
    "enter your password", "credentials", "validate your login"
]
MONEY_PHRASES = [
    "prize", "reward", "refund", "cash", "lottery", "gift card",
    "payment", "bank details", "credit card"
]
GENERIC_GREETINGS = [
    "dear user", "dear customer", "dear client", "hello user"
]


def extract_urls(text):
    return re.findall(r"https?://\S+|www\.\S+", text.lower())


def extract_numeric_features(text):
    lower = text.lower()
    urls = extract_urls(text)

    url_count = len(urls)
    has_ip_url = int(any(re.search(r"https?://\d{1,3}(\.\d{1,3}){3}", u) for u in urls))
    has_http_only_url = int(any(u.startswith("http://") for u in urls))
    has_suspicious_tld = int(any(tld in u for u in urls for tld in SUSPICIOUS_TLDS))

    urgency_count = sum(lower.count(p) for p in URGENCY_PHRASES)
    phishing_count = sum(lower.count(p) for p in PHISHING_PHRASES)
    money_count = sum(lower.count(p) for p in MONEY_PHRASES)
    has_generic_greeting = int(any(g in lower for g in GENERIC_GREETINGS))

    exclamation_marks = text.count("!")
    question_marks = text.count("?")
    digit_count = sum(ch.isdigit() for ch in text)
    text_length = max(len(text), 1)
    word_count = len(text.split())

    caps_count = sum(ch.isupper() for ch in text)
    caps_ratio = caps_count / text_length

    return np.array([
        url_count,
        has_ip_url,
        has_http_only_url,
        has_suspicious_tld,
        urgency_count,
        phishing_count,
        money_count,
        has_generic_greeting,
        exclamation_marks,
        question_marks,
        digit_count,
        text_length,
        word_count,
        caps_ratio,
    ], dtype=float)


def build_feature_matrix(texts, vectorizer, fit=False):
    cleaned = [clean_text(t) for t in texts]
    if fit:
        text_features = vectorizer.fit_transform(cleaned)
    else:
        text_features = vectorizer.transform(cleaned)

    numeric_features = np.vstack([extract_numeric_features(t) for t in texts])
    return hstack([text_features, csr_matrix(numeric_features)])
