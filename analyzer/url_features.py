import re

PHISHING_KEYWORDS = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "bank",
    "free",
    "gift",
    "confirm",
    "password",
    "signin",
    "urgent"
]


def check_phishing_keywords(url):
    found_keywords = []

    lower_url = url.lower()

    for keyword in PHISHING_KEYWORDS:
        if re.search(rf"\b{keyword}\b", lower_url):
            found_keywords.append(keyword)

    return {
        "found_keywords": found_keywords,
        "count": len(found_keywords)
    }
