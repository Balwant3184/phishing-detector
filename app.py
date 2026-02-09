from flask import Flask, render_template, request, jsonify
from analyzer.ssl_check import check_ssl_certificate
from analyzer.domain_info import get_domain_age
from analyzer.url_features import check_phishing_keywords
from analyzer.risk_score import ml_predict

import re
import requests
from urllib.parse import urlparse

app = Flask(__name__)

# TRUSTED DOMAIN WHITELIST
TRUSTED_DOMAINS = [
    "google.com",
    "www.google.com",
    "amazon.com",
    "amazon.in",
    "microsoft.com",
    "github.com",
    "facebook.com",
    "instagram.com",
    "youtube.com",
    "www.youtube.com"
]

# - HELPER FUNCTIONS --

def get_domain(url):
    return urlparse(url).netloc.lower()

def is_government_domain(domain):
    return domain.endswith(".gov.in")

def is_ip_address(url):
    return re.search(r"(?:\d{1,3}\.){3}\d{1,3}", url) is not None

def has_suspicious_structure(url):
    return (
        "@" in url or
        url.count("//") > 1 or
        len(url) > 75
    )

def count_subdomains(domain):
    return domain.count(".")

def brand_misuse(url):
    brands = [
        "paypal", "google", "facebook", "amazon",
        "instagram", "bank", "sbi", "icici", "hdfc"
    ]
    domain = get_domain(url)
    for brand in brands:
        if brand in url and brand not in domain:
            return True
    return False

# - REDIRECT DETECTION (SAFE) 

def check_redirects(url):
    try:
        response = requests.head(
            url,
            allow_redirects=True,
            timeout=5,
            headers={"User-Agent": "Mozilla/5.0"}
        )

        final_url = response.url
        redirect_count = len(response.history)

        original_domain = get_domain(url)
        final_domain = get_domain(final_url)

        suspicious = False
        reason = None

        if redirect_count > 0 and original_domain != final_domain:
            suspicious = True
            reason = "Redirects to a different domain"

        return {
            "final_url": final_url,
            "redirects": redirect_count,
            "suspicious": suspicious,
            "reason": reason
        }

    except Exception:
        return {
            "final_url": url,
            "redirects": 0,
            "suspicious": True,
            "reason": "Unable to safely verify redirects"
        }

#  ROUTES --

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan():
    url = request.json.get("url", "").strip()

    if not url:
        return jsonify({"status": "PHISHING", "reason": "Empty URL"})

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    domain = get_domain(url)

    # GOVERNMENT DOMAIN AUTO TRUST
    if is_government_domain(domain):
        return jsonify({
            "status": "SECURE",
            "reason": "Official Government of India website",
            "final_url": url
        })

    # WHITELIST CHECK
    if domain in TRUSTED_DOMAINS:
        return jsonify({
            "status": "SECURE",
            "reason": "Trusted popular website",
            "final_url": url
        })

    # BASIC ANALYSIS
    ssl_result = check_ssl_certificate(url)
    domain_age = get_domain_age(url)
    keyword_result = check_phishing_keywords(url)
    redirect_result = check_redirects(url)

    reasons = []
    force_phishing = False

    # RULE ENGINE
    if is_ip_address(url):
        force_phishing = True
        reasons.append("IP address used instead of domain")

    if has_suspicious_structure(url):
        force_phishing = True
        reasons.append("Suspicious URL structure")

    if domain_age is not None and domain_age < 30:
        force_phishing = True
        reasons.append("Very new domain")

    if count_subdomains(domain) >= 5:
        force_phishing = True
        reasons.append("Too many subdomains")

    if brand_misuse(url):
        force_phishing = True
        reasons.append("Possible brand name misuse")

    if keyword_result["count"] >= 2:
        force_phishing = True
        reasons.append("Phishing-related keywords detected")

    # REDIRECT CHECK
    if redirect_result["suspicious"]:
        force_phishing = True
        reasons.append(redirect_result["reason"])

    # ML MODEL
    features = [
        int(ssl_result["https"]),
        int(ssl_result["ssl_valid"]),
        domain_age or 0,
        keyword_result["count"]
    ]

    ml_result = ml_predict(features)

    # FINAL DECISION
    if force_phishing:
        status = "PHISHING"
    else:
        status = "SECURE" if ml_result["prediction"] == 0 else "PHISHING"

    if status == "SECURE" and not reasons:
        reasons.append("No suspicious behavior detected")

    return jsonify({
        "status": status,
        "reasons": reasons,
        "redirects": redirect_result["redirects"],
        "final_url": redirect_result["final_url"],
        "ml_confidence": ml_result["confidence"]
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000, debug=True)
