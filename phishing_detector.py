import re
import pandas as pd
from urllib.parse import urlparse

EMAIL_PATTERN = r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
URL_PATTERN = r"https?://[^\s<>\"']+|www\.[^\s<>\"']+"

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"}

# A phrase is considered a payment demand only when the message also contains
# payment/action language. A harmless mention in a newsletter is not enough.
PAYMENT_TERMS = r"\b(payment|pay|invoice|wire transfer|bank transfer|funds|billing|fee|amount due)\b"
ACTION_TERMS = r"\b(immediately|urgent|urgently|now|today|within\s+\d+\s+hours?|overdue|past due|avoid.{0,35}(suspension|closure|blocking|termination)|suspend.{0,25}account|final notice)\b"
ACCOUNT_VERIFY_TERMS = r"\b(verify|verification|confirm|update|validate)\b"
ACCOUNT_TERMS = r"\b(account|password|login|bank|payment|billing|identity)\b"
THREAT_TERMS = r"\b(suspend|suspension|locked|blocked|terminated|closed|restricted)\b"

def extract_emails(text):
    return list(dict.fromkeys(re.findall(EMAIL_PATTERN, str(text), re.I)))

def extract_urls(text):
    found = re.findall(URL_PATTERN, str(text), re.I)
    return list(dict.fromkeys(u.rstrip(".,!?;:)]}") for u in found))

def get_domain(address):
    if "@" not in str(address):
        return None
    return str(address).rsplit("@", 1)[1].strip().lower()

def get_url_domain(url):
    candidate = url if url.lower().startswith(("http://", "https://")) else "https://" + url
    try:
        return (urlparse(candidate).hostname or "").lower()
    except ValueError:
        return ""

def is_subdomain_or_same(url_domain, sender_domain):
    return (
        url_domain == sender_domain
        or url_domain.endswith("." + sender_domain)
    )

def context_aware_payment_check(message):
    """Return a human-readable reason only for a contextual demand."""
    text = str(message)
    payment = re.search(PAYMENT_TERMS, text, re.I)
    action = re.search(ACTION_TERMS, text, re.I)
    verify_account = (
        re.search(ACCOUNT_VERIFY_TERMS, text, re.I)
        and re.search(ACCOUNT_TERMS, text, re.I)
        and re.search(THREAT_TERMS, text, re.I)
    )

    # Newsletter/educational language is not automatically suspicious.
    # It is only treated as a benign-context hint when no demand/threat exists.
    benign_context = re.search(
        r"\b(newsletter|weekly update|security tips|security newsletter|"
        r"awareness|learn more|read our guide|subscribe|monthly bulletin)\b",
        text, re.I
    )

    if payment and action:
        return "Contextual payment demand: payment-related wording combined with urgency, deadline, or threat"
    if verify_account and (action or re.search(THREAT_TERMS, text, re.I)):
        return "Account-verification request combined with urgency or an account threat"
    if benign_context and not (payment and action) and not verify_account:
        return None
    return None

def detect_phishing(message, sender=""):
    message = str(message)
    sender = "" if sender is None else str(sender).strip()
    score, reasons = 0, []
    emails = extract_emails(message)
    urls = extract_urls(message)

    def add(rule, indicator, risk, points):
        nonlocal score
        reasons.append({
            "rule": rule,
            "indicator": indicator,
            "risk": risk,
            "points": points
        })
        score += points

    if not sender:
        add("R01 - Missing sender", "No sender address was supplied", "Medium", 15)

    payment_reason = context_aware_payment_check(message)
    if payment_reason:
        add("R02 - Context-aware payment/account demand", payment_reason, "High", 30)

    # Compare the sender domain separately with EVERY extracted URL domain.
    sender_domain = get_domain(sender)
    if sender_domain:
        for url in urls:
            url_domain = get_url_domain(url)
            if url_domain and not is_subdomain_or_same(url_domain, sender_domain):
                add(
                    "R03 - Sender/URL domain mismatch",
                    f"Sender domain '{sender_domain}' does not match URL domain '{url_domain}' ({url})",
                    "Medium",
                    20
                )

    for url in urls:
        domain = get_url_domain(url)
        if domain in SHORTENERS:
            add("R04 - URL shortener", f"Shortened URL detected: {url}", "Medium", 15)
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", domain):
            add("R05 - IP-based URL", f"URL uses an IP address instead of a domain: {url}", "High", 25)
        if "xn--" in domain:
            add("R06 - Punycode domain", f"Internationalized/punycode domain detected: {domain}", "Medium", 15)

    if len(urls) > 3:
        add("R07 - Multiple URLs", f"More than three URLs detected ({len(urls)} links)", "Low", 10)

    score = min(score, 100)
    level = "High" if score >= 60 else "Medium" if score >= 25 else "Low"
    if not reasons:
        reasons.append({
            "rule": "No rule fired",
            "indicator": "No configured suspicious indicators detected",
            "risk": "Informational",
            "points": 0
        })

    return {
        "message": message,
        "sender": sender or "Not provided",
        "sender_domain": sender_domain or "Not available",
        "extracted_emails": ", ".join(emails) or "None",
        "extracted_urls": ", ".join(urls) or "None",
        "url_count": len(urls),
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
    }

def read_messages(file):
    filename = file.name.lower()
    if filename.endswith(".csv"):
        df = pd.read_csv(file).fillna("")
        message_col = next(
            (c for c in df.columns if c.strip().lower() in {"message", "text", "body", "content"}),
            None
        )
        if message_col is None:
            raise ValueError("CSV needs a message, text, body, or content column.")
        sender_col = next(
            (c for c in df.columns if c.strip().lower() in {"sender", "from", "email"}),
            None
        )
        return [
            {
                "message": str(row[message_col]),
                "sender": str(row[sender_col]).strip() if sender_col else ""
            }
            for _, row in df.iterrows()
        ]

    if filename.endswith(".txt"):
        content = file.getvalue().decode("utf-8-sig", errors="replace")
        blocks = [b.strip() for b in re.split(r"\n\s*\n", content) if b.strip()]
        records = []
        for block in blocks:
            match = re.search(r"^From:\s*(.*)$", block, re.I | re.M)
            sender = match.group(1).strip() if match else ""
            records.append({"message": block, "sender": sender})
        return records

    raise ValueError("Please upload a TXT or CSV file.")
