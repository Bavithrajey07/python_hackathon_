import re
import pandas as pd
from urllib.parse import urlparse

EMAIL_PATTERN = r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
URL_PATTERN = r"https?://[^\s<>\"']+|www\.[^\s<>\"']+"

URGENT_PAYMENT_PATTERNS = [
    r"\bpay\s+(?:immediately|urgently|now|today)\b",
    r"\burgent\s+payment\s+(?:required|request|needed)\b",
    r"\bwire\s+transfer\s+(?:immediately|today|now)\b",
    r"\bpayment\s+overdue\b",
    r"\btransfer\s+funds\s+(?:immediately|today|now)\b",
    r"\bavoid\s+(?:your\s+)?account\s+suspension\s+by\s+paying\b",
]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"}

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

def detect_phishing(message, sender=""):
    message = str(message)
    sender = "" if sender is None else str(sender).strip()
    score, reasons = 0, []
    emails, urls = extract_emails(message), extract_urls(message)

    def add(indicator, risk, points):
        nonlocal score
        reasons.append({"indicator": indicator, "risk": risk, "points": points})
        score += points

    if not sender:
        add("No sender address was supplied", "Medium", 15)

    if any(re.search(pattern, message, re.I) for pattern in URGENT_PAYMENT_PATTERNS):
        add("Urgent or suspicious payment wording detected", "High", 30)

    sender_domain = get_domain(sender)
    if sender_domain and urls:
        mismatched = []
        for url in urls:
            domain = get_url_domain(url)
            if domain and domain != sender_domain and not domain.endswith("." + sender_domain):
                mismatched.append(domain)
        if mismatched:
            add(
                "Sender domain ({}) differs from linked domain(s) ({})".format(
                    sender_domain, ", ".join(dict.fromkeys(mismatched))
                ),
                "Medium", 20
            )

    for url in urls:
        domain = get_url_domain(url)
        if domain in SHORTENERS:
            add(f"URL shortener detected: {domain}", "Medium", 15)
        # Basic IPv4 literal check; this is an indicator, not proof of phishing.
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", domain):
            add(f"URL uses an IP address instead of a domain: {url}", "High", 25)
        if "xn--" in domain:
            add(f"Internationalized/punycode domain detected: {domain}", "Medium", 15)

    if len(urls) > 3:
        add(f"More than three URLs detected ({len(urls)} links)", "Low", 10)

    score = min(score, 100)
    level = "High" if score >= 60 else "Medium" if score >= 25 else "Low"
    if not reasons:
        reasons.append({"indicator": "No configured suspicious indicators detected", "risk": "Informational", "points": 0})

    return {
        "message": message,
        "sender": sender or "Not provided",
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
        message_col = next((c for c in df.columns if c.strip().lower() in {"message", "text", "body", "content"}), None)
        if message_col is None:
            raise ValueError("CSV needs a message, text, body, or content column.")
        sender_col = next((c for c in df.columns if c.strip().lower() in {"sender", "from", "email"}), None)
        return [
            {"message": str(row[message_col]), "sender": str(row[sender_col]) if sender_col else ""}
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
