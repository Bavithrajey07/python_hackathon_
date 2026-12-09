import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlparse, unquote

# Small, transparent confusable map for common Latin look-alikes.
# This is intentionally not a complete Unicode security implementation.
CONFUSABLES = str.maketrans({
    "а": "a", "ɑ": "a", "α": "a",
    "Ь": "b", "В": "b", "в": "b",
    "с": "c", "ϲ": "c",
    "ԁ": "d", "ժ": "d",
    "е": "e", "ё": "e", "ε": "e",
    "һ": "h", "н": "h",
    "і": "i", "ї": "i", "ı": "i", "Ι": "i", "ι": "i",
    "ј": "j",
    "κ": "k", "к": "k",
    "м": "m", "Μ": "m",
    "ո": "n", "п": "n",
    "о": "o", "ο": "o", "օ": "o",
    "р": "p", "ρ": "p",
    "ѕ": "s", "Տ": "s",
    "т": "t", "τ": "t",
    "υ": "u",
    "х": "x", "χ": "x",
    "у": "y", "γ": "y",
})

URL_RE = re.compile(r"""(?ix)
    (?:https?://|hxxps?://|www\.)[^\s<>"']+
    |
    \b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"']*)?
""")

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", re.I)

def levenshtein(a, b):
    """Pure-Python edit distance; avoids extra dependencies."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(
                current[-1] + 1,
                previous[j] + 1,
                previous[j - 1] + (ca != cb)
            ))
        previous = current
    return previous[-1]

def extract_urls(text):
    urls = URL_RE.findall(str(text))
    cleaned = []
    for url in urls:
        url = url.rstrip(".,!?;:)]}")
        if url and url not in cleaned:
            cleaned.append(url)
    return cleaned

def normalize_obfuscated_url(url):
    """Decode common textual obfuscation without visiting the URL."""
    value = unquote(url.strip())
    value = re.sub(r"(?i)hxxps://", "https://", value)
    value = re.sub(r"(?i)hxxp://", "http://", value)
    value = re.sub(r"(?i)\[dot\]|\(dot\)|\{dot\}", ".", value)
    value = re.sub(r"(?i)\[\.\]|\(\.\)", ".", value)
    value = re.sub(r"(?i)\s+dot\s+", ".", value)
    value = value.replace("[://]", "://")
    value = value.replace("[:]//", "://")
    if value.lower().startswith("www."):
        value = "http://" + value
    elif not re.match(r"(?i)^https?://", value):
        value = "http://" + value
    return value

def get_domain(url):
    normalized = normalize_obfuscated_url(url)
    try:
        host = (urlparse(normalized).hostname or "").strip(".").lower()
        # IDNA conversion makes Unicode domains visible as punycode too.
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            ascii_host = host
        return host, ascii_host
    except ValueError:
        return "", ""

def skeleton(domain):
    # NFKC + casefold + a small common-confusable translation.
    return unicodedata.normalize("NFKC", domain).casefold().translate(CONFUSABLES)

def extract_sender_domain(sender):
    match = EMAIL_RE.search(str(sender))
    if not match:
        return ""
    return match.group(0).rsplit("@", 1)[1].lower()

@dataclass
class RuleResult:
    rule_id: str
    rule_name: str
    fired: bool
    weight: int
    evidence: list
    explanation: str

class BaseRule:
    rule_id = "BASE"
    name = "Base rule"
    weight = 0
    enabled = True

    def evaluate(self, context):
        raise NotImplementedError

class UrgentPaymentRule(BaseRule):
    rule_id, name, weight = "R01", "Contextual urgent payment demand", 25
    pattern = re.compile(
        r"\b(payment|pay|invoice|wire transfer|bank transfer|funds|amount due)\b"
        r".{0,100}\b(urgent|immediately|today|now|overdue|suspend|suspension|"
        r"within\s+\d+\s+hours?|final notice)\b"
        r"|\b(urgent|immediately|today|now|overdue|final notice)\b"
        r".{0,100}\b(payment|pay|invoice|wire transfer|bank transfer|funds|amount due)\b",
        re.I | re.S
    )
    def evaluate(self, context):
        m = self.pattern.search(context["message"])
        return RuleResult(self.rule_id, self.name, bool(m), self.weight,
            [m.group(0).strip()[:180]] if m else [],
            "Payment language is paired with urgency, a deadline, or a threat." if m else "")

class MissingSenderRule(BaseRule):
    rule_id, name, weight = "R02", "Missing sender address", 10
    def evaluate(self, context):
        fired = not bool(context["sender_domain"])
        return RuleResult(self.rule_id, self.name, fired, self.weight,
            ["No valid sender email/domain was supplied."] if fired else [],
            "Sender identity is unavailable." if fired else "")

class ObfuscatedURLRule(BaseRule):
    rule_id, name, weight = "R03", "Obfuscated URL", 20
    def evaluate(self, context):
        evidence = []
        for raw, normalized, domain, ascii_domain in context["url_records"]:
            if raw != normalized or re.search(r"(?i)hxxp|\[\.\]|\[dot\]|\(dot\)|\s+dot\s+", raw):
                evidence.append(f"{raw} → {normalized}")
        return RuleResult(self.rule_id, self.name, bool(evidence), self.weight, evidence,
            "URL uses concealment such as hxxp or a textual dot substitution." if evidence else "")

class HomoglyphDomainRule(BaseRule):
    rule_id, name, weight = "R04", "Unicode homoglyph look-alike domain", 30
    def evaluate(self, context):
        evidence = []
        trusted = context["trusted_domains"]
        for raw, normalized, domain, ascii_domain in context["url_records"]:
            if not domain:
                continue
            for trusted_domain in trusted:
                if skeleton(domain) == skeleton(trusted_domain) and domain != trusted_domain:
                    evidence.append(f"URL domain '{domain}' resembles trusted '{trusted_domain}' after confusable normalization (IDNA: {ascii_domain})")
                    break
        return RuleResult(self.rule_id, self.name, bool(evidence), self.weight, evidence,
            "Domain contains Unicode characters that visually resemble a trusted domain." if evidence else "")

class EditDistanceDomainRule(BaseRule):
    rule_id, name, weight = "R05", "Edit-distance trusted-domain look-alike", 25
    def evaluate(self, context):
        evidence = []
        for raw, normalized, domain, ascii_domain in context["url_records"]:
            if not domain:
                continue
            # Compare registrable-looking host labels with trusted domains.
            for trusted_domain in context["trusted_domains"]:
                if domain == trusted_domain or domain.endswith("." + trusted_domain):
                    continue
                distance = levenshtein(domain, trusted_domain)
                if 1 <= distance <= 2 and abs(len(domain) - len(trusted_domain)) <= 2:
                    evidence.append(f"'{domain}' is {distance} edit(s) from trusted domain '{trusted_domain}'")
                    break
        return RuleResult(self.rule_id, self.name, bool(evidence), self.weight, evidence,
            "URL domain is a small edit-distance away from a configured trusted domain." if evidence else "")

class SenderURLMismatchRule(BaseRule):
    rule_id, name, weight = "R06", "Sender/URL domain mismatch", 15
    def evaluate(self, context):
        sender = context["sender_domain"]
        evidence = []
        if sender:
            for raw, normalized, domain, ascii_domain in context["url_records"]:
                if domain and domain != sender and not domain.endswith("." + sender):
                    evidence.append(f"Sender '{sender}' vs URL '{domain}' ({raw})")
        return RuleResult(self.rule_id, self.name, bool(evidence), self.weight, evidence,
            "One or more URL domains differ from the sender domain." if evidence else "")

class URLShortenerRule(BaseRule):
    rule_id, name, weight = "R07", "URL shortener", 10
    shorteners = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"}
    def evaluate(self, context):
        evidence = [f"Shortener domain: {domain}" for _, _, domain, _ in context["url_records"] if domain in self.shorteners]
        return RuleResult(self.rule_id, self.name, bool(evidence), self.weight, evidence,
            "A URL shortener hides the final destination." if evidence else "")

DEFAULT_RULES = [
    UrgentPaymentRule(), MissingSenderRule(), ObfuscatedURLRule(),
    HomoglyphDomainRule(), EditDistanceDomainRule(), SenderURLMismatchRule(),
    URLShortenerRule()
]

def run_rules(message, sender="", trusted_domains=None, rules=None):
    trusted_domains = [d.lower().strip() for d in (trusted_domains or []) if d.strip()]
    raw_urls = extract_urls(message)
    url_records = []
    for raw in raw_urls:
        normalized = normalize_obfuscated_url(raw)
        domain, ascii_domain = get_domain(raw)
        url_records.append((raw, normalized, domain, ascii_domain))

    context = {
        "message": str(message),
        "sender": str(sender),
        "sender_domain": extract_sender_domain(sender),
        "trusted_domains": trusted_domains,
        "url_records": url_records,
    }
    results = []
    for rule in (rules or DEFAULT_RULES):
        if rule.enabled:
            results.append(rule.evaluate(context))

    fired = [r for r in results if r.fired]
    score = min(100, sum(r.weight for r in fired))
    level = "High" if score >= 60 else "Medium" if score >= 30 else "Low"
    return {
        "message": str(message),
        "sender": str(sender) or "Not provided",
        "sender_domain": context["sender_domain"] or "Not available",
        "urls": [x[0] for x in url_records],
        "url_details": [
            {"original": x[0], "normalized": x[1], "domain": x[2], "idna_domain": x[3]}
            for x in url_records
        ],
        "score": score,
        "risk": level,
        "rules": results,
        "fired_rules": fired,
        "explanation": " + ".join(f"{r.rule_id}:{r.weight}" for r in fired) or "No enabled rules fired",
    }
