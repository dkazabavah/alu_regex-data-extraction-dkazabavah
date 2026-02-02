import re
import json
import sys

# Limits to protect against very large or malicious input
MAX_TEXT = 200000
MAX_PER_TYPE = 50

# Email pattern: matches common real-world emails like name@example.com
EMAIL_RE = re.compile(r'\b[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}\b')

# URL pattern: matches only http/https URLs to avoid unsafe schemes
URL_RE = re.compile(r'\bhttps?://[^\s<>"\']+\b', re.IGNORECASE)

# Phone numbers: exactly the formats given in the assignment examples
# (123) 456-7890 OR 123-456-7890 OR 123.456.7890
PHONE_RE = re.compile(r'(?:\(\d{3}\)\s*\d{3}-\d{4}|\d{3}[-.]\d{3}[-.]\d{4})')

# Time formats: supports both 24-hour and 12-hour formats
TIME_RE = re.compile(
    r'\b(?:[01]?\d|2[0-3]):[0-5]\d\b|'
    r'\b(?:0?[1-9]|1[0-2]):[0-5]\d\s?(?:AM|PM|am|pm)\b'
)

# Currency amounts in RWF format, e.g. RWF 1,200,000 or RWF 15000
RWF_RE = re.compile(r'\bRWF\s*(?:\d{1,3}(?:,\d{3})+|\d+)\b', re.IGNORECASE)

# Credit card numbers: 13–19 digits, allowing spaces or dashes
CARD_RE = re.compile(r'\b(?:\d[ -]*?){13,19}\b')


def read_text():
    # Reads input from file or stdin and limits size for safety
    if len(sys.argv) > 1:
        with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    else:
        text = sys.stdin.read()
    return text[:MAX_TEXT]


def unique_list(items):
    # Removes duplicate matches while keeping order
    seen = set()
    out = []
    for x in items:
        if x not in seen:
            out.append(x)
            seen.add(x)
    return out


def limit(items):
    # Limits number of extracted results per data type
    return items[:MAX_PER_TYPE]


def is_safe_url(url):
    # Rejects unsafe or injection-like URL schemes
    u = url.strip().lower()
    if u.startswith(("javascript:", "data:", "file:", "vbscript:")):
        return False
    if "%0a" in u or "%0d" in u:
        return False
    return True


def redact_email(e):
    # Masks email to avoid exposing full sensitive data
    local, domain = e.split("@", 1)
    masked = local[0] + "*" * (len(local) - 2) + local[-1]
    return masked + "@" + domain


def redact_phone(p):
    # Masks phone number except last two digits
    digits = re.sub(r"\D", "", p)
    return "***-***-**" + digits[-2:]


def redact_card(c):
    # Masks credit card number except last four digits
    digits = re.sub(r"\D", "", c)
    return "**** **** **** " + digits[-4:]


def luhn_check(digits):
    # Validates credit card numbers using the Luhn algorithm
    total = 0
    parity = len(digits) % 2
    for i, ch in enumerate(digits):
        n = int(ch)
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


text = read_text()

emails = limit(unique_list(EMAIL_RE.findall(text)))
urls = limit(unique_list([u for u in URL_RE.findall(text) if is_safe_url(u)]))
phones = limit(unique_list(PHONE_RE.findall(text)))
times = limit(unique_list(TIME_RE.findall(text)))
rwf_amounts = limit(unique_list(RWF_RE.findall(text)))

cards_found = unique_list(CARD_RE.findall(text))
valid_cards = []
invalid_cards = []

for c in cards_found:
    digits = re.sub(r"\D", "", c)
    if luhn_check(digits):
        valid_cards.append(c)
    else:
        invalid_cards.append(c)

result = {
    "emails": {
        "count": len(emails),
        "redacted": [redact_email(e) for e in emails]
    },
    "urls": {
        "count": len(urls),
        "items": urls
    },
    "phone_numbers": {
        "count": len(phones),
        "redacted": [redact_phone(p) for p in phones]
    },
    "credit_cards": {
        "valid_count": len(valid_cards),
        "invalid_count": len(invalid_cards),
        "valid_redacted": [redact_card(c) for c in valid_cards],
        "invalid_redacted": [redact_card(c) for c in invalid_cards]
    },
    "times": {
        "count": len(times),
        "items": times
    },
    "currency_amounts_rwf": {
        "count": len(rwf_amounts),
        "items": rwf_amounts
    }
}

with open("sample_output.json", "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps(result, indent=2, ensure_ascii=False))

