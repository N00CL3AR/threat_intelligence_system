import re
import hashlib
from bs4 import BeautifulSoup


CYBER_KEYWORDS = {
    "phishing": [
        "phishing", "credential theft", "fake login", "spoofed",
        "фишинг", "кража учетных данных", "поддельная страница"
    ],
    "malware": [
        "malware", "trojan", "ransomware", "backdoor", "spyware",
        "вредонос", "троян", "шифровальщик", "бэкдор"
    ],
    "vulnerability": [
        "vulnerability", "cve", "exploit", "zero-day", "rce",
        "уязвимость", "эксплойт", "нулевого дня"
    ],
    "ddos": [
        "ddos", "denial of service", "botnet",
        "отказ в обслуживании", "ботнет"
    ],
    "data_leak": [
        "data leak", "breach", "leaked database", "exposed data",
        "утечка", "слив базы", "скомпрометированы данные"
    ],
    "account_compromise": [
        "account compromise", "stolen passwords", "credentials",
        "скомпрометирована учетная запись", "украдены пароли"
    ],
    "apt": [
        "apt", "nation-state", "advanced persistent threat",
        "группировка", "целевая атака"
    ]
}


IOC_REGEX = {
    "ipv4": r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
    "url": r"https?://[^\s\"'<>]+",
    "email": r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b",
    "cve": r"CVE-\d{4}-\d{4,7}",
    "md5": r"\b[a-fA-F0-9]{32}\b",
    "sha1": r"\b[a-fA-F0-9]{40}\b",
    "sha256": r"\b[a-fA-F0-9]{64}\b"
}


DOMAIN_REGEX = r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b"


def clean_html(text):
    if not text:
        return ""

    soup = BeautifulSoup(text, "html.parser")
    return soup.get_text(separator=" ", strip=True)


def normalize_text(text):
    if not text:
        return ""

    text = clean_html(text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def calculate_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_relevant_to_cybersecurity(text):
    text_lower = text.lower()

    general_keywords = [
        "cyber", "security", "malware", "phishing", "ransomware",
        "vulnerability", "exploit", "cve", "breach", "attack",
        "threat", "hacker", "botnet", "credential", "incident",
        "кибер", "безопасность", "уязвимость", "атака", "угроза",
        "вредонос", "фишинг", "утечка", "инцидент"
    ]

    return any(keyword in text_lower for keyword in general_keywords)


def extract_indicators(text):
    indicators = []

    for indicator_type, pattern in IOC_REGEX.items():
        matches = re.findall(pattern, text, flags=re.IGNORECASE)

        for match in matches:
            indicators.append({
                "type": indicator_type,
                "value": match,
                "confidence": 0.9
            })

    domains = re.findall(DOMAIN_REGEX, text)

    excluded_domains = {
        "www.w3.org",
        "example.com"
    }

    for domain in domains:
        domain = domain.lower().strip(".,;:)")
        if domain not in excluded_domains:
            indicators.append({
                "type": "domain",
                "value": domain,
                "confidence": 0.75
            })

    unique = {}
    for ioc in indicators:
        key = (ioc["type"], ioc["value"])
        unique[key] = ioc

    return list(unique.values())


def classify_threat(text):
    text_lower = text.lower()
    scores = {}

    for threat_type, keywords in CYBER_KEYWORDS.items():
        score = 0
        for keyword in keywords:
            if keyword.lower() in text_lower:
                score += 1

        if score > 0:
            scores[threat_type] = score

    if not scores:
        return "unknown", 0

    best_type = max(scores, key=scores.get)
    return best_type, scores[best_type]


def get_threat_description(threat_type):
    descriptions = {
        "phishing": "Обнаружены признаки фишинговой активности или кражи учетных данных.",
        "malware": "Обнаружены признаки распространения или использования вредоносного программного обеспечения.",
        "vulnerability": "Обнаружена информация об уязвимости, эксплуатации или CVE.",
        "ddos": "Обнаружены признаки DDoS-атаки или активности ботнета.",
        "data_leak": "Обнаружены признаки утечки или компрометации данных.",
        "account_compromise": "Обнаружены признаки компрометации учетных записей.",
        "apt": "Обнаружены признаки целевой атаки или активности APT-группировки.",
        "unknown": "Тип угрозы не определен, требуется ручной анализ."
    }

    return descriptions.get(threat_type, descriptions["unknown"])