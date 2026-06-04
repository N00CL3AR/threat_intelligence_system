def calculate_risk(
    source_reliability,
    indicators,
    threat_type,
    relevance=True,
    classification_score=0
):
    score = 0

    score += int(source_reliability * 20)

    ioc_count = len(indicators)

    if ioc_count == 0:
        score += 0
    elif ioc_count <= 2:
        score += 10
    elif ioc_count <= 5:
        score += 20
    else:
        score += 30

    has_cve = any(i["type"].lower() == "cve" for i in indicators)
    if has_cve:
        score += 15

    threat_weights = {
        "phishing": 12,
        "malware": 18,
        "vulnerability": 16,
        "ddos": 14,
        "data_leak": 20,
        "account_compromise": 18,
        "apt": 20,
        "unknown": 5
    }

    score += threat_weights.get(threat_type, 5)

    if relevance:
        score += 10

    score += min(classification_score, 5)

    return min(score, 100)


def get_risk_level(score):
    if score <= 30:
        return "Низкий"
    elif score <= 60:
        return "Средний"
    elif score <= 80:
        return "Высокий"
    else:
        return "Критический"