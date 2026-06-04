import feedparser
from datetime import datetime

from db import (
    get_sources,
    update_source_last_checked,
    add_document,
    add_indicator,
    add_threat,
    log_action
)

from analyzer import (
    normalize_text,
    calculate_hash,
    is_relevant_to_cybersecurity,
    extract_indicators,
    get_threat_description
)

from ml_model import hybrid_classify
from risk import calculate_risk, get_risk_level


def collect_from_rss_source(source):
    feed = feedparser.parse(source["url"])
    added_count = 0

    for entry in feed.entries:
        title = entry.get("title", "Без заголовка")
        link = entry.get("link", "")

        published = entry.get("published", None)
        if not published:
            published = entry.get("updated", None)

        summary = entry.get("summary", "")
        content = ""

        if "content" in entry:
            try:
                content = entry.content[0].value
            except Exception:
                content = ""

        raw_text = f"{title}. {summary}. {content}"
        clean_text = normalize_text(raw_text)

        if not clean_text:
            continue

        content_hash = calculate_hash(clean_text)

        relevant = is_relevant_to_cybersecurity(clean_text)

        document_id = add_document(
            source_id=source["id"],
            title=title,
            url=link,
            publication_date=published,
            raw_text=raw_text,
            clean_text=clean_text,
            content_hash=content_hash,
            language="unknown",
            is_relevant=1 if relevant else 0
        )

        if document_id is None:
            continue

        indicators = extract_indicators(clean_text)

        for indicator in indicators:
            add_indicator(
                document_id=document_id,
                indicator_type=indicator["type"],
                value=indicator["value"],
                confidence=indicator["confidence"]
            )

        threat_type, classification_score, ml_confidence, classification_method = hybrid_classify(clean_text)
        description = get_threat_description(threat_type)

        risk_score = calculate_risk(
            source_reliability=source["reliability_score"],
            indicators=indicators,
            threat_type=threat_type,
            relevance=relevant,
            classification_score=classification_score
        )

        risk_level = get_risk_level(risk_score)

        add_threat(
            document_id=document_id,
            threat_type=threat_type,
            description=description,
            risk_score=risk_score,
            risk_level=risk_level,
            classification_method=classification_method,
            ml_confidence=ml_confidence
        )

        added_count += 1

    update_source_last_checked(source["id"])

    return added_count


def collect_all_sources():
    sources = get_sources(active_only=True)

    total_added = 0

    for source in sources:
        try:
            if source["type"] == "rss":
                added = collect_from_rss_source(source)
                total_added += added

                log_action(
                    action="collect_source",
                    details=f"Источник: {source['name']}, добавлено документов: {added}"
                )

        except Exception as e:
            log_action(
                action="collect_error",
                details=f"Источник: {source['name']}, ошибка: {str(e)}"
            )

    return total_added