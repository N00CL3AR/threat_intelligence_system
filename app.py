import streamlit as st
import pandas as pd
import plotly.express as px

from db import (
    init_db,
    add_source,
    get_connection,
    log_action
)

from config import DEFAULT_SOURCES
from collector import collect_all_sources
from ml_model import train_model, predict_threat_ml, load_model

st.set_page_config(
    page_title="OSINT Threat Intelligence System",
    page_icon="🛡️",
    layout="wide"
)


def bootstrap_sources():
    for source in DEFAULT_SOURCES:
        add_source(
            name=source["name"],
            url=source["url"],
            source_type=source["type"],
            reliability_score=source["reliability_score"]
        )


def load_df(query):
    conn = get_connection()
    df = pd.read_sql_query(query, conn)
    conn.close()
    return df


def dashboard_page():
    st.title("Система интеллектуального анализа данных")

    col1, col2, col3, col4 = st.columns(4)

    docs_count = load_df("SELECT COUNT(*) as c FROM documents")["c"][0]
    threats_count = load_df("SELECT COUNT(*) as c FROM threats")["c"][0]
    indicators_count = load_df("SELECT COUNT(*) as c FROM indicators")["c"][0]
    sources_count = load_df("SELECT COUNT(*) as c FROM sources")["c"][0]

    col1.metric("Документы", docs_count)
    col2.metric("Угрозы", threats_count)
    col3.metric("IOC", indicators_count)
    col4.metric("Источники", sources_count)

    st.divider()

    threats_df = load_df("""
    SELECT 
        t.id,
        t.threat_type,
        t.risk_score,
        t.risk_level,
        t.created_at,
        d.title,
        d.url,
        s.name as source_name
    FROM threats t
    JOIN documents d ON t.document_id = d.id
    JOIN sources s ON d.source_id = s.id
    ORDER BY t.risk_score DESC, t.created_at DESC
    LIMIT 100
    """)

    if threats_df.empty:
        st.info("Данные пока отсутствуют. Выполните сбор данных из источников.")
        return

    col_left, col_right = st.columns(2)

    with col_left:
        st.subheader("Распределение угроз по уровню риска")
        fig = px.histogram(
            threats_df,
            x="risk_level",
            color="risk_level",
            title="Уровни риска"
        )
        st.plotly_chart(fig, use_container_width=True)

    with col_right:
        st.subheader("Распределение угроз по типам")
        fig = px.histogram(
            threats_df,
            x="threat_type",
            color="threat_type",
            title="Типы угроз"
        )
        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Последние выявленные угрозы")

    st.dataframe(
        threats_df[
            [
                "risk_score",
                "risk_level",
                "threat_type",
                "title",
                "source_name",
                "created_at",
                "url"
            ]
        ],
        use_container_width=True
    )


def collection_page():
    st.title("Сбор данных из открытых источников")

    st.write(
        "На данной странице выполняется загрузка данных из подключенных RSS-источников."
    )

    if st.button("Запустить сбор данных"):
        with st.spinner("Выполняется сбор и анализ данных..."):
            added_count = collect_all_sources()

        st.success(f"Сбор завершен. Добавлено новых документов: {added_count}")
        log_action("manual_collect", f"Добавлено документов: {added_count}")

    st.subheader("Подключенные источники")

    sources_df = load_df("""
    SELECT 
        id,
        name,
        url,
        type,
        reliability_score,
        last_checked,
        is_active
    FROM sources
    ORDER BY name
    """)

    st.dataframe(sources_df, use_container_width=True)

    st.subheader("Добавить новый RSS-источник")

    with st.form("add_source_form"):
        name = st.text_input("Название источника")
        url = st.text_input("URL RSS-ленты")
        reliability_score = st.slider(
            "Оценка надежности источника",
            min_value=0.0,
            max_value=1.0,
            value=0.7,
            step=0.05
        )

        submitted = st.form_submit_button("Добавить источник")

        if submitted:
            if name and url:
                add_source(
                    name=name,
                    url=url,
                    source_type="rss",
                    reliability_score=reliability_score
                )
                st.success("Источник добавлен")
                log_action("add_source", f"{name}: {url}")
            else:
                st.error("Необходимо заполнить название и URL")


def threats_page():
    st.title("Выявленные угрозы")

    risk_filter = st.multiselect(
        "Фильтр по уровню риска",
        options=["Низкий", "Средний", "Высокий", "Критический"],
        default=["Средний", "Высокий", "Критический"]
    )

    threat_filter = st.multiselect(
        "Фильтр по типу угрозы",
        options=[
            "phishing",
            "malware",
            "vulnerability",
            "ddos",
            "data_leak",
            "account_compromise",
            "apt",
            "unknown"
        ],
        default=[
            "phishing",
            "malware",
            "vulnerability",
            "ddos",
            "data_leak",
            "account_compromise",
            "apt",
            "unknown"
        ]
    )

    query = """
    SELECT 
        t.id,
        t.document_id,
        t.threat_type,
        t.description,
        t.risk_score,
        t.risk_level,
        t.classification_method,
        t.ml_confidence,
        t.created_at,
        d.title,
        d.url,
        d.clean_text,
        s.name as source_name
    FROM threats t
    JOIN documents d ON t.document_id = d.id
    JOIN sources s ON d.source_id = s.id
    ORDER BY t.risk_score DESC, t.created_at DESC
    """

    df = load_df(query)

    if df.empty:
        st.info("Угрозы пока не обнаружены.")
        return

    df = df[
        df["risk_level"].isin(risk_filter) &
        df["threat_type"].isin(threat_filter)
    ]

    for _, row in df.iterrows():
        with st.expander(
            f"[{row['risk_level']}] {row['risk_score']} — {row['threat_type']} — {row['title']}"
        ):
            st.write(f"**Источник:** {row['source_name']}")
            st.write(f"**Описание:** {row['description']}")
            st.write(f"**Метод классификации:** {row['classification_method']}")
            st.write(f"**Уверенность ML-модели:** {round(float(row['ml_confidence']), 3)}")
            st.write(f"**Дата обнаружения:** {row['created_at']}")
            st.write(f"**Ссылка:** {row['url']}")

            st.write("**Фрагмент текста:**")
            st.write(row["clean_text"][:1500])

            indicators_df = load_df(f"""
            SELECT indicator_type, value, confidence
            FROM indicators
            WHERE document_id = {int(row['document_id'])}
            """)

            st.write("**Индикаторы компрометации:**")
            if indicators_df.empty:
                st.info("IOC не найдены.")
            else:
                st.dataframe(indicators_df, use_container_width=True)


def indicators_page():
    st.title("Индикаторы компрометации (IoC)")

    df = load_df("""
    SELECT 
        i.indicator_type,
        i.value,
        i.confidence,
        i.first_seen,
        d.title,
        d.url,
        t.risk_score,
        t.risk_level
    FROM indicators i
    JOIN documents d ON i.document_id = d.id
    LEFT JOIN threats t ON t.document_id = d.id
    ORDER BY i.first_seen DESC
    """)

    if df.empty:
        st.info("Индикаторы пока не найдены.")
        return

    indicator_types = sorted(df["indicator_type"].unique().tolist())

    selected_types = st.multiselect(
        "Типы IoC",
        options=indicator_types,
        default=indicator_types
    )

    search = st.text_input("Поиск по значению IoC")

    filtered = df[df["indicator_type"].isin(selected_types)]

    if search:
        filtered = filtered[
            filtered["value"].str.contains(search, case=False, na=False)
        ]

    st.dataframe(filtered, use_container_width=True)

    csv = filtered.to_csv(index=False).encode("utf-8")

    st.download_button(
        label="Скачать IOC в CSV",
        data=csv,
        file_name="indicators.csv",
        mime="text/csv"
    )


def documents_page():
    st.title("Загруженные документы")

    df = load_df("""
    SELECT 
        d.id,
        d.title,
        d.url,
        d.publication_date,
        d.load_date,
        d.is_relevant,
        s.name as source_name
    FROM documents d
    JOIN sources s ON d.source_id = s.id
    ORDER BY d.load_date DESC
    """)

    if df.empty:
        st.info("Документы пока не загружены.")
        return

    st.dataframe(df, use_container_width=True)


def audit_page():
    st.title("Журнал событий")

    df = load_df("""
    SELECT id, action, timestamp, details
    FROM audit_log
    ORDER BY timestamp DESC
    LIMIT 300
    """)

    st.dataframe(df, use_container_width=True)

def ml_page():
    st.title("Машинное обучение")

    st.write(
        """
        В данном разделе выполняется обучение ML-модели классификации угроз.

        Используется модель:

        - TF-IDF для преобразования текста в числовые признаки;
        - Linear SVC для классификации типа угрозы.
        """
    )

    st.subheader("Обучение модели")

    if st.button("Обучить модель заново"):
        with st.spinner("Выполняется обучение ML-модели..."):
            result = train_model(force=True)

        st.success(result["message"])

        st.write(f"**Путь к модели:** `{result.get('model_path')}`")
        st.write(f"**Количество обучающих примеров:** {result.get('training_rows')}")

        if result.get("accuracy") is not None:
            st.write(f"**Accuracy на тестовой выборке:** {round(result['accuracy'], 3)}")

        if result.get("report") is not None:
            st.subheader("Отчет классификации")

            report_df = pd.DataFrame(result["report"]).transpose()
            st.dataframe(report_df, use_container_width=True)

    st.divider()

    st.subheader("Информация о текущей модели")

    try:
        model_package = load_model()

        st.write(f"**Дата обучения:** {model_package.get('trained_at')}")
        st.write(f"**Количество обучающих примеров:** {model_package.get('training_rows')}")
        st.write(f"**Классы:** {', '.join(model_package.get('labels', []))}")

        if model_package.get("accuracy") is not None:
            st.write(f"**Accuracy:** {round(model_package.get('accuracy'), 3)}")

    except Exception as e:
        st.error(f"Не удалось загрузить модель: {e}")

    st.divider()

    st.subheader("Тестовая классификация текста")

    example_text = st.text_area(
        "Введите текст публикации",
        value=(
            "Critical vulnerability CVE-2024-12345 is actively exploited by attackers "
            "to gain remote code execution on vulnerable servers."
        ),
        height=180
    )

    if st.button("Классифицировать текст"):
        if example_text.strip():
            threat_type, confidence = predict_threat_ml(example_text)

            st.success("Классификация выполнена")
            st.write(f"**Тип угрозы:** `{threat_type}`")
            st.write(f"**Уверенность модели:** `{round(confidence, 3)}`")
        else:
            st.warning("Введите текст для классификации.")

def main():
    init_db()
    bootstrap_sources()

    st.sidebar.title("Навигация")

    page = st.sidebar.radio(
        "Раздел",
        [
            "Панель мониторинга",
            "Сбор данных",
            "Угрозы",
            "Индикаторы",
            "Документы",
            "ML-модель",
            "Журнал событий"
        ]
    )

    if page == "Панель мониторинга":
        dashboard_page()
    elif page == "Сбор данных":
        collection_page()
    elif page == "Угрозы":
        threats_page()
    elif page == "Индикаторы":
        indicators_page()
    elif page == "Документы":
        documents_page()
    elif page == "ML-модель":
        ml_page()
    elif page == "Журнал событий":
        audit_page()


if __name__ == "__main__":
    main()