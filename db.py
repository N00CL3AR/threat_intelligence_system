import sqlite3
import os
from datetime import datetime

DB_PATH = "data/osint_threats.db"


def get_connection():
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS sources (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        url TEXT NOT NULL UNIQUE,
        type TEXT NOT NULL,
        reliability_score REAL DEFAULT 0.5,
        last_checked TEXT,
        is_active INTEGER DEFAULT 1
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_id INTEGER,
        title TEXT,
        url TEXT UNIQUE,
        publication_date TEXT,
        load_date TEXT,
        raw_text TEXT,
        clean_text TEXT,
        language TEXT DEFAULT 'unknown',
        content_hash TEXT UNIQUE,
        is_relevant INTEGER DEFAULT 0,
        FOREIGN KEY(source_id) REFERENCES sources(id)
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS indicators (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        document_id INTEGER,
        indicator_type TEXT,
        value TEXT,
        first_seen TEXT,
        confidence REAL DEFAULT 0.8,
        FOREIGN KEY(document_id) REFERENCES documents(id)
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS threats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        document_id INTEGER,
        threat_type TEXT,
        description TEXT,
        risk_score INTEGER,
        risk_level TEXT,
        classification_method TEXT DEFAULT 'rules',
        ml_confidence REAL DEFAULT 0.0,
        created_at TEXT,
        FOREIGN KEY(document_id) REFERENCES documents(id)
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action TEXT,
        timestamp TEXT,
        details TEXT
    )
    """)

    conn.commit()
    conn.close()


def add_source(name, url, source_type="rss", reliability_score=0.5):
    conn = get_connection()
    cur = conn.cursor()

    try:
        cur.execute("""
        INSERT INTO sources (name, url, type, reliability_score)
        VALUES (?, ?, ?, ?)
        """, (name, url, source_type, reliability_score))
        conn.commit()
    except sqlite3.IntegrityError:
        pass

    conn.close()


def get_sources(active_only=True):
    conn = get_connection()
    cur = conn.cursor()

    if active_only:
        cur.execute("SELECT * FROM sources WHERE is_active = 1")
    else:
        cur.execute("SELECT * FROM sources")

    rows = cur.fetchall()
    conn.close()
    return rows


def update_source_last_checked(source_id):
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
    UPDATE sources
    SET last_checked = ?
    WHERE id = ?
    """, (datetime.utcnow().isoformat(), source_id))

    conn.commit()
    conn.close()


def add_document(
    source_id,
    title,
    url,
    publication_date,
    raw_text,
    clean_text,
    content_hash,
    language="unknown",
    is_relevant=0
):
    conn = get_connection()
    cur = conn.cursor()

    try:
        cur.execute("""
        INSERT INTO documents (
            source_id, title, url, publication_date, load_date,
            raw_text, clean_text, language, content_hash, is_relevant
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            source_id,
            title,
            url,
            publication_date,
            datetime.utcnow().isoformat(),
            raw_text,
            clean_text,
            language,
            content_hash,
            is_relevant
        ))

        document_id = cur.lastrowid
        conn.commit()
        conn.close()
        return document_id

    except sqlite3.IntegrityError:
        conn.close()
        return None


def add_indicator(document_id, indicator_type, value, confidence=0.8):
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
    INSERT INTO indicators (
        document_id, indicator_type, value, first_seen, confidence
    )
    VALUES (?, ?, ?, ?, ?)
    """, (
        document_id,
        indicator_type,
        value,
        datetime.utcnow().isoformat(),
        confidence
    ))

    conn.commit()
    conn.close()


def add_threat(
    document_id,
    threat_type,
    description,
    risk_score,
    risk_level,
    classification_method="rules",
    ml_confidence=0.0
):
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
    INSERT INTO threats (
        document_id,
        threat_type,
        description,
        risk_score,
        risk_level,
        classification_method,
        ml_confidence,
        created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        document_id,
        threat_type,
        description,
        risk_score,
        risk_level,
        classification_method,
        ml_confidence,
        datetime.utcnow().isoformat()
    ))

    conn.commit()
    conn.close()


def log_action(action, details=""):
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
    INSERT INTO audit_log (action, timestamp, details)
    VALUES (?, ?, ?)
    """, (
        action,
        datetime.utcnow().isoformat(),
        details
    ))

    conn.commit()
    conn.close()