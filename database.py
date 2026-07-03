import sqlite3
import json
import hashlib
import os
from datetime import datetime


DB_PATH = os.path.join(os.path.dirname(__file__), "phishing_results.db")


def get_connection():
    return sqlite3.connect(DB_PATH)


def init_db():
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email_hash TEXT NOT NULL,
                text_snippet TEXT,
                is_phishing INTEGER NOT NULL,
                confidence REAL NOT NULL,
                features_json TEXT,
                analyzed_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS phishing_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email_hash TEXT NOT NULL,
                text_snippet TEXT,
                confidence REAL NOT NULL,
                detected_at TEXT NOT NULL,
                key_indicators TEXT
            )
            """
        )
        conn.commit()


def hash_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def save_result(raw_text, is_phishing, confidence, features_dict):
    email_hash = hash_text(raw_text)
    snippet = raw_text[:200].replace("\n", " ")
    features_json = json.dumps(features_dict)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO analysis_results
            (email_hash, text_snippet, is_phishing, confidence, features_json, analyzed_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (email_hash, snippet, int(is_phishing), confidence, features_json, now),
        )

        if is_phishing:
            indicators = _build_indicator_summary(features_dict)
            conn.execute(
                """
                INSERT INTO phishing_attempts
                (email_hash, text_snippet, confidence, detected_at, key_indicators)
                VALUES (?, ?, ?, ?, ?)
                """,
                (email_hash, snippet, confidence, now, indicators),
            )

        conn.commit()

    return email_hash


def _build_indicator_summary(features_dict):
    indicators = []

    if features_dict.get("has_ip_url"):
        indicators.append("IP-based URL")
    if features_dict.get("has_suspicious_tld"):
        indicators.append("Suspicious TLD")
    if features_dict.get("has_http_only_url"):
        indicators.append("Unencrypted HTTP link")
    if features_dict.get("urgency_phrases", 0) > 0:
        indicators.append(f"Urgency phrases ({features_dict['urgency_phrases']})")
    if features_dict.get("phishing_phrases", 0) > 0:
        indicators.append(f"Phishing keywords ({features_dict['phishing_phrases']})")
    if features_dict.get("money_phrases", 0) > 0:
        indicators.append(f"Money-related phrases ({features_dict['money_phrases']})")
    if features_dict.get("has_generic_greeting"):
        indicators.append("Generic greeting")

    return "; ".join(indicators) if indicators else "Pattern-based detection"


def get_recent_results(limit=10):
    with get_connection() as conn:
        cursor = conn.execute(
            """
            SELECT id, text_snippet, is_phishing, confidence, analyzed_at
            FROM analysis_results
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return cursor.fetchall()


def get_statistics():
    with get_connection() as conn:
        total = conn.execute("SELECT COUNT(*) FROM analysis_results").fetchone()[0]
        phishing = conn.execute(
            "SELECT COUNT(*) FROM analysis_results WHERE is_phishing = 1"
        ).fetchone()[0]
        legitimate = total - phishing

        avg_confidence_phishing = conn.execute(
            "SELECT AVG(confidence) FROM analysis_results WHERE is_phishing = 1"
        ).fetchone()[0]

        avg_confidence_legit = conn.execute(
            "SELECT AVG(confidence) FROM analysis_results WHERE is_phishing = 0"
        ).fetchone()[0]

        recent_phishing = conn.execute(
            """
            SELECT text_snippet, confidence, detected_at, key_indicators
            FROM phishing_attempts
            ORDER BY id DESC
            LIMIT 5
            """
        ).fetchall()

        return {
            "total_analyzed": total,
            "phishing_detected": phishing,
            "legitimate_detected": legitimate,
            "phishing_rate": round(phishing / total * 100, 1) if total > 0 else 0,
            "avg_confidence_phishing": round(avg_confidence_phishing or 0, 3),
            "avg_confidence_legit": round(avg_confidence_legit or 0, 3),
            "recent_phishing": recent_phishing,
        }


def get_all_results():
    with get_connection() as conn:
        cursor = conn.execute(
            """
            SELECT id, text_snippet, is_phishing, confidence, features_json, analyzed_at
            FROM analysis_results
            ORDER BY id DESC
            """
        )
        return cursor.fetchall()
