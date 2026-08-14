"""
database.py
------------
Lightweight SQLite persistence layer for the Phishing Link Detector.

Every scan (whether from the web form, the JSON API, or a batch upload)
is logged here. This powers:
  - the /history page (searchable log of past scans)
  - the /dashboard page (aggregate analytics - counts, trend, top threats)
"""

import sqlite3
import json
from datetime import datetime, timedelta
from contextlib import contextmanager

DB_PATH = "scan_history.db"


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                phishing_probability REAL NOT NULL,
                reasons TEXT NOT NULL,
                features TEXT NOT NULL,
                source TEXT DEFAULT 'web',
                scanned_at TEXT NOT NULL
            )
            """
        )


def log_scan(result: dict, source: str = "web") -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (url, verdict, phishing_probability, reasons, features, source, scanned_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result["url"],
                result["verdict"],
                result["phishing_probability"],
                json.dumps(result["reasons"]),
                json.dumps(result["features"]),
                source,
                datetime.utcnow().isoformat(timespec="seconds"),
            ),
        )
        return cur.lastrowid


def get_scan(scan_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return dict(row) if row else None


def get_recent_scans(limit: int = 50, verdict_filter: str = None, search: str = None):
    query = "SELECT * FROM scans"
    conditions, params = [], []
    if verdict_filter and verdict_filter != "all":
        conditions.append("verdict = ?")
        params.append(verdict_filter)
    if search:
        conditions.append("url LIKE ?")
        params.append(f"%{search}%")
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def get_stats(days: int = 14) -> dict:
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
        phishing = conn.execute(
            "SELECT COUNT(*) c FROM scans WHERE verdict = 'phishing'"
        ).fetchone()["c"]
        legit = total - phishing
        avg_prob_row = conn.execute(
            "SELECT AVG(phishing_probability) a FROM scans"
        ).fetchone()
        avg_prob = round(avg_prob_row["a"], 1) if avg_prob_row["a"] is not None else 0.0

        # Daily trend for the last N days
        since = (datetime.utcnow() - timedelta(days=days)).isoformat(timespec="seconds")
        trend_rows = conn.execute(
            """
            SELECT substr(scanned_at, 1, 10) AS day,
                   SUM(CASE WHEN verdict = 'phishing' THEN 1 ELSE 0 END) AS phishing,
                   SUM(CASE WHEN verdict = 'legitimate' THEN 1 ELSE 0 END) AS legitimate
            FROM scans
            WHERE scanned_at >= ?
            GROUP BY day
            ORDER BY day ASC
            """,
            (since,),
        ).fetchall()
        trend = [dict(r) for r in trend_rows]

        # Most frequently triggered reasons (flattened from JSON) among phishing verdicts
        reason_rows = conn.execute(
            "SELECT reasons FROM scans WHERE verdict = 'phishing'"
        ).fetchall()
        reason_counts = {}
        for r in reason_rows:
            for reason in json.loads(r["reasons"]):
                reason_counts[reason] = reason_counts.get(reason, 0) + 1
        top_reasons = sorted(reason_counts.items(), key=lambda x: -x[1])[:6]

        return {
            "total": total,
            "phishing": phishing,
            "legitimate": legit,
            "phishing_rate": round((phishing / total) * 100, 1) if total else 0.0,
            "avg_probability": avg_prob,
            "trend": trend,
            "top_reasons": [{"reason": r, "count": c} for r, c in top_reasons],
        }
