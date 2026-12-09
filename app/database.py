"""SQLite persistence layer for FraudShield transactions, audit logs, and config."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import RuleConfig

DEFAULT_DB_PATH = (
    Path(os.getenv("FRAUDSHIELD_DB_PATH"))
    if os.getenv("FRAUDSHIELD_DB_PATH")
    else (Path("/tmp/fraudshield.db") if os.getenv("VERCEL") else Path(__file__).resolve().parent.parent / "fraudshield.db")
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _compute_audit_hash(
    *,
    transaction_id: int,
    previous_status: str,
    new_status: str,
    notes: str | None,
    reviewed_by: str,
    created_at: str,
    prev_hash: str,
) -> str:
    payload = "|".join(
        [
            str(transaction_id),
            previous_status,
            new_status,
            notes or "",
            reviewed_by,
            created_at,
            prev_hash,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Database:
    """Thread-safe SQLite wrapper for FraudShield persistence."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = str(db_path)
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    external_id TEXT UNIQUE,
                    user TEXT NOT NULL,
                    amount REAL NOT NULL,
                    timestamp TEXT NOT NULL,
                    location TEXT,
                    channel TEXT,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    detection_category TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    flagged INTEGER NOT NULL,
                    review_status TEXT NOT NULL,
                    review_notes TEXT,
                    reviewed_at TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_tx_user_ts
                    ON transactions (user, timestamp);
                CREATE INDEX IF NOT EXISTS idx_tx_risk_level
                    ON transactions (risk_level);
                CREATE INDEX IF NOT EXISTS idx_tx_review_status
                    ON transactions (review_status);

                CREATE TABLE IF NOT EXISTS rule_evaluations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    transaction_id INTEGER NOT NULL,
                    rule_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    triggered INTEGER NOT NULL,
                    points INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    FOREIGN KEY (transaction_id) REFERENCES transactions (id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_eval_tx_id
                    ON rule_evaluations (transaction_id);

                CREATE TABLE IF NOT EXISTS review_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    transaction_id INTEGER NOT NULL,
                    previous_status TEXT NOT NULL,
                    new_status TEXT NOT NULL,
                    notes TEXT,
                    reviewed_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    FOREIGN KEY (transaction_id) REFERENCES transactions (id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_audit_tx_id
                    ON review_audit_log (transaction_id);

                CREATE TABLE IF NOT EXISTS rule_config (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    config_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            row = conn.execute("SELECT id FROM rule_config WHERE id = 1").fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO rule_config (id, config_json, updated_at) VALUES (1, ?, ?)",
                    (json.dumps(asdict(RuleConfig())), _utc_now_iso()),
                )

    def get_rule_config(self) -> RuleConfig:
        with self.connect() as conn:
            row = conn.execute("SELECT config_json FROM rule_config WHERE id = 1").fetchone()
            if row is None:
                return RuleConfig()
            data = json.loads(row["config_json"])
            if "high_risk_locations" in data and isinstance(data["high_risk_locations"], list):
                data["high_risk_locations"] = tuple(data["high_risk_locations"])
            return RuleConfig(**data)

    def save_rule_config(self, config: RuleConfig) -> RuleConfig:
        payload = asdict(config)
        payload["high_risk_locations"] = list(config.high_risk_locations)
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO rule_config (id, config_json, updated_at)
                VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    config_json = excluded.config_json,
                    updated_at = excluded.updated_at
                """,
                (json.dumps(payload), _utc_now_iso()),
            )
        return config

    def get_transaction_by_external_id(self, external_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT id FROM transactions WHERE external_id = ?",
                (external_id,),
            ).fetchone()
            if row is None:
                return None
            return self.get_transaction(row["id"])

    def get_user_transactions(self, user: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM transactions
                WHERE user = ?
                ORDER BY timestamp ASC, id ASC
                """,
                (user,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_user_lifetime_summary(self, user: str) -> dict[str, Any]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_transactions,
                    COALESCE(ROUND(SUM(amount), 2), 0.0) AS lifetime_amount,
                    COALESCE(ROUND(AVG(amount), 2), 0.0) AS average_amount
                FROM transactions
                WHERE user = ?
                """,
                (user,),
            ).fetchone()
            return dict(row)

    def insert_transaction(
        self,
        *,
        external_id: str | None,
        user: str,
        amount: float,
        timestamp: str,
        location: str | None,
        channel: str | None,
        risk_score: int,
        risk_level: str,
        detection_category: str,
        recommended_action: str,
        summary: str,
        flagged: bool,
        review_status: str,
        contributions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        now = _utc_now_iso()
        with self.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO transactions (
                    external_id, user, amount, timestamp, location, channel,
                    risk_score, risk_level, detection_category, recommended_action, summary,
                    flagged, review_status, review_notes, reviewed_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)
                """,
                (
                    external_id,
                    user,
                    amount,
                    timestamp,
                    location,
                    channel,
                    risk_score,
                    risk_level,
                    detection_category,
                    recommended_action,
                    summary,
                    1 if flagged else 0,
                    review_status,
                    now,
                ),
            )
            tx_id = cursor.lastrowid
            assert tx_id is not None

            conn.executemany(
                """
                INSERT INTO rule_evaluations (
                    transaction_id, rule_name, category, triggered, points, reason
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        tx_id,
                        c["rule_name"],
                        c["category"],
                        1 if c["triggered"] else 0,
                        c["points"],
                        c["reason"],
                    )
                    for c in contributions
                ],
            )

        tx = self.get_transaction(tx_id)
        assert tx is not None
        return tx

    def get_transaction(self, tx_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM transactions WHERE id = ?",
                (tx_id,),
            ).fetchone()
            if row is None:
                return None
            evals = conn.execute(
                """
                SELECT rule_name, category, triggered, points, reason
                FROM rule_evaluations
                WHERE transaction_id = ?
                ORDER BY id ASC
                """,
                (tx_id,),
            ).fetchall()
            audits = conn.execute(
                """
                SELECT previous_status, new_status, notes, reviewed_by, created_at
                FROM review_audit_log
                WHERE transaction_id = ?
                ORDER BY id ASC
                """,
                (tx_id,),
            ).fetchall()
            return self._hydrate_tx(row, evals, audits)

    def search_transactions(
        self,
        *,
        user: str | None = None,
        risk_level: str | None = None,
        detection_category: str | None = None,
        review_status: str | None = None,
        flagged: bool | None = None,
        min_score: int | None = None,
        max_score: int | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        location: str | None = None,
        channel: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses: list[str] = []
        params: list[Any] = []

        if user is not None:
            clauses.append("user = ?")
            params.append(user)
        if risk_level is not None:
            clauses.append("risk_level = ?")
            params.append(risk_level)
        if detection_category is not None:
            if detection_category == "AML":
                clauses.append("detection_category IN ('AML', 'FRAUD_AND_AML')")
            elif detection_category == "FRAUD":
                clauses.append("detection_category IN ('FRAUD', 'FRAUD_AND_AML')")
            else:
                clauses.append("detection_category = ?")
                params.append(detection_category)
        if review_status is not None:
            clauses.append("review_status = ?")
            params.append(review_status)
        if flagged is not None:
            clauses.append("flagged = ?")
            params.append(1 if flagged else 0)
        if min_score is not None:
            clauses.append("risk_score >= ?")
            params.append(min_score)
        if max_score is not None:
            clauses.append("risk_score <= ?")
            params.append(max_score)
        if start_time is not None:
            clauses.append("timestamp >= ?")
            params.append(start_time)
        if end_time is not None:
            clauses.append("timestamp <= ?")
            params.append(end_time)
        if location is not None:
            clauses.append("LOWER(location) = LOWER(?)")
            params.append(location)
        if channel is not None:
            clauses.append("LOWER(channel) = LOWER(?)")
            params.append(channel)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with self.connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM transactions {where_sql}",
                params,
            ).fetchone()["cnt"]

            rows = conn.execute(
                f"""
                SELECT * FROM transactions
                {where_sql}
                ORDER BY timestamp DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()

            tx_ids = [r["id"] for r in rows]
            evals_by_tx: dict[int, list[sqlite3.Row]] = {tid: [] for tid in tx_ids}
            audits_by_tx: dict[int, list[sqlite3.Row]] = {tid: [] for tid in tx_ids}
            if tx_ids:
                placeholders = ",".join("?" for _ in tx_ids)
                for er in conn.execute(
                    f"""
                    SELECT transaction_id, rule_name, category, triggered, points, reason
                    FROM rule_evaluations
                    WHERE transaction_id IN ({placeholders})
                    ORDER BY id ASC
                    """,
                    tx_ids,
                ).fetchall():
                    evals_by_tx[er["transaction_id"]].append(er)

                for ar in conn.execute(
                    f"""
                    SELECT transaction_id, previous_status, new_status, notes, reviewed_by, created_at
                    FROM review_audit_log
                    WHERE transaction_id IN ({placeholders})
                    ORDER BY id ASC
                    """,
                    tx_ids,
                ).fetchall():
                    audits_by_tx[ar["transaction_id"]].append(ar)

            items = [
                self._hydrate_tx(r, evals_by_tx[r["id"]], audits_by_tx[r["id"]])
                for r in rows
            ]
            return items, total

    def update_review(
        self,
        tx_id: int,
        *,
        review_status: str,
        review_notes: str | None = None,
        reviewed_by: str = "analyst",
    ) -> dict[str, Any] | None:
        now = _utc_now_iso()
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT id, review_status FROM transactions WHERE id = ?",
                (tx_id,),
            ).fetchone()
            if existing is None:
                return None

            conn.execute(
                """
                UPDATE transactions
                SET review_status = ?, review_notes = ?, reviewed_at = ?
                WHERE id = ?
                """,
                (review_status, review_notes, now, tx_id),
            )
            last_audit = conn.execute(
                "SELECT entry_hash FROM review_audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = last_audit["entry_hash"] if last_audit else "GENESIS"
            entry_hash = _compute_audit_hash(
                transaction_id=tx_id,
                previous_status=existing["review_status"],
                new_status=review_status,
                notes=review_notes,
                reviewed_by=reviewed_by,
                created_at=now,
                prev_hash=prev_hash,
            )
            conn.execute(
                """
                INSERT INTO review_audit_log (
                    transaction_id, previous_status, new_status, notes, reviewed_by, created_at,
                    prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tx_id,
                    existing["review_status"],
                    review_status,
                    review_notes,
                    reviewed_by,
                    now,
                    prev_hash,
                    entry_hash,
                ),
            )
        return self.get_transaction(tx_id)

    def verify_audit_chain(self) -> dict[str, Any]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, transaction_id, previous_status, new_status, notes,
                       reviewed_by, created_at, prev_hash, entry_hash
                FROM review_audit_log
                ORDER BY id ASC
                """
            ).fetchall()

        expected_prev = "GENESIS"
        for row in rows:
            recomputed = _compute_audit_hash(
                transaction_id=row["transaction_id"],
                previous_status=row["previous_status"],
                new_status=row["new_status"],
                notes=row["notes"],
                reviewed_by=row["reviewed_by"],
                created_at=row["created_at"],
                prev_hash=expected_prev,
            )
            if row["prev_hash"] != expected_prev or row["entry_hash"] != recomputed:
                return {
                    "valid": False,
                    "checked_entries": len(rows),
                    "chain_head": expected_prev if expected_prev != "GENESIS" else None,
                    "broken_at_id": row["id"],
                }
            expected_prev = row["entry_hash"]

        return {
            "valid": True,
            "checked_entries": len(rows),
            "chain_head": expected_prev if expected_prev != "GENESIS" else None,
            "broken_at_id": None,
        }

    def get_dashboard_stats(self) -> dict[str, Any]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_transactions,
                    COALESCE(SUM(CASE WHEN flagged = 1 THEN 1 ELSE 0 END), 0) AS flagged_count,
                    COALESCE(SUM(CASE WHEN flagged = 1 AND detection_category IN ('FRAUD', 'FRAUD_AND_AML') THEN 1 ELSE 0 END), 0) AS fraud_alerts_count,
                    COALESCE(SUM(CASE WHEN flagged = 1 AND detection_category IN ('AML', 'FRAUD_AND_AML') THEN 1 ELSE 0 END), 0) AS aml_alerts_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END), 0) AS high_risk_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'MEDIUM' THEN 1 ELSE 0 END), 0) AS medium_risk_count,
                    COALESCE(SUM(CASE WHEN risk_level = 'LOW' THEN 1 ELSE 0 END), 0) AS low_risk_count,
                    COALESCE(SUM(CASE WHEN review_status = 'PENDING' THEN 1 ELSE 0 END), 0) AS pending_review_count,
                    COALESCE(SUM(CASE WHEN review_status = 'CONFIRMED_SUSPICIOUS' THEN 1 ELSE 0 END), 0) AS confirmed_suspicious_count,
                    COALESCE(SUM(CASE WHEN review_status = 'CLEARED' THEN 1 ELSE 0 END), 0) AS cleared_count,
                    COALESCE(ROUND(AVG(risk_score), 1), 0.0) AS average_risk_score
                FROM transactions
                """
            ).fetchone()
            return dict(row)

    @staticmethod
    def _hydrate_tx(
        row: sqlite3.Row,
        eval_rows: list[sqlite3.Row],
        audit_rows: list[sqlite3.Row],
    ) -> dict[str, Any]:
        contributions = [
            {
                "rule_name": er["rule_name"],
                "category": er["category"],
                "triggered": bool(er["triggered"]),
                "points": er["points"],
                "reason": er["reason"],
            }
            for er in eval_rows
        ]
        return {
            "id": row["id"],
            "external_id": row["external_id"],
            "user": row["user"],
            "amount": row["amount"],
            "timestamp": row["timestamp"],
            "location": row["location"],
            "channel": row["channel"],
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "detection_category": row["detection_category"],
            "recommended_action": row["recommended_action"],
            "summary": row["summary"],
            "flagged": bool(row["flagged"]),
            "review_status": row["review_status"],
            "review_notes": row["review_notes"],
            "reviewed_at": row["reviewed_at"],
            "created_at": row["created_at"],
            "triggered_rules": [c["rule_name"] for c in contributions if c["triggered"]],
            "rule_contributions": contributions,
            "review_history": [
                {
                    "previous_status": ar["previous_status"],
                    "new_status": ar["new_status"],
                    "notes": ar["notes"],
                    "reviewed_by": ar["reviewed_by"],
                    "created_at": ar["created_at"],
                }
                for ar in audit_rows
            ],
        }
