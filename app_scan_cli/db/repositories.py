from __future__ import annotations
import sqlite3
from typing import Any


class RuleRepository:
    """Access rules from the database."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    # ---- SDK Rules ----

    def get_all_sdk_rules(self) -> list[dict[str, Any]]:
        cur = self.conn.execute("SELECT * FROM sdk_rules WHERE enabled=1")
        return [dict(r) for r in cur.fetchall()]

    def get_sdk_rules_by_type(self, match_type: int) -> list[dict[str, Any]]:
        cur = self.conn.execute(
            "SELECT * FROM sdk_rules WHERE enabled=1 AND match_type=?", (match_type,)
        )
        return [dict(r) for r in cur.fetchall()]

    def get_sdk_rules_count(self) -> int:
        cur = self.conn.execute("SELECT COUNT(*) FROM sdk_rules WHERE enabled=1")
        return cur.fetchone()[0]

    def bulk_insert_sdk_rules(self, rules: list[tuple]) -> int:
        """Insert many rules: (name, label, match_type, is_regex, regex_name, category)"""
        cur = self.conn.executemany(
            "INSERT OR IGNORE INTO sdk_rules (name, label, match_type, is_regex, regex_name, category) VALUES (?,?,?,?,?,?)",
            rules,
        )
        self.conn.commit()
        return cur.rowcount

    def clear_sdk_rules(self):
        self.conn.execute("DELETE FROM sdk_rules")
        self.conn.commit()

    # ---- App Type Rules ----

    def get_app_type_rules(self, app_type: str | None = None) -> list[dict[str, Any]]:
        if app_type:
            cur = self.conn.execute(
                "SELECT * FROM app_type_rules WHERE enabled=1 AND app_type=?", (app_type,)
            )
        else:
            cur = self.conn.execute("SELECT * FROM app_type_rules WHERE enabled=1")
        return [dict(r) for r in cur.fetchall()]

    def bulk_insert_app_type_rules(self, rules: list[tuple]) -> int:
        cur = self.conn.executemany(
            "INSERT OR IGNORE INTO app_type_rules (app_type, feature_type, feature_value, is_regex, confidence, description) VALUES (?,?,?,?,?,?)",
            rules,
        )
        self.conn.commit()
        return cur.rowcount

    # ---- Feature Rules ----

    def get_feature_rules(self, feature_type: str | None = None) -> list[dict[str, Any]]:
        if feature_type:
            cur = self.conn.execute(
                "SELECT * FROM feature_rules WHERE enabled=1 AND feature_type=?", (feature_type,)
            )
        else:
            cur = self.conn.execute("SELECT * FROM feature_rules WHERE enabled=1")
        return [dict(r) for r in cur.fetchall()]

    def bulk_insert_feature_rules(self, rules: list[tuple]) -> int:
        cur = self.conn.executemany(
            "INSERT OR IGNORE INTO feature_rules (feature_type, feature_name, match_type, match_value, is_regex, description) VALUES (?,?,?,?,?,?)",
            rules,
        )
        self.conn.commit()
        return cur.rowcount
