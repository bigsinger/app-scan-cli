from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any
import json

from app_scan_cli.core.workspace import Workspace


RULES_DIR_NAME = "rules"


@lru_cache(maxsize=1)
def get_rules_dir() -> Path:
    """Root-level directory that stores project rule and feature-library assets."""
    return Workspace.project_root() / RULES_DIR_NAME


def get_rule_asset_path(filename: str) -> Path:
    """Return a path inside the root-level rules directory."""
    return get_rules_dir() / filename


def get_rules_database_path() -> Path:
    """Default SQLite rule database distributed with the project."""
    return get_rule_asset_path("app-scan-cli.db")


@lru_cache(maxsize=None)
def load_rule_file(filename: str) -> Any:
    """Load a JSON rule file from the root-level rules directory."""
    path = get_rules_dir() / filename
    if not path.is_file():
        raise FileNotFoundError(f"Rule file not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_rule_list(filename: str, key: str, *, default: list[Any] | None = None) -> list[Any]:
    payload = load_rule_file(filename)
    if isinstance(payload, dict):
        value = payload.get(key, default or [])
    else:
        value = payload
    return list(value or [])


def load_rule_dict(filename: str, key: str, *, default: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = load_rule_file(filename)
    if isinstance(payload, dict):
        value = payload.get(key, default or {})
    else:
        value = default or {}
    return dict(value or {})
