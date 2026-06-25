from __future__ import annotations

from pathlib import Path
from typing import Any
import json


MATCH_TYPE_NAMES = {
    "NATIVE": 0,
    "SERVICE": 1,
    "ACTIVITY": 2,
    "RECEIVER": 3,
    "PROVIDER": 4,
    "DEX": 5,
    "FILE": 6,
    "STATIC": 6,
    "STRING": 7,
}

MATCH_TYPE_LABELS = {value: key for key, value in MATCH_TYPE_NAMES.items()}


def normalize_rule_payload(payload: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    raw_rules = payload.get("rules", []) if isinstance(payload, dict) else payload
    normalized: list[dict[str, Any]] = []
    for raw in raw_rules:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name", "")).strip()
        if not name:
            continue
        match_type = raw.get("match_type", raw.get("type", "STRING"))
        normalized.append({
            "name": name,
            "label": str(raw.get("label", "") or name).strip(),
            "match_type": normalize_match_type(match_type),
            "match_type_name": MATCH_TYPE_LABELS.get(normalize_match_type(match_type), "STRING"),
            "is_regex": bool(raw.get("is_regex", raw.get("isRegexRule", False))),
            "regex_name": str(raw.get("regex_name", raw.get("regexName", "")) or ""),
            "category": str(raw.get("category", "") or ""),
            "enabled": bool(raw.get("enabled", True)),
        })
    return normalized


def normalize_match_type(value: Any) -> int:
    if isinstance(value, int):
        return value
    text = str(value or "STRING").strip().upper()
    if text.isdigit():
        return int(text)
    return MATCH_TYPE_NAMES.get(text, 7)


def load_rules_file(path: str | Path) -> list[dict[str, Any]]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return normalize_rule_payload(payload)


def save_rules_file(path: str | Path, rules: list[dict[str, Any]]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 1,
        "description": "app-scan-cli SDK rules. match_type: NATIVE/SERVICE/ACTIVITY/RECEIVER/PROVIDER/DEX/FILE/STRING or numeric 0-7.",
        "rules": normalize_rule_payload(rules),
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path
