from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ScanReport:
    """Top-level scan report matching the JSON schema."""
    schema_version: str = "5.0.0"
    meta: dict[str, Any] = field(default_factory=dict)
    target: dict[str, Any] = field(default_factory=dict)
    scan_plan: dict[str, Any] = field(default_factory=dict)
    profiles: list[str] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    sections: dict[str, Any] = field(default_factory=dict)  # section_id -> ScanSection dict
    findings: list[dict[str, Any]] = field(default_factory=list)
    iocs: list[dict[str, Any]] = field(default_factory=list)
    evidence_index: list[dict[str, Any]] = field(default_factory=list)
    tool_status: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}

    @classmethod
    def from_dict(cls, d: dict) -> "ScanReport":
        return cls(**{k: v for k, v in d.items()})
