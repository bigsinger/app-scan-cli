from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any


@dataclass
class FindingLocation:
    file: str = ""
    path: str = ""
    component: str = ""


@dataclass
class Finding:
    """Unified finding for all scanners and profiles."""
    finding_id: str
    title: str
    description: str = ""
    severity: str = "info"       # critical / high / medium / low / info
    confidence: float = 0.5
    category: str = "general"
    profile_tags: list[str] = field(default_factory=list)
    rule_id: str = ""
    rule_version: str = ""
    source: str = "static"       # static / dynamic / manifest / dex / so / string
    location: FindingLocation | None = None
    evidence: list[str] = field(default_factory=list)
    recommendation: str = ""
    masvs: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    raw_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items()}
        if self.location:
            d["location"] = {
                "file": self.location.file,
                "path": self.location.path,
                "component": self.location.component,
            }
        else:
            d["location"] = None
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        loc_data = d.pop("location", None)
        loc = FindingLocation(**loc_data) if loc_data else None
        return cls(**{k: v for k, v in d.items() if k != "location"}, location=loc)
