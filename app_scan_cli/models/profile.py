from __future__ import annotations
from dataclasses import dataclass, field


@dataclass
class ProfileDef:
    """Profile definition from YAML config."""
    profile_id: str
    name: str = ""
    description: str = ""
    default_scanners: list[str] = field(default_factory=list)
    rule_pack_ids: list[str] = field(default_factory=list)
    weight_overrides: dict[str, int] = field(default_factory=dict)
    extra_scanners: list[str] = field(default_factory=list)
    report_sections: list[str] = field(default_factory=list)
    compatible_with: list[str] = field(default_factory=list)
    auto_recommend_threshold: float = 0.5
