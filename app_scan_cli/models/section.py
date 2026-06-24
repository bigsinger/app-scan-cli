from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any

from app_scan_cli.models.evidence import Evidence
from app_scan_cli.models.finding import Finding
from app_scan_cli.models.ioc import IOC
from app_scan_cli.models.artifact import ScanArtifact


@dataclass
class ScanSection:
    """A scanned section/dimension in the report."""
    section_id: str
    section_name: str = ""
    level: int = 2
    parent_id: str = "baseline"
    status: str = "pending"      # pending / running / done / skipped / error
    duration_ms: int = 0
    items_count: int = 0
    summary: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    finding_refs: list[str] = field(default_factory=list)
    error: str = ""
    findings: list[Finding] = field(default_factory=list, repr=False)
    evidence: list[Evidence] = field(default_factory=list, repr=False)
    iocs: list[IOC] = field(default_factory=list, repr=False)
    artifacts: list[ScanArtifact] = field(default_factory=list, repr=False)

    def to_dict(self) -> dict:
        return {
            k: v
            for k, v in self.__dict__.items()
            if k not in {"findings", "evidence", "iocs", "artifacts"}
        }
