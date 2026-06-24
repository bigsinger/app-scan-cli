from __future__ import annotations
from abc import ABC, abstractmethod
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection


class BaseScanner(ABC):
    """Abstract base for all scanners."""

    @property
    @abstractmethod
    def section_id(self) -> str: ...

    @property
    @abstractmethod
    def section_name(self) -> str: ...

    @property
    def depends_on(self) -> list[str]:
        return []

    @abstractmethod
    def scan(self, ctx: ScanContext) -> ScanSection:
        ...
