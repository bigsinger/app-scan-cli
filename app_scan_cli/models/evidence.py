from __future__ import annotations
from dataclasses import dataclass, field


@dataclass
class Evidence:
    evidence_id: str
    type: str = ""               # manifest_node / dex_string / file_entry / so_symbol / logcat / network / maps
    source_file: str = ""
    extractor: str = ""
    snippet: str = ""
    offset: int | None = None
    line: int | None = None
    matched_pattern: str = ""
    redacted: bool = False
    confidence: float = 0.9
    context: str = ""

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}
