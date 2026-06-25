from __future__ import annotations

from dataclasses import dataclass
from typing import Union


@dataclass
class ScanArtifact:
    """A report-side attachment written next to result.json/report.html."""

    relative_path: str
    content: Union[str, bytes]
    media_type: str = "text/plain"
    title: str = ""
    description: str = ""

    def to_metadata(self) -> dict:
        if isinstance(self.content, bytes):
            size_bytes = len(self.content)
        else:
            size_bytes = len(self.content.encode("utf-8"))
        return {
            "relative_path": self.relative_path,
            "media_type": self.media_type,
            "title": self.title,
            "description": self.description,
            "size_bytes": size_bytes,
        }
