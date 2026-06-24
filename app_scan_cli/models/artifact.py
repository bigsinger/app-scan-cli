from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ScanArtifact:
    """A report-side attachment written next to result.json/report.html."""

    relative_path: str
    content: str
    media_type: str = "text/plain"
    title: str = ""
    description: str = ""

    def to_metadata(self) -> dict:
        return {
            "relative_path": self.relative_path,
            "media_type": self.media_type,
            "title": self.title,
            "description": self.description,
            "size_bytes": len(self.content.encode("utf-8")),
        }
