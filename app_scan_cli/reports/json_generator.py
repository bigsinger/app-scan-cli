from __future__ import annotations
import json, os, time
from pathlib import Path
from app_scan_cli.models.report import ScanReport


class JSONGenerator:
    """Generate JSON from ScanReport."""

    def generate(self, report: ScanReport) -> dict:
        return report.to_dict()

    def save(self, report: ScanReport, output_path: str | Path) -> Path:
        output_path = Path(output_path)
        output_path.mkdir(parents=True, exist_ok=True)
        file_path = output_path / "result.json"
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, indent=2, ensure_ascii=False)
        return file_path

    def load(self, json_path: str | Path) -> ScanReport:
        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return ScanReport.from_dict(data)
