from __future__ import annotations

from pathlib import Path, PurePosixPath
import shutil

from app_scan_cli.models.report import ScanReport


class ArtifactWriter:
    """Materialize scanner attachments within a report output directory."""

    def write(self, report: ScanReport, output_path: str | Path) -> list[Path]:
        output_dir = Path(output_path).resolve()
        written: list[Path] = []
        for artifact in report.artifact_payloads:
            destination = self._safe_path(output_dir, artifact.relative_path)
            destination.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(artifact.content, bytes):
                destination.write_bytes(artifact.content)
            else:
                destination.write_text(artifact.content, encoding="utf-8", errors="replace")
            written.append(destination)
        return written

    def copy_existing(
        self,
        report: ScanReport,
        source_path: str | Path,
        output_path: str | Path,
    ) -> list[Path]:
        source_dir = Path(source_path).resolve()
        output_dir = Path(output_path).resolve()
        if source_dir == output_dir:
            return []
        copied = []
        for metadata in report.attachments:
            relative_path = str(metadata.get("relative_path", ""))
            source = self._safe_path(source_dir, relative_path)
            destination = self._safe_path(output_dir, relative_path)
            if not source.is_file():
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
            copied.append(destination)
        return copied

    @staticmethod
    def _safe_path(base_dir: Path, relative_path: str) -> Path:
        relative = PurePosixPath(relative_path)
        if not relative_path or relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"Unsafe report attachment path: {relative_path}")
        destination = (base_dir / Path(*relative.parts)).resolve()
        if base_dir not in destination.parents:
            raise ValueError(f"Attachment escaped report directory: {relative_path}")
        return destination
