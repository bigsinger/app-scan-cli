from __future__ import annotations
from pathlib import Path
from typing import Any
import hashlib
import os
import zipfile


class ApkParser:
    """Parse APK/AAB ZIP structure: file listing, basic info, extraction."""

    SUPPORTED_EXT = {".apk", ".aab", ".apks", ".xapk", ".apkm"}

    def __init__(self, file_path: str | Path):
        self.file_path = Path(file_path)
        self._zip: zipfile.ZipFile | None = None

    def open(self) -> zipfile.ZipFile:
        if self._zip is None:
            self._zip = zipfile.ZipFile(str(self.file_path), "r")
        return self._zip

    def close(self):
        if self._zip:
            self._zip.close()
            self._zip = None

    def file_size(self) -> int:
        return self.file_path.stat().st_size

    def file_hash(self, algorithm: str = "sha256") -> str:
        h = hashlib.new(algorithm)
        with open(self.file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def list_files(self) -> list[dict[str, Any]]:
        """List all files in APK with name/size/crc."""
        results = []
        z = self.open()
        for info in z.infolist():
            results.append({
                "name": info.filename,
                "size": info.file_size,
                "compress_size": info.compress_size,
                "crc": info.CRC,
                "flag_bits": info.flag_bits,
                "encrypted": bool(info.flag_bits & 0x1),
                "compress_type": info.compress_type,
                "is_dir": info.filename.endswith("/"),
                "ext": Path(info.filename).suffix.lower(),
            })
        return results

    def collect_text_entries(
        self,
        *,
        max_file_size: int = 1_000_000,
        max_total_size: int = 12_000_000,
    ) -> list[dict[str, str]]:
        """Collect text from resources/assets to improve URL, secret, and crypto scans."""
        text_exts = {
            ".xml", ".json", ".js", ".html", ".htm", ".txt", ".properties",
            ".conf", ".config", ".ini", ".yaml", ".yml", ".lua", ".py", ".sh",
        }
        results: list[dict[str, str]] = []
        total = 0
        archive = self.open()
        for info in archive.infolist():
            if info.is_dir() or info.file_size <= 0 or info.file_size > max_file_size:
                continue
            if Path(info.filename).suffix.lower() not in text_exts:
                continue
            if total + info.file_size > max_total_size:
                break
            try:
                raw = archive.read(info)
            except (KeyError, RuntimeError, zipfile.BadZipFile):
                continue
            if raw.count(b"\x00") > max(4, len(raw) // 20):
                continue
            text = self._decode_text(raw)
            if not text.strip():
                continue
            total += info.file_size
            results.append({"source": info.filename, "text": text})
        return results

    @staticmethod
    def _decode_text(raw: bytes) -> str:
        for encoding in ("utf-8", "utf-16", "gb18030", "latin-1"):
            try:
                return raw.decode(encoding)
            except UnicodeDecodeError:
                continue
        return ""

    def extract_to(self, dest_dir: Path):
        """Extract entire APK to dest_dir safely."""
        os.makedirs(str(dest_dir), exist_ok=True)
        z = self.open()
        for info in z.infolist():
            # Zip slip prevention
            target = dest_dir / info.filename
            target = target.resolve()
            if not str(target).startswith(str(dest_dir.resolve())):
                raise SecurityError(f"Zip slip detected: {info.filename}")
            z.extract(info, str(dest_dir))

    def extract_file(self, internal_path: str, dest_dir: Path) -> Path | None:
        """Extract a single file from APK."""
        z = self.open()
        try:
            z.extract(internal_path, str(dest_dir))
            return dest_dir / internal_path
        except KeyError:
            return None

    def has_entry(self, internal_path: str) -> bool:
        try:
            self.open().getinfo(internal_path)
            return True
        except KeyError:
            return False

    def file_list_by_dir(self) -> dict[str, list[dict[str, Any]]]:
        """Group files by directory."""
        grouped: dict[str, list[dict[str, Any]]] = {}
        for f in self.list_files():
            if f["is_dir"]:
                continue
            parent = str(Path(f["name"]).parent)
            if parent not in grouped:
                grouped[parent] = []
            grouped[parent].append(f)
        return grouped


class SecurityError(Exception):
    pass
