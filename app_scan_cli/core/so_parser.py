from __future__ import annotations
from pathlib import Path
from typing import Any
import re


class SoParser:
    """Parse native .so files: list them, extract metadata."""

    SO_PATTERNS = [
        re.compile(rb'lib([a-zA-Z0-9_]+)\.so'),
        re.compile(rb'/([a-zA-Z0-9_]+)\.so'),
    ]

    def __init__(self):
        self.libs: list[dict[str, Any]] = []
        self.strings: list[str] = []

    def scan_apk(self, apk_parser, temp_dir: Path) -> list[dict[str, Any]]:
        """Scan all .so files in APK lib/ directories."""
        all_files = apk_parser.list_files()
        so_files = [f for f in all_files if f["name"].startswith("lib/") and f["ext"] == ".so"]

        libs = []
        native_strings: list[str] = []
        archive = apk_parser.open()
        for f in so_files:
            name = Path(f["name"]).name
            # Parse ABI from path: lib/arm64-v8a/xxx.so
            parts = f["name"].split("/")
            abi = parts[1] if len(parts) >= 3 else "unknown"

            libs.append({
                "name": name,
                "path": f["name"],
                "abi": abi,
                "size": f["size"],
            })
            if f["size"] <= 20_000_000 and len(native_strings) < 30_000:
                try:
                    raw = archive.read(f["name"])
                    matches = re.findall(rb"[\x20-\x7e]{4,}", raw)
                    native_strings.extend(
                        item.decode("ascii", errors="ignore")
                        for item in matches[:5000]
                    )
                except (KeyError, RuntimeError):
                    pass

        self.libs = libs
        self.strings = native_strings[:30_000]
        return libs

    def extract_strings_from_so(self, so_path: str | Path, min_len: int = 4) -> list[str]:
        """Extract printable strings from a .so file."""
        strings = []
        try:
            with open(so_path, "rb") as f:
                data = f.read()
            current = []
            for byte in data:
                if 32 <= byte <= 126:
                    current.append(chr(byte))
                else:
                    if len(current) >= min_len:
                        strings.append("".join(current))
                    current = []
            if len(current) >= min_len:
                strings.append("".join(current))
        except Exception:
            pass
        return strings
