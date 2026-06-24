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

    def scan_apk(self, apk_parser, temp_dir: Path) -> list[dict[str, Any]]:
        """Scan all .so files in APK lib/ directories."""
        all_files = apk_parser.list_files()
        so_files = [f for f in all_files if f["name"].startswith("lib/") and f["ext"] == ".so"]

        libs = []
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

        self.libs = libs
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
