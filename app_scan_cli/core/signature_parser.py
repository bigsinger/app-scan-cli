from __future__ import annotations
from pathlib import Path
from typing import Any
import subprocess, re


class SignatureParser:
    """Parse APK signature information."""

    def __init__(self):
        self.info: dict[str, Any] = {}

    def parse(self, apk_path: str | Path) -> dict[str, Any]:
        """Parse signature using available methods."""
        self.info = {
            "v1": "unknown",
            "v2": "unknown",
            "v3": "unknown",
            "v4_idsig": "not_found",
            "signer_cert": {},
            "raw": "",
        }

        # Try apksigner first
        apksigner_path = self._find_apksigner()
        if apksigner_path:
            try:
                result = subprocess.run(
                    ["java", "-jar", apksigner_path, "verify", "-v", "--print-certs", str(apk_path)],
                    capture_output=True, text=True, timeout=30,
                )
                self._parse_apksigner_output(result.stdout)
                self.info["raw"] = result.stdout
                return self.info
            except (subprocess.TimeoutExpired, FileNotFoundError):
                pass

        self.info["error"] = "apksigner not available"
        return self.info

    def _find_apksigner(self) -> str | None:
        """Search for apksigner.jar in common locations."""
        candidates = [
            r"F:\osopen\APKInfo\bin\tool\sign\apksigner.jar",
            "/f/osopen/APKInfo/bin/tool/sign/apksigner.jar",
        ]
        for c in candidates:
            if Path(c).exists():
                return c
        return None

    def _parse_apksigner_output(self, output: str):
        lines = output.strip().split("\n")
        current_cert = {}
        for line in lines:
            line_lower = line.lower()
            if "v1 scheme (signature scheme v1)" in line_lower:
                self.info["v1"] = "true" if "true" in line_lower else "false"
            elif "v2 scheme" in line_lower:
                self.info["v2"] = "true" if "true" in line_lower else "false"
            elif "v3 scheme" in line_lower:
                self.info["v3"] = "true" if "true" in line_lower else "false"
            elif "signer #" in line_lower:
                if current_cert:
                    self.info["signer_cert"] = current_cert
                current_cert = {}
            elif "sha-256 digest:" in line_lower or "sha1:" in line_lower:
                parts = line.split(":", 1)
                if len(parts) == 2:
                    current_cert["sha1"] = parts[1].strip()
            elif "sha-256:" in line_lower:
                parts = line.split(":", 1)
                if len(parts) == 2:
                    current_cert["sha256"] = parts[1].strip()
            elif "subject:" in line_lower or "issuer:" in line_lower:
                key, val = line.split(":", 1)
                current_cert[key.strip().lower()] = val.strip()

        if current_cert:
            self.info["signer_cert"] = current_cert
