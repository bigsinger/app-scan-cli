from __future__ import annotations
import os
from pathlib import Path
from typing import Any
import re
import subprocess


class SignatureParser:
    """Parse APK signature information."""

    def __init__(self):
        self.info: dict[str, Any] = {}

    def parse(self, apk_path: str | Path) -> dict[str, Any]:
        """Parse signature using available methods."""
        self.info = {
            "verified": "unknown",
            "v1": "unknown",
            "v2": "unknown",
            "v3": "unknown",
            "v31": "unknown",
            "v4": "unknown",
            "v4_idsig": "not_found",
            "signer_cert": {},
            "signers": [],
            "number_of_signers": 0,
            "warnings": [],
            "raw": "",
        }

        # Try apksigner first
        apksigner_path = self._find_apksigner()
        if apksigner_path:
            try:
                command = self._apksigner_command(apksigner_path, apk_path)
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=45,
                )
                output = "\n".join(part for part in (result.stdout, result.stderr) if part)
                self._parse_apksigner_output(output)
                self.info["raw"] = output
                self.info["verified"] = "true" if result.returncode == 0 and "DOES NOT VERIFY" not in output else "false"
                if result.returncode != 0:
                    self.info["error"] = self._extract_error(output) or f"apksigner exited with code {result.returncode}"
                return self.info
            except subprocess.TimeoutExpired:
                self.info["error"] = "apksigner timeout"
                return self.info
            except FileNotFoundError:
                self.info["error"] = "java/apksigner not available"
                return self.info

        self.info["error"] = "apksigner not available"
        return self.info

    def _find_apksigner(self) -> str | None:
        """Search for apksigner.jar in common locations."""
        candidates = [
            r"F:\osopen\APKInfo\bin\tool\sign\apksigner.jar",
            r"F:\osopen\APKInfo\bin\tool\apksigner.jar",
            "/f/osopen/APKInfo/bin/tool/sign/apksigner.jar",
            os.environ.get("APKSIGNER", ""),
        ]
        android_home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
        if android_home:
            build_tools = Path(android_home) / "build-tools"
            if build_tools.exists():
                candidates.extend(str(path) for path in sorted(build_tools.glob("*/apksigner.bat"), reverse=True))
                candidates.extend(str(path) for path in sorted(build_tools.glob("*/apksigner"), reverse=True))
        for c in candidates:
            if c and Path(c).exists():
                return str(c)
        return None

    @staticmethod
    def _apksigner_command(apksigner_path: str, apk_path: str | Path) -> list[str]:
        path = str(apksigner_path)
        if path.lower().endswith(".jar"):
            return ["java", "-jar", path, "verify", "-v", "--print-certs", str(apk_path)]
        return [path, "verify", "-v", "--print-certs", str(apk_path)]

    def _parse_apksigner_output(self, output: str):
        signers: dict[int, dict[str, Any]] = {}
        warnings = []
        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            line_lower = line.lower()
            if line_lower == "verifies":
                self.info["verified"] = "true"
                continue
            if "does not verify" in line_lower:
                self.info["verified"] = "false"
                continue
            if line_lower.startswith("warning:"):
                warnings.append(line)
                continue
            if line_lower.startswith("error:"):
                self.info["error"] = line.split(":", 1)[1].strip() if ":" in line else line
                continue

            scheme_match = re.search(r"verified using (?P<scheme>v[0-9](?:\.[0-9])?) scheme .*:\s*(?P<value>true|false)", line, re.IGNORECASE)
            if scheme_match:
                scheme = scheme_match.group("scheme").replace(".", "")
                key = "v31" if scheme == "v31" else scheme
                self.info[key] = scheme_match.group("value").lower()
                if key == "v4":
                    self.info["v4_idsig"] = "present" if self.info[key] == "true" else "not_found"
                continue
            if "verified for sourcestamp" in line_lower:
                self.info["source_stamp"] = "true" if line_lower.endswith("true") else "false"
                continue

            signer_count = re.search(r"number of signers:\s*(\d+)", line, re.IGNORECASE)
            if signer_count:
                self.info["number_of_signers"] = int(signer_count.group(1))
                continue

            signer_match = re.search(r"signer #(?P<index>\d+) (?P<field>.+?):\s*(?P<value>.+)$", line, re.IGNORECASE)
            if signer_match:
                index = int(signer_match.group("index"))
                field = signer_match.group("field").strip().lower()
                value = signer_match.group("value").strip()
                signer = signers.setdefault(index, {"index": index})
                key = self._normalize_signer_field(field)
                signer[key] = value
                if key == "certificate_dn":
                    signer.setdefault("subject", value)

        ordered_signers = [signers[index] for index in sorted(signers)]
        self.info["signers"] = ordered_signers
        if ordered_signers:
            first = dict(ordered_signers[0])
            if "key_algorithm" in first and "key_size_bits" in first:
                first["signature algorithm"] = f"{first['key_algorithm']} {first['key_size_bits']}"
            elif "key_algorithm" in first:
                first["signature algorithm"] = first["key_algorithm"]
            self.info["signer_cert"] = first
        if not self.info.get("number_of_signers"):
            self.info["number_of_signers"] = len(ordered_signers)
        self.info["warnings"] = warnings
        self.info["warning_count"] = len(warnings)

    @staticmethod
    def _normalize_signer_field(field: str) -> str:
        mapping = {
            "certificate dn": "certificate_dn",
            "certificate sha-256 digest": "cert_sha256",
            "certificate sha-1 digest": "cert_sha1",
            "certificate md5 digest": "cert_md5",
            "key algorithm": "key_algorithm",
            "key size (bits)": "key_size_bits",
            "public key sha-256 digest": "public_key_sha256",
            "public key sha-1 digest": "public_key_sha1",
            "public key md5 digest": "public_key_md5",
        }
        return mapping.get(field, field.replace(" ", "_").replace("-", ""))

    @staticmethod
    def _extract_error(output: str) -> str:
        for line in output.splitlines():
            if line.strip().lower().startswith("error:"):
                return line.split(":", 1)[1].strip()
        return ""
