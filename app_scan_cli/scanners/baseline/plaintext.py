from __future__ import annotations
import re, json, os
from pathlib import Path
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.models.finding import Finding
from app_scan_cli.scanners.base import BaseScanner

SENSITIVE_CATEGORIES = {
    "API Key / Token": [
        re.compile(r'(?i)(?:api[_-]?key|apikey|api_secret)\s*[=:]\s*["\']([a-zA-Z0-9_\-]{16,})["\']'),
        re.compile(r'(?i)(?:access_key|secret_key|app_secret)\s*[=:]\s*["\']([a-zA-Z0-9_\-]{16,})["\']'),
        re.compile(r'(?i)(?:AKIA[0-9A-Z]{16}|SK_[a-zA-Z0-9]{16,}|ak_[a-z0-9]{16,})'),
        re.compile(r'eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}'),
    ],
    "Authorization": [
        re.compile(r'(?i)(?:Authorization|Bearer|AuthToken)\s*[=:]\s*["\']([a-zA-Z0-9_\-\.]{16,})["\']'),
        re.compile(r'(?i)(?:token|jwt|session[_-]?id|auth_token)\s*[=:]\s*["\']([a-zA-Z0-9_\-]{16,})["\']'),
    ],
    "Password / Credential": [
        re.compile(r'(?i)(?:password|passwd|pwd|db_password|mysql_pwd)\s*[=:]\s*["\']([^"\'\s]{4,})["\']'),
    ],
    "Private Key / Certificate": [
        re.compile(r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----'),
        re.compile(r'(?i)(?:private_key|privateKey|keystore_password)\s*[=:]\s*["\']([a-zA-Z0-9_\-]{8,})["\']'),
        re.compile(r'(?i)\.keystore|\.jks|\.pfx|\.p12'),
    ],
    "Internal / Debug": [
        re.compile(r'(?i)(?:debug|test|staging|dev|qa)\.(?:mode|enable|url|host|server|api)\s*[=:]\s*["\']?[a-z0-9./_-]+["\']?'),
        re.compile(r'(?i)(?:internal_url|debug_url|test_api)\s*[=:]\s*["\']?https?://[^"\'\s]+'),
        re.compile(r'http://localhost|http://127\.0\.0\.1|http://10\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+'),
    ],
    "URL / Endpoint": [
        re.compile(r'https?://[a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-z]{2,}/[a-zA-Z0-9/._~%!$&\'()*+,;=:@?-]+'),
    ],
    "Base64 (suspected)": [
        re.compile(r'["\'](?:[A-Za-z0-9+/]{40,}=*|(?:[A-Za-z0-9+/]{4}){10,}(?:[AQgw]==|[AEIMQUYcgkosw]=)?)["\']'),
    ],
}


class PlaintextScanner(BaseScanner):
    section_id = "plaintext"
    section_name = "明文字符串 / 敏感信息"

    def scan(self, ctx: ScanContext) -> ScanSection:
        strings = ctx.dex_strings
        suspicious = []
        matched_set = set()

        for category, patterns in SENSITIVE_CATEGORIES.items():
            for regex in patterns:
                try:
                    for s in strings:
                        if len(s) < 10:
                            continue
                        if s.startswith("L") and s.endswith(";"):
                            continue
                        if s.startswith("(") and ")" in s and s.endswith(";"):
                            continue
                        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', s):
                            continue
                        # Skip pure package/class names
                        if re.match(r'^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$', s):
                            continue

                        m = regex.search(s)
                        if m and s not in matched_set:
                            matched_set.add(s)
                            sev = "high" if category in ("API Key / Token", "Password / Credential", "Private Key / Certificate") else "medium"
                            suspicious.append({
                                "type": category,
                                "severity": sev,
                                "content": s[:120] + "..." if len(s) > 120 else s,
                                "match": m.group(0)[:50],
                            })
                except re.error:
                    pass

        # Save full string dump to file (all unique strings, not just suspicious)
        string_dump_path = None
        if ctx.workspace_dir:
            try:
                dump_dir = ctx.workspace_dir
                string_dump_path = str(dump_dir / "strings_dump.txt")
                with open(string_dump_path, "w", encoding="utf-8", errors="replace") as f:
                    f.write(f"# DEX 字符串池全量导出\n")
                    f.write(f"# APK: {ctx.target_path}\n")
                    f.write(f"# 总字符串数: {len(strings)}\n")
                    f.write(f"# 可疑项: {len(suspicious)}\n")
                    f.write("#" * 60 + "\n")
                    for s in strings:
                        if s and len(s) < 500:  # Skip binary blobs
                            f.write(s + "\n")
                # Move to report directory
            except Exception:
                pass

        data = {
            "total_strings": len(strings),
            "suspicious_count": len(suspicious),
            "suspicious_items": suspicious,     # ALL suspicious items
            "has_secrets": len(suspicious) > 0,
            "strings_dump_path": string_dump_path,
        }

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(suspicious),
            summary=f"{len(suspicious)} 项可疑"
            + (f"（{sum(1 for s in suspicious if s['severity'] == 'high')} 项高危）" if any(s['severity'] == 'high' for s in suspicious) else ""),
        )
