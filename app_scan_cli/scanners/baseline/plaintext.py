from __future__ import annotations
import re, json, os
from pathlib import Path
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.evidence import Evidence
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
        strings = ctx.dex_strings + ctx.resource_strings + ctx.native_strings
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
                            content = s[:120] + "..." if len(s) > 120 else s
                            matched_text = m.group(0)[:80]
                            if ctx.options.get("redact_secrets", True):
                                content = self._redact(content, matched_text)
                                matched_text = self._mask(matched_text)
                            suspicious.append({
                                "type": category,
                                "severity": sev,
                                "content": content,
                                "match": matched_text,
                            })
                except re.error:
                    pass

        # Full dumps may contain secrets, so only emit them when explicitly requested.
        string_dump_path = None
        allow_full_dump = (
            ctx.options.get("evidence_level") == "full"
            and not ctx.options.get("redact_secrets", True)
        )
        if ctx.workspace_dir and allow_full_dump:
            try:
                dump_dir = ctx.workspace_dir
                string_dump_path = str(dump_dir / "strings_dump.txt")
                with open(string_dump_path, "w", encoding="utf-8", errors="replace") as f:
                    f.write("# DEX/资源/Native 字符串全量导出\n")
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
        findings = []
        evidence = []
        for index, item in enumerate(
            (entry for entry in suspicious if entry["severity"] == "high"),
            start=1,
        ):
            if index > 20:
                break
            evidence_id = f"EVID-PLAINTEXT-{index:04d}-{ctx.scan_id[:8]}"
            evidence.append(Evidence(
                evidence_id=evidence_id,
                type="string_match",
                source_file="DEX/resources/native",
                extractor=self.__class__.__name__,
                snippet=item["content"][:160],
                matched_pattern=item["match"],
                redacted=True,
                confidence=0.82,
            ))
            findings.append(Finding(
                finding_id=f"FIND-PLAINTEXT-{index:04d}-{ctx.scan_id[:8]}",
                title=f"发现疑似明文敏感信息: {item['type']}",
                description="在静态字符串语料中发现疑似凭据或密钥，需要结合代码上下文人工复核。",
                severity="high",
                confidence=0.82,
                category="sensitive_information",
                rule_id="plaintext.suspected_secret",
                source="static_string",
                location=FindingLocation(file="DEX/resources/native", path=item["type"]),
                evidence=[evidence_id],
                recommendation="移除客户端硬编码凭据，改用服务端短期令牌或 Android Keystore，并轮换已暴露密钥。",
                cwe=["CWE-798"],
            ))

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(suspicious),
            summary=f"{len(suspicious)} 项可疑"
            + (f"（{sum(1 for s in suspicious if s['severity'] == 'high')} 项高危）" if any(s['severity'] == 'high' for s in suspicious) else ""),
            findings=findings,
            evidence=evidence,
        )

    @classmethod
    def _redact(cls, content: str, matched_text: str) -> str:
        if matched_text and matched_text in content:
            return content.replace(matched_text, cls._mask(matched_text), 1)
        return content

    @staticmethod
    def _mask(value: str) -> str:
        if len(value) <= 8:
            return "*" * len(value)
        return f"{value[:4]}****{value[-4:]}"
