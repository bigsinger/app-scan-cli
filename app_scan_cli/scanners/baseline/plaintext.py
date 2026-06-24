from __future__ import annotations

import re

from app_scan_cli.models.artifact import ScanArtifact
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.scanners.baseline.whitelist import filtered_values, is_whitelisted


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
        corpus = list(self._corpus(ctx))
        suspicious = []
        seen: set[tuple[str, str, str]] = set()

        for source, value in corpus:
            if self._skip_value(value):
                continue
            for category, patterns in SENSITIVE_CATEGORIES.items():
                severity = (
                    "high"
                    if category in {
                        "API Key / Token",
                        "Password / Credential",
                        "Private Key / Certificate",
                    }
                    else "medium"
                )
                for regex in patterns:
                    for match in regex.finditer(value):
                        matched_value = match.group(0)
                        key = (source, category, matched_value)
                        if key in seen:
                            continue
                        seen.add(key)
                        suspicious.append({
                            "type": category,
                            "severity": severity,
                            "source": source,
                            "content": matched_value,
                            "match": matched_value,
                        })

        severity_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        suspicious.sort(
            key=lambda item: (
                severity_order.get(item["severity"], 9),
                item["type"],
                item["source"],
                item["content"],
            )
        )
        high_items = [item for item in suspicious if item["severity"] == "high"]
        strings_attachment = "attachments/strings.txt"
        artifacts = [
            ScanArtifact(
                relative_path=strings_attachment,
                media_type="text/plain",
                title="全量字符串",
                description="DEX、资源与 Native 可打印字符串全量内容。",
                content=self._render_string_dump(ctx, corpus, len(suspicious)),
            ),
        ]

        findings = []
        evidence = []
        for index, item in enumerate(high_items, start=1):
            evidence_id = f"EVID-PLAINTEXT-{index:04d}-{ctx.scan_id[:8]}"
            evidence.append(Evidence(
                evidence_id=evidence_id,
                type="string_match",
                source_file=item["source"],
                extractor=self.__class__.__name__,
                snippet=item["content"],
                matched_pattern=item["match"],
                redacted=False,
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
                location=FindingLocation(file=item["source"], path=item["type"]),
                evidence=[evidence_id],
                recommendation="移除客户端硬编码凭据，改用服务端短期令牌或 Android Keystore，并轮换已暴露密钥。",
                cwe=["CWE-798"],
            ))

        data = {
            "total_strings": len(corpus),
            "suspicious_count": len(suspicious),
            "high_risk_count": len(high_items),
            "suspicious_items": suspicious,
            "high_risk_items": high_items,
            "has_secrets": bool(suspicious),
            "strings_attachment": strings_attachment,
            "display_limit": 999999,
        }
        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(suspicious),
            summary=(
                f"{len(suspicious)} 项可疑"
                + (f"（{len(high_items)} 项高危）" if high_items else "")
            ),
            findings=findings,
            evidence=evidence,
            artifacts=artifacts,
        )

    @staticmethod
    def _corpus(ctx: ScanContext):
        for value in filtered_values(ctx, ctx.dex_strings):
            yield "classes*.dex", str(value)
        for source, value in zip(ctx.resource_string_sources, ctx.resource_strings):
            if is_whitelisted(ctx, str(value)):
                continue
            yield source, str(value)
        for value in ctx.native_strings:
            yield "lib/*.so", str(value)

    @staticmethod
    def _skip_value(value: str) -> bool:
        if len(value) < 10:
            return True
        if value.startswith("L") and value.endswith(";"):
            return True
        if value.startswith("(") and ")" in value and value.endswith(";"):
            return True
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value):
            return True
        return bool(re.fullmatch(r"[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)+", value))

    @staticmethod
    def _render_string_dump(
        ctx: ScanContext,
        corpus: list[tuple[str, str]],
        suspicious_count: int,
    ) -> str:
        lines = [
            "# DEX/资源/Native 字符串全量导出",
            f"# APK: {ctx.target_path}",
            f"# 总字符串数: {len(corpus)}",
            f"# 可疑项: {suspicious_count}",
            "#" * 60,
        ]
        last_source = None
        for source, value in corpus:
            if source != last_source:
                lines.extend(["", f"## {source}"])
                last_source = source
            lines.append(value)
        return "\n".join(lines) + "\n"
