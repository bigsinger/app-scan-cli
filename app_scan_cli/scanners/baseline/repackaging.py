from __future__ import annotations

from dataclasses import dataclass

from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.ioc import IOC
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner


SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class IndicatorRule:
    rule_id: str
    severity: str
    indicator_type: str
    pattern: str
    description: str
    source: str = "mixed"
    confidence: float = 0.85
    boundary: bool = False


RULES = [
    IndicatorRule(
        "repackaging.signature_killer_so",
        "critical",
        "file",
        "libsignaturekiller.so",
        "检测到 ApkSignatureKillerEx 的 native 签名绕过库。",
        "file",
        0.98,
    ),
    IndicatorRule(
        "repackaging.signature_killer_project",
        "critical",
        "string",
        "ApkSignatureKillerEx",
        "检测到 ApkSignatureKillerEx 项目标识。",
        "string",
        0.96,
    ),
    IndicatorRule(
        "repackaging.signature_killer_url",
        "critical",
        "url",
        "github.com/L-JINBIN/ApkSignatureKillerEx",
        "检测到 ApkSignatureKillerEx 项目 URL。",
        "string",
        0.98,
    ),
    IndicatorRule(
        "repackaging.signature_killer_legacy_url",
        "high",
        "url",
        "github.com/L-JINBIN/ApkSignatureKiller",
        "检测到 ApkSignatureKiller 项目 URL。",
        "string",
        0.92,
        True,
    ),
    IndicatorRule(
        "repackaging.pms_hook_application",
        "high",
        "class",
        "PmsHookApplication",
        "检测到通过 Application 注入的 PackageManager 签名 Hook 入口。",
        "class",
        0.92,
    ),
    IndicatorRule(
        "repackaging.binmt_signature_package",
        "high",
        "class",
        "cc.binmt.signature",
        "检测到 MT 去签相关包名特征。",
        "class",
        0.9,
    ),
    IndicatorRule(
        "repackaging.embedded_original_apk",
        "high",
        "file",
        "origin.apk",
        "检测到疑似被二次打包壳携带的原始 APK。",
        "file",
        0.9,
    ),
    IndicatorRule(
        "repackaging.embedded_original_apk_alt",
        "high",
        "file",
        "original.apk",
        "检测到疑似被二次打包壳携带的原始 APK。",
        "file",
        0.9,
    ),
    IndicatorRule(
        "repackaging.signature_api",
        "medium",
        "api",
        "getPackageInfo",
        "检测到 PackageManager 包信息查询，需结合 signatures/signingInfo 判断是否签名校验或绕过。",
        "string",
        0.55,
    ),
    IndicatorRule(
        "repackaging.get_signatures_flag",
        "medium",
        "api",
        "GET_SIGNATURES",
        "检测到旧版签名查询 flag。",
        "string",
        0.62,
    ),
    IndicatorRule(
        "repackaging.package_info_signatures",
        "medium",
        "api",
        "PackageInfo.signatures",
        "检测到旧版 PackageInfo.signatures 字段引用。",
        "string",
        0.65,
    ),
    IndicatorRule(
        "repackaging.pm_signature_class",
        "medium",
        "api",
        "android.content.pm.Signature",
        "检测到 Android 签名类引用。",
        "string",
        0.62,
    ),
    IndicatorRule(
        "repackaging.signing_info",
        "medium",
        "api",
        "signingInfo",
        "检测到新版签名信息字段引用。",
        "string",
        0.55,
    ),
]


class RepackagingScanner(BaseScanner):
    section_id = "repackaging"
    section_name = "二次打包 / 签名绕过检测"

    def scan(self, ctx: ScanContext) -> ScanSection:
        indicators = []
        evidence = []
        iocs = []

        file_values = [self._norm_file(item.get("name", "")) for item in ctx.files]
        class_values = self._class_values(ctx)
        string_values = self._string_values(ctx)
        manifest_values = self._manifest_values(ctx)

        sources = {
            "file": file_values,
            "class": class_values,
            "string": string_values,
            "manifest": manifest_values,
        }

        seen = set()
        for rule in RULES:
            values = self._values_for_rule(rule, sources)
            for value, source in values:
                key = (rule.rule_id, value)
                if key in seen:
                    continue
                seen.add(key)
                indicator = self._indicator(rule, value, source)
                indicators.append(indicator)
                evidence.append(self._evidence(indicator, len(evidence) + 1))
                if rule.indicator_type in {"file", "class", "url"}:
                    iocs.append(self._ioc(indicator, len(iocs) + 1))

        combined = self._combined_signature_hook_indicator(ctx, string_values, class_values)
        if combined and (combined["rule_id"], combined["value"]) not in seen:
            indicators.append(combined)
            evidence.append(self._evidence(combined, len(evidence) + 1))

        embedded_apks = [
            item for item in file_values
            if item.lower().endswith(".apk") and item.lower() != "androidmanifest.xml"
        ]
        for value in embedded_apks:
            key = ("repackaging.embedded_apk_generic", value)
            if key in seen:
                continue
            seen.add(key)
            indicator = {
                "rule_id": "repackaging.embedded_apk_generic",
                "severity": "medium",
                "type": "file",
                "value": value,
                "source": "file",
                "description": "APK 内嵌另一个 APK，可能是二次打包壳、分包或动态释放载荷。",
                "confidence": 0.72,
            }
            indicators.append(indicator)
            evidence.append(self._evidence(indicator, len(evidence) + 1))
            iocs.append(self._ioc(indicator, len(iocs) + 1))

        indicators.sort(key=lambda item: (SEVERITY_RANK.get(item["severity"], 9), item["type"], item["value"]))
        score = self._score(indicators)
        risk_level = self._risk_level(score, indicators)
        findings = []
        if indicators and risk_level in {"critical", "high", "medium"}:
            findings.append(
                Finding(
                    finding_id="repackaging.risk",
                    title=f"疑似二次打包或签名绕过特征（{risk_level.upper()}）",
                    description=f"命中 {len(indicators)} 条二次打包/签名绕过线索，最高风险为 {risk_level}。",
                    severity=risk_level,
                    confidence=min(0.99, 0.45 + score / 120),
                    category="repackaging",
                    rule_id="repackaging.composite",
                    rule_version="2026.06.25",
                    source="static",
                    location=FindingLocation(path=indicators[0]["value"] if indicators else ""),
                    evidence=[item.evidence_id for item in evidence[:12]],
                    recommendation="复核签名证书来源、Application 注入链、内嵌原始 APK 与签名 Hook 逻辑；对业务侧应拒绝非官方签名包。",
                    tags=["repackaging", "signature-bypass", "supply-chain"],
                    raw_data={"score": score, "risk_level": risk_level, "indicators": indicators[:50]},
                )
            )

        data = {
            "risk_level": risk_level,
            "score": score,
            "indicator_count": len(indicators),
            "indicators": indicators,
            "summary": self._summary(indicators),
        }

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(indicators),
            summary=f"{risk_level.upper()} · {len(indicators)} 条线索" if indicators else "未命中二次打包特征",
            findings=findings,
            evidence=evidence,
            iocs=iocs,
        )

    @staticmethod
    def _norm_file(value: str) -> str:
        return str(value).replace("\\", "/").strip("/")

    @staticmethod
    def _class_values(ctx: ScanContext) -> list[str]:
        values = []
        for raw in ctx.dex_classes:
            text = str(raw).strip("L;").replace("/", ".")
            values.append(text)
        for raw in ctx.dex_methods:
            values.append(str(raw).strip("L;").replace("/", "."))
        return values

    @staticmethod
    def _string_values(ctx: ScanContext) -> list[str]:
        values = []
        values.extend(str(value) for value in ctx.dex_strings)
        values.extend(str(value) for value in ctx.native_strings)
        values.extend(str(value) for value in ctx.resource_strings)
        return values

    @staticmethod
    def _manifest_values(ctx: ScanContext) -> list[str]:
        basic = ctx.manifest.get("basic", {}) if isinstance(ctx.manifest, dict) else {}
        values = [
            str(basic.get("application_class", "")),
            str(ctx.manifest.get("launch_activity", "")) if isinstance(ctx.manifest, dict) else "",
            str(ctx.manifest_xml or ""),
        ]
        return [value for value in values if value]

    def _values_for_rule(self, rule: IndicatorRule, sources: dict[str, list[str]]) -> list[tuple[str, str]]:
        if rule.indicator_type == "file":
            haystack = sources["file"]
        elif rule.indicator_type == "class":
            haystack = sources["class"] + sources["manifest"]
        elif rule.indicator_type in {"string", "url", "api"}:
            haystack = sources["string"] + sources["class"] + sources["manifest"]
        else:
            haystack = sources["string"]

        needle = rule.pattern.lower()
        matches = []
        for value in haystack:
            text = str(value)
            if self._contains(text.lower(), needle, boundary=rule.boundary):
                matches.append((text[:500], rule.source))
        return matches

    @staticmethod
    def _contains(value: str, needle: str, *, boundary: bool = False) -> bool:
        index = value.find(needle)
        if index < 0:
            return False
        if not boundary:
            return True
        before = value[index - 1] if index > 0 else ""
        after_index = index + len(needle)
        after = value[after_index] if after_index < len(value) else ""
        return not before.isalnum() and not after.isalnum()

    @staticmethod
    def _indicator(rule: IndicatorRule, value: str, source: str) -> dict:
        return {
            "rule_id": rule.rule_id,
            "severity": rule.severity,
            "type": rule.indicator_type,
            "value": value,
            "source": source,
            "description": rule.description,
            "confidence": rule.confidence,
        }

    @staticmethod
    def _combined_signature_hook_indicator(
        ctx: ScanContext,
        string_values: list[str],
        class_values: list[str],
    ) -> dict | None:
        corpus = "\n".join(string_values + class_values + [ctx.manifest_xml or ""])
        lower = corpus.lower()
        has_package_info = "getpackageinfo" in lower
        has_signature_field = any(
            marker in lower
            for marker in (
                "get_signatures",
                "getsigningcertificates",
                "packageinfo.signatures",
                "android.content.pm.signature",
                "signinginfo",
            )
        )
        has_package_manager = "packagemanager" in lower or "android.content.pm" in lower
        if has_package_info and has_signature_field and has_package_manager:
            return {
                "rule_id": "repackaging.signature_query_hook_combo",
                "severity": "high",
                "type": "api-combo",
                "value": "PackageManager.getPackageInfo + signatures/signingInfo",
                "source": "dex/string",
                "description": "同时出现 PackageManager 签名查询 API 与签名字段，结合其他线索可指向签名校验或签名绕过链路。",
                "confidence": 0.82,
            }
        return None

    @staticmethod
    def _evidence(indicator: dict, index: int) -> Evidence:
        return Evidence(
            evidence_id=f"evidence.repackaging.{index}",
            type=indicator["type"],
            source_file=indicator.get("source", ""),
            extractor="repackaging-scanner",
            snippet=str(indicator["value"]),
            matched_pattern=indicator["rule_id"],
            confidence=float(indicator.get("confidence", 0.8)),
            context=indicator.get("description", ""),
        )

    @staticmethod
    def _ioc(indicator: dict, index: int) -> IOC:
        return IOC(
            ioc_id=f"ioc.repackaging.{index}",
            type=indicator["type"],
            value=str(indicator["value"]),
            category="repackaging",
            source=indicator.get("source", "static"),
            confidence=float(indicator.get("confidence", 0.8)),
            extra={"rule_id": indicator["rule_id"], "severity": indicator["severity"]},
        )

    @staticmethod
    def _score(indicators: list[dict]) -> int:
        weights = {"critical": 45, "high": 28, "medium": 12, "low": 5, "info": 1}
        return min(100, sum(weights.get(item.get("severity", "info"), 1) for item in indicators))

    @staticmethod
    def _risk_level(score: int, indicators: list[dict]) -> str:
        if any(item.get("severity") == "critical" for item in indicators) or score >= 75:
            return "critical"
        if score >= 40:
            return "high"
        if score >= 15:
            return "medium"
        if score > 0:
            return "low"
        return "info"

    @staticmethod
    def _summary(indicators: list[dict]) -> dict[str, int]:
        result: dict[str, int] = {}
        for indicator in indicators:
            key = str(indicator.get("severity", "info"))
            result[key] = result.get(key, 0) + 1
        return result
