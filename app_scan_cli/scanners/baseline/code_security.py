from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable
import re

from app_scan_cli.core.rule_assets import load_rule_list
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.scanners.baseline.whitelist import filtered_values, is_whitelisted


@dataclass(frozen=True)
class CapabilityRule:
    rule_id: str
    name: str
    category: str
    severity: str
    patterns: tuple[str, ...]
    description: str
    recommendation: str
    cwe: tuple[str, ...] = ()


def _load_capability_rules() -> tuple[CapabilityRule, ...]:
    rules = []
    for raw in load_rule_list("code_security_rules.json", "capabilities"):
        rules.append(CapabilityRule(
            rule_id=str(raw.get("rule_id", "")),
            name=str(raw.get("name", "")),
            category=str(raw.get("category", "")),
            severity=str(raw.get("severity", "info")),
            patterns=tuple(str(value) for value in raw.get("patterns", [])),
            description=str(raw.get("description", "")),
            recommendation=str(raw.get("recommendation", "")),
            cwe=tuple(str(value) for value in raw.get("cwe", [])),
        ))
    return tuple(rule for rule in rules if rule.rule_id and rule.patterns)


CAPABILITY_RULES = _load_capability_rules()


class CodeSecurityScanner(BaseScanner):
    section_id = "code_security"
    section_name = "代码安全能力与风险线索"

    def scan(self, ctx: ScanContext) -> ScanSection:
        corpus = list(self._corpus(ctx))
        findings = []
        evidence = []
        capabilities = []

        for index, rule in enumerate(CAPABILITY_RULES, start=1):
            matches = []
            for pattern in rule.patterns:
                regex = re.compile(pattern, re.IGNORECASE)
                for source, value in corpus:
                    match = regex.search(value)
                    if match:
                        matches.append({
                            "source": source,
                            "pattern": match.group(0),
                            "snippet": self._snippet(value),
                        })
                        break
            if not matches:
                continue

            confidence = min(0.95, 0.68 + 0.08 * len(matches))
            capabilities.append({
                "rule_id": rule.rule_id,
                "name": rule.name,
                "category": rule.category,
                "severity": rule.severity,
                "confidence": round(confidence, 2),
                "matches": matches[:5],
            })
            evidence_id = f"EVID-CODE-{index:04d}-{ctx.scan_id[:8]}"
            first = matches[0]
            evidence.append(Evidence(
                evidence_id=evidence_id,
                type="code_pattern",
                source_file=first["source"],
                extractor=self.__class__.__name__,
                snippet=first["snippet"],
                matched_pattern=first["pattern"],
                confidence=confidence,
            ))
            findings.append(Finding(
                finding_id=f"FIND-CODE-{index:04d}-{ctx.scan_id[:8]}",
                title=f"发现{rule.name}线索",
                description=rule.description,
                severity=rule.severity,
                confidence=confidence,
                category=rule.category,
                rule_id=rule.rule_id,
                rule_version="2026.06.24",
                source="static_dex_resource_native",
                location=FindingLocation(file=first["source"], path=first["pattern"]),
                evidence=[evidence_id],
                recommendation=rule.recommendation,
                cwe=list(rule.cwe),
                tags=["code-security", "baseline"],
            ))

        capabilities.sort(
            key=lambda item: (
                self._severity_rank(item["severity"]),
                -item["confidence"],
                item["name"],
            )
        )
        category_summary = {}
        for capability in capabilities:
            category = capability["category"]
            category_summary[category] = category_summary.get(category, 0) + 1

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data={
                "capability_count": len(capabilities),
                "category_summary": category_summary,
                "capabilities": capabilities,
                "coverage_note": "规则基于静态字符串与符号线索，命中表示需要上下文复核，不等同于已证实漏洞。",
            },
            items_count=len(capabilities),
            summary=f"识别 {len(capabilities)} 类代码能力/风险线索",
            findings=findings,
            evidence=evidence,
        )

    @staticmethod
    def _corpus(ctx: ScanContext) -> Iterable[tuple[str, str]]:
        for value in filtered_values(ctx, ctx.dex_strings):
            yield "DEX 字符串池", str(value)
        for value in filtered_values(ctx, ctx.dex_classes):
            yield "DEX classes", str(value)
        for value in filtered_values(ctx, ctx.dex_methods):
            yield "DEX methods", str(value)
        for source, value in zip(ctx.resource_string_sources, ctx.resource_strings):
            if is_whitelisted(ctx, str(value)):
                continue
            yield source, str(value)
        for value in ctx.native_strings:
            yield "Native 字符串池", str(value)

    @staticmethod
    def _snippet(value: str) -> str:
        return " ".join(value.split())

    @staticmethod
    def _severity_rank(severity: str) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(str(severity), 9)
