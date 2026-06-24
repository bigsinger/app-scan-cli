from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.scanners.baseline.whitelist import is_whitelisted


class ComponentsScanner(BaseScanner):
    section_id = "components"
    section_name = "四大组件与暴露面"

    def scan(self, ctx: ScanContext) -> ScanSection:
        comps = ctx.manifest.get("components", {})
        findings = []
        evidence = []
        exposed = 0
        finding_index = 0

        data = {}
        for key, label in [("activities", "Activity"), ("services", "Service"),
                           ("receivers", "Receiver"), ("providers", "Provider")]:
            items = comps.get(key, [])
            for item in items:
                item["whitelisted"] = is_whitelisted(ctx, item.get("name", ""))
                item["risk_severity"] = self._component_risk(key, item)
                if item.get("exported") == "true" and not item["whitelisted"]:
                    exposed += 1
                    finding_index += 1
                    evidence_id = f"EVID-EXPORTED-{finding_index:04d}-{ctx.scan_id[:8]}"
                    evidence.append(Evidence(
                        evidence_id=evidence_id,
                        type="manifest_node",
                        source_file="AndroidManifest.xml",
                        extractor=self.__class__.__name__,
                        snippet=f'<{label.lower()} android:name="{item.get("name", "")}" android:exported="true">',
                        matched_pattern='android:exported="true"',
                        confidence=0.95,
                    ))
                    findings.append(Finding(
                        finding_id=f"FIND-EXPORTED-{key.upper()[:4]}-{finding_index:04d}-{ctx.scan_id[:8]}",
                        title=f"导出 {label}: {item.get('name', '')}",
                        description=f"{label} {item.get('name', '')} 设置 exported=true，可能扩大攻击面。",
                        severity="medium" if key != "providers" else "high",
                        category="attack_surface", source="static_manifest",
                        rule_id=f"manifest.exported.{label.lower()}",
                        rule_version="2026.06.24",
                        location=FindingLocation(
                            file="AndroidManifest.xml",
                            path=f"application/{label.lower()}",
                            component=item.get("name", ""),
                        ),
                        evidence=[evidence_id],
                        recommendation="确认组件是否必须导出；如必须导出，应增加权限保护、调用方校验和输入验证。",
                        masvs=["MASVS-PLATFORM"],
                    ))

                    intent_filters = item.get("intent_filters", [])
                    if intent_filters:
                        findings[-1].description += " 且包含 intent-filter。"
                        findings[-1].severity = "high"
                        item["risk_severity"] = "high"

            data[key] = {
                "count": len(items),
                "items": sorted(
                    items,
                    key=lambda item: (
                        self._severity_rank(item.get("risk_severity", "info")),
                        item.get("name", ""),
                    ),
                ),
            }

        data["exposed_count"] = exposed
        data["total"] = sum(v["count"] for v in data.values() if isinstance(v, dict) and "count" in v)

        summary = f"{data.get('total', 0)} 项组件"
        if exposed:
            summary += f"，{exposed} 个导出入口"

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=data.get("total", 0),
            summary=summary,
            findings=findings,
            evidence=evidence,
        )

    @staticmethod
    def _component_risk(component_type: str, item: dict) -> str:
        if item.get("whitelisted"):
            return "info"
        if item.get("exported") != "true":
            return "info"
        if component_type == "providers" or item.get("intent_filters"):
            return "high"
        return "medium"

    @staticmethod
    def _severity_rank(severity: str) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(str(severity), 9)
