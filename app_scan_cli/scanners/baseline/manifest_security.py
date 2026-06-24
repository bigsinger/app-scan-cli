from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.scanners.base import BaseScanner


class ManifestSecurityScanner(BaseScanner):
    section_id = "manifest_security"
    section_name = "Manifest 安全画像"

    def scan(self, ctx: ScanContext) -> ScanSection:
        basic = ctx.manifest.get("basic", {})
        findings = []

        checks = {
            "debuggable": basic.get("debuggable", "false"),
            "allow_backup": basic.get("allow_backup", "false"),
            "uses_cleartext_traffic": basic.get("uses_cleartext_traffic", "false"),
            "network_security_config": basic.get("network_security_config", ""),
        }

        data = {}
        concerns = 0

        for key, val in checks.items():
            severity = "low"
            if key == "debuggable" and val == "true":
                severity = "critical"
                concerns += 1
                findings.append(Finding(
                    finding_id=f"FIND-MANIFEST-DEBUG-{ctx.scan_id[:8]}",
                    title="应用可调试 (debuggable=true)",
                    description="应用设置了 debuggable=true，可能导致代码注入和调试攻击。",
                    severity="critical", category="manifest_security", source="static_manifest",
                ))
            elif key == "allow_backup" and val == "true":
                severity = "medium"
                concerns += 1
            elif key == "uses_cleartext_traffic" and val == "true":
                severity = "high"
                concerns += 1
                findings.append(Finding(
                    finding_id=f"FIND-MANIFEST-CLEARTEXT-{ctx.scan_id[:8]}",
                    title="允许 HTTP 明文流量",
                    description="Manifest 设置 usesCleartextTraffic=true。",
                    severity="high", category="manifest_security", source="static_manifest",
                ))

            data[key] = {"value": val, "severity": severity, "concern": severity != "low"}

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data={"checks": data, "concern_count": concerns},
            items_count=len(checks),
            summary=f"{concerns} 个关注项" if concerns else "全部正常",
        )
