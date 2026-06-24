from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.scanners.base import BaseScanner


class ManifestSecurityScanner(BaseScanner):
    section_id = "manifest_security"
    section_name = "Manifest 安全画像"

    def scan(self, ctx: ScanContext) -> ScanSection:
        basic = ctx.manifest.get("basic", {})
        findings = []
        evidence = []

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
                evidence_id = f"EVID-MANIFEST-DEBUG-{ctx.scan_id[:8]}"
                evidence.append(Evidence(
                    evidence_id=evidence_id,
                    type="manifest_node",
                    source_file="AndroidManifest.xml",
                    extractor=self.__class__.__name__,
                    snippet='application android:debuggable="true"',
                    matched_pattern='android:debuggable="true"',
                    confidence=0.98,
                ))
                findings.append(Finding(
                    finding_id=f"FIND-MANIFEST-DEBUG-{ctx.scan_id[:8]}",
                    title="应用可调试 (debuggable=true)",
                    description="应用设置了 debuggable=true，可能导致代码注入和调试攻击。",
                    severity="critical", category="manifest_security", source="static_manifest",
                    rule_id="manifest.application.debuggable",
                    rule_version="2026.06.24",
                    location=FindingLocation(file="AndroidManifest.xml", path="application@debuggable"),
                    evidence=[evidence_id],
                    recommendation="发布版本应明确设置 android:debuggable=false，并检查构建变体配置。",
                    cwe=["CWE-489"],
                ))
            elif key == "allow_backup" and val == "true":
                severity = "medium"
                concerns += 1
            elif key == "uses_cleartext_traffic" and val == "true":
                severity = "high"
                concerns += 1
                evidence_id = f"EVID-MANIFEST-CLEARTEXT-{ctx.scan_id[:8]}"
                evidence.append(Evidence(
                    evidence_id=evidence_id,
                    type="manifest_node",
                    source_file="AndroidManifest.xml",
                    extractor=self.__class__.__name__,
                    snippet='application android:usesCleartextTraffic="true"',
                    matched_pattern='android:usesCleartextTraffic="true"',
                    confidence=0.98,
                ))
                findings.append(Finding(
                    finding_id=f"FIND-MANIFEST-CLEARTEXT-{ctx.scan_id[:8]}",
                    title="允许 HTTP 明文流量",
                    description="Manifest 设置 usesCleartextTraffic=true。",
                    severity="high", category="manifest_security", source="static_manifest",
                    rule_id="manifest.application.cleartext",
                    rule_version="2026.06.24",
                    location=FindingLocation(
                        file="AndroidManifest.xml",
                        path="application@usesCleartextTraffic",
                    ),
                    evidence=[evidence_id],
                    recommendation="默认禁用明文流量，仅对确有需要的域名在网络安全配置中最小化放行。",
                    cwe=["CWE-319"],
                ))

            data[key] = {"value": val, "severity": severity, "concern": severity != "low"}

        data = dict(
            sorted(
                data.items(),
                key=lambda item: self._severity_rank(item[1].get("severity", "info")),
            )
        )

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data={"checks": data, "concern_count": concerns},
            items_count=len(checks),
            summary=f"{concerns} 个关注项" if concerns else "全部正常",
            findings=findings,
            evidence=evidence,
        )

    @staticmethod
    def _severity_rank(severity: str) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(str(severity), 9)
