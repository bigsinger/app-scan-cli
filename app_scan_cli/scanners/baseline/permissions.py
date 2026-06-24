from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.scanners.base import BaseScanner


# Rough classification of Android permissions
DANGEROUS = {
    "camera", "record_audio", "access_fine_location", "access_coarse_location",
    "read_external_storage", "write_external_storage", "read_contacts",
    "write_contacts", "read_call_log", "write_call_log", "read_calendar",
    "write_calendar", "send_sms", "read_sms", "receive_sms",
    "body_sensors", "activity_recognition", "access_media_location",
}
SPECIAL = {
    "system_alert_window", "bind_accessibility_service", "request_install_packages",
    "manage_external_storage", "bind_notification_listener_service",
}


class PermissionsScanner(BaseScanner):
    section_id = "permissions"
    section_name = "权限信息"

    def scan(self, ctx: ScanContext) -> ScanSection:
        perms = ctx.manifest.get("permissions", [])
        findings = []
        evidence = []
        dangerous_count = 0
        special_count = 0
        normal_count = 0

        perm_list = []
        risk_order = {"special": 0, "dangerous": 1, "normal": 2}
        for index, p in enumerate(perms, start=1):
            name = p.get("name", "")
            short = name.rsplit(".", 1)[-1].lower() if "." in name else name.lower()
            if short in DANGEROUS:
                level = "dangerous"
                dangerous_count += 1
            elif short in SPECIAL:
                level = "special"
                special_count += 1
            else:
                level = "normal"
                normal_count += 1

            perm_list.append({
                "name": name,
                "protection_level": level,
                "risk_severity": "critical" if level == "special" else "high" if level == "dangerous" else "info",
                "max_sdk": p.get("max_sdk", ""),
            })

            if level == "special":
                suffix = f"{index:04d}"
                evidence_id = f"EVID-PERM-SPECIAL-{suffix}-{ctx.scan_id[:8]}"
                evidence.append(Evidence(
                    evidence_id=evidence_id,
                    type="manifest_node",
                    source_file="AndroidManifest.xml",
                    extractor=self.__class__.__name__,
                    snippet=f'<uses-permission android:name="{name}" />',
                    matched_pattern=name,
                    confidence=0.95,
                ))
                findings.append(Finding(
                    finding_id=f"FIND-PERM-SPECIAL-{suffix}-{ctx.scan_id[:8]}",
                    title=f"特殊权限: {name}",
                    description=f"应用声明了特殊权限 {name}，需要额外审核。",
                    severity="high", category="permissions", source="static_manifest",
                    rule_id="manifest.permission.special",
                    rule_version="2026.06.24",
                    location=FindingLocation(file="AndroidManifest.xml", path="uses-permission"),
                    evidence=[evidence_id],
                    recommendation="确认权限与核心功能的必要性，并在运行时按最小权限原则申请和解释用途。",
                    masvs=["MASVS-PRIVACY"],
                ))

        perm_list.sort(
            key=lambda item: (
                risk_order.get(item["protection_level"], 9),
                item["name"],
            )
        )
        data = {
            "permissions": perm_list,
            "counts": {
                "total": len(perms),
                "dangerous": dangerous_count,
                "special": special_count,
                "normal": normal_count,
            },
        }

        summary = f"共 {len(perms)} 个权限"
        if dangerous_count:
            summary += f"，其中危险权限 {dangerous_count} 个"
        if special_count:
            summary += f"，特殊权限 {special_count} 个"

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(perms),
            summary=summary,
            findings=findings,
            evidence=evidence,
        )
