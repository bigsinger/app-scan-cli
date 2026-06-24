from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.models.finding import Finding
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
        dangerous_count = 0
        special_count = 0
        normal_count = 0

        perm_list = []
        for p in perms:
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
                "max_sdk": p.get("max_sdk", ""),
            })

            if level == "special":
                findings.append(Finding(
                    finding_id=f"FIND-PERM-SPECIAL-{ctx.scan_id[:8]}",
                    title=f"特殊权限: {name}",
                    description=f"应用声明了特殊权限 {name}，需要额外审核。",
                    severity="high", category="permissions", source="static_manifest",
                ))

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
        )
