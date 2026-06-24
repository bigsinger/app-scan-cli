from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner


class BasicInfoScanner(BaseScanner):
    section_id = "basic_identity"
    section_name = "基本信息"

    def scan(self, ctx: ScanContext) -> ScanSection:
        manifest = ctx.manifest.get("basic", {})
        sdk = ctx.manifest.get("sdk", {})

        # Calculate ABI list
        abis = set()
        for lib in ctx.native_libs:
            if lib.get("abi"):
                abis.add(lib["abi"])

        # DEX count
        dex_count = len(ctx.dex_files)

        data = {
            "package_name": manifest.get("package_name", ""),
            "version_name": manifest.get("version_name", ""),
            "version_code": manifest.get("version_code", ""),
            "app_name": manifest.get("app_name", ""),
            "min_sdk": sdk.get("min_sdk", ""),
            "target_sdk": sdk.get("target_sdk", ""),
            "compile_sdk": sdk.get("compile_sdk", ""),
            "application_class": manifest.get("application_class", ""),
            "launch_activity": ctx.manifest.get("launch_activity", ""),
            "allow_backup": manifest.get("allow_backup", ""),
            "native_archs": sorted(abis),
            "dex_count": dex_count,
            "so_count": len(ctx.native_libs),
            "file_size": ctx.target.get("file_size", 0) if hasattr(ctx, "target") else 0,
        }

        summary_parts = []
        if data["package_name"]:
            summary_parts.append(f"包名: {data['package_name']}")
        if data["version_name"]:
            summary_parts.append(f"版本: {data['version_name']}({data['version_code']})")
        if data["min_sdk"]:
            summary_parts.append(f"minSdk: {data['min_sdk']}")

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len([k for k, v in data.items() if v]),
            summary=" · ".join(summary_parts),
        )
