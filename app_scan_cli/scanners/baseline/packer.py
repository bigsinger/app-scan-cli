from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.models.finding import Finding
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.scanners.baseline.whitelist import filtered_values
from app_scan_cli.rules.packs.packer_rules import detect_packers


class PackerScanner(BaseScanner):
    section_id = "packer"
    section_name = "加固 / 混淆 / 反分析"

    def scan(self, ctx: ScanContext) -> ScanSection:
        result = detect_packers(
            files=ctx.files,
            manifest=ctx.manifest,
            dex_strings=ctx.dex_strings,
            native_libs=ctx.native_libs,
        )

        packers = result["packer_list"]
        anti_debug = result["has_anti_debug"]
        anti_hook = result["has_anti_hook"]
        anti_debug_indicators = result["anti_debug_indicators"]
        anti_hook_indicators = result["anti_hook_indicators"]
        covered_packers = list(set(result["covered_packers"]))

        data = {
            "packer_detected": packers,
            "packer_name": " / ".join(packers) if packers else "未命中已知加固特征",
            "packer_details": result["packers"],
            "anti_debug": anti_debug,
            "anti_debug_indicators": anti_debug_indicators,
            "anti_hook": anti_hook,
            "anti_hook_indicators": anti_hook_indicators,
            "so_stripped": "部分 SO 已 stripped" if result["so_stripped_count"] > len(ctx.native_libs) * 0.3 else "SO 结构正常",
            "dex_protection": self._detect_obfuscation(ctx),
            "covered_packers": sorted(covered_packers),
            "covered_packer_count": len(covered_packers),
        }

        concern_count = len(packers) + int(anti_debug) + int(anti_hook)

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=max(len(packers), 1),
            summary=f"{'检测到加固: ' + ', '.join(packers) if packers else '未检测到已知加固'} | {concern_count} 个关注项",
        )

    def _detect_obfuscation(self, ctx) -> str:
        """Classify obfuscation level based on class naming."""
        classes = filtered_values(ctx, ctx.dex_classes)[:500]
        if not classes:
            return "未知"

        # Count single-letter and short class names (obfuscation indicator)
        short_names = 0
        total = len(classes)
        for c in classes:
            name = c.split("/")[-1] if "/" in c else c
            if len(name) <= 2 and name.isalpha():
                short_names += 1

        ratio = short_names / max(total, 1)
        if ratio > 0.6:
            return "重度混淆 (ProGuard/DexGuard)"
        elif ratio > 0.3:
            return "中度混淆"
        elif ratio > 0.1:
            return "轻度混淆"
        else:
            return "正常（无明显混淆）"
