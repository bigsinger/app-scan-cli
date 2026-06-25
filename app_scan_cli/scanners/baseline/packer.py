from __future__ import annotations
import re

from app_scan_cli.core.rule_assets import load_rule_file
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.scanners.baseline.whitelist import filtered_values


PACKER_RULES = load_rule_file("packer_rules.json")


def detect_packers(files, manifest, dex_strings, native_libs) -> dict:
    """Detect packers/protectors using root-level JSON rule packs."""
    shell_rules = PACKER_RULES.get("shell_rules", [])
    class_shell_rules = PACKER_RULES.get("class_shell_rules", [])
    regex_rules = PACKER_RULES.get("regex_rules", [])
    anti_debug_indicators = PACKER_RULES.get("anti_debug_indicators", [])
    anti_hook_indicators = PACKER_RULES.get("anti_hook_indicators", [])

    file_paths = set()
    file_names = set()
    for item in files:
        name = str(item.get("name", ""))
        file_paths.add(name.lower())
        file_names.add(name.split("/")[-1].lower() if "/" in name else name.lower())

    so_names = {str(lib.get("name", "")).lower() for lib in native_libs}
    detected = {}

    for so_name in so_names:
        for rule in shell_rules:
            pattern = str(rule.get("pattern", ""))
            packer_name = str(rule.get("label", ""))
            if pattern.lower() in so_name and packer_name:
                detected.setdefault(packer_name, {"source": f"so:{so_name}", "pattern": pattern})
                break

    for fp in file_paths:
        for rule in shell_rules:
            pattern = str(rule.get("pattern", ""))
            packer_name = str(rule.get("label", ""))
            if pattern.lower() in fp and packer_name:
                detected.setdefault(packer_name, {"source": f"file:{fp}", "pattern": pattern})
                break

    for fp in file_paths:
        for rule in regex_rules:
            pattern = str(rule.get("pattern", ""))
            packer_name = str(rule.get("label", ""))
            try:
                if pattern and packer_name and re.search(pattern, fp):
                    detected.setdefault(packer_name, {"source": f"regex:{pattern}", "pattern": pattern})
            except re.error:
                pass

    basic = manifest.get("basic", {}) if isinstance(manifest, dict) else {}
    app_class = str(basic.get("application_class", ""))
    if app_class:
        for rule in class_shell_rules:
            class_pattern = str(rule.get("pattern", ""))
            packer_name = str(rule.get("label", ""))
            if class_pattern and packer_name and (
                class_pattern in app_class or class_pattern.replace(".", "/") in app_class
            ):
                detected.setdefault(packer_name, {"source": f"manifest:{app_class}", "pattern": class_pattern})

    android_strings_lower = [str(value).lower() for value in dex_strings[:1000]]
    all_strings_text = " ".join(android_strings_lower)
    for rule in class_shell_rules:
        class_pattern = str(rule.get("pattern", ""))
        packer_name = str(rule.get("label", ""))
        search = class_pattern.lower().replace(".", "/")
        if search and packer_name and search in all_strings_text:
            detected.setdefault(packer_name, {"source": "DEX 字符串池", "pattern": class_pattern})

    anti_debug_found = [
        str(indicator)
        for indicator in anti_debug_indicators
        if str(indicator).lower() in all_strings_text
    ]
    anti_hook_found = [
        str(indicator)
        for indicator in anti_hook_indicators
        if str(indicator).lower() in all_strings_text
    ]

    so_stripped_count = sum(1 for lib in native_libs if int(lib.get("size", 0) or 0) < 50000)

    return {
        "packers": detected,
        "packer_list": list(detected.keys()),
        "anti_debug_indicators": sorted(set(anti_debug_found)),
        "anti_hook_indicators": sorted(set(anti_hook_found)),
        "has_anti_debug": bool(anti_debug_found),
        "has_anti_hook": bool(anti_hook_found),
        "so_stripped_count": so_stripped_count,
        "covered_packers": [rule.get("label") for rule in shell_rules + class_shell_rules if rule.get("label")],
    }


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

        findings, evidence = self._build_findings(ctx, result)
        concern_count = len(packers) + int(anti_debug) + int(anti_hook)

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=max(len(packers), 1),
            summary=f"{'检测到加固: ' + ', '.join(packers) if packers else '未检测到已知加固'} | {concern_count} 个关注项",
            findings=findings,
            evidence=evidence,
        )

    def _build_findings(self, ctx: ScanContext, result: dict):
        findings = []
        evidence = []

        for index, (packer_name, detail) in enumerate(result.get("packers", {}).items(), start=1):
            evidence_id = f"evidence.packer.{ctx.scan_id}.{index}"
            source = str(detail.get("source", ""))
            pattern = str(detail.get("pattern", ""))
            evidence.append(
                Evidence(
                    evidence_id=evidence_id,
                    type="file_entry" if source.startswith("file:") else "so_symbol" if source.startswith("so:") else "manifest_node",
                    source_file=source,
                    extractor="packer-rules",
                    snippet=f"{packer_name}: {source}",
                    matched_pattern=pattern,
                    confidence=0.9,
                    context="加固/保护壳特征",
                )
            )
            findings.append(
                Finding(
                    finding_id=f"packer.detected.{ctx.scan_id}.{index}",
                    title=f"检测到加固/保护壳：{packer_name}",
                    description=f"样本命中 {packer_name} 加固或保护壳特征，静态 DEX/资源可见性可能受影响。",
                    severity="high",
                    confidence=0.9,
                    category="anti_analysis",
                    rule_id="packer.known_shell",
                    rule_version="2026.06.25",
                    source="static",
                    location=FindingLocation(path=source),
                    evidence=[evidence_id],
                    recommendation="结合脱壳、动态行为和签名来源复核；静态扫描结果应按降级结果理解。",
                    tags=["packer", "anti-analysis"],
                    raw_data={"packer": packer_name, "detail": detail},
                )
            )

        if result.get("has_anti_debug"):
            evidence_id = f"evidence.packer.{ctx.scan_id}.anti_debug"
            indicators = sorted(set(result.get("anti_debug_indicators", [])))
            evidence.append(
                Evidence(
                    evidence_id=evidence_id,
                    type="dex_string",
                    source_file="DEX 字符串池",
                    extractor="packer-rules",
                    snippet=", ".join(indicators),
                    matched_pattern="anti_debug",
                    confidence=0.82,
                    context="反调试字符串线索",
                )
            )
            findings.append(
                Finding(
                    finding_id=f"packer.anti_debug.{ctx.scan_id}",
                    title="检测到反调试线索",
                    description="样本字符串中出现反调试或进程自检相关特征。",
                    severity="medium",
                    confidence=0.82,
                    category="anti_analysis",
                    rule_id="packer.anti_debug",
                    rule_version="2026.06.25",
                    source="dex",
                    location=FindingLocation(path="DEX 字符串池"),
                    evidence=[evidence_id],
                    recommendation="动态分析时使用隔离设备并准备反调试绕过或日志回退方案。",
                    tags=["anti-debug"],
                )
            )

        if result.get("has_anti_hook"):
            evidence_id = f"evidence.packer.{ctx.scan_id}.anti_hook"
            indicators = sorted(set(result.get("anti_hook_indicators", [])))
            evidence.append(
                Evidence(
                    evidence_id=evidence_id,
                    type="dex_string",
                    source_file="DEX 字符串池",
                    extractor="packer-rules",
                    snippet=", ".join(indicators),
                    matched_pattern="anti_hook",
                    confidence=0.82,
                    context="反 Hook/Frida/Xposed 字符串线索",
                )
            )
            findings.append(
                Finding(
                    finding_id=f"packer.anti_hook.{ctx.scan_id}",
                    title="检测到反 Hook / 反注入线索",
                    description="样本字符串中出现 Frida、Xposed、Substrate 等 Hook 对抗特征。",
                    severity="medium",
                    confidence=0.82,
                    category="anti_analysis",
                    rule_id="packer.anti_hook",
                    rule_version="2026.06.25",
                    source="dex",
                    location=FindingLocation(path="DEX 字符串池"),
                    evidence=[evidence_id],
                    recommendation="动态分析时记录加载链路和 native 检测点，避免仅依赖 Hook 注入。",
                    tags=["anti-hook", "anti-analysis"],
                )
            )

        return findings, evidence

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
