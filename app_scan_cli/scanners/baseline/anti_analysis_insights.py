from __future__ import annotations

from collections import Counter
import math
import unicodedata

from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner


KNOWN_TOP_LEVEL = {
    "androidmanifest.xml",
    "assets",
    "classes.dex",
    "kotlin",
    "lib",
    "meta-inf",
    "res",
    "resources.arsc",
}


class AntiAnalysisInsightsScanner(BaseScanner):
    section_id = "anti_analysis_insights"
    section_name = "异常结构 / 反侦察洞察"

    def scan(self, ctx: ScanContext) -> ScanSection:
        files = [item for item in ctx.files if not item.get("is_dir")]
        names = [self._normalize_path(item.get("name", "")) for item in files]
        name_counter = Counter(names)
        duplicate_items = [(name, count) for name, count in name_counter.items() if count > 1]
        file_set = set(names)

        shadow_conflicts = Counter()
        suspicious_names = []
        weird_top_levels = []
        for name in names:
            if self._is_suspicious_path(name):
                suspicious_names.append(name)
            top = name.split("/", 1)[0]
            if top and top.casefold() not in KNOWN_TOP_LEVEL and self._is_suspicious_segment(top):
                weird_top_levels.append(top)
            parts = [part for part in name.split("/") if part]
            for length in range(1, len(parts)):
                prefix = "/".join(parts[:length])
                if prefix in file_set:
                    shadow_conflicts[prefix] += 1

        encrypted_entries = [name for name, item in zip(names, files) if item.get("encrypted")]
        manifest_duplicates = name_counter.get("AndroidManifest.xml", 0)
        signature_error = str(ctx.signature.get("error", "") or "")
        verified = str(ctx.signature.get("verified", "unknown"))

        anomalies: list[dict] = []
        if encrypted_entries:
            anomalies.append({
                "type": "zip_encrypted_flag",
                "severity": "high",
                "count": len(encrypted_entries),
                "ratio": len(encrypted_entries) / max(len(files), 1),
                "samples": encrypted_entries[:20],
                "description": "ZIP 条目标记了加密位，可能导致常规解压/反编译工具误判或无法读取。",
            })

        suspicious_ratio = len(suspicious_names) / max(len(files), 1)
        if len(suspicious_names) >= 100 or suspicious_ratio >= 0.05:
            anomalies.append({
                "type": "garbled_or_noise_filenames",
                "severity": "high" if len(suspicious_names) >= 1000 or suspicious_ratio >= 0.2 else "medium",
                "count": len(suspicious_names),
                "ratio": suspicious_ratio,
                "samples": suspicious_names[:20],
                "description": "APK 内存在大量乱码、控制字符或异常非拉丁文件名，常见于反静态分析、拖慢工具或隐藏载荷的结构伪装。",
            })

        if duplicate_items:
            duplicate_samples = [f"{name} × {count}" for name, count in duplicate_items[:20]]
            anomalies.append({
                "type": "duplicate_zip_entries",
                "severity": "high" if manifest_duplicates > 1 else "medium",
                "count": len(duplicate_items),
                "ratio": len(duplicate_items) / max(len(name_counter), 1),
                "samples": duplicate_samples,
                "description": "ZIP 中存在重复路径条目，不同工具可能读取到不同版本，影响 manifest、DEX 或资源解析可信度。",
            })

        if shadow_conflicts:
            anomalies.append({
                "type": "file_directory_shadowing",
                "severity": "high",
                "count": len(shadow_conflicts),
                "ratio": len(shadow_conflicts) / max(len(name_counter), 1),
                "samples": [f"{name}/... × {count}" for name, count in shadow_conflicts.most_common(20)],
                "description": "存在同一路径既作为文件又作为目录前缀的 ZIP 结构冲突，常用于干扰解包器和静态扫描器。",
            })

        if manifest_duplicates > 1:
            anomalies.append({
                "type": "duplicate_manifest",
                "severity": "high",
                "count": manifest_duplicates,
                "ratio": manifest_duplicates / max(len(files), 1),
                "samples": ["AndroidManifest.xml"],
                "description": f"AndroidManifest.xml 出现 {manifest_duplicates} 个重复条目，清单解析结果可能依赖具体工具实现。",
            })

        if verified == "false" and signature_error:
            anomalies.append({
                "type": "signature_or_manifest_integrity_error",
                "severity": "high",
                "count": 1,
                "ratio": 0,
                "samples": [signature_error],
                "description": "apksigner 无法验证签名或报告清单/签名结构异常，样本可能采用伪装、破坏或非标准打包方式。",
            })

        if weird_top_levels:
            top_counter = Counter(weird_top_levels)
            anomalies.append({
                "type": "suspicious_top_level_entries",
                "severity": "medium",
                "count": len(top_counter),
                "ratio": len(top_counter) / max(len(name_counter), 1),
                "samples": [name for name, _count in top_counter.most_common(20)],
                "description": "顶层目录/文件名包含异常字符，可能用于让常规 APK 工具枚举结果失真。",
            })

        risk_score = sum(self._score(item) for item in anomalies)
        risk_level = "critical" if risk_score >= 85 else "high" if risk_score >= 55 else "medium" if risk_score >= 25 else "info"
        anomalies.sort(key=lambda item: self._severity_rank(item["severity"]))
        findings, evidence = self._build_findings(ctx, anomalies)

        data = {
            "risk_level": risk_level,
            "score": min(risk_score, 100),
            "anomaly_count": len(anomalies),
            "total_files": len(files),
            "garbled_filename_count": len(suspicious_names),
            "duplicate_entry_count": len(duplicate_items),
            "file_directory_shadow_count": len(shadow_conflicts),
            "encrypted_entry_count": len(encrypted_entries),
            "items": anomalies,
            "methodology": "基于 ZIP central directory、文件名字符分布、重复条目、文件/目录冲突和 apksigner 结果识别反静态分析结构。",
        }

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(anomalies),
            summary=f"{risk_level.upper()} · {len(anomalies)} 个结构异常",
            findings=findings,
            evidence=evidence,
        )

    @staticmethod
    def _normalize_path(value: str) -> str:
        return str(value or "").replace("\\", "/").strip("/")

    @classmethod
    def _is_suspicious_path(cls, path: str) -> bool:
        return any(cls._is_suspicious_segment(part) for part in path.split("/") if part)

    @classmethod
    def _is_suspicious_segment(cls, segment: str) -> bool:
        stem = segment.rsplit(".", 1)[0]
        if not stem or stem.casefold() in KNOWN_TOP_LEVEL:
            return False
        chars = [char for char in stem if not char.isspace()]
        if not chars:
            return False
        control_count = sum(1 for char in chars if unicodedata.category(char)[0] == "C")
        if control_count:
            return True
        arabic_count = sum(1 for char in chars if "\u0600" <= char <= "\u06ff")
        if arabic_count:
            return True
        non_ascii_noise = sum(1 for char in chars if ord(char) > 127 and not cls._is_cjk(char))
        if non_ascii_noise / max(len(chars), 1) >= 0.35 and len(chars) >= 6:
            return True
        if len(chars) >= 28 and cls._entropy(stem) >= 4.0:
            letters = sum(char.isalpha() for char in chars)
            vowels = sum(char.lower() in "aeiou" for char in chars)
            if letters and vowels / letters < 0.18:
                return True
        return False

    @staticmethod
    def _is_cjk(char: str) -> bool:
        code = ord(char)
        return (
            0x3400 <= code <= 0x4DBF
            or 0x4E00 <= code <= 0x9FFF
            or 0xF900 <= code <= 0xFAFF
        )

    @staticmethod
    def _entropy(value: str) -> float:
        if not value:
            return 0.0
        counts = Counter(value)
        total = len(value)
        return -sum((count / total) * math.log2(count / total) for count in counts.values())

    @staticmethod
    def _score(item: dict) -> int:
        base = {"critical": 45, "high": 32, "medium": 18, "low": 8, "info": 2}.get(item.get("severity"), 2)
        volume_bonus = min(int(item.get("count", 0)) // 1000 * 8, 24)
        return base + volume_bonus

    @staticmethod
    def _severity_rank(severity: str) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(str(severity), 9)

    def _build_findings(self, ctx: ScanContext, anomalies: list[dict]):
        findings = []
        evidence = []
        for index, item in enumerate(anomalies, start=1):
            if item.get("severity") not in {"critical", "high", "medium"}:
                continue
            evidence_id = f"evidence.anti_analysis.{ctx.scan_id}.{index}"
            evidence.append(
                Evidence(
                    evidence_id=evidence_id,
                    type="zip_structure",
                    source_file="APK ZIP central directory",
                    extractor="anti-analysis-insights",
                    snippet=", ".join(str(value) for value in item.get("samples", [])[:5]),
                    matched_pattern=str(item.get("type", "")),
                    confidence=0.84,
                    context=str(item.get("description", "")),
                )
            )
            findings.append(
                Finding(
                    finding_id=f"anti_analysis.structure.{ctx.scan_id}.{index}",
                    title=f"检测到反侦察结构：{item.get('type')}",
                    description=str(item.get("description", "")),
                    severity=str(item.get("severity", "medium")),
                    confidence=0.84,
                    category="anti_analysis",
                    rule_id=f"anti_analysis.{item.get('type')}",
                    rule_version="2026.06.25",
                    source="static",
                    location=FindingLocation(path="APK ZIP central directory"),
                    evidence=[evidence_id],
                    recommendation="优先使用可容忍重复条目/冲突路径的 ZIP 解析链，并将静态扫描结论按降级可信度复核。",
                    tags=["anti-analysis", "zip-structure"],
                    raw_data=item,
                )
            )
        return findings, evidence
