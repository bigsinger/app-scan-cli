from __future__ import annotations

from collections import defaultdict
from math import log2
from typing import Iterable
import base64
import binascii
import re

from app_scan_cli.core.rule_assets import load_rule_list
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.scanners.baseline.whitelist import filtered_values, is_whitelisted


ALGORITHM_RULES = load_rule_list("cryptography_rules.json", "algorithms")

TRANSFORMATION_PATTERN = re.compile(
    r"\b(?:AES|DESede|DES|RSA|ChaCha20|SM4)/(?:ECB|CBC|CTR|GCM|CCM|CFB|OFB|NONE)"
    r"(?:/[A-Za-z0-9_-]+)?\b",
    re.IGNORECASE,
)
BASE64_PATTERN = re.compile(r"^(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")
HEX_PATTERN = re.compile(r"^(?:[0-9A-Fa-f]{2}){16,}$")
JWT_PATTERN = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")


WEAK_RULES = load_rule_list("cryptography_rules.json", "weak_rules")


class CryptographyScanner(BaseScanner):
    section_id = "cryptography"
    section_name = "加解密算法与编码识别"

    def scan(self, ctx: ScanContext) -> ScanSection:
        corpus = list(self._corpus(ctx))
        algorithms: dict[str, dict] = {}
        transformations = set()

        for rule in ALGORITHM_RULES:
            name = str(rule.get("name", ""))
            family = str(rule.get("family", ""))
            pattern = str(rule.get("pattern", ""))
            regex = re.compile(pattern, re.IGNORECASE)
            matches = []
            sources = set()
            for source, value in corpus:
                if regex.search(value):
                    matches.append(self._safe_snippet(value))
                    sources.add(source)
                    if len(matches) >= 8:
                        break
            if matches:
                algorithms[name] = {
                    "name": name,
                    "family": family,
                    "match_count": len(matches),
                    "sources": sorted(sources),
                    "examples": matches[:3],
                }

        for _source, value in corpus:
            transformations.update(match.group(0) for match in TRANSFORMATION_PATTERN.finditer(value))

        encoded_items = self._detect_encoded_values(corpus)
        findings, evidence = self._build_findings(ctx, corpus)
        family_counts: dict[str, int] = defaultdict(int)
        for item in algorithms.values():
            family_counts[item["family"]] += 1

        data = {
            "algorithm_count": len(algorithms),
            "algorithms": sorted(
                algorithms.values(),
                key=lambda item: (item["family"], item["name"]),
            ),
            "family_summary": dict(sorted(family_counts.items())),
            "transformations": sorted(transformations),
            "encoded_value_count": len(encoded_items),
            "encoded_values": sorted(
                encoded_items,
                key=lambda item: (item.get("type", ""), item.get("source", ""), item.get("length", 0)),
            ),
            "display_limit": 999999,
            "weak_configuration_count": len(findings),
            "coverage_note": "基于 DEX、资源与 Native 可打印字符串进行静态识别，不执行未知密文或应用代码。",
        }
        summary = (
            f"识别 {len(algorithms)} 类算法/密钥设施，"
            f"{len(transformations)} 个 transformation，"
            f"{len(encoded_items)} 个编码值线索"
        )
        if findings:
            summary += f"，{len(findings)} 个弱算法/配置关注项"

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(algorithms) + len(encoded_items),
            summary=summary,
            findings=findings,
            evidence=evidence,
        )

    def _build_findings(
        self,
        ctx: ScanContext,
        corpus: list[tuple[str, str]],
    ) -> tuple[list[Finding], list[Evidence]]:
        findings = []
        evidence = []
        for index, rule in enumerate(WEAK_RULES, start=1):
            regex = re.compile(rule["pattern"], re.IGNORECASE)
            matched = None
            for source, value in corpus:
                match = regex.search(value)
                if match:
                    matched = (source, value, match.group(0))
                    break
            if not matched:
                continue
            source, value, matched_pattern = matched
            evidence_id = f"EVID-CRYPTO-{index:04d}-{ctx.scan_id[:8]}"
            evidence.append(Evidence(
                evidence_id=evidence_id,
                type="crypto_pattern",
                source_file=source,
                extractor=self.__class__.__name__,
                snippet=value,
                matched_pattern=matched_pattern,
                redacted=False,
                confidence=0.86,
            ))
            findings.append(Finding(
                finding_id=f"FIND-CRYPTO-{index:04d}-{ctx.scan_id[:8]}",
                title=rule["title"],
                description="静态语料命中加密算法或配置模式；需要结合调用上下文确认实际用途。",
                severity=rule["severity"],
                confidence=0.86,
                category="cryptography",
                rule_id=rule["rule_id"],
                rule_version="2026.06.24",
                source="static_dex_resource_native",
                location=FindingLocation(file=source, path=matched_pattern),
                evidence=[evidence_id],
                recommendation=rule["recommendation"],
                masvs=["MASVS-CRYPTO"],
                cwe=rule["cwe"],
                tags=["crypto", "baseline"],
            ))
        return findings, evidence

    def _detect_encoded_values(self, corpus: list[tuple[str, str]]) -> list[dict]:
        detected = []
        seen = set()
        for source, value in corpus:
            candidate = value.strip().strip("\"'")
            if not 16 <= len(candidate) <= 4096 or candidate in seen:
                continue
            item = None
            if JWT_PATTERN.fullmatch(candidate):
                item = {"type": "JWT", "confidence": 0.98}
            elif HEX_PATTERN.fullmatch(candidate):
                item = {"type": "Hex", "confidence": 0.92}
            elif BASE64_PATTERN.fullmatch(candidate):
                has_base64_signal = any(
                    char.isdigit() or char in "+/="
                    for char in candidate
                )
                if not has_base64_signal and len(candidate) < 32:
                    continue
                decoded = self._decode_base64(candidate)
                if decoded is not None:
                    printable = self._printable_ratio(decoded)
                    entropy = self._entropy(decoded)
                    if printable < 0.5 and entropy < 4.0:
                        continue
                    item = {
                        "type": "Base64",
                        "confidence": round(0.72 + min(printable, 0.25), 2),
                        "decoded_printable_ratio": round(printable, 2),
                        "decoded_entropy": round(entropy, 2),
                    }
            if item:
                seen.add(candidate)
                item.update({
                    "source": source,
                    "length": len(candidate),
                    "value": candidate,
                    "preview": candidate,
                    "reference_plaintext": self._reference_plaintext(candidate, item["type"]),
                })
                detected.append(item)
                if len(detected) >= 1000:
                    break
        return detected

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
    def _decode_base64(value: str) -> bytes | None:
        try:
            return base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error):
            return None

    @staticmethod
    def _printable_ratio(value: bytes) -> float:
        if not value:
            return 0.0
        printable = sum(1 for byte in value if byte in (9, 10, 13) or 32 <= byte <= 126)
        return printable / len(value)

    @staticmethod
    def _entropy(value: bytes) -> float:
        if not value:
            return 0.0
        counts = defaultdict(int)
        for byte in value:
            counts[byte] += 1
        length = len(value)
        return -sum((count / length) * log2(count / length) for count in counts.values())

    @staticmethod
    def _safe_snippet(value: str) -> str:
        compact = " ".join(value.split())
        return compact[:240]

    @classmethod
    def _reference_plaintext(cls, value: str, value_type: str) -> str:
        decoded: bytes | None = None
        if value_type == "Base64":
            decoded = cls._decode_base64(value)
        elif value_type == "Hex":
            try:
                decoded = binascii.unhexlify(value)
            except (ValueError, binascii.Error):
                decoded = None
        elif value_type == "JWT":
            parts = value.split(".")
            decoded_parts = []
            for part in parts[:2]:
                try:
                    padded = part + "=" * (-len(part) % 4)
                    data = base64.urlsafe_b64decode(padded.encode("ascii"))
                except (ValueError, binascii.Error):
                    continue
                text = cls._decode_text(data)
                if text:
                    decoded_parts.append(text)
            return " | ".join(decoded_parts)[:500]

        if decoded is None:
            return ""
        return cls._decode_text(decoded)[:500]

    @staticmethod
    def _decode_text(value: bytes) -> str:
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            return ""
        if not text or sum(1 for char in text if char.isprintable() or char in "\r\n\t") / max(len(text), 1) < 0.85:
            return ""
        return text
