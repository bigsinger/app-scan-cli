from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable
import re

from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.scanners.baseline.whitelist import filtered_values, is_whitelisted


@dataclass(frozen=True)
class CapabilityRule:
    rule_id: str
    name: str
    category: str
    severity: str
    patterns: tuple[str, ...]
    description: str
    recommendation: str
    cwe: tuple[str, ...] = ()


CAPABILITY_RULES = (
    CapabilityRule(
        "code.dynamic_loading",
        "动态 DEX/代码加载",
        "dynamic_code_loading",
        "high",
        ("DexClassLoader", "InMemoryDexClassLoader", r"\bloadDex\b"),
        "发现运行时加载 DEX 或内存代码的线索，可能用于插件、热修复，也可能扩大供应链和恶意载荷风险。",
        "对动态载荷实施签名校验、固定可信来源和版本回滚保护，禁止从可写目录加载未验证代码。",
        ("CWE-494",),
    ),
    CapabilityRule(
        "code.command_execution",
        "系统命令执行",
        "command_execution",
        "high",
        (r"Runtime(?:;|\.|/).*?\bexec\b", "ProcessBuilder", "/system/bin/sh", r"\bsu\s+-c\b"),
        "发现系统命令或 shell 执行入口，需要确认参数是否可被外部输入影响。",
        "避免拼接 shell 命令；使用结构化 API，并对不可避免的参数实施严格白名单。",
        ("CWE-78",),
    ),
    CapabilityRule(
        "code.insecure_tls",
        "TLS 校验绕过",
        "transport_security",
        "high",
        ("ALLOW_ALL_HOSTNAME_VERIFIER", "TrustAll", "SslErrorHandler.proceed", "setHostnameVerifier"),
        "发现可能放宽证书或主机名校验的实现线索。",
        "使用系统默认 TrustManager/HostnameVerifier；调试绕过代码不得进入发布构建。",
        ("CWE-295",),
    ),
    CapabilityRule(
        "code.webview_file_access",
        "WebView 文件域越权访问",
        "webview",
        "high",
        ("setAllowUniversalAccessFromFileURLs", "setAllowFileAccessFromFileURLs"),
        "发现 WebView 文件 URL 跨域访问配置，可能扩大本地文件和网络资源攻击面。",
        "禁用文件 URL 通用访问；使用 WebViewAssetLoader 提供受控本地内容。",
        ("CWE-749",),
    ),
    CapabilityRule(
        "code.webview_debugging",
        "WebView 调试能力",
        "webview",
        "medium",
        ("setWebContentsDebuggingEnabled",),
        "发现 WebView 调试接口调用，需要确认发布版本是否受构建条件保护。",
        "仅在 debug 构建启用 WebView 调试，并在发布流水线中增加静态检查。",
        ("CWE-489",),
    ),
    CapabilityRule(
        "code.native_injection_hook",
        "Native Hook/进程注入",
        "anti_analysis",
        "high",
        ("PTRACE_ATTACH", "/proc/%d/mem", "frida-gadget", "MSHookFunction", "DobbyHook", "inlineHook"),
        "发现 ptrace、Hook 框架或进程内存访问线索。",
        "确认是否属于授权安全组件；对非预期注入能力进行移除、签名校验和运行时完整性监控。",
        ("CWE-829",),
    ),
    CapabilityRule(
        "privacy.device_identifier",
        "设备标识采集 API",
        "privacy",
        "medium",
        ("getDeviceId", "getImei", "getSubscriberId", "AdvertisingIdClient", "OAID"),
        "发现设备或广告标识采集 API，需要结合权限、调用时机和隐私政策复核。",
        "遵循最小必要原则，在取得合法授权后调用，并提供清晰用途说明和退出机制。",
    ),
    CapabilityRule(
        "privacy.clipboard",
        "剪贴板读取 API",
        "privacy",
        "medium",
        ("getPrimaryClip", "ClipboardManager"),
        "发现剪贴板访问线索，可能接触用户复制的敏感数据。",
        "仅在用户主动操作时读取剪贴板，避免后台轮询，并在隐私说明中披露用途。",
    ),
)


class CodeSecurityScanner(BaseScanner):
    section_id = "code_security"
    section_name = "代码安全能力与风险线索"

    def scan(self, ctx: ScanContext) -> ScanSection:
        corpus = list(self._corpus(ctx))
        findings = []
        evidence = []
        capabilities = []

        for index, rule in enumerate(CAPABILITY_RULES, start=1):
            matches = []
            for pattern in rule.patterns:
                regex = re.compile(pattern, re.IGNORECASE)
                for source, value in corpus:
                    match = regex.search(value)
                    if match:
                        matches.append({
                            "source": source,
                            "pattern": match.group(0),
                            "snippet": self._snippet(value),
                        })
                        break
            if not matches:
                continue

            confidence = min(0.95, 0.68 + 0.08 * len(matches))
            capabilities.append({
                "rule_id": rule.rule_id,
                "name": rule.name,
                "category": rule.category,
                "severity": rule.severity,
                "confidence": round(confidence, 2),
                "matches": matches[:5],
            })
            evidence_id = f"EVID-CODE-{index:04d}-{ctx.scan_id[:8]}"
            first = matches[0]
            evidence.append(Evidence(
                evidence_id=evidence_id,
                type="code_pattern",
                source_file=first["source"],
                extractor=self.__class__.__name__,
                snippet=first["snippet"],
                matched_pattern=first["pattern"],
                confidence=confidence,
            ))
            findings.append(Finding(
                finding_id=f"FIND-CODE-{index:04d}-{ctx.scan_id[:8]}",
                title=f"发现{rule.name}线索",
                description=rule.description,
                severity=rule.severity,
                confidence=confidence,
                category=rule.category,
                rule_id=rule.rule_id,
                rule_version="2026.06.24",
                source="static_dex_resource_native",
                location=FindingLocation(file=first["source"], path=first["pattern"]),
                evidence=[evidence_id],
                recommendation=rule.recommendation,
                cwe=list(rule.cwe),
                tags=["code-security", "baseline"],
            ))

        capabilities.sort(
            key=lambda item: (
                self._severity_rank(item["severity"]),
                -item["confidence"],
                item["name"],
            )
        )
        category_summary = {}
        for capability in capabilities:
            category = capability["category"]
            category_summary[category] = category_summary.get(category, 0) + 1

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data={
                "capability_count": len(capabilities),
                "category_summary": category_summary,
                "capabilities": capabilities,
                "coverage_note": "规则基于静态字符串与符号线索，命中表示需要上下文复核，不等同于已证实漏洞。",
            },
            items_count=len(capabilities),
            summary=f"识别 {len(capabilities)} 类代码能力/风险线索",
            findings=findings,
            evidence=evidence,
        )

    @staticmethod
    def _corpus(ctx: ScanContext) -> Iterable[tuple[str, str]]:
        for value in filtered_values(ctx, ctx.dex_strings):
            yield "classes*.dex", str(value)
        for value in filtered_values(ctx, ctx.dex_classes):
            yield "DEX classes", str(value)
        for value in filtered_values(ctx, ctx.dex_methods):
            yield "DEX methods", str(value)
        for source, value in zip(ctx.resource_string_sources, ctx.resource_strings):
            if is_whitelisted(ctx, str(value)):
                continue
            yield source, str(value)
        for value in ctx.native_strings:
            yield "lib/*.so", str(value)

    @staticmethod
    def _snippet(value: str) -> str:
        return " ".join(value.split())

    @staticmethod
    def _severity_rank(severity: str) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(str(severity), 9)
