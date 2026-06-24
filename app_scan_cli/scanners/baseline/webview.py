from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.scanners.baseline.whitelist import filtered_values


class WebViewScanner(BaseScanner):
    section_id = "webview"
    section_name = "WebView / Hybrid 分析"

    def scan(self, ctx: ScanContext) -> ScanSection:
        strings = filtered_values(ctx, ctx.dex_strings)
        classes = filtered_values(ctx, ctx.dex_classes)

        # Detect WebView usage
        has_webview = any("WebView" in c for c in classes)
        js_enabled = any("setJavaScriptEnabled" in s for s in strings)
        js_interface = [s for s in strings if "addJavascriptInterface" in s or "@JavascriptInterface" in s]
        mixed_content = any("setMixedContentMode" in s for s in strings)
        file_access = any("setAllowFileAccess" in s for s in strings)

        # Extract bridge names
        bridge_names = []
        for s in strings:
            if "addJavascriptInterface" in s or "@JavascriptInterface" in s:
                # Try to extract class/interface name
                import re
                m = re.search(r'addJavascriptInterface\(this,\s*["\'](\w+)["\']', s)
                if m:
                    bridge_names.append(m.group(1))
                m2 = re.search(r'@JavascriptInterface.*?class\s+(\w+)', s)
                if m2:
                    bridge_names.append(m2.group(1))

        findings = []
        evidence = []
        if js_interface:
            evidence_id = f"EVID-WEBVIEW-JSBRIDGE-{ctx.scan_id[:8]}"
            evidence.append(Evidence(
                evidence_id=evidence_id,
                type="dex_string",
                source_file="classes*.dex",
                extractor=self.__class__.__name__,
                snippet=str(js_interface[0])[:240],
                matched_pattern="addJavascriptInterface",
                confidence=0.9,
            ))
            findings.append(Finding(
                finding_id=f"FIND-WEBVIEW-JSBRIDGE-{ctx.scan_id[:8]}",
                title="WebView addJavascriptInterface 检测",
                description=f"发现 JavaScript 桥接接口: {', '.join(bridge_names) if bridge_names else '多个'}",
                severity="high", category="webview", source="static_dex",
                rule_id="webview.javascript_interface",
                rule_version="2026.06.24",
                location=FindingLocation(file="classes*.dex", path="addJavascriptInterface"),
                evidence=[evidence_id],
                recommendation="仅向受信任页面暴露最小化接口，校验来源，并避免在低版本 Android 上暴露敏感能力。",
                cwe=["CWE-749"],
            ))

        data = {
            "has_webview": has_webview,
            "javascript_enabled": js_enabled,
            "javascript_interfaces": bridge_names,
            "mixed_content_allowed": mixed_content,
            "file_access_enabled": file_access,
            "findings_count": len(findings),
        }

        concern = sum(1 for v in [js_enabled, bool(js_interface), mixed_content] if v)
        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len([k for k, v in data.items() if isinstance(v, bool) and v]),
            summary=f"{concern} 个关注项" if concern else "未使用 WebView 或配置安全",
            findings=findings,
            evidence=evidence,
        )
