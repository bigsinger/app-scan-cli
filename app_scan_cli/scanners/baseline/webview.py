from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.models.finding import Finding
from app_scan_cli.scanners.base import BaseScanner


class WebViewScanner(BaseScanner):
    section_id = "webview"
    section_name = "WebView / Hybrid 分析"

    def scan(self, ctx: ScanContext) -> ScanSection:
        strings = ctx.dex_strings
        classes = ctx.dex_classes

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
        if js_interface:
            findings.append(Finding(
                finding_id=f"FIND-WEBVIEW-JSBRIDGE-{ctx.scan_id[:8]}",
                title="WebView addJavascriptInterface 检测",
                description=f"发现 JavaScript 桥接接口: {', '.join(bridge_names) if bridge_names else '多个'}",
                severity="high", category="webview", source="static_dex",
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
        )
