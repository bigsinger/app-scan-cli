from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.scanners.baseline.whitelist import filtered_values


class AppTypeScanner(BaseScanner):
    section_id = "app_type"
    section_name = "App 类型识别"

    def scan(self, ctx: ScanContext) -> ScanSection:
        """Detect app type from various features."""
        types = {}

        # Check for cheat/hack indicators
        if self._has_cheat_indicators(ctx):
            types["cheat_tool"] = self._cheat_confidence(ctx)

        # Check for game
        if self._has_game_indicators(ctx):
            types["game"] = self._game_confidence(ctx)

        # Check for Flutter
        if self._has_flutter(ctx):
            types["flutter"] = 0.95

        # Check for React Native
        if self._has_react_native(ctx):
            types["react_native"] = 0.85

        # Check for Hybrid (WebView + JSBridge)
        if self._has_hybrid(ctx):
            types["hybrid"] = self._hybrid_confidence(ctx)

        # Check for social/IM
        if self._has_social(ctx):
            types["social"] = 0.7

        # Check for finance
        if self._has_finance(ctx):
            types["finance"] = 0.75

        # Check for ecommerce
        if self._has_ecommerce(ctx):
            types["ecommerce"] = 0.7

        # Check for Xposed
        if self._has_xposed(ctx):
            types["xposed"] = 0.9

        # Check for Quick App
        if self._has_quickapp(ctx):
            types["quickapp"] = 0.8

        # Build evidence items
        evidence_items = []
        for t, conf in sorted(types.items(), key=lambda x: -x[1]):
            evidence_items.append({
                "type": t,
                "confidence": conf,
                "evidence": self._get_evidence(t, ctx),
            })

        # Auto-suggest profiles
        profile_suggestions = []
        type_profile_map = {
            "cheat_tool": "cheat-analysis",
            "game": "game-security",
            "hybrid": "hybrid-webview",
            "finance": "finance-risk",
            "ecommerce": "ecommerce-risk",
            "social": "social-im",
        }
        for t in types:
            if t in type_profile_map:
                profile_suggestions.append(type_profile_map[t])

        ctx.app_types = list(types.keys())

        data = {
            "detected_types": evidence_items,
            "profile_suggestions": profile_suggestions,
            "primary_type": max(types, key=types.get) if types else "generic",
        }

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(types),
            summary=", ".join(f"{k}({v:.0%})" for k, v in sorted(types.items(), key=lambda x: -x[1])),
        )

    def _has_cheat_indicators(self, ctx) -> bool:
        strings = filtered_values(ctx, ctx.dex_strings)
        files = ctx.files
        # Check for cheat/hack indicators in files
        file_names = [f["name"].lower() for f in files]
        import_str = " ".join(file_names)
        if any(k in import_str for k in ["inject", "hook", "substrate", "lua", "speedhack", "cheat"]):
            return True
        if any(k in s.lower() for s in strings[:1000] for k in ["mhook", "ptrace", "substrate", "speedhack"]):
            return True
        return False

    def _cheat_confidence(self, ctx) -> float:
        score = 0.0
        files_str = " ".join(f["name"].lower() for f in ctx.files)
        if "substrate" in files_str: score += 0.3
        if "inject" in files_str: score += 0.2
        if "lua" in files_str: score += 0.2
        if "ptrace" in " ".join(filtered_values(ctx, ctx.dex_strings)[:500]).lower(): score += 0.2
        return min(score + 0.2, 1.0)

    def _has_game_indicators(self, ctx) -> bool:
        files_str = " ".join(f["name"].lower() for f in ctx.files)
        return any(k in files_str for k in ["unity", "cocos", "libgame", "libil2cpp"])

    def _game_confidence(self, ctx) -> float:
        files_str = " ".join(f["name"].lower() for f in ctx.files)
        score = 0.3
        if "libil2cpp" in files_str: score += 0.2
        if "libunity" in files_str: score += 0.2
        if "cocos" in files_str: score += 0.2
        return min(score, 1.0)

    def _has_flutter(self, ctx) -> bool:
        return any("libflutter.so" == lib["name"] for lib in ctx.native_libs)

    def _has_react_native(self, ctx) -> bool:
        return any("libreactnative" in lib["name"] for lib in ctx.native_libs) or \
               any("react" in c.lower() for c in filtered_values(ctx, ctx.dex_classes))

    def _has_hybrid(self, ctx) -> bool:
        strings = filtered_values(ctx, ctx.dex_strings)
        return any("addJavascriptInterface" in s for s in strings) or \
               any("WebView" in c for c in filtered_values(ctx, ctx.dex_classes))

    def _hybrid_confidence(self, ctx) -> float:
        score = 0.4
        strings = filtered_values(ctx, ctx.dex_strings)
        if any("setJavaScriptEnabled" in s for s in strings): score += 0.2
        if any("addJavascriptInterface" in s for s in strings): score += 0.2
        return min(score, 1.0)

    def _has_social(self, ctx) -> bool:
        strings = " ".join(filtered_values(ctx, ctx.dex_strings)[:500]).lower()
        return any(k in strings for k in ["rongcloud", "yunxin", "easemob", "huanxin", "websocket"])

    def _has_finance(self, ctx) -> bool:
        strings = " ".join(filtered_values(ctx, ctx.dex_strings)[:500]).lower()
        return any(k in strings for k in ["ssl_pinning", "certificatepinner", "trustmanager"])

    def _has_ecommerce(self, ctx) -> bool:
        strings = " ".join(filtered_values(ctx, ctx.dex_strings)[:500]).lower()
        return any(k in strings for k in ["alipay", "wxpay", "wechatpay", "unionpay"])

    def _has_xposed(self, ctx) -> bool:
        files_str = " ".join(f["name"].lower() for f in ctx.files)
        strings = " ".join(filtered_values(ctx, ctx.dex_strings)[:500]).lower()
        return "xposed_init" in files_str or "de.robv.android.xposed" in strings

    def _has_quickapp(self, ctx) -> bool:
        classes_str = " ".join(filtered_values(ctx, ctx.dex_classes)[:200])
        return "hapjs" in classes_str or "quickapp" in classes_str

    def _get_evidence(self, app_type: str, ctx) -> list:
        evidence_map = {
            "cheat_tool": "悬浮窗、ptrace、Substrate、脚本更新 URL",
            "game": "游戏资源包、libgame.so、Unity/Cocos 字符串",
            "flutter": "libflutter.so、Flutter 引擎 DEX",
            "hybrid": "WebView + JSBridge",
            "social": "IM SDK 类、WebSocket 引用",
            "finance": "SSL Pinning 类、加密引用",
            "ecommerce": "支付 SDK（支付宝/微信）",
            "xposed": "assets/xposed_init 文件",
            "quickapp": "hapjs 包引用",
        }
        return [evidence_map.get(app_type, "特征匹配")]
