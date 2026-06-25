from __future__ import annotations

import re
from typing import Iterable

from app_scan_cli.config.package_whitelist import normalize_package_value
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner


MATCH_NATIVE = 0
MATCH_SERVICE = 1
MATCH_ACTIVITY = 2
MATCH_RECEIVER = 3
MATCH_PROVIDER = 4
MATCH_DEX = 5
MATCH_FILE = 6
MATCH_STRING = 7

TYPE_NAMES = {
    MATCH_NATIVE: "NATIVE",
    MATCH_SERVICE: "SERVICE",
    MATCH_ACTIVITY: "ACTIVITY",
    MATCH_RECEIVER: "RECEIVER",
    MATCH_PROVIDER: "PROVIDER",
    MATCH_DEX: "DEX",
    MATCH_FILE: "FILE",
    MATCH_STRING: "STRING",
}
MAX_EXAMPLES_PER_SDK = 100


BUILTIN_SDK_RULES = [
    # Signature bypass / repackaging toolkits.
    {"name": "libSignatureKiller.so", "label": "ApkSignatureKillerEx / MT 去签", "match_type": MATCH_NATIVE, "category": "安全/签名绕过"},
    {"name": "SignatureKiller", "label": "ApkSignatureKillerEx / MT 去签", "match_type": MATCH_FILE, "category": "安全/签名绕过"},
    {"name": "ApkSignatureKillerEx", "label": "ApkSignatureKillerEx / MT 去签", "match_type": MATCH_STRING, "category": "安全/签名绕过"},
    {"name": "github.com/L-JINBIN/ApkSignatureKillerEx", "label": "ApkSignatureKillerEx / MT 去签", "match_type": MATCH_STRING, "category": "安全/签名绕过"},
    {"name": "PmsHookApplication", "label": "ApkSignatureKiller / PackageManager 签名 Hook", "match_type": MATCH_DEX, "category": "安全/签名绕过"},
    {"name": "cc.binmt.signature", "label": "ApkSignatureKiller / PackageManager 签名 Hook", "match_type": MATCH_DEX, "category": "安全/签名绕过"},
    # Hook / instrumentation frameworks frequently embedded by grayware, plugins, or instrumentation builds.
    {"name": "libsubstrate.so", "label": "Cydia Substrate", "match_type": MATCH_NATIVE, "category": "Hook/注入"},
    {"name": "MSHookFunction", "label": "Cydia Substrate", "match_type": MATCH_STRING, "category": "Hook/注入"},
    {"name": "libdobby.so", "label": "Dobby Hook", "match_type": MATCH_NATIVE, "category": "Hook/注入"},
    {"name": "DobbyHook", "label": "Dobby Hook", "match_type": MATCH_STRING, "category": "Hook/注入"},
    {"name": "libfrida-gadget.so", "label": "Frida Gadget", "match_type": MATCH_NATIVE, "category": "Hook/注入"},
    {"name": "frida-gadget", "label": "Frida Gadget", "match_type": MATCH_STRING, "category": "Hook/注入"},
    {"name": "de.robv.android.xposed", "label": "Xposed API", "match_type": MATCH_DEX, "category": "Hook/注入"},
    {"name": "com.swift.sandhook", "label": "SandHook", "match_type": MATCH_DEX, "category": "Hook/注入"},
    {"name": "com.lody.virtual", "label": "VirtualApp", "match_type": MATCH_DEX, "category": "虚拟化/双开"},
    # China-market mainstream SDKs.
    {"name": "com.tencent.bugly", "label": "腾讯 Bugly", "match_type": MATCH_DEX, "category": "统计/崩溃"},
    {"name": "com.umeng", "label": "友盟 SDK", "match_type": MATCH_DEX, "category": "统计/推送"},
    {"name": "cn.jpush", "label": "极光推送 JPush", "match_type": MATCH_DEX, "category": "推送"},
    {"name": "cn.jiguang", "label": "极光 Jiguang", "match_type": MATCH_DEX, "category": "推送"},
    {"name": "com.getui", "label": "个推 Getui", "match_type": MATCH_DEX, "category": "推送"},
    {"name": "com.huawei.hms", "label": "华为 HMS", "match_type": MATCH_DEX, "category": "系统服务/推送"},
    {"name": "com.xiaomi.push", "label": "小米 Push", "match_type": MATCH_DEX, "category": "推送"},
    {"name": "com.vivo.push", "label": "vivo Push", "match_type": MATCH_DEX, "category": "推送"},
    {"name": "com.heytap.msp.push", "label": "OPPO/HeyTap Push", "match_type": MATCH_DEX, "category": "推送"},
    {"name": "com.bytedance.sdk.openadsdk", "label": "穿山甲广告 Pangle", "match_type": MATCH_DEX, "category": "广告"},
    {"name": "com.qq.e", "label": "腾讯广点通 / 优量汇", "match_type": MATCH_DEX, "category": "广告"},
    {"name": "com.kwad.sdk", "label": "快手广告 SDK", "match_type": MATCH_DEX, "category": "广告"},
    {"name": "com.kuaishou.weapon", "label": "快手 Weapon", "match_type": MATCH_DEX, "category": "安全/风控"},
    {"name": "com.baidu.mobads", "label": "百度移动广告", "match_type": MATCH_DEX, "category": "广告"},
    {"name": "com.alipay.sdk", "label": "支付宝 SDK", "match_type": MATCH_DEX, "category": "支付"},
    {"name": "com.tencent.mm.opensdk", "label": "微信 OpenSDK", "match_type": MATCH_DEX, "category": "支付/社交"},
    {"name": "com.amap.api", "label": "高德地图 AMap", "match_type": MATCH_DEX, "category": "地图"},
    {"name": "com.baidu.mapapi", "label": "百度地图", "match_type": MATCH_DEX, "category": "地图"},
    # Common global frameworks/libraries.
    {"name": "io.flutter", "label": "Flutter", "match_type": MATCH_DEX, "category": "框架"},
    {"name": "libflutter.so", "label": "Flutter Engine", "match_type": MATCH_NATIVE, "category": "框架"},
    {"name": "com.facebook.react", "label": "React Native", "match_type": MATCH_DEX, "category": "框架"},
    {"name": "com.google.firebase", "label": "Firebase", "match_type": MATCH_DEX, "category": "Google/Firebase"},
    {"name": "com.google.android.gms", "label": "Google Play services", "match_type": MATCH_DEX, "category": "Google/Firebase"},
    {"name": "okhttp3", "label": "OkHttp", "match_type": MATCH_DEX, "category": "网络"},
    {"name": "retrofit2", "label": "Retrofit", "match_type": MATCH_DEX, "category": "网络"},
    {"name": "com.squareup.picasso", "label": "Picasso", "match_type": MATCH_DEX, "category": "图片/媒体"},
    {"name": "com.bumptech.glide", "label": "Glide", "match_type": MATCH_DEX, "category": "图片/媒体"},
]


class SDKDetectorScanner(BaseScanner):
    section_id = "third_party_sdk"
    section_name = "三方 SDK / 供应链画像"

    def scan(self, ctx: ScanContext) -> ScanSection:
        """Detect SDKs by matching DEX classes, SO files, manifest entries, files, and strings."""
        sdk_map: dict[str, dict] = {}
        categories: dict[str, int] = {}

        so_names = {str(lib.get("name", "")) for lib in ctx.native_libs}
        file_names = [str(item.get("name", "")).replace("\\", "/") for item in ctx.files]
        class_names = [normalize_package_value(c) for c in ctx.dex_classes]
        text_values = self._text_values(ctx)

        rules = self._merged_rules(ctx)
        for rule in rules:
            label = str(rule.get("label") or rule.get("name") or "unknown")
            mtype = int(rule.get("match_type", MATCH_STRING))
            matched_examples = self._match_rule(rule, mtype, so_names, file_names, class_names, text_values, ctx)
            if not matched_examples:
                continue

            info = sdk_map.setdefault(
                label,
                {
                    "count": 0,
                    "types": set(),
                    "matches": [],
                    "category": str(rule.get("category") or self._guess_category(label)),
                },
            )
            info["count"] += len(matched_examples)
            info["types"].add(mtype)
            info["matches"].extend(matched_examples)
            if not info.get("category") or info["category"] == "其他":
                info["category"] = str(rule.get("category") or self._guess_category(label))

        result_items = []
        for label, info in sorted(sdk_map.items(), key=lambda x: (-x[1]["count"], x[0])):
            all_examples = self._dedupe(info["matches"])
            examples = all_examples[:MAX_EXAMPLES_PER_SDK]
            types_str = ", ".join(TYPE_NAMES.get(t, "?") for t in sorted(info["types"]))
            cat = info["category"] or self._guess_category(label)
            categories[cat] = categories.get(cat, 0) + 1
            result_items.append({
                "label": label,
                "count": info["count"],
                "match_types": types_str,
                "examples": examples,
                "example_count": len(all_examples),
                "examples_truncated": len(all_examples) > len(examples),
                "category": cat,
            })

        data = {
            "sdk_count": len(result_items),
            "total_matches": sum(r["count"] for r in result_items),
            "category_summary": categories,
            "items": result_items,
            "builtin_rule_count": len(BUILTIN_SDK_RULES),
        }

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=data["sdk_count"],
            summary=f"识别 {data['sdk_count']} 个 SDK，{data['total_matches']} 条匹配",
        )

    def _merged_rules(self, ctx: ScanContext) -> list[dict]:
        rules = [dict(rule, is_regex=0, regex_name="") for rule in BUILTIN_SDK_RULES]
        rules.extend(self._load_rules(ctx))
        return rules

    def _match_rule(
        self,
        rule: dict,
        mtype: int,
        so_names: set[str],
        file_names: list[str],
        class_names: list[str],
        text_values: list[str],
        ctx: ScanContext,
    ) -> list[str]:
        name = str(rule.get("name", ""))
        if not name:
            return []
        is_regex = bool(rule.get("is_regex"))

        if mtype == MATCH_NATIVE:
            return self._match_values(name, so_names, is_regex=is_regex, exact=not is_regex)
        if mtype == MATCH_DEX:
            normalized_rule = normalize_package_value(name)
            matches = []
            for class_name in class_names:
                if not class_name:
                    continue
                if is_regex and self._regex_search(name, class_name):
                    matches.append(class_name)
                elif class_name == normalized_rule or class_name.startswith(normalized_rule + ".") or normalized_rule in class_name:
                    matches.append(class_name)
            return self._dedupe(matches)
        if MATCH_SERVICE <= mtype <= MATCH_PROVIDER:
            comp_type = {
                MATCH_SERVICE: "services",
                MATCH_ACTIVITY: "activities",
                MATCH_RECEIVER: "receivers",
                MATCH_PROVIDER: "providers",
            }.get(mtype, "")
            comps = ctx.manifest.get("components", {}).get(comp_type, []) if isinstance(ctx.manifest, dict) else []
            values = [str(c.get("name", "")) for c in comps]
            return self._match_values(name, values, is_regex=is_regex)
        if mtype == MATCH_FILE:
            return self._match_values(name, file_names, is_regex=is_regex)
        if mtype == MATCH_STRING:
            return self._match_values(name, text_values, is_regex=is_regex)
        return []

    @staticmethod
    def _text_values(ctx: ScanContext) -> list[str]:
        values = []
        values.extend(str(value) for value in ctx.dex_strings)
        values.extend(str(value) for value in ctx.native_strings)
        values.extend(str(value) for value in ctx.resource_strings)
        values.extend(str(value) for value in ctx.dex_methods)
        return values

    def _match_values(
        self,
        pattern: str,
        values: Iterable[str],
        *,
        is_regex: bool = False,
        exact: bool = False,
    ) -> list[str]:
        matches = []
        lower_pattern = pattern.lower()
        for value in values:
            text = str(value)
            if not text:
                continue
            if is_regex:
                matched = self._regex_search(pattern, text)
            elif exact:
                matched = text.lower() == lower_pattern
            else:
                matched = lower_pattern in text.lower()
            if matched:
                matches.append(text)
        return self._dedupe(matches)

    @staticmethod
    def _regex_search(pattern: str, value: str) -> bool:
        try:
            return re.search(pattern, value, flags=re.IGNORECASE) is not None
        except re.error:
            return False

    @staticmethod
    def _dedupe(values: Iterable[str]) -> list[str]:
        seen = set()
        result = []
        for value in values:
            text = str(value)
            if text in seen:
                continue
            seen.add(text)
            result.append(text)
        return result

    def _load_rules(self, ctx):
        """Try loading SDK rules from DB."""
        try:
            from app_scan_cli.db.session import get_connection
            from app_scan_cli.core.workspace import Workspace
            ws = Workspace(ctx.options.get("_data_dir"))
            db = ws.get_db_path()
            if db.exists():
                conn = get_connection(db)
                from app_scan_cli.db.repositories import RuleRepository
                repo = RuleRepository(conn)
                return repo.get_all_sdk_rules()
        except Exception:
            pass
        return []

    def _guess_category(self, label: str) -> str:
        label_lower = label.lower()
        if any(k in label_lower for k in ["支付", "pay", "alipay", "wechat", "银联"]):
            return "支付"
        if any(k in label_lower for k in ["推送", "push", "umeng", "jpush", "极光", "个推"]):
            return "推送"
        if any(k in label_lower for k in ["广告", "ad", "ads", "pangle", "穿山甲"]):
            return "广告"
        if any(k in label_lower for k in ["地图", "map", "amap", "baidu"]):
            return "地图"
        if any(k in label_lower for k in ["统计", "bugly", "分析", "崩溃"]):
            return "统计/崩溃"
        if any(k in label_lower for k in ["flutter", "react", "weex", "unity"]):
            return "框架"
        if any(k in label_lower for k in ["hook", "xposed", "frida", "substrate", "dobby", "sandhook"]):
            return "Hook/注入"
        if any(k in label_lower for k in ["加固", "安全", "签名", "killer", "梆梆", "360"]):
            return "安全"
        return "其他"
