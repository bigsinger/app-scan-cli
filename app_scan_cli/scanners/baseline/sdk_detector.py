from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.config.package_whitelist import normalize_package_value


class SDKDetectorScanner(BaseScanner):
    section_id = "third_party_sdk"
    section_name = "三方 SDK / 供应链画像"

    def scan(self, ctx: ScanContext) -> ScanSection:
        """Detect SDKs by matching DEX classes and SO files against known rules."""
        items = []
        categories = {}
        sdk_map = {}  # label -> list of matches

        # Build SO name set
        so_names = set(lib["name"] for lib in ctx.native_libs)
        class_names = [normalize_package_value(c) for c in ctx.dex_classes]

        # Try to load rules from DB
        rules = self._load_rules(ctx)
        if rules:
            for rule in rules:
                name = rule["name"]
                label = rule["label"]
                mtype = rule["match_type"]
                matched = False

                # NATIVE (0) = SO file match
                if mtype == 0:
                    if name in so_names or (rule["is_regex"] and self._regex_match(name, so_names)):
                        matched = True
                # DEX (5) = package/class match
                elif mtype == 5:
                    normalized_rule = normalize_package_value(name)
                    matched = any(
                        class_name == normalized_rule
                        or class_name.startswith(normalized_rule + ".")
                        for class_name in class_names
                    )
                # SERVICE/ACTIVITY/RECEIVER/PROVIDER (1-4) = check manifest
                elif 1 <= mtype <= 4:
                    comp_type = {1: "services", 2: "activities", 3: "receivers", 4: "providers"}.get(mtype, "")
                    if comp_type:
                        comps = ctx.manifest.get("components", {}).get(comp_type, [])
                        for c in comps:
                            if name.replace(".", "/") in c.get("name", "").replace(".", "/"):
                                matched = True
                                break

                if matched:
                    if label not in sdk_map:
                        sdk_map[label] = {"count": 0, "types": set(), "matches": []}
                    sdk_map[label]["count"] += 1
                    sdk_map[label]["types"].add(mtype)
                    sdk_map[label]["matches"].append(name)

        # Build result items
        result_items = []
        for label, info in sorted(sdk_map.items(), key=lambda x: -x[1]["count"]):
            type_names = {0: "NATIVE", 1: "SERVICE", 2: "ACTIVITY", 3: "RECEIVER",
                          4: "PROVIDER", 5: "DEX"}.get
            types_str = ", ".join(type_names(t, "?") for t in info["types"])
            cat = self._guess_category(label)
            categories[cat] = categories.get(cat, 0) + 1
            result_items.append({
                "label": label,
                "count": info["count"],
                "match_types": types_str,
                "examples": info["matches"][:3],
                "category": cat,
            })

        data = {
            "sdk_count": len(result_items),
            "total_matches": sum(r["count"] for r in result_items),
            "category_summary": categories,
            "items": result_items,
        }

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=data["sdk_count"],
            summary=f"识别 {data['sdk_count']} 个 SDK，{data['total_matches']} 条匹配",
        )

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

    def _regex_match(self, pattern: str, names: set) -> bool:
        import re
        try:
            regex = re.compile(pattern)
            for name in names:
                if regex.match(name):
                    return True
        except re.error:
            pass
        return False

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
        if any(k in label_lower for k in ["统计", "bugly", "分析"]):
            return "统计/崩溃"
        if any(k in label_lower for k in ["flutter", "react", "weex", "unity"]):
            return "框架"
        if any(k in label_lower for k in ["加固", "安全", "梆梆", "360"]):
            return "安全"
        return "其他"
