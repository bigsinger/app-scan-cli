from __future__ import annotations

import re

from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner


FINANCE_KEYWORDS = {
    "stock": "股票/证券",
    "stocks": "股票/证券",
    "lantu.stock": "股票/证券业务包名",
    "证券": "证券",
    "股票": "股票",
    "行情": "行情",
    "交易": "交易",
    "投资": "投资",
    "理财": "理财",
    "充值": "充值",
    "提现": "提现",
    "银行卡": "银行卡",
    "usdt": "虚拟币",
    "wallet": "钱包",
}

FRAUD_KEYWORDS = {
    "客服": "客服导流",
    "邀请": "邀请/拉新",
    "邀请码": "邀请/拉新",
    "返利": "返利",
    "实名": "实名/KYC",
    "kyc": "实名/KYC",
    "otc": "场外交易",
    "whatsapp": "站外导流",
    "telegram": "站外导流",
}

SENSITIVE_COLLECTION_PERMISSIONS = {
    "android.permission.CAMERA": "摄像头",
    "android.permission.READ_MEDIA_IMAGES": "读取图片",
    "android.permission.READ_MEDIA_VIDEO": "读取视频",
    "android.permission.READ_EXTERNAL_STORAGE": "读取存储",
    "android.permission.ACCESS_FINE_LOCATION": "精确定位",
    "android.permission.READ_PHONE_STATE": "设备标识",
}


class FraudRiskScanner(BaseScanner):
    section_id = "fraud_risk"
    section_name = "涉诈 / 灰产风险洞察"

    def scan(self, ctx: ScanContext) -> ScanSection:
        manifest_basic = ctx.manifest.get("basic", {}) if isinstance(ctx.manifest, dict) else {}
        permissions = ctx.manifest.get("permissions", []) if isinstance(ctx.manifest, dict) else []
        package_name = str(manifest_basic.get("package_name", ""))
        app_name = str(manifest_basic.get("app_name", ""))
        application_class = str(manifest_basic.get("application_class", ""))
        launch_activity = str(ctx.manifest.get("launch_activity", "")) if isinstance(ctx.manifest, dict) else ""
        haystacks = self._collect_haystacks(ctx, package_name, app_name, application_class, launch_activity)

        indicators = []
        finance_hits = self._keyword_hits(haystacks, FINANCE_KEYWORDS)
        if finance_hits:
            indicators.append({
                "category": "金融/投资语义",
                "severity": "high" if any("stock" in hit["value"].lower() or "股票" in hit["value"] for hit in finance_hits) else "medium",
                "confidence": 0.78,
                "score": 24,
                "evidence": finance_hits[:20],
                "description": "代码、包名或字符串中出现股票/证券/投资/资金相关语义，需结合品牌和分发渠道复核。",
            })

        fraud_hits = self._keyword_hits(haystacks, FRAUD_KEYWORDS)
        if fraud_hits:
            indicators.append({
                "category": "灰产运营语义",
                "severity": "medium",
                "confidence": 0.66,
                "score": 16,
                "evidence": fraud_hits[:20],
                "description": "出现客服、邀请、返利、实名、站外导流等灰产运营常见语义。",
            })

        if self._looks_random_package(package_name) and self._contains_finance_business(application_class, launch_activity, haystacks):
            indicators.append({
                "category": "品牌/包名错配",
                "severity": "high",
                "confidence": 0.82,
                "score": 26,
                "evidence": [
                    {"source": "manifest.package", "value": package_name, "label": "随机化包名"},
                    {"source": "manifest.application", "value": application_class or launch_activity, "label": "金融业务类名"},
                    {"source": "manifest.app_name", "value": app_name, "label": "展示名称"},
                ],
                "description": "展示名称/随机化包名与内部金融业务类名不一致，符合灰产 App 常见的品牌伪装或二次包装特征。",
            })

        sensitive_permissions = [
            {"source": "AndroidManifest.xml", "value": perm, "label": label}
            for perm in permissions
            for name, label in SENSITIVE_COLLECTION_PERMISSIONS.items()
            if perm == name or str(perm).endswith(name.rsplit(".", 1)[-1])
        ]
        if sensitive_permissions:
            indicators.append({
                "category": "敏感资料采集能力",
                "severity": "medium",
                "confidence": 0.62,
                "score": min(8 + len(sensitive_permissions) * 2, 18),
                "evidence": sensitive_permissions[:20],
                "description": "具备摄像头、相册、存储、定位或设备标识读取能力；金融/投资场景下需重点复核用途与授权链路。",
            })

        if self._has_webview_or_remote_loading(ctx):
            indicators.append({
                "category": "远程内容/Hybrid 承载",
                "severity": "medium",
                "confidence": 0.62,
                "score": 12,
                "evidence": [{"source": "classes*.dex", "value": "WebView/loadUrl/addJavascriptInterface", "label": "Hybrid 能力"}],
                "description": "样本具备 WebView 或远程页面承载能力，涉诈/灰产 App 常用该方式动态切换落地页和规避静态审核。",
            })

        structural_score = self._structural_risk_score(ctx)
        if structural_score:
            indicators.append({
                "category": "反分析/结构伪装",
                "severity": "high" if structural_score >= 20 else "medium",
                "confidence": 0.74,
                "score": structural_score,
                "evidence": [{"source": "APK ZIP/signature", "value": "重复条目/乱码文件名/签名异常", "label": "结构风险"}],
                "description": "样本存在反分析或异常打包结构，会降低静态结论可复核性，也常见于恶意或灰产样本。",
            })

        indicators.sort(key=lambda item: self._severity_rank(item["severity"]))
        score = min(sum(int(item.get("score", 0)) for item in indicators), 100)
        risk_level = "critical" if score >= 80 else "high" if score >= 55 else "medium" if score >= 30 else "info"
        findings, evidence = self._build_findings(ctx, risk_level, score, indicators)

        data = {
            "risk_level": risk_level,
            "score": score,
            "indicator_count": len(indicators),
            "indicators": indicators,
            "methodology": "综合金融/投资业务语义、品牌/包名错配、敏感资料采集、Hybrid 承载和反分析结构做风险画像；该结论用于研判优先级，不替代人工取证。",
        }
        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(indicators),
            summary=f"{risk_level.upper()} · 风险分 {score}",
            findings=findings,
            evidence=evidence,
        )

    @staticmethod
    def _collect_haystacks(ctx: ScanContext, *values: str) -> list[dict]:
        haystacks = []
        for index, value in enumerate(values):
            if value:
                haystacks.append({"source": f"manifest[{index}]", "value": value})
        for value in list(ctx.dex_strings)[:20_000]:
            text = str(value)
            if text:
                haystacks.append({"source": "classes*.dex", "value": text})
        for value in list(ctx.resource_strings)[:2_000]:
            text = str(value)
            if text:
                haystacks.append({"source": "resources/assets", "value": text})
        return haystacks

    @staticmethod
    def _keyword_hits(haystacks: list[dict], keyword_map: dict[str, str]) -> list[dict]:
        hits = []
        seen = set()
        for item in haystacks:
            text = str(item.get("value", ""))
            lower = text.lower()
            for keyword, label in keyword_map.items():
                if keyword.lower() not in lower:
                    continue
                key = (item.get("source"), keyword, text[:120])
                if key in seen:
                    continue
                seen.add(key)
                hits.append({
                    "source": item.get("source", ""),
                    "value": text[:300],
                    "label": label,
                })
                break
        return hits

    @staticmethod
    def _looks_random_package(package_name: str) -> bool:
        parts = [part for part in package_name.split(".") if part]
        if len(parts) < 2:
            return False
        tail = parts[-1]
        if len(tail) >= 7 and re.fullmatch(r"[a-z]{7,}", tail):
            vowels = sum(char in "aeiou" for char in tail)
            return vowels / max(len(tail), 1) < 0.35
        return False

    @staticmethod
    def _contains_finance_business(application_class: str, launch_activity: str, haystacks: list[dict]) -> bool:
        joined = " ".join([application_class, launch_activity]).lower()
        if any(keyword in joined for keyword in ("stock", "证券", "股票", "trade", "finance")):
            return True
        return any(
            any(keyword in str(item.get("value", "")).lower() for keyword in ("stock", "证券", "股票", "行情", "交易"))
            for item in haystacks[:3000]
        )

    @staticmethod
    def _has_webview_or_remote_loading(ctx: ScanContext) -> bool:
        samples = list(ctx.dex_strings)[:20_000] + list(ctx.dex_methods)[:20_000]
        keywords = ("webview", "loadurl", "addjavascriptinterface", "setjavascriptenabled")
        return any(any(keyword in str(value).lower() for keyword in keywords) for value in samples)

    @staticmethod
    def _structural_risk_score(ctx: ScanContext) -> int:
        names = [str(item.get("name", "")) for item in ctx.files if not item.get("is_dir")]
        duplicate_count = len(names) - len(set(names))
        suspicious_unicode = sum(1 for name in names if any("\u0600" <= char <= "\u06ff" for char in name))
        score = 0
        if duplicate_count:
            score += 12
        if suspicious_unicode >= 100:
            score += 18
        if str(ctx.signature.get("verified", "")) == "false":
            score += 12
        return min(score, 30)

    @staticmethod
    def _severity_rank(severity: str) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(str(severity), 9)

    def _build_findings(self, ctx: ScanContext, risk_level: str, score: int, indicators: list[dict]):
        if risk_level not in {"critical", "high"}:
            return [], []
        evidence_id = f"evidence.fraud_risk.{ctx.scan_id}"
        snippets = []
        for item in indicators[:5]:
            for evidence in item.get("evidence", [])[:2]:
                snippets.append(f"{item.get('category')}: {evidence.get('value')}")
        evidence = [
            Evidence(
                evidence_id=evidence_id,
                type="risk_profile",
                source_file="manifest/classes/resources",
                extractor="fraud-risk",
                snippet=" | ".join(snippets)[:1000],
                matched_pattern="fraud_risk_profile",
                confidence=0.78,
                context=f"涉诈/灰产风险画像分数 {score}",
            )
        ]
        finding = Finding(
            finding_id=f"fraud_risk.profile.{ctx.scan_id}",
            title=f"疑似涉诈/灰产风险画像：{risk_level.upper()}",
            description="样本在业务语义、品牌/包名错配、敏感资料采集、Hybrid 承载或反分析结构上形成组合风险。该结论是研判线索，不替代人工取证。",
            severity=risk_level,
            confidence=0.78,
            category="fraud_risk",
            rule_id="fraud_risk.composite_profile",
            rule_version="2026.06.25",
            source="static",
            location=FindingLocation(path="manifest/classes/resources"),
            evidence=[evidence_id],
            recommendation="优先复核分发来源、真实业务域名、登录/充值/提现流程、客服导流链路和隐私授权页面。",
            tags=["fraud-risk", "grayware", "finance"],
            raw_data={"score": score, "indicators": indicators},
        )
        return [finding], evidence
