from __future__ import annotations

import json
import re
from collections import defaultdict
from urllib.parse import urlsplit

from app_scan_cli.models.artifact import ScanArtifact
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.ioc import IOC
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner


URL_PATTERN = re.compile(r'https?://[^\s"\'<>()\[\]{}]+', re.IGNORECASE)
DOMAIN_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}(?![A-Za-z0-9_-])"
)
IP_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
CLASS_PATTERN = re.compile(r"^L[a-zA-Z0-9_/$]+;$")

VALID_TLDS = {
    "aero", "app", "asia", "au", "ba", "bar", "bg", "biz", "blog", "br",
    "ca", "cc", "center", "city", "cl", "cloud", "club", "cn", "co", "com",
    "cz", "de", "dev", "dk", "edu", "ee", "eg", "email", "es", "fi", "fit",
    "fr", "fun", "gift", "gold", "gov", "gr", "group", "guru", "hk", "hr",
    "hu", "icu", "id", "immo", "in", "info", "io", "is", "it", "jobs", "jp",
    "ke", "kr", "life", "link", "live", "lol", "lt", "ltd", "lu", "lv", "me",
    "media", "mil", "mk", "mobi", "mom", "mx", "my", "name", "net", "news",
    "ng", "nl", "no", "online", "one", "org", "page", "party", "pe", "ph",
    "pics", "pink", "pl", "plus", "pro", "pt", "pub", "red", "ren", "rest",
    "ro", "rocks", "rs", "ru", "se", "sexy", "sg", "shop", "show", "si",
    "site", "sk", "space", "store", "stream", "studio", "style", "team", "tech",
    "technology", "tel", "th", "today", "top", "travel", "tv", "tw", "uk",
    "uno", "video", "vip", "vn", "wang", "wiki", "work", "world", "xin", "xyz",
    "za", "zone",
}

REVERSED_NAMESPACE_PREFIXES = {
    "android", "androidx", "cn", "co", "com", "dalvik", "io", "java", "javax",
    "kotlin", "kotlinx", "net", "okhttp3", "okio", "org", "retrofit2",
}
SYSTEM_PROPERTY_PREFIXES = {
    "debug", "gsm", "persist", "ro", "sys", "vendor",
}
FILE_EXTENSIONS = {
    "apk", "class", "dex", "dll", "jar", "json", "properties", "so", "xml",
}
FALSE_POSITIVE_DOMAINS = {
    "action.name", "adapter.name", "app.com", "array.name", "builder.name",
    "class.name", "config.name", "constructor.name", "data.name", "default.name",
    "demo.com", "detail.name", "empty.com", "example.com", "factory.name",
    "false.com", "format.name", "function.name", "global.name", "handler.name",
    "integer.name", "local.com", "localhost.com", "logger.name", "manager.name",
    "method.name", "model.name", "module.name", "myapp.com", "null.com",
    "object.name", "option.name", "parent.name", "pattern.name", "provider.name",
    "result.name", "sample.com", "schema.name", "section.name", "service.name",
    "setting.name", "source.name", "string.name", "target.name", "test.com",
    "true.com", "type.name", "widget.name", "window.name",
}
FALSE_POSITIVE_PREFIXES = (
    "bss.", "data.rel.", "debug.", "gnu.", "libcore.", "note.", "rodata.", "text.",
)
SDK_DOMAINS = {
    "adjust.com", "alipay.com", "aliyun.com", "amap.com", "amazonaws.com",
    "appsflyer.com", "azure.com", "azureedge.net", "baidu.com",
    "doubleclick.net", "facebook.com", "fbcdn.net", "googleadservices.com",
    "googleapis.com", "huawei.com", "mi.com", "oppo.com", "qq.com",
    "sina.com", "sinaimg.cn", "tencent.com", "umeng.com", "vivo.com",
    "weixin.qq.com", "xiaomi.com",
}


class NetworkScanner(BaseScanner):
    section_id = "network"
    section_name = "域名与 IP"

    def scan(self, ctx: ScanContext) -> ScanSection:
        sources = self._corpus(ctx)
        domain_sources: dict[str, set[str]] = defaultdict(set)
        ip_sources: dict[str, set[str]] = defaultdict(set)
        url_sources: dict[str, set[str]] = defaultdict(set)

        for source, raw_value in sources:
            value = str(raw_value)
            if len(value) < 6 or CLASS_PATTERN.fullmatch(value):
                continue

            for match in URL_PATTERN.finditer(value):
                url = self._clean_url(match.group(0))
                if not url:
                    continue
                url_sources[url].add(source)
                hostname = (urlsplit(url).hostname or "").lower()
                if self._is_valid_domain(hostname, from_url=True):
                    domain_sources[hostname].add(source)

            without_urls = URL_PATTERN.sub(" ", value)
            for match in DOMAIN_PATTERN.finditer(without_urls):
                domain = match.group(0).lower().strip(".")
                if self._is_valid_domain(domain, from_url=False):
                    domain_sources[domain].add(source)

            for match in IP_PATTERN.finditer(value):
                ip_sources[match.group(0)].add(source)

        domains = sorted(domain_sources)
        urls = sorted(url_sources)
        intranet_ips = sorted(ip for ip in ip_sources if self._is_intranet(ip))
        public_ips = sorted(ip for ip in ip_sources if ip not in set(intranet_ips))
        http_urls = sorted(url for url in urls if url.lower().startswith("http://"))

        domain_items = [
            {
                "value": domain,
                "source": ", ".join(sorted(domain_sources[domain])),
                "category": self._domain_category(domain),
            }
            for domain in domains
        ]
        ip_items = [
            {
                "value": ip,
                "source": ", ".join(sorted(ip_sources[ip])),
                "category": "内网" if ip in intranet_ips else "公网",
            }
            for ip in sorted(ip_sources)
        ]
        url_items = [
            {
                "value": url,
                "source": ", ".join(sorted(url_sources[url])),
                "category": "HTTP" if url.lower().startswith("http://") else "HTTPS",
            }
            for url in urls
        ]
        concern_items = [
            {
                "value": url,
                "type": "HTTP URL",
                "source": ", ".join(sorted(url_sources[url])),
                "category": "HTTP",
            }
            for url in http_urls
        ] + [
            {
                "value": ip,
                "type": "内网 IP",
                "source": ", ".join(sorted(ip_sources[ip])),
                "category": "内网",
            }
            for ip in intranet_ips
        ]

        attachment_path = "attachments/network-assets.json"
        artifact = ScanArtifact(
            relative_path=attachment_path,
            media_type="application/json",
            title="完整网络资产",
            description="完整域名、IP、URL、HTTP 与内网地址列表。",
            content=json.dumps(
                {
                    "domains": domain_items,
                    "ip_addresses": ip_items,
                    "urls": url_items,
                    "http_and_intranet": concern_items,
                },
                ensure_ascii=False,
                indent=2,
            ),
        )

        data = {
            "domain_count": len(domains),
            "ip_count": len(ip_sources),
            "url_count": len(urls),
            "http_count": len(http_urls),
            "intranet_count": len(intranet_ips),
            "domains": domains,
            "public_ips": public_ips,
            "intranet_ips": intranet_ips,
            "urls": urls,
            "http_urls": http_urls,
            "domain_items": domain_items,
            "ip_items": ip_items,
            "url_items": url_items,
            "concern_items": concern_items,
            "network_attachment": attachment_path,
            "display_limit": 100,
        }
        iocs = self._build_iocs(ctx, domains, urls, public_ips + intranet_ips, intranet_ips)
        total_assets = len(domains) + len(ip_sources) + len(urls)
        concern_count = len(concern_items)
        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=total_assets,
            summary=(
                f"{len(domains)} 域名，{len(ip_sources)} IP，{len(urls)} URL"
                + (f"，{concern_count} 个 HTTP/内网关注项" if concern_count else "")
            ),
            iocs=iocs,
            artifacts=[artifact],
        )

    @staticmethod
    def _corpus(ctx: ScanContext) -> list[tuple[str, str]]:
        corpus = [("classes*.dex", str(value)) for value in ctx.dex_strings]
        corpus.extend(
            (source, str(value))
            for source, value in zip(ctx.resource_string_sources, ctx.resource_strings)
        )
        corpus.extend(("lib/*.so", str(value)) for value in ctx.native_strings)
        return corpus

    @staticmethod
    def _clean_url(value: str) -> str:
        return value.rstrip(".,;!?)]}'\"")

    @classmethod
    def _is_valid_domain(cls, domain: str, *, from_url: bool) -> bool:
        if not domain or len(domain) > 253 or domain.startswith("."):
            return False
        labels = domain.lower().split(".")
        if len(labels) < 2 or labels[-1] not in VALID_TLDS:
            return False
        if any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", label)
            for label in labels
        ):
            return False
        if domain in FALSE_POSITIVE_DOMAINS:
            return False
        if not from_url:
            if domain.startswith(FALSE_POSITIVE_PREFIXES):
                return False
            if labels[0] in REVERSED_NAMESPACE_PREFIXES:
                return False
            if labels[0] in SYSTEM_PROPERTY_PREFIXES:
                return False
            if labels[-1] in FILE_EXTENSIONS:
                return False
            if domain.startswith("lib") and labels[-1] == "so":
                return False
            if len(labels) >= 3 and labels[-1] == labels[-2]:
                return False
        return True

    @staticmethod
    def _is_intranet(ip: str) -> bool:
        parts = [int(part) for part in ip.split(".")]
        return (
            parts[0] == 10
            or (parts[0] == 172 and 16 <= parts[1] <= 31)
            or (parts[0] == 192 and parts[1] == 168)
            or parts[0] == 127
            or (parts[0] == 169 and parts[1] == 254)
        )

    @staticmethod
    def _domain_category(domain: str) -> str:
        if any(domain == sdk or domain.endswith("." + sdk) for sdk in SDK_DOMAINS):
            return "SDK"
        if any(token in domain for token in ("debug", "staging", "test", "dev")):
            return "调试"
        return "外网"

    @staticmethod
    def _build_iocs(
        ctx: ScanContext,
        domains: list[str],
        urls: list[str],
        ips: list[str],
        intranet_ips: list[str],
    ) -> list[IOC]:
        iocs = []
        for index, value in enumerate(domains[:100], start=1):
            iocs.append(IOC(
                ioc_id=f"IOC-DOMAIN-{index:04d}-{ctx.scan_id[:8]}",
                type="domain",
                value=value,
                category="network_asset",
                source="dex_resource_native_string",
                confidence=0.86,
            ))
        for index, value in enumerate(urls[:100], start=1):
            iocs.append(IOC(
                ioc_id=f"IOC-URL-{index:04d}-{ctx.scan_id[:8]}",
                type="url",
                value=value,
                category="http" if value.startswith("http://") else "https",
                source="dex_resource_native_string",
                confidence=0.9,
            ))
        intranet = set(intranet_ips)
        for index, value in enumerate(ips[:100], start=1):
            iocs.append(IOC(
                ioc_id=f"IOC-IP-{index:04d}-{ctx.scan_id[:8]}",
                type="ip",
                value=value,
                category="intranet" if value in intranet else "public",
                source="dex_resource_native_string",
                confidence=0.9,
            ))
        return iocs
