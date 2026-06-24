from __future__ import annotations
import re
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.models.ioc import IOC
from app_scan_cli.scanners.base import BaseScanner

# Strict URL pattern — must have scheme
URL_PATTERN = re.compile(r'https?://[^\s"\'<>()\[\]{}]+(?:\.[^\s"\'<>()\[\]{}]+)*')

# IP pattern
IP_PATTERN = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')

# Intranet IP ranges
INTRANET_IP = re.compile(
    r'\b(?:'
    r'10\.\d{1,3}\.\d{1,3}\.\d{1,3}|'
    r'192\.168\.\d{1,3}\.\d{1,3}|'
    r'172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}'
    r')\b'
)

# Android/Java class pattern
CLASS_PATTERN = re.compile(r'L[a-zA-Z/]+;')

# Known package prefixes — anything starting with these AND having 3+ parts is a Java package, not a domain
PACKAGE_PREFIXES = {
    'com.android', 'com.google', 'com.example', 'com.tencent', 'com.alibaba',
    'com.baidu', 'com.aliyun', 'com.umeng', 'com.netease', 'com.xiaomi',
    'com.huawei', 'com.oppo', 'com.vivo', 'com.samsung', 'com.meizu',
    'org.json', 'org.xml', 'org.w3c', 'org.apache', 'org.jetbrains',
    'org.intellij', 'org.slf4j', 'org.junit', 'org.mockito',
    'java.lang', 'java.io', 'java.util', 'java.net', 'java.math',
    'java.text', 'java.sql', 'java.security', 'javax.net', 'javax.crypto',
    'javax.xml', 'javax.security', 'kotlin.jvm', 'kotlinx',
    'dalvik.system', 'dalvik.bytecode',
    'okhttp3', 'okio', 'retrofit2', 'rxjava', 'rxandroid',
    'io.reactivex', 'io.flutter', 'io.grpc',
    'androidx', 'android.arch', 'android.databinding',
    'android.support', 'androidx.compose',
    'net.java', 'net.sf', 'net.sourceforge',
}

# Known false-positive domain lookalikes
FALSE_POSITIVE_DOMAINS = {
    'gravity.no', 'search.com', 'example.com', 'sample.com',
    'test.com', 'demo.com', 'local.com', 'localhost.com',
    'none.com', 'null.com', 'empty.com', 'true.com', 'false.com',
    'string.com', 'number.com', 'array.com', 'integer.com',
    'boolean.com', 'object.com', 'widget.com',
    'localhost', 'local.dev', 'local.test', 'local.host',
    'myapp.com', 'app.com', 'my.com',
    'prototype.name', 'constructor.name', 'function.name',
    'default.name', 'class.name', 'object.name', 'module.name',
    'type.name', 'global.name', 'window.name', 'parent.name',
    'target.name', 'source.name', 'result.name', 'action.name',
    'detail.name', 'format.name', 'pattern.name', 'method.name',
    'logger.name', 'handler.name', 'adapter.name', 'manager.name',
    'service.name', 'provider.name', 'factory.name', 'builder.name',
    'config.name', 'setting.name', 'option.name', 'section.name',
    'schema.name', 'model.name', 'object.name', 'data.name',
}

# Valid TLDs (common ones only, reduces false positives)
VALID_TLDS = {
    'com', 'cn', 'net', 'org', 'io', 'co', 'tv', 'me', 'cc', 'info',
    'biz', 'top', 'xyz', 'edu', 'gov', 'mil',
    'au', 'jp', 'kr', 'uk', 'de', 'fr', 'ca', 'ru', 'br', 'in', 'it',
    'es', 'nl', 'se', 'no', 'dk', 'fi', 'pl', 'cz', 'hu', 'ro', 'gr',
    'pt', 'sk', 'bg', 'lt', 'lv', 'ee', 'si', 'hr', 'rs', 'ba', 'mk',
    'al', 'mt', 'cy', 'is', 'lu', 'vn', 'tw', 'hk', 'sg', 'my', 'th',
    'ph', 'id', 'vn', 'mx', 'ar', 'cl', 'pe', 'za', 'eg', 'ng', 'ke',
    'mobi', 'asia', 'tel', 'name', 'pro', 'aero', 'travel', 'jobs',
    'tech', 'app', 'dev', 'cloud', 'online', 'site', 'shop', 'store',
    'blog', 'live', 'world', 'space', 'work', 'news', 'media', 'video',
    'club', 'today', 'email', 'link', 'plus', 'life', 'wiki',
    'vip', 'so', 'ltd', 'group', 'gift', 'party',
    'rest', 'zone', 'bar', 'center', 'city', 'fit', 'fun', 'gold',
    'guru', 'icu', 'immo', 'lol', 'mom', 'one', 'page', 'pics', 'pink',
    'pub', 'rocks', 'sexy', 'show', 'stream', 'studio', 'style',
    'team', 'technology', 'top', 'uno', 'wang', 'xin', 'red', 'ren',
}

# SDK domains for labeling
SDK_DOMAINS = {
    'umeng.com', 'amap.com', 'alipay.com', 'weixin.qq.com',
    'qq.com', 'tencent.com', 'baidu.com', 'aliyun.com',
    'googleapis.com', 'googleadservices.com', 'doubleclick.net',
    'appsflyer.com', 'adjust.com', 'facebook.com', 'fbcdn.net',
    'bugly.qq.com', 'sinaimg.cn', 'sina.com',
    'xiaomi.com', 'mi.com', 'huawei.com', 'vivo.com', 'oppo.com',
    'amazonaws.com', 'azure.com', 'azureedge.net',
}

SINGLE_WORD_TLDS = {'app', 'dev', 'me', 'live', 'work', 'news', 'media',
                    'video', 'club', 'today', 'life', 'link', 'plus',
                    'space', 'world', 'site', 'shop', 'store', 'blog',
                    'team', 'zone', 'city', 'center', 'gold', 'guru',
                    'one', 'page', 'pub', 'rocks', 'show', 'style',
                    'top', 'uno', 'vip'}


def _is_java_package(d: str) -> bool:
    """Check if a string looks like a Java package name vs a real domain."""
    parts = d.split('.')
    if len(parts) < 3:
        return False
    first = parts[0]
    # If first part is a TLD-like prefix, likely a Java package reversed
    if first in ('com', 'org', 'net', 'io', 'co', 'cn', 'comcn', 'orgcn'):
        # Check if ALL remaining parts are short alphanumeric (typical of packages)
        remaining = parts[1:-1]  # exclude last (the actual domain name)
        if remaining:
            # A real domain has at most 2 meaningful parts before the TLD
            # A package has 3+ short segments
            if len(remaining) >= 2:
                # Count if most remaining parts are short (≤6 chars, no digits)
                short_count = sum(1 for p in remaining if len(p) <= 6 and p.isalpha())
                if short_count >= 2:
                    return True
    return False


def _is_package_prefix(d: str) -> bool:
    """Check if domain starts with a known Java package prefix."""
    lower = d.lower()
    for prefix in PACKAGE_PREFIXES:
        if lower.startswith(prefix + '.') or lower == prefix:
            return True
    return False


def _extract_domain_from_url(url: str) -> str | None:
    """Extract domain from a URL like https://api.example.com/path."""
    m = re.match(r'https?://([^/\s:]+)', url)
    if m:
        return m.group(1).lower()
    return None


class NetworkScanner(BaseScanner):
    section_id = "network"
    section_name = "域名与 IP"

    def scan(self, ctx: ScanContext) -> ScanSection:
        strings = ctx.dex_strings + ctx.resource_strings + ctx.native_strings
        domains: set[str] = set()
        ips: set[str] = set()
        intranet_ips: set[str] = set()
        urls: set[str] = set()
        http_urls: set[str] = set()

        for s in strings:
            if len(s) < 6:
                continue
            if CLASS_PATTERN.match(s):
                continue

            # 1) Extract URLs first — from these we can get verified domains
            for m in URL_PATTERN.findall(s):
                urls.add(m)
                if m.startswith("http://"):
                    http_urls.add(m)
                domain = _extract_domain_from_url(m)
                if domain:
                    parts = domain.rsplit('.', 1)
                    if len(parts) == 2 and parts[1] in VALID_TLDS:
                        if not _is_package_prefix(domain):
                            domains.add(domain)

            # 2) Extract standalone domains from non-URL strings
            # Only match strings that look like network addresses
            if '//' not in s and '/' not in s:
                # Check if string is a plain domain (no path, no scheme)
                parts = s.rsplit('.', 1)
                if len(parts) == 2 and parts[1].isalpha() and len(parts[1]) >= 2:
                    tld = parts[1].lower()
                    if tld in VALID_TLDS:
                        d = s.lower().strip()
                        # Skip single-word ambiguous TLDs
                        if tld in SINGLE_WORD_TLDS and d.count('.') == 1 and len(parts[0]) < 12:
                            if not parts[0].startswith(('www', 'm', 'api')):
                                continue
                        # Skip false positives
                        if d in FALSE_POSITIVE_DOMAINS:
                            continue
                        # Skip package prefixes
                        if _is_package_prefix(d):
                            continue
                        # Skip Java package patterns
                        if _is_java_package(d):
                            continue
                        domains.add(d)

            # 3) IPs
            for m in IP_PATTERN.findall(s):
                ips.add(m)

            # 4) Intranet IPs
            for m in INTRANET_IP.findall(s):
                intranet_ips.add(m)

        # Remove duplicates
        ips = ips - intranet_ips

        # Build categorized items list
        items = []

        # Domains
        for d in sorted(domains)[:100]:
            is_sdk = any(d.endswith(sdk_d) or d == sdk_d for sdk_d in SDK_DOMAINS)
            cat = "SDK" if is_sdk else ("调试" if any(k in d for k in ["local", "debug", "test", "dev", "staging"]) else "")
            items.append({"value": d, "type": "domain", "source": "DEX 字符串池", "category": cat or "外网"})

        # Public IPs
        for ip in sorted(ips)[:50]:
            items.append({"value": ip, "type": "ip", "source": "DEX 字符串池", "category": "公网"})

        # Intranet IPs
        for ip in sorted(intranet_ips)[:30]:
            items.append({"value": ip, "type": "ip", "source": "DEX 字符串池", "category": "内网"})

        # URLs
        for url in sorted(urls)[:50]:
            cat = "HTTP" if url.startswith("http://") else "HTTPS"
            items.append({"value": url, "type": "url", "source": "DEX 字符串池", "category": cat})

        # Separate lists for report breakdown
        concern_count = len(http_urls) + len(intranet_ips)
        data = {
            "domain_count": len(domains),
            "ip_count": len(ips),
            "url_count": len(urls),
            "http_count": len(http_urls),
            "intranet_count": len(intranet_ips),
            "domains": sorted(domains),
            "public_ips": sorted(ips),
            "intranet_ips": sorted(intranet_ips),
            "urls": sorted(urls),
            "http_urls": sorted(http_urls),
            "items": items,
        }

        iocs = []
        for index, domain in enumerate(sorted(domains)[:100], start=1):
            iocs.append(IOC(
                ioc_id=f"IOC-DOMAIN-{index:04d}-{ctx.scan_id[:8]}",
                type="domain",
                value=domain,
                category="network_asset",
                source="dex_resource_native_string",
                confidence=0.82,
            ))
        for index, url in enumerate(sorted(urls)[:100], start=1):
            iocs.append(IOC(
                ioc_id=f"IOC-URL-{index:04d}-{ctx.scan_id[:8]}",
                type="url",
                value=url,
                category="http" if url.startswith("http://") else "https",
                source="dex_resource_native_string",
                confidence=0.88,
            ))
        for index, ip in enumerate(sorted(ips | intranet_ips)[:100], start=1):
            iocs.append(IOC(
                ioc_id=f"IOC-IP-{index:04d}-{ctx.scan_id[:8]}",
                type="ip",
                value=ip,
                category="intranet" if ip in intranet_ips else "public",
                source="dex_resource_native_string",
                confidence=0.88,
            ))

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(items),
            summary=f"{len(domains)} 域名，{len(ips)+len(intranet_ips)} IP，{len(urls)} URL"
            + (f"，⚠️ {concern_count} 个关注项" if concern_count else ""),
            iocs=iocs,
        )
