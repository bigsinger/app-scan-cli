from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Iterable
import re

from app_scan_cli.core.rule_assets import load_rule_list


DEFAULT_PACKAGE_WHITELIST = tuple(load_rule_list("default_package_whitelist.json", "patterns"))


DESCRIPTOR_RE = re.compile(r"^L(?P<name>[A-Za-z0-9_/$]+);?$")


@dataclass(frozen=True)
class PackagePattern:
    pattern: str
    source: str = "custom"

    def matches(self, value: str) -> bool:
        name = normalize_package_value(value)
        if not name:
            return False

        pattern = self.pattern.strip().replace("/", ".")
        if not pattern:
            return False

        if pattern.endswith(".*"):
            base = pattern[:-2]
            return name == base or name.startswith(base + ".")

        if "*" not in pattern and "?" not in pattern:
            return name == pattern or name.startswith(pattern + ".")

        return fnmatchcase(name, pattern)


class PackageWhitelist:
    """Package-prefix whitelist with shell-style * wildcard support."""

    def __init__(self, patterns: Iterable[str | PackagePattern] = ()):
        self._patterns: list[PackagePattern] = []
        self._seen: set[str] = set()
        for item in patterns:
            if isinstance(item, PackagePattern):
                self.add(item.pattern, item.source)
            else:
                self.add(str(item))

    @property
    def patterns(self) -> list[PackagePattern]:
        return list(self._patterns)

    def add(self, pattern: str, source: str = "custom"):
        normalized = pattern.strip().replace("/", ".")
        if not normalized or normalized.startswith("#"):
            return
        if normalized in self._seen:
            return
        self._seen.add(normalized)
        self._patterns.append(PackagePattern(normalized, source))

    def match(self, value: str) -> PackagePattern | None:
        for pattern in self._patterns:
            if pattern.matches(value):
                return pattern
        return None

    def is_whitelisted(self, value: str) -> bool:
        return self.match(value) is not None

    def filter_values(self, values: Iterable[str]) -> list[str]:
        return [value for value in values if not self.is_whitelisted(str(value))]

    def to_report(self, *, stats: dict | None = None) -> dict:
        return {
            "enabled": bool(self._patterns),
            "patterns": [
                {"pattern": pattern.pattern, "source": pattern.source}
                for pattern in self._patterns
            ],
            "stats": stats or {},
        }


def normalize_package_value(value: str) -> str:
    """Normalize DEX descriptors, method signatures, and Java names."""
    raw = str(value or "").strip().strip('"\'')
    if not raw:
        return ""

    raw = raw.split("->", 1)[0]
    raw = raw.split("(", 1)[0]
    raw = raw.strip()

    match = DESCRIPTOR_RE.match(raw)
    if match:
        raw = match.group("name")
    elif raw.startswith("L") and "/" in raw:
        raw = raw[1:]
    raw = raw.rstrip(";")
    raw = raw.replace("/", ".").replace("$", ".")
    raw = raw.strip(".")
    return raw


def load_package_whitelist(
    *,
    default_enabled: bool = True,
    config_path: str | Path | None = None,
    extra_patterns: Iterable[str] = (),
) -> PackageWhitelist:
    whitelist = PackageWhitelist()
    if default_enabled:
        for pattern in DEFAULT_PACKAGE_WHITELIST:
            whitelist.add(pattern, "built-in")

    if config_path:
        path = Path(config_path)
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                value = line.strip()
                if value and not value.startswith("#"):
                    whitelist.add(value, str(path))

    for pattern in extra_patterns:
        whitelist.add(pattern, "cli")

    return whitelist


def render_default_whitelist_file() -> str:
    lines = [
        "# app-scan-cli package whitelist",
        "# 说明：每行一个 Java 包名或通配符；支持 *，例如 com.vendor.sdk.*。",
        "# 命中白名单包名下的 DEX 类/方法会跳过风险、敏感、网络和代码能力检测。",
        "# DEX 全局字符串池没有类归属，只会跳过字符串本身就是白名单包名/类名的内容。",
        "",
        "# 常用内置白名单如下，可按需复制/删除/追加：",
    ]
    lines.extend(DEFAULT_PACKAGE_WHITELIST)
    return "\n".join(lines) + "\n"
