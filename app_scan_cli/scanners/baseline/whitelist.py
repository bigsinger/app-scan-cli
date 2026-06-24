from __future__ import annotations

from typing import Iterable

from app_scan_cli.models.common import ScanContext


def is_whitelisted(ctx: ScanContext, value: str) -> bool:
    whitelist = getattr(ctx, "package_whitelist", None)
    return bool(whitelist and whitelist.is_whitelisted(str(value)))


def filtered_values(ctx: ScanContext, values: Iterable[str]) -> list[str]:
    return [str(value) for value in values if not is_whitelisted(ctx, str(value))]

