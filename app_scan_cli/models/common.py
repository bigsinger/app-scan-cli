from __future__ import annotations
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ScanContext:
    """Full scan context shared across scanners."""
    scan_id: str
    target_path: Path
    target_type: str  # apk/aab/apks/xapk/apkm
    workspace_dir: Path
    options: dict[str, Any] = field(default_factory=dict)
    tool_status: dict[str, Any] = field(default_factory=dict)
    package_whitelist: Any = None
    whitelist_stats: dict[str, Any] = field(default_factory=dict)

    # Parsed data
    manifest: dict[str, Any] = field(default_factory=dict)
    manifest_xml: str | None = None
    files: list[dict[str, Any]] = field(default_factory=list)
    dex_files: list[dict[str, Any]] = field(default_factory=list)
    dex_classes: list[str] = field(default_factory=list)
    dex_methods: list[str] = field(default_factory=list)
    dex_strings: list[str] = field(default_factory=list)
    resource_strings: list[str] = field(default_factory=list)
    resource_string_sources: list[str] = field(default_factory=list)
    native_libs: list[dict[str, Any]] = field(default_factory=list)
    native_strings: list[str] = field(default_factory=list)
    resources: list[dict[str, Any]] = field(default_factory=list)
    signature: dict[str, Any] = field(default_factory=dict)
    target: dict[str, Any] = field(default_factory=dict)
    app_icon: dict[str, Any] = field(default_factory=dict)

    # Scan plan
    app_types: list[str] = field(default_factory=list)
    profiles: list[str] = field(default_factory=list)
    scan_plan: list[str] = field(default_factory=list)
