from __future__ import annotations
from pathlib import Path
from typing import Any

from app_scan_cli.utils.logging import configure_androguard_logging


class DexParser:
    """Parse DEX files: class names, method signatures, string pool."""

    def __init__(self):
        self.classes: list[str] = []
        self.methods: list[str] = []
        self.strings: list[str] = []
        self.dex_files: list[dict[str, Any]] = []

    def parse_apk(self, apk_path: str | Path) -> dict[str, Any]:
        """Parse all DEX files in APK using androguard."""
        configure_androguard_logging()

        try:
            from androguard.core.apk import APK as AGuardAPK
            from androguard.core.dex import DEX
        except ImportError:
            return {"classes": [], "strings": [], "methods": [], "error": "androguard not installed"}

        try:
            apk = AGuardAPK(str(apk_path))
            all_classes = []
            all_strings = []
            all_methods = []
            dex_list = []

            for i, dex_raw in enumerate(list(apk.get_all_dex())):
                try:
                    dex = DEX(dex_raw)
                    classes = dex.get_classes_names()
                    strings = list(dex.get_strings()) if callable(getattr(dex, 'get_strings', None)) else []
                    methods = []
                    for c in dex.get_classes():
                        class_name = c.get_name() if callable(getattr(c, "get_name", None)) else str(c)
                        for m in c.get_methods():
                            method_name = m.get_name() if callable(getattr(m, "get_name", None)) else str(m)
                            methods.append(f"{class_name}->{method_name}")

                    dex_list.append({
                        "index": i,
                        "class_count": len(classes),
                        "string_count": len(strings),
                        "method_count": len(methods),
                    })
                    all_classes.extend(classes)
                    all_strings.extend(strings)
                    all_methods.extend(methods)
                except Exception as e:
                    dex_list.append({"index": i, "error": f"parse_failed: {e}"})

            self.classes = all_classes
            self.strings = all_strings
            self.methods = all_methods
            self.dex_files = dex_list

            return {
                "dex_files": dex_list,
                "classes": all_classes,
                "strings": all_strings,
                "methods": all_methods,
            }
        except Exception as e:
            return {"error": str(e), "classes": self.classes, "strings": self.strings}

    def search_strings(self, pattern: str) -> list[str]:
        """Find strings containing pattern."""
        return [s for s in self.strings if pattern.lower() in s.lower()]

    def search_classes(self, pattern: str) -> list[str]:
        return [c for c in self.classes if pattern.lower() in c.lower()]

    def classify_classes_by_package(self) -> dict[str, int]:
        """Group class counts by top-level package."""
        groups: dict[str, int] = {}
        for c in self.classes:
            parts = c.split("/")
            if len(parts) >= 2:
                pkg = parts[0]
                groups[pkg] = groups.get(pkg, 0) + 1
        return groups

    def get_package_set(self) -> set[str]:
        """Unique set of package prefixes."""
        pkgs: set[str] = set()
        for c in self.classes:
            parts = c.split("/")
            if len(parts) >= 2:
                pkgs.add(parts[0])
        return pkgs
