from __future__ import annotations
from pathlib import Path

from app_scan_cli.utils.logging import configure_androguard_logging


class ResourceParser:
    """Resolve Android resource references to actual values."""

    def resolve_app_name(self, manifest_basic: dict, apk_path: str | Path) -> str:
        """Get the resolved app name using androguard's APK parser."""
        app_name = manifest_basic.get("app_name", "")

        # If it's already a plain name (not a resource ref), return it
        if app_name and not app_name.startswith("@"):
            return app_name

        try:
            configure_androguard_logging()
            from androguard.core.apk import APK
            ag_apk = APK(str(apk_path))
            name = ag_apk.get_app_name()
            if name and not name.startswith("@"):
                return str(name)
        except Exception:
            pass

        return app_name

    def resolve(self, res_id: int | str) -> str | None:
        """Stub — full ARSC parsing is heavy; use resolve_app_name instead."""
        return None
