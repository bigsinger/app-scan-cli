from __future__ import annotations
from pathlib import Path
import zipfile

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

    def resolve_app_icon(
        self,
        manifest_basic: dict,
        apk_path: str | Path,
        files: list[dict] | None = None,
    ) -> dict:
        """Resolve the launcher icon to a displayable report artifact.

        Returns an empty dict when no bitmap/web image can be resolved. XML
        adaptive icons are intentionally skipped because the report is static
        HTML and cannot render Android vector/adaptive resources directly.
        """
        candidates: list[str] = []

        try:
            configure_androguard_logging()
            from androguard.core.apk import APK
            ag_apk = APK(str(apk_path))
            icon = ag_apk.get_app_icon()
            if icon:
                candidates.append(str(icon).strip("/"))
        except Exception:
            pass

        declared_icon = str(manifest_basic.get("app_icon", "") or "")
        resource_name = self._resource_name(declared_icon)
        if declared_icon and not declared_icon.startswith("@"):
            candidates.append(declared_icon.strip("/"))

        file_names = [str(item.get("name", "")).replace("\\", "/").strip("/") for item in files or []]
        if resource_name:
            candidates.extend(self._matching_icon_paths(file_names, resource_name))
        candidates.extend(self._matching_icon_paths(file_names, "ic_launcher"))
        candidates.extend(self._matching_icon_paths(file_names, "app_icon"))
        candidates.extend(self._matching_icon_paths(file_names, "icon"))

        seen = set()
        ordered = []
        for candidate in candidates:
            normalized = str(candidate).replace("\\", "/").strip("/")
            if not normalized or normalized in seen:
                continue
            seen.add(normalized)
            ordered.append(normalized)

        if not ordered:
            return {}

        try:
            with zipfile.ZipFile(apk_path) as archive:
                for path in self._rank_icon_paths(ordered):
                    media_type = self._media_type(path)
                    if not media_type:
                        continue
                    try:
                        content = archive.read(path)
                    except KeyError:
                        continue
                    if not content:
                        continue
                    suffix = Path(path).suffix.lower() or ".png"
                    return {
                        "source_path": path,
                        "relative_path": f"assets/app-icon{suffix}",
                        "media_type": media_type,
                        "content": content,
                    }
        except (OSError, zipfile.BadZipFile):
            return {}

        return {}

    def resolve(self, res_id: int | str) -> str | None:
        """Stub — full ARSC parsing is heavy; use resolve_app_name instead."""
        return None

    @staticmethod
    def _resource_name(value: str) -> str:
        if not value or not value.startswith("@"):
            return ""
        return value.rsplit("/", 1)[-1].split(":", 1)[-1]

    @classmethod
    def _matching_icon_paths(cls, file_names: list[str], resource_name: str) -> list[str]:
        if not resource_name:
            return []
        resource_name = resource_name.lower()
        result = []
        for name in file_names:
            lower = name.lower()
            if not lower.startswith(("res/mipmap", "res/drawable")):
                continue
            if not cls._media_type(lower):
                continue
            stem = Path(lower).stem
            if stem == resource_name or stem.startswith(resource_name + "."):
                result.append(name)
        return result

    @staticmethod
    def _media_type(path: str) -> str:
        suffix = Path(path).suffix.lower()
        return {
            ".png": "image/png",
            ".webp": "image/webp",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".gif": "image/gif",
        }.get(suffix, "")

    @staticmethod
    def _rank_icon_paths(paths: list[str]) -> list[str]:
        density_score = {
            "xxxhdpi": 70,
            "xxhdpi": 60,
            "xhdpi": 50,
            "hdpi": 40,
            "mdpi": 30,
            "anydpi": 10,
        }
        ext_score = {".png": 4, ".webp": 3, ".jpg": 2, ".jpeg": 2, ".gif": 1}

        def score(path: str) -> tuple[int, int, int, str]:
            lower = path.lower()
            density = max((value for key, value in density_score.items() if key in lower), default=0)
            stem = Path(lower).stem
            name_score = 20 if stem == "ic_launcher" else 10 if "launcher" in stem or "icon" in stem else 0
            return (
                density,
                name_score,
                ext_score.get(Path(lower).suffix, 0),
                path,
            )

        return sorted(paths, key=score, reverse=True)
