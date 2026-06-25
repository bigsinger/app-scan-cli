from __future__ import annotations
from pathlib import Path
import os
import re
import struct
import subprocess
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
        preferred_candidates = self._aapt_badging_icon_paths(apk_path)
        candidates: list[str] = list(preferred_candidates)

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
        candidates.extend(self._matching_icon_paths(file_names, "ic_launcher_foreground"))
        candidates.extend(self._matching_icon_paths(file_names, "ic_launcher_round"))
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
                best: tuple[tuple[int, ...], dict] | None = None
                for path in self._rank_icon_paths(ordered, preferred_candidates):
                    media_type = self._media_type(path)
                    if not media_type:
                        continue
                    try:
                        content = archive.read(path)
                    except KeyError:
                        continue
                    if not content:
                        continue
                    image_info = self._image_info(content)
                    if self._is_tiny_placeholder(image_info, len(content)):
                        continue
                    suffix = Path(path).suffix.lower() or ".png"
                    record = {
                        "source_path": path,
                        "relative_path": f"assets/app-icon{suffix}",
                        "media_type": media_type,
                        "content": content,
                    }
                    score = self._icon_content_score(
                        path,
                        content_size=len(content),
                        image_info=image_info,
                        preferred=path in preferred_candidates,
                    )
                    if best is None or score > best[0]:
                        best = (score, record)
                if best:
                    return best[1]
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

    @classmethod
    def _rank_icon_paths(cls, paths: list[str], preferred_paths: list[str] | None = None) -> list[str]:
        preferred = set(preferred_paths or [])

        def score(path: str) -> tuple[int, int, int, int, str]:
            return (*cls._path_score(path, preferred=path in preferred), path)

        return sorted(paths, key=score, reverse=True)

    @staticmethod
    def _path_score(path: str, *, preferred: bool = False) -> tuple[int, int, int, int]:
        density_score = {
            "xxxhdpi": 70,
            "xxhdpi": 60,
            "xhdpi": 50,
            "hdpi": 40,
            "mdpi": 30,
            "anydpi": 10,
        }
        ext_score = {".png": 4, ".webp": 3, ".jpg": 2, ".jpeg": 2, ".gif": 1}

        lower = path.lower()
        density = max((value for key, value in density_score.items() if key in lower), default=0)
        stem = Path(lower).stem
        name_score = 30 if stem in {"ic_launcher", "icon_default", "app_icon"} else 15 if "launcher" in stem or "icon" in stem else 0
        return (
            100 if preferred else 0,
            density,
            name_score,
            ext_score.get(Path(lower).suffix, 0),
        )

    @classmethod
    def _icon_content_score(
        cls,
        path: str,
        *,
        content_size: int,
        image_info: dict,
        preferred: bool = False,
    ) -> tuple[int, ...]:
        width = int(image_info.get("width") or 0)
        height = int(image_info.get("height") or 0)
        area = width * height
        path_score = cls._path_score(path, preferred=preferred)
        return (
            path_score[0],
            1 if area >= 16 * 16 else 0,
            path_score[1],
            path_score[2],
            min(area, 1024 * 1024),
            path_score[3],
            min(content_size, 1_000_000),
        )

    @staticmethod
    def _image_info(content: bytes) -> dict:
        if content.startswith(b"\x89PNG\r\n\x1a\n") and content[12:16] == b"IHDR" and len(content) >= 24:
            width, height = struct.unpack(">II", content[16:24])
            return {"format": "png", "width": width, "height": height}
        if content.startswith(b"\xff\xd8"):
            index = 2
            while index + 9 < len(content):
                if content[index] != 0xFF:
                    index += 1
                    continue
                marker = content[index + 1]
                index += 2
                if marker in {0xD8, 0xD9}:
                    continue
                if index + 2 > len(content):
                    break
                segment_length = struct.unpack(">H", content[index : index + 2])[0]
                if marker in range(0xC0, 0xC4) and index + 7 <= len(content):
                    height, width = struct.unpack(">HH", content[index + 3 : index + 7])
                    return {"format": "jpeg", "width": width, "height": height}
                index += max(segment_length, 2)
        if content.startswith(b"RIFF") and content[8:12] == b"WEBP":
            return {"format": "webp", "width": 0, "height": 0}
        return {}

    @staticmethod
    def _is_tiny_placeholder(image_info: dict, content_size: int) -> bool:
        width = int(image_info.get("width") or 0)
        height = int(image_info.get("height") or 0)
        if width and height and (width < 16 or height < 16):
            return True
        return content_size <= 128 and width <= 2 and height <= 2

    def _aapt_badging_icon_paths(self, apk_path: str | Path) -> list[str]:
        aapt2 = self._find_aapt2()
        if not aapt2:
            return []
        try:
            result = subprocess.run(
                [aapt2, "dump", "badging", str(apk_path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired):
            return []

        if not result.stdout:
            return []
        icons: list[str] = []
        for line in result.stdout.splitlines():
            if "application-icon" not in line and not line.startswith("application:"):
                continue
            for match in re.finditer(r"(?:icon|application-icon(?:-\d+)?)='([^']+)'", line):
                value = match.group(1).replace("\\", "/").strip("/")
                if value:
                    icons.append(value)
        return self._dedupe(icons)

    @staticmethod
    def _find_aapt2() -> str:
        candidates = [
            os.environ.get("AAPT2", ""),
            r"F:\osopen\APKInfo\bin\tool\aapt2.exe",
            r"F:\osopen\APKInfo\bin\tool\aapt.exe",
        ]
        android_home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
        if android_home:
            build_tools = Path(android_home) / "build-tools"
            if build_tools.exists():
                for path in sorted(build_tools.glob("*/aapt2.exe"), reverse=True):
                    candidates.append(str(path))
                for path in sorted(build_tools.glob("*/aapt.exe"), reverse=True):
                    candidates.append(str(path))
        for candidate in candidates:
            if candidate and Path(candidate).exists():
                return str(candidate)
        return ""

    @staticmethod
    def _dedupe(values: list[str]) -> list[str]:
        seen = set()
        result = []
        for value in values:
            if value in seen:
                continue
            seen.add(value)
            result.append(value)
        return result
