from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
from html import unescape
from pathlib import Path, PurePosixPath
from typing import Callable
from urllib.parse import urljoin, urlparse
from uuid import uuid4
import json
import os
import re
import shutil
import zipfile
import xml.etree.ElementTree as ET

import httpx


GITHUB_HOSTS = {
    "github.com",
    "www.github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
}
MAX_ARCHIVE_BYTES = 1_500_000_000


@dataclass(frozen=True)
class ToolSpec:
    tool_id: str
    repository: str
    description: str
    strategy: str = "release"
    asset_pattern: str = ""
    executable_candidates: tuple[str, ...] = ()
    install_name: str = ""
    source_only: bool = False


@dataclass
class ResolvedDownload:
    version: str
    asset_name: str
    download_url: str


@dataclass
class ToolStatus:
    tool_id: str
    status: str
    version: str = ""
    path: str = ""
    executable: str = ""
    asset_name: str = ""
    sha256: str = ""
    message: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


TOOL_SPECS = (
    ToolSpec(
        tool_id="dex2jar",
        repository="pxb1988/dex2jar",
        description="DEX 与 Java class 转换工具集",
        asset_pattern=r"dex-tools-(?!.*(?:sources|javadoc)).*\.zip",
        executable_candidates=("d2j-dex2jar.bat", "d2j-dex2jar.sh"),
    ),
    ToolSpec(
        tool_id="apktool",
        repository="iBotPeaches/Apktool",
        description="APK 资源与 smali 反编译工具",
        asset_pattern=r"apktool_[0-9][^/]*\.jar",
        executable_candidates=("apktool.jar",),
        install_name="apktool.jar",
    ),
    ToolSpec(
        tool_id="smali",
        repository="JesusFreke/smali",
        description="smali/baksmali DEX 汇编与反汇编源码",
        strategy="tag_archive",
        executable_candidates=("gradlew.bat", "gradlew"),
        source_only=True,
    ),
    ToolSpec(
        tool_id="jadx",
        repository="skylot/jadx",
        description="DEX/APK 到 Java 源码反编译工具",
        asset_pattern=r"jadx-(?!gui).*\.zip",
        executable_candidates=("jadx.bat", "jadx", "bin/jadx.bat", "bin/jadx"),
    ),
)


class ToolManager:
    """Download and atomically update project-local reverse-engineering tools."""

    def __init__(
        self,
        tools_dir: str | Path,
        *,
        timeout: float = 60.0,
        client: httpx.Client | None = None,
        notifier: Callable[[str], None] | None = None,
    ):
        self.tools_dir = Path(tools_dir)
        self.tools_dir.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.tools_dir / ".tool-versions.json"
        self.notifier = notifier or (lambda _message: None)
        headers = {
            "Accept": "text/html,application/xhtml+xml,application/json",
            "User-Agent": "app-scan-cli-tool-manager/5.1",
        }
        github_token = os.environ.get("GITHUB_TOKEN")
        if github_token:
            headers["Authorization"] = f"Bearer {github_token}"
        self._owns_client = client is None
        self.client = client or httpx.Client(
            follow_redirects=True,
            timeout=httpx.Timeout(timeout, connect=min(timeout, 20.0)),
            headers=headers,
        )

    def close(self):
        if self._owns_client:
            self.client.close()

    def __enter__(self) -> "ToolManager":
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()

    def ensure_tools(
        self,
        *,
        update: bool = False,
        force: bool = False,
        tool_ids: set[str] | None = None,
    ) -> list[ToolStatus]:
        manifest = self._load_manifest()
        results: list[ToolStatus] = []

        for spec in TOOL_SPECS:
            if tool_ids and spec.tool_id not in tool_ids:
                continue
            current = manifest.get("tools", {}).get(spec.tool_id, {})
            install_dir = self.tools_dir / spec.tool_id

            if current and install_dir.exists() and not update and not force:
                results.append(self._status_from_manifest(spec.tool_id, "present", current))
                continue

            try:
                self.notifier(f"检查 {spec.tool_id} 官方版本…")
                resolved = self.resolve_download(spec)
                if (
                    current
                    and install_dir.exists()
                    and current.get("version") == resolved.version
                    and not force
                ):
                    results.append(self._status_from_manifest(spec.tool_id, "current", current))
                    continue

                results.append(self._install(spec, resolved, manifest))
            except Exception as exc:
                results.append(
                    ToolStatus(
                        tool_id=spec.tool_id,
                        status="failed",
                        version=str(current.get("version", "")),
                        path=str(install_dir),
                        message=str(exc),
                    )
                )

        self._save_manifest(manifest)
        return results

    def inventory(self) -> list[ToolStatus]:
        manifest = self._load_manifest()
        statuses = []
        for spec in TOOL_SPECS:
            item = manifest.get("tools", {}).get(spec.tool_id, {})
            if not item:
                statuses.append(
                    ToolStatus(
                        tool_id=spec.tool_id,
                        status="missing",
                        path=str(self.tools_dir / spec.tool_id),
                        message=spec.description,
                    )
                )
                continue

            status = self._status_from_manifest(spec.tool_id, "present", item)
            install_dir = Path(status.path)
            executable = Path(status.executable) if status.executable else None
            if not install_dir.exists() or (executable and not executable.exists()):
                status.status = "missing"
                status.message = "版本清单存在，但安装文件缺失"
            statuses.append(status)
        return statuses

    def resolve_download(self, spec: ToolSpec) -> ResolvedDownload:
        if spec.strategy == "tag_archive":
            return self._resolve_tag_archive(spec)
        return self._resolve_release_asset(spec)

    def _resolve_release_asset(self, spec: ToolSpec) -> ResolvedDownload:
        latest_url = f"https://github.com/{spec.repository}/releases/latest"
        response = self.client.get(latest_url)
        response.raise_for_status()
        final_url = str(response.url)
        tag_match = re.search(r"/releases/tag/([^/?#]+)", final_url)
        if not tag_match:
            raise RuntimeError(f"{spec.repository} 未提供可解析的 latest release")
        version = unescape(tag_match.group(1))

        asset_links = self._extract_asset_links(response.text, spec.repository, version)
        if not asset_links:
            expanded_url = f"https://github.com/{spec.repository}/releases/expanded_assets/{version}"
            expanded = self.client.get(expanded_url)
            expanded.raise_for_status()
            asset_links = self._extract_asset_links(expanded.text, spec.repository, version)

        asset_regex = re.compile(spec.asset_pattern, re.IGNORECASE)
        candidates = [
            (PurePosixPath(urlparse(link).path).name, link)
            for link in asset_links
            if asset_regex.fullmatch(PurePosixPath(urlparse(link).path).name)
        ]
        if not candidates:
            available = ", ".join(
                sorted({PurePosixPath(urlparse(link).path).name for link in asset_links})
            )
            raise RuntimeError(
                f"{spec.repository} {version} 未找到匹配资产 {spec.asset_pattern}"
                + (f"；可用资产: {available}" if available else "")
            )

        asset_name, download_url = sorted(candidates)[0]
        self._validate_github_url(download_url)
        return ResolvedDownload(version, asset_name, download_url)

    def _resolve_tag_archive(self, spec: ToolSpec) -> ResolvedDownload:
        atom_url = f"https://github.com/{spec.repository}/tags.atom"
        response = self.client.get(atom_url)
        response.raise_for_status()
        root = ET.fromstring(response.content)
        namespace = {"atom": "http://www.w3.org/2005/Atom"}
        entry = root.find("atom:entry", namespace)
        if entry is None:
            raise RuntimeError(f"{spec.repository} 未提供可用 Git tag")
        title = entry.findtext("atom:title", default="", namespaces=namespace).strip()
        if not title:
            raise RuntimeError(f"{spec.repository} 最新 Git tag 为空")
        asset_name = f"{spec.tool_id}-{title}.zip"
        download_url = f"https://github.com/{spec.repository}/archive/refs/tags/{title}.zip"
        return ResolvedDownload(title, asset_name, download_url)

    def _extract_asset_links(self, html: str, repository: str, version: str) -> list[str]:
        escaped_repo = re.escape(repository)
        escaped_version = re.escape(version)
        pattern = re.compile(
            rf'href=["\'](?P<url>/{escaped_repo}/releases/download/{escaped_version}/[^"\']+)["\']',
            re.IGNORECASE,
        )
        return [urljoin("https://github.com", unescape(m.group("url"))) for m in pattern.finditer(html)]

    def _install(
        self,
        spec: ToolSpec,
        resolved: ResolvedDownload,
        manifest: dict,
    ) -> ToolStatus:
        staging_root = self.tools_dir / ".staging"
        staging_root.mkdir(parents=True, exist_ok=True)
        staging_dir = staging_root / f"{spec.tool_id}-{uuid4().hex[:8]}"
        payload_path = staging_root / f"{spec.tool_id}-{uuid4().hex[:8]}-{resolved.asset_name}"
        final_dir = self.tools_dir / spec.tool_id
        backup_dir = self.tools_dir / f".{spec.tool_id}.backup-{uuid4().hex[:8]}"
        staging_dir.mkdir(parents=True, exist_ok=False)

        try:
            self.notifier(f"下载 {spec.tool_id} {resolved.version}…")
            digest = self._download(resolved.download_url, payload_path)
            if resolved.asset_name.lower().endswith(".zip"):
                self._safe_extract_zip(payload_path, staging_dir)
            elif resolved.asset_name.lower().endswith(".jar"):
                target_name = spec.install_name or resolved.asset_name
                shutil.copy2(payload_path, staging_dir / target_name)
            else:
                shutil.copy2(payload_path, staging_dir / resolved.asset_name)

            executable = self._find_executable(staging_dir, spec.executable_candidates)
            if not executable:
                expected = ", ".join(spec.executable_candidates)
                raise RuntimeError(f"安装包内未找到入口文件: {expected}")
            executable_relative = executable.relative_to(staging_dir)

            if final_dir.exists():
                final_dir.replace(backup_dir)
            staging_dir.replace(final_dir)
            if backup_dir.exists():
                shutil.rmtree(backup_dir)

            executable_path = final_dir / executable_relative
            installed_at = datetime.now(timezone.utc).isoformat()
            entry = {
                "version": resolved.version,
                "repository": spec.repository,
                "asset_name": resolved.asset_name,
                "download_url": resolved.download_url,
                "sha256": digest,
                "path": str(final_dir),
                "executable": str(executable_path),
                "source_only": spec.source_only,
                "installed_at": installed_at,
            }
            manifest.setdefault("tools", {})[spec.tool_id] = entry
            self._save_manifest(manifest)
            return self._status_from_manifest(spec.tool_id, "installed", entry)
        except Exception:
            if not final_dir.exists() and backup_dir.exists():
                backup_dir.replace(final_dir)
            raise
        finally:
            payload_path.unlink(missing_ok=True)
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)
            if backup_dir.exists() and final_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)

    def _download(self, url: str, destination: Path) -> str:
        self._validate_github_url(url)
        hasher = sha256()
        total = 0
        with self.client.stream("GET", url) as response:
            response.raise_for_status()
            final_host = (response.url.host or "").lower()
            if final_host not in GITHUB_HOSTS and not final_host.endswith(".githubusercontent.com"):
                raise RuntimeError(f"下载重定向到了非 GitHub 主机: {final_host}")
            with destination.open("wb") as output:
                for chunk in response.iter_bytes(1024 * 1024):
                    total += len(chunk)
                    if total > MAX_ARCHIVE_BYTES:
                        raise RuntimeError("工具安装包超过 1.5GB 安全限制")
                    output.write(chunk)
                    hasher.update(chunk)
        if total == 0:
            raise RuntimeError("下载结果为空")
        return hasher.hexdigest()

    def _safe_extract_zip(self, archive_path: Path, destination: Path):
        total = 0
        destination_resolved = destination.resolve()
        with zipfile.ZipFile(archive_path) as archive:
            for info in archive.infolist():
                total += info.file_size
                if total > MAX_ARCHIVE_BYTES:
                    raise RuntimeError("工具解压体积超过 1.5GB 安全限制")
                target = (destination / info.filename).resolve()
                try:
                    target.relative_to(destination_resolved)
                except ValueError as exc:
                    raise RuntimeError(f"工具压缩包包含越界路径: {info.filename}") from exc
            archive.extractall(destination)

    def _find_executable(self, root: Path, candidates: tuple[str, ...]) -> Path | None:
        files = [path for path in root.rglob("*") if path.is_file()]
        for candidate in candidates:
            normalized = candidate.replace("\\", "/").lower()
            candidate_name = Path(candidate).name.lower()
            for path in files:
                relative = path.relative_to(root).as_posix().lower()
                if (
                    relative == normalized
                    or relative.endswith(f"/{normalized}")
                    or path.name.lower() == candidate_name
                ):
                    return path
        return None

    def _load_manifest(self) -> dict:
        if not self.manifest_path.exists():
            return {"schema_version": 1, "tools": {}}
        try:
            return json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"schema_version": 1, "tools": {}}

    def _save_manifest(self, manifest: dict):
        manifest["schema_version"] = 1
        manifest["updated_at"] = datetime.now(timezone.utc).isoformat()
        temp_path = self.manifest_path.with_suffix(".tmp")
        temp_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        temp_path.replace(self.manifest_path)

    def _status_from_manifest(self, tool_id: str, status: str, item: dict) -> ToolStatus:
        message = "源码包，需使用 Gradle 构建" if item.get("source_only") else ""
        return ToolStatus(
            tool_id=tool_id,
            status=status,
            version=str(item.get("version", "")),
            path=str(item.get("path", "")),
            executable=str(item.get("executable", "")),
            asset_name=str(item.get("asset_name", "")),
            sha256=str(item.get("sha256", "")),
            message=message,
        )

    @staticmethod
    def _validate_github_url(url: str):
        parsed = urlparse(url)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() not in GITHUB_HOSTS:
            raise RuntimeError(f"拒绝非 GitHub HTTPS 下载地址: {url}")
