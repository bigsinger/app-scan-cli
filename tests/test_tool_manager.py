from __future__ import annotations

from pathlib import Path
import json
import zipfile

from app_scan_cli.integrations.tool_manager import (
    ResolvedDownload,
    TOOL_SPECS,
    ToolManager,
)


class FakeToolManager(ToolManager):
    def __init__(self, tools_dir: Path, fixtures: dict[str, Path]):
        super().__init__(tools_dir)
        self.fixtures = fixtures

    def resolve_download(self, spec):
        fixture = self.fixtures[spec.tool_id]
        return ResolvedDownload(
            version="v-test",
            asset_name=fixture.name,
            download_url=f"https://github.com/example/tools/releases/download/v-test/{fixture.name}",
        )

    def _download(self, url: str, destination: Path) -> str:
        tool_id = next(tool for tool in self.fixtures if tool in destination.name)
        destination.write_bytes(self.fixtures[tool_id].read_bytes())
        return "a" * 64


def _build_tool_archives(tmp_path: Path) -> dict[str, Path]:
    fixtures = {}
    files = {
        "dex2jar": ("dex-tools-test.zip", "dex-tools/d2j-dex2jar.bat"),
        "smali": ("smali-v-test.zip", "smali/gradlew.bat"),
        "jadx": ("jadx-test.zip", "jadx/bin/jadx.bat"),
    }
    for tool_id, (archive_name, executable) in files.items():
        archive_path = tmp_path / archive_name
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr(executable, "@echo off")
        fixtures[tool_id] = archive_path

    apktool = tmp_path / "apktool_test.jar"
    apktool.write_bytes(b"fake jar")
    fixtures["apktool"] = apktool
    return fixtures


def test_tool_manager_installs_and_reuses_versions(tmp_path: Path):
    tools_dir = tmp_path / "tools"
    manager = FakeToolManager(tools_dir, _build_tool_archives(tmp_path))
    installed = manager.ensure_tools()
    present = manager.ensure_tools()
    manager.close()

    assert {status.status for status in installed} == {"installed"}
    assert {status.status for status in present} == {"present"}
    manifest = json.loads((tools_dir / ".tool-versions.json").read_text(encoding="utf-8"))
    assert set(manifest["tools"]) == {spec.tool_id for spec in TOOL_SPECS}
    for item in manifest["tools"].values():
        assert Path(item["executable"]).exists()


def test_tool_manager_update_skips_same_version(tmp_path: Path):
    tools_dir = tmp_path / "tools"
    manager = FakeToolManager(tools_dir, _build_tool_archives(tmp_path))
    manager.ensure_tools()
    statuses = manager.ensure_tools(update=True)
    manager.close()

    assert {status.status for status in statuses} == {"current"}
