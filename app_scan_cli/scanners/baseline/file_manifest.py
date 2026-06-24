from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner
from collections import Counter


class FileManifestScanner(BaseScanner):
    section_id = "file_manifest"
    section_name = "文件清单"

    def scan(self, ctx: ScanContext) -> ScanSection:
        files = ctx.files
        ext_counter = Counter(f["ext"] for f in files if f["ext"])

        # Group by top-level directory
        dirs = Counter()
        dex_count = 0
        so_count = 0
        script_files = []
        for f in files:
            top = f["name"].split("/")[0] if "/" in f["name"] else f["name"]
            dirs[top] += 1
            if f["ext"] == ".dex":
                dex_count += 1
            elif f["ext"] == ".so":
                so_count += 1
            elif f["ext"] in (".lua", ".js", ".py", ".sh", ".config", ".txt", ".json", ".xml", ".html"):
                script_files.append(f["name"])

        data = {
            "total_files": len(files),
            "dex_count": dex_count,
            "so_count": so_count,
            "script_config_count": len(script_files),
            "dir_summary": dict(dirs.most_common(10)),
            "ext_summary": dict(ext_counter.most_common(10)),
            "notable_files": script_files[:50] if script_files else [],
            "file_list": files,
        }

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(files),
            summary=f"{len(files)} 文件，{dex_count} DEX，{so_count} SO",
        )
