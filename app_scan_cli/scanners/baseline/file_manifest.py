from __future__ import annotations

import json
from collections import Counter

from app_scan_cli.models.artifact import ScanArtifact
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner


MAX_CHILDREN_PER_DIRECTORY = 100
MAX_TREE_DEPTH = 20
FULLY_EXPANDED_ROOTS = {"assets", "lib"}


class FileManifestScanner(BaseScanner):
    section_id = "file_manifest"
    section_name = "文件清单"

    def scan(self, ctx: ScanContext) -> ScanSection:
        files = [item for item in ctx.files if not item.get("is_dir")]
        explicit_directories = [item for item in ctx.files if item.get("is_dir")]
        ext_counter = Counter(item["ext"] for item in files if item["ext"])

        top_level = Counter()
        dex_count = 0
        so_count = 0
        script_files = []
        for item in files:
            name = self._normalize_path(item["name"])
            top_level[name.split("/", 1)[0]] += 1
            if item["ext"] == ".dex":
                dex_count += 1
            elif item["ext"] == ".so":
                so_count += 1
            elif item["ext"] in {
                ".lua", ".js", ".py", ".sh", ".config", ".txt",
                ".json", ".xml", ".html", ".properties", ".yaml", ".yml",
            }:
                script_files.append(name)

        tree = self._build_tree(ctx.files)
        manifest_records = [
            {
                "path": self._normalize_path(item["name"]),
                "type": "directory" if item.get("is_dir") else "file",
                "size": item.get("size", 0),
                "compressed_size": item.get("compress_size", 0),
                "crc": item.get("crc", 0),
                "extension": item.get("ext", ""),
            }
            for item in ctx.files
        ]
        attachment_path = "attachments/file-manifest.json"
        artifact = ScanArtifact(
            relative_path=attachment_path,
            media_type="application/json",
            title="完整文件清单",
            description="APK 内全部目录和文件，不受 HTML 每层 100 项展示限制。",
            content=json.dumps(
                {
                    "total_files": len(files),
                    "explicit_directory_entries": len(explicit_directories),
                    "entries": manifest_records,
                },
                ensure_ascii=False,
                indent=2,
            ),
        )

        data = {
            "total_files": len(files),
            "directory_entry_count": len(explicit_directories),
            "dex_count": dex_count,
            "so_count": so_count,
            "script_config_count": len(script_files),
            "dir_summary": dict(top_level.most_common(20)),
            "ext_summary": dict(ext_counter.most_common(20)),
            "notable_files": script_files,
            "file_tree": tree,
            "tree_max_children": MAX_CHILDREN_PER_DIRECTORY,
            "tree_max_depth": MAX_TREE_DEPTH,
            "manifest_attachment": attachment_path,
        }

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(files),
            summary=f"{len(files)} 文件，{dex_count} DEX，{so_count} SO",
            artifacts=[artifact],
        )

    @classmethod
    def _build_tree(cls, entries: list[dict]) -> list[dict]:
        root: dict = {"children": {}, "path": ""}
        for entry in entries:
            normalized = cls._normalize_path(entry.get("name", ""))
            if not normalized:
                continue
            parts = [part for part in normalized.split("/") if part]
            current = root
            for index, part in enumerate(parts):
                is_last = index == len(parts) - 1
                is_directory = not is_last or bool(entry.get("is_dir"))
                path = "/".join(parts[: index + 1])
                node = current["children"].setdefault(
                    part,
                    {
                        "name": part,
                        "path": path,
                        "type": "directory" if is_directory else "file",
                        "children": {},
                    },
                )
                if is_directory:
                    node["type"] = "directory"
                elif node["type"] == "file":
                    node.update({
                        "size": entry.get("size", 0),
                        "compressed_size": entry.get("compress_size", 0),
                        "extension": entry.get("ext", ""),
                    })
                current = node
        return cls._serialize_children(root["children"], depth=0)

    @classmethod
    def _serialize_children(cls, children: dict[str, dict], depth: int) -> list[dict]:
        ordered = sorted(
            children.values(),
            key=lambda node: (node["type"] != "directory", node["name"].casefold()),
        )
        visible = ordered[:MAX_CHILDREN_PER_DIRECTORY]
        result = []
        for raw in visible:
            node = {key: value for key, value in raw.items() if key != "children"}
            if raw["type"] == "directory":
                all_children = raw.get("children", {})
                node["child_count"] = len(all_children)
                node["expanded"] = cls._should_expand(raw["path"])
                if depth == 0 and not node["expanded"]:
                    node["children"] = []
                    node["omitted_count"] = 0
                    node["depth_limited"] = False
                    node["collapsed_to_attachment"] = bool(all_children)
                elif depth + 1 >= MAX_TREE_DEPTH:
                    node["children"] = []
                    node["omitted_count"] = len(all_children)
                    node["depth_limited"] = bool(all_children)
                    node["collapsed_to_attachment"] = False
                else:
                    node["children"] = cls._serialize_children(all_children, depth + 1)
                    node["omitted_count"] = max(
                        0, len(all_children) - MAX_CHILDREN_PER_DIRECTORY
                    )
                    node["depth_limited"] = False
                    node["collapsed_to_attachment"] = False
            result.append(node)
        return result

    @staticmethod
    def _should_expand(path: str) -> bool:
        root = path.split("/", 1)[0].casefold()
        return root in FULLY_EXPANDED_ROOTS

    @staticmethod
    def _normalize_path(value: str) -> str:
        return str(value).replace("\\", "/").strip("/")
