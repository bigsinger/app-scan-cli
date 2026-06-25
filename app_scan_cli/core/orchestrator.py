from __future__ import annotations
from pathlib import Path
from typing import Any
import time

from app_scan_cli import __version__
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.report import ScanReport
from app_scan_cli.models.section import ScanSection
from app_scan_cli.core.apk_parser import ApkParser
from app_scan_cli.core.manifest_parser import ManifestParser
from app_scan_cli.core.dex_parser import DexParser
from app_scan_cli.core.so_parser import SoParser
from app_scan_cli.core.signature_parser import SignatureParser
from app_scan_cli.core.workspace import Workspace
from app_scan_cli.core.resource_parser import ResourceParser
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.integrations.tool_manager import ToolManager
from app_scan_cli.config.package_whitelist import load_package_whitelist
from app_scan_cli.utils.logging import configure_androguard_logging
from androguard.core.apk import APK as AndroguardAPK


class ScanOrchestrator:
    """Orchestrate the full scan lifecycle."""

    def __init__(self, home_dir: str | Path | None = None):
        self.workspace = Workspace(home_dir)
        self.common_scanners: list[BaseScanner] = []
        self.profile_scanners: list[BaseScanner] = []
        self.dynamic_scanners: list[BaseScanner] = []

    def register_scanner(self, scanner: BaseScanner, category: str = "common"):
        if category == "common":
            self.common_scanners.append(scanner)
        elif category == "profile":
            self.profile_scanners.append(scanner)
        elif category == "dynamic":
            self.dynamic_scanners.append(scanner)

    def scan(self, target_path: str | Path, options: dict[str, Any] | None = None) -> ScanReport:
        opts = options or {}
        opts.setdefault("_data_dir", str(self.workspace.data_dir))
        target_path = Path(target_path)
        configure_androguard_logging()

        # Phase 1: Resolve & parse APK
        apk = ApkParser(target_path)
        files = apk.list_files()
        text_entries = apk.collect_text_entries()

        # Extract and parse Manifest using androguard
        ws_dir = self.workspace.create_workspace()
        manifest_data = {}
        manifest_xml = None
        app_icon: dict[str, Any] = {}
        
        try:
            ag_apk = AndroguardAPK(str(target_path))
            # Get manifest as lxml element, convert to XML text
            from lxml import etree as lxml_etree
            xml_element = ag_apk.get_android_manifest_xml()
            manifest_xml = lxml_etree.tostring(xml_element, pretty_print=True, encoding="unicode")
            if manifest_xml:
                mp = ManifestParser()
                mp.parse_text(manifest_xml)
                manifest_data = {
                    "basic": mp.get_basic_info(),
                    "sdk": mp.get_sdk_info(),
                    "permissions": mp.get_permissions(),
                    "components": mp.get_components(),
                    "meta_data": mp.get_meta_data(),
                    "features": mp.get_features(),
                    "launch_activity": mp.get_launch_activity(),
                }
                # Resolve app name from resources.arsc if it's a resource reference
                app_name = manifest_data["basic"].get("app_name", "")
                if app_name.startswith("@"):
                    try:
                        rp = ResourceParser()
                        resolved = rp.resolve_app_name(manifest_data["basic"], target_path)
                        if resolved:
                            manifest_data["basic"]["app_name"] = resolved
                    except Exception:
                        pass
                try:
                    rp = ResourceParser()
                    app_icon = rp.resolve_app_icon(manifest_data["basic"], target_path, files)
                    if app_icon:
                        manifest_data["basic"]["app_icon_resolved"] = {
                            "source_path": app_icon.get("source_path", ""),
                            "relative_path": app_icon.get("relative_path", ""),
                            "media_type": app_icon.get("media_type", ""),
                        }
                except Exception:
                    app_icon = {}
        except Exception as e:
            manifest_data = {"error": str(e)}

        # Parse DEX
        dex_parser = DexParser()
        dex_result = dex_parser.parse_apk(target_path)

        # Parse SO
        so_parser = SoParser()
        so_libs = so_parser.scan_apk(apk, ws_dir)

        # Parse signature
        sig_parser = SignatureParser()
        sig_result = sig_parser.parse(target_path)

        whitelist_file = opts.get("whitelist_file") or str(self.workspace.get_package_whitelist_path())
        whitelist = load_package_whitelist(
            default_enabled=opts.get("default_whitelist", True),
            config_path=whitelist_file,
            extra_patterns=opts.get("whitelist_patterns", []),
        )
        whitelist_stats = self._compute_whitelist_stats(whitelist, dex_result)

        # Build ScanContext
        ctx = ScanContext(
            scan_id=f"scan_{time.strftime('%Y%m%d_%H%M%S')}_{target_path.stem[:12]}",
            target_path=target_path,
            target_type=target_path.suffix.lstrip(".").lower(),
            workspace_dir=ws_dir,
            options=opts,
            package_whitelist=whitelist,
            whitelist_stats=whitelist_stats,
            manifest=manifest_data,
            manifest_xml=manifest_xml,
            files=files,
            dex_files=dex_result.get("dex_files", []),
            dex_classes=dex_result.get("classes", []),
            dex_methods=dex_result.get("methods", []),
            dex_strings=dex_result.get("strings", []),
            resource_strings=[entry["text"] for entry in text_entries],
            resource_string_sources=[entry["source"] for entry in text_entries],
            native_libs=so_libs,
            native_strings=so_parser.strings,
            signature=sig_result,
            app_icon=app_icon,
        )

        # Build report
        report = ScanReport()
        report.meta = {
            "scan_id": ctx.scan_id,
            "tool_version": __version__,
            "scan_time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "app_types": [],
            "profiles": opts.get("profiles", ["app-recon"]),
        }
        report.target = {
            "file_path": str(target_path),
            "file_name": target_path.name,
            "file_size": apk.file_size(),
            "file_hash": {"sha256": apk.file_hash("sha256"), "md5": apk.file_hash("md5")},
        }
        ctx.target = report.target

        ctx.profiles = report.meta["profiles"]
        report.profiles = list(ctx.profiles)
        with ToolManager(self.workspace.get_tools_dir()) as tool_manager:
            report.tool_status = [
                self._tool_status_to_report(status.to_dict())
                for status in tool_manager.inventory()
            ]
        report.scan_plan = {
            "whitelist": whitelist.to_report(stats=whitelist_stats),
        }

        # Phase 2: Run common baseline scanners
        for scanner in self.common_scanners:
            if scanner.section_id in opts.get("exclude_sections", []):
                continue
            try:
                section = scanner.scan(ctx)
            except Exception as e:
                section = ScanSection(
                    section_id=scanner.section_id,
                    section_name=scanner.section_name,
                    status="error",
                    error=str(e),
                )
            self._append_section(report, section)

        # Phase 3: Run profile scanners
        for scanner in self.profile_scanners:
            try:
                section = scanner.scan(ctx)
            except Exception as e:
                section = ScanSection(
                    section_id=scanner.section_id,
                    section_name=scanner.section_name,
                    status="error",
                    error=str(e),
                )
            self._append_section(report, section)

        # Phase 4: Run dynamic scanners only when explicitly registered.
        for scanner in self.dynamic_scanners:
            try:
                section = scanner.scan(ctx)
            except Exception as e:
                section = ScanSection(
                    section_id=scanner.section_id,
                    section_name=scanner.section_name,
                    status="error",
                    error=str(e),
                )
            self._append_section(report, section)

        # Cleanup
        if not opts.get("keep_workspace", False):
            self.workspace.clean_workspace(ws_dir)

        report.findings.sort(key=lambda item: self._severity_rank(item.get("severity", "info")))

        # Summary
        total = len(report.sections)
        done = sum(1 for s in report.sections.values() if s.get("status") == "done")
        report.summary = {
            "total_sections": total,
            "completed": done,
            "errors": total - done,
            "total_findings": len(report.findings),
            "total_iocs": len(report.iocs),
            "total_evidence": len(report.evidence_index),
            "severity": {
                severity: sum(1 for finding in report.findings if finding.get("severity") == severity)
                for severity in ("critical", "high", "medium", "low", "info")
            },
        }

        apk.close()
        return report

    @staticmethod
    def _severity_rank(severity: str) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(str(severity), 9)

    def _tool_status_to_report(self, status: dict[str, Any]) -> dict[str, Any]:
        base = Workspace.project_root()
        for key in ("path", "executable"):
            value = status.get(key)
            if not value:
                continue
            try:
                status[key] = Path(value).resolve().relative_to(base).as_posix()
            except (OSError, ValueError):
                try:
                    status[key] = Path(value).resolve().relative_to(Path.cwd().resolve()).as_posix()
                except (OSError, ValueError):
                    status[key] = Path(value).as_posix()
        return status

    @staticmethod
    def _compute_whitelist_stats(whitelist, dex_result: dict[str, Any]) -> dict[str, Any]:
        classes = [str(value) for value in dex_result.get("classes", [])]
        methods = [str(value) for value in dex_result.get("methods", [])]
        strings = [str(value) for value in dex_result.get("strings", [])]
        return {
            "patterns": len(whitelist.patterns),
            "skipped_classes": sum(1 for value in classes if whitelist.is_whitelisted(value)),
            "skipped_methods": sum(1 for value in methods if whitelist.is_whitelisted(value)),
            "skipped_package_like_strings": sum(1 for value in strings if whitelist.is_whitelisted(value)),
            "total_classes": len(classes),
            "total_methods": len(methods),
            "total_strings": len(strings),
        }

    @staticmethod
    def _append_section(report: ScanReport, section: ScanSection):
        section.finding_refs = [finding.finding_id for finding in section.findings]
        report.sections[section.section_id] = section.to_dict()

        existing_findings = {finding["finding_id"] for finding in report.findings}
        for finding in section.findings:
            if finding.finding_id not in existing_findings:
                report.findings.append(finding.to_dict())
                existing_findings.add(finding.finding_id)

        existing_evidence = {
            evidence["evidence_id"] for evidence in report.evidence_index
        }
        for evidence in section.evidence:
            if evidence.evidence_id not in existing_evidence:
                report.evidence_index.append(evidence.to_dict())
                existing_evidence.add(evidence.evidence_id)

        existing_iocs = {(ioc["type"], ioc["value"]) for ioc in report.iocs}
        for ioc in section.iocs:
            key = (ioc.type, ioc.value)
            if key not in existing_iocs:
                report.iocs.append(ioc.to_dict())
                existing_iocs.add(key)

        existing_artifacts = {
            item["relative_path"] for item in report.attachments
        }
        for artifact in section.artifacts:
            if artifact.relative_path not in existing_artifacts:
                report.attachments.append(artifact.to_metadata())
                report.artifact_payloads.append(artifact)
                existing_artifacts.add(artifact.relative_path)

        if section.status == "error":
            report.errors.append({
                "section_id": section.section_id,
                "error": section.error,
            })
