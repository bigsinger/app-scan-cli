from __future__ import annotations
from pathlib import Path
from typing import Any
import time, json

from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.report import ScanReport
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.models.section import ScanSection
from app_scan_cli.core.apk_parser import ApkParser
from app_scan_cli.core.manifest_parser import ManifestParser
from app_scan_cli.core.dex_parser import DexParser
from app_scan_cli.core.so_parser import SoParser
from app_scan_cli.core.signature_parser import SignatureParser
from app_scan_cli.core.workspace import Workspace
from app_scan_cli.core.resource_parser import ResourceParser
from app_scan_cli.scanners.base import BaseScanner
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
        target_path = Path(target_path)

        # Phase 1: Resolve & parse APK
        apk = ApkParser(target_path)
        files = apk.list_files()

        # Extract and parse Manifest using androguard
        import logging
        logging.getLogger("androguard").setLevel(logging.ERROR)
        
        ws_dir = self.workspace.create_workspace()
        manifest_data = {}
        manifest_xml = None
        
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

        # Build ScanContext
        ctx = ScanContext(
            scan_id=f"scan_{time.strftime('%Y%m%d_%H%M%S')}_{target_path.stem[:12]}",
            target_path=target_path,
            target_type=target_path.suffix.lstrip(".").lower(),
            workspace_dir=ws_dir,
            options=opts,
            manifest=manifest_data,
            manifest_xml=manifest_xml,
            files=files,
            dex_files=dex_result.get("dex_files", []),
            dex_classes=dex_result.get("classes", []),
            dex_methods=dex_result.get("methods", []),
            dex_strings=dex_result.get("strings", []),
            native_libs=so_libs,
            signature=sig_result,
        )

        # Build report
        report = ScanReport()
        report.meta = {
            "scan_id": ctx.scan_id,
            "tool_version": "5.0.0",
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

        ctx.profiles = report.meta["profiles"]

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
            report.sections[section.section_id] = section.to_dict()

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
            report.sections[section.section_id] = section.to_dict()

        # Cleanup
        if not opts.get("keep_workspace", False):
            self.workspace.clean_workspace(ws_dir)

        # Summary
        total = len(report.sections)
        done = sum(1 for s in report.sections.values() if s.get("status") == "done")
        report.summary = {
            "total_sections": total,
            "completed": done,
            "errors": total - done,
            "total_findings": len(report.findings),
            "total_iocs": len(report.iocs),
        }

        return report
