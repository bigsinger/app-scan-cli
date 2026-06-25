from __future__ import annotations

from pathlib import Path
import zipfile

from app_scan_cli.core.apk_parser import ApkParser
from app_scan_cli.core.manifest_parser import ManifestParser
from app_scan_cli.core.orchestrator import ScanOrchestrator
from app_scan_cli.core.workspace import Workspace
from app_scan_cli.config.package_whitelist import PackageWhitelist
from app_scan_cli.db.migrations import init_database
from app_scan_cli.db.repositories import RuleRepository
from app_scan_cli.db.session import get_connection
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.artifact import ScanArtifact
from app_scan_cli.models.report import ScanReport
from app_scan_cli.scanners import COMMON_SCANNERS
from app_scan_cli.reports.artifact_writer import ArtifactWriter
from app_scan_cli.reports.html_renderer import HTMLRenderer
from app_scan_cli.utils.formatting import format_size_bytes


SAMPLE_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.test"
    android:versionCode="123"
    android:versionName="1.2.3">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="33" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW" />
    <application
        android:label="TestApp"
        android:allowBackup="false"
        android:usesCleartextTraffic="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
"""


def build_context(tmp_path: Path) -> ScanContext:
    parser = ManifestParser()
    parser.parse_text(SAMPLE_MANIFEST)
    return ScanContext(
        scan_id="test_001",
        target_path=tmp_path / "test.apk",
        target_type="apk",
        workspace_dir=tmp_path,
        options={"profiles": ["app-recon"]},
        manifest={
            "basic": parser.get_basic_info(),
            "sdk": parser.get_sdk_info(),
            "permissions": parser.get_permissions(),
            "components": parser.get_components(),
            "meta_data": parser.get_meta_data(),
            "features": parser.get_features(),
            "launch_activity": parser.get_launch_activity(),
        },
        dex_strings=[
            'Cipher.getInstance("AES")',
            "AES/ECB/PKCS5Padding",
            "RSA/ECB/PKCS1Padding",
            "MD5",
            "des",
            "DexClassLoader",
            "Runtime.exec",
            "https://api.example.org/v1/login",
            "api_key='sk_test_abcdefghijklmnop'",
            "YWxpY2U6c2VjcmV0X3Bhc3N3b3Jk",
        ],
        dex_classes=[
            "Ljavax/crypto/Cipher;",
            "Ldalvik/system/DexClassLoader;",
            "Landroid/webkit/WebView;",
        ],
        dex_methods=["getInstance", "exec", "addJavascriptInterface"],
        resource_strings=["crypto_key=0123456789abcdef\nhttps://cdn.example.org/a.js"],
        resource_string_sources=["assets/config.json"],
        native_libs=[
            {"name": "libflutter.so", "abi": "arm64-v8a"},
            {"name": "libsubstrate.so", "abi": "arm64-v8a"},
        ],
        native_strings=["PTRACE_ATTACH", "MSHookFunction", "SHA-256"],
        files=[
            {"name": "lib/arm64-v8a/libflutter.so", "ext": ".so", "size": 1024},
            {"name": "lib/arm64-v8a/libsubstrate.so", "ext": ".so", "size": 512},
            {"name": "assets/config.json", "ext": ".json", "size": 128},
            {"name": "AndroidManifest.xml", "ext": ".xml", "size": 2048},
            {"name": "classes.dex", "ext": ".dex", "size": 4096},
        ],
        target={"file_size": 4096},
    )


def test_manifest_parser_extracts_core_fields():
    parser = ManifestParser()
    parser.parse_text(SAMPLE_MANIFEST)

    assert parser.get_basic_info()["package_name"] == "com.example.test"
    assert parser.get_sdk_info()["target_sdk"] == "33"
    assert parser.get_launch_activity() == ".MainActivity"
    assert len(parser.get_permissions()) == 2


def test_database_rule_roundtrip(tmp_path: Path):
    db_path = tmp_path / "rules.db"
    init_database(db_path).close()
    connection = get_connection(db_path)
    repository = RuleRepository(connection)
    repository.bulk_insert_sdk_rules([
        ("libflutter.so", "Flutter Engine", 0, 0, "", "框架"),
        ("com.alipay.sdk", "支付宝 SDK", 5, 0, "", "支付"),
    ])

    assert repository.get_sdk_rules_count() == 2
    connection.close()


def test_default_rule_database_is_project_rule_asset():
    db_path = Workspace().get_db_path()
    rules_dir = Workspace.project_root() / "rules"

    assert db_path == rules_dir / "app-scan-cli.db"
    assert db_path.exists()
    assert all(
        item.is_file() and item.suffix in {".json", ".db"}
        for item in rules_dir.iterdir()
    )


def test_all_baseline_scanners_complete_and_emit_artifacts(tmp_path: Path):
    context = build_context(tmp_path)
    sections = [scanner_class().scan(context) for scanner_class in COMMON_SCANNERS]
    by_id = {section.section_id: section for section in sections}

    assert all(section.status == "done" for section in sections)
    assert by_id["cryptography"].data["algorithm_count"] >= 4
    assert by_id["cryptography"].findings
    crypto_names = {
        item["name"] for item in by_id["cryptography"].data["algorithms"]
    }
    assert "DES" not in crypto_names
    hardcoded = next(
        finding
        for finding in by_id["cryptography"].findings
        if finding.rule_id == "crypto.hardcoded_key_material"
    )
    assert "0123456789abcdef" in hardcoded.location.path
    assert by_id["code_security"].data["capability_count"] >= 3
    assert by_id["network"].iocs
    assert by_id["manifest_security"].evidence
    plaintext = by_id["plaintext"].data["suspicious_items"]
    assert any("sk_test_abcdefghijklmnop" in item["content"] for item in plaintext)
    assert by_id["plaintext"].artifacts
    assert by_id["file_manifest"].data["file_tree"]


def test_exported_provider_is_high_severity(tmp_path: Path):
    context = build_context(tmp_path)
    context.manifest["components"]["providers"] = [{
        "name": ".PublicProvider",
        "exported": "true",
        "authorities": "com.example.public",
    }]
    components = next(
        scanner_class().scan(context)
        for scanner_class in COMMON_SCANNERS
        if scanner_class.section_id == "components"
    )

    provider_finding = next(
        finding for finding in components.findings if "PublicProvider" in finding.title
    )
    assert provider_finding.severity == "high"
    assert provider_finding.evidence


def test_apk_parser_collects_text_resources(tmp_path: Path):
    apk_path = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk_path, "w") as archive:
        archive.writestr("assets/config.json", '{"endpoint":"https://api.example.org"}')
        archive.writestr("assets/binary.bin", b"\x00\x01\x02")

    parser = ApkParser(apk_path)
    entries = parser.collect_text_entries()
    parser.close()

    assert entries == [{
        "source": "assets/config.json",
        "text": '{"endpoint":"https://api.example.org"}',
    }]


def test_orchestrator_aggregates_findings_iocs_and_renders_html(tmp_path: Path):
    apk_path = tmp_path / "minimal.apk"
    with zipfile.ZipFile(apk_path, "w") as archive:
        archive.writestr(
            "assets/config.json",
            '{"cipher":"AES/ECB/PKCS5Padding","endpoint":"http://api.example.org"}',
        )

    orchestrator = ScanOrchestrator(tmp_path / "home")
    for scanner_class in COMMON_SCANNERS:
        orchestrator.register_scanner(scanner_class())
    report = orchestrator.scan(apk_path, {"profiles": ["app-recon"]})
    report_dir = tmp_path / "report"
    ArtifactWriter().write(report, report_dir)
    html_path = HTMLRenderer().render(report.to_dict(), report_dir)
    html = html_path.read_text(encoding="utf-8")

    assert report.schema_version == "5.6.1"
    assert "cryptography" in report.sections
    assert "repackaging" in report.sections
    assert "anti_analysis_insights" in report.sections
    assert "fraud_risk" in report.sections
    assert any(item["category"] == "cryptography" for item in report.findings)
    assert report.evidence_index
    assert report.iocs
    assert "加解密算法与编码识别" in html
    assert "AES/ECB/PKCS5Padding" in html
    assert 'data-tab-group="network"' in html
    assert not (report_dir / "attachments" / "network-assets.json").exists()
    assert (report_dir / "attachments" / "strings.txt").exists()
    assert "命中内容" not in html


def test_package_whitelist_filters_dex_package_content(tmp_path: Path):
    context = build_context(tmp_path)
    context.dex_strings = []
    context.dex_classes = [
        "Lcom/vendor/sdk/Risky;",
        "Lcom/example/app/MainActivity;",
    ]
    context.dex_methods = [
        "Lcom/vendor/sdk/Risky;->Runtime.exec",
        "Lcom/example/app/MainActivity;->onCreate",
    ]
    context.package_whitelist = PackageWhitelist(["com.vendor.sdk.*"])

    scanner = next(
        scanner_class()
        for scanner_class in COMMON_SCANNERS
        if scanner_class.section_id == "code_security"
    )
    section = scanner.scan(context)

    assert not any(item["rule_id"] == "code.command_execution" for item in section.data["capabilities"])
    assert context.package_whitelist.is_whitelisted("Lcom/vendor/sdk/Risky;")


def test_network_filters_package_names_and_system_properties(tmp_path: Path):
    context = build_context(tmp_path)
    context.dex_strings.extend([
        "com.alipay.android.app",
        "android.media.browse.extra.page",
        "ro.build.display.id",
        "libsignaturekiller.so",
        "api.real-service.com",
        "https://schemas.android.com/apk/res/android",
    ])
    scanner = next(
        scanner_class()
        for scanner_class in COMMON_SCANNERS
        if scanner_class.section_id == "network"
    )
    section = scanner.scan(context)
    domains = section.data["domains"]

    assert "api.real-service.com" in domains
    assert "schemas.android.com" in domains
    assert "com.alipay.android.app" not in domains
    assert "android.media.browse.extra.page" not in domains
    assert "ro.build.display.id" not in domains
    assert "libsignaturekiller.so" not in domains


def test_file_tree_limits_each_level_and_expands_assets(tmp_path: Path):
    context = build_context(tmp_path)
    context.files = [
        {
            "name": f"assets/bulk/item-{index:04d}.json",
            "ext": ".json",
            "size": index,
            "compress_size": index,
            "crc": index,
            "is_dir": False,
        }
        for index in range(1025)
    ] + [{
        "name": "lib/arm64-v8a/libsample.so",
        "ext": ".so",
        "size": 100,
        "compress_size": 80,
        "crc": 1,
        "is_dir": False,
    }]
    scanner = next(
        scanner_class()
        for scanner_class in COMMON_SCANNERS
        if scanner_class.section_id == "file_manifest"
    )
    section = scanner.scan(context)
    assets = next(node for node in section.data["file_tree"] if node["name"] == "assets")
    bulk = assets["children"][0]

    assert assets["type"] == "directory"
    assert assets["expanded"] is True
    assert bulk["expanded"] is True
    assert len(bulk["children"]) == 999
    assert bulk["omitted_count"] == 26


def test_report_render_can_copy_relative_attachments(tmp_path: Path):
    artifact = ScanArtifact(
        relative_path="attachments/details.txt",
        content="original-value",
    )
    report = ScanReport(
        attachments=[artifact.to_metadata()],
        artifact_payloads=[artifact],
    )
    writer = ArtifactWriter()
    source_dir = tmp_path / "source"
    output_dir = tmp_path / "output"

    writer.write(report, source_dir)
    copied = writer.copy_existing(report, source_dir, output_dir)

    assert copied == [output_dir / "attachments" / "details.txt"]
    assert copied[0].read_text(encoding="utf-8") == "original-value"


def test_binary_artifact_and_size_formatting(tmp_path: Path):
    artifact = ScanArtifact(
        relative_path="assets/app-icon.png",
        content=b"\x89PNG\r\n\x1a\n",
        media_type="image/png",
    )
    report = ScanReport(
        attachments=[artifact.to_metadata()],
        artifact_payloads=[artifact],
    )

    ArtifactWriter().write(report, tmp_path)

    assert (tmp_path / "assets" / "app-icon.png").read_bytes() == b"\x89PNG\r\n\x1a\n"
    assert artifact.to_metadata()["size_bytes"] == 8
    assert format_size_bytes(999) == "999 B"
    assert format_size_bytes(1536) == "1.5 KB"
    assert format_size_bytes(2 * 1024 * 1024) == "2 MB"


def test_html_component_subnav_uses_section_anchors(tmp_path: Path):
    report = ScanReport()
    report.meta = {"tool_version": "test", "scan_id": "s1", "scan_time": "now"}
    report.target = {"file_name": "sample.apk", "file_size": 512, "file_hash": {"sha256": ""}}
    report.summary = {"completed": 2, "errors": 0, "total_sections": 2}
    report.sections = {
        "basic_identity": {"data": {"package_name": "com.example", "version_name": "1", "version_code": "1"}},
        "components": {
            "data": {
                "activities": {"count": 1, "items": [{"name": ".MainActivity", "exported": "true", "risk_severity": "medium"}]},
                "services": {"count": 0, "items": []},
                "receivers": {"count": 0, "items": []},
                "providers": {"count": 0, "items": []},
            },
            "summary": "1 个导出组件",
            "items_count": 1,
        },
    }

    html = HTMLRenderer().render(report.to_dict(), tmp_path).read_text(encoding="utf-8")

    assert 'href="#components-activities"' in html
    assert 'id="components-activities"' in html


def test_signature_killer_detected_as_sdk_and_repackaging(tmp_path: Path):
    context = build_context(tmp_path)
    context.files.extend([
        {"name": "lib/arm64-v8a/libSignatureKiller.so", "ext": ".so", "size": 2048},
        {"name": "assets/origin.apk", "ext": ".apk", "size": 8192},
    ])
    context.native_libs.append({"name": "libSignatureKiller.so", "abi": "arm64-v8a"})
    context.dex_classes.extend([
        "Lcc/binmt/signature/PmsHookApplication;",
    ])
    context.dex_strings.extend([
        "https://github.com/L-JINBIN/ApkSignatureKillerEx",
        "android.content.pm.PackageManager getPackageInfo PackageInfo.signatures",
    ])

    sdk = next(
        scanner_class().scan(context)
        for scanner_class in COMMON_SCANNERS
        if scanner_class.section_id == "third_party_sdk"
    )
    repackaging = next(
        scanner_class().scan(context)
        for scanner_class in COMMON_SCANNERS
        if scanner_class.section_id == "repackaging"
    )

    assert any("ApkSignatureKillerEx" in item["label"] for item in sdk.data["items"])
    assert repackaging.data["risk_level"] == "critical"
    assert any(item["rule_id"] == "repackaging.signature_killer_so" for item in repackaging.data["indicators"])
    assert repackaging.findings
