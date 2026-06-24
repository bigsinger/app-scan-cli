from __future__ import annotations

from pathlib import Path
import zipfile

from app_scan_cli.core.apk_parser import ApkParser
from app_scan_cli.core.manifest_parser import ManifestParser
from app_scan_cli.core.orchestrator import ScanOrchestrator
from app_scan_cli.db.migrations import init_database
from app_scan_cli.db.repositories import RuleRepository
from app_scan_cli.db.session import get_connection
from app_scan_cli.models.common import ScanContext
from app_scan_cli.scanners import COMMON_SCANNERS
from app_scan_cli.reports.html_renderer import HTMLRenderer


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
        options={"profiles": ["app-recon"], "redact_secrets": True},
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
    assert "0123456789abcdef" not in hardcoded.location.path
    assert by_id["code_security"].data["capability_count"] >= 3
    assert by_id["network"].iocs
    assert by_id["manifest_security"].evidence
    plaintext = by_id["plaintext"].data["suspicious_items"]
    assert all("sk_test_abcdefghijklmnop" not in item["content"] for item in plaintext)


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
    html_path = HTMLRenderer().render(report.to_dict(), tmp_path / "report")
    html = html_path.read_text(encoding="utf-8")

    assert report.schema_version == "5.1.0"
    assert "cryptography" in report.sections
    assert any(item["category"] == "cryptography" for item in report.findings)
    assert report.evidence_index
    assert report.iocs
    assert "加解密算法与编码识别" in html
    assert "AES/ECB/PKCS5Padding" in html
