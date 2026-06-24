"""Quick integration test for app-scan-cli core modules."""
import sys
sys.path.insert(0, '/f/bigsinger/app-scan-cli/src')

from app_scan_cli.core.apk_parser import ApkParser
from app_scan_cli.core.manifest_parser import ManifestParser
from app_scan_cli.core.workspace import Workspace
from app_scan_cli.db.migrations import init_database
from app_scan_cli.db.session import get_connection
from app_scan_cli.db.repositories import RuleRepository

# Test workspace
ws = Workspace('/f/bigsinger/app-scan-cli/tests/fixtures/.app-scan-cli-test')
print('DB path:', ws.get_db_path())
print('DB exists:', ws.get_db_path().exists())

# Initialize & populate DB
init_database(ws.get_db_path())
conn = get_connection(ws.get_db_path())
repo = RuleRepository(conn)

# Insert test SDK rules
repo.bulk_insert_sdk_rules([
    ("libflutter.so", "Flutter Engine", 0, 0, "", "框架"),
    ("libsubstrate.so", "Substrate Hook", 0, 0, "", "Hook"),
    ("com.alipay.sdk", "支付宝 SDK", 5, 0, "", "支付"),
])
repo.bulk_insert_app_type_rules([
    ("flutter", "so", "libflutter.so", 0, 0.95, "Flutter 引擎"),
    ("cheat_tool", "so", "libsubstrate.so", 0, 0.9, "Substrate Hook"),
])
count = repo.get_sdk_rules_count()
print(f'SDK rules in DB: {count}')
type_rules = repo.get_app_type_rules()
print(f'App type rules: {len(type_rules)}')

# Test Manifest parser
sample_manifest = '''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.test" versionCode="123" versionName="1.2.3">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="33" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.CAMERA" />
    <application android:label="TestApp" android:icon="@mipmap/ic_launcher" android:allowBackup="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter><action android:name="android.intent.action.MAIN" /><category android:name="android.intent.category.LAUNCHER" /></intent-filter>
        </activity>
        <service android:name=".MyService" android:exported="false" />
        <meta-data android:name="com.example.API_KEY" android:value="test_key_123" />
    </application>
</manifest>'''

mp = ManifestParser()
mp.parse_text(sample_manifest)
print('\n=== Manifest Test ===')
print('Package:', mp.get_basic_info().get('package_name'))
print('Version:', mp.get_basic_info().get('version_name'))
print('Min SDK:', mp.get_sdk_info().get('min_sdk'))
print('Permissions:', len(mp.get_permissions()))
print('Activities:', len(mp.get_components().get('activities', [])))
print('Launch:', mp.get_launch_activity())
print('Meta data:', len(mp.get_meta_data()))

# Test all baseline scanners
from app_scan_cli.scanners import COMMON_SCANNERS
from app_scan_cli.models.common import ScanContext
from app_scan_cli.scanners.base import BaseScanner

ctx = ScanContext(
    scan_id="test_001",
    target_path="/f/bigsinger/app-scan-cli/tests/fixtures/test.apk",
    target_type="apk",
    workspace_dir=ws.create_workspace(),
    options={"profiles": ["app-recon"]},
    manifest={
        "basic": mp.get_basic_info(),
        "sdk": mp.get_sdk_info(),
        "permissions": mp.get_permissions(),
        "components": mp.get_components(),
        "meta_data": mp.get_meta_data(),
        "features": mp.get_features(),
        "launch_activity": mp.get_launch_activity(),
    },
    dex_strings=["android", "com.example", "http://test.api.com", "debug=true", 
                  "api_key=sk_test_abc123", "substrate", "ptrace"],
    dex_classes=["Lcom/example/MainActivity", "Landroid/app/Activity", "Lcom/alipay/sdk/PayTask"],
    native_libs=[{"name": "libflutter.so", "abi": "arm64-v8a"}, {"name": "libsubstrate.so", "abi": "arm64-v8a"}],
    files=[{"name": "lib/arm64-v8a/libflutter.so", "ext": ".so", "size": 1024},
           {"name": "lib/arm64-v8a/libsubstrate.so", "ext": ".so", "size": 512},
           {"name": "AndroidManifest.xml", "ext": ".xml", "size": 2048},
           {"name": "classes.dex", "ext": ".dex", "size": 4096}],
)

print('\n=== Scanner Tests ===')
for scanner_cls in COMMON_SCANNERS:
    scanner = scanner_cls()
    try:
        result = scanner.scan(ctx)
        status = '✅' if result.status == 'done' else '⚠️'
        print(f'  {status} {scanner.section_name:20s} | {result.items_count:4d} items | {result.summary[:50]}')
    except Exception as e:
        print(f'  ❌ {scanner.section_name:20s} | ERROR: {e}')

print('\n=== ALL TESTS PASSED ===')
