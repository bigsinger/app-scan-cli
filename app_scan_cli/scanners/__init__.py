"""Scanner registry — import all scanners for registration."""
from app_scan_cli.scanners.base import BaseScanner
from app_scan_cli.scanners.baseline.basic_info import BasicInfoScanner
from app_scan_cli.scanners.baseline.signature import SignatureScanner
from app_scan_cli.scanners.baseline.manifest_security import ManifestSecurityScanner
from app_scan_cli.scanners.baseline.permissions import PermissionsScanner
from app_scan_cli.scanners.baseline.components import ComponentsScanner
from app_scan_cli.scanners.baseline.file_manifest import FileManifestScanner
from app_scan_cli.scanners.baseline.sdk_detector import SDKDetectorScanner
from app_scan_cli.scanners.baseline.packer import PackerScanner
from app_scan_cli.scanners.baseline.anti_analysis_insights import AntiAnalysisInsightsScanner
from app_scan_cli.scanners.baseline.repackaging import RepackagingScanner
from app_scan_cli.scanners.baseline.network import NetworkScanner
from app_scan_cli.scanners.baseline.cryptography import CryptographyScanner
from app_scan_cli.scanners.baseline.plaintext import PlaintextScanner
from app_scan_cli.scanners.baseline.webview import WebViewScanner
from app_scan_cli.scanners.baseline.app_type import AppTypeScanner
from app_scan_cli.scanners.baseline.code_security import CodeSecurityScanner
from app_scan_cli.scanners.baseline.fraud_risk import FraudRiskScanner
from app_scan_cli.scanners.dynamic import AdbDynamicScanner

COMMON_SCANNERS = [
    BasicInfoScanner,
    SignatureScanner,
    ManifestSecurityScanner,
    PermissionsScanner,
    ComponentsScanner,
    FileManifestScanner,
    SDKDetectorScanner,
    PackerScanner,
    AntiAnalysisInsightsScanner,
    RepackagingScanner,
    NetworkScanner,
    CryptographyScanner,
    PlaintextScanner,
    WebViewScanner,
    AppTypeScanner,
    CodeSecurityScanner,
    FraudRiskScanner,
]

DYNAMIC_SCANNERS = [
    AdbDynamicScanner,
]
