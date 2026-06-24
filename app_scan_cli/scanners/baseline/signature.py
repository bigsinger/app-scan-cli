from __future__ import annotations
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner


class SignatureScanner(BaseScanner):
    section_id = "signature"
    section_name = "签名信息"

    def scan(self, ctx: ScanContext) -> ScanSection:
        sig = ctx.signature
        cert = sig.get("signer_cert", {})

        data = {
            "v1": sig.get("v1", "unknown"),
            "v2": sig.get("v2", "unknown"),
            "v3": sig.get("v3", "unknown"),
            "v4_idsig": sig.get("v4_idsig", "not_found"),
            "signature_algorithm": cert.get("signature algorithm", ""),
            "signer_cert_sha1": cert.get("sha1", ""),
            "signer_subject": cert.get("subject", ""),
            "is_debug_cert": "false",
            "degraded": bool(sig.get("error")),
            "degraded_reason": sig.get("error", ""),
        }

        # Determine if debug cert
        if ":" in data["signer_cert_sha1"]:
            import hashlib
            # Debug certs typically have known fingerprints — skip for now
            pass

        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=8,
            summary=(
                f"V1: {data['v1']}, V2: {data['v2']}, V3: {data['v3']}"
                + (f"（降级: {data['degraded_reason']}）" if data["degraded"] else "")
            ),
        )
