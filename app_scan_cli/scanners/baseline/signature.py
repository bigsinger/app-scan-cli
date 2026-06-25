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
            "verified": sig.get("verified", "unknown"),
            "v1": sig.get("v1", "unknown"),
            "v2": sig.get("v2", "unknown"),
            "v3": sig.get("v3", "unknown"),
            "v31": sig.get("v31", "unknown"),
            "v4": sig.get("v4", "unknown"),
            "v4_idsig": sig.get("v4_idsig", "not_found"),
            "signature_algorithm": cert.get("signature algorithm", ""),
            "number_of_signers": sig.get("number_of_signers", 0),
            "signer_cert_sha1": cert.get("cert_sha1", cert.get("sha1", "")),
            "signer_cert_sha256": cert.get("cert_sha256", cert.get("sha256", "")),
            "signer_cert_md5": cert.get("cert_md5", ""),
            "signer_subject": cert.get("subject", cert.get("certificate_dn", "")),
            "key_algorithm": cert.get("key_algorithm", ""),
            "key_size_bits": cert.get("key_size_bits", ""),
            "public_key_sha256": cert.get("public_key_sha256", ""),
            "warning_count": sig.get("warning_count", len(sig.get("warnings", []))),
            "warnings": sig.get("warnings", [])[:20],
            "signers": sig.get("signers", []),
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
            items_count=len([value for value in data.values() if value]),
            summary=(
                f"验证: {data['verified']}, V1: {data['v1']}, V2: {data['v2']}, V3: {data['v3']}"
                + (f"（降级: {data['degraded_reason']}）" if data["degraded"] else "")
            ),
        )
